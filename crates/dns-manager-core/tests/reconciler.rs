//! The Reconciler with fake subsystems, a fake network, a real state store, and paused time.

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use dns_manager_core::config::{self, Config, NetworkConfig};
use dns_manager_core::diagnostics::status::{
    ApplyResult, DaemonState, StatusSnapshot, WarningId, ZoneDnsState,
};
use dns_manager_core::domain::node::NodeState;
use dns_manager_core::error::{DaemonError, ErrorCode, Result};
use dns_manager_core::events::{Delivery, Event, EventBus, EventStream, SubsystemId};
use dns_manager_core::net::{AddressInfo, DefaultRoute, LinkInfo, NetworkSnapshot};
use dns_manager_core::reconcile::pipeline::{Artifact, DesiredState, Rendered, Subsystem};
use dns_manager_core::reconcile::{NetworkSource, Reconciler, ReconcilerHandle, Setup};
use dns_manager_core::service::testing::FakeUnits;
use dns_manager_core::service::traits::UnitState;
use dns_manager_core::service::units::DNSMASQ;
use dns_manager_core::state::{State, StateStore};
use futures::FutureExt;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep};
use tokio_util::sync::CancellationToken;

const A: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 20);
const B: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 21);

fn error(message: &str) -> DaemonError {
    DaemonError::new(ErrorCode::ApplyFailed, message)
}

fn secs(secs: u64) -> Duration {
    Duration::from_secs(secs)
}

fn ms(ms: u64) -> Duration {
    Duration::from_millis(ms)
}

/// A service with its files in memory. Its artifact is the address and the TTL.
struct Fake {
    started: Instant,
    /// When each run started, and what it rendered.
    runs: Mutex<Vec<(Duration, String)>>,
    live: Mutex<String>,
    good: Mutex<String>,
    /// Steps that fail, for as long as they are listed.
    failing: Mutex<Vec<&'static str>>,
    panics: AtomicBool,
    /// Each apply needs a permit.
    gate: Semaphore,
    busy: AtomicBool,
    /// How long an apply takes, and when each began.
    takes: Mutex<Duration>,
    applies: Mutex<Vec<Duration>>,
}

impl Fake {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            started: Instant::now(),
            runs: Mutex::default(),
            live: Mutex::default(),
            good: Mutex::default(),
            failing: Mutex::default(),
            panics: AtomicBool::new(false),
            gate: Semaphore::new(Semaphore::MAX_PERMITS),
            busy: AtomicBool::new(false),
            takes: Mutex::default(),
            applies: Mutex::default(),
        })
    }

    fn fail(&self, steps: &[&'static str]) {
        *self.failing.lock().unwrap() = steps.to_vec();
    }

    fn step(&self, step: &str) -> Result<()> {
        if self.failing.lock().unwrap().contains(&step) {
            Err(error(step))
        } else {
            Ok(())
        }
    }

    fn rendered(&self) -> Vec<String> {
        let runs = self.runs.lock().unwrap();
        runs.iter().map(|(_, artifact)| artifact.clone()).collect()
    }

    fn run_times(&self) -> Vec<Duration> {
        self.runs.lock().unwrap().iter().map(|run| run.0).collect()
    }

    fn live(&self) -> String {
        self.live.lock().unwrap().clone()
    }
}

#[async_trait]
impl Subsystem for Fake {
    fn id(&self) -> SubsystemId {
        SubsystemId::Dns
    }
    fn input_changed(&self, before: &DesiredState, after: &DesiredState) -> bool {
        before.advertised_address != after.advertised_address
            || before.zones != after.zones
            || before.dns != after.dns
    }
    fn min_interval(&self, network: &NetworkConfig) -> Duration {
        network.min_apply_interval
    }
    async fn render(&self, desired: &DesiredState) -> Result<Rendered> {
        let artifact = format!("{} {}", desired.advertised_address, desired.dns.record_ttl);
        let run = (self.started.elapsed(), artifact.clone());
        self.runs.lock().unwrap().push(run);
        assert!(!self.panics.load(Ordering::Relaxed), "told to panic");
        self.step("render").map(|()| Artifact::new(artifact).into())
    }
    async fn is_proven(&self) -> Result<bool> {
        Ok(self.live() == *self.good.lock().unwrap())
    }
    async fn is_live(&self, artifact: &Artifact) -> Result<bool> {
        Ok(self.live() == artifact.contents())
    }
    async fn validate(&self, _: &Artifact) -> Result<()> {
        self.step("validate")
    }
    async fn swap(&self, artifact: &Artifact) -> Result<()> {
        artifact
            .contents()
            .clone_into(&mut self.live.lock().unwrap());
        Ok(())
    }
    async fn check_live(&self) -> Result<()> {
        self.step("check_live")
    }
    async fn apply(&self) -> Result<()> {
        assert!(!self.busy.swap(true, Ordering::Relaxed), "runs overlap");
        self.applies.lock().unwrap().push(self.started.elapsed());
        self.gate.acquire().await.unwrap().forget();
        let takes = *self.takes.lock().unwrap();
        sleep(takes).await;
        self.busy.store(false, Ordering::Relaxed);
        self.step("apply")
    }
    async fn verify(&self, _: &Artifact) -> Result<()> {
        self.step("verify")
    }
    async fn commit(&self, artifact: &Artifact) -> Result<()> {
        artifact
            .contents()
            .clone_into(&mut self.good.lock().unwrap());
        Ok(())
    }
    async fn restore(&self) -> Result<Artifact> {
        self.step("restore")?;
        let good = self.good.lock().unwrap().clone();
        good.clone_into(&mut self.live.lock().unwrap());
        Ok(Artifact::new(good))
    }
}

struct Network(Mutex<Result<NetworkSnapshot>>);

impl Network {
    fn set(&self, address: Ipv4Addr) {
        *self.0.lock().unwrap() = Ok(lan(address));
    }

    fn fail(&self) {
        *self.0.lock().unwrap() = Err(DaemonError::new(ErrorCode::Timeout, "no answer"));
    }
}

#[async_trait]
impl NetworkSource for Network {
    async fn capture(&self) -> Result<NetworkSnapshot> {
        self.0.lock().unwrap().clone()
    }

    async fn listening_ports(&self) -> Result<std::collections::BTreeSet<u16>> {
        Ok(std::collections::BTreeSet::new())
    }
}

/// One network card with the default route. Without a LAN if `address` is loopback.
fn lan(address: Ipv4Addr) -> NetworkSnapshot {
    if address.is_loopback() {
        return NetworkSnapshot::default();
    }
    NetworkSnapshot {
        links: vec![LinkInfo {
            index: 2,
            name: "eth0".into(),
            kind: None,
            up: true,
            carrier: true,
            loopback: false,
            point_to_point: false,
        }],
        addresses: vec![AddressInfo {
            link: 2,
            address,
            secondary: false,
            tentative: false,
            deprecated: false,
            local_scope: false,
        }],
        default_routes: vec![DefaultRoute { link: 2, metric: 0 }],
    }
}

/// A configuration with one Zone, and `extra` before it.
fn config(extra: &str) -> Config {
    config::parse(&format!("{extra}\n[[zones]]\nname = \"a.test\"\n")).unwrap()
}

fn ttl(ttl: u32) -> Config {
    config(&format!("dns.record_ttl = {ttl}"))
}

/// A machine that a daemon can be started on, again and again.
struct Host {
    dir: tempfile::TempDir,
    network: Arc<Network>,
    units: Arc<FakeUnits>,
}

struct Daemon {
    handle: ReconcilerHandle,
    events: EventStream,
    stop: CancellationToken,
    task: JoinHandle<()>,
}

impl Host {
    fn new(address: Ipv4Addr) -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
            network: Arc::new(Network(Mutex::new(Ok(lan(address))))),
            units: Arc::new(FakeUnits::running(&[DNSMASQ])),
        }
    }

    fn start(&self, config: Config, subsystems: &[&Arc<Fake>]) -> Daemon {
        let events = EventBus::default();
        let stream = events.subscribe();
        let store = StateStore::new(self.dir.path());
        let reconciler = Reconciler::new(Setup {
            version: "0.1.0".into(),
            config,
            loaded: store.load("host").unwrap(),
            store,
            subsystems: subsystems
                .iter()
                .map(|fake| Arc::clone(fake) as Arc<dyn Subsystem>)
                .collect(),
            units: self.units.clone(),
            network: self.network.clone(),
            events,
        });
        let stop = CancellationToken::new();
        Daemon {
            handle: reconciler.handle(),
            events: stream,
            task: tokio::spawn(reconciler.run(stop.clone().cancelled_owned())),
            stop,
        }
    }

    fn stored(&self) -> State {
        let text = std::fs::read(self.dir.path().join("state.json")).unwrap();
        serde_json::from_slice(&text).unwrap()
    }

    /// A directory in the way of the temporary file makes every save fail.
    fn save_blocker(&self) -> PathBuf {
        let name = format!("state.json.tmp.{}", std::process::id());
        self.dir.path().join(name)
    }
}

impl Daemon {
    fn status(&self) -> Arc<StatusSnapshot> {
        self.handle.status().borrow().clone()
    }

    fn warnings(&self) -> Vec<WarningId> {
        self.status().warnings.iter().map(|w| w.id).collect()
    }

    /// The names of the events since the last call.
    fn events(&mut self) -> Vec<String> {
        let name = |event: &Event| {
            let json = serde_json::to_value(event).unwrap();
            json["type"].as_str().unwrap().to_owned()
        };
        self.full_events().iter().map(name).collect()
    }

    fn full_events(&mut self) -> Vec<Event> {
        let mut events = Vec::new();
        while let Some(Some(delivery)) = self.events.next().now_or_never() {
            let Delivery::Event(event) = delivery else {
                panic!("missed events");
            };
            events.push(event);
        }
        events
    }
}

#[tokio::test(start_paused = true)]
async fn the_first_start_selects_saves_and_applies() {
    let host = Host::new(A);
    let dns = Fake::new();
    let mut daemon = host.start(config(""), &[&dns]);
    assert_eq!(daemon.status().daemon.state, DaemonState::Reconciling);
    assert_eq!(daemon.status().zones.len(), 1);
    let stored_id = uuid::Uuid::from(host.stored().node.id);
    assert_eq!(daemon.status().node.id, stored_id);

    sleep(secs(1)).await;
    // Neither the debounce nor the minimum interval holds up the first apply.
    assert_eq!(dns.run_times(), [ms(200)]);
    assert_eq!(dns.live(), format!("{A} 30"));
    assert_eq!(
        daemon.events(),
        [
            "address-changed",
            "apply-started",
            "service-restarted",
            "applied"
        ]
    );
    let status = daemon.status();
    assert_eq!(status.daemon.state, DaemonState::Ready);
    assert_eq!(status.daemon.revision, 1);
    assert_eq!(status.node.advertised_address, Some(A));
    assert_eq!(
        status.node.reason.as_deref(),
        Some("default-route interface eth0")
    );
    assert_eq!(status.zones[0].dns, ZoneDnsState::Applied);
    assert_eq!(status.subsystems.dns.applied_revision, Some(1));
    assert_eq!(status.subsystems.dns.unit_state.as_deref(), Some("active"));
    assert_eq!(status.warnings, []);

    let stored = host.stored();
    assert_eq!(stored.revision, 1);
    assert_eq!(stored.node.advertised_address, Some(A.into()));
    assert_eq!(stored.node.status, NodeState::Ready);
    assert!(stored.zones.is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_restart_with_the_same_address_is_no_change() {
    let host = Host::new(A);
    let dns = Fake::new();
    let daemon = host.start(config(""), &[&dns]);
    sleep(secs(1)).await;
    daemon.stop.cancel();
    daemon.task.await.unwrap();

    let mut daemon = host.start(config(""), &[&dns]);
    sleep(secs(1)).await;
    assert_eq!(daemon.events(), ["apply-started", "applied"]);
    assert_eq!(daemon.status().daemon.state, DaemonState::Ready);
    assert_eq!(daemon.status().daemon.revision, 1);
}

#[tokio::test(start_paused = true)]
async fn a_burst_of_changes_gives_one_apply_of_the_last() {
    let host = Host::new(A);
    let dns = Fake::new();
    let mut daemon = host.start(config(""), &[&dns]);
    sleep(secs(10)).await;
    daemon.events();
    for value in 101..=110 {
        let revision = daemon.handle.reload(Ok(ttl(value))).await.unwrap();
        // Saved before the reply, applied later.
        assert_eq!(revision, u64::from(value) - 99);
        assert_eq!(host.stored().revision, revision);
        assert_eq!(daemon.status().daemon.state, DaemonState::Reconciling);
        sleep(ms(20)).await;
    }
    sleep(secs(10)).await;
    assert_eq!(dns.rendered(), [format!("{A} 30"), format!("{A} 110")]);
    assert_eq!(daemon.status().subsystems.dns.applied_revision, Some(11));
    let applies = daemon.events();
    assert_eq!(applies.iter().filter(|e| *e == "applied").count(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_change_during_a_run_is_answered_at_once_and_applied_afterwards() {
    let host = Host::new(A);
    let dns = Fake::new();
    let daemon = host.start(config(""), &[&dns]);
    sleep(secs(10)).await;
    dns.gate.forget_permits(Semaphore::MAX_PERMITS);
    daemon.handle.reload(Ok(ttl(60))).await.unwrap();
    sleep(secs(1)).await;
    assert_eq!(dns.rendered().len(), 2);

    let before = Instant::now();
    assert_eq!(daemon.handle.reload(Ok(ttl(90))).await.unwrap(), 3);
    assert_eq!(before.elapsed(), Duration::ZERO);
    sleep(secs(9)).await;
    assert_eq!(dns.rendered().len(), 2);

    dns.gate.add_permits(100);
    sleep(secs(1)).await;
    // The run in progress was for the revision it started with.
    assert_eq!(daemon.status().subsystems.dns.applied_revision, Some(2));
    assert_eq!(daemon.status().daemon.state, DaemonState::Reconciling);
    sleep(secs(5)).await;
    assert_eq!(dns.live(), format!("{A} 90"));
    assert_eq!(daemon.status().subsystems.dns.applied_revision, Some(3));
}

#[tokio::test(start_paused = true)]
async fn a_failing_subsystem_backs_off_alone_and_recovers_with_a_change() {
    let host = Host::new(A);
    let (broken, healthy) = (Fake::new(), Fake::new());
    broken.fail(&["validate"]);
    let quick = |mut config: Config| {
        config.network.min_apply_interval = ms(100);
        config
    };
    let daemon = host.start(quick(ttl(30)), &[&broken, &healthy]);
    sleep(ms(20_000)).await;
    let expected = [200, 1200, 3200, 7200, 15200].map(ms);
    assert_eq!(broken.run_times(), expected);
    assert_eq!(healthy.run_times(), [ms(200)]);

    // The next retry would be at 31.2 s.
    broken.fail(&[]);
    daemon.handle.reload(Ok(quick(ttl(60)))).await.unwrap();
    sleep(secs(1)).await;
    for fake in [&broken, &healthy] {
        assert_eq!(fake.live(), format!("{A} 60"));
        assert_eq!(fake.run_times().last(), Some(&ms(20_200)));
    }

    // The success has reset the backoff.
    broken.fail(&["validate"]);
    daemon.handle.reload(Ok(quick(ttl(60)))).await.unwrap();
    sleep(ms(500)).await;
    assert_eq!(broken.rendered().len(), 6 + 1);
    // Nothing had to change, so nothing was validated.
    daemon.handle.reload(Ok(quick(ttl(90)))).await.unwrap();
    sleep(ms(1300)).await;
    assert_eq!(broken.rendered().len(), 7 + 2);
    assert_eq!(healthy.live(), format!("{A} 90"));
}

#[tokio::test(start_paused = true)]
async fn retries_keep_the_minimum_interval() {
    let host = Host::new(A);
    let dns = Fake::new();
    dns.fail(&["apply"]);
    let daemon = host.start(config(""), &[&dns]);
    sleep(secs(12)).await;
    assert_eq!(dns.run_times(), [200, 5200, 10200].map(ms));
    // Asking again and again does not help.
    for _ in 0..20 {
        daemon.handle.reload(Ok(config(""))).await.unwrap();
        sleep(ms(100)).await;
    }
    sleep(ms(1500)).await;
    assert_eq!(dns.run_times().last(), Some(&ms(15_200)));
    assert_eq!(dns.run_times().len(), 4);
}

#[tokio::test(start_paused = true)]
async fn the_audit_is_quiet_until_it_repairs_drift() {
    let host = Host::new(A);
    let dns = Fake::new();
    let mut daemon = host.start(config(""), &[&dns]);
    sleep(secs(59)).await;
    daemon.events();
    let mut status = daemon.handle.status();
    status.mark_unchanged();
    assert_eq!(dns.rendered().len(), 1);
    sleep(secs(2)).await;
    assert_eq!(dns.rendered().len(), 2);
    assert!(daemon.events().is_empty());
    assert!(!status.has_changed().unwrap());

    "tampered".clone_into(&mut dns.live.lock().unwrap());
    sleep(secs(60)).await;
    assert_eq!(dns.live(), format!("{A} 30"));
    assert_eq!(daemon.events(), ["service-restarted", "applied"]);
    assert_eq!(daemon.status().daemon.revision, 1);
    assert_eq!(daemon.status().daemon.state, DaemonState::Ready);

    // A repair that fails is reported, and retried like any other failure.
    "tampered".clone_into(&mut dns.live.lock().unwrap());
    dns.fail(&["validate"]);
    sleep(secs(60)).await;
    assert_eq!(daemon.events()[0], "apply-failed");
    assert_eq!(daemon.status().daemon.state, DaemonState::Degraded);
    assert_eq!(host.stored().node.status, NodeState::Degraded);
    dns.fail(&[]);
    sleep(secs(61)).await;
    assert_eq!(dns.live(), format!("{A} 30"));
    assert_eq!(daemon.status().daemon.state, DaemonState::Ready);
    assert_eq!(host.stored().node.status, NodeState::Ready);
}

#[tokio::test(start_paused = true)]
async fn the_audit_reports_a_unit_that_is_down() {
    let host = Host::new(A);
    let dns = Fake::new();
    let daemon = host.start(config(""), &[&dns]);
    sleep(secs(1)).await;
    let failed = UnitState {
        load: "loaded".into(),
        active: "failed".into(),
        enabled: true,
    };
    host.units.set_state(DNSMASQ, failed);
    sleep(secs(60)).await;
    assert_eq!(daemon.warnings(), [WarningId::UnitNotActive]);
}

#[tokio::test(start_paused = true)]
async fn an_address_change_is_debounced_saved_and_applied() {
    let host = Host::new(A);
    let dns = Fake::new();
    let mut daemon = host.start(config(""), &[&dns]);
    sleep(secs(1)).await;
    daemon.events();

    // Seen by the poll at 30 s, and gone again when it is confirmed at 32 s.
    host.network.set(B);
    sleep(secs(30)).await;
    host.network.set(A);
    sleep(secs(28)).await;
    assert!(daemon.events().is_empty());

    // The audit at 60 s sees it, and at 62 s it counts.
    host.network.set(B);
    sleep(ms(61_900 - 59_000)).await;
    assert_eq!(daemon.status().node.advertised_address, Some(A));
    assert_eq!(host.stored().revision, 1);
    sleep(secs(1)).await;
    let events = daemon.full_events();
    assert_eq!(
        events[0],
        Event::AddressChanged {
            old: Some(A),
            new: B,
            reason: "default-route interface eth0".into()
        }
    );
    assert_eq!(dns.live(), format!("{B} 30"));
    assert_eq!(dns.run_times().last(), Some(&ms(62_200)));
    let status = daemon.status();
    assert_eq!(status.daemon.state, DaemonState::Ready);
    assert_eq!(status.daemon.revision, 2);
    assert_eq!(host.stored().revision, 2);
    assert_eq!(host.stored().node.advertised_address, Some(B.into()));
    assert_eq!(daemon.warnings(), [WarningId::AddressChangedRecently]);
    assert!(status.warnings[0].message.contains(&A.to_string()));

    sleep(secs(3600)).await;
    assert!(daemon.warnings().is_empty());
}

#[tokio::test(start_paused = true)]
async fn losing_the_lan_for_a_while_is_not_a_changed_address() {
    let host = Host::new(A);
    let dns = Fake::new();
    let daemon = host.start(config(""), &[&dns]);
    sleep(secs(1)).await;
    host.network.set(Ipv4Addr::LOCALHOST);
    sleep(secs(35)).await;
    assert_eq!(dns.live(), "127.0.0.1 30");
    assert_eq!(daemon.warnings(), [WarningId::NoLanAddress]);
    assert_eq!(daemon.status().daemon.state, DaemonState::Degraded);
    host.network.set(A);
    sleep(secs(35)).await;
    assert_eq!(dns.live(), format!("{A} 30"));
    assert!(daemon.warnings().is_empty());
}

#[tokio::test(start_paused = true)]
async fn network_driven_applies_keep_the_minimum_interval() {
    let host = Host::new(A);
    let dns = Fake::new();
    let extra = "network.debounce_interval = \"0s\"\nnetwork.safety_poll_interval = \"1s\"";
    let _daemon = host.start(config(extra), &[&dns]);
    for address in [B, A, B, A, B, A, B] {
        sleep(secs(1)).await;
        host.network.set(address);
    }
    sleep(secs(10)).await;
    let times = dns.run_times();
    assert!(times.windows(2).all(|w| w[1] - w[0] >= secs(5)));
    assert!(times.len() <= 4, "{times:?}");
    assert_eq!(dns.live(), format!("{B} 30"));
}

#[tokio::test(start_paused = true)]
async fn an_unreadable_network_keeps_the_address() {
    let host = Host::new(A);
    let dns = Fake::new();
    let mut daemon = host.start(config(""), &[&dns]);
    sleep(secs(1)).await;
    daemon.events();
    host.network.fail();
    sleep(secs(30)).await;
    assert!(daemon.events().is_empty());
    assert_eq!(daemon.status().node.advertised_address, Some(A));
    assert_eq!(daemon.warnings(), [WarningId::NetworkUnreadable]);
    assert_eq!(daemon.status().daemon.state, DaemonState::Ready);
    daemon.stop.cancel();
    daemon.task.await.unwrap();

    // A new start has the address from the last one.
    let mut daemon = host.start(config(""), &[&dns]);
    sleep(secs(1)).await;
    assert_eq!(daemon.events(), ["apply-started", "applied"]);
    assert_eq!(daemon.status().node.advertised_address, Some(A));
    // The first selection counts at once, however late it comes.
    host.network.set(B);
    sleep(ms(29_500)).await;
    assert_eq!(dns.live(), format!("{B} 30"));
    assert_eq!(daemon.warnings(), [WarningId::AddressChangedRecently]);
}

#[tokio::test(start_paused = true)]
async fn without_any_known_address_nothing_is_applied() {
    let host = Host::new(A);
    host.network.fail();
    let dns = Fake::new();
    let daemon = host.start(config(""), &[&dns]);
    sleep(secs(29)).await;
    assert!(dns.rendered().is_empty());
    assert_eq!(daemon.status().daemon.state, DaemonState::Reconciling);
    let fixed = config(&format!("network.advertised_address = \"{B}\""));
    daemon.handle.reload(Ok(fixed)).await.unwrap();
    sleep(ms(300)).await;
    assert_eq!(dns.live(), format!("{B} 30"));
}

#[tokio::test(start_paused = true)]
async fn a_change_that_cannot_be_saved_is_not_accepted() {
    let host = Host::new(A);
    let dns = Fake::new();
    let mut daemon = host.start(config(""), &[&dns]);
    sleep(secs(1)).await;
    daemon.events();
    std::fs::create_dir(host.save_blocker()).unwrap();

    let error = daemon.handle.reload(Ok(ttl(60))).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::Internal);
    host.network.set(B);
    sleep(secs(40)).await;
    assert!(daemon.events().is_empty());
    assert_eq!(dns.rendered(), [format!("{A} 30")]);
    assert_eq!(daemon.handle.config().borrow().dns.record_ttl, 30);
    let status = daemon.status();
    assert_eq!(status.daemon.revision, 1);
    assert_eq!(status.node.advertised_address, Some(A));
    assert_eq!(status.daemon.state, DaemonState::Degraded);
    assert_eq!(
        daemon.warnings(),
        [WarningId::ConfigReloadFailed, WarningId::StateNotSaved]
    );

    std::fs::remove_dir(host.save_blocker()).unwrap();
    sleep(secs(40)).await;
    assert_eq!(dns.live(), format!("{B} 30"));
    assert_eq!(host.stored().node.advertised_address, Some(B.into()));
    assert_eq!(host.stored().revision, daemon.status().daemon.revision);
    assert!(!daemon.warnings().contains(&WarningId::StateNotSaved));
}

#[tokio::test(start_paused = true)]
async fn a_reload_changes_the_revision_only_with_the_desired_state() {
    let host = Host::new(A);
    let dns = Fake::new();
    let mut daemon = host.start(config(""), &[&dns]);
    sleep(secs(10)).await;
    daemon.events();

    let invalid = config::parse("dns.record_ttl = \"soon\"").map_err(Into::into);
    let error = daemon.handle.reload(invalid).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidConfig);
    assert_eq!(daemon.warnings(), [WarningId::ConfigReloadFailed]);
    assert!(daemon.events().is_empty());

    // Intervals and the log level are no part of the Desired State.
    let intervals = "daemon.log_level = \"debug\"\nlifecycle.audit_interval = \"7s\"";
    let revision = daemon.handle.reload(Ok(config(intervals))).await.unwrap();
    assert_eq!(revision, 1);
    assert!(daemon.warnings().is_empty());
    assert_eq!(daemon.events()[0], "config-reloaded");
    let log_level = daemon.handle.config().borrow().daemon.log_level;
    assert_eq!(log_level.as_str(), "debug");
    let before = dns.rendered().len();
    sleep(secs(15)).await;
    // The requested run and two audits: at once, since 10 s had passed, and after 7 s and 14 s.
    assert!(dns.rendered().len() >= before + 3);

    // Zones and an address together are one change.
    daemon.events();
    let text = format!("network.advertised_address = \"{B}\"\n[[zones]]\nname = \"b.test\"\n");
    let revision = daemon
        .handle
        .reload(config::parse(&text).map_err(Into::into))
        .await
        .unwrap();
    assert_eq!(revision, 2);
    assert_eq!(host.stored().revision, 2);
    assert!(host.stored().zones.is_empty());
    let status = daemon.status();
    assert_eq!(status.node.advertised_address, Some(B));
    assert_eq!(status.zones[0].name.as_str(), "b.test");
    assert_eq!(status.zones[0].dns, ZoneDnsState::Pending);
    assert_eq!(daemon.events(), ["config-reloaded", "address-changed"]);
    sleep(secs(6)).await;
    assert_eq!(dns.live(), format!("{B} 30"));
}

#[tokio::test(start_paused = true)]
async fn failures_and_rollbacks_are_reported_in_full() {
    let host = Host::new(A);
    let dns = Fake::new();
    let mut daemon = host.start(config(""), &[&dns]);
    sleep(secs(10)).await;
    daemon.events();

    dns.fail(&["check_live"]);
    daemon.handle.reload(Ok(ttl(60))).await.unwrap();
    sleep(secs(1)).await;
    assert_eq!(
        daemon.events(),
        [
            "config-reloaded",
            "apply-started",
            "apply-failed",
            "rolled-back"
        ]
    );
    let status = daemon.status().subsystems.dns.clone();
    assert_eq!(status.last_result, Some(ApplyResult::RolledBack));
    assert_eq!(status.applied_revision, Some(1));

    dns.fail(&["check_live", "restore"]);
    sleep(secs(5)).await;
    let status = daemon.status().subsystems.dns.clone();
    assert_eq!(status.last_result, Some(ApplyResult::Failed));
    let error = status.last_error.unwrap();
    assert_eq!(
        error.message,
        "check_live; the rollback failed too: restore"
    );
    assert_eq!(
        daemon.full_events().last(),
        Some(&Event::ApplyFailed {
            subsystem: SubsystemId::Dns,
            revision: 2,
            error
        })
    );
}

#[tokio::test(start_paused = true)]
async fn a_subsystem_that_panics_is_a_failure_that_is_retried() {
    let host = Host::new(A);
    let dns = Fake::new();
    dns.panics.store(true, Ordering::Relaxed);
    let daemon = host.start(config(""), &[&dns]);
    sleep(secs(1)).await;
    let status = daemon.status().subsystems.dns.clone();
    assert_eq!(status.last_error.unwrap().code, ErrorCode::Internal);
    dns.panics.store(false, Ordering::Relaxed);
    sleep(secs(5)).await;
    assert_eq!(daemon.status().daemon.state, DaemonState::Ready);
}

#[tokio::test(start_paused = true)]
async fn a_recovered_state_is_reported() {
    let host = Host::new(A);
    let dns = Fake::new();
    let daemon = host.start(config(""), &[&dns]);
    sleep(secs(1)).await;
    daemon.stop.cancel();
    daemon.task.await.unwrap();

    std::fs::write(host.dir.path().join("state.json"), "garbage").unwrap();
    let mut daemon = host.start(config(""), &[&dns]);
    // Whoever asks before the first apply has to know it, too.
    assert!(daemon.warnings().contains(&WarningId::StateRecovered));
    sleep(secs(1)).await;
    let events = daemon.full_events();
    let Event::StateRecovered {
        restored_from: Some(_),
        quarantined: Some(_),
    } = &events[0]
    else {
        panic!("{events:?}");
    };
    assert_eq!(daemon.warnings(), [WarningId::StateRecovered]);
    assert_eq!(daemon.status().daemon.state, DaemonState::Degraded);
}

#[tokio::test(start_paused = true)]
async fn a_state_that_was_not_saved_at_startup_is_saved_later() {
    let host = Host::new(A);
    std::fs::create_dir(host.save_blocker()).unwrap();
    let dns = Fake::new();
    let daemon = host.start(config(""), &[&dns]);
    assert!(daemon.warnings().contains(&WarningId::StateNotSaved));
    let id = daemon.status().node.id;
    sleep(secs(1)).await;
    std::fs::remove_dir(host.save_blocker()).unwrap();
    sleep(secs(30)).await;
    assert_eq!(uuid::Uuid::from(host.stored().node.id), id);
    assert!(daemon.warnings().is_empty());
}

#[tokio::test(start_paused = true)]
async fn stopping_waits_for_the_run_in_progress_but_not_forever() {
    for finishes in [true, false] {
        let host = Host::new(A);
        let dns = Fake::new();
        dns.gate.forget_permits(Semaphore::MAX_PERMITS);
        let mut daemon = host.start(config(""), &[&dns]);
        sleep(secs(1)).await;
        daemon.stop.cancel();
        sleep(secs(10)).await;
        assert!(!daemon.task.is_finished());
        // Nothing new is accepted meanwhile.
        let error = daemon.handle.reload(Ok(ttl(60))).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::DaemonUnreachable);

        let since = Instant::now();
        if finishes {
            dns.gate.add_permits(1);
        }
        daemon.task.await.unwrap();
        assert_eq!(
            since.elapsed(),
            if finishes { Duration::ZERO } else { secs(10) }
        );
        let events = daemon.events.next().now_or_never();
        assert!(events.is_some());
        assert_eq!(dns.good.lock().unwrap().is_empty(), !finishes);
        let error = daemon.handle.reload(Ok(config(""))).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::DaemonUnreachable);
        assert_eq!(host.stored().revision, 1);
    }
}

/// Asserts that systemd would not have refused any start: at most 5 in 10 seconds.
fn assert_within_start_limit(dns: &Fake) {
    let applies = dns.applies.lock().unwrap();
    assert!(applies.len() >= 6, "{applies:?}");
    for (index, start) in applies.iter().enumerate() {
        let window = applies[index..].iter();
        let count = window.take_while(|at| **at <= *start + secs(10)).count();
        assert!(count <= 5, "{count} starts from {start:?}: {applies:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn dnsmasq_never_restarts_more_often_than_systemd_allows() {
    // With and without a failure that takes a second start to roll back.
    for (failing, storm) in [(true, false), (true, true), (false, true)] {
        let host = Host::new(A);
        let dns = Fake::new();
        *dns.takes.lock().unwrap() = ms(50);
        if failing {
            dns.fail(&["apply"]);
        }
        let daemon = host.start(config(""), &[&dns]);
        for value in 0..200 {
            if storm {
                daemon.handle.reload(Ok(ttl(100 + value))).await.unwrap();
            }
            sleep(ms(300)).await;
        }
        assert_within_start_limit(&dns);
    }
}

#[tokio::test(start_paused = true)]
async fn booting_before_dhcp_keeps_the_stored_address() {
    let host = Host::new(A);
    let dns = Fake::new();
    let daemon = host.start(config(""), &[&dns]);
    sleep(secs(1)).await;
    daemon.stop.cancel();
    daemon.task.await.unwrap();

    host.network.set(Ipv4Addr::LOCALHOST);
    let mut daemon = host.start(config(""), &[&dns]);
    sleep(secs(9)).await;
    assert_eq!(daemon.events(), ["apply-started", "applied"]);
    let status = daemon.status();
    assert_eq!(status.node.advertised_address, Some(A));
    assert_eq!(status.node.reason.as_deref(), Some("last known address"));
    assert_eq!(status.daemon.state, DaemonState::Degraded);
    assert_eq!(daemon.warnings(), [WarningId::NoLanAddress]);

    // A reload does not cut the wait short, whatever it changes.
    let other = config("network.exclude_interfaces = [\"docker*\"]");
    daemon.handle.reload(Ok(other)).await.unwrap();
    sleep(ms(100)).await;
    assert_eq!(daemon.status().node.advertised_address, Some(A));

    // DHCP is done, with the same address.
    host.network.set(A);
    sleep(secs(3)).await;
    assert_eq!(daemon.status().daemon.state, DaemonState::Ready);
    assert_eq!(daemon.status().daemon.revision, 1);
    assert!(!daemon.events().contains(&"address-changed".to_owned()));
    assert_eq!(dns.applies.lock().unwrap().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn loopback_is_accepted_after_the_grace_period_and_left_quickly() {
    let host = Host::new(A);
    let dns = Fake::new();
    let daemon = host.start(config(""), &[&dns]);
    sleep(secs(1)).await;
    daemon.stop.cancel();
    daemon.task.await.unwrap();

    host.network.set(Ipv4Addr::LOCALHOST);
    let daemon = host.start(config(""), &[&dns]);
    // What cannot be read does not count as a missing LAN, even after the grace period.
    sleep(secs(20)).await;
    host.network.fail();
    sleep(secs(15)).await;
    assert_eq!(daemon.status().node.advertised_address, Some(A));
    assert_eq!(daemon.warnings(), [WarningId::NetworkUnreadable]);
    host.network.set(Ipv4Addr::LOCALHOST);
    sleep(secs(3)).await;
    assert_eq!(
        daemon.status().node.advertised_address,
        Some(Ipv4Addr::LOCALHOST)
    );
    assert_eq!(daemon.warnings()[0], WarningId::NoLanAddress);

    // One quick poll to see it, and the debounce to confirm it.
    host.network.set(B);
    sleep(ms(4100)).await;
    assert_eq!(daemon.status().node.advertised_address, Some(B));
}

#[tokio::test(start_paused = true)]
async fn a_configured_loopback_address_counts_at_once() {
    let host = Host::new(A);
    let dns = Fake::new();
    let daemon = host.start(config(""), &[&dns]);
    sleep(secs(1)).await;
    daemon.stop.cancel();
    daemon.task.await.unwrap();
    let explicit = "network.advertised_address = \"127.0.0.1\"";
    let _daemon = host.start(config(explicit), &[&dns]);
    sleep(secs(1)).await;
    assert_eq!(dns.live(), "127.0.0.1 30");
}

#[tokio::test(start_paused = true)]
async fn reloads_neither_delay_nor_hasten_a_changed_address() {
    let host = Host::new(A);
    let dns = Fake::new();
    let daemon = host.start(config(""), &[&dns]);
    sleep(secs(10)).await;
    let address = || daemon.status().node.advertised_address;

    // The first reload reads the network again and sees the new address.
    host.network.set(B);
    for value in 0..19 {
        let extra = format!("network.safety_poll_interval = \"{}s\"", 30 + value % 2);
        daemon.handle.reload(Ok(config(&extra))).await.unwrap();
        sleep(ms(100)).await;
        assert_eq!(address(), Some(A));
    }
    sleep(ms(200)).await;
    assert_eq!(address(), Some(B));

    // An unrelated change of the policy does not confirm the facts either.
    host.network.set(A);
    daemon.handle.reload(Ok(config(""))).await.unwrap();
    sleep(ms(500)).await;
    let policy = "network.exclude_interfaces = [\"docker*\"]";
    daemon.handle.reload(Ok(config(policy))).await.unwrap();
    assert_eq!(address(), Some(B));
    sleep(ms(1900)).await;
    assert_eq!(address(), Some(B));
    sleep(ms(200)).await;
    assert_eq!(address(), Some(A));

    // With settled facts, a policy that makes the difference counts at once.
    let policy = format!("network.advertised_address = \"{B}\"");
    daemon.handle.reload(Ok(config(&policy))).await.unwrap();
    assert_eq!(address(), Some(B));
    daemon.handle.reload(Ok(config(""))).await.unwrap();
    assert_eq!(address(), Some(A));
}

#[tokio::test(start_paused = true)]
async fn a_configured_address_needs_no_advice_and_no_network() {
    let host = Host::new(A);
    let dns = Fake::new();
    let daemon = host.start(config(""), &[&dns]);
    sleep(secs(1)).await;
    host.network.fail();
    sleep(secs(30)).await;
    assert_eq!(daemon.warnings(), [WarningId::NetworkUnreadable]);

    let explicit = format!("network.advertised_address = \"{B}\"");
    daemon.handle.reload(Ok(config(&explicit))).await.unwrap();
    sleep(secs(60)).await;
    let status = daemon.status();
    assert_eq!(status.node.advertised_address, Some(B));
    assert_eq!(daemon.warnings(), [WarningId::AddressChangedRecently]);
    let message = &status.warnings[0].message;
    assert!(!message.contains("DHCP"), "{message}");
}
