//! Changes of the Routes, with a fake DNS and a fake proxy and paused time.
//!
//! They drive the Reconciler by hand, to control what it does and when.

use std::collections::BTreeSet;
use std::sync::Mutex;

use async_trait::async_trait;
use serde_json::{Value, json};

use super::*;
use crate::diagnostics::status::{WarningId, ZoneDnsState};
use crate::domain::upstream::{Scheme, Upstream};
use crate::events::{Delivery, EventStream};
use crate::reconcile::pipeline::{Artifact, LeftOut, MIN_RELOAD_INTERVAL, Rendered};
use crate::reconcile::{RouteState, RouteStatus};
use crate::registry::{Caller, Registration, Request, UserSites};
use crate::service::testing::FakeUnits;
use crate::service::units;

/// No network facts. The ports say which something listens on.
#[derive(Default)]
struct NoNetwork(Mutex<BTreeSet<u16>>);

#[async_trait]
impl NetworkSource for NoNetwork {
    async fn capture(&self) -> Result<NetworkSnapshot> {
        Ok(NetworkSnapshot::default())
    }
    async fn listening_ports(&self) -> Result<BTreeSet<u16>> {
        Ok(self.0.lock().unwrap().clone())
    }
}

/// A service in memory. The artifact of the proxy lists the Routes, that of DNS the Zones.
struct Fake {
    id: SubsystemId,
    started: Instant,
    runs: Mutex<Vec<Duration>>,
    live: Mutex<String>,
    good: Mutex<String>,
    /// The step that fails while it is set.
    failing: Mutex<Option<&'static str>>,
    /// Routes that rendering leaves out.
    collisions: Mutex<Vec<&'static str>>,
    user_sites: Mutex<UserSites>,
}

impl Fake {
    fn new(id: SubsystemId) -> Arc<Self> {
        Arc::new(Self {
            id,
            started: Instant::now(),
            runs: Mutex::default(),
            live: Mutex::default(),
            good: Mutex::default(),
            failing: Mutex::default(),
            collisions: Mutex::default(),
            user_sites: Mutex::default(),
        })
    }

    fn fail(&self, step: Option<&'static str>) {
        *self.failing.lock().unwrap() = step;
    }

    fn step(&self, step: &str) -> Result<()> {
        if *self.failing.lock().unwrap() == Some(step) {
            Err(DaemonError::new(ErrorCode::ApplyFailed, step))
        } else {
            Ok(())
        }
    }

    fn runs(&self) -> usize {
        self.runs.lock().unwrap().len()
    }
}

#[async_trait]
impl Subsystem for Fake {
    fn id(&self) -> SubsystemId {
        self.id
    }
    fn input_changed(&self, before: &DesiredState, after: &DesiredState) -> bool {
        before.zones != after.zones
            || (self.id == SubsystemId::Proxy && before.routes != after.routes)
    }
    fn min_interval(&self, network: &NetworkConfig) -> Duration {
        match self.id {
            SubsystemId::Dns => network.min_apply_interval,
            SubsystemId::Proxy => MIN_RELOAD_INTERVAL,
        }
    }
    fn user_sites(&self) -> Option<UserSites> {
        (self.id == SubsystemId::Proxy).then(|| self.user_sites.lock().unwrap().clone())
    }
    async fn render(&self, desired: &DesiredState) -> Result<Rendered> {
        self.runs.lock().unwrap().push(self.started.elapsed());
        let mut left_out = LeftOut::new();
        let mut text = format!("{:?}\n", desired.zones.keys());
        if self.id == SubsystemId::Proxy {
            for (hostname, route) in &desired.routes {
                if self.collisions.lock().unwrap().contains(&hostname.as_str()) {
                    let error = DaemonError::new(ErrorCode::ApplyFailed, "collision");
                    left_out.insert(hostname.clone(), error);
                } else {
                    text += &format!("{hostname} {}\n", route.upstream.port);
                }
            }
        }
        Ok(Rendered {
            artifact: Artifact::new(text),
            left_out,
            not_set_up: None,
        })
    }
    async fn is_proven(&self) -> Result<bool> {
        Ok(*self.live.lock().unwrap() == *self.good.lock().unwrap())
    }
    async fn is_live(&self, artifact: &Artifact) -> Result<bool> {
        Ok(*self.live.lock().unwrap() == artifact.contents())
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
        Ok(())
    }
    async fn apply(&self) -> Result<()> {
        // A service that refuses every reload, whatever the artifact.
        self.step("reload")?;
        let live = self.live.lock().unwrap().clone();
        // Only the artifact that is not the last known good one fails to load.
        if live == *self.good.lock().unwrap() {
            Ok(())
        } else {
            self.step("apply")
        }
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
        let good = self.good.lock().unwrap().clone();
        good.clone_into(&mut self.live.lock().unwrap());
        Ok(Artifact::new(good))
    }
}

struct Daemon {
    reconciler: Reconciler,
    handle: ReconcilerHandle,
    events: EventStream,
    dns: Arc<Fake>,
    proxy: Arc<Fake>,
    network: Arc<NoNetwork>,
    _dir: tempfile::TempDir,
}

impl Daemon {
    /// Started, with both subsystems applied.
    async fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::new(dir.path());
        let (dns, proxy) = (Fake::new(SubsystemId::Dns), Fake::new(SubsystemId::Proxy));
        let events = EventBus::default();
        let stream = events.subscribe();
        let network = Arc::new(NoNetwork::default());
        let config = "network.advertised_address = \"192.168.1.20\"\n\
                      lifecycle.audit_interval = \"1h\"\n\
                      [[zones]]\nname = \"a.test\"\n";
        let mut reconciler = Reconciler::new(Setup {
            version: "0".into(),
            config: crate::config::parse(config).unwrap(),
            loaded: store.load("host").unwrap(),
            store,
            subsystems: vec![dns.clone(), proxy.clone()],
            units: Arc::new(FakeUnits::running(&[units::DNSMASQ, units::CADDY])),
            network: network.clone(),
            events,
        });
        reconciler.capture();
        let mut daemon = Self {
            handle: reconciler.handle(),
            reconciler,
            events: stream,
            dns,
            proxy,
            network,
            _dir: dir,
        };
        daemon.run_for(10_000).await;
        daemon.events();
        daemon
    }

    /// What [`Reconciler::run`] does, for a while.
    async fn run_for(&mut self, ms: u64) {
        let end = Instant::now() + Duration::from_millis(ms);
        let reconciler = &mut self.reconciler;
        while Instant::now() < end {
            let wake_at = reconciler.wake_at().min(end);
            tokio::select! {
                biased;
                Some(input) = reconciler.inputs.recv() => reconciler.handle_input(input).await,
                () = sleep_until(wake_at) => {}
            }
            reconciler.do_what_is_due().await;
        }
    }

    /// Stores these Routes, by hostname and port, instead of the present ones.
    async fn set_routes(&mut self, routes: &[(&str, u16)]) {
        let mut state = self.reconciler.state.clone();
        let revision = self.reconciler.issued + 1;
        let old = std::mem::take(&mut state.routes);
        for (hostname, port) in routes {
            let hostname: Hostname = hostname.parse().unwrap();
            let unchanged = old.get(&hostname).filter(|r| r.upstream.port == *port);
            let route = unchanged.cloned().unwrap_or_else(|| route(*port, revision));
            state.routes.insert(hostname, route);
        }
        self.reconciler.change(state).await.unwrap();
    }

    /// Sends a request as a user would, while the Reconciler runs.
    async fn mutate(&mut self, request: Request) -> Result<Mutated> {
        let handle = self.handle.clone();
        let caller = Caller {
            uid: 1000,
            admin: false,
        };
        let answer = handle.mutate(caller, request);
        tokio::join!(answer, self.run_for(1)).0
    }

    fn stored(&self) -> State {
        let file = self._dir.path().join("state.json");
        serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap()
    }

    fn status(&self) -> Arc<StatusSnapshot> {
        self.handle.status().borrow().clone()
    }

    fn route(&self, hostname: &str) -> RouteStatus {
        self.handle.routes().borrow().routes[&hostname.parse().unwrap()].clone()
    }

    /// The names of the events since the last call, with their subsystem.
    fn events(&mut self) -> Vec<String> {
        let mut names = Vec::new();
        while let Some(Some(delivery)) = self.events.next().now_or_never() {
            let Delivery::Event(event) = delivery else {
                panic!("missed events");
            };
            let json = serde_json::to_value(&event).unwrap();
            let text = |key: &str| json[key].as_str().unwrap_or("daemon").to_owned();
            names.push(format!("{} {}", text("type"), text("subsystem")));
        }
        names
    }
}

fn route(port: u16, revision: u64) -> Route {
    let value: Value = json!({
        "id": "00000000-0000-0000-0000-000000000000",
        "owner_node": "00000000-0000-0000-0000-000000000000",
        "owner": { "uid": 1000, "label": "default" },
        "upstream": { "scheme": "http", "host": "localhost", "port": port },
        "options": {
            "wildcard": false, "insecure_upstream_tls": false,
            "host_header": null, "allow_remote_upstream": false
        },
        "pinned": false, "bindings": [], "revision": revision,
        "created_at": "2026-12-23T15:00:00Z", "updated_at": "2026-12-23T15:00:00Z"
    });
    serde_json::from_value(value).unwrap()
}

#[tokio::test(start_paused = true)]
async fn an_audit_that_finds_the_routes_unserved_stops_reporting_them_as_applied() {
    let mut daemon = Daemon::start().await;
    daemon.set_routes(&[("api.a.test", 3000)]).await;
    daemon.run_for(1000).await;
    assert!(daemon.route("api.a.test").applied);

    // The unit is active, the file is the last good one, and yet Caddy does not serve it.
    daemon.proxy.fail(Some("verify"));
    daemon.reconciler.lanes.audit(Instant::now());
    daemon.run_for(2000).await;

    let route = daemon.route("api.a.test");
    assert!(!route.applied);
    assert_eq!(route.state, RouteState::Failed);

    daemon.proxy.fail(None);
    daemon.run_for(600_000).await;
    assert!(daemon.route("api.a.test").applied);
}

#[tokio::test(start_paused = true)]
async fn a_service_that_refuses_every_reload_keeps_its_live_routes() {
    let mut daemon = Daemon::start().await;
    daemon.set_routes(&[("api.a.test", 3000)]).await;
    daemon.run_for(1000).await;

    // As with a broken Caddyfile of the user: neither the new file nor the old one loads, and
    // Caddy goes on serving what it accepted last.
    daemon.proxy.fail(Some("reload"));
    daemon
        .set_routes(&[("api.a.test", 3000), ("web.a.test", 3001)])
        .await;
    daemon.run_for(2000).await;

    assert!(daemon.route("api.a.test").applied);
    assert_eq!(daemon.route("web.a.test").state, RouteState::Failed);
}

#[tokio::test(start_paused = true)]
async fn a_change_of_the_routes_leaves_dns_alone() {
    let mut daemon = Daemon::start().await;
    let dns_applied = daemon.status().subsystems.dns.applied_revision.unwrap();

    daemon.set_routes(&[("api.a.test", 3000)]).await;
    assert!(!daemon.route("api.a.test").applied);
    daemon.run_for(1000).await;

    assert_eq!((daemon.dns.runs(), daemon.proxy.runs()), (1, 2));
    assert_eq!(
        daemon.events(),
        [
            "apply-started proxy",
            "service-reloaded proxy",
            "applied proxy"
        ]
    );
    let route = daemon.route("api.a.test");
    assert!(route.applied);
    assert_eq!(route.state, RouteState::Pending);
    // DNS has applied its own last change, although the global revision is higher.
    let status = daemon.status();
    assert_eq!(status.subsystems.dns.applied_revision, Some(dns_applied));
    assert!(status.daemon.revision > dns_applied);
    assert_eq!(
        status.subsystems.proxy.unit_state.as_deref(),
        Some("active")
    );
    assert_eq!(status.daemon.state, DaemonState::Ready);
    assert_eq!(status.zones[0].dns, ZoneDnsState::Applied);
    assert_eq!(status.warnings, []);
}

#[tokio::test(start_paused = true)]
async fn a_change_of_the_routes_does_not_skip_the_backoff_of_dns() {
    let mut daemon = Daemon::start().await;
    daemon.dns.fail(Some("validate"));
    "drifted".clone_into(&mut daemon.dns.live.lock().unwrap());
    daemon.reconciler.lanes.audit(Instant::now());
    // Retries come 5 s apart at least, and then further and further apart.
    daemon.run_for(30_000).await;
    let before = daemon.dns.runs();

    for port in 3000..3010 {
        daemon.set_routes(&[("api.a.test", port)]).await;
        daemon.run_for(100).await;
    }
    daemon.run_for(2000).await;
    assert_eq!(daemon.dns.runs(), before);
    assert!(daemon.route("api.a.test").applied);
}

#[tokio::test(start_paused = true)]
async fn the_proxy_is_reloaded_at_most_once_a_second() {
    let mut daemon = Daemon::start().await;
    for port in 3000..3020 {
        daemon.set_routes(&[("api.a.test", port)]).await;
        daemon.run_for(300).await;
    }
    daemon.run_for(2000).await;
    let runs = daemon.proxy.runs.lock().unwrap().clone();
    let gaps: Vec<_> = runs.windows(2).skip(1).map(|w| w[1] - w[0]).collect();
    assert!(gaps.len() >= 4, "{runs:?}");
    assert!(
        gaps.iter().all(|gap| *gap >= MIN_RELOAD_INTERVAL),
        "{runs:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_route_that_is_live_in_an_old_version_is_not_applied() {
    let mut daemon = Daemon::start().await;
    daemon.set_routes(&[("api.a.test", 3000)]).await;
    daemon.run_for(2000).await;
    daemon.events();

    daemon.proxy.fail(Some("apply"));
    daemon
        .set_routes(&[("api.a.test", 4000), ("new.a.test", 5000)])
        .await;
    daemon.run_for(500).await;
    assert!(
        daemon
            .proxy
            .live
            .lock()
            .unwrap()
            .contains("api.a.test 3000")
    );
    for hostname in ["api.a.test", "new.a.test"] {
        let route = daemon.route(hostname);
        assert!(!route.applied, "{hostname}");
        assert_eq!(route.state, RouteState::Failed);
        assert_eq!(route.error.unwrap().message, "apply");
    }
    let revision = daemon.status().daemon.revision;
    let last_run = daemon.handle.routes().borrow().last_run.clone().unwrap();
    assert_eq!(last_run.revision, revision);
    assert!(last_run.error.is_some());
    assert!(daemon.events().contains(&"rolled-back proxy".to_owned()));
    assert_eq!(daemon.status().daemon.state, DaemonState::Degraded);

    // The retry succeeds.
    daemon.proxy.fail(None);
    daemon.run_for(5000).await;
    assert!(daemon.route("api.a.test").applied);
    assert_eq!(daemon.route("api.a.test").error, None);
    assert_eq!(daemon.status().daemon.state, DaemonState::Ready);
}

#[tokio::test(start_paused = true)]
async fn a_route_that_is_left_out_has_its_own_error_and_leaves_the_others() {
    let mut daemon = Daemon::start().await;
    *daemon.proxy.collisions.lock().unwrap() = vec!["b.a.test"];
    daemon
        .set_routes(&[("api.a.test", 3000), ("b.a.test", 3001)])
        .await;
    daemon.run_for(2000).await;
    assert!(daemon.route("api.a.test").applied);
    let route = daemon.route("b.a.test");
    assert!(!route.applied);
    assert_eq!(route.state, RouteState::Failed);
    assert_eq!(route.error.unwrap().message, "collision");
    assert_eq!(daemon.status().daemon.state, DaemonState::Ready);
    let counts = daemon.status().routes;
    assert_eq!((counts.pending, counts.failed), (1, 1));

    daemon.set_routes(&[("api.a.test", 3000)]).await;
    assert_eq!(daemon.handle.routes().borrow().routes.len(), 1);
    let counts = daemon.status().routes;
    assert_eq!((counts.pending, counts.failed), (1, 0));
}

#[tokio::test(start_paused = true)]
async fn a_reload_runs_every_subsystem() {
    let mut daemon = Daemon::start().await;
    let config = daemon.handle.config().borrow().as_ref().clone();
    let (reply, _answer) = oneshot::channel();
    let candidate = Box::new(Ok(config));
    let reload = Input::Reload { candidate, reply };
    daemon.reconciler.handle_input(reload).await;
    daemon.run_for(1000).await;
    assert_eq!((daemon.dns.runs(), daemon.proxy.runs()), (2, 2));
}

#[tokio::test(start_paused = true)]
async fn both_subsystems_that_fail_share_one_warning() {
    let mut daemon = Daemon::start().await;
    daemon.dns.fail(Some("validate"));
    daemon.proxy.fail(Some("validate"));
    "drifted".clone_into(&mut daemon.dns.live.lock().unwrap());
    "drifted".clone_into(&mut daemon.proxy.live.lock().unwrap());
    daemon.reconciler.lanes.audit(Instant::now());
    daemon.run_for(100).await;
    let status = daemon.status();
    let ids: Vec<_> = status.warnings.iter().map(|w| w.id).collect();
    assert_eq!(ids, [WarningId::ApplyFailed]);
    let message = &status.warnings[0].message;
    assert!(
        message.contains("dns: ") && message.contains("; proxy: "),
        "{message}"
    );
}

fn register(hostname: &str, port: u16) -> Request {
    let upstream = Upstream {
        scheme: Scheme::Http,
        host: "localhost".into(),
        port,
        extra: serde_json::Map::new(),
    };
    Request::Register(Registration::new(hostname, upstream))
}

#[tokio::test(start_paused = true)]
async fn a_mutation_is_answered_once_it_is_saved_and_then_applied() {
    let mut daemon = Daemon::start().await;
    let before = daemon.status().daemon.revision;

    let answer = daemon.mutate(register("api.a.test", 3000)).await.unwrap();
    assert!(answer.changed);
    assert_eq!(answer.revision, before + 1);
    let hostname = answer.hostname.clone().unwrap();
    assert_eq!(hostname.as_str(), "api.a.test");
    let route = answer.route.unwrap();
    assert_eq!(route.revision, answer.revision);
    assert_eq!(daemon.stored().routes[&hostname], route);
    assert_eq!(daemon.route("api.a.test").revision, answer.revision);

    daemon.run_for(2000).await;
    assert!(daemon.route("api.a.test").applied);

    let answer = daemon
        .mutate(Request::Unregister("api.a.test".into()))
        .await
        .unwrap();
    assert!(answer.changed);
    assert_eq!(answer.route, None);
    daemon.run_for(2000).await;
    let routes = daemon.handle.routes().borrow().clone();
    assert!(routes.routes.is_empty());
    assert!(routes.last_run.as_ref().unwrap().revision >= answer.revision);
}

#[tokio::test(start_paused = true)]
async fn the_same_request_again_is_not_saved_and_gets_no_revision() {
    let mut daemon = Daemon::start().await;
    let first = daemon.mutate(register("api.a.test", 3000)).await.unwrap();
    daemon.run_for(2000).await;
    let (stored, runs) = (daemon.stored(), daemon.proxy.runs());

    let again = daemon.mutate(register("api.a.test", 3000)).await.unwrap();
    assert!(!again.changed);
    assert_eq!(again.revision, first.revision);
    assert_eq!(again.route, first.route);
    let unknown = Request::Unregister("unknown.a.test".into());
    assert!(!daemon.mutate(unknown).await.unwrap().changed);
    daemon.run_for(2000).await;
    assert_eq!(daemon.stored(), stored);
    assert_eq!(daemon.proxy.runs(), runs);
}

#[tokio::test(start_paused = true)]
async fn a_route_that_cannot_be_saved_is_not_adopted() {
    let mut daemon = Daemon::start().await;
    let (stored, runs) = (daemon.stored(), daemon.proxy.runs());
    daemon.reconciler.store = Arc::new(|_| {
        Err(StateError::Io {
            action: "write",
            path: "/s".into(),
            source: std::io::Error::other("no space"),
        })
    });

    let error = daemon
        .mutate(register("api.a.test", 3000))
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Internal);
    assert!(error.message.contains("no space"), "{error}");
    daemon.run_for(2000).await;
    assert!(daemon.reconciler.state.routes.is_empty());
    assert!(daemon.handle.routes().borrow().routes.is_empty());
    assert_eq!(daemon.stored().routes, stored.routes);
    assert_eq!(daemon.proxy.runs(), runs);
}

#[tokio::test(start_paused = true)]
async fn a_name_that_a_subsystem_sees_in_the_users_configuration_is_refused() {
    let mut daemon = Daemon::start().await;
    *daemon.proxy.user_sites.lock().unwrap() = [("api.a.test", 443)].into_iter().collect();
    let error = daemon
        .mutate(register("api.a.test", 3000))
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::SiteConflict);
    assert!(daemon.stored().routes.is_empty());
}

#[tokio::test(start_paused = true)]
async fn an_unchanged_request_is_acknowledged_only_once_the_state_is_saved() {
    let mut daemon = Daemon::start().await;
    let first = daemon.mutate(register("api.a.test", 3000)).await.unwrap();
    daemon.run_for(2000).await;
    // As after a save that failed.
    daemon.reconciler.unsaved = true;
    let working = daemon.reconciler.store.clone();
    daemon.reconciler.store = Arc::new(|_| {
        Err(StateError::Io {
            action: "write",
            path: "/s".into(),
            source: std::io::Error::other("no space"),
        })
    });
    let error = daemon
        .mutate(register("api.a.test", 3000))
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Internal);

    daemon.reconciler.store = working;
    let again = daemon.mutate(register("api.a.test", 3000)).await.unwrap();
    assert!(!again.changed);
    assert!(again.revision > first.revision);
    assert_eq!(again.route, first.route);
    assert_eq!(daemon.stored().revision, again.revision);
    assert!(!daemon.reconciler.unsaved);
}

fn allocate(hostname: Option<&str>) -> Request {
    Request::AllocatePort {
        hostname: hostname.map(Into::into),
        label: None,
    }
}

#[tokio::test(start_paused = true)]
async fn allocations_at_the_same_time_give_different_ports() {
    let mut daemon = Daemon::start().await;
    let runs = daemon.proxy.runs();
    let handle = daemon.handle.clone();
    let caller = Caller {
        uid: 1000,
        admin: false,
    };
    let answers = futures::future::join_all((0..10).map(|_| handle.mutate(caller, allocate(None))));
    let answers = tokio::join!(answers, daemon.run_for(1)).0;
    let ports: BTreeSet<u16> = answers
        .into_iter()
        .map(|a| a.unwrap().port.unwrap())
        .collect();
    assert_eq!(ports.len(), 10);
    assert_eq!(daemon.stored().port_allocations.len(), 10);
    daemon.run_for(2000).await;
    // No subsystem renders from a reservation.
    assert_eq!(daemon.proxy.runs(), runs);
}

#[tokio::test(start_paused = true)]
async fn the_audit_releases_an_old_reservation_that_nothing_listens_on() {
    let mut daemon = Daemon::start().await;
    let first = daemon.mutate(allocate(None)).await.unwrap().port.unwrap();
    let second = daemon.mutate(allocate(None)).await.unwrap().port.unwrap();
    let young = daemon.mutate(allocate(None)).await.unwrap().port.unwrap();
    let long_ago = serde_json::from_value(json!("2026-01-01T00:00:00Z")).unwrap();
    for port in [first, second] {
        let allocations = &mut daemon.reconciler.state.port_allocations;
        allocations.get_mut(&port).unwrap().created_at = long_ago;
    }
    daemon.network.0.lock().unwrap().insert(second);

    // Before the audit is due, nothing is released.
    daemon.run_for(60_000).await;
    assert_eq!(daemon.stored().port_allocations.len(), 3);
    daemon.run_for(3_600_000).await;
    let kept: Vec<u16> = daemon.stored().port_allocations.into_keys().collect();
    assert_eq!(kept, [second, young]);
}
