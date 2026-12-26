//! Applying the drop-in to a real dnsmasq, and rolling back. Needs no privileges.

use std::collections::BTreeMap;
use std::fs;
use std::net::{Ipv4Addr, UdpSocket};
use std::os::unix::fs::PermissionsExt;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use dns_manager_core::config::{self, DnsConfig, Upstreams};
use dns_manager_core::dns::DropInFiles;
use dns_manager_core::dns::apply::DnsManager;
use dns_manager_core::dns::validate::SyntaxCheck;
use dns_manager_core::dns::verify::Verifier;
use dns_manager_core::domain::zone::TlsMode;
use dns_manager_core::error::{ErrorCode, Result};
use dns_manager_core::events::{Delivery, Event, EventBus, EventStream};
use dns_manager_core::net::NetworkSnapshot;
use dns_manager_core::paths::Paths;
use dns_manager_core::reconcile::pipeline::{
    self, Applied, DesiredState, Failure, Rollback, Subsystem,
};
use dns_manager_core::reconcile::{NetworkSource, Reconciler, Setup};
use dns_manager_core::service::testing::timed_out;
use dns_manager_core::service::traits::{UnitAction, UnitController, UnitState, UnitStateChange};
use dns_manager_core::service::units;
use dns_manager_core::state::StateStore;
use futures::stream::BoxStream;

const OLD: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const NEW: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
/// Enough for a loaded machine. Only a test without any answer waits this long.
const TIMEOUT: Duration = Duration::from_secs(20);

/// Runs dnsmasq as a child process in place of systemd. A restart returns before dnsmasq has
/// opened its sockets.
struct Service {
    paths: Paths,
    port: u16,
    process: Mutex<Option<Child>>,
    restarts: Mutex<usize>,
    /// The restart, counted from 1, that systemd refuses, leaving the process as it is.
    refused: Mutex<Option<usize>>,
}

impl Service {
    fn stop(&self) {
        if let Some(mut process) = self.process.lock().unwrap().take() {
            process.kill().unwrap();
            process.wait().unwrap();
        }
    }

    fn restarts(&self) -> usize {
        *self.restarts.lock().unwrap()
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        self.stop();
    }
}

#[async_trait]
impl UnitController for Service {
    async fn unit_state(&self, unit: &str) -> Result<UnitState> {
        assert_eq!(unit, units::DNSMASQ);
        let mut process = self.process.lock().unwrap();
        let running = process
            .as_mut()
            .is_some_and(|process| process.try_wait().unwrap().is_none());
        Ok(UnitState {
            load: "loaded".into(),
            active: if running { "active" } else { "inactive" }.into(),
            enabled: true,
        })
    }

    async fn restart(&self, unit: &str) -> Result<()> {
        assert_eq!(unit, units::DNSMASQ);
        *self.restarts.lock().unwrap() += 1;
        if *self.refused.lock().unwrap() == Some(self.restarts()) {
            return Err(timed_out(UnitAction::Restart, unit));
        }
        self.stop();
        let main = self.paths.host("/etc/dnsmasq.conf");
        let process = Command::new("dnsmasq")
            .arg("--keep-in-foreground")
            .arg(format!("--conf-file={}", main.display()))
            .arg(format!("--port={}", self.port))
            // An empty user means no change of user; the temporary directory is private to ours.
            .args(["--listen-address=127.0.0.1", "--user=", "--pid-file="])
            .args(["--no-hosts", "--log-facility=/dev/null"])
            .stderr(Stdio::null())
            .spawn()
            .expect("the dnsmasq binary is needed for this test");
        *self.process.lock().unwrap() = Some(process);
        Ok(())
    }

    async fn start(&self, _: &str) -> Result<()> {
        unreachable!("polkit denies this to the daemon")
    }
    async fn reload(&self, _: &str) -> Result<()> {
        unreachable!("dnsmasq does not read address lines again on a reload")
    }
    async fn reload_or_restart(&self, _: &str) -> Result<()> {
        unreachable!()
    }
    async fn stop(&self, _: &str) -> Result<()> {
        unreachable!()
    }
    async fn enable(&self, _: &str) -> Result<()> {
        unreachable!()
    }
    async fn disable(&self, _: &str) -> Result<()> {
        unreachable!()
    }
    async fn watch(&self) -> Result<BoxStream<'static, UnitStateChange>> {
        unreachable!()
    }
}

struct Host {
    _root: tempfile::TempDir,
    paths: Paths,
    files: DropInFiles,
    service: Arc<Service>,
}

impl Host {
    /// A host after bootstrap, but without a drop-in and with dnsmasq stopped.
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::with_root(root.path());
        fs::create_dir_all(&paths.dnsmasq_dir).unwrap();
        let port = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .and_then(|socket| socket.local_addr())
            .unwrap()
            .port();
        let host = Self {
            _root: root,
            files: DropInFiles::new(&paths),
            service: Arc::new(Service {
                paths: paths.clone(),
                port,
                process: Mutex::default(),
                restarts: Mutex::default(),
                refused: Mutex::default(),
            }),
            paths,
        };
        host.write_main("");
        // The daemon looks for the real path, which the line for the temporary directory is not.
        fs::create_dir(host.paths.host("/etc/default")).unwrap();
        let defaults = "CONFIG_DIR=/etc/dnsmasq.d/dns-manager,*.conf\n";
        fs::write(host.paths.host("/etc/default/dnsmasq"), defaults).unwrap();
        host
    }

    /// Writes `/etc/dnsmasq.conf` with `extra` lines of the administrator.
    fn write_main(&self, extra: &str) {
        let include = format!("conf-dir={},*.conf\n", self.paths.dnsmasq_dir.display());
        fs::write(self.paths.host("/etc/dnsmasq.conf"), include + extra).unwrap();
    }

    fn verifier(&self) -> Verifier {
        Verifier::with_server((Ipv4Addr::LOCALHOST, self.service.port).into(), TIMEOUT)
    }

    fn manager(&self, syntax: SyntaxCheck) -> DnsManager {
        DnsManager::new(
            self.paths.clone(),
            self.service.clone(),
            syntax,
            self.verifier(),
        )
    }

    /// Runs the pipeline as a daemon that has just started.
    async fn apply(&self, desired: &DesiredState) -> std::result::Result<Applied, Failure> {
        pipeline::run(&self.manager(SyntaxCheck::new(TIMEOUT)), desired).await
    }

    fn live(&self) -> String {
        fs::read_to_string(self.files.live()).unwrap()
    }

    /// Asserts that dnsmasq really serves `address` for `a.test`.
    async fn assert_serves(&self, address: Ipv4Addr) {
        let drop_in = format!("local-ttl=30\naddress=/a.test/{address}\n");
        self.verifier().verify(&drop_in).await.unwrap();
    }
}

fn desired(zones: &[&str], address: Ipv4Addr) -> DesiredState {
    DesiredState {
        advertised_address: address,
        zones: zones
            .iter()
            .map(|zone| (zone.parse().unwrap(), TlsMode::Internal))
            .collect(),
        dns: DnsConfig {
            // Nothing to forward to: an answer can only come from the drop-in.
            upstreams: Upstreams::Servers(Vec::new()),
            record_ttl: 30,
        },
        routes: BTreeMap::new(),
    }
}

#[tokio::test]
async fn a_change_is_applied_once_and_verified() {
    let host = Host::new();
    let state = desired(&["a.test", "b.test"], OLD);
    let first = host.apply(&state).await.unwrap();
    assert!(first.changed);
    host.assert_serves(OLD).await;

    let second = host.apply(&state).await.unwrap();
    assert!(!second.changed);
    assert_eq!(second.artifact_hash, first.artifact_hash);
    assert_eq!(host.service.restarts(), 1);

    assert!(
        host.apply(&desired(&["a.test"], NEW))
            .await
            .unwrap()
            .changed
    );
    host.assert_serves(NEW).await;
    assert_eq!(host.service.restarts(), 2);
}

#[tokio::test]
async fn without_zones_dnsmasq_only_has_to_answer() {
    let host = Host::new();
    assert!(host.apply(&desired(&[], OLD)).await.unwrap().changed);
    assert!(!host.apply(&desired(&[], OLD)).await.unwrap().changed);
}

#[tokio::test]
async fn drift_is_repaired() {
    let host = Host::new();
    let state = desired(&["a.test"], OLD);
    host.apply(&state).await.unwrap();
    let rendered = host.live();

    fs::write(host.files.live(), "address=/a.test/203.0.113.9\n").unwrap();
    assert!(host.apply(&state).await.unwrap().changed);
    assert_eq!(host.live(), rendered);

    host.service.stop();
    assert!(host.apply(&state).await.unwrap().changed);

    fs::remove_file(host.files.live()).unwrap();
    assert!(host.apply(&state).await.unwrap().changed);
    host.assert_serves(OLD).await;
    assert_eq!(host.service.restarts(), 4);
}

/// The new file is live and the unit is active, but dnsmasq still runs with the old one. Its answers
/// do not give that away, because a lower TTL is within the limit.
#[tokio::test]
async fn an_apply_that_was_cut_off_before_the_restart_is_finished() {
    let host = Host::new();
    let mut state = desired(&["a.test"], OLD);
    host.apply(&state).await.unwrap();
    let new = host.live().replace("local-ttl=30", "local-ttl=60");
    fs::write(host.files.live(), new).unwrap();

    state.dns.record_ttl = 60;
    assert!(host.apply(&state).await.unwrap().changed);
    assert_eq!(host.service.restarts(), 2);
    assert!(!host.apply(&state).await.unwrap().changed);
}

#[tokio::test]
async fn a_rejected_staged_file_never_becomes_live() {
    let host = Host::new();
    host.apply(&desired(&["a.test"], OLD)).await.unwrap();
    let before = host.live();

    let manager = host.manager(SyntaxCheck::with_program("false", TIMEOUT));
    let failure = pipeline::run(&manager, &desired(&["a.test"], NEW))
        .await
        .unwrap_err();
    assert_eq!(failure.rollback, Rollback::NotNeeded);
    assert!(failure.error.message.contains(".staging"), "{failure}");
    assert_eq!(host.live(), before);
    assert_eq!(host.service.restarts(), 1);
}

#[tokio::test]
async fn without_the_include_nothing_is_touched() {
    let host = Host::new();
    fs::write(host.files.live(), "# from bootstrap\n").unwrap();
    fs::write(host.paths.host("/etc/default/dnsmasq"), "").unwrap();
    for _ in 0..3 {
        let failure = host.apply(&desired(&["a.test"], OLD)).await.unwrap_err();
        assert_eq!(failure.rollback, Rollback::NotNeeded);
        assert!(failure.error.message.contains("does not include"));
        let hint = failure.error.hint.unwrap();
        assert!(hint.contains("sudo dns-manager bootstrap"), "{hint}");
    }
    assert_eq!(host.live(), "# from bootstrap\n");
    assert_eq!(host.service.restarts(), 0);

    // The include may be in a file that cannot be read, so this is left to dnsmasq.
    fs::write(host.paths.host("/etc/not-a-directory"), "").unwrap();
    host.write_main("conf-dir=/etc/not-a-directory\n");
    let failure = host.apply(&desired(&["a.test"], OLD)).await.unwrap_err();
    assert!(
        failure.error.message.contains("dnsmasq rejects"),
        "{failure}"
    );
}

#[tokio::test]
async fn a_rejected_main_configuration_restores_the_file_without_a_restart() {
    let host = Host::new();
    host.apply(&desired(&["a.test"], OLD)).await.unwrap();
    let before = host.live();

    host.write_main("no-such-option\n");
    let failure = host.apply(&desired(&["a.test"], NEW)).await.unwrap_err();
    assert_eq!(failure.rollback, Rollback::Done);
    assert_eq!(failure.error.code, ErrorCode::ApplyFailed);
    assert!(failure.error.message.contains("bad option"), "{failure}");
    assert_eq!(host.live(), before);
    assert_eq!(host.service.restarts(), 1);
    host.assert_serves(OLD).await;
}

/// The administrator's own setting gives `b.test` a second address, which only an answer shows.
#[tokio::test]
async fn a_failed_verification_restores_the_previous_file_and_service() {
    let host = Host::new();
    host.apply(&desired(&["a.test"], OLD)).await.unwrap();
    let before = host.live();

    host.write_main("address=/b.test/203.0.113.9\n");
    let failure = host
        .apply(&desired(&["a.test", "b.test"], NEW))
        .await
        .unwrap_err();
    // This includes that dnsmasq was seen to give the old address again.
    assert_eq!(failure.rollback, Rollback::Done);
    assert!(failure.error.message.contains("zone b.test"), "{failure}");
    assert!(failure.error.message.contains("203.0.113.9"), "{failure}");
    assert_eq!(host.live(), before);
    assert_eq!(host.service.restarts(), 3);
    host.assert_serves(OLD).await;
}

#[tokio::test]
async fn a_failed_rollback_reports_both_errors() {
    let host = Host::new();
    host.apply(&desired(&["a.test"], OLD)).await.unwrap();

    host.write_main("address=/a.test/203.0.113.9\naddress=/b.test/203.0.113.9\n");
    let failure = host.apply(&desired(&["b.test"], NEW)).await.unwrap_err();
    assert!(failure.error.message.contains("zone b.test"), "{failure}");
    let Rollback::Failed(error) = failure.rollback else {
        panic!("{:?}", failure.rollback);
    };
    assert!(error.message.contains("zone a.test"), "{error}");
}

#[tokio::test]
async fn the_first_apply_goes_back_to_the_file_from_bootstrap_or_to_an_empty_one() {
    for seed in [Some("# Generated by dns-manager. Do not edit.\n"), None] {
        let host = Host::new();
        if let Some(seed) = seed {
            fs::write(host.files.live(), seed).unwrap();
        }
        host.write_main("address=/a.test/203.0.113.9\n");
        let failure = host.apply(&desired(&["a.test"], NEW)).await.unwrap_err();
        assert_eq!(failure.rollback, Rollback::Done, "{failure}");
        assert_eq!(host.live(), seed.unwrap_or_default());
    }
}

/// Going back to the last known good state looks like no change, but dnsmasq still runs with the
/// file that failed. Its answers for `a.test` are right, so only the marker tells.
#[tokio::test]
async fn a_failed_rollback_is_finished_when_the_change_is_taken_back() {
    let host = Host::new();
    let good = desired(&["a.test"], OLD);
    host.apply(&good).await.unwrap();

    host.write_main("address=/c.test/203.0.113.9\n");
    *host.service.refused.lock().unwrap() = Some(3);
    let failure = host
        .apply(&desired(&["a.test", "b.test", "c.test"], OLD))
        .await
        .unwrap_err();
    assert!(matches!(failure.rollback, Rollback::Failed(_)));
    let removed = format!("local-ttl=30\naddress=/b.test/{OLD}\n");
    host.verifier().verify(&removed).await.unwrap();

    assert!(host.apply(&good).await.unwrap().changed);
    let error = host.verifier().verify(&removed).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::ApplyFailed, "{error}");
    assert!(!host.apply(&good).await.unwrap().changed);
}

/// The daemon stopped between the restart and the commit, so dnsmasq runs with the new file.
#[tokio::test]
async fn a_rollback_after_a_crash_does_not_claim_what_dnsmasq_does_not_serve() {
    let host = Host::new();
    host.apply(&desired(&["a.test"], OLD)).await.unwrap();
    let new = host.live().replace(&OLD.to_string(), &NEW.to_string());
    fs::write(host.files.live(), new).unwrap();
    host.service.restart(units::DNSMASQ).await.unwrap();
    host.assert_serves(NEW).await;

    // dnsmasq could not start with this, so it is left running.
    host.write_main("no-such-option\n");
    let failure = host.apply(&desired(&["a.test"], NEW)).await.unwrap_err();
    assert!(matches!(failure.rollback, Rollback::Failed(_)));
    host.assert_serves(NEW).await;

    host.write_main("");
    assert!(
        host.apply(&desired(&["a.test"], OLD))
            .await
            .unwrap()
            .changed
    );
    host.assert_serves(OLD).await;
}

#[tokio::test]
async fn a_failure_before_or_during_the_swap_keeps_the_live_file() {
    let seed = "# seed\n";
    let host = Host::new();
    fs::write(host.files.live(), seed).unwrap();
    // The live file cannot be kept, because a directory is in the way.
    fs::create_dir_all(host.files.previous()).unwrap();
    let failure = host.apply(&desired(&["a.test"], NEW)).await.unwrap_err();
    assert_eq!(failure.rollback, Rollback::NotNeeded);
    assert_eq!(host.live(), seed);

    let host = Host::new();
    fs::write(host.files.live(), seed).unwrap();
    // The check of the staged file takes away what the swap and the rollback need.
    let script = host.paths.host("/check.sh");
    let dir = host.paths.dnsmasq_dir.display();
    let text = format!("#!/bin/sh\ncd '{dir}' && mv .staging gone && mv .prev gone\n");
    fs::write(&script, text).unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let manager = host.manager(SyntaxCheck::with_program(&script, TIMEOUT));
    let failure = pipeline::run(&manager, &desired(&["a.test"], NEW))
        .await
        .unwrap_err();
    assert!(matches!(failure.rollback, Rollback::Failed(_)), "{failure}");
    assert_eq!(host.live(), seed);
    assert_eq!(host.service.restarts(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn there_is_a_complete_live_file_at_every_moment() {
    let host = Host::new();
    host.apply(&desired(&["a.test"], OLD)).await.unwrap();
    let done = Arc::new(AtomicBool::new(false));
    let watcher = std::thread::spawn({
        let (live, done) = (host.files.live(), done.clone());
        move || {
            while !done.load(Ordering::Relaxed) {
                let contents = fs::read_to_string(&live).expect("the live file is missing");
                assert!(contents.contains("address=/a.test/"), "{contents}");
            }
        }
    });
    host.apply(&desired(&["a.test"], NEW)).await.unwrap();
    host.write_main("no-such-option\n");
    host.apply(&desired(&["a.test"], OLD)).await.unwrap_err();
    done.store(true, Ordering::Relaxed);
    watcher.join().unwrap();
}

/// The configured address is used, so there is no need for facts.
struct NoNetwork;

#[async_trait]
impl NetworkSource for NoNetwork {
    async fn capture(&self) -> Result<NetworkSnapshot> {
        Ok(NetworkSnapshot::default())
    }

    async fn listening_ports(&self) -> Result<std::collections::BTreeSet<u16>> {
        Ok(std::collections::BTreeSet::new())
    }
}

async fn wait_for(events: &mut EventStream, wanted: impl Fn(&Event) -> bool) {
    let found = async {
        while let Some(delivery) = events.next().await {
            match delivery {
                Delivery::Event(event) if wanted(&event) => return,
                Delivery::Event(Event::ApplyFailed { error, .. }) => panic!("{error}"),
                _ => {}
            }
        }
        panic!("the reconciler stopped");
    };
    tokio::time::timeout(TIMEOUT, found).await.unwrap();
}

#[tokio::test]
async fn the_reconciler_keeps_dnsmasq_at_the_desired_state() {
    let host = Host::new();
    let config = |address| {
        let text = format!(
            "network.advertised_address = \"{address}\"
             lifecycle.audit_interval = \"300ms\"
             [[zones]]
             name = \"a.test\""
        );
        config::parse(&text).map(|mut config| {
            config.network.min_apply_interval = Duration::from_millis(100);
            config
        })
    };
    fs::create_dir_all(&host.paths.state_dir).unwrap();
    let store = StateStore::new(&host.paths.state_dir);
    let bus = EventBus::default();
    let mut events = bus.subscribe();
    let reconciler = Reconciler::new(Setup {
        version: "0".into(),
        config: config(OLD).unwrap(),
        loaded: store.load("host").unwrap(),
        store,
        subsystems: vec![Arc::new(host.manager(SyntaxCheck::new(TIMEOUT)))],
        units: host.service.clone(),
        network: Arc::new(NoNetwork),
        events: bus,
    });
    let handle = reconciler.handle();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(reconciler.run(async {
        let _ = stopped.await;
    }));

    wait_for(&mut events, |e| matches!(e, Event::Applied { .. })).await;
    host.assert_serves(OLD).await;

    assert_eq!(
        handle
            .reload(config(NEW).map_err(Into::into))
            .await
            .unwrap(),
        2
    );
    let applied = |event: &Event| matches!(event, Event::Applied { revision: 2, .. });
    wait_for(&mut events, applied).await;
    host.assert_serves(NEW).await;

    fs::write(host.files.live(), "address=/a.test/203.0.113.9\n").unwrap();
    wait_for(&mut events, applied).await;
    assert!(host.live().contains(&format!("address=/a.test/{NEW}")));
    host.assert_serves(NEW).await;

    stop.send(()).unwrap();
    task.await.unwrap();
}

#[test]
fn only_the_address_the_zones_and_the_dns_settings_are_input_of_dns() {
    let host = Host::new();
    let manager = host.manager(SyntaxCheck::new(TIMEOUT));
    let before = desired(&["a.test"], OLD);
    let route = serde_json::from_value(serde_json::json!({
        "id": "00000000-0000-0000-0000-000000000000",
        "owner_node": "00000000-0000-0000-0000-000000000000",
        "owner": { "uid": 1000, "label": "default" },
        "upstream": { "scheme": "http", "host": "localhost", "port": 3000 },
        "options": {
            "wildcard": false, "insecure_upstream_tls": false,
            "host_header": null, "allow_remote_upstream": false
        },
        "pinned": false, "bindings": [], "revision": 1,
        "created_at": "2026-12-23T15:00:00Z", "updated_at": "2026-12-23T15:00:00Z"
    }))
    .unwrap();
    let mut with_route = before.clone();
    with_route.routes.insert("x.a.test".parse().unwrap(), route);
    assert!(!manager.input_changed(&before, &with_route));

    let moved = desired(&["a.test"], Ipv4Addr::new(10, 0, 0, 9));
    assert!(manager.input_changed(&before, &moved));
    assert!(manager.input_changed(&before, &desired(&["b.test"], OLD)));
    let mut other_ttl = before.clone();
    other_ttl.dns.record_ttl = 60;
    assert!(manager.input_changed(&before, &other_ttl));
}
