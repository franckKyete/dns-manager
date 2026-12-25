//! The proxy subsystem: applying the Caddy file, proving it, and rolling back. A stand-in takes
//! the place of Caddy and systemd, so this needs neither.

use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use dns_manager_core::config::{self, DnsConfig};
use dns_manager_core::diagnostics::status::{ApplyResult, DaemonState, StatusSnapshot};
use dns_manager_core::domain::hostname::Hostname;
use dns_manager_core::domain::route::Route;
use dns_manager_core::domain::zone::TlsMode;
use dns_manager_core::error::{ErrorCode, Result};
use dns_manager_core::events::EventBus;
use dns_manager_core::managed_file::DropInFiles;
use dns_manager_core::net::NetworkSnapshot;
use dns_manager_core::paths::Paths;
use dns_manager_core::proxy::adapt::{Adapt, AdaptError, IMPORT_LINE};
use dns_manager_core::proxy::apply::ProxyManager;
use dns_manager_core::proxy::proof::Proof;
use dns_manager_core::proxy::render::proof_version;
use dns_manager_core::reconcile::pipeline::{
    self, Applied, DesiredState, Failure, Rollback, Subsystem,
};
use dns_manager_core::reconcile::{NetworkSource, Reconciler, Setup};
use dns_manager_core::service::testing::{FakeUnits, job_failed};
use dns_manager_core::service::traits::{UnitAction, UnitController, UnitState, UnitStateChange};
use dns_manager_core::service::units;
use dns_manager_core::state::StateStore;
use futures::stream::BoxStream;
use serde_json::json;

const RELOAD: (UnitAction, &str) = (UnitAction::ReloadOrRestart, units::CADDY);

/// What the stand-in for Caddy serves, and how it can be broken.
#[derive(Default)]
struct Server {
    /// The file that the last successful reload loaded.
    loaded: String,
    /// Reloads succeed, but the server goes on serving what it did.
    deaf: bool,
}

/// [`FakeUnits`], with a reload that loads the live Caddy file into the [`Server`].
struct Caddy {
    units: FakeUnits,
    files: DropInFiles,
    server: Arc<Mutex<Server>>,
    /// Makes the next successful reload take the staging directory away, so that nothing can be
    /// saved afterwards.
    sabotage: Mutex<Option<std::path::PathBuf>>,
}

impl Caddy {
    fn reloads(&self) -> usize {
        self.units.actions().len()
    }
}

#[async_trait]
impl UnitController for Caddy {
    async fn unit_state(&self, unit: &str) -> Result<UnitState> {
        self.units.unit_state(unit).await
    }

    async fn reload_or_restart(&self, unit: &str) -> Result<()> {
        self.units.reload_or_restart(unit).await?;
        let mut server = self.server.lock().unwrap();
        if !server.deaf {
            server.loaded = fs::read_to_string(self.files.live()).unwrap_or_default();
        }
        if let Some(staging) = self.sabotage.lock().unwrap().take() {
            fs::remove_dir_all(staging).unwrap();
        }
        Ok(())
    }

    async fn reload(&self, _: &str) -> Result<()> {
        unreachable!("a stopped Caddy has to be started too")
    }
    async fn restart(&self, _: &str) -> Result<()> {
        unreachable!("a running Caddy is never restarted")
    }
    async fn start(&self, _: &str) -> Result<()> {
        unreachable!("polkit denies this to the daemon")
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
        self.units.watch().await
    }
}

/// Serves the proof page of the loaded file, until the test process ends.
fn proof_server(server: Arc<Mutex<Server>>) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut request = Vec::new();
            let mut buffer = [0; 1024];
            while !request.windows(4).any(|end| end == b"\r\n\r\n") {
                match stream.read(&mut buffer) {
                    Ok(0) | Err(_) => break,
                    Ok(read) => request.extend_from_slice(&buffer[..read]),
                }
            }
            let request = String::from_utf8_lossy(&request).to_ascii_lowercase();
            assert!(request.contains("host: dns-manager.invalid"), "{request}");
            let loaded = server.lock().unwrap().loaded.clone();
            let body = proof_version(&loaded).unwrap_or_default();
            // The client may be gone.
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    address
}

/// Accepts the baseline, and the candidate unless `rejects` or `missing`.
#[derive(Default)]
struct FakeAdapt {
    /// Fails every check, as if `caddy` were not there.
    missing: Mutex<bool>,
    /// Rejects every file, the baseline included.
    rejects: Mutex<bool>,
    /// What an accepted file adapts to.
    adapted: Mutex<Option<&'static str>>,
}

#[async_trait]
impl Adapt for FakeAdapt {
    async fn adapt(&self, _: &Path) -> std::result::Result<Vec<u8>, AdaptError> {
        if *self.missing.lock().unwrap() {
            return Err(AdaptError::Failed(
                dns_manager_core::error::DaemonError::new(
                    ErrorCode::ApplyFailed,
                    "cannot run `caddy`",
                ),
            ));
        }
        if *self.rejects.lock().unwrap() {
            return Err(AdaptError::Rejected("exit status: 1".into()));
        }
        Ok(self.adapted.lock().unwrap().unwrap_or("{}").into())
    }
}

fn name(name: &str) -> Hostname {
    name.parse().unwrap()
}

fn route(port: u16) -> Route {
    serde_json::from_value(json!({
        "id": "00000000-0000-0000-0000-000000000000",
        "owner_node": "00000000-0000-0000-0000-000000000000",
        "owner": { "uid": 1000, "label": "default" },
        "upstream": { "scheme": "http", "host": "localhost", "port": port },
        "options": {
            "wildcard": false, "insecure_upstream_tls": false,
            "host_header": null, "allow_remote_upstream": false
        },
        "pinned": false, "bindings": [], "revision": 1,
        "created_at": "2026-12-23T15:00:00Z", "updated_at": "2026-12-23T15:00:00Z"
    }))
    .unwrap()
}

/// One Route to `port`, or none for `None`.
fn desired(port: Option<u16>) -> DesiredState {
    DesiredState {
        advertised_address: Ipv4Addr::new(192, 168, 1, 20),
        zones: [(name("myapp.test"), TlsMode::Internal)].into(),
        dns: DnsConfig::default(),
        routes: port
            .map(|port| (name("api.myapp.test"), route(port)))
            .into_iter()
            .collect(),
    }
}

struct Host {
    _root: tempfile::TempDir,
    paths: Paths,
    files: DropInFiles,
    caddy: Arc<Caddy>,
    adapt: Arc<FakeAdapt>,
    server: Arc<Mutex<Server>>,
    proxy: Arc<ProxyManager>,
}

impl Host {
    /// A host after bootstrap, with Caddy running and no Caddy file yet.
    fn new() -> Self {
        Self::with_units(FakeUnits::running(&[units::CADDY]))
    }

    fn with_units(units: FakeUnits) -> Self {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::with_root(root.path());
        fs::create_dir_all(&paths.caddy_dir).unwrap();
        fs::create_dir_all(&paths.state_dir).unwrap();
        fs::write(paths.host("/etc/caddy/Caddyfile"), IMPORT_LINE).unwrap();
        let server = Arc::new(Mutex::new(Server::default()));
        let caddy = Arc::new(Caddy {
            units,
            files: DropInFiles::caddy(&paths),
            server: server.clone(),
            sabotage: Mutex::default(),
        });
        let adapt = Arc::new(FakeAdapt::default());
        let proof = Proof::with_server(proof_server(server.clone()), Duration::from_millis(500));
        let proxy = Arc::new(ProxyManager::new(
            paths.clone(),
            caddy.clone(),
            adapt.clone(),
            proof,
        ));
        Self {
            _root: root,
            files: DropInFiles::caddy(&paths),
            paths,
            caddy,
            adapt,
            server,
            proxy,
        }
    }

    async fn run(&self, port: Option<u16>) -> std::result::Result<Applied, Failure> {
        pipeline::run(&*self.proxy, &desired(port)).await
    }

    fn live(&self) -> String {
        fs::read_to_string(self.files.live()).unwrap_or_default()
    }

    fn served(&self) -> String {
        self.server.lock().unwrap().loaded.clone()
    }

    fn fail_reloads(&self, count: usize) {
        for _ in 0..count {
            let error = job_failed(RELOAD.0, RELOAD.1);
            self.caddy.units.fail_next(RELOAD.0, RELOAD.1, error);
        }
    }
}

#[tokio::test]
async fn a_change_is_reloaded_and_proven() {
    let host = Host::new();
    let applied = host.run(Some(3000)).await.unwrap();
    assert!(applied.changed);
    assert_eq!(host.served(), host.live());
    assert!(host.live().contains("localhost:3000"));
    assert!(host.proxy.is_proven().await.unwrap());

    // The audit of an unchanged file only asks for the proof page.
    assert!(!host.run(Some(3000)).await.unwrap().changed);
    assert_eq!(host.caddy.reloads(), 1);
}

#[tokio::test]
async fn a_stopped_caddy_is_started_by_the_next_run() {
    let host = Host::new();
    host.run(Some(3000)).await.unwrap();
    host.caddy.units.stop(units::CADDY).await.unwrap();

    assert!(host.run(Some(3000)).await.unwrap().changed);
    let state = host.caddy.units.unit_state(units::CADDY).await.unwrap();
    assert!(state.is_active());
}

#[tokio::test]
async fn a_failed_reload_goes_back_to_the_previous_file() {
    let host = Host::new();
    host.run(Some(3000)).await.unwrap();
    let good = host.live();
    host.fail_reloads(1);

    let failure = host.run(Some(3001)).await.unwrap_err();
    assert_eq!(failure.rollback, Rollback::Done);
    assert!(!failure.unserved);
    assert_eq!((host.live(), host.served()), (good.clone(), good));
}

#[tokio::test]
async fn the_first_file_is_rolled_back_to_an_empty_one() {
    let host = Host::new();
    host.fail_reloads(1);
    let failure = host.run(Some(3000)).await.unwrap_err();
    assert_eq!(failure.rollback, Rollback::Done);
    assert_eq!((host.live(), host.served()), (String::new(), String::new()));
    // The failed one, and the one with the empty file, which needs no proof page.
    assert_eq!(host.caddy.reloads(), 2);
}

#[tokio::test]
async fn after_two_failed_reloads_caddy_is_left_alone() {
    let host = Host::new();
    host.run(Some(3000)).await.unwrap();
    let good = host.live();
    host.fail_reloads(2);

    let failure = host.run(Some(3001)).await.unwrap_err();
    assert!(matches!(failure.rollback, Rollback::Failed(_)));
    assert!(!failure.unserved);
    // One for the first run, and the two that failed. Nothing restarted Caddy, which the stand-in
    // would refuse, and it serves what it did.
    assert_eq!(host.caddy.reloads(), 3);
    assert_eq!((host.live(), host.served()), (good.clone(), good));
}

#[tokio::test]
async fn a_file_that_is_not_served_is_rolled_back() {
    let host = Host::new();
    host.run(Some(3000)).await.unwrap();
    let good = host.live();
    host.server.lock().unwrap().deaf = true;

    let failure = host.run(Some(3001)).await.unwrap_err();
    assert_eq!(failure.error.code, ErrorCode::ApplyFailed);
    assert!(failure.error.message.contains("proof page"), "{failure}");
    assert_eq!(failure.rollback, Rollback::Done);
    assert_eq!(host.live(), good);
}

#[tokio::test]
async fn a_caddy_that_no_longer_serves_the_last_good_file_is_reported() {
    let host = Host::new();
    host.run(Some(3000)).await.unwrap();
    *host.server.lock().unwrap() = Server {
        loaded: String::new(),
        deaf: true,
    };

    let failure = host.run(Some(3000)).await.unwrap_err();
    assert!(matches!(failure.rollback, Rollback::Failed(_)));
    assert!(failure.unserved);
}

#[tokio::test]
async fn an_unreachable_proof_page_names_the_global_options() {
    // Nothing listens where the socket was.
    let address = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .and_then(|listener| listener.local_addr())
        .unwrap();
    let proof = Proof::with_server(address, Duration::from_millis(200));
    let error = proof.check("abc").await.unwrap_err();
    assert_eq!(error.code, ErrorCode::ApplyFailed);
    for text in ["http_port", "default_bind"] {
        assert!(error.message.contains(text), "{error}");
    }

    // A server that accepts, and then says nothing.
    let silent = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let proof = Proof::with_server(silent.local_addr().unwrap(), Duration::from_millis(200));
    let error = proof.check("abc").await.unwrap_err();
    assert_eq!(error.code, ErrorCode::Timeout);
    assert!(error.message.contains("default_bind"), "{error}");
}

#[tokio::test]
async fn a_failure_of_the_check_touches_nothing() {
    let host = Host::new();
    *host.adapt.missing.lock().unwrap() = true;
    let failure = host.run(Some(3000)).await.unwrap_err();
    assert_eq!(failure.rollback, Rollback::NotNeeded);

    // A query of systemd that fails.
    *host.adapt.missing.lock().unwrap() = false;
    let error = job_failed(RELOAD.0, RELOAD.1);
    host.caddy.units.fail_next_query(units::CADDY, error);
    let failure = host.run(Some(3000)).await.unwrap_err();
    assert_eq!(failure.rollback, Rollback::NotNeeded);

    // Staging that cannot happen.
    fs::write(host.paths.caddy_dir.join(".staging"), "").unwrap();
    let failure = host.run(Some(3000)).await.unwrap_err();
    assert_eq!(failure.rollback, Rollback::NotNeeded);
    assert_eq!((host.live().as_str(), host.caddy.reloads()), ("", 0));
}

#[tokio::test]
async fn a_live_file_that_cannot_be_read_touches_nothing() {
    let host = Host::new();
    fs::create_dir(host.files.live()).unwrap();
    let failure = host.run(Some(3000)).await.unwrap_err();
    assert_eq!(failure.rollback, Rollback::NotNeeded);
    assert_eq!(host.caddy.reloads(), 0);
}

#[tokio::test]
async fn a_failed_swap_leaves_the_live_file() {
    let host = Host::new();
    host.run(Some(3000)).await.unwrap();
    let good = host.live();
    // The marker cannot be made where a directory is.
    fs::create_dir(host.paths.caddy_dir.join(".unproven")).unwrap();

    let failure = host.run(Some(3001)).await.unwrap_err();
    assert!(failure.error.message.contains("replace"), "{failure}");
    // Nor can it be removed, so the rollback cannot say that all is well.
    assert!(matches!(failure.rollback, Rollback::Failed(_)));
    assert_eq!(host.live(), good);
}

#[tokio::test]
async fn a_file_that_cannot_be_saved_as_good_is_not_kept_as_applied() {
    let host = Host::new();
    host.run(Some(3000)).await.unwrap();
    *host.caddy.sabotage.lock().unwrap() = Some(host.paths.caddy_dir.join(".staging"));

    let failure = host.run(Some(3001)).await.unwrap_err();
    assert!(failure.error.message.contains("replace"), "{failure}");
    // Restoring needs the same directory, so that fails too, and the next run applies again.
    assert!(matches!(failure.rollback, Rollback::Failed(_)));
    assert!(!host.proxy.is_proven().await.unwrap());
    assert!(host.run(Some(3001)).await.unwrap().changed);
    assert_eq!(host.served(), host.live());
}

#[tokio::test]
async fn a_failed_reload_names_a_caddyfile_that_cannot_be_checked() {
    let host = Host::new();
    *host.adapt.rejects.lock().unwrap() = true;
    host.fail_reloads(1);
    let failure = host.run(Some(3000)).await.unwrap_err();
    let message = &failure.error.message;
    assert!(message.contains("cannot reload or restart"), "{message}");
    assert!(message.contains("/etc/caddy/Caddyfile"), "{message}");
}

#[tokio::test]
async fn a_relative_import_is_noted_as_the_reason_for_not_checking() {
    let host = Host::new();
    let caddyfile = format!("import sites/*.caddy\n{IMPORT_LINE}\n");
    fs::write(host.paths.host("/etc/caddy/Caddyfile"), caddyfile).unwrap();
    host.run(Some(3000)).await.unwrap();
    let notes = host.proxy.caddyfile_notes().unwrap();
    let reason = notes.unchecked.unwrap().message;
    assert!(reason.contains("/etc/caddy/Caddyfile"), "{reason}");
    assert!(reason.contains("relative path"), "{reason}");

    fs::write(host.paths.host("/etc/caddy/Caddyfile"), IMPORT_LINE).unwrap();
    host.run(Some(3000)).await.unwrap();
    assert_eq!(host.proxy.caddyfile_notes(), Some(Default::default()));
}

#[tokio::test]
async fn a_failed_check_keeps_what_was_found_about_the_users_sites() {
    let host = Host::new();
    *host.adapt.adapted.lock().unwrap() = Some(
        r#"{"apps":{"http":{"servers":{"s":{"listen":[":443"],
            "routes":[{"match":[{"host":["*.myapp.test"]}]}]}}}}}"#,
    );
    host.run(None).await.unwrap();
    let replaced = |host: &Host| host.proxy.caddyfile_notes().unwrap().replaced_pages;
    assert_eq!(replaced(&host), [name("myapp.test")].into());

    *host.adapt.missing.lock().unwrap() = true;
    host.run(None).await.unwrap_err();
    assert_eq!(replaced(&host), [name("myapp.test")].into());
}

#[tokio::test]
async fn a_host_that_is_not_set_up_is_only_a_fault_with_routes() {
    let without_import = Host::new();
    fs::write(without_import.paths.host("/etc/caddy/Caddyfile"), "").unwrap();
    let without_caddyfile = Host::new();
    fs::remove_file(without_caddyfile.paths.host("/etc/caddy/Caddyfile")).unwrap();
    let without_caddy = Host::with_units(FakeUnits::default());

    for host in [without_import, without_caddyfile, without_caddy] {
        // Without `caddy`, the check would fail.
        *host.adapt.missing.lock().unwrap() = true;
        let applied = host.run(None).await.unwrap();
        assert!(applied.not_set_up && !applied.changed);

        let failure = host.run(Some(3000)).await.unwrap_err();
        assert_eq!(failure.error.code, ErrorCode::ApplyFailed);
        assert!(failure.error.hint.unwrap().contains("bootstrap"));
        assert!(failure.unserved);
        assert_eq!(host.caddy.reloads(), 0);
        assert!(!host.files.live().exists());
    }
}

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

#[tokio::test]
async fn a_host_without_caddy_and_routes_is_not_degraded() {
    // Neither the Managed Directory, nor a Caddyfile, nor the unit.
    let root = tempfile::tempdir().unwrap();
    let paths = Paths::with_root(root.path());
    let store = StateStore::new(root.path().join("state"));
    fs::create_dir(root.path().join("state")).unwrap();
    let units: Arc<dyn UnitController> = Arc::new(FakeUnits::default());
    let proof = Proof::new(Duration::from_secs(1));
    let proxy = ProxyManager::new(
        paths.clone(),
        units.clone(),
        Arc::new(FakeAdapt::default()),
        proof,
    );
    let reconciler = Reconciler::new(Setup {
        version: "0".into(),
        config: config::parse("network.advertised_address = \"192.168.1.20\"").unwrap(),
        loaded: store.load("host").unwrap(),
        store,
        subsystems: vec![Arc::new(proxy)],
        units,
        network: Arc::new(NoNetwork),
        events: EventBus::default(),
    });
    let mut status = reconciler.handle().status();
    let run = tokio::spawn(reconciler.run(std::future::pending()));

    let finished = |status: &Arc<StatusSnapshot>| status.subsystems.proxy.last_result.is_some();
    let status = tokio::time::timeout(Duration::from_secs(20), status.wait_for(finished))
        .await
        .unwrap()
        .unwrap()
        .clone();
    run.abort();

    let proxy = &status.subsystems.proxy;
    assert_eq!(proxy.last_result, Some(ApplyResult::NotSetUp));
    assert_eq!((&proxy.unit_state, &proxy.last_error), (&None, &None));
    assert_eq!(
        serde_json::to_value(proxy).unwrap()["last_result"],
        "not-set-up"
    );
    // There is no DNS here, so the daemon is still at it, but nothing is wrong.
    assert_eq!(status.daemon.state, DaemonState::Reconciling);
    assert!(
        status
            .warnings
            .iter()
            .all(|w| w.message.starts_with("dns:")),
        "{:?}",
        status.warnings
    );
    assert!(!paths.caddy_dir.exists());
}

/// After a restart of the daemon, the files are what tells which names Caddy may serve.
#[tokio::test]
async fn the_files_name_the_routes_caddy_may_serve() {
    let host = Host::new();
    assert!(host.proxy.served_on_disk().is_empty());
    host.run(Some(3000)).await.unwrap();
    let names = host.proxy.served_on_disk();
    let names: Vec<_> = names.iter().map(ToString::to_string).collect();
    let stored: Vec<_> = desired(Some(3000)).routes.into_keys().collect();
    let stored: Vec<_> = stored.iter().map(ToString::to_string).collect();
    assert_eq!(names, stored);
    assert!(!names.is_empty());
}
