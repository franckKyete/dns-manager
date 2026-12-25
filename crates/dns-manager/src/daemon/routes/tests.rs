//! The requests about Routes through the control socket and the client of the command line, with a
//! real Reconciler and a proxy that lives in memory.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use dns_manager_core::config::{self, NetworkConfig};
use dns_manager_core::diagnostics::doctor::Doctor;
use dns_manager_core::dns::verify::Verifier;
use dns_manager_core::domain::hostname::Hostname;
use dns_manager_core::error::{DaemonError, ErrorCode, Result};
use dns_manager_core::events::{EventBus, SubsystemId};
use dns_manager_core::net::NetworkSnapshot;
use dns_manager_core::paths::Paths;
use dns_manager_core::proxy::proof::Proof;
use dns_manager_core::reconcile::pipeline::{Artifact, DesiredState, Rendered, Subsystem};
use dns_manager_core::reconcile::{NetworkSource, Reconciler, Setup};
use dns_manager_core::service::testing::FakeUnits;
use dns_manager_core::service::units;
use dns_manager_core::state::{Loaded, Origin, State, StateStore};
use serde_json::{Value, json};
use tokio::sync::watch;
use tokio::task::spawn_blocking;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

use crate::api::{self, WaitParams};
use crate::cli::client;
use crate::daemon::access::Access;
use crate::daemon::control::{Api, ControlSocket};
use crate::daemon::doctor::SharedDoctor;
use crate::daemon::reload::Reloader;

const LIMIT: Duration = Duration::from_secs(20);
const WAIT: Duration = Duration::from_secs(10);

struct NoNetwork;

#[async_trait]
impl NetworkSource for NoNetwork {
    async fn capture(&self) -> Result<NetworkSnapshot> {
        Ok(NetworkSnapshot::default())
    }

    async fn listening_ports(&self) -> Result<BTreeSet<u16>> {
        Ok(BTreeSet::new())
    }
}

/// A proxy whose reload waits while the gate is shut, and fails for a Route named `bad.<zone>`.
struct Proxy {
    open: watch::Sender<bool>,
    live: Mutex<String>,
    good: Mutex<String>,
    /// What the files held when the daemon started.
    on_disk: Vec<&'static str>,
    /// Whether the Caddyfile is broken, so that nothing can be checked.
    broken: bool,
}

#[async_trait]
impl Subsystem for Proxy {
    fn id(&self) -> SubsystemId {
        SubsystemId::Proxy
    }
    fn input_changed(&self, before: &DesiredState, after: &DesiredState) -> bool {
        before.routes != after.routes || before.zones != after.zones
    }
    fn min_interval(&self, _: &NetworkConfig) -> Duration {
        Duration::ZERO
    }
    fn served_on_disk(&self) -> BTreeSet<Hostname> {
        let names = self.on_disk.iter();
        names.map(|name| name.parse().unwrap()).collect()
    }
    async fn render(&self, desired: &DesiredState) -> Result<Rendered> {
        let lines = desired.routes.iter();
        let lines = lines.map(|(name, route)| format!("{name} {}\n", route.upstream.port));
        Ok(Artifact::new(lines.collect::<String>()).into())
    }
    async fn is_proven(&self) -> Result<bool> {
        Ok(true)
    }
    async fn is_live(&self, artifact: &Artifact) -> Result<bool> {
        Ok(*self.live.lock().unwrap() == artifact.contents())
    }
    async fn validate(&self, _: &Artifact) -> Result<()> {
        if self.broken {
            return Err(DaemonError::new(ErrorCode::ApplyFailed, "broken Caddyfile"));
        }
        Ok(())
    }
    async fn swap(&self, artifact: &Artifact) -> Result<()> {
        *self.live.lock().unwrap() = artifact.contents().into();
        Ok(())
    }
    async fn check_live(&self) -> Result<()> {
        Ok(())
    }
    async fn apply(&self) -> Result<()> {
        let mut open = self.open.subscribe();
        let _ = open.wait_for(|open| *open).await;
        if self.live.lock().unwrap().contains("bad.") {
            return Err(DaemonError::new(ErrorCode::ApplyFailed, "Caddy said no"));
        }
        Ok(())
    }
    async fn verify(&self, _: &Artifact) -> Result<()> {
        Ok(())
    }
    async fn commit(&self, artifact: &Artifact) -> Result<()> {
        *self.good.lock().unwrap() = artifact.contents().into();
        Ok(())
    }
    async fn restore(&self) -> Result<Artifact> {
        let good = self.good.lock().unwrap().clone();
        self.live.lock().unwrap().clone_from(&good);
        Ok(Artifact::new(good))
    }
}

struct Daemon {
    _root: tempfile::TempDir,
    paths: Paths,
    proxy: Arc<Proxy>,
    stop: CancellationToken,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

fn own_group() -> String {
    let group = std::process::Command::new("id").arg("-gn").output();
    let group = String::from_utf8(group.unwrap().stdout).unwrap();
    group.trim().to_owned()
}

fn write_config(path: &Path, group: &str) {
    let text = format!(
        "[network]\nadvertised_address = \"192.0.2.9\"\n\
         [access]\nsocket_group = \"{group}\"\nadmin_group = \"{group}\"\n\
         [[zones]]\nname = \"a.test\"\n"
    );
    std::fs::write(path, text).unwrap();
}

async fn start() -> Daemon {
    start_over(Vec::new(), false).await
}

/// A daemon that finds the names `on_disk` in the files of an earlier one.
async fn start_over(on_disk: Vec<&'static str>, broken: bool) -> Daemon {
    let root = tempfile::tempdir().unwrap();
    let paths = Paths::with_root(root.path());
    for dir in [
        &paths.state_dir,
        &paths.control_socket.parent().unwrap().into(),
    ] {
        std::fs::create_dir_all(dir).unwrap();
    }
    std::fs::create_dir_all(paths.config_file.parent().unwrap()).unwrap();
    let group = own_group();
    write_config(&paths.config_file, &group);
    let proxy = Arc::new(Proxy {
        open: watch::Sender::new(true),
        live: Mutex::new(on_disk.join("\n")),
        good: Mutex::new(on_disk.join("\n")),
        on_disk,
        broken,
    });
    let units = Arc::new(FakeUnits::running(&[units::CADDY]));
    let reconciler = Reconciler::new(Setup {
        version: "0".into(),
        config: config::load(&paths.config_file).unwrap(),
        store: StateStore::new(&paths.state_dir),
        loaded: Loaded {
            state: State::new("host"),
            origin: Origin::Created,
            not_persisted: None,
        },
        subsystems: vec![proxy.clone()],
        units: units.clone(),
        network: Arc::new(NoNetwork),
        events: EventBus::default(),
    });
    let handle = reconciler.handle();
    let api = Api {
        access: Access::new(group.clone(), handle.config()),
        status: handle.status(),
        doctor: SharedDoctor::new(Doctor {
            paths: paths.clone(),
            units,
            network: Arc::new(NoNetwork),
            status: handle.status(),
            routes: handle.routes(),
            config: handle.config(),
            proof: Proof::new(Doctor::ANSWER_TIMEOUT),
            verifier: Verifier::new(Doctor::ANSWER_TIMEOUT),
        }),
        reloader: Reloader::new(paths.clone(), handle.clone()),
        reconciler: handle,
    };
    let socket = ControlSocket::bind(&paths.control_socket, &group)
        .await
        .unwrap();
    let stop = CancellationToken::new();
    tokio::spawn(socket.serve(api.router(), stop.clone()));
    tokio::spawn(reconciler.run(stop.clone().cancelled_owned()));
    Daemon {
        _root: root,
        paths,
        proxy,
        stop,
    }
}

/// The `data` of the answer, or the error.
async fn answer(
    daemon: &Daemon,
    send: impl FnOnce(&Paths) -> Result<client::Reply> + Send + 'static,
) -> Result<Value> {
    let paths = daemon.paths.clone();
    let sent = spawn_blocking(move || send(&paths)?.data());
    timeout(LIMIT, sent)
        .await
        .expect("an answer in time")
        .unwrap()
}

async fn put(daemon: &Daemon, name: &str, body: Value, params: WaitParams) -> Result<Value> {
    let path = params.append_to(&api::route(name));
    answer(daemon, move |paths| {
        client::put(paths, &path, body.to_string(), WAIT)
    })
    .await
}

fn to_port(port: u16) -> Value {
    json!({ "upstream": { "scheme": "http", "host": "localhost", "port": port } })
}

async fn register(daemon: &Daemon, name: &str, port: u16) -> Result<Value> {
    put(daemon, name, to_port(port), WaitParams::default()).await
}

async fn unregister(daemon: &Daemon, name: &str) -> Result<Value> {
    let path = api::route(name);
    answer(daemon, move |paths| client::delete(paths, &path, WAIT)).await
}

async fn get(daemon: &Daemon, path: &str) -> Result<Value> {
    let path = path.to_owned();
    answer(daemon, move |paths| client::get(paths, &path)).await
}

fn served(daemon: &Daemon) -> String {
    daemon.proxy.live.lock().unwrap().clone()
}

fn no_wait() -> WaitParams {
    WaitParams {
        wait: Some(false),
        timeout_ms: None,
    }
}

fn within(timeout_ms: u64) -> WaitParams {
    WaitParams {
        wait: None,
        timeout_ms: Some(timeout_ms),
    }
}

/// The error of a change that is saved, and says so in words and in `details`.
fn assert_stored(error: &DaemonError, code: ErrorCode, words: &str) {
    assert_eq!(error.code, code, "{error:?}");
    assert!(error.message.contains(words), "{}", error.message);
    let details = error.details.as_deref().expect("details");
    assert_eq!(details["stored"], true);
    assert!(details["revision"].is_u64());
}

#[tokio::test(flavor = "multi_thread")]
async fn register_and_unregister_return_once_the_proxy_has_followed() {
    let daemon = start().await;
    daemon.proxy.open.send_replace(false);
    let waiting = register(&daemon, "API.a.test", 3000);
    let meanwhile = async {
        // Saved, and other requests are answered while the reload hangs.
        let route = loop {
            if let Ok(route) = get(&daemon, "/v1/routes/api.a.test").await {
                break route;
            }
            sleep(Duration::from_millis(20)).await;
        };
        assert_eq!(route["applied"], false);
        assert_eq!(route["state"], "pending");
        assert_eq!(
            get(&daemon, api::STATUS).await.unwrap()["zones"][0]["name"],
            "a.test"
        );
        sleep(Duration::from_millis(500)).await;
        daemon.proxy.open.send_replace(true);
    };
    let (route, ()) = tokio::join!(waiting, meanwhile);
    let route = route.unwrap();
    assert_eq!(served(&daemon), "api.a.test 3000\n");
    assert_eq!(route["hostname"], "api.a.test");
    assert_eq!(route["zone"], "a.test");
    assert_eq!(route["applied"], true);
    assert_eq!(route["state"], "pending");
    assert_eq!(route["owner"]["label"], "default");
    assert_eq!(route["upstream"]["port"], 3000);

    // Nothing to change, and nothing to wait for.
    let again = register(&daemon, "api.a.test", 3000).await.unwrap();
    assert_eq!(again["revision"], route["revision"]);
    assert_eq!(again["applied"], true);

    let gone = unregister(&daemon, "api.a.test").await.unwrap();
    assert_eq!(gone["removed"], true);
    assert_eq!(gone["applied"], true);
    assert_eq!(served(&daemon), "");
    let unknown = unregister(&daemon, "api.a.test").await.unwrap();
    assert_eq!(unknown["removed"], false);
    assert_eq!(unknown["applied"], true);
    let missing = get(&daemon, "/v1/routes/api.a.test").await.unwrap_err();
    assert_eq!(missing.code, ErrorCode::NotFound);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_slow_reload_ends_in_a_timeout_and_no_wait_does_not_wait() {
    let daemon = start().await;
    daemon.proxy.open.send_replace(false);
    let late = put(&daemon, "slow.a.test", to_port(1000), within(300)).await;
    let late = late.unwrap_err();
    assert_stored(&late, ErrorCode::Timeout, "`slow.a.test` is stored");
    assert!(late.hint.unwrap().contains("dns-manager get slow.a.test"));

    let quick = put(&daemon, "quick.a.test", to_port(1001), no_wait()).await;
    let quick = quick.unwrap();
    assert_eq!(quick["applied"], false);
    assert!(quick["revision"].is_u64());

    let path = within(300).append_to(&api::route("slow.a.test"));
    let still_there = answer(&daemon, move |paths| client::delete(paths, &path, WAIT)).await;
    // Removing a Route needs a run too, even of one that was never served.
    assert_eq!(still_there.unwrap_err().code, ErrorCode::Timeout);
    daemon.proxy.open.send_replace(true);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_apply_is_reported_as_stored_and_an_unknown_name_still_succeeds() {
    let daemon = start().await;
    register(&daemon, "good.a.test", 1000).await.unwrap();
    let failed = register(&daemon, "bad.a.test", 1001).await.unwrap_err();
    assert_stored(&failed, ErrorCode::ApplyFailed, "Caddy said no");

    let list = get(&daemon, "/v1/routes?state=failed").await.unwrap();
    assert_eq!(list["routes"].as_array().unwrap().len(), 1);
    assert_eq!(list["routes"][0]["hostname"], "bad.a.test");
    assert_eq!(list["routes"][0]["error"]["code"], "apply-failed");
    let all = get(&daemon, "/v1/routes?zone=A.test&owner=default").await;
    assert_eq!(all.unwrap()["routes"].as_array().unwrap().len(), 2);
    let none = get(&daemon, "/v1/routes?owner=nobody").await.unwrap();
    assert_eq!(none["routes"], json!([]));

    let unknown = unregister(&daemon, "never.a.test").await.unwrap();
    assert_eq!(unknown["removed"], false);
    // What the proxy still serves can go while the other Route keeps failing, but the run fails.
    let stuck = unregister(&daemon, "good.a.test").await.unwrap_err();
    assert_stored(
        &stuck,
        ErrorCode::ApplyFailed,
        "Caddy may serve it a little longer",
    );
    let retried = unregister(&daemon, "good.a.test").await.unwrap_err();
    assert_eq!(retried.code, ErrorCode::ApplyFailed);
    let removed = unregister(&daemon, "bad.a.test").await.unwrap();
    assert_eq!(removed["applied"], true);
    assert_eq!(served(&daemon), "");
}

#[tokio::test(flavor = "multi_thread")]
async fn what_is_refused_is_not_stored() {
    let daemon = start().await;
    let cases = [
        ("a.other", to_port(1), ErrorCode::ZoneNotManaged),
        ("ca.a.test", to_port(1), ErrorCode::NameReserved),
        ("x.a.test", json!({}), ErrorCode::InvalidRequest),
        ("x.a.test", to_port(0), ErrorCode::InvalidRequest),
        ("x.a.test", to_port(80), ErrorCode::UpstreamForbidden),
    ];
    for (name, body, code) in cases {
        let error = put(&daemon, name, body, WaitParams::default()).await;
        let error = error.unwrap_err();
        assert_eq!(error.code, code, "{name}: {error:?}");
        assert_eq!(error.details, None);
    }
    for (field, value) in [
        ("bindings", json!([{ "type": "lease", "ttl": "5m" }])),
        ("pinned", json!(true)),
    ] {
        let mut body = to_port(1000);
        body[field] = value;
        let error = put(&daemon, "x.a.test", body, WaitParams::default()).await;
        assert_eq!(error.unwrap_err().code, ErrorCode::Unsupported, "{field}");
    }
    let too_long = put(&daemon, "x.a.test", to_port(1000), within(60_000)).await;
    assert_eq!(too_long.unwrap_err().code, ErrorCode::InvalidRequest);
    // Unknown fields are ignored (FR-80), and not stored.
    let mut body = to_port(1000);
    body["upstream"]["weight"] = json!(5);
    body["colour"] = json!("red");
    body["bindings"] = json!([]);
    let route = put(&daemon, "x.a.test", body, WaitParams::default()).await;
    let route = route.unwrap();
    assert_eq!(route["upstream"], to_port(1000)["upstream"]);
    assert_eq!(route.get("colour"), None);
    assert_eq!(
        get(&daemon, api::ROUTES).await.unwrap()["routes"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

/// An `unregister` that failed, and then the daemon restarted: its memory of what Caddy serves is
/// gone, but the files still name the Route.
#[tokio::test(flavor = "multi_thread")]
async fn after_a_restart_a_name_that_is_still_in_the_files_is_not_called_gone() {
    let daemon = start_over(vec!["old.a.test"], true).await;
    let path = no_wait().append_to(&api::route("old.a.test"));
    let report = answer(&daemon, move |paths| client::delete(paths, &path, WAIT)).await;
    assert_eq!(report.unwrap()["applied"], false);
    let error = unregister(&daemon, "old.a.test").await.unwrap_err();
    assert_stored(
        &error,
        ErrorCode::ApplyFailed,
        "Caddy may serve it a little longer",
    );
    // A name that no file has is not held up by the broken Caddyfile.
    let unknown = unregister(&daemon, "other.a.test").await.unwrap();
    assert_eq!(unknown["applied"], true);
}

#[tokio::test(flavor = "multi_thread")]
async fn after_a_restart_the_first_run_that_succeeds_drops_what_is_not_stored() {
    let daemon = start_over(vec!["old.a.test"], false).await;
    let report = unregister(&daemon, "old.a.test").await.unwrap();
    assert_eq!(report["applied"], true);
}

#[tokio::test(flavor = "multi_thread")]
async fn ports_are_allocated_and_released_over_the_socket() {
    let daemon = start().await;
    let allocate = |body: Value| {
        answer(&daemon, move |paths| {
            client::post_json(paths, api::PORTS, body.to_string())
        })
    };
    let first = allocate(json!({ "hostname": "api.a.test" })).await.unwrap();
    assert_eq!(first["hostname"], "api.a.test");
    let port = u16::try_from(first["port"].as_u64().unwrap()).unwrap();
    let again = allocate(json!({ "hostname": "api.a.test" })).await.unwrap();
    assert_eq!(again, first);

    let body = json!({ "allocate_port": true });
    let route = put(&daemon, "api.a.test", body, WaitParams::default()).await;
    let route = route.unwrap();
    assert_eq!(route["upstream"]["host"], "localhost");
    assert_eq!(route["upstream"]["port"], port);
    let mut body = to_port(1000);
    body["allocate_port"] = json!(true);
    let both = put(&daemon, "x.a.test", body, WaitParams::default()).await;
    assert_eq!(both.unwrap_err().code, ErrorCode::InvalidRequest);

    let release = |port: u16| {
        let path = api::port(port);
        answer(&daemon, move |paths| client::delete(paths, &path, WAIT))
    };
    assert_eq!(
        release(port).await.unwrap_err().code,
        ErrorCode::PortConflict
    );
    unregister(&daemon, "api.a.test").await.unwrap();
    // The last Route took the reservation with it.
    assert_eq!(release(port).await.unwrap()["released"], false);
    let other = allocate(json!({})).await.unwrap();
    let other = u16::try_from(other["port"].as_u64().unwrap()).unwrap();
    assert_eq!(release(other).await.unwrap()["released"], true);
    assert_eq!(
        release(0).await.unwrap_err().code,
        ErrorCode::InvalidRequest
    );
}
