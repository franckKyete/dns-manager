//! The requests about Routes through the control socket and the client of the command line, with a
//! real Reconciler and a proxy that lives in memory.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use dns_manager_core::config::{self, NetworkConfig};
use dns_manager_core::diagnostics::doctor::Doctor;
use dns_manager_core::dns::verify::Verifier;
use dns_manager_core::domain::hostname::Hostname;
use dns_manager_core::domain::zone::zone_of;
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
    /// The same fake stands in for DNS.
    id: SubsystemId,
    open: watch::Sender<bool>,
    live: Mutex<String>,
    good: Mutex<String>,
    /// What the files held when the daemon started.
    on_disk: Vec<&'static str>,
    /// Whether the Caddyfile is broken, so that nothing can be checked.
    broken: bool,
    /// How many of the next reloads fail, as for a fault that goes away by itself.
    failing: AtomicUsize,
}

#[async_trait]
impl Subsystem for Proxy {
    fn id(&self) -> SubsystemId {
        self.id
    }
    fn input_changed(&self, before: &DesiredState, after: &DesiredState) -> bool {
        before.zones != after.zones
            || (self.id == SubsystemId::Proxy && before.routes != after.routes)
    }
    fn min_interval(&self, _: &NetworkConfig) -> Duration {
        Duration::ZERO
    }
    fn served_on_disk(&self) -> BTreeSet<Hostname> {
        let names = self.on_disk.iter();
        names.map(|name| name.parse().unwrap()).collect()
    }
    async fn render(&self, desired: &DesiredState) -> Result<Rendered> {
        // Only the Zones besides that of config.toml, to keep the other tests short.
        let zones = desired
            .zones
            .keys()
            .filter(|zone| zone.as_str() != "a.test");
        let mut contents: String = zones.map(|zone| format!("{zone}\n")).collect();
        if self.id == SubsystemId::Proxy {
            let managed = desired.routes.iter();
            let managed = managed.filter(|(name, _)| zone_of(name, &desired.zones).is_some());
            for (name, route) in managed {
                contents.push_str(&format!("{name} {}\n", route.upstream.port));
            }
        }
        let mut rendered = Rendered::from(Artifact::new(contents));
        for name in desired.routes.keys() {
            if self.id == SubsystemId::Proxy && zone_of(name, &desired.zones).is_none() {
                let error = DaemonError::new(ErrorCode::ZoneNotManaged, "in no managed Zone");
                rendered.left_out.insert(name.clone(), error);
            }
        }
        Ok(rendered)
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
        let fewer = |left: usize| left.checked_sub(1);
        let failing = self.failing.try_update(SeqCst, SeqCst, fewer).is_ok();
        if failing || self.live.lock().unwrap().contains("bad.") {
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
    dns: Arc<Proxy>,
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
    let dns = Arc::new(Proxy {
        id: SubsystemId::Dns,
        open: watch::Sender::new(true),
        live: Mutex::default(),
        good: Mutex::default(),
        on_disk: Vec::new(),
        broken: false,
        failing: AtomicUsize::new(0),
    });
    let proxy = Arc::new(Proxy {
        id: SubsystemId::Proxy,
        open: watch::Sender::new(true),
        live: Mutex::new(on_disk.join("\n")),
        good: Mutex::new(on_disk.join("\n")),
        on_disk,
        broken,
        failing: AtomicUsize::new(0),
    });
    let units = Arc::new(FakeUnits::running(&[units::CADDY, units::DNSMASQ]));
    let reconciler = Reconciler::new(Setup {
        version: "0".into(),
        config: config::load(&paths.config_file).unwrap(),
        store: StateStore::new(&paths.state_dir),
        loaded: Loaded {
            state: State::new("host"),
            origin: Origin::Created,
            not_persisted: None,
        },
        subsystems: vec![dns.clone(), proxy.clone()],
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
        dns,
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
async fn a_path_the_daemon_does_not_have_points_at_an_old_daemon() {
    let daemon = start().await;
    let error = get(&daemon, "/v1/nothing-like-this").await.unwrap_err();
    assert_eq!(error.code, ErrorCode::NotFound);
    let hint = error.hint.unwrap();
    assert!(hint.contains("systemctl restart dns-manager"), "{hint}");
}

#[tokio::test(flavor = "multi_thread")]
async fn registering_a_failed_route_again_tries_once_more() {
    let daemon = start().await;
    // The reload, and the one of the rollback.
    daemon.proxy.failing.store(2, SeqCst);
    let failed = register(&daemon, "api.a.test", 3000).await.unwrap_err();
    assert_stored(&failed, ErrorCode::ApplyFailed, "Caddy said no");

    // Well before the retry of the daemon itself.
    let route = register(&daemon, "api.a.test", 3000).await.unwrap();
    assert_eq!(route["applied"], true);
    assert_eq!(served(&daemon), "api.a.test 3000\n");

    // A fault that stays is reported again, after another run.
    let failed = register(&daemon, "bad.a.test", 3001).await.unwrap_err();
    assert_eq!(failed.code, ErrorCode::ApplyFailed);
    let again = register(&daemon, "bad.a.test", 3001).await.unwrap_err();
    assert_stored(&again, ErrorCode::ApplyFailed, "Caddy said no");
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

async fn add_zone(daemon: &Daemon, name: &str, body: Value, params: WaitParams) -> Result<Value> {
    let path = params.append_to(&api::zone(name));
    answer(daemon, move |paths| {
        client::put(paths, &path, body.to_string(), WAIT)
    })
    .await
}

async fn remove_zone(daemon: &Daemon, name: &str, params: WaitParams) -> Result<Value> {
    let path = params.append_to(&api::zone(name));
    answer(daemon, move |paths| client::delete(paths, &path, WAIT)).await
}

async fn zones(daemon: &Daemon) -> Vec<(String, String, String)> {
    let list = get(daemon, api::ZONES).await.unwrap();
    let text = |value: &Value| value.as_str().unwrap().to_owned();
    let zones = list["zones"].as_array().unwrap().iter();
    zones
        .map(|zone| {
            (
                text(&zone["name"]),
                text(&zone["tls"]),
                text(&zone["source"]),
            )
        })
        .collect()
}

fn listed(name: &str, tls: &str, source: &str) -> (String, String, String) {
    (name.into(), tls.into(), source.into())
}

#[tokio::test(flavor = "multi_thread")]
async fn zones_are_added_and_removed_and_their_routes_come_back() {
    let daemon = start().await;
    let added = add_zone(&daemon, "B.test", json!({}), WaitParams::default()).await;
    let added = added.unwrap();
    assert_eq!(added["name"], "b.test");
    assert_eq!(added["changed"], true);
    assert_eq!(added["applied"], true);
    assert_eq!(
        zones(&daemon).await,
        [
            listed("a.test", "internal", "config"),
            listed("b.test", "internal", "runtime"),
        ]
    );
    register(&daemon, "api.b.test", 1000).await.unwrap();

    // Nothing to change, and nothing to wait for.
    let again = add_zone(&daemon, "b.test", json!({}), WaitParams::default()).await;
    let again = again.unwrap();
    assert_eq!(
        (&again["changed"], &again["applied"]),
        (&json!(false), &json!(true))
    );

    // A reload of config.toml leaves the added Zone alone.
    let paths = daemon.paths.clone();
    spawn_blocking(move || client::post(&paths, api::RELOAD))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(zones(&daemon).await.len(), 2);

    let removed = remove_zone(&daemon, "b.test", WaitParams::default()).await;
    let removed = removed.unwrap();
    assert_eq!(
        (&removed["removed"], &removed["applied"]),
        (&json!(true), &json!(true))
    );
    assert_eq!(zones(&daemon).await.len(), 1);
    let route = get(&daemon, "/v1/routes/api.b.test").await.unwrap();
    assert_eq!(route["zone"], Value::Null);
    assert_eq!(route["upstream"]["port"], 1000);
    assert_eq!(route["state"], "failed");
    assert_eq!(route["error"]["code"], "zone-not-managed");
    assert_eq!(served(&daemon), "");
    let unknown = remove_zone(&daemon, "b.test", WaitParams::default()).await;
    assert_eq!(unknown.unwrap()["removed"], false);

    add_zone(
        &daemon,
        "b.test",
        json!({ "tls": "http-only" }),
        WaitParams::default(),
    )
    .await
    .unwrap();
    let route = get(&daemon, "/v1/routes/api.b.test").await.unwrap();
    assert_eq!(route["zone"], "b.test");
    assert_eq!(route["applied"], true);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_zone_change_waits_for_dns_and_for_the_proxy() {
    let daemon = start().await;
    for (index, slow) in [&daemon.dns, &daemon.proxy].into_iter().enumerate() {
        let name = format!("z{index}.test");
        slow.open.send_replace(false);
        let late = add_zone(&daemon, &name, json!({}), within(300)).await;
        assert_stored(&late.unwrap_err(), ErrorCode::Timeout, "is added");
        let quick = add_zone(&daemon, &name, json!({}), no_wait()).await;
        assert_eq!(quick.unwrap()["applied"], false);
        slow.open.send_replace(true);
        let done = add_zone(&daemon, &name, json!({}), WaitParams::default()).await;
        assert_eq!(done.unwrap()["applied"], true);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_zone_that_cannot_be_applied_is_stored_all_the_same() {
    // The proxy cannot check anything.
    let daemon = start_over(Vec::new(), true).await;
    let failed = add_zone(&daemon, "b.test", json!({}), WaitParams::default()).await;
    let failed = failed.unwrap_err();
    assert_stored(&failed, ErrorCode::ApplyFailed, "proxy: broken Caddyfile");
    assert_eq!(zones(&daemon).await.len(), 2);
    let again = add_zone(&daemon, "b.test", json!({}), WaitParams::default()).await;
    assert_eq!(again.unwrap_err().code, ErrorCode::ApplyFailed);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_zone_of_config_toml_and_a_bad_request_are_refused() {
    let daemon = start().await;
    let error = remove_zone(&daemon, "a.test", WaitParams::default()).await;
    let error = error.unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidRequest);
    assert!(error.hint.unwrap().contains("config.toml"));
    for (name, body, code) in [
        (
            "b.test",
            json!({ "tls": "custom" }),
            ErrorCode::InvalidRequest,
        ),
        ("test", json!({}), ErrorCode::InvalidHostname),
        ("ca.a.test", json!({}), ErrorCode::NameReserved),
    ] {
        let error = add_zone(&daemon, name, body, WaitParams::default()).await;
        assert_eq!(error.unwrap_err().code, code, "{name}");
    }
    assert_eq!(zones(&daemon).await.len(), 1);
}
