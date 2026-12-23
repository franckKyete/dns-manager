//! Runs the controller against a peer that speaks for systemd over a real socket.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use tempfile::TempDir;
use tokio::net::{UnixListener, UnixStream};
use zbus::message::Header;
use zbus::names::ErrorName;
use zbus::object_server::SignalEmitter;
use zbus::zvariant::Value;
use zbus::{Connection, Message, interface};

use super::*;
use crate::service::units::{CADDY, DNSMASQ};

const DNSMASQ_PATH: &str = "/org/freedesktop/systemd1/unit/dnsmasq_2eservice";
const CADDY_PATH: &str = "/org/freedesktop/systemd1/unit/caddy_2eservice";
const APPLY_TIMEOUT: Duration = Duration::from_secs(10);

/// How the peer handles the next job.
#[derive(Debug, Clone, Default)]
enum Script {
    /// Reports the result before the call returns, after `noise` unrelated jobs.
    Ends {
        result: &'static str,
        noise: u32,
    },
    /// Reports the result only once the caller knows its job.
    EndsLater(&'static str),
    #[default]
    NeverEnds,
    Refuses(&'static str),
    /// Drops the connection while the job runs.
    HangsUp,
}

#[derive(Debug)]
struct Refusal(&'static str);

impl zbus::DBusError for Refusal {
    fn create_reply(&self, call: &Header<'_>) -> zbus::Result<Message> {
        Message::error(call, self.name())?.build(&("refused",))
    }

    fn name(&self) -> ErrorName<'_> {
        ErrorName::from_static_str_unchecked(self.0)
    }

    fn description(&self) -> Option<&str> {
        Some("refused")
    }
}

#[derive(Debug, Default)]
struct Shared {
    script: Script,
    calls: Vec<String>,
    enabled: bool,
    connections: Vec<Connection>,
}

struct FakeManager(Arc<Mutex<Shared>>);

impl FakeManager {
    async fn queue(
        &self,
        method: &str,
        unit: &str,
        mode: &str,
        emitter: &SignalEmitter<'_>,
    ) -> std::result::Result<OwnedObjectPath, Refusal> {
        let script = {
            let mut shared = self.0.lock().unwrap();
            shared.calls.push(format!("{method} {unit} {mode}"));
            shared.script.clone()
        };
        let job = ObjectPath::from_static_str_unchecked("/org/freedesktop/systemd1/job/7");
        match script {
            Script::Ends { result, noise } => {
                for id in 0..noise {
                    let other = format!("/org/freedesktop/systemd1/job/{}", id + 100);
                    let other = ObjectPath::try_from(other).unwrap();
                    Self::job_removed(emitter, id + 100, other, unit, "failed")
                        .await
                        .unwrap();
                }
                Self::job_removed(emitter, 7, job.clone(), unit, result)
                    .await
                    .unwrap();
            }
            Script::EndsLater(result) => {
                let emitter = emitter.to_owned();
                let (unit, job) = (unit.to_owned(), job.clone());
                tokio::spawn(async move {
                    tokio::time::sleep(APPLY_TIMEOUT / 2).await;
                    Self::job_removed(&emitter, 7, job, &unit, result)
                        .await
                        .unwrap();
                });
            }
            Script::NeverEnds => {}
            Script::Refuses(name) => return Err(Refusal(name)),
            Script::HangsUp => {
                let connection = emitter.connection().clone();
                tokio::spawn(async move {
                    tokio::time::sleep(APPLY_TIMEOUT / 2).await;
                    connection.close().await.unwrap();
                });
            }
        }
        Ok(job.into())
    }
}

#[interface(name = "org.freedesktop.systemd1.Manager")]
impl FakeManager {
    fn subscribe(&self) {}

    fn load_unit(&self, name: &str) -> OwnedObjectPath {
        ObjectPath::from_static_str_unchecked(if name == DNSMASQ {
            DNSMASQ_PATH
        } else {
            CADDY_PATH
        })
        .into()
    }

    async fn start_unit(
        &self,
        name: &str,
        mode: &str,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> std::result::Result<OwnedObjectPath, Refusal> {
        self.queue("StartUnit", name, mode, &emitter).await
    }

    async fn stop_unit(
        &self,
        name: &str,
        mode: &str,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> std::result::Result<OwnedObjectPath, Refusal> {
        self.queue("StopUnit", name, mode, &emitter).await
    }

    async fn reload_unit(
        &self,
        name: &str,
        mode: &str,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> std::result::Result<OwnedObjectPath, Refusal> {
        self.queue("ReloadUnit", name, mode, &emitter).await
    }

    async fn restart_unit(
        &self,
        name: &str,
        mode: &str,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> std::result::Result<OwnedObjectPath, Refusal> {
        self.queue("RestartUnit", name, mode, &emitter).await
    }

    async fn reload_or_restart_unit(
        &self,
        name: &str,
        mode: &str,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> std::result::Result<OwnedObjectPath, Refusal> {
        self.queue("ReloadOrRestartUnit", name, mode, &emitter)
            .await
    }

    fn enable_unit_files(
        &self,
        files: Vec<String>,
        runtime: bool,
        force: bool,
    ) -> (bool, Vec<(String, String, String)>) {
        let mut shared = self.0.lock().unwrap();
        shared
            .calls
            .push(format!("EnableUnitFiles {files:?} {runtime} {force}"));
        shared.enabled = true;
        // Caddy stands for a unit without an [Install] section.
        (files == [DNSMASQ], Vec::new())
    }

    fn disable_unit_files(
        &self,
        files: Vec<String>,
        runtime: bool,
    ) -> Vec<(String, String, String)> {
        let mut shared = self.0.lock().unwrap();
        shared
            .calls
            .push(format!("DisableUnitFiles {files:?} {runtime}"));
        shared.enabled = false;
        Vec::new()
    }

    fn reload(&self) {
        self.0.lock().unwrap().calls.push("Reload".to_owned());
    }

    #[zbus(signal)]
    async fn job_removed(
        emitter: &SignalEmitter<'_>,
        id: u32,
        job: ObjectPath<'_>,
        unit: &str,
        result: &str,
    ) -> zbus::Result<()>;
}

struct FakeUnit {
    shared: Arc<Mutex<Shared>>,
    load: &'static str,
    active: &'static str,
}

#[interface(name = "org.freedesktop.systemd1.Unit")]
impl FakeUnit {
    #[zbus(property)]
    fn load_state(&self) -> &str {
        self.load
    }

    #[zbus(property)]
    fn active_state(&self) -> &str {
        self.active
    }

    #[zbus(property)]
    fn unit_file_state(&self) -> &str {
        match (self.load, self.shared.lock().unwrap().enabled) {
            ("not-found", _) => "",
            (_, true) => "enabled",
            (_, false) => "disabled",
        }
    }
}

/// The part of the message bus that a proxy asks for the owner of a name. Without one, signals
/// are expected to have no sender, as they do between peers.
struct FakeBus;

#[interface(name = "org.freedesktop.DBus")]
impl FakeBus {
    fn get_name_owner(&self, _name: &str) -> std::result::Result<String, Refusal> {
        Err(Refusal("org.freedesktop.DBus.Error.NameHasNoOwner"))
    }
}

struct FakeSystemd {
    shared: Arc<Mutex<Shared>>,
    units: SystemdUnits,
    _directory: TempDir,
}

impl FakeSystemd {
    fn new(script: Script) -> Self {
        let directory = TempDir::new().unwrap();
        let socket = directory.path().join("bus");
        let listener = UnixListener::bind(&socket).unwrap();
        let shared = Arc::new(Mutex::new(Shared {
            script,
            ..Shared::default()
        }));
        let accepting = Arc::clone(&shared);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let connection = serve(stream, &accepting).await;
                accepting.lock().unwrap().connections.push(connection);
            }
        });
        Self {
            shared,
            units: SystemdUnits {
                bus: Bus::Peer(format!("unix:path={}", socket.display())),
                timeout: APPLY_TIMEOUT,
                timeout_setting: None,
            },
            _directory: directory,
        }
    }

    fn calls(&self) -> Vec<String> {
        self.shared.lock().unwrap().calls.clone()
    }

    /// The connection opened first.
    fn first_connection(&self) -> Connection {
        self.shared
            .lock()
            .unwrap()
            .connections
            .first()
            .unwrap()
            .clone()
    }
}

async fn serve(stream: UnixStream, shared: &Arc<Mutex<Shared>>) -> Connection {
    zbus::connection::Builder::unix_stream(stream)
        .server(zbus::Guid::generate())
        .unwrap()
        .p2p()
        .serve_at("/org/freedesktop/DBus", FakeBus)
        .unwrap()
        .serve_at("/org/freedesktop/systemd1", FakeManager(Arc::clone(shared)))
        .unwrap()
        .serve_at(
            DNSMASQ_PATH,
            FakeUnit {
                shared: Arc::clone(shared),
                load: "loaded",
                active: "active",
            },
        )
        .unwrap()
        .serve_at(
            CADDY_PATH,
            FakeUnit {
                shared: Arc::clone(shared),
                load: "not-found",
                active: "inactive",
            },
        )
        .unwrap()
        .build()
        .await
        .unwrap()
}

#[tokio::test]
async fn each_action_calls_its_method_and_waits_for_the_job() {
    let systemd = FakeSystemd::new(Script::Ends {
        result: "done",
        noise: 0,
    });
    let units: &dyn UnitController = &systemd.units;
    units.start(DNSMASQ).await.unwrap();
    units.reload(DNSMASQ).await.unwrap();
    units.restart(DNSMASQ).await.unwrap();
    units.reload_or_restart(CADDY).await.unwrap();
    units.stop(DNSMASQ).await.unwrap();
    assert_eq!(
        systemd.calls(),
        [
            "StartUnit dnsmasq.service replace",
            "ReloadUnit dnsmasq.service replace",
            "RestartUnit dnsmasq.service replace",
            "ReloadOrRestartUnit caddy.service replace",
            "StopUnit dnsmasq.service replace",
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn a_job_that_ends_after_the_call_is_awaited() {
    let systemd = FakeSystemd::new(Script::EndsLater("done"));
    systemd.units.restart(DNSMASQ).await.unwrap();

    let systemd = FakeSystemd::new(Script::EndsLater("failed"));
    let error = systemd.units.restart(DNSMASQ).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::ApplyFailed);
}

/// More unrelated signals than a connection queues, all before the reply.
#[tokio::test]
async fn a_burst_of_other_jobs_neither_blocks_nor_confuses_the_wait() {
    let systemd = FakeSystemd::new(Script::Ends {
        result: "done",
        noise: 500,
    });
    systemd.units.restart(DNSMASQ).await.unwrap();
}

#[tokio::test]
async fn every_other_job_result_is_a_failure() {
    for result in [
        "canceled",
        "timeout",
        "failed",
        "dependency",
        "skipped",
        "invalid",
        "some-future-result",
    ] {
        let systemd = FakeSystemd::new(Script::Ends { result, noise: 0 });
        let error = systemd.units.restart(DNSMASQ).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::ApplyFailed, "{result}");
        assert!(
            error
                .message
                .starts_with("cannot restart dnsmasq.service: "),
            "{result}: {error}"
        );
        assert!(error.hint.unwrap().contains("journalctl -u dnsmasq"));
    }
}

#[tokio::test(start_paused = true)]
async fn a_job_that_never_ends_times_out() {
    let systemd = FakeSystemd::new(Script::NeverEnds);
    let started = tokio::time::Instant::now();
    let error = systemd.units.restart(DNSMASQ).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::Timeout);
    assert_eq!(started.elapsed().as_secs(), APPLY_TIMEOUT.as_secs());
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_never_answers_times_out() {
    let directory = TempDir::new().unwrap();
    let socket = directory.path().join("bus");
    let _listener = UnixListener::bind(&socket).unwrap();
    let units = SystemdUnits {
        bus: Bus::Peer(format!("unix:path={}", socket.display())),
        timeout: APPLY_TIMEOUT,
        timeout_setting: None,
    };
    assert_eq!(
        units.unit_state(DNSMASQ).await.unwrap_err().code,
        ErrorCode::Timeout
    );
    assert_eq!(
        units.start(DNSMASQ).await.unwrap_err().code,
        ErrorCode::Timeout
    );
    assert_eq!(units.watch().await.err().unwrap().code, ErrorCode::Timeout);

    // Only the daemon has a setting for this.
    let hint = units.start(DNSMASQ).await.unwrap_err().hint.unwrap();
    assert!(!hint.contains("raise"), "{hint}");
    let units = SystemdUnits {
        timeout_setting: SystemdUnits::new(APPLY_TIMEOUT).timeout_setting,
        ..units
    };
    let hint = units.start(DNSMASQ).await.unwrap_err().hint.unwrap();
    assert!(hint.contains("raise `lifecycle.apply_timeout`"), "{hint}");
}

#[tokio::test(start_paused = true)]
async fn a_lost_connection_is_an_error_and_the_next_action_reconnects() {
    let systemd = FakeSystemd::new(Script::HangsUp);
    let error = systemd.units.restart(DNSMASQ).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::DaemonUnreachable, "{error}");

    systemd.shared.lock().unwrap().script = Script::Ends {
        result: "done",
        noise: 0,
    };
    systemd.units.restart(DNSMASQ).await.unwrap();
}

#[tokio::test]
async fn no_bus_is_unreachable() {
    let units = SystemdUnits {
        bus: Bus::Peer("unix:path=/nonexistent/bus".to_owned()),
        timeout: APPLY_TIMEOUT,
        timeout_setting: None,
    };
    for error in [
        units.unit_state(DNSMASQ).await.unwrap_err(),
        units.start(DNSMASQ).await.unwrap_err(),
        units.enable(DNSMASQ).await.unwrap_err(),
        units.watch().await.err().unwrap(),
    ] {
        assert_eq!(error.code, ErrorCode::DaemonUnreachable, "{error}");
    }
}

#[tokio::test]
async fn refusals_explain_what_to_do() {
    let cases = [
        (
            "org.freedesktop.DBus.Error.InteractiveAuthorizationRequired",
            ErrorCode::ApplyFailed,
            "50-dns-manager.rules",
        ),
        (
            "org.freedesktop.DBus.Error.AccessDenied",
            ErrorCode::ApplyFailed,
            "50-dns-manager.rules",
        ),
        (
            "org.freedesktop.systemd1.NoSuchUnit",
            ErrorCode::ApplyFailed,
            "install the package",
        ),
        (
            "org.freedesktop.systemd1.UnitMasked",
            ErrorCode::ApplyFailed,
            "unmask dnsmasq.service",
        ),
        (
            "org.freedesktop.DBus.Error.ServiceUnknown",
            ErrorCode::DaemonUnreachable,
            "systemd is running",
        ),
    ];
    for (name, code, hint) in cases {
        let systemd = FakeSystemd::new(Script::Refuses(name));
        let error = systemd.units.restart(DNSMASQ).await.unwrap_err();
        assert_eq!(error.code, code, "{name}");
        assert!(error.message.contains("refused"), "{error}");
        assert!(error.hint.unwrap().contains(hint), "{name}");
    }

    let systemd = FakeSystemd::new(Script::Refuses("org.freedesktop.DBus.Error.AccessDenied"));
    for error in [
        systemd.units.start(DNSMASQ).await.unwrap_err(),
        systemd.units.stop(DNSMASQ).await.unwrap_err(),
    ] {
        assert_eq!(error.hint.unwrap(), "run this as root");
    }
}

#[tokio::test]
async fn enabling_rereads_the_unit_files_and_shows_in_the_state() {
    let systemd = FakeSystemd::new(Script::default());
    let units = &systemd.units;
    assert_eq!(
        units.unit_state(DNSMASQ).await.unwrap(),
        UnitState {
            load: "loaded".to_owned(),
            active: "active".to_owned(),
            enabled: false,
        }
    );
    units.enable(DNSMASQ).await.unwrap();
    assert!(units.unit_state(DNSMASQ).await.unwrap().enabled);
    units.disable(DNSMASQ).await.unwrap();
    assert!(!units.unit_state(DNSMASQ).await.unwrap().enabled);
    assert_eq!(
        systemd.calls(),
        [
            r#"EnableUnitFiles ["dnsmasq.service"] false false"#,
            "Reload",
            r#"DisableUnitFiles ["dnsmasq.service"] false"#,
            "Reload",
        ]
    );

    let error = units.enable(CADDY).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::ApplyFailed);
}

#[tokio::test]
async fn a_missing_unit_is_a_state() {
    let systemd = FakeSystemd::new(Script::default());
    let state = systemd.units.unit_state(CADDY).await.unwrap();
    assert!(!state.is_installed());
    assert!(!state.is_active());
    assert!(!state.enabled);
}

#[tokio::test]
async fn watch_reports_each_new_state_once_and_ends_with_the_connection() {
    let systemd = FakeSystemd::new(Script::default());
    let mut changes = systemd.units.watch().await.unwrap();
    let connection = systemd.first_connection();

    for (path, active) in [
        (DNSMASQ_PATH, "active"),
        (DNSMASQ_PATH, "deactivating"),
        (DNSMASQ_PATH, "deactivating"),
        (CADDY_PATH, "active"),
        (DNSMASQ_PATH, "failed"),
    ] {
        let changed: HashMap<&str, Value<'_>> = HashMap::from([
            ("ActiveState", Value::from(active)),
            ("SubState", Value::from("other")),
        ]);
        connection
            .emit_signal(
                None::<&str>,
                path,
                "org.freedesktop.DBus.Properties",
                "PropertiesChanged",
                &(UNIT_INTERFACE.as_str(), changed, Vec::<&str>::new()),
            )
            .await
            .unwrap();
    }

    let mut seen = Vec::new();
    for _ in 0..3 {
        let change = changes.next().await.unwrap();
        seen.push((change.unit, change.active));
    }
    // The order holds within a unit only.
    seen.sort();
    let expected = [
        (CADDY, "active"),
        (DNSMASQ, "deactivating"),
        (DNSMASQ, "failed"),
    ];
    assert_eq!(
        seen,
        expected.map(|(unit, active)| (unit.to_owned(), active.to_owned()))
    );

    connection.close().await.unwrap();
    assert_eq!(changes.next().await, None);
}
