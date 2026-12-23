//! A stand-in for systemd: a private system bus, and just enough of systemd's bus interface to
//! start, stop, restart, and enable two real services.
//!
//! It is not systemd. It reads no unit files, applies no sandboxing, and does not restart what
//! fails. It does copy two rules that the daemon has to live with: a service may start only 5
//! times in 10 seconds, and a caller other than root may only do what
//! `packaging/50-dns-manager.rules` allows.

use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rustix::process::{Pid, Signal, kill_process};
use tokio::runtime::Runtime;
use tokio::task::spawn_blocking;
use zbus::fdo::{self, DBusProxy};
use zbus::message::Header;
use zbus::object_server::SignalEmitter;
use zbus::zvariant::{ObjectPath, OwnedObjectPath};
use zbus::{Connection, interface};

use crate::host::{PROGRAM, SUITE_DIR, eventually};

pub const DNSMASQ: &str = "dnsmasq.service";
pub const DAEMON: &str = "dns-manager.service";

/// Where everybody looks for the system bus.
const BUS_SOCKET: &str = "/run/dbus/system_bus_socket";
const BUS_CONFIG: &str = r#"<busconfig>
  <listen>unix:path=/run/dbus/system_bus_socket</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow user="*"/>
    <allow own="*"/>
    <allow send_destination="*"/>
    <allow receive_sender="*"/>
  </policy>
</busconfig>
"#;
const NOTIFY_SOCKET: &str = "/run/systemd/notify";
const DNSMASQ_PID_FILE: &str = "/run/dnsmasq.pid";

const START_TIMEOUT: Duration = Duration::from_secs(20);
const STOP_TIMEOUT: Duration = Duration::from_secs(30);
/// systemd's `DefaultStartLimitBurst=` and `DefaultStartLimitIntervalSec=`.
const START_LIMIT: (usize, Duration) = (5, Duration::from_secs(10));

type Changes = Vec<(String, String, String)>;

pub struct Systemd {
    units: Arc<[Unit; 2]>,
    bus: Child,
    _connection: Connection,
    /// Serves the connection.
    _runtime: Runtime,
}

impl Systemd {
    pub fn new() -> Self {
        for dir in ["/run/dbus", "/run/systemd"] {
            fs::create_dir(dir).unwrap();
        }
        let config = format!("{SUITE_DIR}/bus.conf");
        fs::write(&config, BUS_CONFIG).unwrap();
        let bus = Command::new("dbus-daemon")
            .args(["--nofork", "--nopidfile", "--config-file", &config])
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        eventually("[system bus: dbus-daemon]", START_TIMEOUT, || {
            UnixStream::connect(BUS_SOCKET).map_err(|error| error.to_string())
        });

        let notifications = Arc::new(Mutex::new(Vec::new()));
        let socket = UnixDatagram::bind(NOTIFY_SOCKET).unwrap();
        fs::set_permissions(NOTIFY_SOCKET, Permissions::from_mode(0o777)).unwrap();
        let received = Arc::clone(&notifications);
        // Always reads, because a full queue would block the daemon.
        thread::spawn(move || {
            let mut buffer = [0; 4096];
            while let Ok(length) = socket.recv(&mut buffer) {
                let message = String::from_utf8_lossy(&buffer[..length]).into_owned();
                received.lock().unwrap().push(message);
            }
        });

        let units = Arc::new([
            Unit::new(DNSMASQ, Ready::PidFile),
            Unit::new(DAEMON, Ready::Notification(notifications)),
        ]);
        let runtime = Runtime::new().unwrap();
        let connection = runtime.block_on(serve(&units)).unwrap();
        Self {
            units,
            bus,
            _connection: connection,
            _runtime: runtime,
        }
    }

    /// `systemctl start`, stop, or restart, as root. Fails the test if the job fails.
    pub fn run(&self, job: Job, unit: &str) {
        let result = self.unit(unit).run(job);
        assert_eq!(result, "done", "[systemd stand-in: {unit}] {job:?}");
    }

    pub fn enable(&self, unit: &str) {
        self.unit(unit).state.lock().unwrap().enabled = true;
    }

    /// `ActiveState`, and whether the unit starts at boot.
    pub fn state(&self, unit: &str) -> (&'static str, bool) {
        let unit = self.unit(unit);
        (unit.active(), unit.state.lock().unwrap().enabled)
    }

    /// How often the unit was started, restarts included.
    pub fn starts(&self, unit: &str) -> usize {
        self.unit(unit).state.lock().unwrap().starts
    }

    /// What the service wrote so far.
    pub fn journal(&self, unit: &str) -> String {
        fs::read_to_string(&self.unit(unit).journal).unwrap_or_default()
    }

    fn unit(&self, name: &str) -> &Unit {
        self.units.iter().find(|unit| unit.name == name).unwrap()
    }
}

impl Drop for Systemd {
    fn drop(&mut self) {
        let _ = self.bus.kill();
        let _ = self.bus.wait();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Job {
    Start,
    Stop,
    Restart,
}

/// How a unit tells that it has started.
enum Ready {
    /// dnsmasq writes it once it has its sockets.
    PidFile,
    Notification(Arc<Mutex<Vec<String>>>),
}

struct Unit {
    name: &'static str,
    ready: Ready,
    journal: PathBuf,
    /// Held during a job, so there is one at a time.
    process: Mutex<Option<Child>>,
    state: Mutex<State>,
}

struct State {
    active: &'static str,
    enabled: bool,
    starts: usize,
    recent_starts: VecDeque<Instant>,
}

impl Unit {
    fn new(name: &'static str, ready: Ready) -> Self {
        Self {
            name,
            ready,
            journal: format!("{SUITE_DIR}/{name}.log").into(),
            process: Mutex::new(None),
            state: Mutex::new(State {
                active: "inactive",
                enabled: false,
                starts: 0,
                recent_starts: VecDeque::new(),
            }),
        }
    }

    fn path(&self) -> String {
        unit_path(&self.name.replace('.', "_2e").replace('-', "_2d"))
    }

    /// Returns the result as systemd names it.
    fn run(&self, job: Job) -> &'static str {
        let mut process = self.process.lock().unwrap();
        let running = process
            .as_mut()
            .is_some_and(|child| child.try_wait().unwrap().is_none());
        if job == Job::Start && running {
            return "done";
        }
        if let Some(mut child) = process.take()
            && running
        {
            self.enter("deactivating");
            stop(&mut child);
        }
        if job == Job::Stop {
            self.enter("inactive");
            return "done";
        }
        self.enter("activating");
        *process = self.start();
        let started = process.is_some();
        self.enter(if started { "active" } else { "failed" });
        if started { "done" } else { "failed" }
    }

    fn enter(&self, active: &'static str) {
        self.state.lock().unwrap().active = active;
    }

    fn active(&self) -> &'static str {
        // During a job, the job keeps the state up to date.
        if let Ok(mut process) = self.process.try_lock()
            && let Some(child) = process.as_mut()
            && child.try_wait().unwrap().is_some()
        {
            self.enter("failed");
        }
        self.state.lock().unwrap().active
    }

    fn start(&self) -> Option<Child> {
        let mut journal = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.journal)
            .unwrap();
        {
            let mut state = self.state.lock().unwrap();
            let (burst, interval) = START_LIMIT;
            state.recent_starts.retain(|at| at.elapsed() < interval);
            if state.recent_starts.len() == burst {
                writeln!(journal, "== start request repeated too quickly").unwrap();
                return None;
            }
            state.recent_starts.push_back(Instant::now());
            state.starts += 1;
        }
        writeln!(journal, "== start").unwrap();
        self.ready.reset();
        let mut child = self
            .command()
            .stdin(Stdio::null())
            .stdout(journal.try_clone().unwrap())
            .stderr(journal.try_clone().unwrap())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + START_TIMEOUT;
        while Instant::now() < deadline {
            if let Some(status) = child.try_wait().unwrap() {
                writeln!(journal, "== {status}").unwrap();
                return None;
            }
            if self.ready.is_ready(&child) {
                return Some(child);
            }
            thread::sleep(Duration::from_millis(10));
        }
        writeln!(journal, "== not ready within {START_TIMEOUT:?}").unwrap();
        stop(&mut child);
        None
    }

    fn command(&self) -> Command {
        if self.name == DNSMASQ {
            // The configuration comes from /etc/dnsmasq.conf, as with the unit of Arch.
            let mut command = Command::new("dnsmasq");
            command
                .args(["--keep-in-foreground", "--user=dnsmasq"])
                .arg(format!("--pid-file={DNSMASQ_PID_FILE}"))
                .args(["--log-facility=-", "--log-queries"]);
            return command;
        }
        // What `packaging/dns-manager.service` asks for, without its sandbox.
        let mut command = Command::new("setpriv");
        command
            .args([
                "--reuid=dns-manager",
                "--regid=dns-manager",
                "--init-groups",
            ])
            .args(["--no-new-privs", "--bounding-set=-all", "--inh-caps=-all"])
            .args([
                PROGRAM,
                "daemon",
                "--config",
                "/etc/dns-manager/config.toml",
            ])
            .env("NOTIFY_SOCKET", NOTIFY_SOCKET);
        command
    }
}

impl Ready {
    fn reset(&self) {
        match self {
            // Emptied and not deleted, because dnsmasq deletes it when it ends well.
            Self::PidFile => drop(File::create(DNSMASQ_PID_FILE).unwrap()),
            Self::Notification(received) => received.lock().unwrap().clear(),
        }
    }

    fn is_ready(&self, child: &Child) -> bool {
        match self {
            Self::PidFile => fs::read_to_string(DNSMASQ_PID_FILE)
                .is_ok_and(|text| text.trim() == child.id().to_string()),
            Self::Notification(received) => {
                let received = received.lock().unwrap();
                received.iter().any(|message| message.contains("READY=1"))
            }
        }
    }
}

fn stop(child: &mut Child) {
    let pid = Pid::from_raw(child.id().try_into().unwrap()).unwrap();
    // It may have ended just now.
    let _ = kill_process(pid, Signal::TERM);
    let deadline = Instant::now() + STOP_TIMEOUT;
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            child.kill().unwrap();
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn unit_path(name: &str) -> String {
    format!("/org/freedesktop/systemd1/unit/{name}")
}

async fn serve(units: &Arc<[Unit; 2]>) -> zbus::Result<Connection> {
    let manager = Manager {
        units: Arc::clone(units),
        last_job: AtomicU32::new(0),
    };
    let mut builder = zbus::connection::Builder::address(&*format!("unix:path={BUS_SOCKET}"))?
        .serve_at("/org/freedesktop/systemd1", manager)?
        .serve_at(unit_path("missing"), UnitObject(None))?;
    for index in 0..units.len() {
        let object = UnitObject(Some((Arc::clone(units), index)));
        builder = builder.serve_at(units[index].path(), object)?;
    }
    builder.name("org.freedesktop.systemd1")?.build().await
}

struct Manager {
    units: Arc<[Unit; 2]>,
    last_job: AtomicU32,
}

impl Manager {
    fn index(&self, name: &str) -> fdo::Result<usize> {
        let found = self.units.iter().position(|unit| unit.name == name);
        found.ok_or_else(|| fdo::Error::FileNotFound(format!("Unit {name} not found.")))
    }

    async fn queue(
        &self,
        job: Job,
        name: &str,
        header: &Header<'_>,
        emitter: SignalEmitter<'_>,
    ) -> fdo::Result<OwnedObjectPath> {
        let index = self.index(name)?;
        let allowed = job == Job::Restart && name == DNSMASQ;
        if !allowed {
            require_root(emitter.connection(), header).await?;
        }
        let id = self.last_job.fetch_add(1, Ordering::Relaxed) + 1;
        let path = ObjectPath::try_from(format!("/org/freedesktop/systemd1/job/{id}")).unwrap();
        let units = Arc::clone(&self.units);
        let (name, emitter, job_path) = (name.to_owned(), emitter.to_owned(), path.clone());
        tokio::spawn(async move {
            let result = spawn_blocking(move || units[index].run(job)).await;
            let result = result.unwrap_or("failed");
            Self::job_removed(&emitter, id, job_path, &name, result).await
        });
        Ok(path.into())
    }
}

async fn require_root(connection: &Connection, header: &Header<'_>) -> fdo::Result<()> {
    let caller = header.sender().unwrap().to_owned();
    let bus = DBusProxy::new(connection).await?;
    match bus.get_connection_unix_user(caller.into()).await? {
        0 => Ok(()),
        uid => Err(fdo::Error::AccessDenied(format!(
            "not allowed to uid {uid}"
        ))),
    }
}

#[interface(name = "org.freedesktop.systemd1.Manager")]
impl Manager {
    fn subscribe(&self) {}

    fn load_unit(&self, name: &str) -> OwnedObjectPath {
        let path = self
            .index(name)
            .map_or_else(|_| unit_path("missing"), |index| self.units[index].path());
        ObjectPath::try_from(path).unwrap().into()
    }

    async fn start_unit(
        &self,
        name: &str,
        _mode: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> fdo::Result<OwnedObjectPath> {
        self.queue(Job::Start, name, &header, emitter).await
    }

    async fn stop_unit(
        &self,
        name: &str,
        _mode: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> fdo::Result<OwnedObjectPath> {
        self.queue(Job::Stop, name, &header, emitter).await
    }

    async fn restart_unit(
        &self,
        name: &str,
        _mode: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> fdo::Result<OwnedObjectPath> {
        self.queue(Job::Restart, name, &header, emitter).await
    }

    async fn enable_unit_files(
        &self,
        files: Vec<String>,
        _runtime: bool,
        _force: bool,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<(bool, Changes)> {
        self.set_enabled(true, &files, &header, connection).await?;
        Ok((true, Vec::new()))
    }

    async fn disable_unit_files(
        &self,
        files: Vec<String>,
        _runtime: bool,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> fdo::Result<Changes> {
        self.set_enabled(false, &files, &header, connection).await?;
        Ok(Vec::new())
    }

    fn reload(&self) {}

    #[zbus(signal)]
    async fn job_removed(
        emitter: &SignalEmitter<'_>,
        id: u32,
        job: ObjectPath<'_>,
        unit: &str,
        result: &str,
    ) -> zbus::Result<()>;
}

impl Manager {
    async fn set_enabled(
        &self,
        enabled: bool,
        files: &[String],
        header: &Header<'_>,
        connection: &Connection,
    ) -> fdo::Result<()> {
        require_root(connection, header).await?;
        for file in files {
            self.units[self.index(file)?].state.lock().unwrap().enabled = enabled;
        }
        Ok(())
    }
}

/// `None` stands for every unit that is not installed.
struct UnitObject(Option<(Arc<[Unit; 2]>, usize)>);

impl UnitObject {
    fn unit(&self) -> Option<&Unit> {
        self.0.as_ref().map(|(units, index)| &units[*index])
    }
}

#[interface(name = "org.freedesktop.systemd1.Unit")]
impl UnitObject {
    #[zbus(property)]
    fn load_state(&self) -> &str {
        self.unit().map_or("not-found", |_| "loaded")
    }

    #[zbus(property)]
    fn active_state(&self) -> &str {
        self.unit().map_or("inactive", Unit::active)
    }

    #[zbus(property)]
    fn unit_file_state(&self) -> &str {
        match self.unit().map(|unit| unit.state.lock().unwrap().enabled) {
            None => "",
            Some(true) => "enabled",
            Some(false) => "disabled",
        }
    }
}
