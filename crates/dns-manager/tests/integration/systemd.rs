//! A stand-in for systemd: a private system bus, and just enough of systemd's bus interface to
//! start, stop, reload, restart, and enable three real services.
//!
//! It is not systemd. It reads no unit files, applies no sandboxing, and does not restart what
//! fails. What it runs for each service follows the unit of that service. It does copy two rules
//! that the daemon has to live with: a service may start only 5 times in 10 seconds, and Caddy 10
//! times in 4 hours as with the unit of Arch, and a caller other than root may only do what
//! `packaging/50-dns-manager.rules` allows.

use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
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
pub const CADDY: &str = "caddy.service";

/// The user `dns-manager` of the fixtures.
const SERVICE_UID: u32 = 801;
const CADDYFILE: &str = "/etc/caddy/Caddyfile";
/// As the unit of Caddy sets it, which has its data in `/var/lib/caddy` this way.
const CADDY_ENV: [(&str, &str); 4] = [
    ("HOME", "/var/lib/caddy"),
    ("XDG_DATA_HOME", "/var/lib"),
    ("XDG_CONFIG_HOME", "/etc"),
    ("PATH", "/usr/local/bin:/usr/bin:/bin"),
];
/// Caddy says that it is ready like the daemon does, but on its own socket.
const CADDY_NOTIFY_SOCKET: &str = "/run/systemd/notify-caddy";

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
/// `TimeoutStopSec=` of Caddy, which waits for open event streams when asked to stop.
const CADDY_STOP_TIMEOUT: Duration = Duration::from_secs(5);
const RELOAD_TIMEOUT: Duration = Duration::from_secs(30);
/// systemd's `DefaultStartLimitBurst=` and `DefaultStartLimitIntervalSec=`.
const START_LIMIT: (usize, Duration) = (5, Duration::from_secs(10));
/// The limit that Arch's unit of Caddy sets for itself.
const CADDY_START_LIMIT: (usize, Duration) = (10, Duration::from_secs(14400));

type Changes = Vec<(String, String, String)>;

pub struct Systemd {
    units: Arc<[Unit; 3]>,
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

        let units = Arc::new([
            Unit::new(DNSMASQ, Ready::PidFile),
            Unit::new(DAEMON, Ready::Notification(listen(NOTIFY_SOCKET))),
            Unit::new(CADDY, Ready::Notification(listen(CADDY_NOTIFY_SOCKET))),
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

    /// As if the package of the unit were not installed, or were installed again.
    pub fn set_installed(&self, unit: &str, installed: bool) {
        let unit = self.unit(unit);
        unit.installed.store(installed, Ordering::Relaxed);
    }

    /// How often the unit was told to read its configuration again.
    pub fn reloads(&self, unit: &str) -> usize {
        self.unit(unit).state.lock().unwrap().reloads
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
    Reload,
    ReloadOrRestart,
}

/// How a unit tells that it has started.
enum Ready {
    /// dnsmasq writes it once it has its sockets.
    PidFile,
    Notification(Arc<Mutex<Vec<String>>>),
}

struct Unit {
    name: &'static str,
    installed: AtomicBool,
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
    reloads: usize,
    recent_starts: VecDeque<Instant>,
}

impl Unit {
    fn new(name: &'static str, ready: Ready) -> Self {
        Self {
            name,
            installed: AtomicBool::new(true),
            ready,
            journal: format!("{SUITE_DIR}/{name}.log").into(),
            process: Mutex::new(None),
            state: Mutex::new(State {
                active: "inactive",
                enabled: false,
                starts: 0,
                reloads: 0,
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
        if job == Job::Reload || (job == Job::ReloadOrRestart && running) {
            // A service that does not run cannot be reloaded, and one whose reload fails runs on.
            if !running {
                return "failed";
            }
            self.enter("reloading");
            let reloaded = self.reload();
            self.enter("active");
            return if reloaded { "done" } else { "failed" };
        }
        if let Some(mut child) = process.take()
            && running
        {
            self.enter("deactivating");
            stop(&mut child, self.stop_timeout());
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
        let mut journal = self.journal();
        {
            let mut state = self.state.lock().unwrap();
            let (burst, interval) = if self.name == CADDY {
                CADDY_START_LIMIT
            } else {
                START_LIMIT
            };
            state.recent_starts.retain(|at| at.elapsed() < interval);
            if state.recent_starts.len() == burst {
                writeln!(journal, "== start request repeated too quickly").unwrap();
                return None;
            }
            state.recent_starts.push_back(Instant::now());
            state.starts += 1;
        }
        writeln!(journal, "== start").unwrap();
        // `ExecStartPre=` of Caddy.
        if self.name == CADDY
            && !run_to_end(
                caddy(&["validate", "--config", CADDYFILE]),
                &journal,
                START_TIMEOUT,
            )
        {
            return None;
        }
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
        stop(&mut child, self.stop_timeout());
        None
    }

    fn journal(&self) -> File {
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.journal)
            .unwrap()
    }

    fn stop_timeout(&self) -> Duration {
        if self.name == CADDY {
            CADDY_STOP_TIMEOUT
        } else {
            STOP_TIMEOUT
        }
    }

    /// `ExecReload=`. Only Caddy has one here.
    fn reload(&self) -> bool {
        if self.name != CADDY {
            return false;
        }
        self.state.lock().unwrap().reloads += 1;
        let mut journal = self.journal();
        writeln!(journal, "== reload").unwrap();
        let succeeded = run_to_end(
            caddy(&["reload", "--config", CADDYFILE, "--force"]),
            &journal,
            RELOAD_TIMEOUT,
        );
        writeln!(journal, "== reload succeeded: {succeeded}").unwrap();
        succeeded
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
        if self.name == CADDY {
            let mut command = caddy(&["run", "--environ", "--config", CADDYFILE]);
            command.env("NOTIFY_SOCKET", CADDY_NOTIFY_SOCKET);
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
            .env("NOTIFY_SOCKET", NOTIFY_SOCKET)
            .env("HOME", "/var/lib/dns-manager");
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

/// The socket of `sd_notify`, and what arrived on it.
fn listen(path: &str) -> Arc<Mutex<Vec<String>>> {
    let notifications = Arc::new(Mutex::new(Vec::new()));
    let socket = UnixDatagram::bind(path).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o777)).unwrap();
    let received = Arc::clone(&notifications);
    // Always reads, because a full queue would block the sender.
    thread::spawn(move || {
        let mut buffer = [0; 4096];
        while let Ok(length) = socket.recv(&mut buffer) {
            let message = String::from_utf8_lossy(&buffer[..length]).into_owned();
            received.lock().unwrap().push(message);
        }
    });
    notifications
}

/// `caddy` as its unit runs it: as the user `caddy`, which may listen on ports 80 and 443.
fn caddy(args: &[&str]) -> Command {
    let mut command = Command::new("setpriv");
    command
        .args(["--reuid=caddy", "--regid=caddy", "--init-groups"])
        .args([
            "--inh-caps=+net_bind_service",
            "--ambient-caps=+net_bind_service",
        ])
        .arg("caddy")
        .args(args)
        .env_clear()
        .envs(CADDY_ENV);
    command
}

/// Whether the command succeeded within the limit.
fn run_to_end(mut command: Command, journal: &File, limit: Duration) -> bool {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(journal.try_clone().unwrap())
        .stderr(journal.try_clone().unwrap())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + limit;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status.success();
        }
        if Instant::now() > deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            return false;
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn stop(child: &mut Child, limit: Duration) {
    let pid = Pid::from_raw(child.id().try_into().unwrap()).unwrap();
    // It may have ended just now.
    let _ = kill_process(pid, Signal::TERM);
    let deadline = Instant::now() + limit;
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

async fn serve(units: &Arc<[Unit; 3]>) -> zbus::Result<Connection> {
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
    units: Arc<[Unit; 3]>,
    last_job: AtomicU32,
}

impl Manager {
    fn index(&self, name: &str) -> fdo::Result<usize> {
        let found = self
            .units
            .iter()
            .position(|unit| unit.name == name && unit.installed.load(Ordering::Relaxed));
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
        authorize(emitter.connection(), header, job, name).await?;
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

async fn caller_uid(connection: &Connection, header: &Header<'_>) -> fdo::Result<u32> {
    let caller = header.sender().unwrap().to_owned();
    let bus = DBusProxy::new(connection).await?;
    bus.get_connection_unix_user(caller.into()).await
}

async fn require_root(connection: &Connection, header: &Header<'_>) -> fdo::Result<()> {
    match caller_uid(connection, header).await? {
        0 => Ok(()),
        uid => Err(denied(uid)),
    }
}

/// Root may do anything. The daemon may do what the polkit rule in `packaging/` allows it.
async fn authorize(
    connection: &Connection,
    header: &Header<'_>,
    job: Job,
    unit: &str,
) -> fdo::Result<()> {
    let uid = caller_uid(connection, header).await?;
    let managed = unit == DNSMASQ || unit == CADDY;
    let verb = matches!(job, Job::Reload | Job::Restart | Job::ReloadOrRestart);
    if uid == 0 || (uid == SERVICE_UID && managed && verb) {
        Ok(())
    } else {
        Err(denied(uid))
    }
}

fn denied(uid: u32) -> fdo::Error {
    fdo::Error::AccessDenied(format!("not allowed to uid {uid}"))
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

    async fn reload_unit(
        &self,
        name: &str,
        _mode: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> fdo::Result<OwnedObjectPath> {
        self.queue(Job::Reload, name, &header, emitter).await
    }

    async fn reload_or_restart_unit(
        &self,
        name: &str,
        _mode: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> fdo::Result<OwnedObjectPath> {
        self.queue(Job::ReloadOrRestart, name, &header, emitter)
            .await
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
struct UnitObject(Option<(Arc<[Unit; 3]>, usize)>);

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
