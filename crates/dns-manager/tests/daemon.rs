//! The real daemon below a temporary root, and the command line that talks to it.
//!
//! There is no system bus here, so the DNS subsystem can never apply anything. The daemon has to
//! serve its socket and say so.

use std::fs::{self, Permissions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use rustix::process::{Pid, Signal, geteuid, kill_process};
use serde_json::{Value, json};
use tempfile::TempDir;

const LIMIT: Duration = Duration::from_secs(20);
const NOBODY: &str = "65534";

fn is_root() -> bool {
    geteuid().is_root()
}

fn output_of(program: &str, args: &[&str]) -> String {
    let output = Command::new(program).args(args).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

/// The group of whoever [`Host::as_user`] is.
fn user_group() -> String {
    if is_root() {
        let entry = output_of("getent", &["group", NOBODY]);
        entry.split(':').next().unwrap().to_owned()
    } else {
        output_of("id", &["-gn"])
    }
}

/// A root directory with a configuration.
struct Host {
    dir: TempDir,
    program: PathBuf,
}

impl Host {
    fn new(config: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut program = assert_cmd::cargo::cargo_bin("dns-manager");
        for path in [
            "run/dns-manager",
            "var/lib/dns-manager",
            "etc/dns-manager",
            "etc/dnsmasq.d/dns-manager",
        ] {
            fs::create_dir_all(dir.path().join(path)).unwrap();
        }
        if is_root() {
            // Another user has to get to the program and to the socket.
            fs::set_permissions(dir.path(), Permissions::from_mode(0o755)).unwrap();
            let copy = dir.path().join("dns-manager");
            // Not by this process: a child that another test forks meanwhile would hold the copy
            // open for writing, and then it cannot be run.
            output_of("cp", &[program.to_str().unwrap(), copy.to_str().unwrap()]);
            program = copy;
        }
        let host = Self { dir, program };
        let runtime = host.path("run/dns-manager");
        fs::set_permissions(runtime, Permissions::from_mode(0o750)).unwrap();
        host.configure(config);
        host
    }

    /// Members of the user's group may use the socket.
    fn standard() -> Self {
        Self::new(&config("root"))
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.dir.path().join(relative)
    }

    fn socket(&self) -> PathBuf {
        self.path("run/dns-manager/control.sock")
    }

    fn configure(&self, text: &str) {
        fs::write(self.path("etc/dns-manager/config.toml"), text).unwrap();
    }

    fn command(&self, args: &[&str]) -> Command {
        self.wrapped(&[], args)
    }

    fn wrapped(&self, wrapper: &[&str], args: &[&str]) -> Command {
        let mut command = match wrapper {
            [] => Command::new(&self.program),
            [first, rest @ ..] => {
                let mut command = Command::new(first);
                command.args(rest).arg(&self.program);
                command
            }
        };
        command
            .arg("--root")
            .arg(self.dir.path())
            .args(args)
            .env("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/nonexistent")
            .env_remove("NOTIFY_SOCKET");
        command
    }

    fn cli(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    /// Runs a command as a user who is not root.
    fn as_user(&self, args: &[&str]) -> Output {
        let setpriv = [
            "setpriv",
            "--reuid",
            NOBODY,
            "--regid",
            NOBODY,
            "--clear-groups",
        ];
        let wrapper: &[&str] = if is_root() { &setpriv } else { &[] };
        self.wrapped(wrapper, args).output().unwrap()
    }

    fn start(&self) -> Daemon<'_> {
        let daemon = self.start_with(&[]);
        daemon.wait_for("READY=1");
        daemon
    }

    fn start_with(&self, wrapper: &[&str]) -> Daemon<'_> {
        let path = self.path("notify");
        if path.exists() {
            fs::remove_file(&path).unwrap();
        }
        let notifications = UnixDatagram::bind(&path).unwrap();
        notifications.set_read_timeout(Some(LIMIT)).unwrap();
        let child = self
            .wrapped(wrapper, &["daemon"])
            .env("NOTIFY_SOCKET", &path)
            .stdin(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        Daemon {
            host: self,
            child,
            notifications,
        }
    }

    fn state(&self) -> Value {
        let text = fs::read_to_string(self.path("var/lib/dns-manager/state.json")).unwrap();
        serde_json::from_str(&text).unwrap()
    }
}

fn config(admin_group: &str) -> String {
    let group = user_group();
    format!(
        "[network]\nadvertised_address = \"192.0.2.9\"\n\
         [access]\nsocket_group = \"{group}\"\nadmin_group = \"{admin_group}\"\n\
         [[zones]]\nname = \"myapp.test\"\n"
    )
}

struct Daemon<'a> {
    host: &'a Host,
    child: Child,
    notifications: UnixDatagram,
}

impl Daemon<'_> {
    /// The first notification that contains `text`. Fails if there is none in time.
    fn wait_for(&self, text: &str) -> String {
        let mut buffer = [0; 4096];
        loop {
            let length = match self.notifications.recv(&mut buffer) {
                Ok(length) => length,
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => panic!("no notification with {text}: {error}"),
            };
            let message = String::from_utf8(buffer[..length].to_vec()).unwrap();
            if message.contains(text) {
                return message;
            }
        }
    }

    fn signal(&self, signal: Signal) {
        let pid = Pid::from_raw(self.child.id().try_into().unwrap()).unwrap();
        kill_process(pid, signal).unwrap();
    }

    /// The exit code, and everything it logged.
    fn wait(mut self) -> (Option<i32>, String) {
        let mut log = String::new();
        let mut stderr = self.child.stderr.take().unwrap();
        stderr.read_to_string(&mut log).unwrap();
        (self.child.wait().unwrap().code(), log)
    }

    /// Sends bytes to the control socket, and returns the HTTP status and the body.
    fn send(&self, request: &[u8]) -> (u16, Value) {
        let mut stream = UnixStream::connect(self.host.socket()).unwrap();
        stream.set_read_timeout(Some(LIMIT)).unwrap();
        // The daemon may refuse a request before it has read all of it.
        let _ = stream.write_all(request);
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        let (head, body) = response.split_once("\r\n\r\n").unwrap();
        assert!(head.contains("content-type: application/json"), "{head}");
        let status = head.split(' ').nth(1).unwrap().parse().unwrap();
        (status, serde_json::from_str(body).unwrap())
    }
}

impl Drop for Daemon<'_> {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).unwrap()
}

fn data(output: &Output) -> Value {
    assert!(output.status.success(), "{output:?}");
    let mut envelope: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["ok"], true);
    envelope["data"].take()
}

/// Puts a pipe in place of the configuration, so that whoever reads it waits for [`feed`].
fn hold_config(host: &Host) -> PathBuf {
    let path = host.path("etc/dns-manager/config.toml");
    fs::remove_file(&path).unwrap();
    output_of("mkfifo", &["-m", "666", path.to_str().unwrap()]);
    path
}

/// Checks a failure of a `--json` command, on both outputs.
fn assert_failure(output: &Output, exit: i32, code: &str) -> Value {
    assert_eq!(output.status.code(), Some(exit), "{output:?}");
    let mut envelope: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["ok"], false);
    assert_eq!(envelope["error"]["code"], code);
    assert!(stderr(output).starts_with(&format!("error[{code}]: ")));
    envelope["error"].take()
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

#[test]
fn a_daemon_that_cannot_apply_serves_its_socket_and_says_why() {
    let host = Host::standard();
    let daemon = host.start_with(&["sh", "-c", "umask 000; exec \"$@\"", "sh"]);
    let ready = daemon.wait_for("READY=1");
    assert!(!ready.contains("STATUS="), "{ready}");
    daemon.wait_for("STATUS=reconciling");

    let gid: u32 = output_of("getent", &["group", &user_group()])
        .split(':')
        .nth(2)
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(mode(&host.socket()), 0o660);
    assert_eq!(fs::metadata(host.socket()).unwrap().gid(), gid);
    let runtime = host.path("run/dns-manager");
    assert_eq!(mode(&runtime), 0o750);
    assert_eq!(fs::metadata(&runtime).unwrap().gid(), gid);

    daemon.wait_for("STATUS=degraded");
    let output = host.as_user(&["status", "--json"]);
    let status = data(&output);
    let direct = daemon.send(b"GET /v1/status HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert_eq!(direct, (200, json!({ "ok": true, "data": status })));
    assert_eq!(status["daemon"]["state"], "degraded");
    assert_eq!(status["zones"][0]["dns"], "failed");
    assert_eq!(status["subsystems"]["dns"]["last_result"], "failed");

    let output = host.as_user(&["status"]);
    assert!(output.status.success());
    let text = stdout(&output);
    assert!(text.starts_with("State      degraded, up "), "{text}");
    assert!(text.contains("192.0.2.9 (configured override)"), "{text}");
    assert!(text.contains("myapp.test  failed"), "{text}");
    assert_eq!(stderr(&output), "");
}

#[test]
fn every_answer_is_an_envelope() {
    let host = Host::standard();
    let daemon = host.start();
    daemon.wait_for("STATUS=degraded");
    // A reload would now lead to another revision.
    host.configure(&format!("{}[dns]\nrecord_ttl = 5\n", config("root")));
    let large = "x".repeat(65_537);
    let chunk = format!("{:x}\r\n{large}\r\n0\r\n\r\n", large.len());
    let cases = [
        ("GET /v1/version", "", "", 200, ""),
        ("GET /", "", "", 404, "not-found"),
        ("GET /v1/status/x", "", "", 404, "not-found"),
        ("DELETE /v1/status", "", "", 405, "invalid-request"),
        ("GET /v1/reload", "", "", 405, "invalid-request"),
        ("POST /v1/doctor", "", "", 405, "invalid-request"),
        (
            "POST /v1/reload",
            "Content-Length: 65537\r\n",
            large.as_str(),
            413,
            "invalid-request",
        ),
        (
            "POST /v1/reload",
            "Transfer-Encoding: chunked\r\n",
            chunk.as_str(),
            413,
            "invalid-request",
        ),
        (
            "GET /v1/status",
            "Transfer-Encoding: chunked\r\n",
            "nonsense\r\n",
            400,
            "invalid-request",
        ),
    ];
    for (request, header, body, status, code) in cases {
        let request = format!("{request} HTTP/1.1\r\nHost: x\r\n{header}\r\n{body}");
        let (found, envelope) = daemon.send(request.as_bytes());
        let start = &request[..40.min(request.len())];
        assert_eq!(found, status, "{start}: {envelope}");
        if code.is_empty() {
            assert_eq!(envelope["ok"], true, "{start}");
        } else {
            assert_eq!(envelope["ok"], false, "{start}");
            assert_eq!(envelope["error"]["code"], code, "{start}");
            assert!(envelope["error"]["message"].is_string(), "{start}");
        }
    }
    assert_eq!(host.state()["revision"], 1, "nothing was reloaded");
}

#[test]
fn doctor_reports_to_every_member() {
    let host = Host::standard();
    let output = host.cli(&["doctor", "--json"]);
    let error = assert_failure(&output, 6, "daemon-unreachable");
    assert!(error["hint"].as_str().unwrap().contains("systemctl start"));

    let daemon = host.start();
    daemon.wait_for("STATUS=degraded");
    let output = host.as_user(&["doctor", "--json"]);
    // The DNS subsystem cannot work here, and that is what the report has to say.
    assert_eq!(output.status.code(), Some(5), "{output:?}");
    let envelope: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["ok"], true);
    assert_eq!(envelope["data"]["severity"], "fail");
    let check = |id: &str| {
        let checks = envelope["data"]["checks"].as_array().unwrap();
        checks.iter().find(|check| check["id"] == id).unwrap()
    };
    assert_eq!(check("units")["severity"], "warn");
    assert_eq!(check("state")["severity"], "fail");
    // No test machine has the configured address, which is from a documentation range.
    assert_eq!(check("address")["severity"], "warn");

    let output = host.as_user(&["doctor"]);
    assert_eq!(output.status.code(), Some(5), "{output:?}");
    let text = stdout(&output);
    assert!(
        text.contains("\nFAIL     state         revision "),
        "{text}"
    );
    assert!(text.contains(" failed, "), "{text}");
    assert_eq!(stderr(&output), "");
}

#[test]
fn only_admins_may_reload() {
    let host = Host::standard();
    let _daemon = host.start();
    let output = host.as_user(&["reload", "--json"]);
    let error = assert_failure(&output, 3, "forbidden");
    assert!(error["hint"].as_str().unwrap().contains("`root`"));
    let output = host.as_user(&["reload"]);
    assert_eq!(output.status.code(), Some(3));
    assert_eq!(stdout(&output), "");
    assert!(stderr(&output).contains("\nhint: "));

    let host = Host::new(&config(&user_group()));
    let _daemon = host.start();
    let output = host.as_user(&["reload"]);
    assert!(output.status.success(), "{output:?}");
}

#[test]
fn strangers_are_refused_even_if_they_reach_the_socket() {
    let text = config("root").replace(&format!("\"{}\"", user_group()), "\"root\"");
    let host = Host::new(&text);
    let daemon = host.start();
    if is_root() {
        let error = assert_failure(&host.as_user(&["status", "--json"]), 3, "forbidden");
        assert!(error["hint"].as_str().unwrap().contains("-aG root"));
        for (path, mode) in [
            (host.path("run/dns-manager"), 0o755),
            (host.socket(), 0o666),
        ] {
            fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
        }
    }
    for args in [["status", "--json"], ["reload", "--json"]] {
        let error = assert_failure(&host.as_user(&args), 3, "forbidden");
        assert_eq!(error["message"], "you may not use the control socket");
    }
    // The version of the command itself is no secret.
    let output = host.as_user(&["version", "--json"]);
    let versions = data(&output);
    assert_eq!(versions["daemon"], Value::Null);
    assert_eq!(versions["daemon_error"]["code"], "forbidden");

    daemon.signal(Signal::TERM);
    let (_, log) = daemon.wait();
    let complaint = "only root can use the control socket: cannot give";
    assert_eq!(log.contains(complaint), !is_root(), "{log}");
}

#[test]
fn a_reload_replaces_the_configuration_or_keeps_it() {
    let host = Host::new(&config(&user_group()));
    let daemon = host.start();
    daemon.wait_for("STATUS=degraded");
    let revision = |report: &Value| report["revision"].as_u64().unwrap();

    let report = data(&host.cli(&["reload", "--json"]));
    let before = revision(&report);
    assert_eq!(
        report,
        json!({ "revision": before, "changed": false, "restart_required": [] })
    );
    let reloading = daemon.wait_for("RELOADING=1");
    assert!(reloading.contains("\nMONOTONIC_USEC="), "{reloading}");
    daemon.wait_for("READY=1");

    let more = "[[zones]]\nname = \"other.test\"\n";
    host.configure(&format!("{}{more}", config("root")));
    let output = host.cli(&["reload"]);
    let expected = format!("Configuration reloaded, now at revision {}.\n", before + 1);
    assert_eq!(stdout(&output), expected);
    daemon.wait_for("READY=1");
    let status = data(&host.cli(&["status", "--json"]));
    assert_eq!(status["zones"][1]["name"], "other.test");

    // The admin group is `root` now, so only root can still ask for a reload.
    host.configure("[[zones]]\nname = \"no spaces.test\"\n");
    if is_root() {
        let output = host.cli(&["reload", "--json"]);
        let error = assert_failure(&output, 2, "invalid-config");
        let message = error["message"].as_str().unwrap();
        assert!(message.starts_with("zones[0].name: "), "{message}");
        assert!(error["hint"].as_str().unwrap().contains("config.toml"));
    } else {
        assert_failure(&host.cli(&["reload", "--json"]), 3, "forbidden");
        daemon.signal(Signal::HUP);
    }
    daemon.wait_for("READY=1");
    let kept = data(&host.cli(&["status", "--json"]));
    assert_eq!(kept["zones"], status["zones"]);
    let warnings = kept["warnings"].as_array().unwrap();
    assert!(warnings.iter().any(|w| w["id"] == "config-reload-failed"));
}

/// The file with the inherited servers may appear after the start, but not after a reload.
#[test]
fn inherited_upstreams_without_a_source_fail_a_reload_but_not_the_start() {
    let host = Host::new(&config(&user_group()));
    let daemon = host.start();
    daemon.wait_for("STATUS=degraded");
    let before = data(&host.cli(&["status", "--json"]));
    let inherit = format!("dns.upstreams = \"inherit\"\n{}", config(&user_group()));
    host.configure(&inherit);
    let output = host.cli(&["reload", "--json"]);
    let error = assert_failure(&output, 2, "invalid-config");
    let message = error["message"].as_str().unwrap();
    assert!(message.starts_with("dns.upstreams: "), "{message}");
    let hint = error["hint"].as_str().unwrap();
    assert!(hint.contains("start systemd-resolved"), "{hint}");
    assert!(hint.contains("still in use"), "{hint}");
    let kept = data(&host.cli(&["status", "--json"]));
    assert_eq!(kept["daemon"]["revision"], before["daemon"]["revision"]);
    let warnings = kept["warnings"].as_array().unwrap();
    assert!(warnings.iter().any(|w| w["id"] == "config-reload-failed"));
    drop(daemon);

    let daemon = host.start();
    daemon.wait_for("STATUS=degraded");
    let status = data(&host.cli(&["status", "--json"]));
    let error = &status["subsystems"]["dns"]["last_error"];
    assert_eq!(error["code"], "invalid-config", "{status}");

    let source = host.path("run/systemd/resolve/resolv.conf");
    fs::create_dir_all(source.parent().unwrap()).unwrap();
    fs::write(source, "nameserver 192.0.2.53\n").unwrap();
    data(&host.cli(&["reload", "--json"]));
}

#[test]
fn the_hangup_signal_reloads_too() {
    let host = Host::standard();
    let daemon = host.start();
    daemon.wait_for("STATUS=degraded");
    let text = config("root").replace(&format!("\"{}\"", user_group()), "\"adm\"");
    host.configure(&format!(
        "[daemon]\nlog_level = \"warn\"\n[lifecycle]\napply_timeout = \"9s\"\n{text}"
    ));
    daemon.signal(Signal::HUP);
    daemon.wait_for("RELOADING=1");
    daemon.wait_for("READY=1");
    // The new group only counts after a restart.
    assert!(host.as_user(&["status"]).status.success());
    daemon.signal(Signal::TERM);
    let (code, log) = daemon.wait();
    assert_eq!(code, Some(0));
    assert!(
        log.contains(r#"keys=["access.socket_group", "lifecycle.apply_timeout"]"#),
        "{log}"
    );
    assert!(!log.contains("stopping"), "{log}");
}

#[test]
fn one_instance_stops_cleanly_and_comes_back_as_the_same_node() {
    let host = Host::standard();
    let daemon = host.start();
    daemon.wait_for("STATUS=degraded");

    let output = host.cli(&["daemon"]);
    assert_eq!(output.status.code(), Some(3));
    assert!(stderr(&output).contains("daemon.lock"));
    let before = data(&host.as_user(&["status", "--json"]));

    // Neither a silent client nor half a request may hold up the end for long.
    let _silent = UnixStream::connect(host.socket()).unwrap();
    let mut half = UnixStream::connect(host.socket()).unwrap();
    half.write_all(b"GET /v1/status HT").unwrap();
    let asked = Instant::now();
    daemon.signal(Signal::TERM);
    daemon.wait_for("STOPPING=1");
    let (code, log) = daemon.wait();
    assert_eq!(code, Some(0), "{log}");
    assert!(asked.elapsed() < Duration::from_secs(4), "{log}");
    assert!(!host.socket().exists());
    let error = assert_failure(
        &host.as_user(&["status", "--json"]),
        6,
        "daemon-unreachable",
    );
    assert!(error["hint"].as_str().unwrap().contains("systemctl start"));

    // This time it has no chance to clean up.
    let daemon = host.start();
    daemon.signal(Signal::KILL);
    daemon.wait();
    assert!(host.socket().exists());
    assert_failure(
        &host.as_user(&["status", "--json"]),
        6,
        "daemon-unreachable",
    );

    let _daemon = host.start();
    let after = data(&host.as_user(&["status", "--json"]));
    assert_eq!(after["node"]["id"], before["node"]["id"]);
    assert_eq!(after["daemon"]["revision"], before["daemon"]["revision"]);
}

#[test]
fn what_cannot_be_used_is_reported_and_left_alone() {
    let host = Host::new("[dns]\nrecord_ttl = \"soon\"\n");
    let output = host.cli(&["daemon"]);
    assert_eq!(output.status.code(), Some(2));
    let text = stderr(&output);
    assert!(
        text.starts_with("error[invalid-config]: dns.record_ttl: "),
        "{text}"
    );
    assert!(!host.path("run/dns-manager/daemon.lock").exists());

    let host = Host::standard();
    let state = host.path("var/lib/dns-manager/state.json");
    fs::create_dir(&state).unwrap();
    let output = host.cli(&["daemon"]);
    // Not 2 or 3, after which systemd would not try again.
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("state.json"), "{output:?}");
    let files = fs::read_dir(state.parent().unwrap()).unwrap();
    assert_eq!(files.count(), 1);
    assert!(!host.socket().exists());
}

#[test]
fn a_hangup_during_startup_becomes_a_reload() {
    let host = Host::standard();
    let path = hold_config(&host);
    let daemon = host.start_with(&[]);
    // Returns once the daemon has opened the other end.
    let mut pipe = fs::File::options().write(true).open(&path).unwrap();
    daemon.signal(Signal::HUP);
    fs::remove_file(&path).unwrap();
    host.configure(&format!(
        "{}[[zones]]\nname = \"new.test\"\n",
        config("root")
    ));
    pipe.write_all(config("root").as_bytes()).unwrap();
    drop(pipe);

    daemon.wait_for("READY=1");
    daemon.wait_for("RELOADING=1");
    daemon.wait_for("READY=1");
    let status = data(&host.as_user(&["status", "--json"]));
    assert_eq!(status["zones"][1]["name"], "new.test");
}

#[test]
fn a_reload_that_ends_during_the_stop_does_not_look_like_a_start() {
    let host = Host::new(&config(&user_group()));
    let daemon = host.start();
    daemon.wait_for("STATUS=degraded");
    let path = hold_config(&host);
    let mut reload = host.command(&["reload"]);
    let reload = reload.stderr(Stdio::piped()).spawn().unwrap();
    let mut pipe = fs::File::options().write(true).open(&path).unwrap();
    daemon.wait_for("RELOADING=1");
    daemon.signal(Signal::TERM);
    daemon.wait_for("STOPPING=1");
    pipe.write_all(config("root").as_bytes()).unwrap();
    drop(pipe);

    let output = reload.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(6), "{output:?}");
    assert!(stderr(&output).contains("the daemon is stopping"));
    let late = daemon.notifications.try_clone().unwrap();
    assert_eq!(daemon.wait().0, Some(0));
    late.set_nonblocking(true).unwrap();
    assert!(late.recv(&mut [0; 64]).is_err());
}

#[test]
fn idle_connections_of_a_user_are_limited_but_not_those_of_root() {
    let host = Host::standard();
    let _daemon = host.start();
    let idle: Vec<_> = (0..16)
        .map(|_| UnixStream::connect(host.socket()).unwrap())
        .collect();
    let output = host.cli(&["status", "--json"]);
    if is_root() {
        data(&output);
    } else {
        assert_failure(&output, 6, "daemon-unreachable");
    }
    drop(idle);
}

#[test]
fn only_the_owner_of_the_state_may_run_the_daemon() {
    let host = Host::standard();
    let state = host.path("var/lib/dns-manager");
    if is_root() {
        output_of("chown", &[NOBODY, state.to_str().unwrap()]);
    } else {
        fs::remove_dir(&state).unwrap();
        std::os::unix::fs::symlink("/usr", &state).unwrap();
    }
    let output = host.cli(&["daemon"]);
    assert_eq!(output.status.code(), Some(3));
    assert!(stderr(&output).contains("hint: start it with `sudo systemctl start dns-manager`"));
    assert!(!host.path("run/dns-manager/daemon.lock").exists());
}
