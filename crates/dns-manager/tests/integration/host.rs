//! The machine that dns-manager runs on. Its `/etc`, `/run`, and `/var/lib` exist only in memory.

use std::collections::BTreeMap;
use std::fmt::Display;
use std::fs::{self, Permissions};
use std::net::{Ipv4Addr, TcpListener, UdpSocket};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use hickory_resolver::proto::op::ResponseCode;
use hickory_resolver::proto::rr::RecordType;
use serde_json::Value;

use crate::lan::{Answer, INTERFACE, Lan, Machine};
use crate::systemd::{DAEMON, DNSMASQ, Job, Systemd};

/// Files of the suite itself.
pub const SUITE_DIR: &str = "/run/suite";
/// The program under test, where every user can run it.
pub const PROGRAM: &str = "/run/suite/dns-manager";
pub const CONFIG: &str = "/etc/dns-manager/config.toml";
pub const DNSMASQ_CONF: &str = "/etc/dnsmasq.conf";
pub const DROP_IN: &str = "/etc/dnsmasq.d/dns-manager/dns-manager.conf";
pub const STATE: &str = "/var/lib/dns-manager/state.json";
pub const SOCKET: &str = "/run/dns-manager/control.sock";

/// The Zone every scenario starts with.
pub const ZONE: &str = "myapp.test";
pub const TTL: u32 = 7;

const POLL: Duration = Duration::from_secs(1);
const DEBOUNCE: Duration = Duration::from_millis(500);
/// The shortest the daemon accepts.
const MIN_APPLY: Duration = Duration::from_secs(5);
/// For the restart of dnsmasq and the checks around it, on a busy machine.
const APPLY: Duration = Duration::from_secs(4);
/// How long the daemon may take from a change of the network to correct answers: one poll with its
/// confirmation, and one apply window with the apply itself.
pub const ADDRESS_CHANGE_WINDOW: Duration = POLL
    .saturating_add(DEBOUNCE)
    .saturating_add(MIN_APPLY)
    .saturating_add(APPLY);
/// Enough for a failed apply, its rollback, and the retry after it.
pub const APPLY_LIMIT: Duration = Duration::from_secs(40);
/// Longer than any command waits for the daemon.
const COMMAND_LIMIT: &str = "60";
const CHECK_INTERVAL: Duration = Duration::from_millis(100);

const PASSWD: &str = "\
root:x:0:0::/:/bin/sh
dnsmasq:x:800:800::/:/bin/false
dns-manager:x:801:801::/var/lib/dns-manager:/bin/false
operator:x:1001:1001::/:/bin/sh
admin:x:1002:1002::/:/bin/sh
stranger:x:1003:1003::/:/bin/sh
";
const GROUP: &str = "\
root:x:0:
dnsmasq:x:800:
dns-manager:x:801:operator,admin
wheel:x:900:admin
operator:x:1001:
admin:x:1002:
stranger:x:1003:
";
/// What an administrator could have: a byte that is not UTF-8, and no newline at the end.
const ORIGINAL_DNSMASQ_CONF: &[u8] =
    b"# caf\xe9: settings of this host\n#port=5353\ndomain-needed\n\
address=/printer.lan/10.77.0.9\nbogus-priv";

#[derive(Debug, Clone, Copy)]
pub enum User {
    Root,
    /// Member of the socket group.
    Operator,
    /// Member of the socket group and of the admin group.
    Admin,
    /// Member of neither.
    Stranger,
    /// The one the daemon runs as.
    Service,
}

impl User {
    const fn name(self) -> &'static str {
        match self {
            Self::Root => "root",
            Self::Operator => "operator",
            Self::Admin => "admin",
            Self::Stranger => "stranger",
            Self::Service => "dns-manager",
        }
    }
}

pub struct Host {
    pub systemd: Systemd,
    pub lan: Lan,
    /// The sockets of systemd-resolved, which dnsmasq has to live with.
    _resolved: (UdpSocket, TcpListener),
}

impl Host {
    /// A host with dnsmasq and dns-manager installed, and neither running.
    pub fn new() -> Self {
        // The dynamic linker of every program needs it.
        let linker_cache = fs::read("/etc/ld.so.cache").ok();
        for dir in ["/run", "/etc", "/var/lib"] {
            mount(&["-t", "tmpfs", "-o", "mode=755", "tmpfs", dir]);
        }
        if let Some(cache) = linker_cache {
            fs::write("/etc/ld.so.cache", cache).unwrap();
        }
        fs::write("/etc/passwd", PASSWD).unwrap();
        fs::write("/etc/group", GROUP).unwrap();
        fs::write("/etc/hosts", "127.0.0.1 localhost\n").unwrap();
        fs::write(DNSMASQ_CONF, ORIGINAL_DNSMASQ_CONF).unwrap();
        fs::create_dir(SUITE_DIR).unwrap();
        fs::write(PROGRAM, "").unwrap();
        mount(&["--bind", env!("CARGO_BIN_EXE_dns-manager"), PROGRAM]);
        // systemd does this, from `RuntimeDirectory=`.
        let runtime_dir = Path::new(SOCKET).parent().unwrap();
        fs::create_dir(runtime_dir).unwrap();
        fs::set_permissions(runtime_dir, Permissions::from_mode(0o750)).unwrap();
        std::os::unix::fs::chown(runtime_dir, Some(801), Some(801)).unwrap();
        fs::create_dir(Path::new(CONFIG).parent().unwrap()).unwrap();

        let lan = Lan::new();
        let stub = (Ipv4Addr::new(127, 0, 0, 53), 53);
        let host = Self {
            systemd: Systemd::new(),
            lan,
            _resolved: (
                UdpSocket::bind(stub).unwrap(),
                TcpListener::bind(stub).unwrap(),
            ),
        };
        host.configure(&[ZONE]);
        host
    }

    /// Prepares the host with `bootstrap`, starts the daemon, and waits until dnsmasq serves
    /// [`ZONE`].
    pub fn set_up(&self) {
        let output = self.cli(User::Root, &["bootstrap", "--yes"]);
        assert!(output.status.success(), "[bootstrap] {}", text(&output));
        self.systemd.run(Job::Start, DAEMON);
        self.wait_for_status("ready", |status| status["daemon"]["state"] == "ready");
    }

    pub fn configure(&self, zones: &[&str]) {
        let mut config = format!(
            "[network]\n\
             include_interfaces = [\"{INTERFACE}\"]\n\
             safety_poll_interval = \"{}ms\"\n\
             debounce_interval = \"{}ms\"\n\
             min_apply_interval = \"{}ms\"\n\
             [dns]\n\
             upstreams = [\"192.0.2.53\"]\n\
             record_ttl = {TTL}\n",
            POLL.as_millis(),
            DEBOUNCE.as_millis(),
            MIN_APPLY.as_millis(),
        );
        for zone in zones {
            config.push_str(&format!("[[zones]]\nname = \"{zone}\"\n"));
        }
        fs::write(CONFIG, config).unwrap();
    }

    /// Runs `dns-manager` as `user`. Fails the test if it does not end.
    pub fn cli(&self, user: User, args: &[&str]) -> Output {
        let name = user.name();
        let output = Command::new("timeout")
            .args(["--kill-after=5", COMMAND_LIMIT, "setpriv"])
            .args(["--reuid", name, "--regid", name, "--init-groups", PROGRAM])
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        // From `timeout`: it had to end the command, or to kill it.
        assert!(
            !matches!(output.status.code(), Some(124 | 137)),
            "[command: {args:?}] still ran after {COMMAND_LIMIT} s: {}",
            text(&output)
        );
        output
    }

    /// The `data` of a successful `--json` command.
    pub fn data(&self, user: User, args: &[&str]) -> Value {
        let output = self.cli(user, args);
        let subject = format!("[control socket: {SOCKET}] {args:?} as {user:?}");
        assert!(output.status.success(), "{subject}: {}", text(&output));
        let mut envelope: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(envelope["ok"], true, "{subject}");
        envelope["data"].take()
    }

    pub fn status(&self) -> Value {
        self.data(User::Operator, &["status", "--json"])
    }

    /// The first status that `is_expected`.
    pub fn wait_for_status(&self, expected: &str, is_expected: impl Fn(&Value) -> bool) -> Value {
        let subject = format!("[daemon: status] expected {expected}");
        eventually(&subject, APPLY_LIMIT, || {
            let status = self.status();
            if is_expected(&status) {
                Ok(status)
            } else {
                Err(status.to_string())
            }
        })
    }

    /// Checks every kind of answer for a Zone, for this host and for the other device.
    pub fn assert_serves(&self, zone: &str, address: Ipv4Addr) {
        for (from, server) in [
            (Machine::Host, Ipv4Addr::LOCALHOST),
            (Machine::Device, address),
        ] {
            for name in [
                zone.to_owned(),
                format!("api.{zone}"),
                format!("a.b.{zone}"),
            ] {
                self.assert_answer(from, server, &name, RecordType::A, &[(address, TTL)]);
                self.assert_answer(from, server, &name, RecordType::AAAA, &[]);
            }
        }
    }

    /// Checks one answer, where no address means NOERROR without any record.
    pub fn assert_answer(
        &self,
        from: Machine,
        server: Ipv4Addr,
        name: &str,
        record_type: RecordType,
        addresses: &[(Ipv4Addr, u32)],
    ) {
        let expected = Answer {
            code: ResponseCode::NoError,
            addresses: addresses.to_vec(),
            records: addresses.len(),
        };
        assert_eq!(
            self.lan.ask(from, server, name, record_type),
            Ok(expected),
            "[dnsmasq: {DROP_IN}] {record_type} of {name} from {server} for {from:?}"
        );
    }

    /// Adds a line to the administrator's own configuration, without a restart of dnsmasq, and
    /// returns the contents before.
    pub fn append_to_dnsmasq_conf(&self, line: &str) -> Vec<u8> {
        let before = fs::read(DNSMASQ_CONF).unwrap();
        fs::write(DNSMASQ_CONF, [&before, line.as_bytes(), b"\n"].concat()).unwrap();
        before
    }
}

impl Drop for Host {
    /// Shows what is needed to find the cause of a failure.
    fn drop(&mut self) {
        if !thread::panicking() {
            return;
        }
        let show = |title: &str, text: &str| println!("\n---- {title}\n{}", text.trim_end());
        show(
            "dns-manager status",
            &text(&self.cli(User::Root, &["status"])),
        );
        for unit in [DAEMON, DNSMASQ] {
            let (active, enabled) = self.systemd.state(unit);
            let title = format!("journal of {unit}, which is {active} (enabled: {enabled})");
            show(&title, &self.systemd.journal(unit));
        }
        for file in [CONFIG, DNSMASQ_CONF, DROP_IN, STATE] {
            let contents = fs::read(file).map_or_else(
                |error| error.to_string(),
                |contents| String::from_utf8_lossy(&contents).into_owned(),
            );
            show(file, &contents);
        }
        for tree in ["/etc/dnsmasq.d", "/var/lib/dns-manager"] {
            show(tree, &format!("{:#?}", files_below(tree).keys()));
        }
        let addresses = Command::new("ip").args(["-brief", "address"]).output();
        show("ip address", &text(&addresses.unwrap()));
    }
}

/// Tries until `attempt` succeeds. Fails with its last error after `limit`.
pub fn eventually<T, E: Display>(
    subject: &str,
    limit: Duration,
    mut attempt: impl FnMut() -> Result<T, E>,
) -> T {
    let start = Instant::now();
    loop {
        match attempt() {
            Ok(value) => return value,
            Err(error) if start.elapsed() > limit => {
                panic!("{subject}: not within {limit:?}, last: {error}")
            }
            Err(_) => thread::sleep(CHECK_INTERVAL),
        }
    }
}

/// Exit status and both outputs.
pub fn text(output: &Output) -> String {
    format!(
        "{}\n{}{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// What a user could notice about files: kind and mode, owner, group, and contents.
pub type Files = BTreeMap<PathBuf, (u32, u32, u32, Vec<u8>)>;

/// `dir` and everything below it.
pub fn files_below(dir: &str) -> Files {
    let mut found = Files::new();
    let mut pending = vec![PathBuf::from(dir)];
    while let Some(path) = pending.pop() {
        let Ok(metadata) = fs::symlink_metadata(&path) else {
            continue;
        };
        let contents = if metadata.is_dir() {
            let entries = fs::read_dir(&path).unwrap();
            pending.extend(entries.map(|entry| entry.unwrap().path()));
            Vec::new()
        } else if metadata.is_symlink() {
            let target = fs::read_link(&path).unwrap();
            target.as_os_str().as_bytes().to_vec()
        } else {
            fs::read(&path).unwrap()
        };
        let facts = (metadata.mode(), metadata.uid(), metadata.gid(), contents);
        found.insert(path, facts);
    }
    found
}

fn mount(args: &[&str]) {
    let output = Command::new("mount").arg("-n").args(args).output().unwrap();
    assert!(
        output.status.success(),
        "[sandbox: mount {args:?}] {}",
        text(&output)
    );
}
