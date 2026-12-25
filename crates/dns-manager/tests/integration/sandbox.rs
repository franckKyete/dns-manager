//! Runs each scenario where it cannot touch the machine.
//!
//! A test starts its own binary again, for this one test, in new network, mount, and PID
//! namespaces. The copy is PID 1 there, so when it ends, for whatever reason, the kernel ends every
//! process it started and drops its mounts and interfaces. Nothing has to be cleaned up.

use std::any::type_name;
use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;

use rustix::fs::Mode;
use rustix::process::{geteuid, umask};

use crate::host::{Files, Host, files_below};

/// Holds the namespaces of the test that started this one.
const OUTSIDE: &str = "DNS_MANAGER_INTEGRATION_OUTSIDE";
const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
/// Programs, and the Arch package of each.
const PROGRAMS: [(&str, &str); 12] = [
    ("caddy", "caddy"),
    ("curl", "curl"),
    ("dnsmasq", "dnsmasq"),
    ("dbus-daemon", "dbus"),
    ("getent", "glibc"),
    ("ip", "iproute2"),
    ("mount", "util-linux"),
    // For a WebSocket over TLS.
    ("openssl", "openssl"),
    // `doctor` warns without polkit.
    ("pkaction", "polkit"),
    ("setpriv", "util-linux"),
    ("timeout", "coreutils"),
    ("unshare", "util-linux"),
];

/// Runs `scenario` on a fresh [`Host`]. Call it once per test, with a closure written in the test.
pub fn isolated<F: FnOnce(&mut Host)>(scenario: F) {
    if let Ok(outside) = env::var(OUTSIDE) {
        require_isolation(&outside);
        // The modes of the fixtures must not depend on who runs the suite.
        umask(Mode::from_raw_mode(0o022));
        scenario(&mut Host::new());
        return;
    }

    require_prerequisites();
    let trust = trust_stores();
    // Named after the test function that contains it.
    let closure = type_name::<F>();
    let test = closure.trim_end_matches("::{{closure}}");
    let (_, test) = test.split_once("::").unwrap();
    let output = Command::new("setpriv")
        // If the test run is killed, `unshare` dies with it, and PID 1 with `unshare`.
        .args(["--pdeathsig", "KILL", "unshare"])
        .args(["--net", "--mount", "--pid", "--mount-proc"])
        .args(["--fork", "--kill-child", "--"])
        .arg(env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture"])
        .env(OUTSIDE, namespaces().join(" "))
        .env("PATH", PATH)
        .env_remove("DBUS_SYSTEM_BUS_ADDRESS")
        .env_remove("NOTIFY_SOCKET")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    print!("{stdout}{stderr}");
    assert!(
        trust_stores() == trust,
        "[{test}] the trust store of this machine changed while it ran"
    );
    assert!(
        // Also catches a name that matches no test.
        output.status.success() && stdout.contains("test result: ok. 1 passed"),
        "[{test}] failed in its sandbox ({}), see the output above",
        output.status
    );
}

/// Every file of the machine's trust stores, as this process outside the sandbox sees them.
fn trust_stores() -> Files {
    [
        "/etc/ssl",
        "/etc/ca-certificates",
        "/usr/share/ca-certificates",
        "/usr/local/share/ca-certificates",
    ]
    .iter()
    .flat_map(|dir| files_below(dir))
    .collect()
}

fn namespaces() -> [String; 3] {
    ["net", "mnt", "pid"].map(|kind| {
        let link = fs::read_link(format!("/proc/self/ns/{kind}")).unwrap();
        link.to_str().unwrap().to_owned()
    })
}

/// The scenarios overwrite `/etc`, so a stray variable must not make them run on the host.
fn require_isolation(outside: &str) {
    let shared: Vec<_> = namespaces()
        .into_iter()
        .filter(|namespace| outside.split(' ').any(|other| other == namespace))
        .collect();
    assert!(
        outside.split(' ').count() == 3 && shared.is_empty() && std::process::id() == 1,
        "{OUTSIDE} is set, but this is not a sandbox: unset it (shared: {shared:?})"
    );
}

fn require_prerequisites() {
    assert!(
        geteuid().is_root(),
        "the integration suite needs root to create network namespaces: see \
         crates/dns-manager/tests/integration/README.md"
    );
    let missing: Vec<_> = PROGRAMS
        .iter()
        .filter(|(program, _)| {
            !PATH
                .split(':')
                .any(|dir| Path::new(dir).join(program).exists())
        })
        .map(|(program, package)| format!("`{program}` (package {package})"))
        .collect();
    assert!(
        missing.is_empty(),
        "the integration suite needs programs that are not installed: {}",
        missing.join(", ")
    );
}
