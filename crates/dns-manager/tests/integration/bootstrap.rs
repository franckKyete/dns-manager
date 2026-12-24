//! The daemon on a host that is not prepared.

use std::fs;
use std::os::unix::fs::chown;

use serde_json::Value;

use crate::host::{APPLY_LIMIT, Host, User, ZONE, eventually, text};
use crate::lan::HOST;
use crate::sandbox::isolated;
use crate::systemd::{DAEMON, DNSMASQ, Job};

#[test]
fn without_bootstrap_dnsmasq_is_left_alone() {
    isolated(|host| {
        // `tmpfiles` creates these at installation.
        for dir in ["/var/lib/dns-manager", "/etc/dnsmasq.d/dns-manager"] {
            fs::create_dir_all(dir).unwrap();
            chown(dir, Some(801), Some(801)).unwrap();
        }
        // An administrator's dnsmasq that already works beside systemd-resolved.
        host.append_to_dnsmasq_conf("\nbind-dynamic");
        host.systemd.run(Job::Start, DNSMASQ);
        assert_waits_for_bootstrap(host);

        let output = host.cli(User::Root, &["bootstrap", "--yes"]);
        assert!(output.status.success(), "[bootstrap] {}", text(&output));
        host.wait_for_status("ready after bootstrap", |status| {
            status["daemon"]["state"] == "ready"
        });
        host.assert_serves(ZONE, HOST);

        // As after a reboot, with the daemon still enabled.
        let output = host.cli(User::Root, &["teardown", "--yes"]);
        assert!(output.status.success(), "[teardown] {}", text(&output));
        assert_waits_for_bootstrap(host);
    });
}

/// Starts the daemon, and watches the first apply and a retry.
fn assert_waits_for_bootstrap(host: &Host) {
    let starts = host.systemd.starts(DNSMASQ);
    host.systemd.run(Job::Start, DAEMON);
    let status = host.wait_for_status("a failed apply", failed);
    let hint = &status["subsystems"]["dns"]["last_error"]["hint"];
    assert_eq!(
        hint, "run `sudo dns-manager bootstrap`",
        "[daemon: status] {status}"
    );
    let failures = || {
        let journal = host.systemd.journal(DAEMON);
        journal.matches("apply failed").count()
    };
    let before = failures();
    eventually("[daemon] a retry", APPLY_LIMIT, || {
        if failures() > before {
            Ok(())
        } else {
            Err("none")
        }
    });
    assert_eq!(
        host.systemd.starts(DNSMASQ),
        starts,
        "[dnsmasq] restarted for nothing"
    );
}

fn failed(status: &Value) -> bool {
    status["subsystems"]["dns"]["last_result"] == "failed"
}
