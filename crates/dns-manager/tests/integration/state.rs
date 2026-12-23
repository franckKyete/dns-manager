//! What survives the end of the daemon.

use std::fs;

use serde_json::Value;

use crate::host::{Host, SOCKET, STATE, User, ZONE, text};
use crate::lan::HOST;
use crate::sandbox::isolated;
use crate::systemd::{DAEMON, DNSMASQ, Job};

const GARBAGE: &str = "{\"schema_version\": 1, \"revi";

fn restart(host: &Host) -> Value {
    host.systemd.run(Job::Restart, DAEMON);
    host.wait_for_status("ready", |status| status["daemon"]["state"] == "ready")
}

#[test]
fn a_restart_keeps_the_state_and_does_not_disturb_dnsmasq() {
    isolated(|host| {
        host.set_up();
        let before = host.status();
        let starts = host.systemd.starts(DNSMASQ);
        host.systemd.run(Job::Stop, DAEMON);
        host.assert_serves(ZONE, HOST);
        let after = restart(host);
        for (section, key) in [("node", "id"), ("daemon", "revision")] {
            assert_eq!(
                after[section][key], before[section][key],
                "[state store: {STATE}] {section}.{key} changed"
            );
        }
        assert_eq!(
            host.systemd.starts(DNSMASQ),
            starts,
            "[dnsmasq] restarted although nothing changed"
        );
        host.assert_serves(ZONE, HOST);
    });
}

#[test]
fn a_second_instance_is_refused() {
    isolated(|host| {
        host.set_up();
        let output = host.cli(User::Service, &["daemon"]);
        let found = text(&output);
        let subject = "[instance lock: /run/dns-manager/daemon.lock]";
        assert_eq!(output.status.code(), Some(3), "{subject} {found}");
        assert!(found.contains("/run/dns-manager/daemon.lock"), "{found}");
        assert_eq!(host.systemd.state(DAEMON).0, "active", "{subject}");
        assert_eq!(host.status()["daemon"]["state"], "ready", "{subject}");
    });
}

#[test]
fn a_corrupt_state_file_is_replaced_by_a_backup() {
    isolated(|host| {
        host.set_up();
        let before = host.status();
        host.systemd.run(Job::Stop, DAEMON);
        assert!(!fs::exists(SOCKET).unwrap(), "[control socket: {SOCKET}]");
        fs::write(STATE, GARBAGE).unwrap();
        // Ready, but with a warning.
        host.systemd.run(Job::Start, DAEMON);
        let status = host.wait_for_status("the zone applied", |status| {
            status["zones"][0]["dns"] == "applied"
        });

        let subject = format!("[state store: {STATE}]");
        assert_eq!(status["node"]["id"], before["node"]["id"], "{subject}");
        let warnings = status["warnings"].as_array().unwrap();
        assert!(
            warnings
                .iter()
                .any(|warning| warning["id"] == "state-recovered"),
            "{subject} no warning: {warnings:?}"
        );
        let journal = host.systemd.journal(DAEMON);
        assert!(
            journal.contains("state file was unusable, loaded a backup"),
            "{subject} nothing in the journal"
        );
        let kept: Vec<_> = fs::read_dir("/var/lib/dns-manager")
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.to_str().unwrap().contains("state.json.corrupt."))
            .collect();
        assert_eq!(kept.len(), 1, "{subject} {kept:?}");
        assert_eq!(fs::read_to_string(&kept[0]).unwrap(), GARBAGE, "{subject}");
        let state: Value = serde_json::from_slice(&fs::read(STATE).unwrap()).unwrap();
        assert_eq!(state["node"]["id"], before["node"]["id"], "{subject}");
        host.assert_serves(ZONE, HOST);
    });
}
