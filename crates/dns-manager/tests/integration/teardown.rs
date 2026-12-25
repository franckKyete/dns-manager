//! `bootstrap` and `teardown` change the host, and change it back.

use std::fs::{self, Permissions};
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;

use hickory_resolver::proto::op::ResponseCode;
use hickory_resolver::proto::rr::RecordType;

use crate::host::{DNSMASQ_CONF, Files, Host, SOCKET, STATE, User, ZONE, files_below, text};
use crate::lan::{HOST, Machine};
use crate::sandbox::isolated;
use crate::systemd::{CADDY, DAEMON, DNSMASQ, Job};

const DROP_IN_PARENT: &str = "/etc/dnsmasq.d";

#[test]
fn teardown_restores_a_host_that_already_used_dnsmasq() {
    isolated(|host| {
        // Without this it does not start beside systemd-resolved.
        host.append_to_dnsmasq_conf("\nbind-dynamic");
        fs::set_permissions(DNSMASQ_CONF, Permissions::from_mode(0o604)).unwrap();
        fs::create_dir(DROP_IN_PARENT).unwrap();
        fs::write(format!("{DROP_IN_PARENT}/mine.conf"), "domain=lan\n").unwrap();
        host.systemd.enable(DNSMASQ);
        host.systemd.run(Job::Start, DNSMASQ);
        round_trip(host);
        // It is back with the old configuration.
        let answer = host
            .lan
            .ask(Machine::Host, Ipv4Addr::LOCALHOST, ZONE, RecordType::A);
        assert!(
            matches!(&answer, Ok(answer) if answer.code == ResponseCode::Refused),
            "[dnsmasq: {DNSMASQ_CONF}] still answers for {ZONE}: {answer:?}"
        );
    });
}

#[test]
fn teardown_restores_a_host_that_did_not_use_dnsmasq() {
    isolated(|host| {
        fs::remove_file(DNSMASQ_CONF).unwrap();
        round_trip(host);
    });
}

/// Checks that a teardown gives back what was there before the bootstrap.
fn round_trip(host: &Host) {
    let etc = files_below("/etc");
    let var = files_below("/var/lib");
    let dnsmasq = host.systemd.state(DNSMASQ);
    let caddy = host.systemd.state(CADDY);

    let output = host.cli(User::Root, &["bootstrap", "--dry-run"]);
    let shown = text(&output);
    assert!(output.status.success(), "[bootstrap] {shown}");
    let line = "\n+conf-dir=/etc/dnsmasq.d/dns-manager,*.conf # managed by dns-manager\n";
    assert!(shown.contains(line), "[bootstrap: diff] {shown}");
    assert_same("/etc after --dry-run", &etc, &files_below("/etc"));
    assert_same("/var/lib after --dry-run", &var, &files_below("/var/lib"));

    host.set_up();
    host.assert_serves(ZONE, HOST);
    let output = host.cli(User::Root, &["bootstrap", "--yes"]);
    let again = text(&output);
    assert!(again.contains("Nothing to change"), "[bootstrap] {again}");

    let output = host.cli(User::Root, &["teardown", "--yes"]);
    assert!(output.status.success(), "[teardown] {}", text(&output));
    assert_same("/etc after teardown", &etc, &files_below("/etc"));
    assert_eq!(
        host.systemd.state(CADDY),
        caddy,
        "[teardown: {CADDY}] not in its earlier state"
    );
    assert_eq!(
        host.systemd.state(DNSMASQ),
        dnsmasq,
        "[teardown: {DNSMASQ}] not in its earlier state"
    );
    assert_eq!(host.systemd.state(DAEMON).0, "inactive", "[teardown]");
    assert!(!fs::exists(SOCKET).unwrap(), "[control socket: {SOCKET}]");
    // The daemon's own state stays, the record of the bootstrap does not.
    assert!(fs::exists(STATE).unwrap(), "[state store: {STATE}]");
    let record = "/var/lib/dns-manager/bootstrap";
    assert!(!fs::exists(record).unwrap(), "[teardown: {record}]");
}

pub fn assert_same(what: &str, before: &Files, after: &Files) {
    let paths = before.keys().chain(after.keys());
    let different: Vec<_> = paths
        .filter(|path| before.get(*path) != after.get(*path))
        .map(|path| (path, before.get(path), after.get(path)))
        .collect();
    assert!(different.is_empty(), "[{what}] {different:#?}");
}
