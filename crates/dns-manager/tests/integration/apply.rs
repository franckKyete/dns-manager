//! From the network and the configuration to what dnsmasq answers.

use std::fs;
use std::net::Ipv4Addr;
use std::time::Instant;

use hickory_resolver::proto::rr::RecordType;
use serde_json::{Value, json};

use crate::host::{
    ADDRESS_CHANGE_WINDOW, APPLY_LIMIT, DNSMASQ_CONF, DROP_IN, Host, User, ZONE, eventually, text,
};
use crate::lan::{HOST, INTERFACE, MOVED_HOST, Machine};
use crate::sandbox::isolated;
use crate::systemd::{DAEMON, DNSMASQ};

const OTHER_ZONE: &str = "other.test";

#[test]
fn dnsmasq_serves_the_zone_to_this_host_and_to_a_lan_device() {
    isolated(|host| {
        host.set_up();
        host.assert_serves(ZONE, HOST);
        // The administrator's own settings still count.
        let printer = Ipv4Addr::new(10, 77, 0, 9);
        for (from, server) in [
            (Machine::Host, Ipv4Addr::LOCALHOST),
            (Machine::Device, HOST),
        ] {
            let answer = host.lan.ask(from, server, "printer.lan", RecordType::A);
            let addresses = answer.map(|answer| answer.addresses);
            assert!(
                matches!(addresses.as_deref(), Ok([(address, _)]) if *address == printer),
                "[dnsmasq: {DNSMASQ_CONF}] printer.lan for {from:?}: {addresses:?}"
            );
        }

        // `local-service`: it is no resolver for the rest of the world.
        let answer = host
            .lan
            .ask(Machine::DistantDevice, HOST, ZONE, RecordType::A);
        assert!(answer.is_err(), "[dnsmasq: {DROP_IN}] {answer:?}");
        let journal = host.systemd.journal(DNSMASQ);
        assert!(
            journal.contains("ignoring query from non-local network"),
            "[network: {INTERFACE}] the query from another subnet did not arrive"
        );

        let status = host.status();
        let subject = "[daemon: status]";
        assert_eq!(status["node"]["advertised_address"], "10.77.0.1");
        let reason = format!("default-route interface {INTERFACE}");
        assert_eq!(status["node"]["reason"], reason, "{subject}");
        assert_eq!(status["zones"][0]["dns"], "applied", "{subject}");
        let dns = &status["subsystems"]["dns"];
        assert_eq!(dns["unit_state"], "active", "{subject}");
        assert_eq!(dns["applied_revision"], status["daemon"]["revision"]);
        assert_eq!(status["warnings"], json!([]), "{subject}");

        for (args, expected) in [
            (["status"], "myapp.test  applied"),
            (["version"], "\ndaemon "),
        ] {
            let output = text(&host.cli(User::Operator, &args));
            assert!(output.contains(expected), "[command: {args:?}] {output}");
        }
    });
}

#[test]
fn an_address_change_reaches_dns_within_one_poll_and_one_apply_window() {
    isolated(|host| {
        host.set_up();
        host.lan.move_host();
        let changed = Instant::now();
        let subject = format!("[dnsmasq: {DROP_IN}] {ZONE} at the new address");
        eventually(&subject, ADDRESS_CHANGE_WINDOW, || {
            let answer = host
                .lan
                .ask(Machine::Device, MOVED_HOST, ZONE, RecordType::A)?;
            let found: Vec<_> = answer
                .addresses
                .iter()
                .map(|(address, _)| address)
                .collect();
            if found == [&MOVED_HOST] {
                Ok(())
            } else {
                Err(format!("{found:?}"))
            }
        });
        println!("the new address was served after {:?}", changed.elapsed());

        let status = host.wait_for_status("ready again", |status| {
            status["zones"][0]["dns"] == "applied" && status["daemon"]["state"] == "ready"
        });
        host.assert_serves(ZONE, MOVED_HOST);
        let warnings = status["warnings"].as_array().unwrap();
        assert!(
            warnings
                .iter()
                .any(|warning| warning["id"] == "address-changed-recently"),
            "[daemon: status] no advice about other devices: {warnings:?}"
        );
        let journal = host.systemd.journal(DAEMON);
        assert!(
            journal.contains("advertised address changed"),
            "[daemon: event address-changed] not in the journal"
        );
    });
}

#[test]
fn content_that_dnsmasq_rejects_is_rolled_back_without_a_restart() {
    isolated(|host| {
        host.set_up();
        let live = fs::read_to_string(DROP_IN).unwrap();
        let starts = host.systemd.starts(DNSMASQ);

        // dnsmasq accepts this only once, and the drop-in sets it too.
        let valid = host.append_to_dnsmasq_conf("\nlocal-ttl=5");
        host.configure(&[ZONE, OTHER_ZONE]);
        host.data(User::Root, &["reload", "--json"]);
        let status = rolled_back(host);
        let error = &status["subsystems"]["dns"]["last_error"]["message"];
        let error = error.as_str().unwrap();
        assert!(
            error.contains(DNSMASQ_CONF) && error.contains("repeated"),
            "[dnsmasq: {DNSMASQ_CONF}] the error does not name the cause: {error}"
        );
        assert_eq!(
            fs::read_to_string(DROP_IN).unwrap(),
            live,
            "[dnsmasq: {DROP_IN}] not rolled back"
        );
        assert_eq!(
            host.systemd.starts(DNSMASQ),
            starts,
            "[dnsmasq] restarted into a rejected configuration"
        );
        host.assert_serves(ZONE, HOST);

        // The daemon tries again by itself.
        fs::write(DNSMASQ_CONF, valid).unwrap();
        host.wait_for_status("ready after a retry", |status| {
            status["daemon"]["state"] == "ready"
        });
        host.assert_serves(ZONE, HOST);
        host.assert_serves(OTHER_ZONE, HOST);
    });
}

#[test]
fn content_that_leads_to_wrong_answers_is_rolled_back() {
    isolated(|host| {
        host.set_up();
        let live = fs::read_to_string(DROP_IN).unwrap();

        // Valid, but then dnsmasq has two addresses for the Zone.
        let harmless = host.append_to_dnsmasq_conf(&format!("\naddress=/{OTHER_ZONE}/10.9.9.9"));
        host.configure(&[ZONE, OTHER_ZONE]);
        host.data(User::Root, &["reload", "--json"]);
        let status = rolled_back(host);
        let error = &status["subsystems"]["dns"]["last_error"]["message"];
        let error = error.as_str().unwrap();
        assert!(
            error.contains("wrong answer") && error.contains(OTHER_ZONE),
            "[dnsmasq: {DROP_IN}] the error does not name the zone: {error}"
        );

        // A retry may be on its way, so the roll back of that one may have to end first.
        eventually(
            &format!("[dnsmasq: {DROP_IN}] rolled back"),
            APPLY_LIMIT,
            || {
                let found = fs::read_to_string(DROP_IN).unwrap();
                if found == live { Ok(()) } else { Err(found) }
            },
        );
        let journal = host.systemd.journal(DAEMON);
        assert!(
            journal.contains("rolled back to the previous configuration"),
            "[daemon: event rolled-back] not in the journal"
        );

        fs::write(DNSMASQ_CONF, harmless).unwrap();
        host.wait_for_status("ready after a retry", |status| {
            status["daemon"]["state"] == "ready"
        });
        host.assert_serves(ZONE, HOST);
        host.assert_serves(OTHER_ZONE, HOST);
    });
}

fn rolled_back(host: &Host) -> Value {
    host.wait_for_status("a rollback", |status| {
        status["subsystems"]["dns"]["last_result"] == "rolled-back"
    })
}
