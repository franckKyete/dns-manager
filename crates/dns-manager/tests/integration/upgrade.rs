//! A host that Milestone 1 prepared, brought to Routes, and back to how it was before.

use std::fs;

use serde_json::{Value, json};

use crate::host::{Host, User, ZONE, files_below, text};
use crate::lan::{HOST, Machine};
use crate::sandbox::isolated;
use crate::systemd::{CADDY, DAEMON, DNSMASQ, Job};
use crate::teardown::assert_same;
use crate::web::{App, fetch, fetch_with};

const MANIFEST: &str = "/var/lib/dns-manager/bootstrap/manifest.json";
const ADMINISTRATOR: &str = "the page of the administrator";

#[test]
fn bootstrap_upgrades_a_milestone_1_host_and_teardown_gives_back_the_original() {
    isolated(|host| {
        // The administrator serves a site with Caddy already.
        host.systemd.enable(CADDY);
        host.systemd.run(Job::Start, CADDY);
        let etc = files_below("/etc");
        let units = |host: &Host| [DNSMASQ, CADDY].map(|unit| host.systemd.state(unit));
        let before = units(host);

        milestone_1(host);
        host.assert_serves(ZONE, HOST);
        let status = host.status();
        assert_eq!(status["daemon"]["state"], "ready", "{status}");
        assert_eq!(status["warnings"], json!([]), "{status}");

        let output = host.cli(User::Root, &["bootstrap", "--yes"]);
        let found = text(&output);
        assert!(output.status.success(), "[bootstrap] {found}");
        // As `bootstrap` asks, for the sandbox of the daemon.
        host.systemd.run(Job::Restart, DAEMON);
        host.wait_for_status("ready", |status| status["daemon"]["state"] == "ready");
        let _app = App::start(8081, "api");
        let args = ["register", "api.myapp.test", "--port", "8081", "--json"];
        let route = host.data(User::Operator, &args);
        assert_eq!(route["applied"], true, "[register] {route}");
        let response = fetch(Machine::Device, "https://api.myapp.test/").unwrap();
        assert_eq!(response.status, 200, "{response:?}");

        let output = host.cli(User::Root, &["teardown", "--yes"]);
        let found = text(&output);
        assert!(output.status.success(), "[teardown] {found}");
        assert_same("/etc after teardown", &etc, &files_below("/etc"));
        assert_eq!(units(host), before, "[teardown] units");
        // Caddy serves what it served, and nothing of the Routes.
        for name in ["api.myapp.test", "dns-manager.invalid"] {
            let resolve = format!("{name}:80:127.0.0.1");
            let url = format!("http://{name}/");
            let response = fetch_with(Machine::Host, &url, &["--resolve", &resolve]).unwrap();
            assert_eq!(response.body, ADMINISTRATOR, "[caddy] {name}");
        }
        let resolve = ["--resolve", "api.myapp.test:443:127.0.0.1"];
        let found = fetch_with(Machine::Host, "https://api.myapp.test/", &resolve);
        assert!(found.is_err(), "[caddy] still served: {found:?}");
    });
}

/// Leaves the host as Milestone 1 did: it knew nothing of Caddy, and its record was of version 1.
fn milestone_1(host: &Host) {
    host.systemd.set_installed(CADDY, false);
    host.set_up();
    host.systemd.set_installed(CADDY, true);
    let mut manifest: Value = serde_json::from_slice(&fs::read(MANIFEST).unwrap()).unwrap();
    assert!(!manifest.to_string().contains("caddy"), "{manifest}");
    manifest["version"] = 1.into();
    fs::write(MANIFEST, manifest.to_string()).unwrap();
}
