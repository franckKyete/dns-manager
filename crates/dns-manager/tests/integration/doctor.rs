//! What `doctor` says about a healthy host and about a broken one.

use serde_json::Value;

use crate::host::{User, text};
use crate::sandbox::isolated;
use crate::systemd::{DAEMON, DNSMASQ, Job};

fn failed_checks(report: &Value) -> Vec<&str> {
    let checks = report["checks"].as_array().unwrap().iter();
    checks
        .filter(|check| check["severity"] == "fail")
        .map(|check| check["id"].as_str().unwrap())
        .collect()
}

#[test]
fn doctor_passes_a_healthy_host_and_names_what_is_broken() {
    isolated(|host| {
        host.set_up();
        // The administrator does this; bootstrap does not.
        host.systemd.enable(DAEMON);
        let report = host.data(User::Operator, &["doctor", "--json"]);
        assert_eq!(report["severity"], "pass", "[doctor] {report:#}");

        host.systemd.run(Job::Stop, DNSMASQ);
        let output = host.cli(User::Operator, &["doctor", "--json"]);
        let found = text(&output);
        assert_eq!(output.status.code(), Some(5), "[doctor] {found}");
        let envelope: Value = serde_json::from_slice(&output.stdout).unwrap();
        let failed = failed_checks(&envelope["data"]);
        assert_eq!(failed, ["units", "dns-answers"], "[doctor] {found}");
        let output = text(&host.cli(User::Operator, &["doctor"]));
        assert!(output.contains("FAIL     units"), "[doctor] {output}");
    });
}
