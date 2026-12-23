//! The command line as a user sees it.

use assert_cmd::Command;
use predicates::prelude::*;

fn dns_manager() -> Command {
    Command::cargo_bin("dns-manager").expect("the binary is built")
}

#[test]
fn version_prints_the_crate_version() {
    dns_manager()
        .arg("version")
        .assert()
        .success()
        .stdout(concat!("dns-manager ", env!("CARGO_PKG_VERSION"), "\n"))
        .stderr("");
}

#[test]
fn help_lists_every_planned_command() {
    let mut assert = dns_manager().arg("--help").assert().success();
    for command in [
        "status",
        "doctor",
        "reload",
        "version",
        "completions",
        "bootstrap",
        "teardown",
        "daemon",
    ] {
        let listed = predicate::str::is_match(format!(r"(?m)^  {command}\s")).expect("valid regex");
        assert = assert.stdout(listed);
    }
}

#[test]
fn daemon_stub_fails_and_says_why() {
    dns_manager()
        .args(["daemon", "--config", "/nonexistent.toml"])
        .assert()
        .failure()
        .stdout("")
        .stderr(predicate::str::contains("not implemented"));
}
