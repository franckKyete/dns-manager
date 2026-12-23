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

#[test]
fn changes_need_root_and_a_confirmation() {
    // Neither run gets as far as a change, whoever runs the tests.
    let owner = std::fs::metadata("/proc/self").expect("procfs is mounted");
    let (code, message) = match std::os::unix::fs::MetadataExt::uid(&owner) {
        0 => (2, "error[invalid-request]"),
        _ => (3, "error[forbidden]"),
    };
    for command in ["bootstrap", "teardown"] {
        dns_manager()
            .arg(command)
            .write_stdin("y\n")
            .assert()
            .code(code)
            .stdout("")
            .stderr(predicate::str::contains(message).and(predicate::str::contains("hint: ")));
    }
}
