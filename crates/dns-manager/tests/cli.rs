//! The command line as a user sees it.

use assert_cmd::Command;
use predicates::prelude::*;

fn dns_manager() -> Command {
    Command::cargo_bin("dns-manager").expect("the binary is built")
}

#[test]
fn version_works_without_a_daemon() {
    dns_manager()
        .args(["--root", "/nonexistent", "version"])
        .assert()
        .success()
        .stdout(concat!("dns-manager ", env!("CARGO_PKG_VERSION"), "\n"))
        .stderr("");
}

#[test]
fn help_lists_every_planned_command() {
    let mut assert = dns_manager().arg("--help").assert().success();
    for command in [
        "register",
        "unregister",
        "list",
        "get",
        "port",
        "status",
        "doctor",
        "reload",
        "version",
        "completions",
        "slug",
        "bootstrap",
        "teardown",
        "daemon",
    ] {
        let listed = predicate::str::is_match(format!(r"(?m)^  {command}\s")).expect("valid regex");
        assert = assert.stdout(listed);
    }
}

#[test]
fn commands_fail_the_same_way_with_json() {
    let output = dns_manager()
        .args(["--root", "/nonexistent", "version", "--json"])
        .output()
        .expect("the command runs");
    let versions: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON");
    assert!(output.status.success());
    assert_eq!(versions["ok"], true);
    assert_eq!(versions["data"]["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(
        versions["data"]["daemon_error"]["code"],
        "daemon-unreachable"
    );
    for command in ["status", "reload"] {
        dns_manager()
            .args(["--root", "/nonexistent", command, "--json"])
            .assert()
            .code(6)
            .stdout(predicate::str::starts_with(
                r#"{"ok":false,"error":{"code":"daemon-unreachable","#,
            ))
            .stderr(predicate::str::starts_with("error[daemon-unreachable]: "));
    }
}

#[test]
fn completions_go_to_stdout() {
    for shell in ["bash", "zsh", "fish"] {
        dns_manager()
            .args(["completions", shell])
            .assert()
            .success()
            .stdout(predicate::str::contains("bootstrap").and(predicate::str::contains("reload")))
            .stderr("");
    }
    dns_manager().args(["completions", "dos"]).assert().code(2);
}

#[test]
fn slug_turns_text_into_a_label_without_a_daemon() {
    let slug = |args: &[&str]| {
        let mut command = dns_manager();
        command.args(["--root", "/nonexistent", "slug"]).args(args);
        command.assert()
    };
    slug(&["feature/Login_Page"])
        .success()
        .stdout("feature-login-page\n")
        .stderr("");
    slug(&["feature/Login_Page", "--json"])
        .success()
        .stdout("{\"ok\":true,\"data\":{\"slug\":\"feature-login-page\"}}\n")
        .stderr("");
    slug(&["//"])
        .code(2)
        .stdout("")
        .stderr(predicate::str::starts_with("error[invalid-request]: "));
    slug(&["", "--json"])
        .code(2)
        .stdout(predicate::str::starts_with(
            r#"{"ok":false,"error":{"code":"invalid-request","#,
        ))
        .stderr(predicate::str::starts_with("error[invalid-request]: "));
}

#[test]
fn the_help_of_register_says_how_to_register_many_routes() {
    dns_manager()
        .args(["register", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "in a loop is much faster with `--no-wait`",
        ));
}

#[test]
fn register_wants_one_destination_and_a_wait_the_daemon_can_keep() {
    for args in [
        &["register", "a.test"][..],
        &["register", "a.test", "--port", "0"],
        &[
            "register",
            "a.test",
            "--port",
            "1",
            "--upstream",
            "http://localhost:1",
        ],
        &["register", "a.test", "--port", "1", "--timeout", "51s"],
        &[
            "register",
            "a.test",
            "--port",
            "1",
            "--timeout",
            "5s",
            "--no-wait",
        ],
        &["register", "a/b", "--port", "1"],
        &["register", "a.test", "--upstream", "localhost:3000"],
    ] {
        dns_manager()
            .args(["--root", "/nonexistent"])
            .args(args)
            .assert()
            .code(2);
    }
    dns_manager()
        .args([
            "--root",
            "/nonexistent",
            "register",
            "a.test",
            "--port",
            "1",
            "--json",
        ])
        .assert()
        .code(6);
}

#[test]
fn another_root_is_refused_where_the_host_would_change() {
    for command in ["bootstrap", "teardown"] {
        dns_manager()
            .args(["--root", "/nonexistent", command, "--dry-run"])
            .assert()
            .code(2)
            .stderr(predicate::str::contains("--root"));
    }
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
