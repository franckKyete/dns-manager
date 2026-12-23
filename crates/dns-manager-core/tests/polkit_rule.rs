//! Evaluates the packaged polkit rule in `duk`, the interpreter polkit embeds.
//!
//! Ignored by default because it needs that program:
//! `cargo test -p dns-manager-core --test polkit_rule -- --ignored`

use std::process::Command;

const RULE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../packaging/50-dns-manager.rules"
);

const HARNESS: &str = r#"
var rules = [];
var polkit = {
    Result: { NO: "no", YES: "yes", NOT_HANDLED: null },
    addRule: function(rule) { rules.push(rule); }
};
function ask(id, user, unit, verb) {
    var details = { unit: unit, verb: verb };
    var action = { id: id, lookup: function(key) { return details[key]; } };
    var result = rules[0](action, { user: user, groups: ["wheel"] });
    if (result !== undefined && result !== "yes") {
        throw new Error("unexpected result " + result);
    }
    return result === "yes";
}
"#;

const CASES: &str = r#"
if (rules.length !== 1) { throw new Error("expected one rule"); }
var manage = "org.freedesktop.systemd1.manage-units";
var users = ["dns-manager", "root", "alice"];
var ids = [manage, "org.freedesktop.systemd1.manage-unit-files",
           "org.freedesktop.systemd1.reload-daemon"];
var units = ["dnsmasq.service", "caddy.service", "sshd.service", "systemd-resolved.service",
             "dnsmasq@x.service", "xdnsmasq.service", "dnsmasq.service.d", undefined];
var verbs = ["start", "reload", "restart", "reload-or-restart", "stop", "kill", "try-restart",
             "set-property", undefined];
var allowed = [];
ids.forEach(function(id) { users.forEach(function(user) {
    units.forEach(function(unit) { verbs.forEach(function(verb) {
        if (ask(id, user, unit, verb)) { allowed.push([id, user, unit, verb].join(" ")); }
    }); });
}); });
var expected = [];
["dnsmasq.service", "caddy.service"].forEach(function(unit) {
    ["start", "reload", "restart", "reload-or-restart"].forEach(function(verb) {
        expected.push([manage, "dns-manager", unit, verb].join(" "));
    });
});
if (allowed.join() !== expected.join()) { throw new Error("allowed: " + allowed.join()); }
"#;

#[test]
#[ignore = "needs duk"]
fn only_the_daemon_may_control_only_the_managed_units() {
    let rule = std::fs::read_to_string(RULE).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let script = directory.path().join("rule.js");
    std::fs::write(&script, format!("{HARNESS}{rule}{CASES}")).unwrap();
    let output = Command::new("duk").arg(&script).output().unwrap();
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
