//! From `register` to what a browser gets from Caddy: the scenarios of plan §10.

use std::fs;
use std::thread;
use std::time::{Duration, Instant};

use hickory_resolver::proto::op::ResponseCode;
use hickory_resolver::proto::rr::RecordType;
use serde_json::{Value, json};

use crate::host::{
    APPLY_LIMIT, CADDY_CONF_D, CADDY_FILE, CADDYFILE, Host, PROGRAM, User, ZONE, eventually, text,
};
use crate::lan::{HOST, Machine};
use crate::sandbox::isolated;
use crate::systemd::{CADDY, DAEMON, DNSMASQ, Job};
use crate::web::{App, Response, WebSocket, fetch, fetch_with};

const API: &str = "api.myapp.test";
const WEB: &str = "web.myapp.test";
/// Short enough to wait for.
const AUDIT: Duration = Duration::from_secs(2);
/// Longer than the `min_apply_interval` of the fixtures.
const PAST_MIN_APPLY: Duration = Duration::from_secs(6);
/// How long the daemon collects changes that keep coming, before it applies them.
const LONGEST_BURST: Duration = Duration::from_millis(500);

/// Registers a Route, and fails the test unless it is applied when the command returns.
fn register(host: &Host, hostname: &str, port: u16) {
    let port = port.to_string();
    let args = ["register", hostname, "--port", &port, "--json"];
    let route = host.data(User::Operator, &args);
    assert_eq!(route["applied"], true, "[register {hostname}] {route}");
}

fn route(host: &Host, hostname: &str) -> Value {
    host.data(User::Operator, &["get", hostname, "--json"])
}

/// The first report of the Route that `is_expected`.
fn wait_for_route(
    host: &Host,
    hostname: &str,
    expected: &str,
    is_expected: impl Fn(&Value) -> bool,
) -> Value {
    let subject = format!("[Route {hostname}] expected {expected}");
    eventually(&subject, APPLY_LIMIT, || {
        let route = route(host, hostname);
        if is_expected(&route) {
            Ok(route)
        } else {
            Err(route.to_string())
        }
    })
}

fn served(route: &Value) -> bool {
    route["applied"] == true && route["state"] != "failed"
}

/// Loads `url` at once, and requires the answer of the app.
fn assert_app(from: Machine, hostname: &str, app: &str) {
    let found = fetch(from, &format!("https://{hostname}/"));
    let expected = Response {
        status: 200,
        body: format!("{app} saw {hostname}"),
    };
    assert_eq!(found, Ok(expected), "[caddy: {CADDY_FILE}] {hostname}");
}

/// Waits until `url` answers with this status and this text.
fn wait_for_page(url: &str, status: u16, part: &str) {
    let subject = format!("[caddy] {url}: {status} with `{part}`");
    eventually(&subject, APPLY_LIMIT, || {
        let response = fetch(Machine::Host, url)?;
        if response.status == status && response.body.contains(part) {
            Ok(())
        } else {
            Err(format!("{response:?}"))
        }
    });
}

#[test]
fn register_makes_a_name_load_over_https_from_this_host_and_the_lan() {
    isolated(|host| {
        host.set_up();
        let _app = App::start(8081, "api");
        register(host, API, 8081);
        // At once, as the command has returned.
        for from in [Machine::Host, Machine::Device] {
            assert_app(from, API, "api");
        }
        let status = host.status();
        let proxy = &status["subsystems"]["proxy"];
        assert_eq!(proxy["unit_state"], "active", "[daemon: status] {status}");
        assert_eq!(status["warnings"], json!([]), "[daemon: status]");

        host.data(User::Operator, &["unregister", API, "--json"]);
        for from in [Machine::Host, Machine::Device] {
            let response = fetch(from, &format!("https://{API}/")).unwrap();
            assert_eq!(response.status, 404, "[unregister] {response:?}");
        }
    });
}

#[test]
fn an_app_that_does_not_run_has_a_page_until_it_starts() {
    isolated(|host| {
        host.set_up();
        register(host, WEB, 8082);
        let url = format!("https://{WEB}/");
        let response = fetch(Machine::Device, &url).unwrap();
        assert_eq!(response.status, 502, "[caddy] {response:?}");
        assert!(
            response.body.contains("web.myapp.test does not answer"),
            "[caddy] {response:?}"
        );
        let response = fetch(Machine::Host, "https://nothing.myapp.test/").unwrap();
        assert_eq!(response.status, 404, "[caddy] {response:?}");
        assert!(response.body.contains("No such route"), "{response:?}");

        let _app = App::start(8082, "web");
        assert_app(Machine::Device, WEB, "web");
    });
}

#[test]
fn a_site_of_the_user_wins_a_collision_and_the_route_returns_when_it_goes() {
    isolated(|host| {
        host.audit_every(AUDIT);
        host.set_up();
        let _app = App::start(8081, "api");
        register(host, API, 8081);
        register(host, WEB, 8081);

        let own = format!("{CADDY_CONF_D}/mine.caddy");
        let site = format!("{API} {{\n\ttls internal\n\trespond \"my own site\"\n}}\n");
        fs::write(&own, site).unwrap();
        let failed = wait_for_route(host, API, "a site conflict", |route| {
            route["state"] == "failed"
        });
        assert_eq!(failed["error"]["code"], "site-conflict", "{failed}");
        wait_for_page(&format!("https://{API}/"), 200, "my own site");
        // The other Route does not notice.
        assert_app(Machine::Host, WEB, "api");

        fs::remove_file(&own).unwrap();
        wait_for_route(host, API, "it back", served);
        wait_for_page(&format!("https://{API}/"), 200, "api saw");
    });
}

/// Caddy gets no certificate of its own for a name that a wildcard site covers, and no public
/// authority gives one for the wildcard of a `.test` name.
#[test]
fn a_wildcard_site_of_the_user_does_not_take_the_certificate_of_a_route() {
    isolated(|host| {
        host.set_up();
        let _app = App::start(8081, "api");
        register(host, API, 8081);
        let own = format!("{CADDY_CONF_D}/mine.caddy");
        let site = format!("*.{ZONE} {{\n\trespond \"every other name\"\n}}\n");
        fs::write(own, site).unwrap();
        // The daemon applies the Caddy file again with a new Route.
        register(host, WEB, 8081);

        // The daemon has seen the site of the user.
        let caddy_file = fs::read_to_string(CADDY_FILE).unwrap();
        assert!(
            caddy_file.contains("tls force_automate"),
            "[caddy] {caddy_file}"
        );
        for name in [API, WEB] {
            let url = format!("https://{name}/");
            wait_for_page(&url, 200, &format!("api saw {name}"));
        }
    });
}

#[test]
fn a_broken_caddyfile_leaves_caddy_running_and_is_named_until_it_is_repaired() {
    isolated(|host| {
        host.set_up();
        let _app = App::start(8081, "api");
        register(host, API, 8081);
        let starts = host.systemd.starts(CADDY);

        let repaired = fs::read_to_string(CADDYFILE).unwrap();
        fs::write(CADDYFILE, format!("{repaired}\nbroken.test {{\n")).unwrap();
        let args = ["register", WEB, "--port", "8081", "--json"];
        let output = host.cli(User::Operator, &args);
        let found = text(&output);
        assert!(!output.status.success(), "[register] {found}");
        let envelope: Value = serde_json::from_slice(&output.stdout).unwrap();
        let error = &envelope["error"];
        assert_eq!(error["code"], "apply-failed", "[register] {found}");
        assert_eq!(error["details"]["stored"], true, "[register] {found}");
        let message = error["message"].as_str().unwrap();
        assert!(message.contains(CADDYFILE), "[register] {found}");

        let report = route(host, WEB);
        assert_eq!(report["state"], "failed", "{report}");
        assert_eq!(report["applied"], false, "{report}");
        assert_eq!(report["error"]["code"], "apply-failed", "{report}");
        let message = report["error"]["message"].as_str().unwrap();
        assert!(message.contains(CADDYFILE), "{report}");
        assert_eq!(host.systemd.state(CADDY).0, "active", "[caddy]");
        assert_eq!(host.systemd.starts(CADDY), starts, "[caddy] restarted");
        assert_app(Machine::Device, API, "api");

        // The daemon tries again by itself.
        fs::write(CADDYFILE, repaired).unwrap();
        wait_for_route(host, WEB, "it applied", served);
        assert_app(Machine::Device, WEB, "api");
        assert_app(Machine::Device, API, "api");
    });
}

#[test]
fn a_stopped_caddy_is_started_again_by_the_next_audit() {
    isolated(|host| {
        host.audit_every(AUDIT);
        host.set_up();
        let _app = App::start(8081, "api");
        register(host, API, 8081);

        host.systemd.run(Job::Stop, CADDY);
        assert!(fetch(Machine::Host, &format!("https://{API}/")).is_err());
        wait_for_page(&format!("https://{API}/"), 200, "api saw");
        assert_eq!(host.systemd.state(CADDY).0, "active", "[caddy]");
    });
}

/// Arch's unit allows 10 starts in 4 hours, and then refuses the administrator too.
#[test]
fn a_caddy_that_cannot_start_is_not_started_over_and_over() {
    isolated(|host| {
        host.audit_every(AUDIT);
        host.set_up();
        let _app = App::start(8081, "api");
        register(host, API, 8081);

        let repaired = fs::read_to_string(CADDYFILE).unwrap();
        fs::write(CADDYFILE, format!("{repaired}\nbroken.test {{\n")).unwrap();
        let before = host.systemd.starts(CADDY);
        host.systemd.run(Job::Stop, CADDY);
        let started = || host.systemd.starts(CADDY) - before;
        eventually("[daemon] one start", APPLY_LIMIT, || match started() {
            0 => Err("none".to_owned()),
            _ => Ok(()),
        });
        // Audits and retries, also of a daemon that was restarted.
        thread::sleep(AUDIT * 3);
        host.systemd.run(Job::Restart, DAEMON);
        thread::sleep(AUDIT * 3);
        assert_eq!(started(), 1, "[caddy]");

        // A user who asks over and over.
        let args = ["register", WEB, "--port", "8081", "--json"];
        for attempt in 0..8 {
            let output = host.cli(User::Operator, &args);
            let found = text(&output);
            assert!(!output.status.success(), "[register {attempt}] {found}");
            assert!(found.contains("reset-failed caddy"), "[register] {found}");
        }
        assert_eq!(started(), 6, "[caddy]");

        // The administrator repairs and starts it, and the daemon applies the rest.
        fs::write(CADDYFILE, repaired).unwrap();
        host.systemd.run(Job::Start, CADDY);
        // Rather than wait for the next retry, which by now is up to a minute away.
        host.data(User::Admin, &["reload", "--json"]);
        wait_for_route(host, WEB, "it applied", served);
        assert_app(Machine::Device, WEB, "api");
    });
}

/// Caddy adds no redirect for a name that a plain HTTP wildcard also matches.
#[test]
fn a_name_below_a_plain_http_wildcard_still_redirects_to_https() {
    isolated(|host| {
        const PLAIN: &str = "plain.test";
        const SAFE: &str = "safe.plain.test";
        host.set_up();
        for (zone, tls) in [(PLAIN, "http-only"), (SAFE, "internal")] {
            host.data(User::Admin, &["zone", "add", zone, "--tls", tls, "--json"]);
        }
        let url = format!("http://{SAFE}/path?q=1");
        for from in [Machine::Host, Machine::Device] {
            // The last `--write-out` wins, and `fetch` reads the status from its last line.
            let write_out = ["--write-out", "\n%{redirect_url}\n%{http_code}"];
            let response = fetch_with(from, &url, &write_out).unwrap();
            assert_eq!(response.status, 308, "[caddy] {response:?}");
            let target = format!("https://{SAFE}/path?q=1");
            assert!(response.body.ends_with(&target), "[caddy] {response:?}");
        }
        // The access rule covers this redirect too (ADR-0010).
        for command in [
            "ip addr add 203.0.113.1/24 dev lan0",
            "ip netns exec device ip addr add 203.0.113.2/24 dev eth0",
        ] {
            let status = std::process::Command::new("sh")
                .args(["-c", command])
                .status()
                .unwrap();
            assert!(status.success(), "[network] {command}");
        }
        let to_public = format!("{SAFE}:80:203.0.113.1");
        let response = fetch_with(Machine::Device, &url, &["--resolve", &to_public]);
        let error = response.expect_err("[caddy] a public address was answered");
        assert!(error.contains("Empty reply"), "[caddy] {error}");
    });
}

/// `/etc/caddy` as some administrators have it, closed to everybody but Caddy.
#[test]
fn a_directory_of_caddy_that_the_daemon_may_not_enter_is_named() {
    isolated(|host| {
        host.set_up();
        let status = std::process::Command::new("sh")
            .args(["-c", "chown root:caddy /etc/caddy && chmod 0750 /etc/caddy"])
            .status()
            .unwrap();
        assert!(status.success());
        let args = ["register", API, "--port", "8081", "--json"];
        let output = host.cli(User::Operator, &args);
        let found = text(&output);
        assert!(!output.status.success(), "[register] {found}");
        assert!(found.contains("may not look into"), "[register] {found}");
        assert!(found.contains("chmod o+x /etc/caddy"), "[register] {found}");
        let output = host.cli(User::Root, &["bootstrap", "--dry-run"]);
        let found = text(&output);
        assert!(
            found.contains("may not enter /etc/caddy"),
            "[bootstrap] {found}"
        );
    });
}

#[test]
fn an_open_websocket_survives_the_registration_of_another_route() {
    isolated(|host| {
        host.set_up();
        let _app = App::start(8081, "api");
        register(host, API, 8081);
        let mut socket = WebSocket::open(API);
        socket.assert_echoes("before");

        let reloads = host.systemd.reloads(CADDY);
        register(host, WEB, 8081);
        assert!(
            host.systemd.reloads(CADDY) > reloads,
            "[caddy] not reloaded"
        );
        assert_app(Machine::Host, WEB, "api");
        socket.assert_echoes("after");
    });
}

#[test]
fn a_change_of_a_route_does_not_restart_dnsmasq() {
    isolated(|host| {
        host.set_up();
        let starts = host.systemd.starts(DNSMASQ);
        let pid = fs::read_to_string("/run/dnsmasq.pid").unwrap();
        let _app = App::start(8082, "web");

        register(host, API, 8081);
        register(host, API, 8082);
        assert_app(Machine::Host, API, "web");
        // A restart would be held back until `min_apply_interval` has passed since the last one, and
        // unregistering would take its reason away. Nothing tells that none is coming, so wait.
        thread::sleep(PAST_MIN_APPLY);
        assert_eq!(host.systemd.starts(DNSMASQ), starts, "[dnsmasq] restarted");
        host.data(User::Operator, &["unregister", API, "--json"]);

        assert_eq!(host.systemd.starts(DNSMASQ), starts, "[dnsmasq] restarted");
        let now = fs::read_to_string("/run/dnsmasq.pid").unwrap();
        assert_eq!(now, pid, "[dnsmasq] another process");
    });
}

#[test]
fn a_zone_that_is_added_and_removed_takes_its_routes_with_it() {
    isolated(|host| {
        const OTHER: &str = "other.test";
        const NAME: &str = "api.other.test";
        host.set_up();
        let _app = App::start(8081, "api");

        host.data(User::Admin, &["zone", "add", OTHER, "--json"]);
        register(host, NAME, 8081);
        register(host, API, 8081);
        for from in [Machine::Host, Machine::Device] {
            assert_app(from, NAME, "api");
        }

        host.data(User::Admin, &["zone", "remove", OTHER, "--json"]);
        let report = route(host, NAME);
        assert_eq!(report["state"], "failed", "{report}");
        assert_eq!(report["error"]["code"], "zone-not-managed", "{report}");
        let answer = host.lan.ask(Machine::Device, HOST, NAME, RecordType::A);
        let code = answer.as_ref().map(|answer| answer.code);
        assert_ne!(code, Ok(ResponseCode::NoError), "[dnsmasq] {answer:?}");
        let caddy_file = fs::read_to_string(CADDY_FILE).unwrap();
        assert!(!caddy_file.contains(OTHER), "[caddy] {caddy_file}");
        assert_app(Machine::Device, API, "api");

        // The Route was kept.
        host.data(User::Admin, &["zone", "add", OTHER, "--json"]);
        wait_for_route(host, NAME, "it back", served);
        assert_app(Machine::Device, NAME, "api");
    });
}

/// AC-3 of the plan.
#[test]
fn routes_registered_in_a_loop_without_waiting_share_one_reload() {
    isolated(|host| {
        const COUNT: usize = 10;
        host.set_up();
        let _app = App::start(8081, "api");
        let reloads = host.systemd.reloads(CADDY);

        let script = format!(
            "for i in $(seq {COUNT}); do \
             {PROGRAM} register r$i.{ZONE} --port 8081 --no-wait >/dev/null || exit 1; done"
        );
        let started = Instant::now();
        let output = std::process::Command::new("timeout")
            .args([
                "60", "setpriv", "--reuid", "operator", "--regid", "operator",
            ])
            .args(["--init-groups", "sh", "-c", &script])
            .output()
            .unwrap();
        let looped = started.elapsed();
        assert!(output.status.success(), "[register] {}", text(&output));
        eventually("[daemon] every Route applied", APPLY_LIMIT, || {
            let list = host.data(User::Operator, &["list", "--json"]);
            let routes = list["routes"].as_array().unwrap();
            if routes.len() == COUNT && routes.iter().all(served) {
                Ok(())
            } else {
                Err(list.to_string())
            }
        });
        let applied = started.elapsed();
        for number in 1..=COUNT {
            assert_app(Machine::Device, &format!("r{number}.{ZONE}"), "api");
        }
        let used = host.systemd.reloads(CADDY) - reloads;
        println!("AC-3: registered in {looped:?}, applied after {applied:?}, reloads: {used}");
        // A loop that takes longer than the daemon collects changes needs a second one.
        assert!(
            used == 1 || (used == 2 && looped >= LONGEST_BURST),
            "[caddy] {used} reloads for a loop of {looped:?}"
        );
    });
}

#[test]
fn a_reserved_port_serves_the_app_that_listens_on_it() {
    isolated(|host| {
        host.set_up();
        let args = ["port", "allocate", "--name", API, "--json"];
        let reserved = host.data(User::Operator, &args);
        let port = reserved["port"].as_u64().unwrap();

        let args = ["register", API, "--allocate-port", "--json"];
        let route = host.data(User::Operator, &args);
        assert_eq!(route["upstream"]["port"], port, "[register] {route}");
        let _app = App::start(port.try_into().unwrap(), "api");
        assert_app(Machine::Device, API, "api");

        let args = ["register", WEB, "--allocate-port", "--json"];
        let other = host.data(User::Operator, &args);
        assert_ne!(other["upstream"]["port"], port, "[register] {other}");

        let port = port.to_string();
        let args = ["port", "release", &port, "--json"];
        let output = host.cli(User::Operator, &args);
        assert!(!output.status.success(), "a used port: {}", text(&output));
        host.data(User::Operator, &["unregister", API, "--json"]);
        host.data(User::Operator, &args);
    });
}

#[test]
fn doctor_is_all_green_with_routes_and_names_what_breaks_them() {
    isolated(|host| {
        host.set_up();
        host.systemd.enable(DAEMON);
        let _app = App::start(8081, "api");
        register(host, API, 8081);
        let report = host.data(User::Operator, &["doctor", "--json"]);
        for check in report["checks"].as_array().unwrap() {
            assert_eq!(check["severity"], "pass", "[doctor] {report:#}");
        }

        // A Route that fails.
        let own = format!("{CADDY_CONF_D}/mine.caddy");
        fs::write(own, format!("{WEB} {{\n\ttls internal\n}}\n")).unwrap();
        host.data(User::Admin, &["reload", "--json"]);
        host.wait_for_status("ready", |status| status["daemon"]["state"] == "ready");
        let args = ["register", WEB, "--port", "8081", "--json"];
        let output = host.cli(User::Operator, &args);
        assert!(!output.status.success(), "[register] {}", text(&output));
        assert_eq!(failed_checks(host), ["routes"]);
        let status = host.status();
        assert_eq!(status["routes"]["failed"], 1, "[daemon: status] {status}");

        // And a Caddy that does not run. The audit, which would start it, is a minute away.
        host.systemd.run(Job::Stop, CADDY);
        assert_eq!(failed_checks(host), ["units", "routes"]);
    });
}

/// The ids of the checks that `doctor` fails, which makes it exit with 5.
fn failed_checks(host: &Host) -> Vec<String> {
    let output = host.cli(User::Operator, &["doctor", "--json"]);
    let found = text(&output);
    assert_eq!(output.status.code(), Some(5), "[doctor] {found}");
    let envelope: Value = serde_json::from_slice(&output.stdout).unwrap();
    let checks = envelope["data"]["checks"].as_array().unwrap();
    checks
        .iter()
        .filter(|check| check["severity"] == "fail")
        .map(|check| check["id"].as_str().unwrap().to_owned())
        .collect()
}
