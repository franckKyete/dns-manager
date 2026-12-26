//! The generated Caddy file: golden files that the real `caddy adapt` accepts, and the rules no
//! input may break.
//!
//! Run with `UPDATE_GOLDEN=1` to write the golden files again after a deliberate change.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::Command;

use dns_manager_core::config::DnsConfig;
use dns_manager_core::dns::DropInFiles;
use dns_manager_core::domain::hostname::Hostname;
use dns_manager_core::domain::route::{Route, RouteOptions};
use dns_manager_core::domain::upstream::{Scheme, Upstream};
use dns_manager_core::domain::zone::TlsMode;
use dns_manager_core::error::ErrorCode;
use dns_manager_core::paths::Paths;
use dns_manager_core::proxy::render::{CaddyFile, PROOF_HOST, proof_version, render};
use dns_manager_core::reconcile::pipeline::DesiredState;
use proptest::prelude::*;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn name(name: &str) -> Hostname {
    name.parse().unwrap()
}

fn route(scheme: Scheme, host: &str, port: u16) -> Route {
    let value: Value = json!({
        "id": "00000000-0000-0000-0000-000000000000",
        "owner_node": "00000000-0000-0000-0000-000000000000",
        "owner": { "uid": 1000, "label": "default" },
        "upstream": { "scheme": "http", "host": "localhost", "port": 1 },
        "options": {
            "wildcard": false, "insecure_upstream_tls": false,
            "host_header": null, "allow_remote_upstream": false
        },
        "pinned": false, "bindings": [], "revision": 1,
        "created_at": "2026-12-23T15:00:00Z", "updated_at": "2026-12-23T15:00:00Z"
    });
    let mut route: Route = serde_json::from_value(value).unwrap();
    route.upstream = Upstream {
        scheme,
        host: host.to_owned(),
        port,
        extra: route.upstream.extra,
    };
    route
}

fn local(port: u16) -> Route {
    route(Scheme::Http, "localhost", port)
}

fn with(mut route: Route, change: impl FnOnce(&mut RouteOptions)) -> Route {
    change(&mut route.options);
    route
}

/// With the grant of an admin for an Upstream on another machine.
fn remote(route: Route) -> Route {
    with(route, |options| options.allow_remote_upstream = true)
}

fn wildcard(route: Route) -> Route {
    with(route, |options| options.wildcard = true)
}

fn host_header(route: Route, value: &str) -> Route {
    with(route, |options| {
        options.host_header = Some(value.to_owned())
    })
}

fn desired(zones: &[(&str, TlsMode)], routes: Vec<(&str, Route)>) -> DesiredState {
    DesiredState {
        advertised_address: Ipv4Addr::new(192, 168, 1, 20),
        zones: zones.iter().map(|(zone, tls)| (name(zone), *tls)).collect(),
        dns: DnsConfig::default(),
        routes: routes
            .into_iter()
            .map(|(hostname, route)| (name(hostname), route))
            .collect(),
    }
}

const INTERNAL: &[(&str, TlsMode)] = &[("myapp.test", TlsMode::Internal)];

/// The cases of plan §10, and every form an Upstream can take in the file.
fn golden_cases() -> Vec<(&'static str, DesiredState)> {
    let insecure = |route| with(route, |options| options.insecure_upstream_tls = true);
    vec![
        (
            "nested-zones",
            desired(
                &[
                    ("plain.test", TlsMode::HttpOnly),
                    ("safe.plain.test", TlsMode::Internal),
                    // Below a wildcard Route that is served over plain HTTP only.
                    ("b.t.plain.test", TlsMode::Internal),
                ],
                vec![
                    ("t.plain.test", wildcard(local(3000))),
                    ("a.t.plain.test", local(3001)),
                    ("api.safe.plain.test", local(3002)),
                ],
            ),
        ),
        (
            "one-route",
            desired(INTERNAL, vec![("api.myapp.test", local(3005))]),
        ),
        (
            "wildcard",
            desired(
                INTERNAL,
                vec![
                    ("tenants.myapp.test", wildcard(local(3000))),
                    ("admin.tenants.myapp.test", local(3001)),
                ],
            ),
        ),
        (
            "http-only",
            desired(
                &[("plain.test", TlsMode::HttpOnly)],
                vec![
                    ("api.plain.test", local(3005)),
                    ("t.plain.test", wildcard(local(3006))),
                ],
            ),
        ),
        (
            "https-upstream",
            desired(
                INTERNAL,
                vec![
                    ("a.myapp.test", route(Scheme::Https, "localhost", 8443)),
                    (
                        "b.myapp.test",
                        insecure(route(Scheme::Https, "127.0.0.1", 8443)),
                    ),
                    // Means nothing without TLS, so it is not written.
                    ("c.myapp.test", insecure(local(3000))),
                ],
            ),
        ),
        (
            "host-header",
            desired(
                INTERNAL,
                vec![(
                    "shop.myapp.test",
                    host_header(local(8000), "shop.example.com:8000"),
                )],
            ),
        ),
        (
            "zone-own-name",
            desired(
                &[
                    ("myapp.test", TlsMode::Internal),
                    ("other.test", TlsMode::Internal),
                    ("plain.test", TlsMode::HttpOnly),
                    // A Reserved Host of `plain.test` that is a Zone, and has a site of its own.
                    ("ca.plain.test", TlsMode::HttpOnly),
                ],
                vec![
                    ("myapp.test", local(3000)),
                    ("other.test", wildcard(local(3001))),
                    ("plain.test", wildcard(local(3002))),
                ],
            ),
        ),
        (
            "several-zones",
            desired(
                &[
                    ("b.test", TlsMode::HttpOnly),
                    ("myapp.test", TlsMode::Internal),
                    ("deep.myapp.test", TlsMode::HttpOnly),
                ],
                vec![
                    ("z.b.test", local(3002)),
                    ("api.myapp.test", local(3000)),
                    // In the longest Zone, which decides how it is served.
                    ("api.deep.myapp.test", local(3001)),
                ],
            ),
        ),
        ("no-routes", desired(INTERNAL, Vec::new())),
        (
            "upstream-forms",
            desired(
                INTERNAL,
                vec![
                    ("a.myapp.test", route(Scheme::Http, "::1", 3000)),
                    ("b.myapp.test", route(Scheme::Https, "[fd00::2]", 3000)),
                    (
                        "c.myapp.test",
                        remote(route(Scheme::Http, "my_app.lan", 80)),
                    ),
                    // A scheme against the usual one of the port, which Caddy refuses in a URL.
                    ("d.myapp.test", route(Scheme::Http, "10.0.0.2", 443)),
                    ("e.myapp.test", route(Scheme::Https, "10.0.0.2", 80)),
                    (
                        "f.myapp.test",
                        insecure(route(Scheme::Https, "10.0.0.2", 80)),
                    ),
                    ("g.myapp.test", host_header(local(3000), "[::1]:3000")),
                ],
            ),
        ),
    ]
}

fn golden_path(case: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden-caddy")
        .join(format!("{case}.caddy"))
}

#[test]
fn the_files_are_the_golden_ones() {
    let update = std::env::var_os("UPDATE_GOLDEN").is_some();
    for (case, desired) in golden_cases() {
        let file = render(&desired);
        assert!(file.left_out.is_empty(), "{case}: {:?}", file.left_out);
        if update {
            fs::write(golden_path(case), file.artifact.contents()).unwrap();
        }
        let golden = fs::read_to_string(golden_path(case)).unwrap();
        assert_eq!(file.artifact.contents(), golden, "{case}");
    }
}

/// Needs `caddy` of the version CI installs.
#[test]
fn caddy_accepts_every_golden_file() {
    let home = tempfile::tempdir().unwrap();
    for (case, _) in golden_cases() {
        let output = Command::new("caddy")
            .args(["adapt", "--adapter", "caddyfile", "--config"])
            .arg(golden_path(case))
            .env("HOME", home.path())
            .env("XDG_CONFIG_HOME", home.path().join("config"))
            .env("XDG_DATA_HOME", home.path().join("data"))
            .output()
            .expect("`caddy` must be installed for this test");
        assert!(
            output.status.success(),
            "{case}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

/// Labels that start with `xn--`, most of them nonsense, from a fixed sequence.
fn xn_labels() -> Vec<String> {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-";
    let mut seed = 1u64;
    let mut next = move |below: usize| {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        (seed >> 33) as usize % below
    };
    let mut labels: Vec<_> = ["mnchen-3ya", "ls8h", "zzzzzzzz", "99999999999", "a", "abc"]
        .map(|rest| format!("xn--{rest}"))
        .into();
    labels.extend((0..3000).map(|_| {
        let rest: String = (0..=next(12))
            .map(|_| char::from(ALPHABET[next(ALPHABET.len())]))
            .collect();
        format!("xn--{}", rest.trim_end_matches('-'))
    }));
    labels
}

/// Whatever the rules let through has to load: a name that Caddy refuses would hold back every
/// change. `caddy adapt` does not tell, so the file is validated, which provisions it.
#[test]
fn caddy_loads_every_xn_name_that_is_let_through() {
    let names: BTreeSet<_> = xn_labels()
        .into_iter()
        .filter_map(|label| format!("{label}.a.test").parse::<Hostname>().ok())
        .collect();
    let (allowed, refused): (Vec<_>, Vec<_>) =
        names.iter().partition(|name| name.check_idna().is_ok());
    assert!(allowed.len() > 100 && refused.len() > 100);

    // As Upstream and `Host` header such a name is only text, which Caddy does not decode.
    let text = "xn--zzzzzzzz.test";
    let remote = with(route(Scheme::Http, text, 3000), |options| {
        options.allow_remote_upstream = true;
        options.host_header = Some(text.into());
    });
    let routes = allowed
        .iter()
        .map(|name| (name.as_str(), local(3000)))
        .chain([("api.a.test", remote)])
        // Refused ones are in the state only if it was edited, and are left out.
        .chain(refused.iter().map(|name| (name.as_str(), local(3000))))
        .collect();
    // The same labels as Zones, whose pages are served under them.
    let as_zone = |name: &Hostname| name.as_str().replace(".a.test", ".test");
    let added: Vec<_> = allowed.iter().chain(&refused).map(|n| as_zone(n)).collect();
    let zones: Vec<_> = added
        .iter()
        .enumerate()
        .map(|(index, zone)| {
            let tls = [TlsMode::Internal, TlsMode::HttpOnly][index % 2];
            (zone.as_str(), tls)
        })
        .chain([("a.test", TlsMode::Internal)])
        .collect();
    let file = render(&desired(&zones, routes));
    assert_eq!(file.left_out.len(), refused.len());

    let home = tempfile::tempdir().unwrap();
    let caddyfile = home.path().join("Caddyfile");
    let contents = format!("{{\n\tskip_install_trust\n}}\n{}", file.artifact.contents());
    fs::write(&caddyfile, contents).unwrap();
    let output = Command::new("timeout")
        .args([
            "60",
            "caddy",
            "validate",
            "--adapter",
            "caddyfile",
            "--config",
        ])
        .arg(&caddyfile)
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path().join("config"))
        .env("XDG_DATA_HOME", home.path().join("data"))
        .output()
        .expect("`caddy` must be installed for this test");
    let log = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "{}",
        log.lines().last().unwrap_or_default()
    );
}

#[test]
fn the_proof_page_answers_the_hash_of_the_rest_of_the_file() {
    let file = render(&golden_cases()[0].1);
    let contents = file.artifact.contents();
    let start = contents.find(&format!("\nhttp://{PROOF_HOST}")).unwrap();
    let end = start + contents[start..].find("\n}\n").unwrap() + "\n}\n".len();
    let rest = format!("{}{}", &contents[..start], &contents[end..]);
    let version = hex::encode(Sha256::digest(rest));
    assert_eq!(proof_version(contents), Some(version.as_str()));
    // An empty file is what there was before the first one.
    assert_eq!(proof_version(""), None);

    let other = render(&desired(INTERNAL, vec![("api.myapp.test", local(3006))]));
    assert_ne!(proof_version(other.artifact.contents()), Some(&*version));
}

#[test]
fn each_served_route_has_its_block_in_the_file() {
    for (case, desired) in golden_cases() {
        let file = render(&desired);
        assert!(file.blocks.keys().eq(desired.routes.keys()), "{case}");
        for (hostname, block) in &file.blocks {
            assert!(block.starts_with(&format!("# Route {hostname}\n")));
            assert!(file.artifact.contents().contains(block), "{case}");
        }
    }
}

fn left_out_code(file: &CaddyFile, hostname: &str) -> Option<ErrorCode> {
    file.left_out.get(&name(hostname)).map(|error| error.code)
}

#[test]
fn a_route_that_cannot_be_written_is_left_out_with_the_reason() {
    let state = desired(
        INTERNAL,
        vec![
            ("good.myapp.test", local(3000)),
            (
                "host.myapp.test",
                route(Scheme::Http, "localhost {\n}", 3000),
            ),
            ("port.myapp.test", local(0)),
            (
                "header.myapp.test",
                host_header(local(3000), "a\"\nrespond"),
            ),
            ("gone.other.test", local(3000)),
            // Had it been served, the Zone's page would be gone too.
            ("myapp.test", local(0)),
        ],
    );
    let file = render(&state);
    for (hostname, code) in [
        ("host.myapp.test", ErrorCode::InvalidRequest),
        ("port.myapp.test", ErrorCode::InvalidRequest),
        ("header.myapp.test", ErrorCode::InvalidRequest),
        ("gone.other.test", ErrorCode::ZoneNotManaged),
        ("myapp.test", ErrorCode::InvalidRequest),
    ] {
        assert_eq!(left_out_code(&file, hostname), Some(code), "{hostname}");
    }
    assert_eq!(file.left_out.len(), 5);
    let served = desired(INTERNAL, vec![("good.myapp.test", local(3000))]);
    assert_eq!(file.artifact, render(&served).artifact);
}

/// Registration refuses these, so only an edit of the state file can bring them in.
#[test]
fn a_forbidden_upstream_in_the_state_is_left_out() {
    let state = desired(
        INTERNAL,
        vec![
            ("good.myapp.test", local(3000)),
            ("far.myapp.test", route(Scheme::Http, "example.com", 3000)),
            (
                "any.myapp.test",
                remote(route(Scheme::Http, "0.0.0.0", 3000)),
            ),
            // These would come straight back to Caddy.
            ("loop.myapp.test", remote(local(443))),
            ("own.myapp.test", route(Scheme::Http, "192.168.1.20", 80)),
        ],
    );
    let file = render(&state);
    for hostname in ["far", "any", "loop", "own"] {
        let hostname = format!("{hostname}.myapp.test");
        let code = left_out_code(&file, &hostname);
        assert_eq!(code, Some(ErrorCode::UpstreamForbidden), "{hostname}");
    }
    assert_eq!(file.left_out.len(), 4);
    let served = desired(INTERNAL, vec![("good.myapp.test", local(3000))]);
    assert_eq!(file.artifact, render(&served).artifact);
}

#[test]
fn a_reserved_host_in_the_state_is_left_out() {
    let state = desired(
        INTERNAL,
        vec![
            ("ca.myapp.test", local(3000)),
            ("status.myapp.test", local(3000)),
        ],
    );
    let file = render(&state);
    for hostname in ["ca.myapp.test", "status.myapp.test"] {
        let code = left_out_code(&file, hostname);
        assert_eq!(code, Some(ErrorCode::NameReserved), "{hostname}");
    }
    assert_eq!(
        file.artifact,
        render(&desired(INTERNAL, Vec::new())).artifact
    );
}

#[test]
fn a_wildcard_route_on_a_zone_leaves_the_reserved_hosts_to_the_zone() {
    let state = desired(INTERNAL, vec![("myapp.test", wildcard(local(3000)))]);
    let file = render(&state);
    let contents = file.artifact.contents();
    let zone = "# Zone myapp.test\nca.myapp.test, status.myapp.test {\n";
    assert!(contents.contains(zone), "{contents}");
}

#[test]
fn the_proof_page_cannot_be_taken_over() {
    let state = desired(
        &[(PROOF_HOST, TlsMode::HttpOnly)],
        vec![(PROOF_HOST, local(3000))],
    );
    let file = render(&state);
    assert_eq!(
        left_out_code(&file, PROOF_HOST),
        Some(ErrorCode::NameReserved)
    );
    let contents = file.artifact.contents();
    let sites = contents.matches(&format!("http://{PROOF_HOST} {{")).count();
    assert_eq!(sites, 1, "{contents}");
}

/// The edit goes through the JSON of the state file.
#[test]
fn a_route_edited_by_hand_cannot_add_to_the_file() {
    let mut value = serde_json::to_value(local(3000)).unwrap();
    value["upstream"]["host"] = json!("localhost\n}\nevil.com {\n\trespond 1");
    value["upstream"]["note"] = json!("evil");
    value["options"]["host_header"] = json!("{env.SECRET}");
    value["owner"]["label"] = json!("evil\nevil");
    let edited: Route = serde_json::from_value(value).unwrap();
    let file = render(&desired(INTERNAL, vec![("a.myapp.test", edited)]));
    assert!(!file.artifact.contents().contains("evil"));
    assert!(!file.artifact.contents().contains("env."));
    assert_eq!(file.left_out.len(), 1);
}

#[test]
fn the_caddy_file_has_its_own_name_in_its_own_directory() {
    let root = tempfile::tempdir().unwrap();
    let paths = Paths::with_root(root.path());
    fs::create_dir_all(&paths.caddy_dir).unwrap();
    let files = DropInFiles::caddy(&paths);
    let dir = root.path().join("etc/caddy/dns-manager");
    assert_eq!(files.live(), dir.join("dns-manager.caddy"));
    assert_eq!(files.previous(), dir.join(".prev/dns-manager.caddy"));
    // Out of reach of `import dns-manager/*.caddy`.
    let staged = files.stage("contents").unwrap();
    assert_eq!(staged.parent(), Some(dir.join(".staging").as_path()));

    fs::remove_dir_all(&paths.caddy_dir).unwrap();
    let error = files.stage("contents").unwrap_err();
    assert!(error.message.contains("Caddy file"), "{}", error.message);
}

/// Whether a text can stand in the file without quotes.
fn is_plain(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-_:[]".contains(&byte))
}

/// Whether a line is one the renderer writes itself, with nothing in its variable parts that Caddy
/// would read as anything but a value.
fn is_expected(line: &str) -> bool {
    const FIXED: &[&str] = &[
        "",
        "}",
        "# Generated by dns-manager. Do not edit.",
        "tls internal",
        "@public not remote_ip private_ranges",
        "abort @public",
        "@remote not remote_ip 127.0.0.0/8 ::1",
        "abort @remote",
        "stream_close_delay 1h",
        "transport http {",
        "tls_insecure_skip_verify",
        "tls",
        "handle_errors 502 503 504 {",
        "header Content-Type \"text/html; charset=utf-8\"",
        "header_up Host {host}",
        "redir https://{host}{uri} 308",
        "route {",
    ];
    let line = line.trim_start_matches('\t');
    if FIXED.contains(&line) {
        return true;
    }
    if let Some(text) = line.strip_prefix("respond \"") {
        let text = text.strip_suffix("\" 404").or(text.strip_suffix('"'));
        return text.is_some_and(|text| !text.contains(['"', '{', '}', '\\']));
    }
    if let Some(rest) = line.strip_prefix("reverse_proxy ") {
        let upstream = rest.strip_suffix(" {").unwrap_or_default();
        let dial = upstream
            .split_once("://")
            .map_or(upstream, |(_, dial)| dial);
        return is_plain(dial);
    }
    for prefix in ["# Route ", "# Zone ", "# Redirect ", "header_up Host "] {
        if let Some(value) = line.strip_prefix(prefix) {
            return is_plain(value);
        }
    }
    line.strip_suffix(" {").is_some_and(|addresses| {
        addresses.split(", ").all(|address| {
            let address = address.strip_prefix("http://").unwrap_or(address);
            is_plain(address.strip_prefix("*.").unwrap_or(address))
        })
    })
}

/// Mostly values that are refused, with enough accepted ones to fill the file.
fn text() -> impl Strategy<Value = String> {
    prop_oneof![
        "\\PC{0,40}",
        "[a-z0-9.:\\[\\]{}\"\\\\# \n\t<$_-]{0,20}",
        "[a-z]{1,8}(\\.[a-z]{1,8}){0,2}",
        Just("::1".to_owned()),
        Just("[::1]:80".to_owned()),
    ]
}

fn any_route() -> impl Strategy<Value = Route> {
    let scheme = prop_oneof![Just(Scheme::Http), Just(Scheme::Https)];
    let port = prop_oneof![Just(0u16), Just(80), Just(443), any::<u16>()];
    let flags = any::<(bool, bool, bool)>();
    (scheme, text(), port, proptest::option::of(text()), flags).prop_map(
        |(scheme, host, port, header, (wildcard, insecure, allow_remote))| {
            with(route(scheme, &host, port), |options| {
                options.host_header = header;
                options.wildcard = wildcard;
                options.insecure_upstream_tls = insecure;
                options.allow_remote_upstream = allow_remote;
            })
        },
    )
}

fn any_desired() -> impl Strategy<Value = DesiredState> {
    let zone = prop_oneof![Just("a.test"), Just("b.a.test"), Just("c.test")];
    let tls = prop_oneof![Just(TlsMode::Internal), Just(TlsMode::HttpOnly)];
    let hostname = "([a-z0-9]{1,3}\\.)?(a|b\\.a|c|d)\\.test";
    (
        proptest::collection::btree_map(zone, tls, 0..3),
        proptest::collection::btree_map(hostname, any_route(), 0..6),
    )
        .prop_map(|(zones, routes)| {
            let zones: Vec<_> = zones.into_iter().collect();
            let routes: BTreeMap<_, _> = routes;
            let routes = routes
                .iter()
                .map(|(hostname, route)| (hostname.as_str(), route.clone()))
                .collect();
            desired(&zones, routes)
        })
}

proptest! {
    #[test]
    fn nothing_unescaped_reaches_the_file(desired in any_desired()) {
        let file = render(&desired);
        for line in file.artifact.contents().lines() {
            prop_assert!(is_expected(line), "{line:?}");
        }
    }

    /// Lines alone do not show that no value opens or closes a block.
    #[test]
    fn there_is_one_top_level_block_for_each_thing_that_is_served(desired in any_desired()) {
        let file = render(&desired);
        let contents = file.artifact.contents();
        let count = |found: fn(&str) -> bool| contents.lines().filter(|line| found(line)).count();
        let routes = count(|line| line.starts_with("# Route "));
        let zones = count(|line| line.starts_with("# Zone "));
        let redirects = count(|line| line.starts_with("# Redirect "));
        prop_assert_eq!(routes, file.blocks.len());
        prop_assert!(zones <= desired.zones.len());
        // One more for the proof page.
        let blocks = 1 + routes + zones + redirects;
        let opened = count(|line| !line.starts_with(['\t', '#']) && line.ends_with(" {"));
        prop_assert_eq!(opened, blocks, "{}", contents);
        prop_assert_eq!(count(|line| line == "}"), blocks, "{}", contents);
        let depth = contents.lines().try_fold(0i32, |depth, line| {
            let depth = match line.trim_start_matches('\t') {
                "}" => depth - 1,
                line if !line.starts_with('#') && line.ends_with(" {") => depth + 1,
                _ => depth,
            };
            (depth >= 0).then_some(depth)
        });
        prop_assert_eq!(depth, Some(0), "{}", contents);
    }

    #[test]
    fn rendering_is_deterministic_and_sorted_by_hostname(desired in any_desired()) {
        let file = render(&desired);
        prop_assert_eq!(&render(&desired.clone()), &file);

        let names: Vec<_> = file
            .artifact
            .contents()
            .lines()
            .filter_map(|line| line.strip_prefix("# Route ").or(line.strip_prefix("# Zone ")))
            .map(name)
            .collect();
        prop_assert!(names.is_sorted(), "{:?}", names);

        // A Route that is left out leaves no trace.
        let mut served = desired;
        served.routes.retain(|hostname, _| !file.left_out.contains_key(hostname));
        prop_assert_eq!(render(&served).artifact, file.artifact);
    }
}
