//! The check of the Caddy file with the user's Caddyfile: with the real `caddy adapt`, and with a
//! stand-in for what the real one cannot be made to do.
//!
//! Needs `caddy` of the version CI installs.

use std::fs;
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use dns_manager_core::config::DnsConfig;
use dns_manager_core::dns::DropInFiles;
use dns_manager_core::domain::hostname::Hostname;
use dns_manager_core::domain::route::Route;
use dns_manager_core::domain::zone::TlsMode;
use dns_manager_core::error::{DaemonError, ErrorCode};
use dns_manager_core::paths::Paths;
use dns_manager_core::proxy::adapt::{Adapt, AdaptError, CaddyAdapt, IMPORT_LINE};
use dns_manager_core::proxy::check::{Checked, RouteCheck};
use dns_manager_core::reconcile::pipeline::DesiredState;
use rustix::fs::{CWD, FileType, Mode};
use serde_json::json;

fn name(name: &str) -> Hostname {
    name.parse().unwrap()
}

fn route(port: u16) -> Route {
    serde_json::from_value(json!({
        "id": "00000000-0000-0000-0000-000000000000",
        "owner_node": "00000000-0000-0000-0000-000000000000",
        "owner": { "uid": 1000, "label": "default" },
        "upstream": { "scheme": "http", "host": "localhost", "port": port },
        "options": {
            "wildcard": false, "insecure_upstream_tls": false,
            "host_header": null, "allow_remote_upstream": false
        },
        "pinned": false, "bindings": [], "revision": 1,
        "created_at": "2026-12-23T15:00:00Z", "updated_at": "2026-12-23T15:00:00Z"
    }))
    .unwrap()
}

/// Routes in the `internal` Zone `myapp.test`.
fn desired(routes: &[(&str, u16)]) -> DesiredState {
    DesiredState {
        advertised_address: Ipv4Addr::new(192, 168, 1, 20),
        zones: [(name("myapp.test"), TlsMode::Internal)].into(),
        dns: DnsConfig::default(),
        routes: routes
            .iter()
            .map(|(hostname, port)| (name(hostname), route(*port)))
            .collect(),
    }
}

const THREE: &[(&str, u16)] = &[
    ("admin.myapp.test", 3000),
    ("api.myapp.test", 3001),
    ("web.myapp.test", 3002),
];

/// A host with a Caddyfile that imports the Caddy file.
struct Host {
    _root: tempfile::TempDir,
    paths: Paths,
    check: RouteCheck,
}

fn host_with(adapt: Arc<dyn Adapt>, sites: &str) -> Host {
    let root = tempfile::tempdir().unwrap();
    let paths = Paths::with_root(root.path());
    fs::create_dir_all(&paths.caddy_dir).unwrap();
    fs::create_dir_all(&paths.state_dir).unwrap();
    let host = Host {
        check: RouteCheck::new(paths.clone(), adapt),
        paths,
        _root: root,
    };
    host.write_sites(sites);
    host
}

fn host(sites: &str) -> Host {
    let adapt = CaddyAdapt::new(Duration::from_secs(60));
    host_with(Arc::new(adapt), sites)
}

impl Host {
    fn caddyfile(&self) -> PathBuf {
        self.paths.host("/etc/caddy/Caddyfile")
    }

    fn write_sites(&self, sites: &str) {
        fs::write(self.caddyfile(), format!("{sites}\n{IMPORT_LINE}\n")).unwrap();
    }

    fn check_dir(&self) -> PathBuf {
        self.paths.state_dir.join("caddy/check")
    }

    async fn render(&self, desired: &DesiredState) -> Checked {
        let checked = self.check.render(desired).await.unwrap();
        // There is no directory if there was nothing to run `caddy` on.
        let left = fs::read_dir(self.check_dir()).map_or(0, Iterator::count);
        assert_eq!(left, 0);
        checked
    }

    /// What the proxy does once Caddy uses the file.
    fn commit(&self, checked: &Checked) {
        let previous = DropInFiles::caddy(&self.paths).previous();
        fs::create_dir_all(previous.parent().unwrap()).unwrap();
        fs::write(previous, checked.file.artifact.contents()).unwrap();
    }
}

fn served(checked: &Checked) -> Vec<&str> {
    checked.file.blocks.keys().map(Hostname::as_str).collect()
}

fn left_out(checked: &Checked) -> Vec<(&str, ErrorCode)> {
    let left_out = checked.file.left_out.iter();
    left_out
        .map(|(hostname, error)| (hostname.as_str(), error.code))
        .collect()
}

#[tokio::test]
async fn a_colliding_route_is_left_out_until_the_site_is_gone() {
    let host = host("api.myapp.test {\n\trespond \"mine\"\n}");
    let checked = host.render(&desired(THREE)).await;
    assert_eq!(checked.caddyfile_error, None);
    assert_eq!(
        left_out(&checked),
        [("api.myapp.test", ErrorCode::SiteConflict)]
    );
    assert_eq!(served(&checked), ["admin.myapp.test", "web.myapp.test"]);

    // What registration asks.
    let sites = host.check.user_sites().borrow().clone();
    let conflict = sites.conflict(&name("api.myapp.test"), TlsMode::Internal, false);
    assert_eq!(conflict.unwrap().code, ErrorCode::SiteConflict);

    host.write_sites("");
    let checked = host.render(&desired(THREE)).await;
    assert_eq!(left_out(&checked), []);
    assert_eq!(served(&checked).len(), 3);
}

#[tokio::test]
async fn the_sites_of_the_user_win_over_routes_and_zone_pages() {
    // A wildcard site, the Zone's own name, and global options that move the ports.
    let host = host(
        "{\n\thttp_port 8080\n\thttps_port 8443\n}\n\
         *.myapp.test {\n\trespond \"mine\"\n}\n\
         myapp.test {\n\trespond \"mine\"\n}\n\
         http://admin.myapp.test {\n\trespond \"plain\"\n}",
    );
    let mut state = desired(THREE);
    state.routes.insert(name("myapp.test"), route(3003));
    let checked = host.render(&state).await;
    assert_eq!(checked.caddyfile_error, None);
    assert_eq!(
        left_out(&checked),
        [("myapp.test", ErrorCode::SiteConflict)]
    );
    // Exact Routes keep working, and the plain site is on another port than `admin`'s Route.
    assert_eq!(served(&checked).len(), 3);
    assert!(!checked.file.artifact.contents().contains("# Zone "));
    assert_eq!(checked.file.replaced_pages, [name("myapp.test")].into());
}

/// Caddy refuses a name with two ways to get its certificate, which no list of hosts and ports
/// shows.
const OTHER_CERTIFICATE: &str = "api.myapp.test:9443 {\n\ttls admin@example.com\n}";

#[tokio::test]
async fn one_bad_route_among_good_ones_is_found() {
    let host = host(OTHER_CERTIFICATE);
    let state = desired(THREE);
    let checked = host.render(&state).await;
    assert_eq!(
        left_out(&checked),
        [("api.myapp.test", ErrorCode::ApplyFailed)]
    );
    assert_eq!(served(&checked), ["admin.myapp.test", "web.myapp.test"]);
    assert!(!checked.file.artifact.contents().contains("# Route api."));
    assert_eq!(host.render(&state).await, checked);
}

#[tokio::test]
async fn an_unchanged_route_that_a_change_of_the_caddyfile_breaks_is_found() {
    let host = host("");
    let state = desired(THREE);
    host.commit(&host.render(&state).await);

    host.write_sites(OTHER_CERTIFICATE);
    let mut state = state;
    state.routes.insert(name("new.myapp.test"), route(3003));
    let checked = host.render(&state).await;
    assert_eq!(
        left_out(&checked),
        [("api.myapp.test", ErrorCode::ApplyFailed)]
    );
    assert_eq!(served(&checked).len(), 3);
}

#[tokio::test]
async fn a_failing_baseline_skips_the_check_and_names_the_caddyfile() {
    for sites in [
        "api.myapp.test {\n\tsecret_token hunter2\n}",
        "import sites/*.caddy",
        "import nowhere",
    ] {
        let host = host(sites);
        let checked = host.render(&desired(THREE)).await;
        assert_eq!(served(&checked).len(), 3, "{sites}");
        let error = checked.caddyfile_error.unwrap();
        assert!(error.message.contains("/etc/caddy/Caddyfile"), "{error}");
        // Nothing that `caddy` printed is passed on.
        assert!(!format!("{error:?}").contains("hunter2"), "{error:?}");
        assert!(!format!("{error:?}").contains("secret_token"), "{error:?}");
    }
}

/// A single site without braces accepts the import line only while nothing is imported.
#[tokio::test]
async fn a_fault_that_is_no_routes_fails_the_run() {
    let host = host("");
    fs::write(
        host.caddyfile(),
        format!("a.example\n\n{IMPORT_LINE}\nrespond \"a\"\n"),
    )
    .unwrap();
    let error = host.check.render(&desired(THREE)).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::ApplyFailed);
    assert!(error.message.contains("Caddyfile"), "{error}");
}

#[tokio::test]
async fn caddy_gets_a_time_limit() {
    let dir = tempfile::tempdir().unwrap();
    let fifo = dir.path().join("Caddyfile");
    rustix::fs::mknodat(CWD, &fifo, FileType::Fifo, Mode::from_raw_mode(0o600), 0).unwrap();
    let adapt = CaddyAdapt::new(Duration::from_millis(300));
    let error = adapt.adapt(&fifo).await.unwrap_err();
    assert!(
        matches!(&error, AdaptError::Failed(error) if error.code == ErrorCode::Timeout),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_missing_caddy_is_no_fault_of_the_caddyfile() {
    let adapt = CaddyAdapt::with_program("/nonexistent/caddy", Duration::from_secs(1));
    let host = host_with(Arc::new(adapt), "");
    let error = host.check.render(&desired(THREE)).await.unwrap_err();
    assert!(error.hint.unwrap().contains("install"));
}

/// What one run of `caddy adapt` was given.
#[derive(Debug, Clone)]
struct Call {
    caddyfile: String,
    /// What the Caddyfile imports, if that is a file of the check.
    candidate: Option<String>,
    modes: Vec<u32>,
}

/// Rejects a candidate that holds `rejects`, and fails on any candidate if `fails` is set.
#[derive(Default)]
struct Fake {
    rejects: Option<&'static str>,
    fails: bool,
    calls: Mutex<Vec<Call>>,
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[async_trait]
impl Adapt for Fake {
    async fn adapt(&self, path: &Path) -> Result<Vec<u8>, AdaptError> {
        let caddyfile = fs::read_to_string(path).unwrap();
        let dir = path.parent().unwrap();
        let mut modes = vec![mode(dir), mode(path)];
        let candidate = caddyfile
            .lines()
            .find_map(|line| line.strip_prefix("import "))
            .map(Path::new)
            .map(|candidate| {
                modes.push(mode(candidate));
                fs::read_to_string(candidate).unwrap()
            });
        self.calls.lock().unwrap().push(Call {
            caddyfile,
            candidate: candidate.clone(),
            modes,
        });
        match candidate {
            Some(_) if self.fails => Err(AdaptError::Failed(DaemonError::new(
                ErrorCode::Timeout,
                "too slow",
            ))),
            Some(candidate) if self.rejects.is_some_and(|text| candidate.contains(text)) => {
                Err(AdaptError::Rejected("exit status: 1".to_owned()))
            }
            _ => Ok(b"{}".to_vec()),
        }
    }
}

impl Fake {
    fn take(&self) -> Vec<Call> {
        std::mem::take(&mut self.calls.lock().unwrap())
    }
}

#[tokio::test]
async fn the_copies_are_private_and_the_baseline_has_no_import() {
    let fake = Arc::new(Fake::default());
    let host = host_with(fake.clone(), "a.example {\n}");
    let checked = host.render(&desired(THREE)).await;
    let [baseline, candidate] = &fake.take()[..] else {
        panic!("one baseline and one check");
    };
    assert_eq!(baseline.caddyfile, "a.example {\n}\n\n");
    assert_eq!(baseline.modes, [0o700, 0o600]);
    assert_eq!(candidate.modes, [0o700, 0o600, 0o600]);
    assert_eq!(
        candidate.candidate.as_deref(),
        Some(checked.file.artifact.contents())
    );
    // The user's file is as it was.
    let original = fs::read_to_string(host.caddyfile()).unwrap();
    assert!(original.contains(IMPORT_LINE));
}

#[tokio::test]
async fn only_new_and_changed_routes_are_checked_alone_and_bad_ones_are_remembered() {
    let fake = Arc::new(Fake {
        rejects: Some("localhost:666"),
        ..Fake::default()
    });
    let host = host_with(fake.clone(), "");
    host.commit(&host.render(&desired(&THREE[..2])).await);
    fake.take();

    let mut state = desired(THREE);
    state.routes.insert(name("bad.myapp.test"), route(666));
    let checked = host.render(&state).await;
    assert_eq!(
        left_out(&checked),
        [("bad.myapp.test", ErrorCode::ApplyFailed)]
    );
    // The baseline, the whole file, the Zone pages, no Route, `bad` and `web` alone, and the rest.
    assert_eq!(fake.take().len(), 7);

    // Remembered, so the rest is all there is to check.
    assert_eq!(host.render(&state).await, checked);
    assert_eq!(fake.take().len(), 2);

    state.routes.insert(name("bad.myapp.test"), route(3004));
    let checked = host.render(&state).await;
    assert_eq!(left_out(&checked), []);
    assert_eq!(served(&checked).len(), 4);
}

#[tokio::test]
async fn a_check_that_does_not_happen_blames_no_route() {
    let fake = Arc::new(Fake {
        fails: true,
        ..Fake::default()
    });
    let host = host_with(fake.clone(), "");
    let error = host.check.render(&desired(THREE)).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::Timeout);
    assert_eq!(fake.take().len(), 2);
    assert_eq!(fs::read_dir(host.check_dir()).unwrap().count(), 0);
}

/// A site of the user on another port clashes with a Zone page over the certificate of its name.
#[tokio::test]
async fn a_zone_page_that_caddy_refuses_is_left_out_and_blocks_nothing() {
    for (site, refused) in [
        ("myapp.test:8443", "myapp.test"),
        ("*.myapp.test:8443", "*.myapp.test"),
    ] {
        let host = host(&format!("{site} {{\n\trespond \"mine\"\n}}"));
        let checked = host.render(&desired(THREE)).await;
        assert_eq!(checked.file.refused_pages, [refused.to_owned()].into());
        assert_eq!(left_out(&checked), [], "{site}");
        assert_eq!(served(&checked).len(), 3, "{site}");
        let checked = host.render(&desired(&[])).await;
        assert_eq!(checked.file.refused_pages, [refused.to_owned()].into());
    }
}

/// A wildcard Route on the Zone has both names of the page, so it is rejected, and the page that
/// takes its place must not have the refused one.
#[tokio::test]
async fn a_route_on_a_refused_name_does_not_bring_it_back() {
    let host = host("myapp.test:8443 {\n\trespond \"mine\"\n}");
    let mut state = desired(THREE);
    let mut wildcard = route(3003);
    wildcard.options.wildcard = true;
    state.routes.insert(name("myapp.test"), wildcard);
    let checked = host.render(&state).await;
    assert_eq!(left_out(&checked), [("myapp.test", ErrorCode::ApplyFailed)]);
    assert_eq!(served(&checked).len(), 3);
    assert_eq!(checked.file.refused_pages, ["myapp.test".to_owned()].into());
    let contents = checked.file.artifact.contents();
    assert!(contents.contains("\n*.myapp.test {"), "{contents}");
    assert_eq!(host.render(&state).await, checked);
}

#[tokio::test]
async fn a_site_of_the_user_wins_on_a_reserved_host_under_a_wildcard_route() {
    let host = host("ca.myapp.test {\n\trespond \"mine\"\n}");
    let mut state = desired(&[]);
    let mut wildcard = route(3000);
    wildcard.options.wildcard = true;
    state.routes.insert(name("myapp.test"), wildcard);
    let checked = host.render(&state).await;
    assert_eq!(left_out(&checked), []);
    let contents = checked.file.artifact.contents();
    assert!(contents.contains("\nstatus.myapp.test {"), "{contents}");
    assert!(!contents.contains("ca.myapp.test"), "{contents}");
}

/// A caller of `caddy` that is killed has not judged the file.
#[tokio::test]
async fn a_killed_caddy_rejects_nothing() {
    let program = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/killed-caddy");
    let adapt = CaddyAdapt::with_program(program, Duration::from_secs(30));
    let error = adapt.adapt(Path::new("Caddyfile")).await.unwrap_err();
    assert!(matches!(error, AdaptError::Failed(_)), "{error:?}");

    let host = host_with(Arc::new(adapt), "");
    let error = host.check.render(&desired(THREE)).await.unwrap_err();
    assert!(error.message.contains("killed"), "{error}");
}

#[tokio::test]
async fn what_a_killed_daemon_left_of_a_check_is_removed() {
    let host = host("import sites/*.caddy");
    fs::create_dir_all(host.check_dir()).unwrap();
    fs::write(host.check_dir().join("Caddyfile"), "secret").unwrap();
    // This Caddyfile is not copied, so nothing else would replace the file.
    host.render(&desired(THREE)).await;
}

/// With the real `caddy adapt`: it decides which names get a certificate.
#[tokio::test]
async fn a_name_under_a_wildcard_site_of_the_user_asks_for_a_certificate_of_its_own() {
    let host = host("*.myapp.test {\n\trespond \"every other name\"\n}");
    let checked = host.render(&desired(THREE)).await;
    let contents = checked.file.artifact.contents();
    assert_eq!(served(&checked).len(), 3, "{contents}");

    fs::write(host.check_dir().join("file.caddy"), contents).unwrap();
    let whole = host.check_dir().join("Caddyfile");
    let caddyfile = fs::read_to_string(host.caddyfile()).unwrap();
    let import = format!("import {}", host.check_dir().join("file.caddy").display());
    fs::write(&whole, caddyfile.replace(IMPORT_LINE, &import)).unwrap();
    let adapted = CaddyAdapt::new(Duration::from_secs(60))
        .adapt(&whole)
        .await
        .unwrap();
    let adapted: serde_json::Value = serde_json::from_slice(&adapted).unwrap();
    let automated = &adapted["apps"]["tls"]["certificates"]["automate"];
    for (hostname, _) in THREE {
        let asked = automated
            .as_array()
            .is_some_and(|names| names.iter().any(|name| name == hostname));
        assert!(asked, "{hostname}: {automated}");
    }
}

/// Each name of the page adapts alone, and only together they clash.
#[tokio::test]
async fn names_of_a_zone_page_that_clash_only_together_block_nothing() {
    let host = host(
        "myapp.test:8443 {\n\trespond \"mine\"\n}\n\
         w.myapp.test:8443 {\n\trespond \"mine\"\n}",
    );
    let checked = host.render(&desired(THREE)).await;
    assert_eq!(checked.caddyfile_error, None);
    assert_eq!(checked.file.refused_pages.len(), 1);
    assert_eq!(left_out(&checked), []);
    assert_eq!(served(&checked).len(), 3);
}
