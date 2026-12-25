//! What doctor says about a healthy host, and about each thing that can go wrong with it.

use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::Path;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use dns_manager_core::config::{self, Config};
use dns_manager_core::diagnostics::doctor::Severity::{Fail, Pass, Warn};
use dns_manager_core::diagnostics::doctor::{Check, Doctor, DoctorReport, Severity};
use dns_manager_core::diagnostics::status::{
    AddressFacts, OwnerWarning, StatusFacts, StatusPublisher,
};
use dns_manager_core::dns::DropInFiles;
use dns_manager_core::dns::render::{DropIn, Forwarding};
use dns_manager_core::dns::verify::Verifier;
use dns_manager_core::error::{DaemonError, ErrorCode, Result};
use dns_manager_core::events::SubsystemId;
use dns_manager_core::net::{AddressInfo, NetworkSnapshot};
use dns_manager_core::paths::Paths;
use dns_manager_core::proxy::adapt::IMPORT_LINE;
use dns_manager_core::proxy::proof::Proof;
use dns_manager_core::reconcile::pipeline::{Artifact, CaddyfileNotes};
use dns_manager_core::reconcile::{NetworkSource, RouteState, RouteStatus, Routes};
use dns_manager_core::service::testing::FakeUnits;
use dns_manager_core::service::traits::{UnitController, UnitState, UnitStateChange};
use dns_manager_core::service::units;
use futures::stream::BoxStream;
use hickory_resolver::proto::op::{Message, ResponseCode};
use hickory_resolver::proto::rr::{RData, Record, RecordType};
use serde_json::json;
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;
use tokio::time::Instant;
use uuid::Uuid;

const ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 42);
const DNS: SubsystemId = SubsystemId::Dns;
const PROXY: SubsystemId = SubsystemId::Proxy;
const CONFIG: &str = "[[zones]]\nname = \"a.test\"\n\n[[zones]]\nname = \"b.test\"\n";
const INCLUDE: &str = "conf-dir=/etc/dnsmasq.d/dns-manager,*.conf # managed by dns-manager\n";
const RESOLV_CONF: &str = "/run/systemd/resolve/resolv.conf";
const UDP_HINT: &str = "run sudo ss -lunp 'sport = :53'";

const LOCALHOST: &str = "0100007F";
const ANY: &str = "00000000";
const LAN: &str = "2A0200C0";
const STUB: &str = "3500007F";
const BRIDGE: &str = "017AA8C0";

/// Stands in for dnsmasq. It serves every zone correctly, except that it refuses `refused.test` and
/// ignores `silent.test`.
async fn dns_server() -> SocketAddr {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = [0; 512];
        loop {
            let (length, client) = socket.recv_from(&mut buffer).await.unwrap();
            let request = Message::from_vec(&buffer[..length]).unwrap();
            let mut answer = request.into_response();
            let query = answer.queries[0].clone();
            let name = query.name.to_string();
            if name.ends_with("silent.test.") {
                continue;
            }
            answer.metadata.response_code = ResponseCode::NoError;
            if name.ends_with("refused.test.") {
                answer.metadata.response_code = ResponseCode::Refused;
            } else if query.query_type == RecordType::A {
                let data = RData::A(ADDRESS.into());
                answer.add_answer(Record::from_rdata(query.name, 30, data));
            }
            let bytes = answer.to_vec().unwrap();
            socket.send_to(&bytes, client).await.unwrap();
        }
    });
    address
}

async fn closed_port() -> SocketAddr {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    socket.local_addr().unwrap()
}

struct Network(NetworkSnapshot);

#[async_trait]
impl NetworkSource for Network {
    async fn capture(&self) -> Result<NetworkSnapshot> {
        Ok(self.0.clone())
    }

    async fn listening_ports(&self) -> Result<std::collections::BTreeSet<u16>> {
        Ok(std::collections::BTreeSet::new())
    }
}

/// A machine with these addresses.
fn network(addresses: &[Ipv4Addr]) -> Arc<dyn NetworkSource> {
    let addresses = addresses.iter().map(|address| AddressInfo {
        link: 2,
        address: *address,
        secondary: false,
        tentative: false,
        deprecated: false,
        local_scope: false,
    });
    Arc::new(Network(NetworkSnapshot {
        addresses: addresses.collect(),
        ..NetworkSnapshot::default()
    }))
}

/// A host on which everything is as it should be, until a test breaks it.
struct Host {
    root: tempfile::TempDir,
    units: Arc<FakeUnits>,
    status: StatusPublisher,
    config: watch::Sender<Arc<Config>>,
    doctor: Doctor,
    routes: watch::Sender<Arc<Routes>>,
    /// What the proof page of the fake Caddy answers.
    served: Arc<Mutex<String>>,
}

/// Stands in for the proof page of Caddy.
async fn proof_server(served: Arc<Mutex<String>>) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 1024];
            let _ = stream.read(&mut request).await.unwrap();
            let body = served.lock().unwrap().clone();
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).await.unwrap();
        }
    });
    address
}

fn route_status(error: Option<DaemonError>) -> RouteStatus {
    RouteStatus {
        revision: 4,
        applied: error.is_none(),
        state: if error.is_some() {
            RouteState::Failed
        } else {
            RouteState::Pending
        },
        error,
    }
}

impl Host {
    /// A healthy host that serves Routes: Caddy is set up, and serves the applied Caddy file.
    async fn with_routes() -> Self {
        let mut host = Self::healthy().await;
        let caddy_file = "\nhttp://dns-manager.invalid {\n\trespond \"v1\"\n}\n";
        host.write("/etc/caddy/Caddyfile", IMPORT_LINE);
        host.write("/etc/caddy/dns-manager/dns-manager.caddy", caddy_file);
        *host.served.lock().unwrap() = "v1".into();
        host.facts(|facts| {
            facts.set_input_revision(PROXY, 4);
            facts.set_unit_state(PROXY, Some("active".into()));
            facts.record_applied(PROXY, 4, Artifact::new(caddy_file).hash());
        });
        host.set_routes(&[("app.a.test", None)]);
        host
    }

    fn set_routes(&self, routes: &[(&str, Option<DaemonError>)]) {
        let routes = routes
            .iter()
            .map(|(name, error)| (name.parse().unwrap(), route_status(error.clone())))
            .collect();
        self.routes.send_replace(Arc::new(Routes {
            routes,
            ..Routes::default()
        }));
    }

    /// Sockets on port 80 as inodes, which root opened.
    fn listen_on_80(&self, inodes: &[u64]) {
        let lines = inodes
            .iter()
            .map(|inode| format!("1: 00000000:0050 00000000:0000 0A 0:0 0:0 0 0 0 {inode} 2\n"));
        let table = format!("header\n{}", lines.collect::<String>());
        self.write("/proc/net/tcp6", &table);
    }

    async fn healthy() -> Self {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::with_root(root.path());
        let config = watch::Sender::new(Arc::new(config::parse(CONFIG).unwrap()));
        let started_at = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        let status = StatusPublisher::new("0.1.0", started_at, Uuid::nil(), "workstation");
        let units = Arc::new(FakeUnits::running(&[
            units::DNSMASQ,
            units::CADDY,
            units::RESOLVED,
            units::DAEMON,
        ]));
        let verifier = Verifier::with_server(dns_server().await, Doctor::ANSWER_TIMEOUT);
        let served = Arc::new(Mutex::new(String::new()));
        let routes = watch::Sender::new(Arc::new(Routes::default()));
        let proof = Proof::with_server(proof_server(served.clone()).await, Doctor::ANSWER_TIMEOUT);
        let mut host = Self {
            doctor: Doctor {
                routes: routes.subscribe(),
                proof,
                paths,
                units: units.clone(),
                network: network(&[ADDRESS]),
                status: status.subscribe(),
                config: config.subscribe(),
                verifier,
            },
            root,
            units,
            status,
            config,
            routes,
            served,
        };
        for package in [
            "dnsmasq-2.91-1",
            "caddy-2.10.0-1",
            "polkit-126-2",
            "ca-certificates-utils-20240618-1",
        ] {
            host.write(&format!("/var/lib/pacman/local/{package}/desc"), "");
        }
        host.write("/etc/dns-manager/config.toml", CONFIG);
        host.write("/etc/dnsmasq.conf", INCLUDE);
        host.listen(&[(LOCALHOST, 7), (LAN, 8)], &[(LOCALHOST, 9)]);

        let drop_in = DropIn {
            zones: ["a.test", "b.test"].map(|z| z.parse().unwrap()).into(),
            address: ADDRESS,
            forwarding: Forwarding::Servers(vec![Ipv4Addr::new(1, 1, 1, 1).into()]),
            ttl: 30,
        }
        .render();
        host.write("/etc/dnsmasq.d/dns-manager/dns-manager.conf", &drop_in);
        host.facts(|facts| {
            facts.set_desired(4, ["a.test", "b.test"].map(|z| z.parse().unwrap()));
            facts.set_address(AddressFacts {
                address: ADDRESS,
                reason: "default-route interface enp3s0".into(),
                degraded: None,
                notice: None,
            });
            facts.set_unit_state(DNS, Some("active".into()));
            facts.record_applied(DNS, 4, Artifact::new(drop_in).hash());
        });
        host
    }

    fn path(&self, path: &str) -> std::path::PathBuf {
        self.root.path().join(path.trim_start_matches('/'))
    }

    fn write(&self, path: &str, text: &str) {
        let path = self.path(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    /// Sockets on port 53 as (address, inode), which root opened.
    fn listen(&self, udp: &[(&str, u64)], tcp: &[(&str, u64)]) {
        let table = |state: &str, sockets: &[(&str, u64)]| {
            let lines = sockets.iter().map(|(address, inode)| {
                format!("1: {address}:0035 00000000:0000 {state} 0:0 0:0 0 0 0 {inode} 2\n")
            });
            format!("header\n{}", lines.collect::<String>())
        };
        self.write("/proc/net/udp", &table("07", udp));
        self.write("/proc/net/tcp", &table("0A", tcp));
    }

    /// Lets the doctor see which process holds a socket.
    fn reveal(&self, inode: u64, pid: u32, name: &str) {
        self.write(&format!("/proc/{pid}/comm"), &format!("{name}\n"));
        let fd = self.path(&format!("/proc/{pid}/fd"));
        fs::create_dir_all(&fd).unwrap();
        symlink(format!("socket:[{inode}]"), fd.join(inode.to_string())).unwrap();
    }

    fn facts(&mut self, record: impl FnOnce(&mut StatusFacts)) {
        self.status.update(record);
    }

    fn unit(&self, unit: &str, load: &str, active: &str, enabled: bool) {
        let state = UnitState {
            load: load.into(),
            active: active.into(),
            enabled,
        };
        self.units.set_state(unit, state);
    }

    fn run_config(&self, text: &str) {
        self.write("/etc/dns-manager/config.toml", text);
        self.config
            .send_replace(Arc::new(config::parse(text).unwrap()));
    }

    /// Runs the doctor, checks what holds for every report, and returns one check.
    async fn check(&self, id: &str) -> Check {
        find(&self.report().await, id)
    }

    async fn report(&self) -> DoctorReport {
        let report = self.doctor.run().await;
        let ids: Vec<_> = report.checks.iter().map(|check| &*check.id).collect();
        assert_eq!(
            ids,
            [
                "packages",
                "units",
                "port-53",
                "dropin-hash",
                "dns-answers",
                "state",
                "config",
                "address",
                "ports-80-443",
                "caddy-import",
                "routes"
            ]
        );
        for check in &report.checks {
            let passed = check.severity == Severity::Pass;
            assert_eq!(check.hint.is_none(), passed, "{check:?}");
            assert!(!check.summary.is_empty(), "{check:?}");
        }
        report
    }
}

fn find(report: &DoctorReport, id: &str) -> Check {
    let check = report.checks.iter().find(|check| check.id == id);
    check.unwrap().clone()
}

#[track_caller]
fn assert_check(check: &Check, severity: Severity, summary: &str, hint: &str) {
    assert_eq!(check.severity, severity, "{check:?}");
    assert!(check.summary.contains(summary), "{check:?}");
    let found = check.hint.as_deref().unwrap_or_default();
    assert!(found.contains(hint), "{check:?}");
}

#[tokio::test]
async fn the_report_of_a_healthy_host_is_stable() {
    let host = Host::healthy().await;
    let report = host.report().await;
    let pass =
        |id, summary| json!({ "id": id, "severity": "pass", "summary": summary, "hint": null });
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(
        json,
        json!({
            "severity": "pass",
            "checks": [
                pass("packages", "dnsmasq 2.91-1, caddy 2.10.0-1, polkit 126-2, \
                      ca-certificates-utils 20240618-1"),
                pass("units", "dnsmasq.service is active and enabled; caddy.service is active, \
                      which does not matter yet"),
                pass("port-53", "dnsmasq answers on 127.0.0.1:53; for other devices, only the open \
                      socket for 192.0.2.42 was checked"),
                pass("dropin-hash", "the drop-in is the one applied last"),
                pass("dns-answers", "asked on 127.0.0.1, dnsmasq answers as it should for a.test, \
                      b.test"),
                pass("state", "the state was loaded without repair, and revision 4 is applied"),
                pass("config", "config.toml is valid and in use"),
                pass("address", "192.0.2.42 is advertised (default-route interface enp3s0)"),
                pass("ports-80-443", "ports 80 and 443 are free"),
                pass("caddy-import", "Caddy is not set up for dns-manager, which only Routes need"),
                pass("routes", "no Route is registered"),
            ],
        })
    );
    assert_eq!(
        serde_json::from_value::<DoctorReport>(json).unwrap(),
        report
    );
}

#[tokio::test]
async fn the_report_of_a_broken_host_is_stable() {
    let mut host = Host::healthy().await;
    host.facts(|facts| facts.set_desired(4, ["refused.test".parse().unwrap()]));
    host.unit(units::DNSMASQ, "loaded", "active", false);
    let report = host.report().await;
    assert_eq!(
        report,
        host.report().await,
        "the same problem reads the same"
    );
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["severity"], "fail");
    assert_eq!(
        json["checks"][1],
        json!({
            "id": "units",
            "severity": "warn",
            "summary": "dnsmasq.service is active, but not enabled to start at boot by itself",
            "hint": "run `sudo systemctl enable dnsmasq.service`",
        })
    );
    assert_eq!(
        json["checks"][4],
        json!({
            "id": "dns-answers",
            "severity": "fail",
            "summary": "1 of 1 zones do not work: dnsmasq gives a wrong answer for zone \
                        refused.test (A): expected 192.0.2.42 (TTL 1 to 30), got Refused",
            "hint": "look for other settings for this zone in /etc/dnsmasq.conf and what it \
                     includes",
        })
    );
}

#[test]
fn a_report_of_a_newer_daemon_can_be_read() {
    let json = json!({
        "severity": "critical",
        "checks": [{ "id": "caddy-import", "severity": "critical", "summary": "x", "new": 1 }],
    });
    let report: DoctorReport = serde_json::from_value(json).unwrap();
    assert_eq!(report.severity, Severity::Unknown);
    assert_eq!(report.checks[0].id, "caddy-import");
}

#[tokio::test]
async fn packages() {
    let host = Host::healthy().await;
    let remove = |package: &str| {
        let local = "/var/lib/pacman/local";
        fs::rename(host.path(&format!("{local}/{package}")), host.path(package)).unwrap();
    };
    remove("caddy-2.10.0-1");
    let check = host.check("packages").await;
    assert_check(&check, Pass, "caddy is not installed", "");
    remove("polkit-126-2");
    let check = host.check("packages").await;
    assert_check(&check, Warn, "polkit is not installed", "pacman -S polkit");
    remove("dnsmasq-2.91-1");
    let check = host.check("packages").await;
    assert_check(
        &check,
        Fail,
        "dnsmasq is not installed",
        "pacman -S dnsmasq",
    );
}

#[tokio::test]
async fn units() {
    let host = Host::healthy().await;
    host.unit(units::CADDY, "not-found", "inactive", false);
    let check = host.check("units").await;
    assert_check(&check, Pass, "caddy.service is not installed", "");

    let unit = units::DNSMASQ;
    for (load, active, severity, summary, hint) in [
        ("loaded", "inactive", Fail, "is inactive", "enable --now"),
        (
            "loaded",
            "failed",
            Fail,
            "has failed",
            "journalctl -u dnsmasq",
        ),
        ("loaded", "activating", Warn, "activating", "again"),
        ("masked", "inactive", Fail, "is masked", "unmask"),
        ("not-found", "inactive", Fail, "does not exist", "pacman"),
    ] {
        host.unit(unit, load, active, true);
        assert_check(&host.check("units").await, severity, summary, hint);
    }

    host.unit(unit, "loaded", "active", true);
    host.unit(units::DAEMON, "loaded", "active", false);
    let check = host.check("units").await;
    let summary = "dns-manager.service does not start at boot";
    assert_check(&check, Warn, summary, "systemctl enable dns-manager");
    host.unit(units::DAEMON, "not-found", "inactive", false);
    assert_eq!(host.check("units").await.severity, Pass);

    let error = DaemonError::new(ErrorCode::DaemonUnreachable, "no system bus");
    host.units.fail_next_query(unit, error);
    let check = host.check("units").await;
    assert_check(&check, Warn, "no system bus", "journalctl");
}

#[tokio::test]
async fn holders_of_port_53_that_are_not_in_the_way() {
    let host = Host::healthy().await;
    host.reveal(7, 12, "dnsmasq");
    host.reveal(8, 12, "dnsmasq");
    host.reveal(9, 12, "dnsmasq");
    let check = host.check("port-53").await;
    assert_check(&check, Pass, "dnsmasq answers on 127.0.0.1:53", "");
    for address in [ANY, LAN] {
        host.listen(&[(LOCALHOST, 7), (address, 8)], &[]);
        assert_eq!(host.check("port-53").await.severity, Pass, "{address}");
    }

    // A dnsmasq for virtual machines, which came later than ours.
    host.listen(&[(LOCALHOST, 7), (LAN, 8), (BRIDGE, 2)], &[]);
    host.reveal(2, 30, "other");
    assert_eq!(host.check("port-53").await.severity, Pass);

    // The stub of systemd-resolved.
    host.listen(&[(STUB, 1)], &[(STUB, 3)]);
    host.reveal(1, 31, "systemd-resolve");
    host.unit(units::DNSMASQ, "loaded", "inactive", true);
    let check = host.check("port-53").await;
    assert_check(&check, Pass, "free", "");
}

#[tokio::test]
async fn foreign_holders_of_port_53_are_named() {
    for address in [ANY, LOCALHOST, LAN] {
        let host = Host::healthy().await;
        host.listen(&[(address, 7)], &[]);
        host.reveal(7, 12, "un\u{1b}bound");
        let check = host.check("port-53").await;
        assert_check(
            &check,
            Fail,
            "un\\u{1b}bound (pid 12) on udp",
            "stop that service",
        );
    }
    // A dnsmasq that systemd does not know about.
    let host = Host::healthy().await;
    host.reveal(7, 12, "dnsmasq");
    host.unit(units::DNSMASQ, "loaded", "inactive", true);
    let check = host.check("port-53").await;
    assert_check(
        &check,
        Fail,
        "not held by dnsmasq.service, but by dnsmasq (pid 12)",
        "",
    );
}

#[tokio::test]
async fn any_address_that_is_taken_keeps_dnsmasq_from_starting() {
    let host = Host::healthy().await;
    host.unit(units::DNSMASQ, "loaded", "failed", true);
    host.listen(&[(BRIDGE, 2)], &[]);
    let check = host.check("port-53").await;
    let who = "held by a process that only root can see (uid 0) on udp 192.168.122.1:53";
    assert_check(&check, Fail, who, UDP_HINT);
    assert_check(&check, Fail, who, "except-interface=");
}

#[tokio::test(start_paused = true)]
async fn a_holder_that_only_root_can_see_has_no_pid() {
    let mut host = Host::healthy().await;
    host.doctor.verifier = Verifier::with_server(closed_port().await, Doctor::ANSWER_TIMEOUT);

    host.unit(units::DNSMASQ, "loaded", "failed", true);
    let check = host.check("port-53").await;
    let who = "a process that only root can see (uid 0) on udp 127.0.0.1:53";
    assert_check(&check, Fail, who, UDP_HINT);
    assert_eq!(check.hint.as_deref(), Some(UDP_HINT));
    assert!(!check.summary.contains("pid "), "{check:?}");

    // It could be dnsmasq, but that does not answer.
    host.unit(units::DNSMASQ, "loaded", "active", true);
    let check = host.check("port-53").await;
    assert_check(&check, Warn, who, UDP_HINT);

    host.listen(&[], &[(ANY, 9)]);
    let check = host.check("port-53").await;
    assert_check(
        &check,
        Fail,
        "tcp 0.0.0.0:53",
        "run sudo ss -ltnp 'sport = :53'",
    );

    host.listen(&[], &[]);
    let check = host.check("port-53").await;
    assert_check(
        &check,
        Fail,
        "does not listen on 192.0.2.42",
        "listen-address",
    );
}

#[tokio::test]
async fn a_dnsmasq_that_only_this_machine_can_reach() {
    let mut host = Host::healthy().await;
    // `listen-address=127.0.0.1`
    host.listen(&[(LOCALHOST, 7), (BRIDGE, 8)], &[(LOCALHOST, 9), (LAN, 10)]);
    let report = host.report().await;
    let summary = "does not listen on 192.0.2.42, so other devices cannot ask it";
    let check = find(&report, "port-53");
    assert_check(&check, Fail, summary, "listen-address");
    assert_eq!(find(&report, "dns-answers").severity, Pass);

    // dnsmasq gets to know a new address a moment later.
    host.facts(|facts| facts.set_desired(5, ["a.test".parse().unwrap()]));
    assert_eq!(host.check("port-53").await.severity, Pass);

    host.facts(|facts| {
        facts.record_applied(DNS, 5, "x");
        facts.set_address(AddressFacts {
            address: ADDRESS,
            reason: "last known address".into(),
            degraded: Some("no LAN address yet".into()),
            notice: None,
        });
    });
    assert_eq!(host.check("port-53").await.severity, Pass);
}

#[tokio::test]
async fn an_address_that_this_machine_does_not_have() {
    let mut host = Host::healthy().await;
    host.doctor.network = network(&[]);
    // It just went away, and the daemon has yet to notice.
    host.listen(&[(LOCALHOST, 7)], &[(LOCALHOST, 9)]);
    let report = host.report().await;
    assert_eq!(report.severity, Warn);
    let summary = "does not have the address 192.0.2.42";
    assert_check(&find(&report, "address"), Warn, summary, "again");
    assert_eq!(find(&report, "port-53").severity, Pass);

    // The address of a router that passes queries on.
    host.run_config(&format!("network.advertised_address = \"{ADDRESS}\"\n"));
    let check = host.check("address").await;
    assert_check(&check, Warn, summary, "network.advertised_address");
}

#[tokio::test(start_paused = true)]
async fn applying_the_same_revision_again_is_no_fault() {
    let mut host = Host::healthy().await;
    host.doctor.verifier = Verifier::with_server(closed_port().await, Doctor::ANSWER_TIMEOUT);
    let marker = host.path("/etc/dnsmasq.d/dns-manager/.unproven");
    for active in ["inactive", "failed", "activating"] {
        host.unit(units::DNSMASQ, "loaded", active, true);
        // The marker appears only after the first look has begun.
        let to = marker.clone();
        let mut doctor = host.doctor.clone();
        doctor.units = Arc::new(MovingHost {
            units: host.units.clone(),
            changes: Mutex::new(vec![Box::new(move || fs::write(to, "").unwrap())]),
        });
        let report = doctor.run().await;
        assert_eq!(report.severity, Warn, "{active}: {report:?}");
        assert_eq!(find(&report, "port-53").severity, Pass, "{active}");
        let check = find(&report, "units");
        assert_check(&check, Warn, active, "again");
    }
    // The run ended, and dnsmasq did not come up.
    host.facts(|facts| {
        let error = DaemonError::new(ErrorCode::ApplyFailed, "bad option");
        facts.record_failed(DNS, 4, error, false);
    });
    host.unit(units::DNSMASQ, "loaded", "failed", true);
    let report = host.report().await;
    assert_eq!(find(&report, "units").severity, Fail);
    assert_eq!(find(&report, "port-53").severity, Fail);
}

#[tokio::test]
async fn a_socket_that_its_group_cannot_use() {
    let host = Host::healthy().await;
    host.write("/run/dns-manager/control.sock", "");
    let socket = fs::metadata(host.path("/run/dns-manager/control.sock")).unwrap();
    let other = if socket.gid() == 0 { "daemon" } else { "root" };
    for (group, summary, hint) in [
        (other, "does not belong to the group", "usermod -aG"),
        ("no-such-group", "does not exist", "groupadd no-such-group"),
    ] {
        host.run_config(&format!("access.socket_group = \"{group}\"\n{CONFIG}"));
        let check = host.check("config").await;
        assert_check(&check, Warn, summary, hint);
        assert_check(&check, Warn, summary, "restart dns-manager.service");
    }
}

#[tokio::test]
async fn the_report_can_be_made_in_a_task() {
    let host = Host::healthy().await;
    let doctor = host.doctor.clone();
    let report = tokio::spawn(async move { doctor.run().await }).await;
    assert_eq!(report.unwrap().severity, Pass);
}

type Change = Box<dyn FnOnce() + Send>;

/// A host on which something changes whenever the doctor asks about dnsmasq.
struct MovingHost {
    units: Arc<FakeUnits>,
    /// Made one by one, from the end.
    changes: Mutex<Vec<Change>>,
}

#[async_trait]
impl UnitController for MovingHost {
    async fn unit_state(&self, unit: &str) -> Result<UnitState> {
        if unit == units::DNSMASQ
            && let Some(change) = self.changes.lock().unwrap().pop()
        {
            change();
        }
        self.units.unit_state(unit).await
    }
    async fn reload(&self, _: &str) -> Result<()> {
        unreachable!("the doctor changes nothing")
    }
    async fn restart(&self, _: &str) -> Result<()> {
        unreachable!("the doctor changes nothing")
    }
    async fn reload_or_restart(&self, _: &str) -> Result<()> {
        unreachable!("the doctor changes nothing")
    }
    async fn watch(&self) -> Result<BoxStream<'static, UnitStateChange>> {
        unreachable!("the doctor looks once")
    }
    async fn start(&self, _: &str) -> Result<()> {
        unreachable!("the doctor changes nothing")
    }
    async fn stop(&self, _: &str) -> Result<()> {
        unreachable!("the doctor changes nothing")
    }
    async fn enable(&self, _: &str) -> Result<()> {
        unreachable!("the doctor changes nothing")
    }
    async fn disable(&self, _: &str) -> Result<()> {
        unreachable!("the doctor changes nothing")
    }
}

#[tokio::test]
async fn a_change_during_the_checks_is_no_fault() {
    let old = Ipv4Addr::new(192, 0, 2, 1);
    let older = Ipv4Addr::new(192, 0, 2, 2);
    for (addresses, severity) in [
        // The first look compares with an address that was just replaced, the second is right.
        (vec![ADDRESS], Pass),
        // It does not come to rest.
        (vec![ADDRESS, older], Warn),
    ] {
        let mut host = Host::healthy().await;
        host.facts(|facts| {
            facts.set_address(AddressFacts {
                address: old,
                reason: "default-route interface enp3s0".into(),
                degraded: None,
                notice: None,
            });
        });
        let status = Arc::new(Mutex::new(host.status));
        let change_to = |address| -> Change {
            let status = status.clone();
            Box::new(move || {
                status.lock().unwrap().update(|facts| {
                    facts.set_address(AddressFacts {
                        address,
                        reason: "default-route interface enp3s0".into(),
                        degraded: None,
                        notice: None,
                    });
                });
            })
        };
        let mut doctor = host.doctor.clone();
        doctor.units = Arc::new(MovingHost {
            units: host.units.clone(),
            changes: Mutex::new(addresses.into_iter().map(change_to).collect()),
        });
        let report = doctor.run().await;
        let check = find(&report, "dns-answers");
        assert_eq!(check.severity, severity, "{check:?}");
        assert_eq!(report.severity, severity, "{report:?}");
    }
}

#[tokio::test]
async fn unreadable_sockets_are_not_taken_for_a_free_port() {
    let host = Host::healthy().await;
    let net = host.path("/proc/net");
    fs::rename(net, host.path("/gone")).unwrap();
    let check = host.check("port-53").await;
    assert_check(&check, Warn, "cannot read the sockets", UDP_HINT);
}

#[tokio::test]
async fn a_drop_in_that_differs_from_the_applied_one() {
    let mut host = Host::healthy().await;
    let live = DropInFiles::new(&host.doctor.paths).live();
    let marker = "/etc/dnsmasq.d/dns-manager/.unproven";
    host.write(marker, "");
    let check = host.check("dropin-hash").await;
    assert_check(&check, Warn, "may not use it", "again");

    fs::write(&live, b"\xff not even text").unwrap();
    let check = host.check("dropin-hash").await;
    assert_check(&check, Warn, "is being applied", "again");

    fs::rename(host.path(marker), host.path("/marker")).unwrap();
    let check = host.check("dropin-hash").await;
    assert_check(&check, Fail, "something else changed", "dns-manager reload");

    host.facts(|facts| {
        let error = DaemonError::new(ErrorCode::ApplyFailed, "bad option");
        facts.record_failed(DNS, 4, error, false);
    });
    let check = host.check("dropin-hash").await;
    assert_check(&check, Fail, "could not be restored", "`state` check");

    fs::rename(&live, host.path("/moved")).unwrap();
    let check = host.check("dropin-hash").await;
    assert_check(&check, Fail, "is missing", "bootstrap");

    fs::create_dir(&live).unwrap();
    let check = host.check("dropin-hash").await;
    assert_check(&check, Warn, "cannot read", "journalctl");
}

#[tokio::test]
async fn before_the_first_apply_there_is_nothing_to_compare() {
    let mut host = Host::healthy().await;
    host.status = StatusPublisher::new(
        "0.1.0",
        OffsetDateTime::UNIX_EPOCH,
        Uuid::nil(),
        "workstation",
    );
    host.doctor.status = host.status.subscribe();
    host.facts(|facts| facts.set_desired(1, ["a.test".parse().unwrap()]));
    let report = host.report().await;
    assert_eq!(report.severity, Warn);
    let nothing = "nothing was applied yet since the daemon started";
    assert_check(&find(&report, "dropin-hash"), Warn, nothing, "again");
    let answers = find(&report, "dns-answers");
    assert_check(&answers, Warn, "no address", "again");
    assert_check(&find(&report, "address"), Warn, "no address", "again");
    let state = find(&report, "state");
    assert_check(&state, Warn, "revision 1 is not applied yet", "again");

    let live = DropInFiles::new(&host.doctor.paths).live();
    fs::rename(live, host.path("/moved")).unwrap();
    let check = host.check("dropin-hash").await;
    assert_check(&check, Warn, "there is no drop-in", "again");
}

#[tokio::test(start_paused = true)]
async fn a_silent_zone_does_not_hold_up_the_report() {
    let mut host = Host::healthy().await;
    host.facts(|facts| {
        let zones = ["a.test", "silent.test"].map(|zone| zone.parse().unwrap());
        facts.set_desired(4, zones);
    });
    let started = Instant::now();
    let check = host.check("dns-answers").await;
    assert!(started.elapsed() <= Doctor::ANSWER_TIMEOUT);
    let summary = "1 of 2 zones do not work: no answer from dnsmasq";
    assert_check(&check, Fail, summary, "journalctl -u dnsmasq");
    assert!(!check.summary.contains("zone a.test"), "{check:?}");
}

#[tokio::test]
async fn wrong_answers_are_expected_until_the_revision_is_applied() {
    let mut host = Host::healthy().await;
    host.facts(|facts| facts.set_desired(5, ["refused.test".parse().unwrap()]));
    let check = host.check("dns-answers").await;
    assert_check(&check, Warn, "got Refused", "again");
    host.facts(|facts| {
        let error = DaemonError::new(ErrorCode::ApplyFailed, "bad option");
        facts.record_failed(DNS, 4, error, true);
    });
    let check = host.check("dns-answers").await;
    assert_check(&check, Fail, "got Refused", "`state` check");
}

#[tokio::test(start_paused = true)]
async fn without_zones_dnsmasq_still_has_to_answer() {
    let mut host = Host::healthy().await;
    host.facts(|facts| facts.set_desired(4, []));
    let report = host.report().await;
    let check = find(&report, "dns-answers");
    assert_check(&check, Warn, "no zone is configured", "[[zones]]");
    assert_eq!(find(&report, "port-53").severity, Pass);
    host.doctor.verifier = Verifier::with_server(closed_port().await, Doctor::ANSWER_TIMEOUT);
    let check = host.check("dns-answers").await;
    assert_check(&check, Fail, "no answer", "journalctl -u dnsmasq");
}

#[tokio::test]
async fn state() {
    let mut host = Host::healthy().await;
    host.facts(|facts| facts.raise(OwnerWarning::StateRecovered, "state restored from x"));
    let check = host.check("state").await;
    assert_check(&check, Warn, "state restored from x", "dns-manager status");
    host.facts(|facts| {
        facts.set_desired(5, []);
        facts.raise(OwnerWarning::StateNotSaved, "disk full");
    });
    let check = host.check("state").await;
    let all = "state restored from x; disk full; revision 5 is not applied yet";
    assert_check(&check, Fail, all, "free space");
    host.facts(|facts| {
        facts.clear(OwnerWarning::StateRecovered);
        facts.clear(OwnerWarning::StateNotSaved);
        let error = DaemonError::new(ErrorCode::ApplyFailed, "bad option").with_hint("fix it");
        facts.record_failed(DNS, 4, error, true);
    });
    let check = host.check("state").await;
    let summary = "revision 5 is not applied: the last apply failed: bad option";
    assert_check(&check, Fail, summary, "fix it");
}

#[tokio::test]
async fn the_configuration_file() {
    let host = Host::healthy().await;
    let file = "/etc/dns-manager/config.toml";
    host.write(file, "[dns]\nrecord_ttl = 60\n");
    let check = host.check("config").await;
    assert_check(&check, Warn, "still uses the previous one", "reload");
    host.write(file, "[dns]\nttl = 60\n");
    let check = host.check("config").await;
    assert_check(&check, Fail, "dns.ttl", "correct it");
    fs::rename(host.path(file), host.path("/moved")).unwrap();
    let check = host.check("config").await;
    assert_check(&check, Fail, "cannot read", "can read it");
}

#[tokio::test]
async fn the_configuration_of_dnsmasq() {
    let host = Host::healthy().await;
    let file = "/etc/dnsmasq.conf";
    host.write(file, "");
    let check = host.check("config").await;
    assert_check(
        &check,
        Fail,
        "does not include",
        "sudo dns-manager bootstrap",
    );

    // Nobody can read a link to itself, not even root.
    host.write(file, "conf-file=/etc/loop.conf\nbind-interfaces\n");
    symlink("loop.conf", host.path("/etc/loop.conf")).unwrap();
    let check = host.check("config").await;
    let summary = "could not be checked completely: cannot read /etc/loop.conf";
    assert_check(&check, Fail, summary, "let the user `dns-manager` read");
    assert!(check.summary.contains("/etc/dnsmasq.conf:2"), "{check:?}");
    assert!(!check.summary.contains("does not include"), "{check:?}");
    host.write(file, &format!("{INCLUDE}conf-dir=/etc/loop.conf\n"));
    let check = host.check("config").await;
    assert_check(&check, Warn, summary, "");
    assert!(!check.summary.contains("includes the drop-in"), "{check:?}");
    host.write(file, "conf-file=/etc/loop.conf\n");
    let check = host.check("config").await;
    let summary = "no file that can be read includes the drop-in";
    assert_check(&check, Warn, summary, "sudo dns-manager bootstrap");

    for option in ["bind-interfaces", "local-service", "local-ttl=5"] {
        host.write(file, &format!("{INCLUDE}{option}\n"));
        let check = host.check("config").await;
        assert_check(&check, Fail, "/etc/dnsmasq.conf:2", "remove that line");
    }
    host.write(file, &format!("{INCLUDE}no-resolv\n"));
    assert_eq!(host.check("config").await.severity, Pass);

    host.write(RESOLV_CONF, "nameserver 192.0.2.1\n");
    host.run_config("dns.upstreams = \"inherit\"\n");
    let check = host.check("config").await;
    assert_check(&check, Warn, "sets `no-resolv`", "dns.upstreams");
}

#[tokio::test]
async fn inherited_upstreams_need_the_service_that_provides_them() {
    let host = Host::healthy().await;
    host.run_config("dns.upstreams = \"inherit\"\n");
    let check = host.check("config").await;
    assert_check(
        &check,
        Fail,
        "neither can be read",
        "start systemd-resolved",
    );
    host.write(RESOLV_CONF, "nameserver 192.0.2.1\n");
    assert_eq!(host.check("config").await.severity, Pass);
    host.unit(units::RESOLVED, "loaded", "inactive", false);
    let check = host.check("config").await;
    assert_check(&check, Warn, "out of date", "enable --now systemd-resolved");
}

#[tokio::test]
async fn address() {
    let mut host = Host::healthy().await;
    host.facts(|facts| {
        facts.raise(OwnerWarning::AddressChangedRecently, "it changed");
        facts.set_address(AddressFacts {
            address: ADDRESS,
            reason: "default-route interface enp3s0".into(),
            degraded: None,
            notice: Some("configured interface wlan0 is down".into()),
        });
    });
    let check = host.check("address").await;
    assert_check(&check, Warn, "it changed", "reserve the address");
    assert_check(
        &check,
        Warn,
        "wlan0 is down",
        "network.advertised_interface",
    );
    host.facts(|facts| {
        facts.clear(OwnerWarning::AddressChangedRecently);
        facts.raise(OwnerWarning::NetworkUnreadable, "no netlink");
        facts.set_address(AddressFacts {
            address: Ipv4Addr::LOCALHOST,
            reason: "degraded: no LAN address".into(),
            degraded: Some("no LAN address".into()),
            notice: None,
        });
    });
    let check = host.check("address").await;
    let summary = "other devices cannot use 127.0.0.1: no LAN address; no netlink";
    assert_check(&check, Warn, summary, "devices that use the old one");
}

/// Panics about one unit, and never answers about another.
struct BrokenUnits;

#[async_trait]
impl UnitController for BrokenUnits {
    async fn unit_state(&self, unit: &str) -> Result<UnitState> {
        assert_ne!(unit, units::DNSMASQ, "on purpose");
        std::future::pending().await
    }
    async fn reload(&self, _: &str) -> Result<()> {
        unreachable!("the doctor changes nothing")
    }
    async fn restart(&self, _: &str) -> Result<()> {
        unreachable!("the doctor changes nothing")
    }
    async fn reload_or_restart(&self, _: &str) -> Result<()> {
        unreachable!("the doctor changes nothing")
    }
    async fn watch(&self) -> Result<BoxStream<'static, UnitStateChange>> {
        unreachable!("the doctor looks once")
    }
    async fn start(&self, _: &str) -> Result<()> {
        unreachable!("the doctor changes nothing")
    }
    async fn stop(&self, _: &str) -> Result<()> {
        unreachable!("the doctor changes nothing")
    }
    async fn enable(&self, _: &str) -> Result<()> {
        unreachable!("the doctor changes nothing")
    }
    async fn disable(&self, _: &str) -> Result<()> {
        unreachable!("the doctor changes nothing")
    }
}

#[tokio::test(start_paused = true)]
async fn a_check_that_panics_or_hangs_costs_only_itself() {
    let mut host = Host::healthy().await;
    host.doctor.units = Arc::new(BrokenUnits);
    let report = host.report().await;
    for check in &report.checks {
        let expected = if check.id == "units" { Warn } else { Pass };
        assert_eq!(check.severity, expected, "{check:?}");
    }
    let units = find(&report, "units");
    assert_check(&units, Warn, "stopped unexpectedly", "journalctl");
}

#[tokio::test]
async fn the_doctor_changes_nothing() {
    fn files(dir: &Path, found: &mut Vec<(std::path::PathBuf, Option<Vec<u8>>)>) {
        let mut entries: Vec<_> = fs::read_dir(dir).unwrap().map(|e| e.unwrap()).collect();
        entries.sort_by_key(std::fs::DirEntry::path);
        for entry in entries {
            let path = entry.path();
            let is_dir = entry.file_type().unwrap().is_dir();
            found.push((path.clone(), (!is_dir).then(|| fs::read(&path).unwrap())));
            if is_dir {
                files(&path, found);
            }
        }
    }
    let host = Host::healthy().await;
    host.write("/var/lib/dns-manager/state.json", "damaged");
    let (mut before, mut after) = (Vec::new(), Vec::new());
    files(host.root.path(), &mut before);
    host.report().await;
    files(host.root.path(), &mut after);
    assert_eq!(before, after);
    assert_eq!(host.units.actions(), []);
}

const CADDY_CHECKS: [&str; 3] = ["ports-80-443", "caddy-import", "routes"];

#[tokio::test]
async fn a_host_that_only_uses_dns_has_nothing_to_hear_about_caddy() {
    let mut host = Host::healthy().await;
    // Another web server, no Caddy, and a proxy that found nothing to do.
    host.listen_on_80(&[20]);
    host.reveal(20, 30, "nginx");
    host.unit(units::CADDY, "not-found", "inactive", false);
    fs::remove_dir_all(host.path("/var/lib/pacman/local/caddy-2.10.0-1")).unwrap();
    host.facts(|facts| {
        facts.set_input_revision(PROXY, 4);
        facts.record_not_set_up(PROXY, 4);
    });
    let report = host.report().await;
    assert_eq!(report.severity, Pass, "{report:?}");
}

#[tokio::test]
async fn a_host_that_serves_its_routes_passes() {
    let host = Host::with_routes().await;
    host.listen_on_80(&[20]);
    let report = host.report().await;
    assert_eq!(report.severity, Pass, "{report:?}");
    let summary = find(&report, "routes").summary;
    assert!(summary.contains("the proof page shows"), "{summary}");
}

#[tokio::test]
async fn every_failed_route_is_listed_with_its_reason() {
    let host = Host::with_routes().await;
    let conflict = DaemonError::new(ErrorCode::SiteConflict, "your Caddyfile serves it")
        .with_hint("remove that site");
    let rejected = DaemonError::new(ErrorCode::ApplyFailed, "`caddy adapt` rejects it");
    host.set_routes(&[
        ("a.a.test", Some(conflict)),
        ("b.a.test", Some(rejected)),
        ("c.a.test", None),
        ("d.a.test", None),
        ("e.a.test", None),
        ("f.a.test", None),
    ]);
    let check = host.check("routes").await;
    let summary = "2 Routes fail:\na.a.test: your Caddyfile serves it";
    assert_check(&check, Fail, summary, "remove that site");
    let summary = "b.a.test: `caddy adapt` rejects it";
    assert_check(&check, Fail, summary, "dns-manager unregister");
    assert!(!check.summary.contains("c.a.test"), "{check:?}");
}

#[tokio::test]
async fn a_caddy_that_serves_something_else_is_found_out() {
    let host = Host::with_routes().await;
    *host.served.lock().unwrap() = "v0".into();
    let check = host.check("routes").await;
    assert_check(&check, Fail, "does not show the applied", "http_port");
}

#[tokio::test]
async fn a_stopped_caddy_is_to_be_started_not_reconfigured() {
    let host = Host::with_routes().await;
    host.unit(units::CADDY, "loaded", "inactive", true);
    *host.served.lock().unwrap() = "v0".into();
    let check = host.check("routes").await;
    assert_check(&check, Fail, "is inactive", "enable --now caddy.service");
    assert!(!check.hint.unwrap().contains("http_port"));

    // Without a Route, `units` does not say it.
    host.set_routes(&[]);
    let check = host.check("routes").await;
    assert_check(&check, Warn, "is inactive", "enable --now caddy.service");
}

#[tokio::test]
async fn unreadable_web_sockets_do_not_concern_a_host_that_only_uses_dns() {
    let host = Host::healthy().await;
    fs::create_dir_all(host.path("/proc/net/tcp6")).unwrap();
    assert_eq!(host.check("ports-80-443").await.severity, Pass);
    host.set_routes(&[("app.a.test", None)]);
    assert_eq!(host.check("ports-80-443").await.severity, Warn);
}

#[tokio::test]
async fn a_missing_caddy_is_a_failure_once_a_route_exists() {
    let host = Host::with_routes().await;
    host.unit(units::CADDY, "not-found", "inactive", false);
    fs::remove_dir_all(host.path("/var/lib/pacman/local/caddy-2.10.0-1")).unwrap();
    let report = host.report().await;
    let check = find(&report, "packages");
    assert_check(&check, Fail, "caddy is not installed", "pacman -S caddy");
    let check = find(&report, "units");
    assert_check(&check, Fail, "caddy.service does not exist", "bootstrap");

    for (active, summary, hint) in [
        ("inactive", "is inactive", "enable --now caddy"),
        ("failed", "has failed", "journalctl -u caddy"),
    ] {
        host.unit(units::CADDY, "loaded", active, true);
        assert_check(&host.check("units").await, Fail, summary, hint);
    }
    host.unit(units::CADDY, "loaded", "active", false);
    let check = host.check("units").await;
    assert_check(&check, Warn, "not enabled", "systemctl enable caddy");
}

#[tokio::test]
async fn others_on_ports_80_and_443() {
    let host = Host::with_routes().await;
    host.listen_on_80(&[20]);
    host.reveal(20, 30, "nginx");
    let check = host.check("ports-80-443").await;
    assert_check(&check, Fail, "nginx (pid 30)", "reload-or-restart caddy");

    // Without a Route nothing is broken yet, though Caddy is set up.
    host.set_routes(&[]);
    assert_eq!(host.check("ports-80-443").await.severity, Warn);

    // While Caddy is down, what only root can see is not taken for it.
    let host = Host::with_routes().await;
    host.listen_on_80(&[20]);
    host.unit(units::CADDY, "loaded", "failed", true);
    let check = host.check("ports-80-443").await;
    assert_check(&check, Fail, "only root can see", "sudo ss");
}

#[tokio::test]
async fn the_import_line_and_the_caddy_file() {
    let host = Host::with_routes().await;
    let check = "caddy-import";
    host.write("/etc/caddy/Caddyfile", ":80\n");
    assert_check(
        &host.check(check).await,
        Fail,
        "does not import",
        "bootstrap",
    );

    host.write("/etc/caddy/Caddyfile", IMPORT_LINE);
    let live = "/etc/caddy/dns-manager/dns-manager.caddy";
    host.write(live, "changed\n");
    let found = host.check(check).await;
    assert_check(&found, Fail, "something else changed", "dns-manager reload");

    fs::remove_file(host.path(live)).unwrap();
    assert_check(&host.check(check).await, Fail, "is missing", "reload");
}

#[tokio::test]
async fn a_caddyfile_that_cannot_be_checked_is_named_with_the_reason() {
    let mut host = Host::with_routes().await;
    let reason = "/etc/caddy/Caddyfile cannot be checked: it imports files by a relative path";
    host.facts(|facts| {
        facts.set_caddyfile_notes(CaddyfileNotes {
            unchecked: Some(DaemonError::new(ErrorCode::ApplyFailed, reason)),
            ..CaddyfileNotes::default()
        });
    });
    let check = host.check("caddy-import").await;
    assert_check(&check, Warn, reason, "absolute paths");
}

#[tokio::test]
async fn a_failed_apply_of_the_caddy_file_is_reported() {
    let mut host = Host::with_routes().await;
    host.facts(|facts| {
        let error = DaemonError::new(ErrorCode::ApplyFailed, "address already in use")
            .with_hint("look at port 80");
        facts.record_failed(PROXY, 4, error, true);
    });
    let report = host.report().await;
    let check = find(&report, "caddy-import");
    assert_check(&check, Fail, "address already in use", "look at port 80");
    assert_eq!(find(&report, "state").severity, Pass, "{report:?}");
    for id in CADDY_CHECKS {
        assert_ne!(find(&report, id).severity, Severity::Unknown);
    }
}
