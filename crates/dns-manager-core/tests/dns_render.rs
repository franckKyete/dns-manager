//! Rendering of the dnsmasq drop-in, from configuration text to a file that dnsmasq accepts.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use dns_manager_core::config::{self, Config, Upstreams};
use dns_manager_core::dns::render::{DropIn, Forwarding, ResolvFile};
use dns_manager_core::dns::validate::SyntaxCheck;
use dns_manager_core::domain::hostname::Hostname;
use dns_manager_core::domain::zone::managed_zones;
use dns_manager_core::error::{ErrorCode, Result};
use dns_manager_core::net::{AddressInfo, DefaultRoute, LinkInfo, NetworkSnapshot, select};
use dns_manager_core::paths::Paths;
use proptest::prelude::*;

const RESOLVED: &str = "/run/systemd/resolve/resolv.conf";
const NETWORK_MANAGER: &str = "/run/NetworkManager/no-stub-resolv.conf";
const MYAPP: &str = "[[zones]]\nname = \"myapp.test\"\n";

struct Host {
    _root: tempfile::TempDir,
    paths: Paths,
    network: NetworkSnapshot,
}

impl Host {
    fn offline() -> Self {
        let root = tempfile::tempdir().unwrap();
        Self {
            paths: Paths::with_root(root.path()),
            _root: root,
            network: NetworkSnapshot::default(),
        }
    }

    fn online() -> Self {
        let mut host = Self::offline();
        host.network = NetworkSnapshot {
            links: vec![LinkInfo {
                index: 2,
                name: "eth0".into(),
                kind: None,
                up: true,
                carrier: true,
                loopback: false,
                point_to_point: false,
            }],
            addresses: vec![AddressInfo {
                link: 2,
                address: Ipv4Addr::new(192, 168, 1, 42),
                secondary: false,
                tentative: false,
                deprecated: false,
                local_scope: false,
            }],
            default_routes: vec![DefaultRoute {
                link: 2,
                metric: 100,
            }],
        };
        host
    }

    fn file(self, path: &str, contents: &str) -> Self {
        let path = self.paths.host(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
        self
    }

    fn inherit(&self) -> Result<Forwarding> {
        Forwarding::resolve(&Upstreams::Inherit, &self.paths)
    }

    fn render(&self, config: &str) -> String {
        let config: Config = config::parse(config).unwrap();
        DropIn {
            zones: managed_zones(&config.zones, &BTreeMap::new())
                .into_keys()
                .collect(),
            address: select(&self.network, &config.network).address,
            forwarding: Forwarding::resolve(&config.dns.upstreams, &self.paths).unwrap(),
            ttl: config.dns.record_ttl,
        }
        .render()
    }

    #[track_caller]
    fn renders(&self, config: &str, golden: &str) {
        let expected = fs::read_to_string(golden_dir().join(golden)).unwrap();
        assert_eq!(self.render(config), expected, "{golden}");
    }
}

fn golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden")
}

#[test]
fn zones_are_sorted_whatever_their_order_in_the_configuration() {
    Host::online().renders("", "no-zones.conf");
    Host::online().renders(MYAPP, "single-zone.conf");
    Host::online().renders(
        r#"zones = [
            { name = "xn--caf-dma.test" }, { name = "MyApp.test" },
            { name = "alpha.test" }, { name = "api.myapp.test" },
        ]"#,
        "multi-zone.conf",
    );
}

#[test]
fn listed_servers_keep_their_order() {
    let dns = r#"
        [dns]
        upstreams = ["9.9.9.9", "127.0.0.53", "2620:fe::fe", "::ffff:8.8.8.8"]
        record_ttl = 5
    "#;
    Host::online().renders(&format!("{dns}\n{MYAPP}"), "explicit-upstreams.conf");
}

#[test]
fn the_configured_or_degraded_address_is_the_answer() {
    let address = "[network]\nadvertised_address = \"10.0.0.7\"\n";
    Host::online().renders(&format!("{address}{MYAPP}"), "address-override.conf");
    Host::offline().renders(MYAPP, "degraded-loopback.conf");
}

#[test]
fn inherit_names_the_file_of_the_service_in_use() {
    let config = format!("[dns]\nupstreams = \"inherit\"\n{MYAPP}");
    Host::online()
        .file(RESOLVED, "nameserver 192.168.1.1\n")
        .file(NETWORK_MANAGER, "nameserver 192.168.1.1\n")
        .renders(&config, "inherit-systemd-resolved.conf");
    Host::online()
        .file(NETWORK_MANAGER, "nameserver 192.168.1.1\n")
        .renders(&config, "inherit-network-manager.conf");
}

#[test]
fn inherit_prefers_a_file_that_names_a_server() {
    const EMPTY: &str = "# No DNS servers known.\nsearch .\n";
    let resolved = Forwarding::ResolvFile(ResolvFile::SystemdResolved);
    let network_manager = Forwarding::ResolvFile(ResolvFile::NetworkManager);
    for (in_resolved, in_network_manager, expected) in [
        (EMPTY, "nameserver 10.0.0.1", &network_manager),
        (
            "nameserver 127.0.0.1\nnameserver ::1\nnameserver",
            "search x\n nameserver 2001:db8::1",
            &network_manager,
        ),
        ("nameserver fe80::1%eth0", "nameserver 10.0.0.1", &resolved),
        // Offline: dnsmasq rereads the file once a connection fills it.
        (EMPTY, EMPTY, &resolved),
    ] {
        let host = Host::offline()
            .file(RESOLVED, in_resolved)
            .file(NETWORK_MANAGER, in_network_manager);
        assert_eq!(&host.inherit().unwrap(), expected, "{in_resolved:?}");
    }
    let host = Host::offline().file(NETWORK_MANAGER, EMPTY);
    assert_eq!(host.inherit().unwrap(), network_manager);
}

#[test]
fn inherit_without_a_file_is_a_configuration_error() {
    let host = Host::online().file("/etc/resolv.conf", "nameserver 192.168.1.1\n");
    let error = host.inherit().unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidConfig);
    assert!(error.message.starts_with("dns.upstreams: "), "{error}");
    assert!(error.message.contains(RESOLVED) && error.message.contains(NETWORK_MANAGER));
    assert!(error.hint.is_some());
}

#[tokio::test]
async fn dnsmasq_accepts_every_golden_file() {
    let check = SyntaxCheck::new(Duration::from_secs(30));
    let mut checked = 0;
    for entry in fs::read_dir(golden_dir()).unwrap() {
        let file = entry.unwrap().path();
        if let Err(error) = check.run(&file).await {
            panic!("{error} ({:?})", error.hint);
        }
        checked += 1;
    }
    assert_eq!(checked, 8);
}

/// Mostly real names, plus text that tries to break out of its line.
fn zone_name() -> impl Strategy<Value = String> {
    prop_oneof![
        3 => "[a-zA-Z0-9]([a-z0-9-]{0,8}[a-z0-9])?(\\.[a-z][a-z0-9]{0,5}){1,3}",
        1 => "[a-z]{1,5}\\.test[\n\r/#,= \"\\\\][a-z=./]{0,20}",
        1 => "\\PC{0,20}",
    ]
}

fn forwarding() -> impl Strategy<Value = Forwarding> {
    prop_oneof![
        prop::collection::vec(any::<IpAddr>(), 0..4).prop_map(Forwarding::Servers),
        Just(Forwarding::ResolvFile(ResolvFile::SystemdResolved)),
        Just(Forwarding::ResolvFile(ResolvFile::NetworkManager)),
    ]
}

proptest! {
    /// Reads the file back strictly: any line that is not exactly what the input calls for fails.
    #[test]
    fn only_the_expected_lines_are_rendered(
        names in prop::collection::vec(zone_name(), 0..6),
        address: Ipv4Addr,
        forwarding in forwarding(),
        ttl: u32,
    ) {
        let zones: BTreeSet<Hostname> = names.iter().filter_map(|name| name.parse().ok()).collect();
        let drop_in = DropIn { zones: zones.clone(), address, forwarding: forwarding.clone(), ttl };
        let text = drop_in.render();
        prop_assert_eq!(&text, &drop_in.clone().render());
        prop_assert!(text.ends_with('\n') && !text.contains('\r') && text.is_ascii());

        let mut lines = text.lines();
        prop_assert_eq!(lines.next(), Some("# Generated by dns-manager. Do not edit."));
        prop_assert_eq!(lines.next(), Some("bind-dynamic"));
        prop_assert_eq!(lines.next(), Some("local-service"));
        match forwarding {
            Forwarding::Servers(servers) => {
                prop_assert_eq!(lines.next(), Some("no-resolv"));
                for server in servers {
                    let value = lines.next().and_then(|line| line.strip_prefix("server=")).unwrap();
                    prop_assert_eq!(value.parse::<IpAddr>().unwrap(), server.to_canonical());
                }
            }
            Forwarding::ResolvFile(_) => {
                let path = lines.next().and_then(|line| line.strip_prefix("resolv-file=")).unwrap();
                prop_assert!([RESOLVED, NETWORK_MANAGER].contains(&path));
            }
        }
        let rendered_ttl = lines.next().and_then(|line| line.strip_prefix("local-ttl=")).unwrap();
        prop_assert_eq!(rendered_ttl.parse::<u32>().unwrap(), ttl);
        for zone in zones {
            prop_assert!(zone.as_str().bytes().all(
                |byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"-.".contains(&byte)
            ));
            let local = format!("local=/{zone}/");
            let answer = format!("address=/{zone}/{address}");
            prop_assert_eq!(lines.next(), Some(local.as_str()));
            prop_assert_eq!(lines.next(), Some(answer.as_str()));
        }
        prop_assert_eq!(lines.next(), None);
    }
}
