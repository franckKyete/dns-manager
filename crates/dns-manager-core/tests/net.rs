//! Selection of the Advertised Address on typical and awkward machines.

use std::net::Ipv4Addr;

use dns_manager_core::config::NetworkConfig;
use dns_manager_core::net::{
    AddressInfo, DefaultRoute, LinkClass, LinkInfo, NetworkSnapshot, classify, select,
};

/// Builds a machine link by link; address and route methods apply to the latest link.
struct Machine(NetworkSnapshot);

impl Machine {
    fn new() -> Self {
        let mut machine = Self(NetworkSnapshot::default()).nic("lo");
        machine.link_mut().loopback = true;
        let mut machine = machine.address("127.0.0.1");
        machine.address_mut().local_scope = true;
        machine
    }

    fn link(mut self, name: &str, kind: Option<&str>) -> Self {
        self.0.links.push(LinkInfo {
            index: self.0.links.len() as u32 + 1,
            name: name.into(),
            kind: kind.map(String::from),
            up: true,
            carrier: true,
            loopback: false,
            point_to_point: false,
        });
        self
    }

    fn nic(self, name: &str) -> Self {
        self.link(name, None)
    }

    fn virt(self, name: &str, kind: &str) -> Self {
        self.link(name, Some(kind))
    }

    fn down(mut self) -> Self {
        self.link_mut().up = false;
        self.no_carrier()
    }

    fn no_carrier(mut self) -> Self {
        self.link_mut().carrier = false;
        self
    }

    fn address(mut self, address: &str) -> Self {
        let link = self.link_mut().index;
        self.0.addresses.push(AddressInfo {
            link,
            address: address.parse().unwrap(),
            secondary: false,
            tentative: false,
            deprecated: false,
            local_scope: false,
        });
        self
    }

    fn secondary(mut self) -> Self {
        self.address_mut().secondary = true;
        self
    }

    fn tentative(mut self) -> Self {
        self.address_mut().tentative = true;
        self
    }

    fn deprecated(mut self) -> Self {
        self.address_mut().deprecated = true;
        self
    }

    fn local_scope(mut self) -> Self {
        self.address_mut().local_scope = true;
        self
    }

    fn default_route(mut self, metric: u32) -> Self {
        let link = self.link_mut().index;
        self.0.default_routes.push(DefaultRoute { link, metric });
        self
    }

    fn link_mut(&mut self) -> &mut LinkInfo {
        self.0.links.last_mut().unwrap()
    }

    fn address_mut(&mut self) -> &mut AddressInfo {
        self.0.addresses.last_mut().unwrap()
    }

    #[track_caller]
    fn selects(&self, address: &str, reason: &str) {
        self.selects_with(&NetworkConfig::default(), address, reason, None);
    }

    /// Expects an address that other devices can use, with the given notice.
    #[track_caller]
    fn selects_with(
        &self,
        config: &NetworkConfig,
        address: &str,
        reason: &str,
        notice: Option<&str>,
    ) {
        let selection = select(&self.0, config);
        assert_eq!(selection.reason.to_string(), reason);
        assert_eq!(selection.address, address.parse::<Ipv4Addr>().unwrap());
        assert_eq!(selection.degraded, None);
        assert_eq!(selection.notice.as_deref(), notice);
    }

    #[track_caller]
    fn is_offline(&self) {
        self.is_offline_with(&NetworkConfig::default(), None);
    }

    #[track_caller]
    fn is_offline_with(&self, config: &NetworkConfig, notice: Option<&str>) {
        let selection = select(&self.0, config);
        assert_eq!(selection.reason.to_string(), "degraded: no LAN address");
        assert_eq!(selection.address, Ipv4Addr::LOCALHOST);
        assert_eq!(selection.degraded.as_deref(), Some("no LAN address"));
        assert_eq!(selection.notice.as_deref(), notice);
    }
}

fn on_interface(name: &str) -> NetworkConfig {
    NetworkConfig {
        advertised_interface: Some(name.into()),
        ..NetworkConfig::default()
    }
}

fn including(glob: &str) -> NetworkConfig {
    NetworkConfig {
        include_interfaces: vec![glob.into()],
        ..NetworkConfig::default()
    }
}

fn laptop() -> Machine {
    Machine::new()
        .nic("enp3s0")
        .no_carrier()
        .nic("wlan0")
        .address("192.168.1.42")
        .default_route(600)
}

#[test]
fn wifi_default_route() {
    laptop().selects("192.168.1.42", "default-route interface wlan0");
}

#[test]
fn a_vpn_with_the_better_default_route_is_skipped() {
    laptop()
        .virt("tun0", "tun")
        .address("10.8.0.2")
        .default_route(50)
        .selects("192.168.1.42", "default-route interface wlan0");
}

#[test]
fn a_vpn_with_the_only_default_route_is_skipped() {
    // The name escapes the default exclude globs, so only the kind gives it away.
    Machine::new()
        .virt("corp", "wireguard")
        .address("10.8.0.2")
        .default_route(0)
        .nic("wlan0")
        .address("192.168.1.42")
        .selects("192.168.1.42", "fallback: first private address on wlan0");
}

#[test]
fn docker_only() {
    Machine::new()
        .virt("docker0", "bridge")
        .address("172.17.0.1")
        .virt("veth12ab", "veth")
        .is_offline();
}

#[test]
fn no_carrier() {
    Machine::new()
        .nic("enp3s0")
        .no_carrier()
        .address("192.168.1.10")
        .default_route(100)
        .is_offline();
}

#[test]
fn loopback_only() {
    Machine::new().is_offline();
}

#[test]
fn explicit_address_wins_over_everything() {
    let config = NetworkConfig {
        advertised_address: Some(Ipv4Addr::new(203, 0, 113, 5)),
        ..on_interface("wlan0")
    };
    laptop().selects_with(&config, "203.0.113.5", "configured override", None);
}

#[test]
fn explicit_interface_may_be_virtual_and_excluded() {
    laptop()
        .virt("wg0", "wireguard")
        .address("10.8.0.2")
        .selects_with(
            &on_interface("wg0"),
            "10.8.0.2",
            "configured override",
            None,
        );
}

#[test]
fn explicit_loopback_is_kept_but_degraded() {
    let address = NetworkConfig {
        advertised_address: Some(Ipv4Addr::LOCALHOST),
        ..NetworkConfig::default()
    };
    for config in [on_interface("lo"), address] {
        let selection = select(&laptop().0, &config);
        assert_eq!(selection.address, Ipv4Addr::LOCALHOST);
        assert_eq!(selection.reason.to_string(), "configured override");
        assert_eq!(
            selection.degraded.as_deref(),
            Some("configured address 127.0.0.1 is loopback")
        );
        assert_eq!(selection.notice, None);
    }
}

#[test]
fn explicit_interface_survives_an_unplugged_cable() {
    laptop()
        .nic("enp4s0")
        .no_carrier()
        .address("192.168.7.7")
        .selects_with(
            &on_interface("enp4s0"),
            "192.168.7.7",
            "configured override",
            Some("configured interface enp4s0 has no carrier"),
        );
}

#[test]
fn an_unusable_explicit_interface_falls_back_visibly() {
    let machine = laptop()
        .nic("enp4s0")
        .down()
        .address("192.168.7.7")
        .nic("enp5s0")
        .address("169.254.3.4");
    for (name, problem) in [
        ("eth9", "configured interface eth9 does not exist"),
        ("enp4s0", "configured interface enp4s0 is down"),
        (
            "enp5s0",
            "configured interface enp5s0 has no usable IPv4 address",
        ),
    ] {
        machine.selects_with(
            &on_interface(name),
            "192.168.1.42",
            "default-route interface wlan0",
            Some(problem),
        );
    }
}

#[test]
fn an_unusable_explicit_interface_is_named_when_offline_too() {
    Machine::new().is_offline_with(
        &on_interface("eth9"),
        Some("configured interface eth9 does not exist"),
    );
}

#[test]
fn the_lowest_metric_wins_and_ties_go_to_the_lowest_index() {
    let docked = |wired: u32| {
        Machine::new()
            .nic("wlan0")
            .address("192.168.1.42")
            .default_route(600)
            .nic("enp3s0")
            .address("192.168.1.10")
            .default_route(wired)
    };
    docked(100).selects("192.168.1.10", "default-route interface enp3s0");
    docked(600).selects("192.168.1.42", "default-route interface wlan0");
    let mut reordered = docked(600);
    reordered.0.default_routes.reverse();
    reordered.0.links.reverse();
    reordered.selects("192.168.1.42", "default-route interface wlan0");
}

#[test]
fn a_default_route_without_a_usable_address_passes_to_the_next() {
    let machine = |unusable: fn(Machine) -> Machine| {
        unusable(Machine::new().nic("enp3s0").default_route(100))
            .nic("wlan0")
            .address("192.168.1.42")
            .default_route(600)
    };
    let cases: [fn(Machine) -> Machine; 5] = [
        |m| m,
        |m| m.address("192.168.1.10").tentative(),
        |m| m.address("192.168.1.10").deprecated(),
        |m| m.address("192.168.1.10").local_scope(),
        |m| m.address("169.254.10.10"),
    ];
    for case in cases {
        machine(case).selects("192.168.1.42", "default-route interface wlan0");
    }
}

#[test]
fn the_primary_address_is_the_first_that_is_not_secondary() {
    let nic = || Machine::new().nic("enp3s0").default_route(100);
    nic()
        .address("192.168.1.99")
        .secondary()
        .address("192.168.1.10")
        .address("10.0.0.10")
        .selects("192.168.1.10", "default-route interface enp3s0");
    nic()
        .address("192.168.1.10")
        .deprecated()
        .address("192.168.1.99")
        .secondary()
        .selects("192.168.1.99", "default-route interface enp3s0");
}

#[test]
fn a_public_address_needs_the_default_route() {
    let server = || Machine::new().nic("enp3s0").address("203.0.113.5");
    server()
        .default_route(100)
        .selects("203.0.113.5", "default-route interface enp3s0");
    server().is_offline();
    server()
        .address("10.0.0.5")
        .selects("10.0.0.5", "fallback: first private address on enp3s0");
}

#[test]
fn every_private_range_counts_without_a_default_route() {
    for address in ["10.1.2.3", "172.16.0.1", "172.31.255.254", "192.168.0.9"] {
        Machine::new()
            .nic("enp3s0")
            .address(address)
            .selects(address, "fallback: first private address on enp3s0");
    }
    for address in ["172.32.0.1", "100.64.0.1"] {
        Machine::new().nic("enp3s0").address(address).is_offline();
    }
}

#[test]
fn a_lan_bridge_must_be_included() {
    let machine = Machine::new()
        .nic("enp3s0")
        .virt("br0", "bridge")
        .address("192.168.1.10")
        .default_route(100);
    machine.is_offline();
    machine.selects_with(
        &including("br0"),
        "192.168.1.10",
        "default-route interface br0",
        None,
    );
}

#[test]
fn including_a_bridge_does_not_disable_the_other_interfaces() {
    laptop().selects_with(
        &including("br0"),
        "192.168.1.42",
        "default-route interface wlan0",
        None,
    );
}

#[test]
fn a_vlan_or_bond_carries_the_lan_without_configuration() {
    for (name, kind) in [("enp3s0.10", "vlan"), ("bond0", "bond")] {
        Machine::new()
            .nic("enp3s0")
            .virt(name, kind)
            .address("192.168.10.5")
            .default_route(100)
            .selects("192.168.10.5", &format!("default-route interface {name}"));
    }
}

#[test]
fn addresses_and_routes_of_unknown_links_are_ignored() {
    let mut machine = Machine::new()
        .nic("gone")
        .address("10.0.0.1")
        .default_route(0);
    machine.0.links.pop();
    machine.is_offline();
}

/// Holds on any Linux host: every network namespace has a loopback link.
#[tokio::test]
async fn the_live_snapshot_has_a_loopback_link() {
    let snapshot = NetworkSnapshot::capture().await.unwrap();
    let mut links = snapshot.links.iter();
    let loopback = links.find(|link| link.name == "lo").unwrap();
    assert_eq!(classify(loopback), LinkClass::Loopback);
}
