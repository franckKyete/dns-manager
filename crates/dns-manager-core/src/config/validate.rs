//! Validation with messages that name the exact TOML key.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use globset::Glob;

use super::load::Problem;
use super::model::{Config, DnsConfig, NetworkConfig, PortsConfig, Upstreams, ZoneConfig};

/// Upper bound of the quiet window (ADR-0004).
const MAX_DEBOUNCE: Duration = Duration::from_secs(10);
/// Shorter intervals would keep the daemon busy; longer ones would overflow timers.
const MIN_INTERVAL: Duration = Duration::from_millis(100);
const MAX_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
/// systemd refuses a service that starts more than 5 times in 10 seconds, and then dnsmasq stays
/// down. A failed apply starts it twice.
const MIN_APPLY_INTERVAL: Duration = Duration::from_secs(5);
const MIN_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_TIMEOUT: Duration = Duration::from_secs(10 * 60);
/// Leaves room for the longest name the daemon adds to a Zone, `status.<zone>`.
pub(crate) const MAX_ZONE_NAME: usize = 253 - "status.".len();
/// Largest TTL RFC 2181 allows.
const MAX_TTL: u32 = i32::MAX as u32;
/// `IFNAMSIZ` without the terminating NUL.
const MAX_INTERFACE_NAME: usize = 15;
/// Generous for a pattern over interface names, and too short to exhaust the glob compiler.
const MAX_GLOB: usize = 64;

/// Below this only root can listen, which an app under development does not.
const MIN_PORT: u16 = 1024;

/// Returns every problem that parsing alone cannot find.
pub(super) fn validate(config: &Config) -> Vec<Problem> {
    let mut problems = Vec::new();
    validate_network(&config.network, &mut problems);
    validate_dns(
        &config.dns,
        config.network.advertised_address,
        &mut problems,
    );
    validate_zones(&config.zones, &mut problems);
    validate_ports(&config.ports, &mut problems);
    let network = &config.network;
    let lifecycle = &config.lifecycle;
    for (key, value, shortest, longest) in [
        (
            "network.min_apply_interval",
            network.min_apply_interval,
            MIN_APPLY_INTERVAL,
            MAX_INTERVAL,
        ),
        (
            "network.safety_poll_interval",
            network.safety_poll_interval,
            MIN_INTERVAL,
            MAX_INTERVAL,
        ),
        (
            "lifecycle.audit_interval",
            lifecycle.audit_interval,
            MIN_INTERVAL,
            MAX_INTERVAL,
        ),
        (
            "lifecycle.apply_timeout",
            lifecycle.apply_timeout,
            MIN_TIMEOUT,
            MAX_TIMEOUT,
        ),
    ] {
        if value < shortest || value > longest {
            let message = format!(
                "must be between {} and {}",
                humantime_serde::re::humantime::format_duration(shortest),
                humantime_serde::re::humantime::format_duration(longest),
            );
            problems.push(Problem::new(key, message));
        }
    }
    for (key, group) in [
        ("access.socket_group", &config.access.socket_group),
        ("access.admin_group", &config.access.admin_group),
    ] {
        if !is_group_name(group) {
            problems.push(Problem::new(key, "not a valid group name"));
        }
    }
    problems
}

fn validate_network(network: &NetworkConfig, problems: &mut Vec<Problem>) {
    if let Some(address) = network.advertised_address
        && (address.is_unspecified() || address.is_multicast() || address.is_broadcast())
    {
        problems.push(Problem::new(
            "network.advertised_address",
            "must be the address of a single host",
        ));
    }
    if let Some(name) = &network.advertised_interface
        && !is_interface_name(name)
    {
        problems.push(Problem::new(
            "network.advertised_interface",
            "not a valid interface name",
        ));
    }
    for (key, globs) in [
        ("include_interfaces", &network.include_interfaces),
        ("exclude_interfaces", &network.exclude_interfaces),
    ] {
        for (index, glob) in globs.iter().enumerate() {
            let key = format!("network.{key}[{index}]");
            if glob.is_empty() {
                problems.push(Problem::new(key, "must not be empty"));
            } else if glob.len() > MAX_GLOB {
                problems.push(Problem::new(
                    key,
                    format!("must be at most {MAX_GLOB} characters"),
                ));
            } else if let Err(error) = Glob::new(glob) {
                problems.push(Problem::new(key, error));
            }
        }
    }
    if network.debounce_interval > MAX_DEBOUNCE {
        problems.push(Problem::new(
            "network.debounce_interval",
            "must be at most 10s",
        ));
    }
}

fn validate_dns(dns: &DnsConfig, advertised: Option<Ipv4Addr>, problems: &mut Vec<Problem>) {
    if let Upstreams::Servers(servers) = &dns.upstreams {
        if servers.is_empty() {
            problems.push(Problem::new(
                "dns.upstreams",
                "must list at least one server",
            ));
        }
        for (index, server) in servers.iter().enumerate() {
            if let Some(reason) = unusable_upstream(*server, advertised) {
                problems.push(Problem::new(format!("dns.upstreams[{index}]"), reason));
            }
        }
    }
    if dns.record_ttl > MAX_TTL {
        problems.push(Problem::new(
            "dns.record_ttl",
            format!("must be at most {MAX_TTL}"),
        ));
    }
}

fn unusable_upstream(server: IpAddr, advertised: Option<Ipv4Addr>) -> Option<&'static str> {
    // Without this, `::ffff:127.0.0.1` would pass as an ordinary IPv6 address.
    let server = server.to_canonical();
    // Other loopback addresses are legitimate, for example the systemd-resolved stub.
    let is_dnsmasq = server == Ipv4Addr::LOCALHOST
        || server == Ipv6Addr::LOCALHOST
        || advertised.is_some_and(|address| server == address);
    if is_dnsmasq {
        Some("dnsmasq itself listens on this address, so queries would loop")
    } else if server.is_unspecified() || server.is_multicast() || server == Ipv4Addr::BROADCAST {
        Some("must be the address of a single host")
    } else {
        None
    }
}

fn validate_zones(zones: &[ZoneConfig], problems: &mut Vec<Problem>) {
    let mut seen = HashSet::new();
    for (index, zone) in zones.iter().enumerate() {
        if zone.name.as_str().len() > MAX_ZONE_NAME {
            problems.push(Problem::new(
                format!("zones[{index}].name"),
                format!("must be at most {MAX_ZONE_NAME} characters"),
            ));
        }
        if let Err(reason) = zone.name.check_idna() {
            problems.push(Problem::new(format!("zones[{index}].name"), reason));
        }
        if !seen.insert(&zone.name) {
            problems.push(Problem::new(
                format!("zones[{index}].name"),
                format!("`{}` is already declared", zone.name),
            ));
        }
    }
}

fn validate_ports(ports: &PortsConfig, problems: &mut Vec<Problem>) {
    let [first, last] = ports.range;
    if first < MIN_PORT || first > last {
        let message = format!("must be a first and a last port, in order, from {MIN_PORT} on");
        problems.push(Problem::new("ports.range", message));
    }
    for (index, port) in ports.reserved.iter().enumerate() {
        if *port == 0 {
            let key = format!("ports.reserved[{index}]");
            problems.push(Problem::new(key, "must not be 0"));
        }
    }
}

fn is_interface_name(name: &str) -> bool {
    name.len() <= MAX_INTERFACE_NAME
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'/' | b':'))
}

fn is_group_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    name.len() <= 32
        && bytes
            .next()
            .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}
