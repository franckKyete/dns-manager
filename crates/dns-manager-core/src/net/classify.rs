//! Classification of network interfaces.

use globset::{Glob, GlobSet, GlobSetBuilder};

use super::snapshot::{LinkInfo, NetworkSnapshot};
use crate::config::NetworkConfig;

/// Kinds that are created in software but put the host on the network of the NIC below them.
const LAN_KINDS: [&str; 8] = [
    "bond", "dsa", "ipoib", "ipvlan", "macsec", "macvlan", "team", "vlan",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkClass {
    Loopback,
    /// A network card, or a software link such as a VLAN or bond that stands in for one.
    Physical,
    /// A tunnel, container bridge, or other link that does not lead to the LAN by itself.
    Virtual,
}

/// Classifies a link by what the kernel says about it, regardless of configuration.
pub fn classify(link: &LinkInfo) -> LinkClass {
    if link.loopback {
        return LinkClass::Loopback;
    }
    match link.kind.as_deref() {
        // Drivers of real hardware report no kind. Cellular modems do not either, but they are
        // point-to-point: no other device shares a network with them.
        None if !link.point_to_point => LinkClass::Physical,
        Some(kind) if LAN_KINDS.contains(&kind) => LinkClass::Physical,
        _ => LinkClass::Virtual,
    }
}

/// The active links that may provide the Advertised Address, by ascending index.
///
/// These are the physical links that no exclude glob matches, plus every link that an include
/// glob matches. Loopback is never a candidate.
pub fn candidates<'a>(snapshot: &'a NetworkSnapshot, config: &NetworkConfig) -> Vec<&'a LinkInfo> {
    let include = glob_set(&config.include_interfaces);
    let exclude = glob_set(&config.exclude_interfaces);
    let mut links: Vec<_> = snapshot
        .links
        .iter()
        .filter(|link| link.up && link.carrier)
        .filter(|link| match classify(link) {
            LinkClass::Loopback => false,
            LinkClass::Physical => include.is_match(&link.name) || !exclude.is_match(&link.name),
            LinkClass::Virtual => include.is_match(&link.name),
        })
        .collect();
    links.sort_by_key(|link| link.index);
    links
}

/// Configuration loading rejects malformed globs. One that arrives here anyway matches only an
/// interface of exactly that name.
fn glob_set(patterns: &[String]) -> GlobSet {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        if let Ok(glob) = Glob::new(pattern).or_else(|_| Glob::new(&globset::escape(pattern))) {
            builder.add(glob);
        }
    }
    builder.build().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(index: u32, name: &str, kind: Option<&str>) -> LinkInfo {
        LinkInfo {
            index,
            name: name.into(),
            kind: kind.map(String::from),
            up: true,
            carrier: true,
            loopback: false,
            point_to_point: false,
        }
    }

    fn candidate_names(links: Vec<LinkInfo>, include: &[&str], exclude: &[&str]) -> Vec<String> {
        let snapshot = NetworkSnapshot {
            links,
            ..NetworkSnapshot::default()
        };
        let config = NetworkConfig {
            include_interfaces: include.iter().map(ToString::to_string).collect(),
            exclude_interfaces: exclude.iter().map(ToString::to_string).collect(),
            ..NetworkConfig::default()
        };
        let names = candidates(&snapshot, &config);
        names.into_iter().map(|link| link.name.clone()).collect()
    }

    #[test]
    fn hardware_and_its_stand_ins_are_physical() {
        for kind in [None, Some("vlan"), Some("bond"), Some("macvlan")] {
            assert_eq!(
                classify(&link(2, "x", kind)),
                LinkClass::Physical,
                "{kind:?}"
            );
        }
        for kind in ["veth", "bridge", "wireguard", "tun", "ppp", "dummy", "new"] {
            let class = classify(&link(2, "x", Some(kind)));
            assert_eq!(class, LinkClass::Virtual, "{kind}");
        }
    }

    #[test]
    fn a_link_without_a_kind_can_still_be_no_lan() {
        let loopback = LinkInfo {
            loopback: true,
            ..link(1, "lo", None)
        };
        assert_eq!(classify(&loopback), LinkClass::Loopback);
        let modem = LinkInfo {
            point_to_point: true,
            ..link(2, "wwan0", None)
        };
        assert_eq!(classify(&modem), LinkClass::Virtual);
    }

    #[test]
    fn include_adds_links_without_restricting_the_others() {
        let links = || {
            vec![
                link(4, "br0", Some("bridge")),
                link(3, "br1", Some("bridge")),
                link(2, "enp3s0", None),
            ]
        };
        assert_eq!(candidate_names(links(), &[], &[]), ["enp3s0"]);
        assert_eq!(candidate_names(links(), &["br0"], &[]), ["enp3s0", "br0"]);
        assert_eq!(candidate_names(links(), &["br0"], &["*"]), ["br0"]);
    }

    #[test]
    fn exclude_drops_physical_links() {
        let links = vec![link(2, "enp3s0", None), link(3, "wlan0", None)];
        assert_eq!(candidate_names(links, &[], &["wl*"]), ["enp3s0"]);
    }

    #[test]
    fn loopback_and_inactive_links_cannot_be_included() {
        let links = vec![
            LinkInfo {
                loopback: true,
                ..link(1, "lo", None)
            },
            LinkInfo {
                up: false,
                ..link(2, "down", None)
            },
            LinkInfo {
                carrier: false,
                ..link(3, "unplugged", None)
            },
        ];
        assert!(candidate_names(links, &["*"], &[]).is_empty());
    }

    #[test]
    fn a_malformed_glob_matches_only_its_own_text() {
        let links = vec![link(2, "a[", None), link(3, "ab", None)];
        assert_eq!(candidate_names(links, &[], &["a["]), ["ab"]);
    }
}
