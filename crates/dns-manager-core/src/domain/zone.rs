//! Managed Zones.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::hostname::Hostname;
use crate::config::ZoneConfig;
use crate::state::ZoneRecord;

/// How the hosts of a Zone are served over HTTPS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TlsMode {
    /// Certificates issued by the local certificate authority.
    #[default]
    Internal,
    /// Plain HTTP, no certificates.
    HttpOnly,
}

/// Every managed Zone: those of `config.toml` and those added at runtime, sorted by name.
///
/// The entry of `config.toml` applies to a Zone that is in both (ADR-0008).
pub fn managed_zones(
    configured: &[ZoneConfig],
    stored: &BTreeMap<Hostname, ZoneRecord>,
) -> BTreeMap<Hostname, TlsMode> {
    let stored = stored.iter().map(|(name, zone)| (name.clone(), zone.tls));
    let configured = configured.iter().map(|zone| (zone.name.clone(), zone.tls));
    stored.chain(configured).collect()
}

/// Where a managed Zone is declared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ZoneSource {
    /// In `config.toml`.
    Config,
    /// Added at runtime with `zone add`, and kept in the state.
    Runtime,
    /// A value from a newer daemon. Never produced, only read.
    #[serde(other)]
    Unknown,
}

/// One managed Zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManagedZone {
    pub tls: TlsMode,
    pub source: ZoneSource,
}

/// Like [`managed_zones`], with where each Zone comes from. A Zone that is in both is that of
/// `config.toml`.
pub fn zones_with_sources(
    configured: &[ZoneConfig],
    stored: &BTreeMap<Hostname, ZoneRecord>,
) -> BTreeMap<Hostname, ManagedZone> {
    let managed = |source| move |tls| ManagedZone { tls, source };
    let runtime = managed(ZoneSource::Runtime);
    let config = managed(ZoneSource::Config);
    let stored = stored
        .iter()
        .map(|(name, zone)| (name.clone(), runtime(zone.tls)));
    let configured = configured
        .iter()
        .map(|zone| (zone.name.clone(), config(zone.tls)));
    stored.chain(configured).collect()
}

/// Hosts that the daemon owns in every Zone (ADR-0008).
pub const RESERVED_LABELS: [&str; 2] = ["ca", "status"];

/// Whether `hostname` is a Reserved Host of one of the Zones.
pub fn is_reserved(hostname: &Hostname, zones: &BTreeMap<Hostname, TlsMode>) -> bool {
    let Some((first, rest)) = hostname.as_str().split_once('.') else {
        return false;
    };
    RESERVED_LABELS.contains(&first) && zones.keys().any(|zone| zone.as_str() == rest)
}

/// The Zone that `hostname` is in: the longest one that is the name itself or ends it (ADR-0008).
pub fn zone_of<'a>(
    hostname: &Hostname,
    zones: &'a BTreeMap<Hostname, TlsMode>,
) -> Option<(&'a Hostname, TlsMode)> {
    let ends_it = |zone: &Hostname| {
        let below = hostname.as_str().strip_suffix(zone.as_str());
        below.is_some_and(|below| below.is_empty() || below.ends_with('.'))
    };
    let zones = zones.iter().filter(|(zone, _)| ends_it(zone));
    let longest = zones.max_by_key(|(zone, _)| zone.as_str().len());
    longest.map(|(zone, tls)| (zone, *tls))
}

#[cfg(test)]
mod tests {
    use serde_json::Map;

    use super::*;

    #[test]
    fn a_name_is_in_the_longest_zone_that_ends_it() {
        let name = |name: &str| name.parse::<Hostname>().unwrap();
        let zones = BTreeMap::from([
            (name("a.test"), TlsMode::Internal),
            (name("deep.a.test"), TlsMode::HttpOnly),
        ]);
        for (hostname, zone) in [
            ("a.test", Some("a.test")),
            ("x.y.a.test", Some("a.test")),
            ("x.deep.a.test", Some("deep.a.test")),
            ("xa.test", None),
            ("b.test", None),
        ] {
            let found = zone_of(&name(hostname), &zones).map(|(zone, _)| zone.as_str());
            assert_eq!(found, zone, "{hostname}");
        }
    }

    #[test]
    fn managed_zones_are_the_union_and_the_configuration_wins() {
        let name = |name: &str| name.parse::<Hostname>().unwrap();
        let configured = ["z.test", "both.test"].map(|zone| ZoneConfig {
            name: name(zone),
            tls: TlsMode::HttpOnly,
        });
        let stored = ["both.test", "a.test"].map(|zone| {
            let record = ZoneRecord {
                tls: TlsMode::Internal,
                settings: Map::new(),
                extra: Map::new(),
            };
            (name(zone), record)
        });
        let stored = BTreeMap::from(stored);
        let sources = zones_with_sources(&configured, &stored);
        assert_eq!(
            sources.values().map(|zone| zone.source).collect::<Vec<_>>(),
            [ZoneSource::Runtime, ZoneSource::Config, ZoneSource::Config]
        );
        assert_eq!(
            managed_zones(&configured, &stored)
                .into_iter()
                .collect::<Vec<_>>(),
            [
                (name("a.test"), TlsMode::Internal),
                (name("both.test"), TlsMode::HttpOnly),
                (name("z.test"), TlsMode::HttpOnly),
            ]
        );
    }
}
