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

#[cfg(test)]
mod tests {
    use serde_json::Map;

    use super::*;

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
        assert_eq!(
            managed_zones(&configured, &stored.into())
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
