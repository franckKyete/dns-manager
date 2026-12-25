//! Event vocabulary.

use std::fmt;
use std::net::Ipv4Addr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::DaemonError;

/// A service whose configuration the daemon applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SubsystemId {
    Dns,
    Proxy,
}

impl SubsystemId {
    /// The name as it appears in JSON and in the `subsystem` log field.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dns => "dns",
            Self::Proxy => "proxy",
        }
    }
}

impl fmt::Display for SubsystemId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Something that happened in the daemon.
///
/// Serializes to an object whose `type` is the event name, for example `address-changed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum Event {
    AddressChanged {
        /// `None` on the first selection of a new node.
        old: Option<Ipv4Addr>,
        new: Ipv4Addr,
        /// Why `new` was selected.
        reason: String,
    },
    ConfigReloaded,
    ApplyStarted {
        subsystem: SubsystemId,
        revision: u64,
    },
    Applied {
        subsystem: SubsystemId,
        revision: u64,
    },
    ApplyFailed {
        subsystem: SubsystemId,
        revision: u64,
        error: DaemonError,
    },
    /// The previous configuration is live again after `revision` failed.
    RolledBack {
        subsystem: SubsystemId,
        revision: u64,
    },
    ServiceRestarted {
        subsystem: SubsystemId,
        unit: String,
    },
    /// The service was told to read its configuration again, without a restart.
    ServiceReloaded {
        subsystem: SubsystemId,
        unit: String,
    },
    /// The state file was unusable at startup.
    StateRecovered {
        /// The backup that was loaded. `None` means the daemon started with empty state.
        restored_from: Option<PathBuf>,
        /// Where the unusable file was moved to.
        quarantined: Option<PathBuf>,
    },
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::error::ErrorCode;

    #[test]
    fn events_have_stable_json() {
        let subsystem = SubsystemId::Dns;
        let cases = [
            (
                Event::AddressChanged {
                    old: None,
                    new: "192.168.1.20".parse().unwrap(),
                    reason: "configured override".into(),
                },
                json!({
                    "type": "address-changed",
                    "old": null,
                    "new": "192.168.1.20",
                    "reason": "configured override",
                }),
            ),
            (Event::ConfigReloaded, json!({ "type": "config-reloaded" })),
            (
                Event::ApplyStarted {
                    subsystem,
                    revision: 3,
                },
                json!({ "type": "apply-started", "subsystem": "dns", "revision": 3 }),
            ),
            (
                Event::Applied {
                    subsystem,
                    revision: 3,
                },
                json!({ "type": "applied", "subsystem": "dns", "revision": 3 }),
            ),
            (
                Event::ApplyFailed {
                    subsystem,
                    revision: 3,
                    error: DaemonError::new(ErrorCode::ApplyFailed, "bad option"),
                },
                json!({
                    "type": "apply-failed",
                    "subsystem": "dns",
                    "revision": 3,
                    "error": { "code": "apply-failed", "message": "bad option" },
                }),
            ),
            (
                Event::RolledBack {
                    subsystem,
                    revision: 3,
                },
                json!({ "type": "rolled-back", "subsystem": "dns", "revision": 3 }),
            ),
            (
                Event::ServiceRestarted {
                    subsystem,
                    unit: "dnsmasq.service".into(),
                },
                json!({
                    "type": "service-restarted",
                    "subsystem": "dns",
                    "unit": "dnsmasq.service",
                }),
            ),
            (
                Event::ServiceReloaded {
                    subsystem: SubsystemId::Proxy,
                    unit: "caddy.service".into(),
                },
                json!({
                    "type": "service-reloaded",
                    "subsystem": "proxy",
                    "unit": "caddy.service",
                }),
            ),
            (
                Event::StateRecovered {
                    restored_from: Some("/s/state.json.bak.1".into()),
                    quarantined: None,
                },
                json!({
                    "type": "state-recovered",
                    "restored_from": "/s/state.json.bak.1",
                    "quarantined": null,
                }),
            ),
        ];
        for (event, expected) in cases {
            assert_eq!(serde_json::to_value(&event).unwrap(), expected);
            assert_eq!(serde_json::from_value::<Event>(expected).unwrap(), event);
        }
    }
}
