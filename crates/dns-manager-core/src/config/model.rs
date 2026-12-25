//! Typed configuration sections and their defaults.
//!
//! The structs hold parsed values; the rules that relate values to each other are in `validate`.
//! Unknown keys are rejected, so a misspelled setting is an error and not a silent default.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize, de};

use crate::domain::hostname::Hostname;
use crate::domain::zone::TlsMode;

#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub daemon: DaemonConfig,
    pub network: NetworkConfig,
    pub dns: DnsConfig,
    pub lifecycle: LifecycleConfig,
    pub access: AccessConfig,
    pub ports: PortsConfig,
    pub zones: Vec<ZoneConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DaemonConfig {
    pub log_level: LogLevel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Error,
    Warn,
    #[default]
    Info,
    Debug,
    Trace,
}

impl LogLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkConfig {
    /// Overrides the selection of the Advertised Address.
    #[serde(deserialize_with = "empty_as_none")]
    pub advertised_address: Option<Ipv4Addr>,
    /// Takes the Advertised Address from this interface. `advertised_address` wins over it.
    #[serde(deserialize_with = "empty_as_none")]
    pub advertised_interface: Option<String>,
    /// Globs of interfaces to use even if they are virtual or excluded. The other physical
    /// interfaces stay in use.
    pub include_interfaces: Vec<String>,
    /// Globs of interfaces to ignore.
    pub exclude_interfaces: Vec<String>,
    #[serde(with = "humantime_serde")]
    pub debounce_interval: Duration,
    #[serde(with = "humantime_serde")]
    pub min_apply_interval: Duration,
    #[serde(with = "humantime_serde")]
    pub safety_poll_interval: Duration,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        let exclude = [
            "docker*",
            "veth*",
            "br-*",
            "virbr*",
            "wg*",
            "tun*",
            "tailscale*",
            "zt*",
        ];
        Self {
            advertised_address: None,
            advertised_interface: None,
            include_interfaces: Vec::new(),
            exclude_interfaces: exclude.map(String::from).to_vec(),
            debounce_interval: Duration::from_secs(2),
            min_apply_interval: Duration::from_secs(5),
            safety_poll_interval: Duration::from_secs(30),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DnsConfig {
    pub upstreams: Upstreams,
    /// Seconds a client may cache the answers for managed Zones.
    pub record_ttl: u32,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            upstreams: Upstreams::default(),
            record_ttl: 30,
        }
    }
}

/// The DNS Upstreams: resolvers that dnsmasq forwards to for names outside the managed Zones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Upstreams {
    /// The servers the active network connection learned.
    Inherit,
    Servers(Vec<IpAddr>),
}

impl Default for Upstreams {
    fn default() -> Self {
        Self::Servers(vec![
            Ipv4Addr::new(1, 1, 1, 1).into(),
            Ipv4Addr::new(9, 9, 9, 9).into(),
        ])
    }
}

impl<'de> Deserialize<'de> for Upstreams {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'de> de::Visitor<'de> for Visitor {
            type Value = Upstreams;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a list of IP addresses or the string \"inherit\"")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Upstreams, E> {
                match value {
                    "inherit" => Ok(Upstreams::Inherit),
                    other => Err(E::invalid_value(de::Unexpected::Str(other), &self)),
                }
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, seq: A) -> Result<Upstreams, A::Error> {
                Vec::deserialize(de::value::SeqAccessDeserializer::new(seq)).map(Upstreams::Servers)
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LifecycleConfig {
    #[serde(with = "humantime_serde")]
    pub audit_interval: Duration,
    #[serde(with = "humantime_serde")]
    pub apply_timeout: Duration,
}

impl Default for LifecycleConfig {
    fn default() -> Self {
        Self {
            audit_interval: Duration::from_secs(60),
            apply_timeout: Duration::from_secs(10),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AccessConfig {
    /// Members may use the control socket.
    pub socket_group: String,
    /// Members may also administer the daemon.
    pub admin_group: String,
}

impl Default for AccessConfig {
    fn default() -> Self {
        Self {
            socket_group: "dns-manager".into(),
            admin_group: "wheel".into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PortsConfig {
    /// The first and the last port that the daemon may reserve for an app.
    pub range: [u16; 2],
    /// Ports that are never handed out.
    pub reserved: Vec<u16>,
}

impl Default for PortsConfig {
    fn default() -> Self {
        Self {
            range: [3000, 3999],
            reserved: vec![3000, 3001, 3306],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZoneConfig {
    pub name: Hostname,
    #[serde(default)]
    pub tls: TlsMode,
}

/// The default file spells an unset option as `""`, because TOML has no null.
fn empty_as_none<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: std::str::FromStr<Err: std::fmt::Display>,
{
    let text = String::deserialize(deserializer)?;
    if text.is_empty() {
        Ok(None)
    } else {
        text.parse().map(Some).map_err(de::Error::custom)
    }
}
