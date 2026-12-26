//! The names the user's own sites take, read from the adapted baseline (ADR-0007).
//!
//! The user's site wins: a Route or a Zone's page on the same host and port is left out of the
//! Caddy file.

use std::collections::BTreeSet;

use serde_json::Value;

use crate::domain::hostname::Hostname;
use crate::domain::zone::TlsMode;
use crate::error::{DaemonError, ErrorCode};

/// The hosts the user's Caddyfile serves, each with the port it is served on.
///
/// Empty as long as nothing has read that Caddyfile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserSites {
    hosts: BTreeSet<(String, u16)>,
    /// Where Caddy serves a site of each TLS mode, which global options can move.
    http_port: u16,
    https_port: u16,
}

impl Default for UserSites {
    /// No sites, which is also what is known without a usable baseline.
    fn default() -> Self {
        Self {
            hosts: BTreeSet::new(),
            http_port: 80,
            https_port: 443,
        }
    }
}

impl UserSites {
    /// Reads the JSON that `caddy adapt` makes of the baseline. Only the site addresses count: a
    /// host matcher inside a site takes no name away from anyone.
    pub fn from_adapted(json: &[u8]) -> serde_json::Result<Self> {
        let config: Value = serde_json::from_slice(json)?;
        let http = &config["apps"]["http"];
        let port = |key: &str, usual: u16| {
            http[key]
                .as_u64()
                .and_then(|port| u16::try_from(port).ok())
                .unwrap_or(usual)
        };
        let defaults = Self::default();
        let mut sites = Self {
            http_port: port("http_port", defaults.http_port),
            https_port: port("https_port", defaults.https_port),
            ..defaults
        };
        for server in http["servers"].as_object().into_iter().flatten() {
            let ports: Vec<_> = list(&server.1["listen"])
                .filter_map(Value::as_str)
                .flat_map(listen_ports)
                .collect();
            let hosts = list(&server.1["routes"])
                .flat_map(|route| list(&route["match"]))
                .flat_map(|matcher| list(&matcher["host"]))
                .filter_map(Value::as_str);
            for host in hosts {
                let host = host.to_ascii_lowercase();
                sites
                    .hosts
                    .extend(ports.iter().map(|port| (host.clone(), *port)));
            }
        }
        Ok(sites)
    }

    /// Where Caddy serves HTTPS.
    pub(super) fn https_port(&self) -> u16 {
        self.https_port
    }

    /// Whether a site of the user has the address `name` in the given TLS mode.
    pub fn serves(&self, name: &str, tls: TlsMode) -> bool {
        let port = match tls {
            TlsMode::Internal => self.https_port,
            TlsMode::HttpOnly => self.http_port,
        };
        self.hosts.contains(&(name.to_owned(), port))
    }

    /// Whether a wildcard site of the user covers `name` with a certificate. Caddy then gets none
    /// for that name itself, so a site of the Caddy file has to ask for its own (`tls
    /// force_automate`). Without that, the name would depend on the user's certificate, which a
    /// public authority does not give for a name such as `*.myapp.test`.
    pub fn covers_certificate(&self, name: &str) -> bool {
        let Some((_, parent)) = name.split_once('.') else {
            return false;
        };
        let wildcard = format!("*.{parent}");
        // On every port but that of plain HTTP, a site has a certificate.
        self.hosts
            .iter()
            .any(|(host, port)| *host == wildcard && *port != self.http_port)
    }

    /// The `site-conflict` of a Route, if one of its addresses is taken. A user's `*.<zone>` site
    /// is no conflict for an exact Route below it.
    pub fn conflict(
        &self,
        hostname: &Hostname,
        tls: TlsMode,
        wildcard: bool,
    ) -> Option<DaemonError> {
        let below = format!("*.{hostname}");
        let taken = [Some(hostname.as_str()), wildcard.then_some(below.as_str())]
            .into_iter()
            .flatten()
            .find(|name| self.serves(name, tls))?;
        Some(
            DaemonError::new(
                ErrorCode::SiteConflict,
                format!("your own Caddyfile already serves `{taken}`"),
            )
            .with_hint("remove the site from the Caddyfile, or register another name"),
        )
    }
}

/// Sites on the usual ports.
impl<H: AsRef<str>> FromIterator<(H, u16)> for UserSites {
    fn from_iter<I: IntoIterator<Item = (H, u16)>>(sites: I) -> Self {
        let lowercase = |(host, port): (H, u16)| (host.as_ref().to_ascii_lowercase(), port);
        Self {
            hosts: sites.into_iter().map(lowercase).collect(),
            ..Self::default()
        }
    }
}

fn list(value: &Value) -> impl Iterator<Item = &Value> {
    value.as_array().into_iter().flatten()
}

/// The ports of a listen address such as `:443`, `tcp/127.0.0.1:80`, or `:8000-8002`.
fn listen_ports(address: &str) -> impl Iterator<Item = u16> {
    let range = (!address.starts_with("unix"))
        .then(|| address.rsplit_once(':'))
        .flatten()
        .and_then(|(_, ports)| {
            let (first, last) = ports.split_once('-').unwrap_or((ports, ports));
            Some(first.parse().ok()?..=last.parse().ok()?)
        });
    range.into_iter().flatten()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// The shape of the output of `caddy adapt` 2.11.7.
    fn sample() -> Vec<u8> {
        json!({ "apps": { "http": {
            "http_port": 8080,
            "https_port": 8443,
            "servers": {
                "srv0": {
                    "listen": ["127.0.0.1:8080"],
                    "routes": [{ "match": [{ "host": ["A.test"] }], "terminal": true }]
                },
                "srv1": {
                    "listen": [":8443"],
                    "routes": [{ "match": [{ "host": ["*.c.test", "d.test"], "path": ["/x"] }] }]
                },
                "srv2": {
                    "listen": ["tcp/[::1]:9000-9001", "unix//run/x:1"],
                    "routes": [{ "match": [{ "host": ["b.test"] }] }]
                },
                "srv3": {
                    "listen": [":80"],
                    "routes": [{ "handle": [{ "handler": "subroute", "routes": [
                        { "match": [{ "host": ["inner.test"] }] }
                    ] }] }]
                }
            }
        }}})
        .to_string()
        .into_bytes()
    }

    #[test]
    fn hosts_are_read_with_the_ports_they_are_served_on() {
        let sites = UserSites::from_adapted(&sample()).unwrap();
        let taken = |name: &str, port: u16| (name.to_owned(), port);
        assert_eq!(
            sites.hosts,
            [
                taken("a.test", 8080),
                taken("*.c.test", 8443),
                taken("d.test", 8443),
                taken("b.test", 9000),
                taken("b.test", 9001),
            ]
            .into()
        );
        // The ports of the global options are the ones a Route would get.
        assert!(sites.serves("a.test", TlsMode::HttpOnly));
        assert!(!sites.serves("a.test", TlsMode::Internal));
        assert!(sites.serves("d.test", TlsMode::Internal));
        assert!(!sites.serves("b.test", TlsMode::Internal));
    }

    #[test]
    fn a_route_conflicts_on_any_of_its_addresses() {
        let sites = UserSites::from_adapted(&sample()).unwrap();
        let conflict = |name: &str, wildcard| {
            let name: Hostname = name.parse().unwrap();
            sites
                .conflict(&name, TlsMode::Internal, wildcard)
                .map(|error| error.code)
        };
        assert_eq!(conflict("d.test", false), Some(ErrorCode::SiteConflict));
        assert_eq!(conflict("c.test", false), None);
        assert_eq!(conflict("c.test", true), Some(ErrorCode::SiteConflict));
        assert_eq!(conflict("x.c.test", false), None);
    }

    #[test]
    fn a_wildcard_site_covers_one_label_with_its_certificate() {
        let sites: UserSites = [("*.a.test", 443), ("*.b.test", 80), ("*.c.test", 8443)]
            .into_iter()
            .collect();
        for (name, covered) in [
            ("x.a.test", true),
            ("x.c.test", true),
            ("a.test", false),
            ("y.x.a.test", false),
            ("x.b.test", false),
        ] {
            assert_eq!(sites.covers_certificate(name), covered, "{name}");
        }
    }

    #[test]
    fn an_empty_configuration_has_no_sites() {
        assert_eq!(
            UserSites::from_adapted(b"{}").unwrap(),
            UserSites::default()
        );
        assert!(UserSites::from_adapted(b"").is_err());
    }
}
