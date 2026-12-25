//! Which Upstreams a Route may have (ADR-0012). The rules hold at registration, and again when
//! the Route is rendered, because the state file could have been edited by hand.

use std::net::IpAddr;

use crate::domain::hostname::Hostname;
use crate::domain::upstream::{HostHeader, Upstream, UpstreamHost};
use crate::error::{DaemonError, ErrorCode, Result};

/// The ports on which Caddy itself answers.
const CADDY_PORTS: [u16; 2] = [80, 443];

/// What an Upstream host is, going by its text alone. Names are never looked up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reach {
    /// `localhost` or a loopback address.
    Loopback,
    Private,
    /// Any other name or address.
    Remote,
    /// The unspecified address, or a multicast one.
    NoHost,
}

/// What of a Route decides whether a request could come back to it.
#[derive(Debug, Clone, Copy)]
pub struct Site<'a> {
    pub hostname: &'a Hostname,
    pub wildcard: bool,
    pub host_header: Option<&'a str>,
}

impl Site<'_> {
    /// Whether Caddy would take a request with this `Host` header for the Route.
    fn serves(&self, header: &HostHeader) -> bool {
        let name = header.host().to_ascii_lowercase();
        let below = name.strip_suffix(self.hostname.as_str());
        below.is_some_and(|below| below.is_empty() || self.wildcard && below.ends_with('.'))
    }
}

/// Fails unless the Route of `site` may send to `upstream`.
///
/// Texts that are no host or header at all are `invalid-request`, everything that only is not
/// allowed is `upstream-forbidden`. `allow_remote` is the grant of an admin that the Route holds,
/// and `advertised_address` the one of this host.
pub fn check(
    upstream: &Upstream,
    site: &Site<'_>,
    allow_remote: bool,
    advertised_address: Option<IpAddr>,
) -> Result<()> {
    let host: UpstreamHost = upstream
        .host
        .parse()
        .map_err(|reason| invalid(format!("the Upstream host {reason}")))?;
    let header = site
        .host_header
        .map(str::parse::<HostHeader>)
        .transpose()
        .map_err(|reason| invalid(format!("the Host header {reason}")))?;
    if upstream.port == 0 {
        return Err(invalid("the Upstream port must not be 0"));
    }

    let reach = reach(&host);
    if reach == Reach::NoHost {
        return Err(forbidden(
            "the unspecified and multicast addresses are no Upstream",
        ));
    }
    let this_host = is_this_host(&host, advertised_address);
    let comes_back = header.as_ref().is_none_or(|header| site.serves(header));
    if this_host && CADDY_PORTS.contains(&upstream.port) && comes_back {
        let message = format!(
            "port {} on this host is Caddy itself, so the request would come straight back",
            upstream.port
        );
        return Err(forbidden(message)
            .with_hint("use the port of your app, or set `--host-header` to another site"));
    }
    if reach == Reach::Remote && !allow_remote {
        return Err(
            forbidden("only loopback and private addresses are allowed as Upstream").with_hint(
                "an administrator can register the Route with `--allow-remote`, for example \
                 with sudo",
            ),
        );
    }
    Ok(())
}

/// Whether an Upstream is on this host, so that its port is one of the ports here.
pub(super) fn on_this_host(upstream: &Upstream, advertised_address: Option<IpAddr>) -> bool {
    let host = upstream.host.parse::<UpstreamHost>();
    host.is_ok_and(|host| is_this_host(&host, advertised_address))
}

fn is_this_host(host: &UpstreamHost, advertised_address: Option<IpAddr>) -> bool {
    let own = advertised_address.map(|own| own.to_canonical());
    reach(host) == Reach::Loopback || host.address().is_some_and(|a| Some(a) == own)
}

fn invalid(message: impl Into<String>) -> DaemonError {
    DaemonError::new(ErrorCode::InvalidRequest, message)
}

fn forbidden(message: impl Into<String>) -> DaemonError {
    DaemonError::new(ErrorCode::UpstreamForbidden, message)
}

fn reach(host: &UpstreamHost) -> Reach {
    // `address` gives an IPv4-mapped IPv6 address as the IPv4 one it reaches.
    let Some(address) = host.address() else {
        return Reach::Remote;
    };
    if address.is_unspecified() || address.is_multicast() {
        return Reach::NoHost;
    }
    if address.is_loopback() {
        return Reach::Loopback;
    }
    let private = match address {
        IpAddr::V4(address) => address.is_private(),
        IpAddr::V6(address) => address.is_unique_local(),
    };
    if private {
        Reach::Private
    } else {
        Reach::Remote
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Map;

    use super::*;
    use crate::domain::upstream::Scheme;

    const OWN: &str = "192.168.1.20";

    fn checked_as(site: &Site<'_>, upstream: &Upstream, allow_remote: bool) -> Result<()> {
        let own = Some(OWN.parse().unwrap());
        check(upstream, site, allow_remote, own)
    }

    fn checked(host: &str, port: u16, host_header: Option<&str>, allow_remote: bool) -> bool {
        let upstream = Upstream {
            scheme: Scheme::Http,
            host: host.into(),
            port,
            extra: Map::new(),
        };
        let hostname = "api.a.test".parse().unwrap();
        let site = Site {
            hostname: &hostname,
            wildcard: false,
            host_header,
        };
        match checked_as(&site, &upstream, allow_remote) {
            Ok(()) => true,
            Err(error) => {
                assert_eq!(error.code, ErrorCode::UpstreamForbidden, "{host}:{port}");
                false
            }
        }
    }

    /// The rows of the table in the implementation plan, §6.3: for a Route without and with the
    /// grant of an admin.
    #[test]
    fn every_row_of_the_table_holds() {
        let rows: [(&[&str], bool, bool); 4] = [
            (
                &[
                    "localhost",
                    "LocalHost",
                    "127.0.0.1",
                    "127.255.255.254",
                    "::1",
                    "[::1]",
                    "::ffff:127.0.0.1",
                ],
                true,
                true,
            ),
            (
                &[
                    "10.0.0.1",
                    "10.255.255.255",
                    "172.16.0.1",
                    "172.31.255.255",
                    "192.168.1.9",
                    "fc00::1",
                    "fdff::1",
                ],
                true,
                true,
            ),
            (
                &[
                    "8.8.8.8",
                    "172.32.0.1",
                    "100.64.0.1",
                    "169.254.1.1",
                    "2001:db8::1",
                    "fe80::1",
                    "example.com",
                    "db",
                    "api.localhost",
                    "localhost.example.com",
                ],
                false,
                true,
            ),
            (
                &["0.0.0.0", "::", "224.0.0.1", "ff02::1", "::ffff:0.0.0.0"],
                false,
                false,
            ),
        ];
        for (hosts, normal, granted) in rows {
            for host in hosts {
                assert_eq!(checked(host, 3000, None, false), normal, "{host}");
                assert_eq!(checked(host, 3000, None, true), granted, "{host}");
            }
        }
    }

    #[test]
    fn a_host_header_that_names_the_route_is_still_a_loop() {
        let hostname = "api.a.test".parse().unwrap();
        for (header, wildcard, allowed) in [
            ("api.a.test", false, false),
            ("API.a.test:443", false, false),
            ("x.api.a.test", false, true),
            ("x.api.a.test", true, false),
            ("xapi.a.test", true, true),
            ("a.test", true, true),
        ] {
            let upstream = Upstream {
                scheme: Scheme::Http,
                host: "localhost".into(),
                port: 80,
                extra: Map::new(),
            };
            let site = Site {
                hostname: &hostname,
                wildcard,
                host_header: Some(header),
            };
            let result = checked_as(&site, &upstream, false);
            assert_eq!(result.is_ok(), allowed, "{header} {wildcard}");
            // Another port is the app's own, whatever the header says.
            let elsewhere = Upstream {
                port: 8080,
                ..upstream
            };
            assert_eq!(checked_as(&site, &elsewhere, false), Ok(()), "{header}");
        }
    }

    #[test]
    fn texts_that_are_no_host_or_port_are_invalid() {
        for (host, port, host_header) in [
            ("", 3000, None),
            ("127.1", 3000, None),
            ("a b", 3000, None),
            ("localhost", 0, None),
            ("localhost", 3000, Some("a\nb")),
        ] {
            let upstream = Upstream {
                scheme: Scheme::Http,
                host: host.into(),
                port,
                extra: Map::new(),
            };
            let hostname = "api.a.test".parse().unwrap();
            let site = Site {
                hostname: &hostname,
                wildcard: false,
                host_header,
            };
            let error = check(&upstream, &site, true, None).unwrap_err();
            assert_eq!(error.code, ErrorCode::InvalidRequest, "{host:?}:{port}");
        }
    }

    #[test]
    fn port_80_and_443_of_this_host_need_a_host_header() {
        for host in ["localhost", "127.0.0.2", "::1", OWN] {
            for port in [80, 443] {
                assert!(!checked(host, port, None, false), "{host}:{port}");
                assert!(!checked(host, port, None, true), "{host}:{port}");
                assert!(
                    checked(host, port, Some("other.test"), false),
                    "{host}:{port}"
                );
            }
            assert!(checked(host, 8080, None, false), "{host}");
        }
        assert!(checked("192.168.1.21", 443, None, false));
        assert!(checked("example.com", 443, None, true));
    }
}
