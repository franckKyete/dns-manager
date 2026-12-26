//! The destination of a Route: scheme, host, and port.
//!
//! [`Upstream`] is what the state file holds. [`UpstreamHost`] and [`HostHeader`] are what its
//! texts parse into, and holding one is proof that it can be written into generated configuration
//! without escaping.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::hostname::MAX_LABEL;

/// The longest name DNS can carry.
const MAX_NAME: usize = 253;
/// Those of 65535.
const MAX_PORT_DIGITS: usize = 5;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Upstream {
    pub scheme: Scheme,
    /// As given by the caller, never a resolved address. Loopback means loopback on the node that
    /// owns the Route.
    pub host: String,
    pub port: u16,
    /// Fields this version does not know, kept for the version that wrote them.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scheme {
    Http,
    Https,
}

impl Scheme {
    /// The scheme as it starts a URL, without the `://`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }
}

/// The host of an Upstream: `localhost`, an IP address, or another name.
///
/// Parsing takes an IPv6 address with or without brackets. Displaying gives the host as it stands
/// in a URL, with an IPv6 address in brackets, so it holds only letters, digits, and `.-_:[]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamHost {
    /// Kept as a name, because some development servers only listen on `::1` (ADR-0012).
    Localhost,
    Address(IpAddr),
    /// Any other name, which the daemon never looks up.
    Name(UpstreamName),
}

/// A lowercase name made of labels of `a-z`, `0-9`, `-`, and `_`, that is neither `localhost` nor
/// something a resolver would read as an address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamName(String);

impl UpstreamName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Why a text is not a valid [`UpstreamHost`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("must be `localhost`, an IP address without a zone index, or a DNS name")]
pub struct InvalidUpstreamHost;

impl FromStr for UpstreamHost {
    type Err = InvalidUpstreamHost;

    fn from_str(host: &str) -> Result<Self, Self::Err> {
        if let Some(bracketed) = host.strip_prefix('[') {
            let address = bracketed.strip_suffix(']').ok_or(InvalidUpstreamHost)?;
            let address: Ipv6Addr = address.parse().map_err(|_| InvalidUpstreamHost)?;
            return Ok(Self::Address(address.into()));
        }
        if let Ok(address) = host.parse() {
            return Ok(Self::Address(address));
        }
        let name = host.to_ascii_lowercase();
        if name == "localhost" {
            return Ok(Self::Localhost);
        }
        if name.len() > MAX_NAME || !name.split('.').all(is_label) || ends_in_a_number(&name) {
            return Err(InvalidUpstreamHost);
        }
        Ok(Self::Name(UpstreamName(name)))
    }
}

/// Underscores are not allowed in the names of hosts, but container names have them.
fn is_label(label: &str) -> bool {
    (1..=MAX_LABEL).contains(&label.len())
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// Whether the last label is a number. A resolver reads `127.1` or `0x7f000001` as an address,
/// which would slip past every rule about addresses.
fn ends_in_a_number(name: &str) -> bool {
    let last = name.rsplit('.').next().unwrap_or(name);
    match last.strip_prefix("0x") {
        Some(hex) => hex.bytes().all(|byte| byte.is_ascii_hexdigit()),
        None => last.bytes().all(|byte| byte.is_ascii_digit()),
    }
}

impl fmt::Display for UpstreamHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Localhost => f.write_str("localhost"),
            Self::Address(IpAddr::V4(address)) => address.fmt(f),
            Self::Address(IpAddr::V6(address)) => write!(f, "[{address}]"),
            Self::Name(name) => f.write_str(name.as_str()),
        }
    }
}

/// A value for the `Host` header sent to an Upstream: a host, with or without a port. An IPv6
/// address is in brackets.
///
/// Holding one is proof that it has only letters, digits, and `.-_:[]`. It is kept as given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostHeader(String);

impl HostHeader {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The header without its port.
    pub fn host(&self) -> &str {
        // The colons of an IPv6 address are inside its brackets.
        match self.0.rsplit_once(':') {
            Some((host, port)) if !port.contains(']') => host,
            _ => &self.0,
        }
    }
}

/// Why a text is not a valid [`HostHeader`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("must be a host name or address, with an optional port, and an IPv6 address in brackets")]
pub struct InvalidHostHeader;

impl FromStr for HostHeader {
    type Err = InvalidHostHeader;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        // The colons of an IPv6 address are inside its brackets.
        let (host, port) = match value.rsplit_once(':') {
            Some((host, port)) if !port.contains(']') => (host, Some(port)),
            _ => (value, None),
        };
        let port_is_valid = port.is_none_or(|port| {
            // Parsing alone would take any number of leading zeros, and the header would be as
            // long as a caller likes.
            port.len() <= MAX_PORT_DIGITS
                && port.bytes().all(|byte| byte.is_ascii_digit())
                && port.parse::<u16>().is_ok_and(|port| port != 0)
        });
        let bare_ipv6 = !host.starts_with('[') && host.contains(':');
        let host_is_valid = !bare_ipv6 && host.parse::<UpstreamHost>().is_ok();
        if !(port_is_valid && host_is_valid) {
            return Err(InvalidHostHeader);
        }
        Ok(Self(value.to_owned()))
    }
}

impl fmt::Display for HostHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl UpstreamHost {
    /// The address of the host, if it is one, or 127.0.0.1 for `localhost`. An IPv4-mapped IPv6
    /// address is given as the IPv4 address that a connection to it goes to. `None` for any other
    /// name.
    pub fn address(&self) -> Option<IpAddr> {
        match self {
            Self::Localhost => Some(Ipv4Addr::LOCALHOST.into()),
            Self::Address(address) => Some(address.to_canonical()),
            Self::Name(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn is_safe(text: &str) -> bool {
        !text.is_empty()
            && text
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b".-_:[]".contains(&byte))
    }

    #[test]
    fn hosts_are_told_apart_and_written_as_in_a_url() {
        for (text, written) in [
            ("localhost", "localhost"),
            ("LocalHost", "localhost"),
            ("127.0.0.1", "127.0.0.1"),
            ("::1", "[::1]"),
            ("[::1]", "[::1]"),
            ("FD00::2", "[fd00::2]"),
            ("NAS.lan", "nas.lan"),
            ("my_app", "my_app"),
            ("8.example", "8.example"),
        ] {
            let host: UpstreamHost = text.parse().unwrap();
            assert_eq!(host.to_string(), written, "{text:?}");
            assert_eq!(written.parse(), Ok(host), "{text:?}");
        }
        let address = |text: &str| text.parse::<UpstreamHost>().unwrap().address();
        assert_eq!(address("localhost"), Some(Ipv4Addr::LOCALHOST.into()));
        assert_eq!(address("::ffff:10.0.0.1"), "10.0.0.1".parse().ok());
        assert_eq!(address("nas.lan"), None);
    }

    #[test]
    fn hosts_that_are_no_name_and_no_address_are_refused() {
        let long_label = "a".repeat(64);
        let long_name = format!("{}a", "a.".repeat(127));
        for text in [
            "",
            " localhost",
            "localhost.",
            "a..b",
            "-a",
            "a-",
            "a b",
            "a{host}",
            "a\nrespond",
            "\"a\"",
            "é.test",
            "host:80",
            "[127.0.0.1]",
            "[::1",
            "fe80::1%eth0",
            // What a resolver would take for an address.
            "127.1",
            "2130706433",
            "999.999.999.999",
            "0x7f000001",
            "0x7f.0.0.0x1",
            &long_label,
            &long_name,
        ] {
            assert_eq!(
                text.parse::<UpstreamHost>(),
                Err(InvalidUpstreamHost),
                "{text:?}"
            );
        }
    }

    #[test]
    fn a_port_of_a_host_header_cannot_be_padded() {
        assert!("a.test:00080".parse::<HostHeader>().is_ok());
        for port in ["000080".to_owned(), format!("{}80", "0".repeat(60_000))] {
            let header = format!("a.test:{port}");
            assert_eq!(header.parse::<HostHeader>(), Err(InvalidHostHeader));
        }
    }

    #[test]
    fn a_host_header_is_a_host_with_an_optional_port() {
        for text in [
            "localhost",
            "App.Example.com",
            "app.test:8080",
            "10.0.0.1:65535",
            "[::1]",
            "[::1]:3000",
        ] {
            let header: HostHeader = text.parse().unwrap();
            assert_eq!(header.as_str(), text);
        }
        for text in [
            "",
            ":80",
            "a:",
            "a:0",
            "a:65536",
            "a:+80",
            "a:80:80",
            "::1",
            "fd00::2",
            "a b",
            "{host}",
            "a\nrespond",
            "a\"",
            "http://a",
        ] {
            assert_eq!(
                text.parse::<HostHeader>(),
                Err(InvalidHostHeader),
                "{text:?}"
            );
        }
    }

    proptest! {
        #[test]
        fn accepted_values_hold_only_safe_characters(
            text in "\\PC{0,80}|[a-zA-Z0-9.\\-_:\\[\\]%{}\"\n ]{0,40}"
        ) {
            if let Ok(host) = text.parse::<UpstreamHost>() {
                prop_assert!(is_safe(&host.to_string()), "{host}");
                prop_assert_eq!(host.to_string().parse::<UpstreamHost>(), Ok(host));
            }
            if let Ok(header) = text.parse::<HostHeader>() {
                prop_assert!(is_safe(header.as_str()), "{header}");
            }
        }
    }
}
