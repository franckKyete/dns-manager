//! The contract between the control server and the CLI: paths, envelope, and payloads (ADR-0005).

use std::time::Duration;

use dns_manager_core::domain::hostname::Hostname;
use dns_manager_core::domain::route::Route;
use dns_manager_core::domain::upstream::Scheme;
use dns_manager_core::domain::zone::{TlsMode, ZoneSource};
use dns_manager_core::error::{DaemonError, ErrorCode, Result};
use dns_manager_core::reconcile::RouteState;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const STATUS: &str = "/v1/status";
pub const DOCTOR: &str = "/v1/doctor";
pub const RELOAD: &str = "/v1/reload";
pub const VERSION: &str = "/v1/version";
/// The collection of Routes. One Route is at [`route`].
pub const ROUTES: &str = "/v1/routes";
/// The collection of Zones. One Zone is at [`zone`].
pub const ZONES: &str = "/v1/zones";
/// The port reservations. One of them is at [`port`].
pub const PORTS: &str = "/v1/ports";

/// How long a change waits to be applied, unless the request says otherwise.
pub const DEFAULT_WAIT: Duration = Duration::from_secs(10);
/// The longest a request can ask to wait, because the server closes a connection after 60 s.
pub const MAX_WAIT: Duration = Duration::from_secs(50);

/// What this daemon can do, for clients that have to work with several versions of it.
pub const CAPABILITIES: &[&str] = &[
    "doctor", "ports", "reload", "routes", "status", "version", "zones",
];

/// The payload of [`VERSION`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionReport {
    pub version: String,
    #[serde(default)]
    pub capabilities: Vec<String>,
}

/// The payload of [`RELOAD`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReloadReport {
    /// The revision of the Desired State after the reload.
    pub revision: u64,
    /// Whether the file differs from the configuration that was in use.
    pub changed: bool,
    /// Keys whose new value is only used after a restart of the daemon.
    #[serde(default)]
    pub restart_required: Vec<String>,
}

/// The path of one Route.
pub fn route(hostname: &str) -> String {
    format!("{ROUTES}/{}", encode(hostname))
}

/// The path of one Zone.
pub fn zone(name: &str) -> String {
    format!("{ZONES}/{}", encode(name))
}

/// The body of a `PUT` of a Zone. Fields that are not known are ignored (FR-80).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneRequest {
    /// `internal` if absent, as in `config.toml`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsMode>,
}

/// One managed Zone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneEntry {
    pub name: Hostname,
    pub tls: TlsMode,
    pub source: ZoneSource,
}

/// The payload of a `GET` of [`ZONES`], sorted by name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneList {
    pub zones: Vec<ZoneEntry>,
}

/// The payload of a `PUT` of a Zone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneReport {
    #[serde(flatten)]
    pub zone: ZoneEntry,
    /// Whether the request changed anything.
    pub changed: bool,
    /// The revision of the Desired State after the request.
    pub revision: u64,
    /// Whether DNS and the proxy have applied the change.
    pub applied: bool,
}

/// The payload of a `DELETE` of a Zone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneRemovalReport {
    pub name: Hostname,
    /// `false` if it was no Zone.
    pub removed: bool,
    /// The revision of the Desired State after the request.
    pub revision: u64,
    /// Whether DNS and the proxy have applied the change.
    pub applied: bool,
}

/// The path of one port reservation.
pub fn port(port: u16) -> String {
    format!("{PORTS}/{port}")
}

/// Escapes everything that could change the meaning of a URL.
pub fn encode(text: &str) -> String {
    let mut encoded = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

/// The query of a request that changes something which then has to be applied: whether to wait
/// for that, and how long.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct WaitParams {
    /// `false` answers as soon as the change is saved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait: Option<bool>,
    /// [`DEFAULT_WAIT`] if absent, and at most [`MAX_WAIT`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

impl WaitParams {
    /// How long to wait, or `None` not to.
    pub fn limit(self) -> Result<Option<Duration>> {
        let limit = self.timeout_ms.map_or(DEFAULT_WAIT, Duration::from_millis);
        if limit > MAX_WAIT {
            let message = format!("a request can wait for at most {} s", MAX_WAIT.as_secs());
            return Err(DaemonError::new(ErrorCode::InvalidRequest, message));
        }
        Ok(self.wait.unwrap_or(true).then_some(limit))
    }

    /// `path` with these parameters.
    pub fn append_to(self, path: &str) -> String {
        match (self.wait, self.timeout_ms) {
            (Some(false), _) => format!("{path}?wait=false"),
            (_, Some(timeout)) => format!("{path}?timeout_ms={timeout}"),
            _ => path.to_owned(),
        }
    }
}

/// The body of a `PUT` of a Route. Fields that are not known are ignored (FR-80), but those of
/// Bindings and pinning are known, to be refused.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RegisterRequest {
    pub upstream: Option<UpstreamRequest>,
    /// Instead of `upstream`: reserve a port, and send to it on this host.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub allocate_port: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub wildcard: bool,
    pub insecure_upstream_tls: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_header: Option<String>,
    pub allow_remote_upstream: bool,
    #[serde(rename = "override")]
    pub override_owner: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bindings: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pinned: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamRequest {
    pub scheme: Scheme,
    /// Without the brackets that an IPv6 address has in a URL.
    pub host: String,
    pub port: u16,
}

/// A Route as `PUT` and `GET` answer it: what is stored (ADR-0008), and what follows from it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RouteReport {
    pub hostname: Hostname,
    /// `None` if the Zone of the Route is no longer managed.
    pub zone: Option<Hostname>,
    #[serde(flatten)]
    pub route: Route,
    pub state: RouteState,
    /// Caddy serves the stored version.
    pub applied: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<DaemonError>,
}

/// The payload of a `GET` of [`ROUTES`], sorted by hostname.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RouteList {
    pub routes: Vec<RouteReport>,
}

/// The query of a `GET` of [`ROUTES`]. A Route has to match all that is given.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ListParams {
    #[serde(default)]
    pub zone: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    /// A uid or a label.
    #[serde(default)]
    pub owner: Option<String>,
}

/// The payload of a `DELETE` of a Route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnregisterReport {
    pub hostname: Hostname,
    /// Of the Desired State after the request.
    pub revision: u64,
    /// `false` if the name was not registered.
    pub removed: bool,
    /// Caddy no longer serves the name.
    pub applied: bool,
}

/// The body of a `POST` to [`PORTS`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PortRequest {
    /// The name the port is for. It gets the same port again.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// The payload of a `POST` to [`PORTS`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortReport {
    /// Reserved. Nothing listens on it until the app of the caller does.
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<Hostname>,
    /// Of the Desired State after the request.
    pub revision: u64,
}

/// The payload of a `DELETE` of a port reservation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortReleaseReport {
    pub port: u16,
    /// Of the Desired State after the request.
    pub revision: u64,
    /// `false` if the port was not reserved.
    pub released: bool,
}

/// The envelope of a successful result.
pub fn success(data: &impl Serialize) -> Result<String> {
    #[derive(Serialize)]
    struct Success<'a, T> {
        ok: bool,
        data: &'a T,
    }
    serde_json::to_string(&Success { ok: true, data }).map_err(|error| {
        DaemonError::new(
            ErrorCode::Internal,
            format!("cannot serialize the result: {error}"),
        )
    })
}

/// The envelope of a failure.
pub fn failure(error: &DaemonError) -> String {
    #[derive(Serialize)]
    struct Failure<'a> {
        ok: bool,
        error: &'a DaemonError,
    }
    serde_json::to_string(&Failure { ok: false, error }).unwrap_or_else(|_| {
        r#"{"ok":false,"error":{"code":"internal","message":"cannot serialize the error"}}"#.into()
    })
}

/// Opens an envelope. The outer error means that `text` is not one, or holds other data.
pub fn parse<T: DeserializeOwned>(text: &str) -> serde_json::Result<Result<T>> {
    #[derive(Deserialize)]
    struct Kind {
        ok: bool,
    }
    #[derive(Deserialize)]
    struct Success<T> {
        data: T,
    }
    #[derive(Deserialize)]
    struct Failure {
        error: DaemonError,
    }
    let Kind { ok } = serde_json::from_str(text)?;
    Ok(if ok {
        Ok(serde_json::from_str::<Success<T>>(text)?.data)
    } else {
        Err(serde_json::from_str::<Failure>(text)?.error)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelopes_have_the_documented_shape_and_round_trip() {
        let report = VersionReport {
            version: "1".into(),
            capabilities: vec!["status".into()],
        };
        let text = success(&report).unwrap();
        assert_eq!(
            text,
            r#"{"ok":true,"data":{"version":"1","capabilities":["status"]}}"#
        );
        assert_eq!(parse(&text).unwrap(), Ok(report));

        let error = DaemonError::new(ErrorCode::Forbidden, "no").with_hint("ask");
        let text = failure(&error);
        assert_eq!(
            text,
            r#"{"ok":false,"error":{"code":"forbidden","message":"no","hint":"ask"}}"#
        );
        assert_eq!(parse::<VersionReport>(&text).unwrap(), Err(error));
    }

    #[test]
    fn fields_and_codes_of_a_newer_daemon_are_accepted() {
        let text = r#"{"ok":true,"data":{"version":"9","new":1},"meta":{}}"#;
        assert_eq!(parse::<VersionReport>(text).unwrap().unwrap().version, "9");
        let text = r#"{"ok":false,"error":{"code":"new-code","message":"m","new":{}}}"#;
        let error = parse::<VersionReport>(text).unwrap().unwrap_err();
        assert_eq!(error, DaemonError::new(ErrorCode::Unknown, "m"));
        assert!(parse::<VersionReport>("Not Found").is_err());
        assert!(parse::<VersionReport>(r#"{"ok":true}"#).is_err());
    }
}
