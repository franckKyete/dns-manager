//! Error taxonomy: stable error codes and their CLI exit categories.
//!
//! Codes and categories are a public contract (ADR-0005): they may be added to within v1, but
//! never renamed or moved to another category.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Result of a fallible daemon operation.
pub type Result<T> = std::result::Result<T, DaemonError>;

/// Machine-readable reason of a failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ErrorCode {
    /// A bug, or a condition the daemon has no better name for.
    Internal,
    /// `config.toml` is unreadable, malformed, or holds an invalid value.
    InvalidConfig,
    /// The request or the command line is malformed.
    InvalidRequest,
    /// The hostname is not made of valid labels.
    InvalidHostname,
    /// Another instance holds the lock.
    AlreadyRunning,
    /// The hostname belongs to another Owner.
    NameTaken,
    /// The hostname is a Reserved Host.
    NameReserved,
    /// The Upstream is outside the ranges a caller may use.
    UpstreamForbidden,
    /// The caller lacks the required role.
    Forbidden,
    /// The requested item does not exist.
    NotFound,
    /// The hostname is in no managed Zone.
    ZoneNotManaged,
    /// A configuration could not be rendered, validated, applied, or verified.
    ApplyFailed,
    /// An operation did not finish in time.
    Timeout,
    /// The user's own Caddyfile serves this name (ADR-0007).
    SiteConflict,
    /// Another Owner reserved the port.
    PortConflict,
    /// No port of the range is free.
    PortUnavailable,
    /// This version cannot do that yet.
    Unsupported,
    /// The daemon, or a service it depends on, cannot be reached.
    DaemonUnreachable,
    /// A code from a newer daemon. Never produced, only read.
    #[serde(other)]
    Unknown,
}

impl ErrorCode {
    /// The category a CLI command exits with when it fails with this code.
    pub const fn exit_category(self) -> ExitCategory {
        match self {
            Self::Internal | Self::Unknown => ExitCategory::Internal,
            Self::InvalidConfig
            | Self::InvalidRequest
            | Self::InvalidHostname
            | Self::Unsupported => ExitCategory::Usage,
            Self::AlreadyRunning
            | Self::NameTaken
            | Self::NameReserved
            | Self::UpstreamForbidden
            | Self::Forbidden
            | Self::SiteConflict
            | Self::PortConflict
            | Self::PortUnavailable => ExitCategory::Conflict,
            Self::NotFound | Self::ZoneNotManaged => ExitCategory::NotFound,
            Self::ApplyFailed => ExitCategory::Runtime,
            Self::Timeout | Self::DaemonUnreachable => ExitCategory::Unavailable,
        }
    }

    /// The code as it appears in JSON, for example `apply-failed`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Internal => "internal",
            Self::InvalidConfig => "invalid-config",
            Self::InvalidRequest => "invalid-request",
            Self::InvalidHostname => "invalid-hostname",
            Self::AlreadyRunning => "already-running",
            Self::NameTaken => "name-taken",
            Self::NameReserved => "name-reserved",
            Self::UpstreamForbidden => "upstream-forbidden",
            Self::Forbidden => "forbidden",
            Self::NotFound => "not-found",
            Self::ZoneNotManaged => "zone-not-managed",
            Self::ApplyFailed => "apply-failed",
            Self::Timeout => "timeout",
            Self::SiteConflict => "site-conflict",
            Self::PortConflict => "port-conflict",
            Self::PortUnavailable => "port-unavailable",
            Self::Unsupported => "unsupported",
            Self::DaemonUnreachable => "daemon-unreachable",
            Self::Unknown => "unknown",
        }
    }
}

impl std::fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Exit status of the CLI. The discriminant is the process exit code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ExitCategory {
    Success = 0,
    Internal = 1,
    /// Usage or validation error.
    Usage = 2,
    /// Conflict, or not permitted.
    Conflict = 3,
    NotFound = 4,
    /// Apply or runtime failure.
    Runtime = 5,
    /// Timeout, or the daemon is unavailable.
    Unavailable = 6,
}

impl ExitCategory {
    pub const fn code(self) -> u8 {
        self as u8
    }
}

/// An error as reported to callers: what failed, and what to do about it.
///
/// Serializes to the `error` object of the JSON envelope.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[error("{message}")]
pub struct DaemonError {
    pub code: ErrorCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    /// Facts about the failure for programs (ADR-0005). Boxed to keep the error small.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<Box<Map<String, Value>>>,
}

impl DaemonError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            hint: None,
            details: None,
        }
    }

    /// Adds the action that would fix the problem.
    #[must_use]
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    /// Adds facts that a program needs to act on the failure.
    #[must_use]
    pub fn with_details(mut self, details: Map<String, Value>) -> Self {
        self.details = Some(Box::new(details));
        self
    }

    /// An unexpected I/O failure, with the operation that hit it.
    pub fn io(operation: impl std::fmt::Display, source: &std::io::Error) -> Self {
        Self::new(ErrorCode::Internal, format!("{operation}: {source}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_map_to_their_exit_category() {
        let expected = [
            (ErrorCode::Internal, 1),
            (ErrorCode::InvalidConfig, 2),
            (ErrorCode::InvalidRequest, 2),
            (ErrorCode::InvalidHostname, 2),
            (ErrorCode::AlreadyRunning, 3),
            (ErrorCode::NameTaken, 3),
            (ErrorCode::NameReserved, 3),
            (ErrorCode::UpstreamForbidden, 3),
            (ErrorCode::Forbidden, 3),
            (ErrorCode::NotFound, 4),
            (ErrorCode::ZoneNotManaged, 4),
            (ErrorCode::ApplyFailed, 5),
            (ErrorCode::Timeout, 6),
            (ErrorCode::SiteConflict, 3),
            (ErrorCode::PortConflict, 3),
            (ErrorCode::PortUnavailable, 3),
            (ErrorCode::Unsupported, 2),
            (ErrorCode::DaemonUnreachable, 6),
            (ErrorCode::Unknown, 1),
        ];
        for (code, exit) in expected {
            assert_eq!(code.exit_category().code(), exit, "{code}");
            assert_eq!(serde_json::to_value(code).unwrap(), code.as_str());
        }
        assert_eq!(ExitCategory::Success.code(), 0);
    }

    #[test]
    fn a_code_from_a_newer_daemon_keeps_its_message() {
        let json = r#"{ "code": "quota-exceeded", "message": "too many routes" }"#;
        let error: DaemonError = serde_json::from_str(json).unwrap();
        assert_eq!(
            error,
            DaemonError::new(ErrorCode::Unknown, "too many routes")
        );
    }

    #[test]
    fn details_are_optional_and_round_trip() {
        let details = Map::from_iter([("stored".to_owned(), Value::Bool(true))]);
        let error = DaemonError::new(ErrorCode::Timeout, "too slow").with_details(details);
        let json = serde_json::to_value(&error).unwrap();
        assert_eq!(json["details"], serde_json::json!({ "stored": true }));
        assert_eq!(serde_json::from_value::<DaemonError>(json).unwrap(), error);
    }

    #[test]
    fn hint_is_omitted_when_absent() {
        let error = DaemonError::new(ErrorCode::Timeout, "too slow");
        assert_eq!(
            serde_json::to_value(&error).unwrap(),
            serde_json::json!({ "code": "timeout", "message": "too slow" })
        );
        let error = error.with_hint("try again");
        assert_eq!(serde_json::to_value(&error).unwrap()["hint"], "try again");
    }
}
