//! The contract between the control server and the CLI: paths, envelope, and payloads (ADR-0005).

use dns_manager_core::error::{DaemonError, ErrorCode, Result};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

pub const STATUS: &str = "/v1/status";
pub const DOCTOR: &str = "/v1/doctor";
pub const RELOAD: &str = "/v1/reload";
pub const VERSION: &str = "/v1/version";

/// What this daemon can do, for clients that have to work with several versions of it.
pub const CAPABILITIES: &[&str] = &["doctor", "reload", "status", "version"];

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
        let text = r#"{"ok":false,"error":{"code":"new-code","message":"m","details":{}}}"#;
        let error = parse::<VersionReport>(text).unwrap().unwrap_err();
        assert_eq!(error, DaemonError::new(ErrorCode::Unknown, "m"));
        assert!(parse::<VersionReport>("Not Found").is_err());
        assert!(parse::<VersionReport>(r#"{"ok":true}"#).is_err());
    }
}
