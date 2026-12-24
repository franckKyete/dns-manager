//! Timestamp helpers.

use std::fmt;

use ::time::OffsetDateTime;
use ::time::format_description::well_known::Rfc3339;
use serde::{Deserialize, Serialize};

/// A moment in wall-clock time, written as RFC 3339.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Timestamp(#[serde(with = "::time::serde::rfc3339")] OffsetDateTime);

impl Timestamp {
    /// The current time in UTC, to the second.
    pub fn now() -> Self {
        let now = OffsetDateTime::now_utc();
        Self(now.replace_nanosecond(0).unwrap_or(now))
    }

    pub fn unix_seconds(self) -> i64 {
        self.0.unix_timestamp()
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0.format(&Rfc3339).map_err(|_| fmt::Error)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_are_rfc_3339() {
        let text = "2026-12-23T15:00:00Z";
        let timestamp: Timestamp = serde_json::from_value(text.into()).unwrap();
        assert_eq!(timestamp.unix_seconds(), 1_798_038_000);
        assert_eq!(timestamp.to_string(), text);
        assert_eq!(serde_json::to_value(timestamp).unwrap(), text);
    }

    #[test]
    fn now_has_no_fraction() {
        let now = Timestamp::now().to_string();
        assert!(now.ends_with('Z') && !now.contains('.'), "{now}");
    }
}
