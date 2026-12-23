//! Managed Zones.

use serde::{Deserialize, Serialize};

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
