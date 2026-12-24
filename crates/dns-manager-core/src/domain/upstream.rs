//! The destination of a Route: scheme, host, and port.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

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
