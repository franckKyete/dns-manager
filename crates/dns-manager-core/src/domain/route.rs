//! Mapping from a hostname inside a managed Zone to an Upstream.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::domain::binding::Binding;
use crate::domain::upstream::Upstream;
use crate::ids::{NodeId, RouteId};
use crate::time::Timestamp;

/// The stored part of a Route. Its hostname is the key it is stored under; its Zone and health are
/// derived.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Route {
    pub id: RouteId,
    pub owner_node: NodeId,
    pub owner: Owner,
    pub upstream: Upstream,
    pub options: RouteOptions,
    /// A pinned Route stays even if its Bindings lapse.
    pub pinned: bool,
    /// The order has no meaning: any one lapse removes an unpinned Route.
    pub bindings: Vec<Binding>,
    pub revision: u64,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    /// Fields this version does not know, kept for the version that wrote them.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// The caller identity that registered a Route.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Owner {
    pub uid: u32,
    pub label: String,
    /// Fields this version does not know, kept for the version that wrote them.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RouteOptions {
    /// Also serve every name below the hostname.
    pub wildcard: bool,
    /// Accept any certificate from an HTTPS Upstream.
    pub insecure_upstream_tls: bool,
    /// Replaces the `Host` header sent to the Upstream.
    pub host_header: Option<String>,
    /// Granted by an admin: the Upstream may be on another machine.
    pub allow_remote_upstream: bool,
    /// Fields this version does not know, kept for the version that wrote them.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
