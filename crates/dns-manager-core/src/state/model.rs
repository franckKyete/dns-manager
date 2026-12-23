//! The `state.json` schema (ADR-0008).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::domain::hostname::Hostname;
use crate::domain::node::Node;
use crate::domain::route::{Owner, Route};
use crate::domain::zone::TlsMode;
use crate::ids::RouteId;
use crate::time::Timestamp;

/// Version of the schema described by the types in this module.
pub(super) const SCHEMA_VERSION: u64 = 1;

/// The stored part of the Desired State.
///
/// Every object keeps the fields it does not know in `extra`, so a rewrite by this version loses
/// nothing that a later version with the same schema version stored.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct State {
    schema_version: u64,
    /// Incremented by every accepted change.
    pub revision: u64,
    /// Set by the store when it saves.
    pub updated_at: Timestamp,
    pub node: Node,
    /// Only the Zones an admin added at runtime. Zones of `config.toml` are never copied here.
    pub zones: BTreeMap<Hostname, ZoneRecord>,
    pub routes: BTreeMap<Hostname, Route>,
    pub port_allocations: BTreeMap<u16, PortAllocation>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl State {
    /// An empty state for a machine without a stored identity.
    pub fn new(node_name: impl Into<String>) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            revision: 0,
            updated_at: Timestamp::now(),
            node: Node::new(node_name),
            zones: BTreeMap::new(),
            routes: BTreeMap::new(),
            port_allocations: BTreeMap::new(),
            extra: Map::new(),
        }
    }
}

/// A Zone added at runtime.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ZoneRecord {
    pub tls: TlsMode,
    pub settings: Map<String, Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// A port reserved for an Owner.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PortAllocation {
    pub owner: Owner,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<Hostname>,
    /// Set once a Route uses the port. Removing that Route releases the port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_id: Option<RouteId>,
    pub created_at: Timestamp,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
