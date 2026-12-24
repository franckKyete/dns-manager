//! The identity of the machine running the daemon.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::ids::NodeId;
use crate::time::Timestamp;

/// This machine as recorded in the Desired State.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Node {
    pub id: NodeId,
    pub name: String,
    /// `None` until an address has been selected for the first time.
    pub advertised_address: Option<IpAddr>,
    pub status: NodeState,
    pub last_seen: Timestamp,
    /// Fields this version does not know, kept for the version that wrote them.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Node {
    /// A node with a new identity.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            id: NodeId::generate(),
            name: name.into(),
            advertised_address: None,
            status: NodeState::Starting,
            last_seen: Timestamp::now(),
            extra: Map::new(),
        }
    }
}

/// Last recorded condition of a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NodeState {
    Starting,
    Ready,
    Degraded,
}
