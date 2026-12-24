//! Conditions that tie the lifetime of a Route to something else.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::time::Timestamp;

/// One stored condition. Whether it holds is a runtime fact and is not stored.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Binding {
    Lease(LeaseBinding),
    Pid(PidBinding),
    Path(PathBinding),
}

/// Holds while the caller keeps renewing it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LeaseBinding {
    /// Unique within the Route.
    pub id: String,
    pub ttl_seconds: u64,
    pub created_at: Timestamp,
    /// Fields this version does not know, kept for the version that wrote them.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Holds while one particular process runs. The start time and boot id tell it apart from a later
/// process with the same PID.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PidBinding {
    /// Unique within the Route.
    pub id: String,
    pub pid: u32,
    pub start_time_ticks: u64,
    pub boot_id: Uuid,
    pub created_at: Timestamp,
    /// Fields this version does not know, kept for the version that wrote them.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Holds while a filesystem path exists.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PathBinding {
    /// Unique within the Route.
    pub id: String,
    /// Absolute and normalized.
    pub path: PathBuf,
    pub created_at: Timestamp,
    /// Fields this version does not know, kept for the version that wrote them.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
