//! Durable storage of the Desired State.

mod lock;
mod migrate;
mod model;
mod store;

pub use lock::InstanceLock;
pub use model::{PortAllocation, State, ZoneRecord};
pub use store::{Loaded, Origin, Recovery, RejectedFile, StateError, StateStore};
