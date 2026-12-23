//! In-process events: what happened, for logs and for whoever subscribes.
//!
//! Events report facts after the event. They are not the inputs of the Reconciler.

pub mod bus;
pub mod types;

pub use bus::{Delivery, EventBus, EventStream};
pub use types::{Event, SubsystemId};
