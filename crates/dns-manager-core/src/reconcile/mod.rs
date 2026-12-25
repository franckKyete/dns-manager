//! The Reconciler: converges the Applied State towards the Desired State.
//!
//! One task owns the Desired State, the running configuration, and the status. Everything that
//! can change them reaches it through one channel. Slow work runs in tasks that report back through
//! the same channel, so the owner never waits for a service.

mod address;
mod backoff;
mod lanes;
pub mod pipeline;
mod reconciler;
mod routes;
mod scheduler;

pub use address::{KernelNetwork, NetworkSource};
pub use reconciler::{Mutated, Reconciler, ReconcilerHandle, Setup, Zones};
pub use routes::{LastRun, RouteState, RouteStatus, Routes};
