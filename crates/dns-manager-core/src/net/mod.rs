//! Network facts and selection of the Advertised Address.
//!
//! [`NetworkSnapshot::capture`] reads the facts from the kernel; [`select`] turns them into an
//! address without any I/O, so the policy can be tested on plain data.

mod classify;
pub mod listening;
mod selector;
mod snapshot;

pub use classify::{LinkClass, candidates, classify};
pub use selector::{Selection, SelectionReason, select};
pub use snapshot::{AddressInfo, DefaultRoute, LinkInfo, NetworkSnapshot};
