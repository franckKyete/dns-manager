//! The dnsmasq drop-in: rendering, validation, application, and verification.

pub mod apply;
pub mod render;
pub mod validate;
pub mod verify;

pub use crate::managed_file::DropInFiles;
