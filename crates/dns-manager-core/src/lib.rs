//! Rules, state, and reconciliation for dns-manager. No terminal output and no argument parsing.

pub mod accounts;
pub mod bootstrap;
pub mod config;
pub mod diagnostics;
pub mod dns;
pub mod domain;
pub mod error;
pub mod events;
pub mod ids;
pub mod managed_file;
pub mod net;
pub mod paths;
pub mod proxy;
pub mod reconcile;
pub mod registry;
pub mod service;
pub mod state;
pub mod time;
