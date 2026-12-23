//! Names of the units the daemon may control.
//!
//! `packaging/50-dns-manager.rules` authorizes reloading and restarting exactly these.

pub const DNSMASQ: &str = "dnsmasq.service";
pub const CADDY: &str = "caddy.service";

/// Every unit the daemon may reload or restart.
pub const MANAGED: [&str; 2] = [DNSMASQ, CADDY];
