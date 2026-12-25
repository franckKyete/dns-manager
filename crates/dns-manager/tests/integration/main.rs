//! The real `dns-manager`, a real dnsmasq, and a real Caddy, on a small LAN made of network namespaces.
//!
//! See `README.md` in this directory for how to run it and for what it does not cover.

#![allow(
    clippy::print_stdout,
    reason = "the test harness shows it for failed tests"
)]

mod apply;
mod bootstrap;
mod caddy;
mod control;
mod doctor;
mod host;
mod lan;
mod sandbox;
mod state;
mod systemd;
mod teardown;
mod upgrade;
mod web;
