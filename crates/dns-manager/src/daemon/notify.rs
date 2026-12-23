//! Readiness notifications to systemd. They do nothing if it did not start the daemon.

use std::io;

use dns_manager_core::diagnostics::status::{DaemonState, StatusSnapshot};
use sd_notify::NotifyState;

/// The daemon answers on its socket, or a reload is over.
pub fn ready() {
    send(&[NotifyState::Ready]);
}

/// A reload begins. [`ready`] has to follow, or systemd takes the daemon for hung.
pub fn reloading() {
    // The time is only required of units of the type `notify-reload`.
    match NotifyState::monotonic_usec_now() {
        Ok(now) => send(&[NotifyState::Reloading, now]),
        Err(error) => failed(&error),
    }
}

pub fn stopping() {
    send(&[NotifyState::Stopping, NotifyState::Status("stopping")]);
}

/// Shows the condition of the daemon in `systemctl status`.
pub fn status(snapshot: &StatusSnapshot) {
    let line = match (snapshot.daemon.state, snapshot.node.advertised_address) {
        (DaemonState::Ready, Some(address)) => format!("ready, advertising {address}"),
        (DaemonState::Ready, None) => "ready".to_owned(),
        (DaemonState::Degraded, _) => "degraded, see `dns-manager status`".to_owned(),
        (DaemonState::Reconciling | DaemonState::Unknown, _) => "reconciling".to_owned(),
    };
    send(&[NotifyState::Status(&line)]);
}

fn send(states: &[NotifyState<'_>]) {
    if let Err(error) = sd_notify::notify(states) {
        failed(&error);
    }
}

fn failed(error: &io::Error) {
    tracing::warn!(%error, "cannot notify systemd");
}
