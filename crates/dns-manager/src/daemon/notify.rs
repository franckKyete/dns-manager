//! Readiness notifications to systemd. They do nothing if it did not start the daemon.

use std::io;
use std::sync::{Mutex, PoisonError};

use dns_manager_core::diagnostics::status::{DaemonState, StatusSnapshot};
use sd_notify::NotifyState;

/// Global, as the notification socket is. Held while sending, so that the order is certain.
static STOPPING: Mutex<bool> = Mutex::new(false);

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

/// The last notification: whatever comes after it is dropped, such as the end of a reload.
pub fn stopping() {
    let mut stopping = STOPPING.lock().unwrap_or_else(PoisonError::into_inner);
    deliver(&[NotifyState::Stopping, NotifyState::Status("stopping")]);
    *stopping = true;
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
    let stopping = STOPPING.lock().unwrap_or_else(PoisonError::into_inner);
    if !*stopping {
        deliver(states);
    }
}

fn deliver(states: &[NotifyState<'_>]) {
    if let Err(error) = sd_notify::notify(states) {
        failed(&error);
    }
}

fn failed(error: &io::Error) {
    tracing::warn!(%error, "cannot notify systemd");
}
