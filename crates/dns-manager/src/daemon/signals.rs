//! Signal handling.

use dns_manager_core::error::{DaemonError, Result};
use tokio::signal::unix::{Signal, SignalKind, signal};

/// The signals that the daemon acts on. From their installation on they no longer end the process.
pub struct Signals {
    terminate: Signal,
    interrupt: Signal,
    hangup: Signal,
}

impl Signals {
    pub fn install() -> Result<Self> {
        let install =
            |kind| signal(kind).map_err(|error| DaemonError::io("cannot handle a signal", &error));
        Ok(Self {
            terminate: install(SignalKind::terminate())?,
            interrupt: install(SignalKind::interrupt())?,
            hangup: install(SignalKind::hangup())?,
        })
    }

    /// Waits for the next signal. Cancel safe.
    pub async fn next(&mut self) -> Received {
        tokio::select! {
            _ = self.terminate.recv() => Received::Stop,
            _ = self.interrupt.recv() => Received::Stop,
            _ = self.hangup.recv() => Received::Reload,
        }
    }
}

pub enum Received {
    Stop,
    Reload,
}
