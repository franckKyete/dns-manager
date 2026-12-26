//! The unit controller interface.

use std::fmt;

use async_trait::async_trait;
use futures::stream::BoxStream;
use serde::{Deserialize, Serialize};

use crate::error::{DaemonError, ErrorCode, Result};
use crate::service::units;

/// Queries and controls systemd units.
///
/// The actions return once systemd has finished the job, not when it has queued it. Success means
/// that the job succeeded, not that the service does its work: verify that separately.
#[async_trait]
pub trait UnitController: Send + Sync {
    /// A unit that is not installed is a state, not an error.
    async fn unit_state(&self, unit: &str) -> Result<UnitState>;
    async fn reload(&self, unit: &str) -> Result<()>;
    /// Also starts a stopped unit.
    async fn restart(&self, unit: &str) -> Result<()>;
    /// Also starts a stopped unit.
    async fn reload_or_restart(&self, unit: &str) -> Result<()>;

    /// Changes of the managed units from now on; read the current state separately. The stream ends when the connection to systemd is
    /// lost; call this again to resume.
    async fn watch(&self) -> Result<BoxStream<'static, UnitStateChange>>;

    /// Needs root: the polkit rule does not grant it to the daemon, which restarts instead.
    async fn start(&self, unit: &str) -> Result<()>;
    /// Needs root.
    async fn stop(&self, unit: &str) -> Result<()>;
    /// Makes the unit start at boot, without starting it now. Needs root.
    async fn enable(&self, unit: &str) -> Result<()>;
    /// Reverses [`enable`](Self::enable), without stopping the unit. Needs root.
    async fn disable(&self, unit: &str) -> Result<()>;
}

/// What systemd reports about a unit, in its own words.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitState {
    /// `loaded`, `not-found`, `masked`, `bad-setting`, or `error`.
    pub load: String,
    /// `active`, `inactive`, `failed`, `activating`, `deactivating`, `reloading`, and so on.
    pub active: String,
    /// Whether the unit starts at boot.
    pub enabled: bool,
}

impl UnitState {
    pub fn is_installed(&self) -> bool {
        self.load != "not-found"
    }

    /// Whether the service is up, which it also is while it reloads.
    pub fn is_active(&self) -> bool {
        matches!(self.active.as_str(), "active" | "reloading" | "refreshing")
    }
}

/// A managed unit entered another active state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitStateChange {
    pub unit: String,
    /// The new state, as in [`UnitState::active`].
    pub active: String,
}

/// An operation that changes a unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnitAction {
    Start,
    Reload,
    Restart,
    ReloadOrRestart,
    Stop,
    Enable,
    Disable,
}

impl UnitAction {
    /// The error of a job that systemd ended with a result other than `done`.
    pub(super) fn job_error(self, unit: &str, result: &str) -> DaemonError {
        let reason = match result {
            "canceled" => "another job replaced or canceled it".to_owned(),
            "timeout" => "the unit exceeded its own time limit".to_owned(),
            "failed" => "the unit failed".to_owned(),
            "dependency" => "a unit it depends on failed".to_owned(),
            "invalid" | "skipped" => {
                "it does not apply to the unit in its current state".to_owned()
            }
            other => format!("systemd reported `{other}`"),
        };
        let mut hint = format!("see `systemctl status {unit}` and `journalctl -u {unit}`");
        if result == "failed" && unit == units::CADDY {
            hint.push_str(
                "; Arch's caddy.service refuses to start more than 10 times in 4 hours, until \
                 `sudo systemctl reset-failed caddy`",
            );
        } else if result == "failed" {
            hint.push_str(
                "; by default systemd also refuses a unit that starts more than 5 times in 10 \
                 seconds, so wait before you retry",
            );
        }
        DaemonError::new(
            ErrorCode::ApplyFailed,
            format!("cannot {self} {unit}: {reason}"),
        )
        .with_hint(hint)
    }
}

impl fmt::Display for UnitAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Start => "start",
            Self::Reload => "reload",
            Self::Restart => "restart",
            Self::ReloadOrRestart => "reload or restart",
            Self::Stop => "stop",
            Self::Enable => "enable",
            Self::Disable => "disable",
        })
    }
}

/// The error of an operation that did not finish in time. `setting` is the key that sets the limit,
/// if there is one.
pub(super) fn timeout_error(operation: &str, unit: &str, setting: Option<&str>) -> DaemonError {
    let raise = setting.map_or(String::new(), |key| format!(", or raise `{key}`"));
    DaemonError::new(
        ErrorCode::Timeout,
        format!("cannot {operation} {unit}: no result from systemd in time"),
    )
    .with_hint(format!(
        "it may still finish: see `systemctl status {unit}`{raise}"
    ))
}
