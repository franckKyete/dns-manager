//! An in-memory unit controller for tests, here and in dependent crates.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use futures::StreamExt;
use futures::channel::mpsc::{UnboundedSender, unbounded};
use futures::stream::BoxStream;

use super::systemd::TIMEOUT_SETTING;
use super::traits::{UnitAction, UnitController, UnitState, UnitStateChange, timeout_error};
use crate::error::{DaemonError, ErrorCode, Result};

/// Units that change state as systemd's would, record every action, and fail on request.
#[derive(Debug, Default)]
pub struct FakeUnits {
    inner: Mutex<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    units: BTreeMap<String, UnitState>,
    actions: Vec<(UnitAction, String)>,
    failures: Vec<(UnitAction, String, DaemonError)>,
    query_failures: Vec<(String, DaemonError)>,
    watchers: Vec<UnboundedSender<UnitStateChange>>,
}

impl FakeUnits {
    /// The given units are installed, inactive, and disabled. Others are not installed.
    pub fn installed(units: &[&str]) -> Self {
        let fake = Self::default();
        for unit in units {
            fake.set_state(unit, state("loaded", "inactive", false));
        }
        fake
    }

    /// Like [`installed`](Self::installed), but active and enabled.
    pub fn running(units: &[&str]) -> Self {
        let fake = Self::default();
        for unit in units {
            fake.set_state(unit, state("loaded", "active", true));
        }
        fake
    }

    /// Changes a unit from the outside, as an administrator or a crash would.
    pub fn set_state(&self, unit: &str, state: UnitState) {
        self.lock().set(unit, state);
    }

    /// Makes the next `action` on `unit` fail. Failures of the same action queue up.
    ///
    /// As with systemd, a start or restart that fails with `apply-failed` leaves the unit `failed`.
    /// Any other failure leaves it as it is.
    pub fn fail_next(&self, action: UnitAction, unit: &str, error: DaemonError) {
        self.lock().failures.push((action, unit.to_owned(), error));
    }

    /// Makes the next `unit_state` of `unit` fail.
    pub fn fail_next_query(&self, unit: &str, error: DaemonError) {
        self.lock().query_failures.push((unit.to_owned(), error));
    }

    /// Every action so far, in order, including the failed ones.
    pub fn actions(&self) -> Vec<(UnitAction, String)> {
        self.lock().actions.clone()
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn act(&self, action: UnitAction, unit: &str) -> Result<()> {
        let mut inner = self.lock();
        inner.actions.push((action, unit.to_owned()));
        if let Some(index) = inner
            .failures
            .iter()
            .position(|(a, u, _)| *a == action && u == unit)
        {
            let error = inner.failures.remove(index).2;
            let starts = matches!(
                action,
                UnitAction::Start | UnitAction::Restart | UnitAction::ReloadOrRestart
            );
            if starts
                && error.code == ErrorCode::ApplyFailed
                && let Some(mut state) = inner.units.get(unit).cloned()
            {
                "failed".clone_into(&mut state.active);
                inner.set(unit, state);
            }
            return Err(error);
        }
        let Some(mut state) = inner.units.get(unit).cloned() else {
            return Err(DaemonError::new(
                ErrorCode::ApplyFailed,
                format!("cannot {action} {unit}: Unit {unit} not found."),
            ));
        };
        match action {
            UnitAction::Reload if !state.is_active() => {
                return Err(action.job_error(unit, "invalid"));
            }
            UnitAction::Reload => {}
            UnitAction::Start | UnitAction::Restart | UnitAction::ReloadOrRestart => {
                "active".clone_into(&mut state.active);
            }
            UnitAction::Stop => "inactive".clone_into(&mut state.active),
            UnitAction::Enable => state.enabled = true,
            UnitAction::Disable => state.enabled = false,
        }
        inner.set(unit, state);
        Ok(())
    }
}

impl Inner {
    fn set(&mut self, unit: &str, state: UnitState) {
        let active = state.active.clone();
        let previous = self.units.insert(unit.to_owned(), state);
        if previous.is_none_or(|previous| previous.active != active) {
            let change = UnitStateChange {
                unit: unit.to_owned(),
                active,
            };
            self.watchers
                .retain(|watcher| watcher.unbounded_send(change.clone()).is_ok());
        }
    }
}

fn state(load: &str, active: &str, enabled: bool) -> UnitState {
    UnitState {
        load: load.to_owned(),
        active: active.to_owned(),
        enabled,
    }
}

/// The error of an action whose job failed, exactly as the real controller reports it.
pub fn job_failed(action: UnitAction, unit: &str) -> DaemonError {
    action.job_error(unit, "failed")
}

/// The error of an action that exceeded the apply timeout, exactly as the real controller of the
/// daemon reports it.
pub fn timed_out(action: UnitAction, unit: &str) -> DaemonError {
    timeout_error(&action.to_string(), unit, Some(TIMEOUT_SETTING))
}

#[async_trait]
impl UnitController for FakeUnits {
    async fn unit_state(&self, unit: &str) -> Result<UnitState> {
        let mut inner = self.lock();
        if let Some(index) = inner.query_failures.iter().position(|(u, _)| u == unit) {
            return Err(inner.query_failures.remove(index).1);
        }
        Ok(inner
            .units
            .get(unit)
            .cloned()
            .unwrap_or_else(|| state("not-found", "inactive", false)))
    }

    async fn start(&self, unit: &str) -> Result<()> {
        self.act(UnitAction::Start, unit)
    }

    async fn reload(&self, unit: &str) -> Result<()> {
        self.act(UnitAction::Reload, unit)
    }

    async fn restart(&self, unit: &str) -> Result<()> {
        self.act(UnitAction::Restart, unit)
    }

    async fn reload_or_restart(&self, unit: &str) -> Result<()> {
        self.act(UnitAction::ReloadOrRestart, unit)
    }

    async fn watch(&self) -> Result<BoxStream<'static, UnitStateChange>> {
        let (sender, receiver) = unbounded();
        self.lock().watchers.push(sender);
        Ok(receiver.boxed())
    }

    async fn stop(&self, unit: &str) -> Result<()> {
        self.act(UnitAction::Stop, unit)
    }

    async fn enable(&self, unit: &str) -> Result<()> {
        self.act(UnitAction::Enable, unit)
    }

    async fn disable(&self, unit: &str) -> Result<()> {
        self.act(UnitAction::Disable, unit)
    }
}
