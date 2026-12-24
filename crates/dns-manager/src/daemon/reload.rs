//! Reloading `config.toml`, for the signal and for the control socket alike.

use std::sync::Arc;

use dns_manager_core::config::{self, Config};
use dns_manager_core::dns::render::Forwarding;
use dns_manager_core::error::{DaemonError, ErrorCode, Result};
use dns_manager_core::paths::Paths;
use dns_manager_core::reconcile::ReconcilerHandle;
use tokio::sync::Mutex;
use tokio::task::spawn_blocking;

use super::notify;
use crate::api::ReloadReport;

/// Performs one reload at a time, so that the contents read last are the ones in use.
#[derive(Clone)]
pub struct Reloader(Arc<Inner>);

struct Inner {
    paths: Paths,
    /// Some settings are only read when the daemon starts.
    started_with: Arc<Config>,
    reconciler: ReconcilerHandle,
    turn: Mutex<()>,
}

impl Reloader {
    pub fn new(paths: Paths, reconciler: ReconcilerHandle) -> Self {
        let started_with = reconciler.config().borrow().clone();
        Self(Arc::new(Inner {
            paths,
            started_with,
            reconciler,
            turn: Mutex::default(),
        }))
    }

    /// Reads the file and hands it to the Reconciler. After an error the running configuration
    /// stays in use.
    ///
    /// Runs to its end even if the caller goes away, because systemd waits for that end.
    pub async fn reload(&self) -> Result<ReloadReport> {
        let inner = self.0.clone();
        let reload = tokio::spawn(async move {
            let _turn = inner.turn.lock().await;
            notify::reloading();
            let result = inner.replace().await;
            notify::ready();
            result
        });
        reload.await.unwrap_or_else(|_| Err(interrupted()))
    }
}

impl Inner {
    async fn replace(&self) -> Result<ReloadReport> {
        let paths = self.paths.clone();
        let candidate = spawn_blocking(move || load(&paths))
            .await
            .map_err(|_| interrupted())?;
        let running = self.reconciler.config();
        let before = running.borrow().clone();
        let revision = self
            .reconciler
            .reload(candidate)
            .await
            .map_err(|error| self.explain(error))?;
        let after = running.borrow().clone();
        let restart_required = needs_restart(&self.started_with, &after);
        if !restart_required.is_empty() {
            tracing::warn!(keys = ?restart_required, "some new settings need a restart");
        }
        Ok(ReloadReport {
            revision,
            changed: before != after,
            restart_required,
        })
    }

    fn explain(&self, error: DaemonError) -> DaemonError {
        if error.code == ErrorCode::InvalidConfig {
            let cause = error.hint.as_ref().map(|hint| format!("{hint}; "));
            let hint = format!(
                "{}the previous configuration is still in use; correct {} and reload again",
                cause.unwrap_or_default(),
                self.paths.config_file.display()
            );
            error.with_hint(hint)
        } else {
            error
        }
    }
}

/// Also checks what depends on the host. The start leaves that to the first apply instead, because at
/// boot the file with the inherited servers may appear only after the daemon.
fn load(paths: &Paths) -> Result<Config> {
    let config = config::load(&paths.config_file)?;
    Forwarding::resolve(&config.dns.upstreams, paths)?;
    Ok(config)
}

fn needs_restart(started_with: &Config, now: &Config) -> Vec<String> {
    let mut keys = Vec::new();
    if now.access.socket_group != started_with.access.socket_group {
        keys.push("access.socket_group".to_owned());
    }
    if now.lifecycle.apply_timeout != started_with.lifecycle.apply_timeout {
        keys.push("lifecycle.apply_timeout".to_owned());
    }
    keys
}

fn interrupted() -> DaemonError {
    DaemonError::new(ErrorCode::Internal, "the reload was interrupted")
}
