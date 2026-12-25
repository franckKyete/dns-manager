//! The proxy subsystem: swaps the Caddy file into place, has Caddy reload, proves it, and rolls
//! back (ADR-0007, plan §5).

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;

use super::adapt::{self, Adapt, CADDYFILE, IMPORT_LINE};
use super::check::{RouteCheck, blocking};
use super::collisions::UserSites;
use super::proof::Proof;
use super::render::{proof_version, route_names};
use crate::config::NetworkConfig;
use crate::domain::hostname::Hostname;
use crate::error::{DaemonError, ErrorCode, Result};
use crate::events::SubsystemId;
use crate::managed_file::DropInFiles;
use crate::paths::Paths;
use crate::reconcile::pipeline::{
    Artifact, DesiredState, MIN_RELOAD_INTERVAL, Rendered, Subsystem,
};
use crate::service::traits::UnitController;
use crate::service::units;

/// The Caddy subsystem: one imported file, made effective by a reload.
pub struct ProxyManager {
    paths: Paths,
    files: DropInFiles,
    units: Arc<dyn UnitController>,
    check: RouteCheck,
    proof: Proof,
    /// Why the last rendered file could not be checked. A reload that fails then is likely the
    /// Caddyfile's fault.
    caddyfile_error: Mutex<Option<DaemonError>>,
}

impl ProxyManager {
    pub fn new(
        paths: Paths,
        units: Arc<dyn UnitController>,
        adapt: Arc<dyn Adapt>,
        proof: Proof,
    ) -> Self {
        Self {
            files: DropInFiles::caddy(&paths),
            check: RouteCheck::new(paths.clone(), adapt),
            paths,
            units,
            proof,
            caddyfile_error: Mutex::default(),
        }
    }

    /// Why Caddy is not set up for dns-manager, or `None` if it is: `caddy.service` exists, and the
    /// Caddyfile has the import line.
    async fn not_set_up(&self) -> Result<Option<DaemonError>> {
        let paths = self.paths.clone();
        if !blocking(move || Ok(imports_the_caddy_file(&paths))).await? {
            let reason = format!("{CADDYFILE} does not import the Caddy file");
            return Ok(Some(not_set_up(&reason)));
        }
        if !self.units.unit_state(units::CADDY).await?.is_installed() {
            return Ok(Some(not_set_up("caddy.service is not installed")));
        }
        Ok(None)
    }

    /// Runs file operations where they may block, since the durable ones wait for the disk.
    async fn with_files<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&DropInFiles) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let files = self.files.clone();
        blocking(move || operation(&files)).await
    }

    fn set_caddyfile_error(&self, error: Option<DaemonError>) {
        *self
            .caddyfile_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = error;
    }

    /// Adds to a failed reload that the Caddyfile is the likely cause, if it could not be checked.
    fn name_caddyfile(&self, mut error: DaemonError) -> DaemonError {
        let caddyfile = self
            .caddyfile_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(caddyfile) = caddyfile.as_ref() {
            error.message = format!("{}; {}", error.message, caddyfile.message);
            error.hint.clone_from(&caddyfile.hint);
        }
        error
    }
}

/// Without the line, Caddy never reads the Caddy file, and every attempt would reload it for
/// nothing. A Caddyfile that cannot be read may have it, if bootstrap made the Managed Directory.
fn imports_the_caddy_file(paths: &Paths) -> bool {
    match fs::read(paths.host(CADDYFILE)) {
        Ok(contents) => adapt::imports_caddy_file(&contents),
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(_) => paths.caddy_dir.is_dir(),
    }
}

fn not_set_up(reason: &str) -> DaemonError {
    DaemonError::new(
        ErrorCode::ApplyFailed,
        format!("Caddy is not set up for dns-manager: {reason}"),
    )
    .with_hint("install Caddy if it is missing, and run `sudo dns-manager bootstrap`")
}

#[async_trait]
impl Subsystem for ProxyManager {
    fn id(&self) -> SubsystemId {
        SubsystemId::Proxy
    }

    fn input_changed(&self, before: &DesiredState, after: &DesiredState) -> bool {
        before.routes != after.routes
            || before.zones != after.zones
            || before.advertised_address != after.advertised_address
    }

    /// Every apply is a reload, which systemd does not limit.
    fn min_interval(&self, _: &NetworkConfig) -> Duration {
        MIN_RELOAD_INTERVAL
    }

    fn user_sites(&self) -> Option<UserSites> {
        Some((**self.check.user_sites().borrow()).clone())
    }

    fn served_on_disk(&self) -> BTreeSet<Hostname> {
        // A file that is not there, or cannot be read, names nothing.
        let files = [self.files.live(), self.files.previous()];
        let contents = files
            .iter()
            .filter_map(|file| fs::read_to_string(file).ok());
        contents
            .flat_map(|contents| route_names(&contents).collect::<Vec<_>>())
            .collect()
    }

    async fn render(&self, desired: &DesiredState) -> Result<Rendered> {
        // Before the check, which needs `caddy` to be there.
        if let Some(reason) = self.not_set_up().await? {
            return Ok(Rendered::not_set_up(reason));
        }
        let checked = self.check.render(desired).await?;
        self.set_caddyfile_error(checked.caddyfile_error.clone());
        Ok(checked.into())
    }

    async fn is_live(&self, artifact: &Artifact) -> Result<bool> {
        let artifact = artifact.clone();
        self.with_files(move |files| files.is_live(artifact.contents()))
            .await
    }

    async fn is_proven(&self) -> Result<bool> {
        let proven = self.with_files(DropInFiles::is_proven).await?;
        Ok(proven && self.units.unit_state(units::CADDY).await?.is_active())
    }

    async fn validate(&self, artifact: &Artifact) -> Result<()> {
        let paths = self.paths.clone();
        let artifact = artifact.clone();
        self.with_files(move |files| {
            // The line may be gone since `render`.
            if !imports_the_caddy_file(&paths) {
                return Err(not_set_up(&format!("{CADDYFILE} lacks `{IMPORT_LINE}`")));
            }
            files.stage(artifact.contents()).map(drop)
        })
        .await
    }

    async fn swap(&self, artifact: &Artifact) -> Result<()> {
        let artifact = artifact.clone();
        self.with_files(move |files| files.swap(artifact.contents()))
            .await
    }

    /// Caddy's reload is the check: it refuses what it cannot run, and keeps the old
    /// configuration.
    async fn check_live(&self) -> Result<()> {
        Ok(())
    }

    /// Reloads, and starts a stopped Caddy. Never restarts a running one, which a mistake of the
    /// user would then take down.
    async fn apply(&self) -> Result<()> {
        self.units
            .reload_or_restart(units::CADDY)
            .await
            .map_err(|error| self.name_caddyfile(error))
    }

    async fn verify(&self, artifact: &Artifact) -> Result<()> {
        if let Some(version) = proof_version(artifact.contents()) {
            return self.proof.check(version).await;
        }
        // An empty file, as before the first one, has no proof page. A Caddy that runs after the
        // reload is all there is to see.
        let state = self.units.unit_state(units::CADDY).await?;
        if state.is_active() {
            return Ok(());
        }
        Err(DaemonError::new(
            ErrorCode::ApplyFailed,
            format!("caddy.service is {} after the reload", state.active),
        )
        .with_hint("see `journalctl -u caddy`"))
    }

    async fn commit(&self, artifact: &Artifact) -> Result<()> {
        let artifact = artifact.clone();
        self.with_files(move |files| files.commit(artifact.contents()))
            .await
    }

    async fn restore(&self) -> Result<Artifact> {
        self.with_files(DropInFiles::restore)
            .await
            .map(Artifact::new)
    }
}
