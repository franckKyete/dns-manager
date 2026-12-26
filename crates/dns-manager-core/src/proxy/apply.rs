//! The proxy subsystem: swaps the Caddy file into place, has Caddy reload, proves it, and rolls
//! back (ADR-0007, plan §5).

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use time::OffsetDateTime;

use super::adapt::{self, Adapt, CADDYFILE, IMPORT_LINE};
use super::check::{RouteCheck, blocking};
use super::collisions::UserSites;
use super::proof::Proof;
use super::render::{proof_version, route_names};
use super::starts::{Clock, RESET_HINT, Starts};
use crate::config::NetworkConfig;
use crate::domain::hostname::Hostname;
use crate::error::{DaemonError, ErrorCode, Result};
use crate::events::SubsystemId;
use crate::managed_file::DropInFiles;
use crate::paths::Paths;
use crate::reconcile::pipeline::{
    Artifact, CaddyfileNotes, DesiredState, MIN_RELOAD_INTERVAL, Rendered, Subsystem,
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
    /// What the last render found. A reload that fails is likely the Caddyfile's fault if that
    /// could not be checked.
    notes: Mutex<CaddyfileNotes>,
    starts: Arc<Starts>,
    /// The user asked for something since the last run began.
    asked: AtomicBool,
    run: Mutex<Run>,
}

/// What one run, from its render on, knows about starting Caddy.
#[derive(Debug, Clone, Copy, Default)]
struct Run {
    asked: bool,
    /// Whether it was decided to start Caddy or not to. A run does so once: a rollback does not
    /// start what just did not.
    decided: bool,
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
            starts: Arc::new(Starts::new(
                paths.clone(),
                Arc::new(|| OffsetDateTime::now_utc().unix_timestamp()),
            )),
            asked: AtomicBool::new(false),
            run: Mutex::default(),
            paths,
            units,
            proof,
            notes: Mutex::default(),
        }
    }

    /// Like [`new`](Self::new), with another clock for the bound on starts, for tests.
    pub fn with_clock(mut self, clock: Clock) -> Self {
        if let Some(starts) = Arc::get_mut(&mut self.starts) {
            starts.set_clock(clock);
        }
        self
    }

    fn run(&self) -> MutexGuard<'_, Run> {
        self.run.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Starts a Caddy that does not run, unless that would use up what systemd allows.
    async fn start(&self) -> Result<()> {
        let Run { asked, decided } = *self.run();
        if decided {
            return Err(DaemonError::new(
                ErrorCode::ApplyFailed,
                "caddy.service is not started a second time",
            ));
        }
        self.run().decided = true;
        let starts = self.starts.clone();
        blocking(move || starts.admit(asked)).await?;
        let Err(error) = self.units.reload_or_restart(units::CADDY).await else {
            return Ok(());
        };
        let mut error = self.name_caddyfile(error);
        error.hint = Some(match error.hint.take() {
            Some(hint) => format!("{hint}; {RESET_HINT}"),
            None => RESET_HINT.into(),
        });
        let starts = self.starts.clone();
        let failed = error.clone();
        blocking(move || {
            starts.failed(&failed);
            Ok(())
        })
        .await?;
        Err(error)
    }

    async fn saw_running(&self) -> Result<()> {
        let starts = self.starts.clone();
        blocking(move || {
            starts.running();
            Ok(())
        })
        .await
    }

    /// Why Caddy is not set up for dns-manager, or `None` if it is: `caddy.service` exists, and the
    /// Caddyfile has the import line.
    async fn not_set_up(&self) -> Result<Option<DaemonError>> {
        let paths = self.paths.clone();
        if let Some(reason) = blocking(move || Ok(closed_to_the_daemon(&paths))).await? {
            return Ok(Some(reason));
        }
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

    fn notes(&self) -> MutexGuard<'_, CaddyfileNotes> {
        self.notes.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Adds to a failed reload that the Caddyfile is the likely cause, if it could not be checked.
    fn name_caddyfile(&self, mut error: DaemonError) -> DaemonError {
        if let Some(caddyfile) = &self.notes().unchecked {
            error.message = format!(
                "{}; the likely cause is that {}",
                error.message, caddyfile.message
            );
            error.hint.clone_from(&caddyfile.hint);
        }
        error
    }
}

/// Set if the daemon may not even enter the directories of Caddy, which bootstrap does not change:
/// root may.
fn closed_to_the_daemon(paths: &Paths) -> Option<DaemonError> {
    let error = fs::metadata(&paths.caddy_dir).err()?;
    if error.kind() != io::ErrorKind::PermissionDenied {
        return None;
    }
    let dir = paths.caddy_dir.display();
    Some(
        DaemonError::new(
            ErrorCode::ApplyFailed,
            format!("dns-manager may not look into {dir}: {error}"),
        )
        .with_hint("let others enter the directory of Caddy: `sudo chmod o+x /etc/caddy`"),
    )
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

    fn requested_by_user(&self) {
        self.asked.store(true, Ordering::Relaxed);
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

    fn caddyfile_notes(&self) -> Option<CaddyfileNotes> {
        Some(self.notes().clone())
    }

    async fn render(&self, desired: &DesiredState) -> Result<Rendered> {
        *self.run() = Run {
            asked: self.asked.swap(false, Ordering::Relaxed),
            decided: false,
        };
        // Before the check, which needs `caddy` to be there.
        if let Some(reason) = self.not_set_up().await? {
            *self.notes() = CaddyfileNotes::default();
            return Ok(Rendered::not_set_up(reason));
        }
        // A failed check says nothing new about the user's sites, so what was found stays.
        let checked = self.check.render(desired).await.inspect_err(|_| {
            self.notes().unchecked = None;
        })?;
        *self.notes() = CaddyfileNotes {
            unchecked: checked.caddyfile_error.clone(),
            replaced_pages: checked.file.replaced_pages.clone(),
            refused_pages: checked.file.refused_pages.clone(),
        };
        Ok(checked.into())
    }

    async fn is_live(&self, artifact: &Artifact) -> Result<bool> {
        let artifact = artifact.clone();
        self.with_files(move |files| files.is_live(artifact.contents()))
            .await
    }

    async fn is_proven(&self) -> Result<bool> {
        let proven = self.with_files(DropInFiles::is_proven).await?;
        let active = self.units.unit_state(units::CADDY).await?.is_active();
        if active {
            self.saw_running().await?;
        }
        Ok(proven && active)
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
    ///
    /// A start is bounded, since systemd counts them.
    async fn apply(&self) -> Result<()> {
        if !self.units.unit_state(units::CADDY).await?.is_active() {
            return self.start().await;
        }
        self.units
            .reload_or_restart(units::CADDY)
            .await
            .map_err(|error| self.name_caddyfile(error))
    }

    async fn verify(&self, artifact: &Artifact) -> Result<()> {
        if let Some(version) = proof_version(artifact.contents()) {
            self.proof.check(version).await?;
            return self.saw_running().await;
        }
        // An empty file, as before the first one, has no proof page. A Caddy that runs after the
        // reload is all there is to see.
        let state = self.units.unit_state(units::CADDY).await?;
        if state.is_active() {
            return self.saw_running().await;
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
