//! Swaps the drop-in into place, restarts dnsmasq, and rolls back.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::task::spawn_blocking;

use super::DropInFiles;
use super::render::{DropIn, Forwarding};
use super::validate::SyntaxCheck;
use super::verify::Verifier;
use crate::bootstrap;
use crate::config::NetworkConfig;
use crate::error::{DaemonError, ErrorCode, Result};
use crate::events::SubsystemId;
use crate::paths::Paths;
use crate::reconcile::pipeline::{Artifact, DesiredState, Rendered, Subsystem};
use crate::service::traits::UnitController;
use crate::service::units;

/// The dnsmasq subsystem: one drop-in, made effective by a restart.
pub struct DnsManager {
    paths: Paths,
    files: DropInFiles,
    units: Arc<dyn UnitController>,
    syntax: SyntaxCheck,
    verifier: Verifier,
}

impl DnsManager {
    pub fn new(
        paths: Paths,
        units: Arc<dyn UnitController>,
        syntax: SyntaxCheck,
        verifier: Verifier,
    ) -> Self {
        Self {
            files: DropInFiles::new(&paths),
            paths,
            units,
            syntax,
            verifier,
        }
    }

    /// Runs file operations where they may block, since the durable ones wait for the disk.
    async fn with_files<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&DropInFiles) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let files = self.files.clone();
        blocking(move || operation(&files)).await
    }
}

/// Without the include, dnsmasq never does what the drop-in says, and every attempt would restart it
/// for nothing.
fn require_include(paths: &Paths) -> Result<()> {
    let settings = bootstrap::dnsmasq_settings(paths);
    // A file that cannot be read may have the include, so then only the result can tell.
    if settings.included || !settings.unreadable.is_empty() {
        return Ok(());
    }
    Err(DaemonError::new(
        ErrorCode::ApplyFailed,
        "/etc/dnsmasq.conf does not include the drop-in, so dnsmasq would not use it",
    )
    .with_hint("run `sudo dns-manager bootstrap`"))
}

async fn blocking<T: Send + 'static>(
    operation: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    spawn_blocking(operation).await.unwrap_or_else(|error| {
        Err(DaemonError::new(
            ErrorCode::Internal,
            format!("a file operation on the dnsmasq drop-in did not finish: {error}"),
        ))
    })
}

#[async_trait]
impl Subsystem for DnsManager {
    fn id(&self) -> SubsystemId {
        SubsystemId::Dns
    }

    fn input_changed(&self, before: &DesiredState, after: &DesiredState) -> bool {
        before.advertised_address != after.advertised_address
            || before.zones != after.zones
            || before.dns != after.dns
    }

    /// Every apply is a restart, and systemd limits how often a unit may start.
    fn min_interval(&self, network: &NetworkConfig) -> Duration {
        network.min_apply_interval
    }

    async fn render(&self, desired: &DesiredState) -> Result<Rendered> {
        let upstreams = desired.dns.upstreams.clone();
        let paths = self.paths.clone();
        let forwarding = blocking(move || Forwarding::resolve(&upstreams, &paths)).await?;
        let drop_in = DropIn {
            zones: desired.zones.keys().cloned().collect(),
            address: desired.advertised_address,
            forwarding,
            ttl: desired.dns.record_ttl,
        };
        Ok(Artifact::new(drop_in.render()).into())
    }

    async fn is_live(&self, artifact: &Artifact) -> Result<bool> {
        let artifact = artifact.clone();
        self.with_files(move |files| files.is_live(artifact.contents()))
            .await
    }

    async fn is_proven(&self) -> Result<bool> {
        let proven = self.with_files(DropInFiles::is_proven).await?;
        Ok(proven && self.units.unit_state(units::DNSMASQ).await?.is_active())
    }

    async fn validate(&self, artifact: &Artifact) -> Result<()> {
        let paths = self.paths.clone();
        blocking(move || require_include(&paths)).await?;
        let artifact = artifact.clone();
        let staged = self
            .with_files(move |files| files.stage(artifact.contents()))
            .await?;
        self.syntax.run(&staged).await
    }

    async fn swap(&self, artifact: &Artifact) -> Result<()> {
        let artifact = artifact.clone();
        self.with_files(move |files| files.swap(artifact.contents()))
            .await
    }

    async fn check_live(&self) -> Result<()> {
        self.syntax.run(&self.paths.host("/etc/dnsmasq.conf")).await
    }

    /// Restarts, because on a reload dnsmasq does not read the `address` lines again.
    async fn apply(&self) -> Result<()> {
        self.units.restart(units::DNSMASQ).await
    }

    async fn verify(&self, artifact: &Artifact) -> Result<()> {
        self.verifier.verify(artifact.contents()).await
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
