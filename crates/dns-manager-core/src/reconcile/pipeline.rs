//! The render, validate, swap, apply, verify, and roll back sequence.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::Ipv4Addr;
use std::time::Duration;

use async_trait::async_trait;
use sha2::{Digest, Sha256};

use crate::config::{DnsConfig, NetworkConfig};
use crate::domain::hostname::Hostname;
use crate::domain::route::Route;
use crate::domain::zone::TlsMode;
use crate::error::{DaemonError, ErrorCode, Result};
use crate::events::SubsystemId;
use crate::registry::UserSites;

/// The minimum interval of a service that is reloaded. systemd limits how often a unit may start,
/// which does not count reloads (ADR-0011).
pub const MIN_RELOAD_INTERVAL: Duration = Duration::from_secs(1);

/// The part of the Desired State that Managed Artifacts are rendered from.
#[derive(Debug, Clone, PartialEq)]
pub struct DesiredState {
    pub advertised_address: Ipv4Addr,
    pub zones: BTreeMap<Hostname, TlsMode>,
    pub dns: DnsConfig,
    pub routes: BTreeMap<Hostname, Route>,
}

/// What [`Subsystem::render`] made of the Desired State.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rendered {
    pub artifact: Artifact,
    /// The Routes that `artifact` does not serve although the Desired State holds them, with the
    /// reason of each. Empty for a subsystem that does not serve Routes.
    pub left_out: LeftOut,
    /// Set if the host is not set up for this subsystem, and why. There is nothing to apply then.
    /// That is no fault as long as the Desired State has no Route.
    pub not_set_up: Option<DaemonError>,
}

impl Rendered {
    /// Nothing, because the host is not set up for the subsystem.
    pub fn not_set_up(reason: DaemonError) -> Self {
        Self {
            not_set_up: Some(reason),
            ..Artifact::new("").into()
        }
    }
}

/// Routes that could not be served, and why.
pub type LeftOut = BTreeMap<Hostname, DaemonError>;

impl From<Artifact> for Rendered {
    /// An artifact that leaves nothing out.
    fn from(artifact: Artifact) -> Self {
        Self {
            artifact,
            left_out: LeftOut::new(),
            not_set_up: None,
        }
    }
}

/// What the user should know about their Caddyfile and the Caddy file beside it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CaddyfileNotes {
    /// Why the Caddyfile could not be checked.
    pub unchecked: Option<DaemonError>,
    /// The Zones whose page for unknown names a `*.<zone>` site of the user replaces.
    pub replaced_pages: BTreeSet<Hostname>,
    /// The names left off the Zone pages because Caddy refuses them beside the Caddyfile.
    pub refused_pages: BTreeSet<String>,
}

/// The complete text of the Managed Artifact of one subsystem.
#[derive(Clone, PartialEq, Eq)]
pub struct Artifact(String);

impl Artifact {
    pub fn new(contents: impl Into<String>) -> Self {
        Self(contents.into())
    }

    pub fn contents(&self) -> &str {
        &self.0
    }

    /// SHA-256 in lowercase hex, as `sha256sum` prints it for the file.
    pub fn hash(&self) -> String {
        hex::encode(Sha256::digest(&self.0))
    }
}

impl fmt::Debug for Artifact {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Artifact").field(&self.hash()).finish()
    }
}

/// A service whose configuration the daemon generates, as the steps [`run`] puts in order.
///
/// An implementation keeps the last known good artifact on disk, separate from the live one, so
/// that a rollback also works after the daemon itself was restarted.
#[async_trait]
pub trait Subsystem: Send + Sync {
    fn id(&self) -> SubsystemId;

    /// Whether what [`render`](Self::render) reads differs between the two states. A change that
    /// does not is none of this subsystem's business, and does not run it.
    ///
    /// For the proxy this has to be so for any change of any stored Route, of the Zones, and of
    /// the Advertised Address: whoever waits for a Route counts on the proxy running for it.
    fn input_changed(&self, before: &DesiredState, after: &DesiredState) -> bool;

    /// The least time from a run that changed something, or failed, to the next run.
    fn min_interval(&self, network: &NetworkConfig) -> Duration;

    /// The names that the user's own configuration of the service serves, as last seen. A new
    /// Route must not take one of them. `None` for a service without such a configuration.
    fn user_sites(&self) -> Option<UserSites> {
        None
    }

    /// The hostnames that the files on disk tell the service to serve, live or last known good.
    /// Read before the daemon changes them, so that it knows what may still be served. Empty for
    /// a subsystem that serves no Routes.
    fn served_on_disk(&self) -> BTreeSet<Hostname> {
        BTreeSet::new()
    }

    /// What the last [`render`](Self::render) found out about the user's own configuration.
    /// `None` for a service without such a configuration.
    fn caddyfile_notes(&self) -> Option<CaddyfileNotes> {
        None
    }

    /// The user asked for something that the next run has to try, even if the subsystem would
    /// hold back by itself.
    fn requested_by_user(&self) {}

    /// Equal states give equal artifacts.
    async fn render(&self, desired: &DesiredState) -> Result<Rendered>;

    /// Whether the service is up and known to use the live artifact, whatever that is. This is not
    /// so before the first `commit`, or after a swap until the next one, even if the daemon
    /// restarts in between.
    async fn is_proven(&self) -> Result<bool>;

    /// Whether the live artifact on disk is `artifact`.
    async fn is_live(&self, artifact: &Artifact) -> Result<bool>;

    /// Stages `artifact` and checks it on its own. The live artifact stays as it is.
    async fn validate(&self, artifact: &Artifact) -> Result<()>;

    /// Makes the staged `artifact` the live one, without telling the service.
    async fn swap(&self, artifact: &Artifact) -> Result<()>;

    /// Checks the whole configuration of the service, with the live artifact in it.
    async fn check_live(&self) -> Result<()>;

    /// Makes the service use the live artifact.
    async fn apply(&self) -> Result<()>;

    /// Checks that the service does what `artifact` says.
    async fn verify(&self, artifact: &Artifact) -> Result<()>;

    /// Records that the service uses the live `artifact`, which is now the last known good one.
    async fn commit(&self, artifact: &Artifact) -> Result<()>;

    /// Makes the last known good artifact the live one again, without telling the service, and
    /// returns it. If there never was one, that is an empty artifact.
    async fn restore(&self) -> Result<Artifact>;
}

/// The artifact is live, and the service was seen to use it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    pub artifact_hash: String,
    /// `false` if that was already so, and nothing was touched.
    pub changed: bool,
    /// The Routes of the Desired State that the artifact does not serve. It serves all others.
    pub left_out: LeftOut,
    /// The host is not set up for the subsystem, which has nothing to do there. No artifact is
    /// live then, and `artifact_hash` means nothing.
    pub not_set_up: bool,
}

/// Why the artifact is not in use, and what is in use instead.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{error}")]
pub struct Failure {
    /// What went wrong first, whatever became of the rollback.
    pub error: DaemonError,
    pub rollback: Rollback,
    /// The Routes that rendering left out, which have a reason of their own. Empty if rendering
    /// itself failed. Boxed to keep the error small.
    pub left_out: Box<LeftOut>,
    /// The service was found not to do what the last known good artifact says, and could not be
    /// made to. So nothing is known to be served.
    pub unserved: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rollback {
    /// It failed before anything live was touched.
    NotNeeded,
    /// The last known good artifact is live again, and the service uses it.
    Done,
    /// The service may be down, or may use another artifact than the live one. The next run applies
    /// again, whatever the desired state is then.
    /// Boxed to keep the error small.
    Failed(Box<DaemonError>),
}

/// Brings `subsystem` to the desired state, or back to its last known good one.
///
/// An artifact that is already current is still verified, and applied again if the service does not
/// do what it says. So this is also the audit.
///
/// Runs of the same subsystem must not overlap.
pub async fn run(
    subsystem: &dyn Subsystem,
    desired: &DesiredState,
) -> std::result::Result<Applied, Failure> {
    let rendered = subsystem.render(desired).await.map_err(|error| Failure {
        error,
        rollback: Rollback::NotNeeded,
        left_out: Box::default(),
        unserved: false,
    })?;
    let Rendered {
        artifact,
        left_out,
        not_set_up,
    } = rendered;
    if let Some(error) = not_set_up {
        if desired.routes.is_empty() {
            return Ok(Applied {
                artifact_hash: artifact.hash(),
                changed: false,
                left_out,
                not_set_up: true,
            });
        }
        return Err(Failure {
            error,
            rollback: Rollback::NotNeeded,
            left_out: Box::default(),
            unserved: true,
        });
    }
    // Set once the service is seen not to do what the live artifact says.
    let mut unserved = false;
    let untouched = |error, unserved| Failure {
        error,
        rollback: Rollback::NotNeeded,
        left_out: Box::new(left_out.clone()),
        unserved,
    };
    let applied = |changed| Applied {
        artifact_hash: artifact.hash(),
        changed,
        left_out: left_out.clone(),
        not_set_up: false,
    };
    // Whether the service may use something else than the last known good artifact.
    let proven = subsystem.is_proven().await;
    let mut in_doubt = !proven.map_err(|error| untouched(error, false))?;
    let live = !in_doubt && {
        let live = subsystem.is_live(&artifact).await;
        live.map_err(|error| untouched(error, false))?
    };
    if live {
        in_doubt = true;
        match subsystem.verify(&artifact).await {
            Ok(()) => return Ok(applied(false)),
            Err(error) => {
                unserved = true;
                tracing::warn!(
                    subsystem = %subsystem.id(),
                    %error,
                    "the live configuration is not in effect, applying it again"
                );
            }
        }
    }
    let valid = subsystem.validate(&artifact).await;
    valid.map_err(|error| untouched(error, unserved))?;

    let mut applied_it = false;
    match install(subsystem, &artifact, &mut applied_it).await {
        Ok(()) => Ok(applied(true)),
        Err(error) => {
            let failed = applied_it.then_some(&artifact);
            // Set if the service took the last known good artifact, and does not serve it.
            let mut lost = false;
            let rollback = match roll_back(subsystem, failed, in_doubt, &mut lost).await {
                Ok(()) => Rollback::Done,
                Err(error) => Rollback::Failed(Box::new(error)),
            };
            Err(Failure {
                error,
                unserved: lost || unserved && rollback != Rollback::Done,
                rollback,
                left_out: Box::new(left_out),
            })
        }
    }
}

async fn install(subsystem: &dyn Subsystem, artifact: &Artifact, applied: &mut bool) -> Result<()> {
    subsystem.swap(artifact).await?;
    subsystem.check_live().await?;
    *applied = true;
    subsystem.apply().await?;
    subsystem.verify(artifact).await?;
    subsystem.commit(artifact).await
}

/// `failed` is the artifact that the service was made to use, if it came to that.
async fn roll_back(
    subsystem: &dyn Subsystem,
    failed: Option<&Artifact>,
    in_doubt: bool,
    lost: &mut bool,
) -> Result<()> {
    let previous = subsystem.restore().await?;
    if failed == Some(&previous) {
        // Applying the same again would only interrupt the service once more.
        return Err(DaemonError::new(
            ErrorCode::ApplyFailed,
            "the last known good configuration is the one that failed",
        ));
    }
    if failed.is_some() || in_doubt {
        // A service that still runs is better than one that cannot start with its configuration.
        subsystem.check_live().await?;
        subsystem.apply().await?;
        // A reload that fails leaves the service with what it had. One that succeeds does not.
        subsystem
            .verify(&previous)
            .await
            .inspect_err(|_| *lost = true)?;
    }
    subsystem.commit(&previous).await
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    const NEW: &str = "new";
    const OLD: &str = "old";

    /// Records the steps, and fails those listed. A step is listed once per failure.
    struct Fake {
        live: bool,
        proven: bool,
        previous: &'static str,
        failing: Mutex<Vec<&'static str>>,
        steps: Mutex<Vec<String>>,
    }

    impl Fake {
        fn new(failing: &[&'static str]) -> Self {
            Self {
                live: false,
                proven: true,
                previous: OLD,
                failing: Mutex::new(failing.to_vec()),
                steps: Mutex::default(),
            }
        }

        fn step(&self, step: &str) -> Result<()> {
            self.steps.lock().unwrap().push(step.to_owned());
            let mut failing = self.failing.lock().unwrap();
            match failing.iter().position(|failing| *failing == step) {
                Some(index) => {
                    failing.remove(index);
                    Err(error(step))
                }
                None => Ok(()),
            }
        }

        async fn run(&self) -> (std::result::Result<Applied, Failure>, String) {
            let desired = DesiredState {
                advertised_address: Ipv4Addr::LOCALHOST,
                zones: BTreeMap::new(),
                dns: DnsConfig::default(),
                routes: BTreeMap::new(),
            };
            let result = run(self, &desired).await;
            (result, self.steps.lock().unwrap().join(", "))
        }
    }

    fn error(step: &str) -> DaemonError {
        DaemonError::new(ErrorCode::ApplyFailed, step)
    }

    #[async_trait]
    impl Subsystem for Fake {
        fn id(&self) -> SubsystemId {
            SubsystemId::Dns
        }
        fn input_changed(&self, _: &DesiredState, _: &DesiredState) -> bool {
            true
        }
        fn min_interval(&self, _: &NetworkConfig) -> Duration {
            Duration::ZERO
        }
        async fn render(&self, _: &DesiredState) -> Result<Rendered> {
            self.step("render").map(|()| Artifact::new(NEW).into())
        }
        async fn is_live(&self, _: &Artifact) -> Result<bool> {
            self.step("is_live").map(|()| self.live)
        }
        async fn is_proven(&self) -> Result<bool> {
            self.step("is_proven").map(|()| self.proven)
        }
        async fn validate(&self, _: &Artifact) -> Result<()> {
            self.step("validate")
        }
        async fn swap(&self, _: &Artifact) -> Result<()> {
            self.step("swap")
        }
        async fn check_live(&self) -> Result<()> {
            self.step("check_live")
        }
        async fn apply(&self) -> Result<()> {
            self.step("apply")
        }
        async fn verify(&self, artifact: &Artifact) -> Result<()> {
            self.step(&format!("verify {}", artifact.contents()))
        }
        async fn commit(&self, artifact: &Artifact) -> Result<()> {
            self.step(&format!("commit {}", artifact.contents()))
        }
        async fn restore(&self) -> Result<Artifact> {
            self.step("restore").map(|()| Artifact::new(self.previous))
        }
    }

    #[tokio::test]
    async fn a_change_goes_through_every_step() {
        let (result, steps) = Fake::new(&[]).run().await;
        let applied = result.unwrap();
        assert!(applied.changed);
        assert_eq!(applied.artifact_hash, Artifact::new(NEW).hash());
        assert_eq!(
            steps,
            "render, is_proven, is_live, validate, swap, check_live, apply, verify new, commit new"
        );
    }

    #[tokio::test]
    async fn a_current_artifact_is_only_verified() {
        let mut fake = Fake::new(&[]);
        fake.live = true;
        let (result, steps) = fake.run().await;
        assert!(!result.unwrap().changed);
        assert_eq!(steps, "render, is_proven, is_live, verify new");
    }

    #[tokio::test]
    async fn a_current_artifact_that_is_not_in_effect_is_applied_again() {
        let mut fake = Fake::new(&["verify new"]);
        fake.live = true;
        let (result, steps) = fake.run().await;
        assert!(result.unwrap().changed);
        assert!(
            steps.ends_with("apply, verify new, commit new"),
            "steps: {steps}"
        );
    }

    #[tokio::test]
    async fn every_failure_ends_in_the_right_rollback() {
        let restored = "restore, commit old";
        let reapplied = "restore, check_live, apply, verify old, commit old";
        for (failing, rollback, last_steps) in [
            ("render", Rollback::NotNeeded, "render"),
            ("is_proven", Rollback::NotNeeded, "is_proven"),
            ("is_live", Rollback::NotNeeded, "is_live"),
            ("validate", Rollback::NotNeeded, "validate"),
            ("swap", Rollback::Done, restored),
            ("check_live", Rollback::Done, restored),
            ("apply", Rollback::Done, reapplied),
            ("verify new", Rollback::Done, reapplied),
            ("commit new", Rollback::Done, reapplied),
        ] {
            let (result, steps) = Fake::new(&[failing]).run().await;
            let failure = result.unwrap_err();
            assert_eq!(failure.error, error(failing));
            assert_eq!(failure.rollback, rollback, "{failing}");
            let expected = if rollback == Rollback::NotNeeded {
                last_steps.to_owned()
            } else {
                format!("{failing}, {last_steps}")
            };
            assert!(steps.ends_with(&expected), "{failing}: {steps}");
        }
    }

    #[tokio::test]
    async fn a_failed_rollback_keeps_the_original_error() {
        for failing in ["restore", "apply", "verify old", "commit old"] {
            // For `apply`, the first failure is that of the new artifact.
            let first = if failing == "apply" {
                "apply"
            } else {
                "verify new"
            };
            let (result, _) = Fake::new(&[first, failing]).run().await;
            let failure = result.unwrap_err();
            assert_eq!(failure.error, error(first));
            assert_eq!(failure.rollback, Rollback::Failed(Box::new(error(failing))));
        }
    }

    /// The reload of the rollback succeeded, so the service left what it served before, and then
    /// does not serve the last known good artifact either.
    #[tokio::test]
    async fn a_rollback_that_is_not_served_leaves_nothing_known_to_be_served() {
        for (failing, unserved) in [
            (["apply", "verify old"], true),
            (["verify new", "verify old"], true),
            (["verify new", "check_live"], false),
        ] {
            let (result, _) = Fake::new(&failing).run().await;
            assert_eq!(result.unwrap_err().unserved, unserved, "{failing:?}");
        }
        // A reload that fails leaves the service as it was.
        let mut fake = Fake::new(&["apply", "apply"]);
        fake.proven = true;
        let (result, _) = fake.run().await;
        assert!(!result.unwrap_err().unserved);
    }

    /// The service may use an artifact from an earlier run, so putting the file back is not enough.
    #[tokio::test]
    async fn an_unproven_service_is_always_applied_and_verified_on_rollback() {
        for failing in ["swap", "check_live"] {
            let mut fake = Fake::new(&[failing]);
            fake.proven = false;
            let (result, steps) = fake.run().await;
            assert_eq!(result.unwrap_err().rollback, Rollback::Done);
            let expected = "restore, check_live, apply, verify old, commit old";
            assert!(steps.ends_with(expected), "{failing}: {steps}");
        }
    }

    #[tokio::test]
    async fn a_rollback_does_not_restart_into_a_rejected_configuration() {
        let mut fake = Fake::new(&["check_live", "check_live"]);
        fake.proven = false;
        let (result, steps) = fake.run().await;
        let rollback = result.unwrap_err().rollback;
        assert_eq!(rollback, Rollback::Failed(Box::new(error("check_live"))));
        assert!(steps.ends_with("restore, check_live"), "{steps}");
    }

    #[tokio::test]
    async fn the_failed_artifact_is_not_applied_a_second_time() {
        let mut fake = Fake::new(&["verify new"]);
        fake.previous = NEW;
        let (result, steps) = fake.run().await;
        assert!(matches!(result.unwrap_err().rollback, Rollback::Failed(_)));
        assert!(steps.ends_with("verify new, restore"), "steps: {steps}");
    }

    #[test]
    fn the_hash_is_that_of_sha256sum() {
        assert_eq!(
            Artifact::new("abc").hash(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
