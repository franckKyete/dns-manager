//! The render, validate, swap, apply, verify, and roll back sequence.

use std::collections::BTreeMap;
use std::fmt;
use std::net::Ipv4Addr;

use async_trait::async_trait;
use sha2::{Digest, Sha256};

use crate::config::DnsConfig;
use crate::domain::hostname::Hostname;
use crate::domain::zone::TlsMode;
use crate::error::{DaemonError, ErrorCode, Result};
use crate::events::SubsystemId;

/// The part of the Desired State that Managed Artifacts are rendered from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesiredState {
    pub advertised_address: Ipv4Addr,
    pub zones: BTreeMap<Hostname, TlsMode>,
    pub dns: DnsConfig,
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

    /// Equal states give equal artifacts.
    async fn render(&self, desired: &DesiredState) -> Result<Artifact>;

    /// Whether `artifact` is live on disk, was committed, and its service is up.
    async fn is_current(&self, artifact: &Artifact) -> Result<bool>;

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

    /// Records the live `artifact` as the last known good one.
    async fn commit(&self, artifact: &Artifact) -> Result<()>;

    /// Makes the last known good artifact the live one again, without telling the service, and
    /// returns it. Without one, removes the live artifact and returns an empty one.
    async fn restore(&self) -> Result<Artifact>;
}

/// The artifact is live, and the service was seen to use it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    pub artifact_hash: String,
    /// `false` if that was already so, and nothing was touched.
    pub changed: bool,
}

/// Why the artifact is not in use, and what is in use instead.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{error}")]
pub struct Failure {
    /// What went wrong first, whatever became of the rollback.
    pub error: DaemonError,
    pub rollback: Rollback,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rollback {
    /// It failed before anything live was touched.
    NotNeeded,
    /// The last known good artifact is live again. If the service had been touched, it was also
    /// seen to use that artifact.
    Done,
    /// The service may be down, or may use either artifact.
    Failed(DaemonError),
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
    let untouched = |error| Failure {
        error,
        rollback: Rollback::NotNeeded,
    };
    let artifact = subsystem.render(desired).await.map_err(untouched)?;
    let applied = |changed| Applied {
        artifact_hash: artifact.hash(),
        changed,
    };
    if subsystem.is_current(&artifact).await.map_err(untouched)? {
        match subsystem.verify(&artifact).await {
            Ok(()) => return Ok(applied(false)),
            Err(error) => tracing::warn!(
                subsystem = %subsystem.id(),
                %error,
                "the live configuration is not in effect, applying it again"
            ),
        }
    }
    subsystem.validate(&artifact).await.map_err(untouched)?;

    let mut service_touched = false;
    match install(subsystem, &artifact, &mut service_touched).await {
        Ok(()) => Ok(applied(true)),
        Err(error) => {
            let rollback = match roll_back(subsystem, &artifact, service_touched).await {
                Ok(()) => Rollback::Done,
                Err(error) => Rollback::Failed(error),
            };
            Err(Failure { error, rollback })
        }
    }
}

async fn install(
    subsystem: &dyn Subsystem,
    artifact: &Artifact,
    service_touched: &mut bool,
) -> Result<()> {
    subsystem.swap(artifact).await?;
    subsystem.check_live().await?;
    *service_touched = true;
    subsystem.apply().await?;
    subsystem.verify(artifact).await?;
    subsystem.commit(artifact).await
}

async fn roll_back(
    subsystem: &dyn Subsystem,
    failed: &Artifact,
    service_touched: bool,
) -> Result<()> {
    let previous = subsystem.restore().await?;
    if !service_touched {
        return Ok(());
    }
    if previous == *failed {
        // Applying the same again would only interrupt the service once more.
        return Err(DaemonError::new(
            ErrorCode::ApplyFailed,
            "the last known good configuration is the one that failed",
        ));
    }
    subsystem.apply().await?;
    subsystem.verify(&previous).await
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    const NEW: &str = "new";
    const OLD: &str = "old";

    /// Records the steps, and fails those listed. A step is listed once per failure.
    struct Fake {
        current: bool,
        previous: &'static str,
        failing: Mutex<Vec<&'static str>>,
        steps: Mutex<Vec<String>>,
    }

    impl Fake {
        fn new(failing: &[&'static str]) -> Self {
            Self {
                current: false,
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
        async fn render(&self, _: &DesiredState) -> Result<Artifact> {
            self.step("render").map(|()| Artifact::new(NEW))
        }
        async fn is_current(&self, _: &Artifact) -> Result<bool> {
            self.step("is_current").map(|()| self.current)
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
        async fn commit(&self, _: &Artifact) -> Result<()> {
            self.step("commit")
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
            "render, is_current, validate, swap, check_live, apply, verify new, commit"
        );
    }

    #[tokio::test]
    async fn a_current_artifact_is_only_verified() {
        let mut fake = Fake::new(&[]);
        fake.current = true;
        let (result, steps) = fake.run().await;
        assert!(!result.unwrap().changed);
        assert_eq!(steps, "render, is_current, verify new");
    }

    #[tokio::test]
    async fn a_current_artifact_that_is_not_in_effect_is_applied_again() {
        let mut fake = Fake::new(&["verify new"]);
        fake.current = true;
        let (result, steps) = fake.run().await;
        assert!(result.unwrap().changed);
        assert!(
            steps.ends_with("apply, verify new, commit"),
            "steps: {steps}"
        );
    }

    #[tokio::test]
    async fn every_failure_ends_in_the_right_rollback() {
        let restored = "restore";
        let reapplied = "restore, apply, verify old";
        for (failing, rollback, last_steps) in [
            ("render", Rollback::NotNeeded, "render"),
            ("is_current", Rollback::NotNeeded, "is_current"),
            ("validate", Rollback::NotNeeded, "validate"),
            ("swap", Rollback::Done, restored),
            ("check_live", Rollback::Done, restored),
            ("apply", Rollback::Done, reapplied),
            ("verify new", Rollback::Done, reapplied),
            ("commit", Rollback::Done, reapplied),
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
        for failing in ["restore", "apply", "verify old"] {
            // For `apply`, the first failure is that of the new artifact.
            let first = if failing == "apply" {
                "apply"
            } else {
                "verify new"
            };
            let (result, _) = Fake::new(&[first, failing]).run().await;
            let failure = result.unwrap_err();
            assert_eq!(failure.error, error(first));
            assert_eq!(failure.rollback, Rollback::Failed(error(failing)));
        }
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
