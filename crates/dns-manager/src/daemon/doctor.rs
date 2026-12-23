//! Running the doctor for the control socket.

use std::sync::{Arc, Mutex, PoisonError};

use dns_manager_core::diagnostics::doctor::{Doctor, DoctorReport};
use futures::FutureExt;
use futures::future::{BoxFuture, Shared, WeakShared};

type Work = BoxFuture<'static, Arc<DoctorReport>>;

/// Lets everybody who asks at the same time wait for the same run, so that no number of callers
/// makes the daemon work harder.
#[derive(Clone)]
pub struct SharedDoctor {
    doctor: Doctor,
    /// It ends early when the last caller goes away.
    current: Arc<Mutex<Option<WeakShared<Work>>>>,
}

impl SharedDoctor {
    pub fn new(doctor: Doctor) -> Self {
        Self {
            doctor,
            current: Arc::default(),
        }
    }

    /// The report of the run in progress, or else of a new one.
    pub async fn run(&self) -> Arc<DoctorReport> {
        self.join().await
    }

    fn join(&self) -> Shared<Work> {
        let mut current = self.current.lock().unwrap_or_else(PoisonError::into_inner);
        let running = current.as_ref().and_then(WeakShared::upgrade);
        // A finished run may say what was wrong before the caller corrected it.
        if let Some(run) = running.filter(|run| run.peek().is_none()) {
            return run;
        }
        let doctor = self.doctor.clone();
        let run = async move { Arc::new(doctor.run().await) }.boxed().shared();
        *current = run.downgrade();
        run
    }
}

#[cfg(test)]
mod tests {
    use dns_manager_core::config::Config;
    use dns_manager_core::diagnostics::status::StatusPublisher;
    use dns_manager_core::dns::verify::Verifier;
    use dns_manager_core::paths::Paths;
    use dns_manager_core::service::testing::FakeUnits;
    use time::OffsetDateTime;
    use tokio::sync::watch;

    use super::*;

    #[tokio::test]
    async fn callers_share_a_run_but_not_an_old_report() {
        let root = tempfile::tempdir().unwrap();
        let started_at = OffsetDateTime::UNIX_EPOCH;
        let status = StatusPublisher::new("1", started_at, Default::default(), "n");
        let config = watch::Sender::new(Arc::new(Config::default()));
        let doctor = SharedDoctor::new(Doctor {
            paths: Paths::with_root(root.path()),
            units: Arc::new(FakeUnits::default()),
            status: status.subscribe(),
            config: config.subscribe(),
            verifier: Verifier::with_server(([127, 0, 0, 1], 1).into(), Default::default()),
        });
        let (first, second) = tokio::join!(doctor.run(), doctor.run());
        assert!(Arc::ptr_eq(&first, &second));

        let finished = doctor.join();
        let old = finished.clone().await;
        assert!(!Arc::ptr_eq(&old, &doctor.run().await));

        // Its only caller goes away before the end.
        drop(doctor.join());
        assert_eq!(doctor.run().await.checks.len(), 8);
    }
}
