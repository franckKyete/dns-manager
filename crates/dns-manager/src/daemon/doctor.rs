//! Running the doctor for the control socket.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use dns_manager_core::diagnostics::doctor::{Doctor, DoctorReport};
use futures::FutureExt;
use futures::future::{BoxFuture, Shared, WeakShared};

type Work = BoxFuture<'static, Arc<DoctorReport>>;

/// Lets everybody who asks during a run wait for the next one together, so that no number of
/// callers makes the daemon work harder.
///
/// They cannot have the result of the run in progress, which may have looked before they corrected
/// something.
#[derive(Clone)]
pub struct SharedDoctor {
    doctor: Doctor,
    latest: Arc<Mutex<Option<Run>>>,
}

struct Run {
    /// It ends early when the last caller goes away.
    report: WeakShared<Work>,
    started: Arc<AtomicBool>,
}

impl SharedDoctor {
    /// The most that [`run`](Self::run) can take, with a run in progress to wait for.
    pub const LIMIT: Duration = Doctor::RUN_LIMIT.saturating_mul(2);

    pub fn new(doctor: Doctor) -> Self {
        Self {
            doctor,
            latest: Arc::default(),
        }
    }

    /// The report of a run that starts after this call.
    pub async fn run(&self) -> Arc<DoctorReport> {
        self.join().await
    }

    fn join(&self) -> Shared<Work> {
        let mut latest = self.latest.lock().unwrap_or_else(PoisonError::into_inner);
        let previous = latest
            .as_ref()
            .and_then(|run| Some((run.report.upgrade()?, run.started.load(Ordering::SeqCst))));
        let in_progress = match previous {
            Some((next, false)) => return next,
            Some((current, true)) => Some(current),
            None => None,
        };
        let started = Arc::new(AtomicBool::new(false));
        let starts = started.clone();
        let doctor = self.doctor.clone();
        let work = async move {
            if let Some(current) = in_progress {
                current.await;
            }
            starts.store(true, Ordering::SeqCst);
            Arc::new(doctor.run().await)
        };
        let run = work.boxed().shared();
        *latest = run.downgrade().map(|report| Run { report, started });
        run
    }
}

#[cfg(test)]
mod tests {
    use dns_manager_core::config::Config;
    use dns_manager_core::diagnostics::status::StatusPublisher;
    use dns_manager_core::dns::verify::Verifier;
    use dns_manager_core::paths::Paths;
    use dns_manager_core::proxy::proof::Proof;
    use dns_manager_core::reconcile::KernelNetwork;
    use dns_manager_core::service::testing::FakeUnits;
    use time::OffsetDateTime;
    use tokio::sync::watch;
    use tokio::time::{Instant, sleep};

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn callers_during_a_run_share_the_next_one() {
        let root = tempfile::tempdir().unwrap();
        let started_at = OffsetDateTime::UNIX_EPOCH;
        let status = StatusPublisher::new("1", started_at, Default::default(), "n");
        let config = watch::Sender::new(Arc::new(Config::default()));
        // It never answers, so a run takes as long as the doctor waits.
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let server = silent.local_addr().unwrap();
        let doctor = SharedDoctor::new(Doctor {
            paths: Paths::with_root(root.path()),
            units: Arc::new(FakeUnits::default()),
            network: Arc::new(KernelNetwork),
            status: status.subscribe(),
            config: config.subscribe(),
            verifier: Verifier::with_server(server, Doctor::ANSWER_TIMEOUT),
            routes: watch::Sender::default().subscribe(),
            proof: Proof::with_server(server, Doctor::ANSWER_TIMEOUT),
        });
        let ask = || {
            let doctor = doctor.clone();
            tokio::spawn(async move { doctor.run().await })
        };
        let first = ask();
        sleep(Duration::from_secs(1)).await;
        let late: Vec<_> = (0..3).map(|_| ask()).collect();
        sleep(Duration::from_secs(1)).await;
        let asked = Instant::now();
        let later = ask();

        let first = first.await.unwrap();
        let next = later.await.unwrap();
        assert!(asked.elapsed() <= SharedDoctor::LIMIT);
        assert!(!Arc::ptr_eq(&first, &next));
        for report in late {
            assert!(Arc::ptr_eq(&report.await.unwrap(), &next));
        }
        assert!(!Arc::ptr_eq(&next, &doctor.run().await), "an old report");

        // The only caller goes away before the end.
        drop(doctor.join());
        assert_eq!(doctor.run().await.checks.len(), 11);
    }
}
