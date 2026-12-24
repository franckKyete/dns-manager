//! Coalescing, rate limiting, and retries of the runs of one subsystem.

use std::time::Duration;

use tokio::time::Instant;

use super::backoff::Backoff;

/// A burst of changes ends when none came for this long.
const QUIET: Duration = Duration::from_millis(200);
/// A burst that does not end is cut off here.
const LONGEST_BURST: Duration = Duration::from_millis(500);

/// Decides when one subsystem runs next. It has no clock and no timers of its own.
#[derive(Debug, Default)]
pub(super) struct Schedule {
    running: bool,
    burst: Option<Burst>,
    retry_at: Option<Instant>,
    audit_since: Option<Instant>,
    /// The end of the last run that changed something or failed, so the service may have restarted.
    disturbed_at: Option<Instant>,
    backoff: Backoff,
}

#[derive(Debug, Clone, Copy)]
struct Burst {
    first: Instant,
    last: Instant,
}

/// Why a run starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Cause {
    /// A request, or a retry of a failed run.
    Change,
    /// Only the audit. It is not worth reporting unless it finds something.
    Audit,
}

/// How a run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Ended {
    Unchanged,
    Changed,
    Failed,
}

impl Schedule {
    /// Asks for a run because of a change. Changes that arrive together share one run.
    ///
    /// This does not wait for the backoff: a change may be what fixes the failure.
    pub(super) fn request(&mut self, now: Instant) {
        let first = self.burst.map_or(now, |burst| burst.first);
        self.burst = Some(Burst { first, last: now });
    }

    /// Asks for a run to look for drift, unless one is running or planned anyway.
    pub(super) fn audit(&mut self, now: Instant) {
        if !self.running && self.burst.is_none() && self.retry_at.is_none() {
            self.audit_since.get_or_insert(now);
        }
    }

    /// When to run next. `None` while running, or if there is nothing to do.
    pub(super) fn due(&self, min_interval: Duration) -> Option<Instant> {
        if self.running {
            return None;
        }
        let burst = self
            .burst
            .map(|burst| (burst.last + QUIET).min(burst.first + LONGEST_BURST));
        let due = [burst, self.retry_at, self.audit_since]
            .into_iter()
            .flatten()
            .min()?;
        // systemd refuses a service that restarts too often, and then it stays down.
        let earliest = self.disturbed_at.map(|at| at + min_interval);
        Some(earliest.map_or(due, |earliest| due.max(earliest)))
    }

    /// A run starts now, and covers everything asked for so far.
    pub(super) fn start(&mut self) -> Cause {
        self.running = true;
        self.audit_since = None;
        let burst = self.burst.take().is_some();
        let retry = self.retry_at.take().is_some();
        if burst || retry {
            Cause::Change
        } else {
            Cause::Audit
        }
    }

    pub(super) fn finish(&mut self, now: Instant, ended: Ended) {
        self.running = false;
        if ended != Ended::Unchanged {
            self.disturbed_at = Some(now);
        }
        if ended == Ended::Failed {
            self.retry_at = Some(now + self.backoff.fail());
        } else {
            self.backoff.reset();
        }
    }

    pub(super) fn is_running(&self) -> bool {
        self.running
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: Duration = Duration::from_secs(5);

    fn ms(ms: u64) -> Duration {
        Duration::from_millis(ms)
    }

    #[test]
    fn a_burst_ends_after_a_quiet_time_or_at_the_cap() {
        let start = Instant::now();
        let mut schedule = Schedule::default();
        assert_eq!(schedule.due(MIN), None);
        schedule.request(start);
        assert_eq!(schedule.due(MIN), Some(start + ms(200)));
        schedule.request(start + ms(150));
        assert_eq!(schedule.due(MIN), Some(start + ms(350)));
        for at in [300, 400, 499] {
            schedule.request(start + ms(at));
        }
        assert_eq!(schedule.due(MIN), Some(start + ms(500)));
        assert_eq!(schedule.start(), Cause::Change);
        assert_eq!(schedule.due(MIN), None);
    }

    #[test]
    fn a_change_during_a_run_leads_to_another_run_after_the_minimum_interval() {
        let start = Instant::now();
        let mut schedule = Schedule::default();
        schedule.request(start);
        schedule.start();
        schedule.request(start + ms(100));
        assert_eq!(schedule.due(MIN), None);
        schedule.finish(start + ms(900), Ended::Changed);
        assert_eq!(schedule.due(MIN), Some(start + ms(900) + MIN));
    }

    #[test]
    fn a_run_that_changed_nothing_does_not_hold_up_the_next() {
        let start = Instant::now();
        let mut schedule = Schedule::default();
        schedule.audit(start);
        assert_eq!(schedule.due(MIN), Some(start));
        assert_eq!(schedule.start(), Cause::Audit);
        schedule.finish(start, Ended::Unchanged);
        schedule.request(start);
        assert_eq!(schedule.due(MIN), Some(start + QUIET));
    }

    #[test]
    fn retries_back_off_but_never_come_faster_than_the_minimum_interval() {
        let mut now = Instant::now();
        let mut schedule = Schedule::default();
        schedule.request(now);
        let mut waits = Vec::new();
        for _ in 0..7 {
            assert_eq!(schedule.start(), Cause::Change);
            schedule.finish(now, Ended::Failed);
            // The audit has nothing to add to a planned retry.
            schedule.audit(now);
            let due = schedule.due(MIN).unwrap();
            waits.push((due - now).as_secs());
            now = due;
        }
        assert_eq!(waits, [5, 5, 5, 8, 16, 32, 60]);

        // A change does not wait for the backoff, but does not start it over either.
        schedule.start();
        schedule.finish(now, Ended::Failed);
        schedule.request(now);
        assert_eq!(schedule.due(MIN), Some(now + MIN));
        schedule.start();
        schedule.finish(now, Ended::Failed);
        assert_eq!(schedule.due(MIN), Some(now + ms(60_000)));

        schedule.start();
        schedule.finish(now, Ended::Changed);
        assert_eq!(schedule.due(MIN), None);
        schedule.request(now);
        schedule.start();
        schedule.finish(now, Ended::Failed);
        assert_eq!(schedule.due(Duration::ZERO), Some(now + ms(1000)));
    }
}
