//! One lane per subsystem: when it runs, and for which changes.

use std::ops::{Index, IndexMut};
use std::sync::Arc;

use tokio::time::Instant;

use super::pipeline::{DesiredState, Subsystem};
use super::scheduler::{Cause, Ended, Schedule};
use crate::config::NetworkConfig;
use crate::events::{Event, SubsystemId};
use crate::service::units;

/// One subsystem. Lanes run independently of each other.
pub(super) struct Lane {
    pub(super) subsystem: Arc<dyn Subsystem>,
    schedule: Schedule,
    /// The revision at which what the subsystem renders from last changed.
    input_revision: u64,
}

impl Lane {
    /// When to run next. `None` while running, or if there is nothing to do.
    pub(super) fn due(&self, network: &NetworkConfig) -> Option<Instant> {
        self.schedule.due(self.subsystem.min_interval(network))
    }

    pub(super) fn start(&mut self) -> Cause {
        self.schedule.start()
    }

    pub(super) fn finish(&mut self, now: Instant, ended: Ended) {
        self.schedule.finish(now, ended);
    }

    pub(super) fn is_running(&self) -> bool {
        self.schedule.is_running()
    }
}

pub(super) struct Lanes(Vec<Lane>);

impl Lanes {
    /// `revision` is that of the loaded state: whatever it changed, it has to be applied.
    pub(super) fn new(subsystems: Vec<Arc<dyn Subsystem>>, revision: u64) -> Self {
        let lane = |subsystem| Lane {
            subsystem,
            schedule: Schedule::default(),
            input_revision: revision,
        };
        Self(subsystems.into_iter().map(lane).collect())
    }

    pub(super) fn len(&self) -> usize {
        self.0.len()
    }

    pub(super) fn iter(&self) -> std::slice::Iter<'_, Lane> {
        self.0.iter()
    }

    pub(super) fn input_revisions(&self) -> impl Iterator<Item = (SubsystemId, u64)> {
        self.0
            .iter()
            .map(|lane| (lane.subsystem.id(), lane.input_revision))
    }

    /// Asks every lane to run.
    pub(super) fn request_all(&mut self, now: Instant) {
        for lane in &mut self.0 {
            lane.schedule.request(now);
        }
    }

    /// Records the change that led to `revision`, and asks the lanes whose input it changed to run.
    /// The others are left alone, also those that wait for a retry.
    pub(super) fn changed(
        &mut self,
        before: &DesiredState,
        after: &DesiredState,
        revision: u64,
        now: Instant,
    ) {
        for lane in &mut self.0 {
            if lane.subsystem.input_changed(before, after) {
                lane.input_revision = revision;
                lane.schedule.request(now);
            }
        }
    }

    /// Asks the lane of `subsystem` to run for a user who asked, and returns whether a run of it
    /// is in progress, which then does not count.
    pub(super) fn request_again(&mut self, subsystem: SubsystemId, now: Instant) -> bool {
        let lane = self.0.iter_mut().find(|l| l.subsystem.id() == subsystem);
        let Some(lane) = lane else { return false };
        lane.subsystem.requested_by_user();
        lane.schedule.request(now);
        lane.schedule.is_running()
    }

    /// Tells every subsystem that the user asked for the runs that follow.
    pub(super) fn requested_by_user(&self) {
        for lane in &self.0 {
            lane.subsystem.requested_by_user();
        }
    }

    pub(super) fn audit(&mut self, now: Instant) {
        for lane in &mut self.0 {
            lane.schedule.audit(now);
        }
    }
}

impl Index<usize> for Lanes {
    type Output = Lane;

    fn index(&self, index: usize) -> &Lane {
        &self.0[index]
    }
}

impl IndexMut<usize> for Lanes {
    fn index_mut(&mut self, index: usize) -> &mut Lane {
        &mut self.0[index]
    }
}

/// The unit whose configuration the subsystem generates.
pub(super) fn unit_of(subsystem: SubsystemId) -> &'static str {
    match subsystem {
        SubsystemId::Dns => units::DNSMASQ,
        SubsystemId::Proxy => units::CADDY,
    }
}

/// What to report after an apply that changed something.
pub(super) fn service_event(subsystem: SubsystemId) -> Event {
    let unit = unit_of(subsystem).to_owned();
    match subsystem {
        SubsystemId::Dns => Event::ServiceRestarted { subsystem, unit },
        SubsystemId::Proxy => Event::ServiceReloaded { subsystem, unit },
    }
}

/// Whether a unit with this `ActiveState` serves.
pub(super) fn is_serving(active_state: &str) -> bool {
    ["active", "reloading", "refreshing"].contains(&active_state)
}
