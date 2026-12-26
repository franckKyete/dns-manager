//! Broadcast bus for events.

use std::path::Path;

use tokio::sync::broadcast::{self, error::RecvError};
use tracing::{debug, error, info, warn};

use super::types::Event;

/// Events a subscriber can fall behind by before it starts missing the oldest ones.
const CAPACITY: usize = 256;

/// Publishes events to every subscriber. Clones share one bus.
#[derive(Debug, Clone)]
pub struct EventBus {
    sender: broadcast::Sender<Event>,
}

impl Default for EventBus {
    fn default() -> Self {
        Self::with_capacity(CAPACITY)
    }
}

impl EventBus {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            sender: broadcast::Sender::new(capacity),
        }
    }

    /// Logs the event and hands it to all current subscribers.
    ///
    /// Never waits, whatever the subscribers do, and succeeds without any. Callers do not log the
    /// same fact again.
    pub fn publish(&self, event: Event) {
        log(&event);
        // The only error is "no subscribers", which is a normal situation.
        let _ = self.sender.send(event);
    }

    /// Receives the events published from now on.
    pub fn subscribe(&self) -> EventStream {
        EventStream {
            receiver: self.sender.subscribe(),
        }
    }
}

/// What a subscriber receives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivery {
    Event(Event),
    /// The subscriber was too slow and this many events are gone. The next delivery is the oldest
    /// event still available. Re-read the status snapshot to catch up.
    Missed(u64),
}

/// One subscription to an [`EventBus`].
#[derive(Debug)]
pub struct EventStream {
    receiver: broadcast::Receiver<Event>,
}

impl EventStream {
    /// Waits for the next delivery. `None` means every [`EventBus`] handle is gone.
    ///
    /// Cancel safe: dropping the future loses nothing.
    pub async fn next(&mut self) -> Option<Delivery> {
        match self.receiver.recv().await {
            Ok(event) => Some(Delivery::Event(event)),
            Err(RecvError::Lagged(missed)) => Some(Delivery::Missed(missed)),
            Err(RecvError::Closed) => None,
        }
    }
}

fn log(event: &Event) {
    match event {
        Event::AddressChanged { old, new, reason } => {
            let old = old.map(tracing::field::display);
            info!(old, %new, reason, "advertised address changed");
        }
        Event::ConfigReloaded => info!("configuration reloaded"),
        Event::ApplyStarted {
            subsystem,
            revision,
        } => debug!(%subsystem, revision, "apply started"),
        Event::Applied {
            subsystem,
            revision,
        } => info!(%subsystem, revision, "applied"),
        Event::ApplyFailed {
            subsystem,
            revision,
            error,
        } => {
            let hint = error.hint.as_deref();
            error!(%subsystem, revision, code = %error.code, %error, hint, "apply failed");
        }
        Event::RolledBack {
            subsystem,
            revision,
        } => warn!(%subsystem, revision, "rolled back to the previous configuration"),
        Event::ServiceRestarted { subsystem, unit } => info!(%subsystem, unit, "service restarted"),
        Event::ServiceReloaded { subsystem, unit } => info!(%subsystem, unit, "service reloaded"),
        Event::StateRecovered {
            restored_from,
            quarantined,
        } => {
            let quarantined = quarantined.as_deref().map(Path::display);
            let quarantined = quarantined.map(tracing::field::display);
            match restored_from {
                Some(backup) => error!(
                    backup = %backup.display(),
                    quarantined,
                    "state file was unusable, loaded a backup"
                ),
                None => error!(
                    quarantined,
                    "state file and its backups were unusable, started with empty state"
                ),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::SubsystemId;

    fn applied(revision: u64) -> Event {
        Event::Applied {
            subsystem: SubsystemId::Dns,
            revision,
        }
    }

    #[tokio::test]
    async fn every_subscriber_receives_every_event_in_order() {
        let bus = EventBus::default();
        let mut subscribers = [bus.subscribe(), bus.subscribe()];
        bus.publish(applied(1));
        bus.clone().publish(applied(2));
        drop(bus);

        for subscriber in &mut subscribers {
            assert_eq!(subscriber.next().await, Some(Delivery::Event(applied(1))));
            assert_eq!(subscriber.next().await, Some(Delivery::Event(applied(2))));
            assert_eq!(subscriber.next().await, None);
        }
    }

    #[tokio::test]
    async fn a_slow_subscriber_learns_what_it_missed_and_affects_nobody() {
        let bus = EventBus::with_capacity(4);
        let mut slow = bus.subscribe();
        let mut fast = bus.subscribe();
        // `publish` is not async, so finishing this loop at all shows it never waits.
        for revision in 1..=10 {
            bus.publish(applied(revision));
            assert_eq!(fast.next().await, Some(Delivery::Event(applied(revision))));
        }

        assert_eq!(slow.next().await, Some(Delivery::Missed(6)));
        for revision in 7..=10 {
            assert_eq!(slow.next().await, Some(Delivery::Event(applied(revision))));
        }
    }

    #[tokio::test]
    async fn publishing_without_subscribers_is_fine_and_not_replayed() {
        let bus = EventBus::default();
        bus.publish(applied(1));
        let mut late = bus.subscribe();
        bus.publish(applied(2));
        assert_eq!(late.next().await, Some(Delivery::Event(applied(2))));
    }
}
