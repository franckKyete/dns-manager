//! The status read-model.
//!
//! The Reconciler owns the only [`StatusPublisher`]. Everyone else holds a `watch::Receiver` and
//! reads the latest immutable [`StatusSnapshot`], so no request handler waits for the writer.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::sync::watch;
use uuid::Uuid;

use crate::domain::hostname::Hostname;
use crate::error::DaemonError;
use crate::events::SubsystemId;

/// Everything the status view shows, at one moment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusSnapshot {
    pub daemon: DaemonStatus,
    pub node: NodeStatus,
    pub zones: Vec<ZoneStatus>,
    pub subsystems: Subsystems,
    pub routes: RouteCounts,
    /// Ordered by id, at most one per id.
    pub warnings: Vec<Warning>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub state: DaemonState,
    pub version: String,
    /// Published instead of an uptime, which would be stale as soon as it is written.
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: OffsetDateTime,
    /// The revision of the Desired State.
    pub revision: u64,
}

impl DaemonStatus {
    /// Time since the daemon started. Zero if the clock was set back behind the start.
    pub fn uptime(&self, now: OffsetDateTime) -> Duration {
        (now - self.started_at).try_into().unwrap_or_default()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DaemonState {
    /// The Applied State matches the Desired State.
    Ready,
    /// The Desired State is not fully applied yet.
    Reconciling,
    /// Something needs attention; at least one warning says what.
    Degraded,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeStatus {
    pub id: Uuid,
    pub name: String,
    /// `None` until the first selection.
    pub advertised_address: Option<IpAddr>,
    /// Why this address was selected.
    pub reason: Option<String>,
    /// Why the address is not usable from the LAN, if it is not.
    pub degraded_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneStatus {
    pub name: Hostname,
    pub advertised_address: Option<IpAddr>,
    pub dns: ZoneDnsState,
}

/// Whether dnsmasq answers for a Zone as the Desired State says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ZoneDnsState {
    /// Applied and verified.
    Applied,
    /// Waiting for an apply.
    Pending,
    /// The last apply failed, or dnsmasq is not active.
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Subsystems {
    pub dns: SubsystemStatus,
}

impl Subsystems {
    fn iter(&self) -> impl Iterator<Item = (SubsystemId, &SubsystemStatus)> {
        [(SubsystemId::Dns, &self.dns)].into_iter()
    }

    fn get_mut(&mut self, id: SubsystemId) -> &mut SubsystemStatus {
        match id {
            SubsystemId::Dns => &mut self.dns,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SubsystemStatus {
    /// The last revision applied successfully. A failed apply does not change it.
    pub applied_revision: Option<u64>,
    /// Hash of the Managed Artifacts of `applied_revision`.
    pub artifact_hash: Option<String>,
    /// `None` until the first apply finishes.
    pub last_result: Option<ApplyResult>,
    /// Set exactly when `last_result` is a failure.
    pub last_error: Option<DaemonError>,
    /// The `ActiveState` that systemd reports for the unit. `None` when unknown.
    pub unit_state: Option<String>,
}

impl SubsystemStatus {
    fn failed(&self) -> bool {
        matches!(
            self.last_result,
            Some(ApplyResult::Failed | ApplyResult::RolledBack)
        )
    }

    /// The unit state, if it is one in which the service does not serve.
    fn inactive_unit_state(&self) -> Option<&str> {
        let serving = ["active", "reloading", "refreshing"];
        self.unit_state
            .as_deref()
            .filter(|state| !serving.contains(state))
    }
}

/// Outcome of an apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ApplyResult {
    Applied,
    /// Failed without a completed rollback: nothing was swapped, or the rollback failed too.
    Failed,
    /// Failed, and the previous configuration is live again.
    RolledBack,
}

/// Number of routes in each state. All zero until routes can be registered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RouteCounts {
    pub pending: u64,
    pub healthy: u64,
    pub unhealthy: u64,
    pub failed: u64,
}

/// A condition the user should know about. It is listed for as long as it holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Warning {
    pub id: WarningId,
    pub message: String,
}

/// Machine-readable identity of a [`Warning`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WarningId {
    /// Derived: only loopback is advertised.
    NoLanAddress,
    /// Derived: the last apply of a subsystem failed.
    ApplyFailed,
    /// Derived: the unit of a subsystem is not active.
    UnitNotActive,
    /// Derived: a subsystem has not applied the current revision.
    RevisionBehind,
    /// Raised by the owner: devices may hold the old address; a DHCP reservation is advised.
    AddressChangedRecently,
    /// Raised by the owner: the changed `config.toml` is invalid and the previous one is in use.
    ConfigReloadFailed,
    /// Raised by the owner: the state file was unusable at startup.
    StateRecovered,
}

impl WarningId {
    const fn degrades(self) -> bool {
        match self {
            Self::NoLanAddress | Self::ApplyFailed | Self::UnitNotActive | Self::StateRecovered => {
                true
            }
            Self::RevisionBehind | Self::AddressChangedRecently | Self::ConfigReloadFailed => false,
        }
    }
}

/// The write side of the read-model. It has one owner and cannot be cloned.
#[derive(Debug)]
pub struct StatusPublisher {
    facts: StatusFacts,
    sender: watch::Sender<Arc<StatusSnapshot>>,
}

impl StatusPublisher {
    /// Starts in `reconciling`, with nothing applied and no address selected.
    pub fn new(
        version: impl Into<String>,
        started_at: OffsetDateTime,
        node_id: Uuid,
        node_name: impl Into<String>,
    ) -> Self {
        let facts = StatusFacts {
            version: version.into(),
            started_at,
            revision: 0,
            node: NodeStatus {
                id: node_id,
                name: node_name.into(),
                advertised_address: None,
                reason: None,
                degraded_reason: None,
            },
            zones: Vec::new(),
            subsystems: Subsystems::default(),
            raised: Vec::new(),
        };
        let sender = watch::Sender::new(Arc::new(facts.snapshot()));
        Self { facts, sender }
    }

    /// A reader. It sees the latest snapshot at once and is woken when a different one appears.
    pub fn subscribe(&self) -> watch::Receiver<Arc<StatusSnapshot>> {
        self.sender.subscribe()
    }

    /// Records new facts and publishes them as one snapshot.
    ///
    /// Readers never see the facts of one call apart, and are not woken if nothing changed.
    pub fn update(&mut self, record: impl FnOnce(&mut StatusFacts)) {
        record(&mut self.facts);
        let next = self.facts.snapshot();
        self.sender.send_if_modified(|current| {
            let changed = **current != next;
            if changed {
                *current = Arc::new(next);
            }
            changed
        });
    }
}

/// What the owner knows. The daemon state, the zone states, and most warnings follow from it.
#[derive(Debug)]
pub struct StatusFacts {
    version: String,
    started_at: OffsetDateTime,
    revision: u64,
    node: NodeStatus,
    zones: Vec<Hostname>,
    subsystems: Subsystems,
    raised: Vec<Warning>,
}

impl StatusFacts {
    /// Records the revision of the Desired State and the Zones it manages.
    pub fn set_desired(&mut self, revision: u64, zones: impl IntoIterator<Item = Hostname>) {
        self.revision = revision;
        self.zones = zones.into_iter().collect();
        self.zones.sort();
    }

    /// Records the selected Advertised Address. `degraded` says why the LAN cannot use it.
    pub fn set_address(
        &mut self,
        address: IpAddr,
        reason: impl Into<String>,
        degraded: Option<String>,
    ) {
        self.node.advertised_address = Some(address);
        self.node.reason = Some(reason.into());
        self.node.degraded_reason = degraded;
    }

    /// Records that `revision` is applied and verified.
    pub fn record_applied(
        &mut self,
        subsystem: SubsystemId,
        revision: u64,
        artifact_hash: impl Into<String>,
    ) {
        let status = self.subsystems.get_mut(subsystem);
        status.applied_revision = Some(revision);
        status.artifact_hash = Some(artifact_hash.into());
        status.last_result = Some(ApplyResult::Applied);
        status.last_error = None;
    }

    /// Records a failed apply. The applied revision stays what it was.
    pub fn record_failed(&mut self, subsystem: SubsystemId, error: DaemonError, rolled_back: bool) {
        let status = self.subsystems.get_mut(subsystem);
        status.last_result = Some(if rolled_back {
            ApplyResult::RolledBack
        } else {
            ApplyResult::Failed
        });
        status.last_error = Some(error);
    }

    /// Records systemd's `ActiveState` of the subsystem's unit, or `None` if it is unknown.
    pub fn set_unit_state(&mut self, subsystem: SubsystemId, active_state: Option<String>) {
        self.subsystems.get_mut(subsystem).unit_state = active_state;
    }

    /// Lists a warning until [`clear`](Self::clear), replacing one with the same id.
    ///
    /// Only for the ids that [`WarningId`] documents as raised by the owner.
    pub fn raise(&mut self, id: WarningId, message: impl Into<String>) {
        self.clear(id);
        self.raised.push(Warning {
            id,
            message: message.into(),
        });
    }

    pub fn clear(&mut self, id: WarningId) {
        self.raised.retain(|warning| warning.id != id);
    }

    fn snapshot(&self) -> StatusSnapshot {
        let warnings = self.warnings();
        StatusSnapshot {
            daemon: DaemonStatus {
                state: self.daemon_state(&warnings),
                version: self.version.clone(),
                started_at: self.started_at,
                revision: self.revision,
            },
            node: self.node.clone(),
            zones: self.zone_statuses(),
            subsystems: self.subsystems.clone(),
            routes: RouteCounts::default(),
            warnings,
        }
    }

    fn daemon_state(&self, warnings: &[Warning]) -> DaemonState {
        let up_to_date = self.node.advertised_address.is_some()
            && self.subsystems.iter().all(|(_, s)| self.is_current(s));
        if warnings.iter().any(|warning| warning.id.degrades()) {
            DaemonState::Degraded
        } else if up_to_date {
            DaemonState::Ready
        } else {
            DaemonState::Reconciling
        }
    }

    fn is_current(&self, subsystem: &SubsystemStatus) -> bool {
        subsystem.applied_revision == Some(self.revision)
    }

    fn zone_statuses(&self) -> Vec<ZoneStatus> {
        let subsystem = &self.subsystems.dns;
        let dns = if subsystem.failed() || subsystem.inactive_unit_state().is_some() {
            ZoneDnsState::Failed
        } else if self.is_current(subsystem) {
            ZoneDnsState::Applied
        } else {
            ZoneDnsState::Pending
        };
        let status = |name: &Hostname| ZoneStatus {
            name: name.clone(),
            advertised_address: self.node.advertised_address,
            dns,
        };
        self.zones.iter().map(status).collect()
    }

    fn warnings(&self) -> Vec<Warning> {
        let mut warnings = self.raised.clone();
        let mut add = |id, message| warnings.push(Warning { id, message });

        if let Some(reason) = &self.node.degraded_reason {
            add(WarningId::NoLanAddress, reason.clone());
        }
        for (id, subsystem) in self.subsystems.iter() {
            if let Some(error) = &subsystem.last_error {
                add(
                    WarningId::ApplyFailed,
                    format!("{id}: the last apply failed: {error}"),
                );
            }
            if let Some(state) = subsystem.inactive_unit_state() {
                add(
                    WarningId::UnitNotActive,
                    format!("{id}: the service is {state}"),
                );
            }
            if !self.is_current(subsystem) {
                let desired = self.revision;
                let message = match subsystem.applied_revision {
                    Some(applied) => {
                        format!("{id}: applied revision {applied} is behind desired {desired}")
                    }
                    None => format!("{id}: revision {desired} is not applied yet"),
                };
                add(WarningId::RevisionBehind, message);
            }
        }
        warnings.sort_by_key(|warning| warning.id);
        warnings
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::error::ErrorCode;

    const DNS: SubsystemId = SubsystemId::Dns;
    const LAN: &str = "192.168.1.20";

    fn publisher() -> StatusPublisher {
        let started_at = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        StatusPublisher::new("0.1.0", started_at, Uuid::nil(), "workstation")
    }

    /// Revision 4 applied, on a LAN address, with an active unit.
    fn ready() -> StatusPublisher {
        let mut publisher = publisher();
        publisher.update(|facts| {
            facts.set_desired(4, [zone("b.test"), zone("a.test")]);
            facts.set_address(address(LAN), "configured override", None);
            facts.set_unit_state(DNS, Some("active".into()));
            facts.record_applied(DNS, 4, "abc");
        });
        publisher
    }

    fn zone(name: &str) -> Hostname {
        format!("app.{name}").parse().unwrap()
    }

    fn address(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn latest(publisher: &StatusPublisher) -> Arc<StatusSnapshot> {
        publisher.subscribe().borrow().clone()
    }

    fn warning_ids(snapshot: &StatusSnapshot) -> Vec<WarningId> {
        snapshot.warnings.iter().map(|warning| warning.id).collect()
    }

    fn error() -> DaemonError {
        DaemonError::new(ErrorCode::ApplyFailed, "bad option")
    }

    #[test]
    fn json_is_stable_and_round_trips() {
        let snapshot = latest(&ready());
        let json = serde_json::to_value(&*snapshot).unwrap();
        assert_eq!(
            json,
            json!({
                "daemon": {
                    "state": "ready",
                    "version": "0.1.0",
                    "started_at": "2027-01-15T08:00:00Z",
                    "revision": 4,
                },
                "node": {
                    "id": "00000000-0000-0000-0000-000000000000",
                    "name": "workstation",
                    "advertised_address": LAN,
                    "reason": "configured override",
                    "degraded_reason": null,
                },
                "zones": [
                    { "name": "app.a.test", "advertised_address": LAN, "dns": "applied" },
                    { "name": "app.b.test", "advertised_address": LAN, "dns": "applied" },
                ],
                "subsystems": {
                    "dns": {
                        "applied_revision": 4,
                        "artifact_hash": "abc",
                        "last_result": "applied",
                        "last_error": null,
                        "unit_state": "active",
                    },
                },
                "routes": { "pending": 0, "healthy": 0, "unhealthy": 0, "failed": 0 },
                "warnings": [],
            })
        );
        let parsed: StatusSnapshot = serde_json::from_value(json).unwrap();
        assert_eq!(parsed, *snapshot);
    }

    #[test]
    fn starts_reconciling() {
        let snapshot = latest(&publisher());
        assert_eq!(snapshot.daemon.state, DaemonState::Reconciling);
        assert_eq!(warning_ids(&snapshot), [WarningId::RevisionBehind]);
    }

    #[test]
    fn a_new_revision_is_reconciling_until_it_is_applied() {
        let mut publisher = ready();
        publisher.update(|facts| facts.set_desired(5, [zone("a.test")]));
        let snapshot = latest(&publisher);
        assert_eq!(snapshot.daemon.state, DaemonState::Reconciling);
        assert_eq!(snapshot.daemon.revision, 5);
        assert_eq!(snapshot.zones[0].dns, ZoneDnsState::Pending);
        assert_eq!(
            serde_json::to_value(&snapshot.warnings).unwrap(),
            json!([{
                "id": "revision-behind",
                "message": "dns: applied revision 4 is behind desired 5",
            }])
        );

        publisher.update(|facts| facts.record_applied(DNS, 5, "def"));
        let snapshot = latest(&publisher);
        assert_eq!(snapshot.daemon.state, DaemonState::Ready);
        assert_eq!(snapshot.subsystems.dns.applied_revision, Some(5));
        assert_eq!(snapshot.warnings, []);
    }

    #[test]
    fn a_failed_apply_keeps_the_applied_revision_until_the_next_success() {
        for (rolled_back, result) in [
            (true, ApplyResult::RolledBack),
            (false, ApplyResult::Failed),
        ] {
            let mut publisher = ready();
            publisher.update(|facts| {
                facts.set_desired(5, [zone("a.test")]);
                facts.record_failed(DNS, error(), rolled_back);
            });
            let snapshot = latest(&publisher);
            let dns = &snapshot.subsystems.dns;
            assert_eq!(dns.applied_revision, Some(4));
            assert_eq!(dns.artifact_hash.as_deref(), Some("abc"));
            assert_eq!(dns.last_result, Some(result));
            assert_eq!(dns.last_error, Some(error()));
            assert_eq!(snapshot.zones[0].dns, ZoneDnsState::Failed);

            publisher.update(|facts| facts.record_applied(DNS, 5, "def"));
            let snapshot = latest(&publisher);
            assert_eq!(snapshot.daemon.state, DaemonState::Ready);
            assert_eq!(snapshot.subsystems.dns.last_error, None);
        }
    }

    #[test]
    fn each_problem_has_a_warning_and_the_matching_daemon_state() {
        type Record = fn(&mut StatusFacts);
        let cases: [(WarningId, DaemonState, Record); 7] = [
            (WarningId::NoLanAddress, DaemonState::Degraded, |facts| {
                let reason = "no LAN address".to_owned();
                facts.set_address(address("127.0.0.1"), "loopback", Some(reason));
            }),
            (WarningId::ApplyFailed, DaemonState::Degraded, |facts| {
                facts.record_failed(DNS, error(), true);
            }),
            (WarningId::UnitNotActive, DaemonState::Degraded, |facts| {
                facts.set_unit_state(DNS, Some("failed".into()));
            }),
            (WarningId::RevisionBehind, DaemonState::Reconciling, |f| {
                f.set_desired(5, []);
            }),
            (WarningId::AddressChangedRecently, DaemonState::Ready, |f| {
                f.raise(WarningId::AddressChangedRecently, "changed");
            }),
            (WarningId::ConfigReloadFailed, DaemonState::Ready, |facts| {
                facts.raise(WarningId::ConfigReloadFailed, "invalid");
            }),
            (WarningId::StateRecovered, DaemonState::Degraded, |facts| {
                facts.raise(WarningId::StateRecovered, "loaded a backup");
            }),
        ];
        for (id, state, record) in cases {
            let mut publisher = ready();
            publisher.update(record);
            let snapshot = latest(&publisher);
            assert_eq!(warning_ids(&snapshot), [id]);
            assert_eq!(snapshot.daemon.state, state, "{id:?}");
        }
    }

    #[test]
    fn unknown_and_reloading_units_are_not_problems() {
        for state in [None, Some("reloading".to_owned())] {
            let mut publisher = ready();
            publisher.update(|facts| facts.set_unit_state(DNS, state));
            assert_eq!(latest(&publisher).daemon.state, DaemonState::Ready);
        }
    }

    #[test]
    fn readers_wake_once_per_update_and_only_for_changes() {
        let mut publisher = ready();
        let mut reader = publisher.subscribe();

        publisher.update(|facts| {
            facts.set_desired(4, [zone("a.test"), zone("b.test")]);
            facts.record_applied(DNS, 4, "abc");
        });
        assert!(!reader.has_changed().unwrap());

        publisher.update(|facts| facts.raise(WarningId::AddressChangedRecently, "changed"));
        assert!(reader.has_changed().unwrap());
        reader.mark_unchanged();
        publisher.update(|facts| facts.raise(WarningId::AddressChangedRecently, "changed"));
        assert!(!reader.has_changed().unwrap());

        publisher.update(|facts| facts.clear(WarningId::AddressChangedRecently));
        assert!(reader.has_changed().unwrap());
        assert_eq!(reader.borrow_and_update().warnings, []);
    }

    #[test]
    fn a_held_snapshot_does_not_change_or_block_the_publisher() {
        let mut publisher = ready();
        let held = latest(&publisher);
        publisher.update(|facts| facts.set_desired(5, []));
        assert_eq!(held.daemon.revision, 4);
        assert_eq!(latest(&publisher).daemon.revision, 5);
    }

    #[test]
    fn uptime_is_derived_from_the_start_time() {
        let daemon = &latest(&publisher()).daemon;
        let minute = Duration::from_secs(60);
        assert_eq!(daemon.uptime(daemon.started_at + minute), minute);
        assert_eq!(daemon.uptime(daemon.started_at - minute), Duration::ZERO);
    }
}
