//! The status read-model.
//!
//! The Reconciler owns the only [`StatusPublisher`]. Everyone else holds a `watch::Receiver` and
//! reads the latest immutable [`StatusSnapshot`], so no request handler waits for the writer.
//!
//! The CLI may be older or newer than the daemon it asks. Unknown enum values therefore parse as
//! `Unknown`, and fields that a different version may lack have defaults.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::sync::watch;
use uuid::Uuid;

use crate::domain::hostname::Hostname;
use crate::error::DaemonError;
use crate::events::SubsystemId;
use crate::reconcile::pipeline::CaddyfileNotes;

/// Everything the status view shows, at one moment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusSnapshot {
    pub daemon: DaemonStatus,
    pub node: NodeStatus,
    #[serde(default)]
    pub zones: Vec<ZoneStatus>,
    #[serde(default)]
    pub subsystems: Subsystems,
    #[serde(default)]
    pub routes: RouteCounts,
    /// Ordered by id, at most one per id.
    #[serde(default)]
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
    /// A value from a newer daemon. Never produced, only read.
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeStatus {
    pub id: Uuid,
    pub name: String,
    /// `None` until the first selection.
    pub advertised_address: Option<Ipv4Addr>,
    /// Why this address was selected.
    pub reason: Option<String>,
    /// Why the address is not usable from the LAN, if it is not.
    pub degraded_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneStatus {
    pub name: Hostname,
    pub advertised_address: Option<Ipv4Addr>,
    pub dns: ZoneDnsState,
    /// `None` from an older daemon, and if no proxy runs.
    #[serde(default)]
    pub proxy: Option<ZoneProxyState>,
}

/// Whether Caddy serves a Zone as the Desired State says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ZoneProxyState {
    /// Applied and verified.
    Applied,
    /// Waiting for an apply.
    Pending,
    /// The last apply failed, or Caddy is not active.
    Failed,
    /// Caddy is not set up for dns-manager, and no Route needs it.
    NotSetUp,
    /// A value from a newer daemon. Never produced, only read.
    #[serde(other)]
    Unknown,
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
    /// A value from a newer daemon. Never produced, only read.
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Subsystems {
    pub dns: SubsystemStatus,
    pub proxy: SubsystemStatus,
}

impl Subsystems {
    /// The subsystems that are expected to apply something: DNS always, the others once it is
    /// known what they are to apply.
    fn expected(&self) -> impl Iterator<Item = (SubsystemId, &SubsystemStatus)> {
        let proxy = self.proxy.input_revision.map(|_| &self.proxy);
        let proxy = proxy.map(|proxy| (SubsystemId::Proxy, proxy));
        [(SubsystemId::Dns, &self.dns)].into_iter().chain(proxy)
    }

    fn get_mut(&mut self, id: SubsystemId) -> &mut SubsystemStatus {
        match id {
            SubsystemId::Dns => &mut self.dns,
            SubsystemId::Proxy => &mut self.proxy,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SubsystemStatus {
    /// The last revision applied successfully. A failed apply does not change it.
    pub applied_revision: Option<u64>,
    /// The revision at which what the subsystem renders from last changed. A change of anything
    /// else does not run it, so `applied_revision` may stay behind the revision of the daemon.
    /// `None` from an older daemon, and for a subsystem that does not run.
    pub input_revision: Option<u64>,
    /// Hash of the Managed Artifacts of `applied_revision`.
    pub artifact_hash: Option<String>,
    /// `None` until the first apply finishes.
    pub last_result: Option<ApplyResult>,
    /// Set exactly when `last_result` is a failure.
    pub last_error: Option<DaemonError>,
    /// The revision that the failed apply was for, to tell whether a change was part of it. Set
    /// exactly when `last_result` is a failure. `None` from an older daemon.
    pub failed_revision: Option<u64>,
    /// The `ActiveState` that systemd reports for the unit. `None` when unknown.
    pub unit_state: Option<String>,
}

impl SubsystemStatus {
    pub(super) fn failed(&self) -> bool {
        matches!(
            self.last_result,
            Some(ApplyResult::Failed | ApplyResult::RolledBack)
        )
    }

    /// Whether the last change of its input is applied, with `desired` the revision of the
    /// Desired State.
    pub fn is_current(&self, desired: u64) -> bool {
        let needed = self.input_revision.unwrap_or(desired);
        self.applied_revision
            .is_some_and(|applied| applied >= needed)
    }

    /// The unit state, if it is one in which the service does not serve.
    pub fn inactive_unit_state(&self) -> Option<&str> {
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
    /// The host is not set up for the subsystem, so there is nothing to apply.
    NotSetUp,
    /// A value from a newer daemon. Never produced, only read.
    #[serde(other)]
    Unknown,
}

/// Number of routes in each state. Health is not probed yet, so a served Route is `pending`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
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
    /// Derived: other devices cannot use the Advertised Address.
    NoLanAddress,
    /// Derived: the configured interface could not be used as asked, but a LAN address is served.
    ConfiguredInterfaceUnusable,
    /// Derived: the last apply of a subsystem failed.
    ApplyFailed,
    /// Derived: the unit of a subsystem is not active.
    UnitNotActive,
    /// Derived: a subsystem has not applied the current revision.
    RevisionBehind,
    /// Derived: a site of the user takes the place of a Zone's page for unknown names.
    SiteReplacesPage,
    /// Derived: the user's Caddyfile cannot be checked before a change is applied.
    CaddyfileUnchecked,
    /// Raised by the owner: devices may hold the old address.
    AddressChangedRecently,
    /// Raised by the owner: the changed `config.toml` is invalid and the previous one is in use.
    ConfigReloadFailed,
    /// Raised by the owner: the state file was unusable at startup.
    StateRecovered,
    /// Raised by the owner: the network state cannot be read, so the address may be out of date.
    NetworkUnreadable,
    /// Raised by the owner: the state could not be saved. Changes that need it are not accepted.
    StateNotSaved,
    /// A value from a newer daemon. Never produced, only read.
    #[serde(other)]
    Unknown,
}

impl WarningId {
    const fn degrades(self) -> bool {
        match self {
            Self::NoLanAddress
            | Self::ApplyFailed
            | Self::UnitNotActive
            | Self::StateRecovered
            | Self::StateNotSaved => true,
            Self::ConfiguredInterfaceUnusable
            | Self::RevisionBehind
            | Self::SiteReplacesPage
            | Self::CaddyfileUnchecked
            | Self::AddressChangedRecently
            | Self::ConfigReloadFailed
            | Self::NetworkUnreadable
            | Self::Unknown => false,
        }
    }
}

/// A warning that only the owner can know about, because no recorded fact implies it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerWarning {
    AddressChangedRecently,
    ConfigReloadFailed,
    StateRecovered,
    NetworkUnreadable,
    StateNotSaved,
}

impl From<OwnerWarning> for WarningId {
    fn from(warning: OwnerWarning) -> Self {
        match warning {
            OwnerWarning::AddressChangedRecently => Self::AddressChangedRecently,
            OwnerWarning::ConfigReloadFailed => Self::ConfigReloadFailed,
            OwnerWarning::StateRecovered => Self::StateRecovered,
            OwnerWarning::NetworkUnreadable => Self::NetworkUnreadable,
            OwnerWarning::StateNotSaved => Self::StateNotSaved,
        }
    }
}

/// The outcome of an address selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressFacts {
    pub address: Ipv4Addr,
    /// Why this address was selected.
    pub reason: String,
    /// Set exactly when other devices cannot use the address. Degrades the daemon.
    pub degraded: Option<String>,
    /// Set when the configured interface could not be used as asked while a LAN address is still
    /// served. Does not degrade the daemon.
    pub notice: Option<String>,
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
            address_notice: None,
            zones: Vec::new(),
            subsystems: Subsystems::default(),
            routes: RouteCounts::default(),
            caddyfile: CaddyfileNotes::default(),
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
    address_notice: Option<String>,
    zones: Vec<Hostname>,
    subsystems: Subsystems,
    routes: RouteCounts,
    caddyfile: CaddyfileNotes,
    raised: Vec<Warning>,
}

impl StatusFacts {
    /// Records the revision of the Desired State and the Zones it manages.
    pub fn set_desired(&mut self, revision: u64, zones: impl IntoIterator<Item = Hostname>) {
        self.revision = revision;
        self.zones = zones.into_iter().collect();
        self.zones.sort();
    }

    /// Records the revision at which what `subsystem` renders from last changed.
    pub fn set_input_revision(&mut self, subsystem: SubsystemId, revision: u64) {
        self.subsystems.get_mut(subsystem).input_revision = Some(revision);
    }

    /// Records how many Routes are in each state.
    pub fn set_route_counts(&mut self, routes: RouteCounts) {
        self.routes = routes;
    }

    /// Records what the last run of the proxy found out about the user's Caddyfile.
    pub fn set_caddyfile_notes(&mut self, notes: CaddyfileNotes) {
        self.caddyfile = notes;
    }

    /// Records the selected Advertised Address.
    pub fn set_address(&mut self, facts: AddressFacts) {
        self.node.advertised_address = Some(facts.address);
        self.node.reason = Some(facts.reason);
        self.node.degraded_reason = facts.degraded;
        self.address_notice = facts.notice;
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
        status.failed_revision = None;
    }

    /// Records that the host is not set up for `subsystem`, which therefore has nothing left to do
    /// for `revision`. It has no artifact, and its unit is of no concern.
    pub fn record_not_set_up(&mut self, subsystem: SubsystemId, revision: u64) {
        let status = self.subsystems.get_mut(subsystem);
        status.applied_revision = Some(revision);
        status.artifact_hash = None;
        status.last_result = Some(ApplyResult::NotSetUp);
        status.last_error = None;
        status.failed_revision = None;
        status.unit_state = None;
    }

    /// Records a failed apply. The applied revision stays what it was.
    pub fn record_failed(
        &mut self,
        subsystem: SubsystemId,
        revision: u64,
        error: DaemonError,
        rolled_back: bool,
    ) {
        let status = self.subsystems.get_mut(subsystem);
        status.failed_revision = Some(revision);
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

    /// Lists a warning until [`clear`](Self::clear), replacing an earlier message.
    pub fn raise(&mut self, warning: OwnerWarning, message: impl Into<String>) {
        self.clear(warning);
        self.raised.push(Warning {
            id: warning.into(),
            message: message.into(),
        });
    }

    pub fn clear(&mut self, warning: OwnerWarning) {
        let id = WarningId::from(warning);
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
            routes: self.routes,
            warnings,
        }
    }

    fn daemon_state(&self, warnings: &[Warning]) -> DaemonState {
        let up_to_date = self.node.advertised_address.is_some()
            && self
                .subsystems
                .expected()
                .all(|(_, s)| s.is_current(self.revision));
        if warnings.iter().any(|warning| warning.id.degrades()) {
            DaemonState::Degraded
        } else if up_to_date {
            DaemonState::Ready
        } else {
            DaemonState::Reconciling
        }
    }

    fn zone_statuses(&self) -> Vec<ZoneStatus> {
        let subsystem = &self.subsystems.dns;
        let dns = if subsystem.failed() || subsystem.inactive_unit_state().is_some() {
            ZoneDnsState::Failed
        } else if subsystem.is_current(self.revision) {
            ZoneDnsState::Applied
        } else {
            ZoneDnsState::Pending
        };
        let proxy = self.zone_proxy_state();
        let status = |name: &Hostname| ZoneStatus {
            name: name.clone(),
            advertised_address: self.node.advertised_address,
            dns,
            proxy,
        };
        self.zones.iter().map(status).collect()
    }

    /// The same for every Zone, since one file serves them all.
    fn zone_proxy_state(&self) -> Option<ZoneProxyState> {
        let proxy = &self.subsystems.proxy;
        proxy.input_revision?;
        Some(if proxy.failed() || proxy.inactive_unit_state().is_some() {
            ZoneProxyState::Failed
        } else if proxy.last_result == Some(ApplyResult::NotSetUp) {
            ZoneProxyState::NotSetUp
        } else if proxy.is_current(self.revision) {
            ZoneProxyState::Applied
        } else {
            ZoneProxyState::Pending
        })
    }

    fn warnings(&self) -> Vec<Warning> {
        let mut warnings = self.raised.clone();
        let mut add = |id, message| warnings.push(Warning { id, message });

        if let Some(reason) = &self.node.degraded_reason {
            add(WarningId::NoLanAddress, reason.clone());
        }
        if let Some(notice) = &self.address_notice {
            add(WarningId::ConfiguredInterfaceUnusable, notice.clone());
        }
        for (id, subsystem) in self.subsystems.expected() {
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
            if !subsystem.is_current(self.revision) {
                let desired = subsystem.input_revision.unwrap_or(self.revision);
                let message = match subsystem.applied_revision {
                    Some(applied) => {
                        format!("{id}: applied revision {applied} is behind desired {desired}")
                    }
                    None => format!("{id}: revision {desired} is not applied yet"),
                };
                add(WarningId::RevisionBehind, message);
            }
        }
        for zone in &self.caddyfile.replaced_pages {
            add(
                WarningId::SiteReplacesPage,
                format!(
                    "your site *.{zone} replaces the page for unknown names in {zone}; Routes \
                     with an exact name keep working"
                ),
            );
        }
        for name in &self.caddyfile.refused_pages {
            add(
                WarningId::SiteReplacesPage,
                format!(
                    "{name} has no page for unknown names, because Caddy refuses it beside your \
                     Caddyfile"
                ),
            );
        }
        if let Some(error) = &self.caddyfile.unchecked {
            add(WarningId::CaddyfileUnchecked, error.message.clone());
        }
        warnings.sort_by_key(|warning| warning.id);
        // There is one warning per id, also if there is more than one reason for it.
        warnings.dedup_by(|next, first| {
            let same = next.id == first.id;
            if same {
                first.message.push_str("; ");
                first.message.push_str(&next.message);
            }
            same
        });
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
            facts.set_address(selection(LAN));
            facts.set_unit_state(DNS, Some("active".into()));
            facts.record_applied(DNS, 4, "abc");
        });
        publisher
    }

    fn zone(name: &str) -> Hostname {
        format!("app.{name}").parse().unwrap()
    }

    fn selection(address: &str) -> AddressFacts {
        AddressFacts {
            address: address.parse().unwrap(),
            reason: "configured override".into(),
            degraded: None,
            notice: None,
        }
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
                    { "name": "app.a.test", "advertised_address": LAN, "dns": "applied",
                      "proxy": null },
                    { "name": "app.b.test", "advertised_address": LAN, "dns": "applied",
                      "proxy": null },
                ],
                "subsystems": {
                    "dns": {
                        "applied_revision": 4,
                        "input_revision": null,
                        "failed_revision": null,
                        "artifact_hash": "abc",
                        "last_result": "applied",
                        "last_error": null,
                        "unit_state": "active",
                    },
                    "proxy": {
                        "applied_revision": null,
                        "input_revision": null,
                        "failed_revision": null,
                        "artifact_hash": null,
                        "last_result": null,
                        "last_error": null,
                        "unit_state": null,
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
                facts.record_failed(DNS, 5, error(), rolled_back);
            });
            let snapshot = latest(&publisher);
            let dns = &snapshot.subsystems.dns;
            assert_eq!(dns.applied_revision, Some(4));
            assert_eq!(dns.artifact_hash.as_deref(), Some("abc"));
            assert_eq!(dns.last_result, Some(result));
            assert_eq!(dns.last_error, Some(error()));
            assert_eq!(dns.failed_revision, Some(5));
            assert_eq!(snapshot.zones[0].dns, ZoneDnsState::Failed);

            publisher.update(|facts| facts.record_applied(DNS, 5, "def"));
            let snapshot = latest(&publisher);
            assert_eq!(snapshot.daemon.state, DaemonState::Ready);
            assert_eq!(snapshot.subsystems.dns.last_error, None);
            assert_eq!(snapshot.subsystems.dns.failed_revision, None);
        }
    }

    #[test]
    fn each_problem_has_a_warning_and_the_matching_daemon_state() {
        type Record = fn(&mut StatusFacts);
        let cases: [(WarningId, DaemonState, Record); 10] = [
            (WarningId::NoLanAddress, DaemonState::Degraded, |facts| {
                facts.set_address(AddressFacts {
                    degraded: Some("no LAN address".into()),
                    ..selection("127.0.0.1")
                });
            }),
            (
                WarningId::ConfiguredInterfaceUnusable,
                DaemonState::Ready,
                |facts| {
                    facts.set_address(AddressFacts {
                        notice: Some("eth9 does not exist".into()),
                        ..selection(LAN)
                    });
                },
            ),
            (WarningId::ApplyFailed, DaemonState::Degraded, |facts| {
                facts.record_failed(DNS, 4, error(), true);
            }),
            (WarningId::UnitNotActive, DaemonState::Degraded, |facts| {
                facts.set_unit_state(DNS, Some("failed".into()));
            }),
            (WarningId::RevisionBehind, DaemonState::Reconciling, |f| {
                f.set_desired(5, []);
            }),
            (WarningId::AddressChangedRecently, DaemonState::Ready, |f| {
                f.raise(OwnerWarning::AddressChangedRecently, "changed");
            }),
            (WarningId::ConfigReloadFailed, DaemonState::Ready, |facts| {
                facts.raise(OwnerWarning::ConfigReloadFailed, "invalid");
            }),
            (WarningId::StateRecovered, DaemonState::Degraded, |facts| {
                facts.raise(OwnerWarning::StateRecovered, "loaded a backup");
            }),
            (WarningId::NetworkUnreadable, DaemonState::Ready, |facts| {
                facts.raise(OwnerWarning::NetworkUnreadable, "no answer");
            }),
            (WarningId::StateNotSaved, DaemonState::Degraded, |facts| {
                facts.raise(OwnerWarning::StateNotSaved, "disk full");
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
    fn address_warnings_carry_their_text_and_end_with_the_next_selection() {
        let mut publisher = ready();
        publisher.update(|facts| {
            facts.set_address(AddressFacts {
                degraded: Some("eth9 only has a loopback address".into()),
                notice: Some("eth9 has no carrier".into()),
                ..selection("127.0.0.1")
            });
        });
        assert_eq!(
            serde_json::to_value(&latest(&publisher).warnings).unwrap(),
            json!([
                { "id": "no-lan-address", "message": "eth9 only has a loopback address" },
                { "id": "configured-interface-unusable", "message": "eth9 has no carrier" },
            ])
        );

        publisher.update(|facts| facts.set_address(selection(LAN)));
        assert_eq!(latest(&publisher).warnings, []);
    }

    #[test]
    fn a_snapshot_from_a_newer_daemon_still_parses() {
        let mut json = serde_json::to_value(&*latest(&ready())).unwrap();
        json["new_section"] = json!({ "a": 1 });
        json["daemon"]["state"] = json!("hibernating");
        json["zones"][0]["dns"] = json!("shadowed");
        json["subsystems"]["proxy"] = json!({ "applied_revision": 4 });
        json["subsystems"]["dns"]["last_result"] = json!("skipped");
        json["subsystems"]["dns"]["last_error"] = json!({ "code": "new", "message": "text" });
        json["routes"]["paused"] = json!(1);
        json["warnings"] = json!([{ "id": "clock-skew", "message": "the clock is wrong" }]);

        let snapshot: StatusSnapshot = serde_json::from_value(json).unwrap();
        assert_eq!(snapshot.daemon.state, DaemonState::Unknown);
        assert_eq!(snapshot.zones[0].dns, ZoneDnsState::Unknown);
        assert_eq!(snapshot.zones[1].dns, ZoneDnsState::Applied);
        let dns = snapshot.subsystems.dns;
        assert_eq!(dns.last_result, Some(ApplyResult::Unknown));
        assert_eq!(dns.last_error.unwrap().code, ErrorCode::Unknown);
        assert_eq!(snapshot.warnings[0].id, WarningId::Unknown);
        assert_eq!(snapshot.warnings[0].message, "the clock is wrong");
    }

    #[test]
    fn a_snapshot_from_an_older_daemon_still_parses() {
        let current = latest(&ready());
        let mut json = serde_json::to_value(&*current).unwrap();
        json["subsystems"] = json!({ "dns": { "applied_revision": 4 } });
        json["routes"] = json!({ "pending": 2 });
        let snapshot: StatusSnapshot = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(snapshot.subsystems.dns.applied_revision, Some(4));
        assert_eq!(snapshot.routes.pending, 2);

        for section in ["zones", "subsystems", "routes", "warnings"] {
            json.as_object_mut().unwrap().remove(section);
        }
        let snapshot: StatusSnapshot = serde_json::from_value(json).unwrap();
        assert_eq!(snapshot.daemon, current.daemon);
        assert_eq!(snapshot.subsystems, Subsystems::default());
        assert_eq!(snapshot.routes, RouteCounts::default());
    }

    /// A CLI of Milestone 1 knows neither the proxy nor `input_revision`.
    #[test]
    fn an_older_cli_can_read_the_status() {
        #[derive(Deserialize)]
        struct Old {
            subsystems: OldSubsystems,
        }
        #[derive(Deserialize)]
        struct OldSubsystems {
            dns: OldStatus,
        }
        #[derive(Deserialize)]
        struct OldStatus {
            applied_revision: Option<u64>,
        }

        let mut publisher = ready();
        publisher.update(|facts| {
            facts.set_input_revision(SubsystemId::Proxy, 4);
            facts.record_failed(SubsystemId::Proxy, 4, error(), false);
        });
        let json = serde_json::to_value(&*latest(&publisher)).unwrap();
        let old: Old = serde_json::from_value(json).unwrap();
        assert_eq!(old.subsystems.dns.applied_revision, Some(4));
    }

    #[test]
    fn a_subsystem_is_current_once_its_own_last_change_is_applied() {
        let mut publisher = ready();
        publisher.update(|facts| {
            facts.set_input_revision(DNS, 4);
            facts.set_input_revision(SubsystemId::Proxy, 6);
            facts.set_desired(6, [zone("a.test")]);
        });
        let snapshot = latest(&publisher);
        assert_eq!(snapshot.daemon.state, DaemonState::Reconciling);
        assert_eq!(snapshot.zones[0].dns, ZoneDnsState::Applied);
        let messages: Vec<_> = snapshot.warnings.iter().map(|w| &w.message).collect();
        assert_eq!(messages, ["proxy: revision 6 is not applied yet"]);

        publisher.update(|facts| facts.record_applied(SubsystemId::Proxy, 6, "def"));
        assert_eq!(latest(&publisher).daemon.state, DaemonState::Ready);
    }

    #[test]
    fn each_zone_has_the_state_of_the_proxy() {
        type Record = fn(&mut StatusFacts);
        const PROXY: SubsystemId = SubsystemId::Proxy;
        let cases: [(ZoneProxyState, Record); 5] = [
            (ZoneProxyState::Pending, |_| {}),
            (ZoneProxyState::Applied, |facts| {
                facts.record_applied(PROXY, 4, "def");
            }),
            (ZoneProxyState::NotSetUp, |facts| {
                facts.record_not_set_up(PROXY, 4);
            }),
            (ZoneProxyState::Failed, |facts| {
                facts.record_failed(PROXY, 4, error(), true);
            }),
            (ZoneProxyState::Failed, |facts| {
                facts.record_applied(PROXY, 4, "def");
                facts.set_unit_state(PROXY, Some("failed".into()));
            }),
        ];
        for (state, record) in cases {
            let mut publisher = ready();
            publisher.update(|facts| {
                facts.set_input_revision(PROXY, 4);
                record(facts);
            });
            let snapshot = latest(&publisher);
            assert_eq!(snapshot.zones[0].proxy, Some(state));
            assert_eq!(snapshot.zones[0].dns, ZoneDnsState::Applied);
        }
    }

    #[test]
    fn what_the_caddyfile_does_is_a_warning_that_does_not_degrade() {
        let mut publisher = ready();
        publisher.update(|facts| {
            facts.set_caddyfile_notes(CaddyfileNotes {
                unchecked: Some(DaemonError::new(ErrorCode::ApplyFailed, "relative path")),
                replaced_pages: ["a.test".parse().unwrap()].into(),
                refused_pages: ["*.b.test".to_owned()].into(),
            });
        });
        let snapshot = latest(&publisher);
        assert_eq!(snapshot.daemon.state, DaemonState::Ready);
        assert_eq!(
            warning_ids(&snapshot),
            [WarningId::SiteReplacesPage, WarningId::CaddyfileUnchecked]
        );
        let replaced = &snapshot.warnings[0].message;
        assert!(
            replaced.contains("your site *.a.test replaces"),
            "{replaced}"
        );
        assert!(replaced.contains("*.b.test has no page"), "{replaced}");
        assert_eq!(snapshot.warnings[1].message, "relative path");

        publisher.update(|facts| facts.set_caddyfile_notes(CaddyfileNotes::default()));
        assert_eq!(latest(&publisher).warnings, []);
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

        publisher.update(|facts| facts.raise(OwnerWarning::AddressChangedRecently, "changed"));
        assert!(reader.has_changed().unwrap());
        reader.mark_unchanged();
        publisher.update(|facts| facts.raise(OwnerWarning::AddressChangedRecently, "changed"));
        assert!(!reader.has_changed().unwrap());

        publisher.update(|facts| facts.clear(OwnerWarning::AddressChangedRecently));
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
