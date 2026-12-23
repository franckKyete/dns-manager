//! The task that owns the Desired State.

use std::net::{IpAddr, Ipv4Addr};
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::time::Duration;

use futures::FutureExt;
use time::OffsetDateTime;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::{JoinSet, spawn_blocking};
use tokio::time::{Instant, sleep_until, timeout};

use super::address::{AddressWatch, NetworkSource, facts, same_policy};
use super::pipeline::{self, Applied, DesiredState, Failure, Rollback, Subsystem};
use super::scheduler::{Cause, Ended, Schedule};
use crate::config::{Config, ConfigError, NetworkConfig};
use crate::diagnostics::status::{
    AddressFacts, DaemonState, OwnerWarning, StatusPublisher, StatusSnapshot,
};
use crate::domain::node::NodeState;
use crate::domain::zone::managed_zones;
use crate::error::{DaemonError, ErrorCode, Result};
use crate::events::{Event, EventBus, SubsystemId};
use crate::net::{NetworkSnapshot, Selection, SelectionReason};
use crate::service::traits::UnitController;
use crate::service::units;
use crate::state::{Loaded, Origin, State, StateError, StateStore};
use crate::time::Timestamp;

const INPUTS: usize = 64;
/// Long enough for a restart with its verification. The unit is stopped by force after 30 s.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(20);
/// How long after the start a missing LAN is taken for one that is still coming up.
const LAN_GRACE: Duration = Duration::from_secs(30);
/// Without a LAN, the network is read this often, or every debounce interval if that is longer.
const OFFLINE_POLL: Duration = Duration::from_secs(1);
/// How long to advise a DHCP reservation. Other devices forget the old address sooner, but the
/// user has to get a chance to read it.
const ADVISE_FOR: Duration = Duration::from_secs(60 * 60);

/// Everything a [`Reconciler`] works with.
pub struct Setup {
    /// Of the daemon, for the status.
    pub version: String,
    pub config: Config,
    pub store: StateStore,
    /// What `store` held at startup.
    pub loaded: Loaded,
    pub subsystems: Vec<Arc<dyn Subsystem>>,
    pub units: Arc<dyn UnitController>,
    pub network: Arc<dyn NetworkSource>,
    pub events: EventBus,
}

/// Saves the state, blocking. [`StateStore::save`], except in tests of its failures.
type Store = dyn Fn(&mut State) -> std::result::Result<(), StateError> + Send + Sync;

/// Owns the Desired State and brings every subsystem to it.
///
/// The revision counts the accepted changes of what subsystems render from: the Advertised Address,
/// the Zones, and the DNS settings, whether they come from the state or from `config.toml`. The
/// state file stores the number, but not the configuration behind it.
pub struct Reconciler {
    config: watch::Sender<Arc<Config>>,
    store: Arc<Store>,
    state: State,
    /// The highest revision that may be on disk. A save that failed late can put it ahead of
    /// the revision of `state`; it is never used again.
    issued: u64,
    /// The file is behind `state`, or may be ahead of it.
    unsaved: bool,
    /// Reported once the Reconciler runs.
    origin: Origin,

    address: AddressWatch,
    /// An address was selected since the start, so the next change has to settle first.
    selected: bool,
    /// The address may be applied. Until then the stored one is probably out of date.
    ready: bool,
    /// The network facts show no LAN, or did when the address in use was selected.
    offline: bool,
    /// The last attempt to read the network state failed.
    unreadable: bool,
    /// The last address that other devices could use, and may still have.
    last_lan_address: Option<Ipv4Addr>,
    advise_until: Option<Instant>,
    capturing: bool,
    started_at: Instant,
    polled_at: Instant,
    audited_at: Instant,

    lanes: Vec<Lane>,
    units: Arc<dyn UnitController>,
    network: Arc<dyn NetworkSource>,
    status: StatusPublisher,
    events: EventBus,
    /// Aborted when the Reconciler is dropped.
    tasks: JoinSet<()>,
    sender: mpsc::Sender<Input>,
    inputs: mpsc::Receiver<Input>,
}

/// One subsystem. Lanes run independently of each other.
struct Lane {
    subsystem: Arc<dyn Subsystem>,
    schedule: Schedule,
}

enum Input {
    Reload {
        candidate: Box<Result<Config>>,
        reply: oneshot::Sender<Result<u64>>,
    },
    Reconcile,
    Network(Result<NetworkSnapshot>),
    Finished(Finished),
}

struct Finished {
    lane: usize,
    revision: u64,
    cause: Cause,
    outcome: std::result::Result<Applied, Failure>,
    /// systemd's `ActiveState` after the run, if it could be read.
    unit_state: Option<String>,
}

/// Talks to a running [`Reconciler`].
#[derive(Clone)]
pub struct ReconcilerHandle {
    inputs: mpsc::Sender<Input>,
    status: watch::Receiver<Arc<StatusSnapshot>>,
    config: watch::Receiver<Arc<Config>>,
}

impl ReconcilerHandle {
    /// Replaces the running configuration, and returns the revision of the Desired State then.
    ///
    /// Takes the result of loading the file, because the status also has to tell when that failed.
    /// Returns once the change is saved, without waiting for it to be applied. After an error the
    /// previous configuration stays in use. Callers must not load the file concurrently, or the
    /// older contents could win.
    pub async fn reload(&self, candidate: std::result::Result<Config, ConfigError>) -> Result<u64> {
        let (reply, answer) = oneshot::channel();
        let candidate = Box::new(candidate.map_err(Into::into));
        self.send(Input::Reload { candidate, reply }).await?;
        answer.await.unwrap_or_else(|_| Err(stopped()))
    }

    /// Reads the network state and applies the Desired State again, without waiting for a retry
    /// that is planned for later. Returns at once; the status tells the result.
    pub async fn reconcile(&self) -> Result<()> {
        self.send(Input::Reconcile).await
    }

    /// The latest status. It is valid before the Reconciler runs, too.
    pub fn status(&self) -> watch::Receiver<Arc<StatusSnapshot>> {
        self.status.clone()
    }

    /// The running configuration, for whoever has to follow a reload.
    pub fn config(&self) -> watch::Receiver<Arc<Config>> {
        self.config.clone()
    }

    async fn send(&self, input: Input) -> Result<()> {
        self.inputs.send(input).await.map_err(|_| stopped())
    }
}

fn stopped() -> DaemonError {
    DaemonError::new(ErrorCode::DaemonUnreachable, "the daemon is stopping")
}

impl Reconciler {
    /// Nothing happens before [`run`](Self::run), but the status is already there to be read.
    pub fn new(setup: Setup) -> Self {
        let Loaded {
            mut state,
            origin,
            not_persisted,
        } = setup.loaded;
        state.node.status = NodeState::Starting;
        let mut status = StatusPublisher::new(
            setup.version,
            OffsetDateTime::now_utc(),
            state.node.id.into(),
            state.node.name.clone(),
        );
        status.update(|facts| {
            facts.set_desired(
                state.revision,
                managed_zones(&setup.config.zones, &state.zones).into_keys(),
            );
            if let Origin::Recovered(recovery) = &origin {
                facts.raise(OwnerWarning::StateRecovered, recovery.to_string());
            }
            if let Some(error) = &not_persisted {
                facts.raise(OwnerWarning::StateNotSaved, not_saved(error));
            }
        });
        let (sender, inputs) = mpsc::channel(INPUTS);
        let lanes = setup.subsystems.into_iter().map(|subsystem| Lane {
            subsystem,
            schedule: Schedule::default(),
        });
        let store = setup.store;
        let now = Instant::now();
        Self {
            config: watch::Sender::new(Arc::new(setup.config)),
            store: Arc::new(move |state: &mut State| store.save(state)),
            issued: state.revision,
            unsaved: not_persisted.is_some(),
            origin,
            address: AddressWatch::default(),
            selected: false,
            ready: false,
            offline: false,
            unreadable: false,
            last_lan_address: address_of(&state).filter(|address| !address.is_loopback()),
            advise_until: None,
            capturing: false,
            started_at: now,
            polled_at: now,
            audited_at: now,
            lanes: lanes.collect(),
            units: setup.units,
            network: setup.network,
            status,
            events: setup.events,
            tasks: JoinSet::new(),
            sender,
            inputs,
            state,
        }
    }

    pub fn handle(&self) -> ReconcilerHandle {
        ReconcilerHandle {
            inputs: self.sender.clone(),
            status: self.status.subscribe(),
            config: self.config.subscribe(),
        }
    }

    /// Runs until `shutdown` completes, then lets the runs in progress end, within a limit.
    pub async fn run(mut self, shutdown: impl Future<Output = ()>) {
        let mut shutdown = std::pin::pin!(shutdown);
        self.report_origin();
        self.started_at = Instant::now();
        self.audited_at = self.started_at;
        self.capture();
        loop {
            let wake_at = self.wake_at();
            tokio::select! {
                biased;
                () = &mut shutdown => break,
                Some(input) = self.inputs.recv() => self.handle_input(input).await,
                () = sleep_until(wake_at) => {}
            }
            // Also after an input, so that a flood of them cannot hold up what is due.
            self.do_what_is_due().await;
            self.record_condition().await;
        }
        self.finish_runs().await;
    }

    async fn handle_input(&mut self, input: Input) {
        match input {
            Input::Reload { candidate, reply } => {
                let result = self.reload(*candidate).await;
                if let Err(error) = &result {
                    tracing::warn!(%error, "configuration not reloaded, keeping the previous one");
                    let message = format!("the previous configuration is still in use: {error}");
                    self.status
                        .update(|facts| facts.raise(OwnerWarning::ConfigReloadFailed, message));
                }
                // The caller may have gone away.
                let _ = reply.send(result);
            }
            Input::Reconcile => {
                self.capture();
                self.request_runs();
            }
            Input::Network(result) => self.network_read(result).await,
            Input::Finished(finished) => self.run_finished(finished),
        }
    }

    // ---- time ----

    fn wake_at(&self) -> Instant {
        let config = self.config.borrow();
        let network = &config.network;
        // Without an answer there is no point in asking again.
        let confirm_at = self
            .address
            .confirm_at(network.debounce_interval)
            .filter(|_| !self.capturing);
        let runs = self
            .lanes
            .iter()
            .filter(|_| self.ready)
            .filter_map(|lane| lane.schedule.due(network.min_apply_interval));
        runs.chain(confirm_at)
            .chain(self.advise_until)
            .chain([self.polled_at + self.poll_interval(network)])
            .fold(
                self.audited_at + config.lifecycle.audit_interval,
                Instant::min,
            )
    }

    /// Without a LAN nothing works for other devices, so its return should not go unnoticed for
    /// long.
    fn poll_interval(&self, network: &NetworkConfig) -> Duration {
        if self.offline {
            let interval = network.debounce_interval.max(OFFLINE_POLL);
            interval.min(network.safety_poll_interval)
        } else {
            network.safety_poll_interval
        }
    }

    async fn do_what_is_due(&mut self) {
        while self.tasks.try_join_next().is_some() {}
        let now = Instant::now();
        let config = self.config.borrow().clone();
        let network = &config.network;

        if now >= self.audited_at + config.lifecycle.audit_interval {
            self.audited_at = now;
            self.capture();
            for lane in &mut self.lanes {
                lane.schedule.audit(now);
            }
            if self.unsaved && self.accept(self.state.clone()).await.is_ok() {
                self.publish_desired();
                self.request_runs();
            }
        }
        let confirm_at = self.address.confirm_at(network.debounce_interval);
        if now >= self.polled_at + self.poll_interval(network)
            || confirm_at.is_some_and(|at| now >= at)
        {
            self.capture();
        }
        if self.advise_until.is_some_and(|until| now >= until) {
            self.advise_until = None;
            self.status
                .update(|facts| facts.clear(OwnerWarning::AddressChangedRecently));
        }
        if self.ready {
            for index in 0..self.lanes.len() {
                let due = self.lanes[index].schedule.due(network.min_apply_interval);
                if due.is_some_and(|due| now >= due) {
                    self.start_run(index);
                }
            }
        }
    }

    // ---- Desired State ----

    /// Saves `state` as the next revision, and only then makes it the Desired State.
    async fn accept(&mut self, mut state: State) -> Result<()> {
        state.revision = self.issued + 1;
        state.node.last_seen = Timestamp::now();
        self.state = self.save(state).await?;
        Ok(())
    }

    async fn save(&mut self, mut state: State) -> Result<State> {
        let revision = state.revision;
        let store = self.store.clone();
        let saved = spawn_blocking(move || store(&mut state).map(|()| state)).await;
        let (may_be_stored, result) = match saved {
            Ok(Ok(state)) => (true, Ok(state)),
            Ok(Err(error)) => (
                matches!(error, StateError::NotSynced { .. }),
                Err(error.into()),
            ),
            Err(_) => (true, Err(crashed("saving the state"))),
        };
        if may_be_stored {
            self.issued = revision;
        }
        self.unsaved = result.is_err();
        self.status.update(|facts| match &result {
            Ok(_) => facts.clear(OwnerWarning::StateNotSaved),
            Err(error) => facts.raise(OwnerWarning::StateNotSaved, not_saved(error)),
        });
        if let Err(error) = &result {
            tracing::error!(%error, revision, "the state could not be saved");
        }
        result
    }

    /// Keeps the condition in the state file up to date. This is not a change of the Desired State.
    async fn record_condition(&mut self) {
        let condition = match self.status.subscribe().borrow().daemon.state {
            DaemonState::Ready => NodeState::Ready,
            DaemonState::Degraded => NodeState::Degraded,
            DaemonState::Reconciling | DaemonState::Unknown => return,
        };
        if self.state.node.status == condition {
            return;
        }
        self.state.node.status = condition;
        // The audit saves everything, under a new revision.
        if self.unsaved {
            return;
        }
        let mut state = self.state.clone();
        state.node.last_seen = Timestamp::now();
        if let Ok(state) = self.save(state).await {
            self.state = state;
        }
    }

    fn publish_desired(&mut self) {
        let zones = managed_zones(&self.config.borrow().zones, &self.state.zones);
        let revision = self.state.revision;
        self.status
            .update(|facts| facts.set_desired(revision, zones.into_keys()));
    }

    async fn reload(&mut self, candidate: Result<Config>) -> Result<u64> {
        let config = candidate?;
        let running = self.config.borrow().clone();
        let old = address_of(&self.state);
        let new_policy = !same_policy(&config.network, &running.network);
        let selection = new_policy
            .then(|| self.reselect(&config.network, &running.network))
            .flatten();
        let mut state = self.state.clone();
        if let Some(selection) = &selection {
            state.node.advertised_address = Some(selection.address.into());
        }
        if desired(&state, &config) != desired(&self.state, &running) {
            self.accept(state).await?;
        }

        if config.lifecycle.apply_timeout != running.lifecycle.apply_timeout {
            tracing::warn!("a new `lifecycle.apply_timeout` takes effect when the daemon restarts");
        }
        self.config.send_replace(Arc::new(config));
        self.events.publish(Event::ConfigReloaded);
        self.status
            .update(|facts| facts.clear(OwnerWarning::ConfigReloadFailed));
        self.publish_desired();
        if new_policy {
            self.address.start_over();
        }
        if let Some(selection) = selection {
            self.selection_adopted(old, &selection);
        }
        if self.config.borrow().network.advertised_address.is_some() {
            self.set_unreadable(None);
        }
        self.capture();
        self.request_runs();
        Ok(self.state.revision)
    }

    /// The address that a new policy gives at once, so that one revision covers the whole reload.
    ///
    /// `None` leaves it to the next snapshots, because the policy is not what makes the
    /// difference: the facts themselves changed and are not confirmed yet, or show no LAN.
    fn reselect(&self, new: &NetworkConfig, old: &NetworkConfig) -> Option<Selection> {
        let selection = self.address.select(new)?;
        let confirmed = || {
            let before = self.address.select(old).map(|before| before.address);
            self.selected && before == address_of(&self.state)
        };
        match selection.reason {
            SelectionReason::ConfiguredOverride => Some(selection),
            SelectionReason::NoLanAddress => None,
            _ => confirmed().then_some(selection),
        }
    }

    // ---- network ----

    /// Reads the network state in a task, unless one is already at it.
    fn capture(&mut self) {
        self.polled_at = Instant::now();
        if self.capturing {
            return;
        }
        self.capturing = true;
        let network = self.network.clone();
        let sender = self.sender.clone();
        self.tasks.spawn(async move {
            let capture = AssertUnwindSafe(network.capture()).catch_unwind().await;
            let result = capture.unwrap_or_else(|_| Err(crashed("reading the network state")));
            let _ = sender.send(Input::Network(result)).await;
        });
    }

    async fn network_read(&mut self, result: Result<NetworkSnapshot>) {
        self.capturing = false;
        let config = self.config.borrow().clone();
        match result {
            Ok(snapshot) => {
                self.set_unreadable(None);
                self.address.record(snapshot);
            }
            Err(error) => {
                self.address.start_over();
                // A configured address does not depend on what could not be read.
                if config.network.advertised_address.is_none() {
                    self.set_unreadable(Some(&error));
                    self.use_last_known_address(None);
                    return;
                }
            }
        }
        let Some(selection) = self.address.select(&config.network) else {
            return;
        };
        let current = address_of(&self.state);
        let no_lan = selection.reason == SelectionReason::NoLanAddress;
        self.offline |= no_lan;
        // At boot the daemon is often faster than DHCP.
        if no_lan
            && !self.selected
            && current.is_some_and(|address| !address.is_loopback())
            && self.started_at.elapsed() < LAN_GRACE
        {
            let problem = "no LAN address yet, keeping the last known one";
            self.use_last_known_address(Some(problem));
            return;
        }
        let debounce = config.network.debounce_interval;
        let settled = self
            .address
            .is_settled(selection.address, current, debounce, Instant::now());
        if !settled && self.selected {
            return;
        }
        self.address.start_over();

        let changed = current != Some(selection.address);
        if changed {
            let mut state = self.state.clone();
            state.node.advertised_address = Some(selection.address.into());
            if self.accept(state).await.is_err() {
                // The next poll tries again.
                self.use_last_known_address(None);
                return;
            }
        }
        let first = !self.selected;
        self.selection_adopted(current, &selection);
        if changed || first {
            self.request_runs();
        }
    }

    /// Records a selection whose address is in the saved state.
    fn selection_adopted(&mut self, old: Option<Ipv4Addr>, selection: &Selection) {
        let new = selection.address;
        self.selected = true;
        self.ready = true;
        self.offline = selection.reason == SelectionReason::NoLanAddress;
        let outdated = if new.is_loopback() {
            None
        } else {
            self.last_lan_address
                .replace(new)
                .filter(|last| *last != new)
        };
        if outdated.is_some() {
            self.advise_until = Some(Instant::now() + ADVISE_FOR);
        }
        // Whoever configured the address itself has seen to that already.
        let advice = if self.config.borrow().network.advertised_address.is_some() {
            ""
        } else {
            ", and a DHCP reservation in the router would keep it stable"
        };
        self.publish_desired();
        self.status.update(|status| {
            status.set_address(facts(selection));
            if let Some(last) = outdated {
                let message = format!(
                    "the advertised address changed from {last} to {new}; other devices may use the \
                     old one for a while{advice}"
                );
                status.raise(OwnerWarning::AddressChangedRecently, message);
            }
        });
        if old != Some(new) {
            self.events.publish(Event::AddressChanged {
                old,
                new,
                reason: selection.reason.to_string(),
            });
        }
    }

    /// At startup, a stored address is better than none while a better one cannot be had.
    ///
    /// `problem` says why other devices cannot use it now, if that is known.
    fn use_last_known_address(&mut self, problem: Option<&str>) {
        if self.selected {
            return;
        }
        let Some(address) = address_of(&self.state) else {
            return;
        };
        let loopback = address
            .is_loopback()
            .then_some("the last known address is loopback");
        self.status.update(|facts| {
            facts.set_address(AddressFacts {
                address,
                reason: "last known address".into(),
                degraded: problem.or(loopback).map(Into::into),
                notice: None,
            });
        });
        if !self.ready {
            self.ready = true;
            self.request_runs();
        }
    }

    /// Logs and shows the first failure in a row, and takes the warning back with `None`.
    fn set_unreadable(&mut self, error: Option<&DaemonError>) {
        if let Some(error) = error {
            if !self.unreadable {
                tracing::warn!(%error, "cannot read the network state, keeping the address");
            }
            let message = format!("the advertised address may be out of date: {error}");
            self.status
                .update(|facts| facts.raise(OwnerWarning::NetworkUnreadable, message));
        } else {
            self.status
                .update(|facts| facts.clear(OwnerWarning::NetworkUnreadable));
        }
        self.unreadable = error.is_some();
    }

    // ---- runs ----

    fn request_runs(&mut self) {
        let now = Instant::now();
        for lane in &mut self.lanes {
            lane.schedule.request(now);
        }
    }

    fn start_run(&mut self, index: usize) {
        let Some(desired) = desired(&self.state, &self.config.borrow()) else {
            return;
        };
        let lane = &mut self.lanes[index];
        let cause = lane.schedule.start();
        let subsystem = lane.subsystem.clone();
        let id = subsystem.id();
        let revision = self.state.revision;
        if cause == Cause::Change {
            self.events.publish(Event::ApplyStarted {
                subsystem: id,
                revision,
            });
        }
        let units = self.units.clone();
        let sender = self.sender.clone();
        self.tasks.spawn(async move {
            let run = AssertUnwindSafe(pipeline::run(&*subsystem, &desired));
            let outcome = run.catch_unwind().await.unwrap_or_else(|_| {
                Err(Failure {
                    error: crashed("the apply"),
                    // Unknown, but the subsystem itself knows what it left unfinished.
                    rollback: Rollback::NotNeeded,
                })
            });
            let unit_state = AssertUnwindSafe(units.unit_state(unit_of(id))).catch_unwind();
            let unit_state = unit_state.await.ok().and_then(Result::ok);
            let finished = Finished {
                lane: index,
                revision,
                cause,
                outcome,
                unit_state: unit_state.map(|state| state.active),
            };
            let _ = sender.send(Input::Finished(finished)).await;
        });
    }

    fn run_finished(&mut self, finished: Finished) {
        let Finished {
            lane,
            revision,
            cause,
            outcome,
            unit_state,
        } = finished;
        let lane = &mut self.lanes[lane];
        let subsystem = lane.subsystem.id();
        let ended = match &outcome {
            Ok(Applied { changed: false, .. }) => Ended::Unchanged,
            Ok(_) => Ended::Changed,
            Err(_) => Ended::Failed,
        };
        lane.schedule.finish(Instant::now(), ended);

        match outcome {
            Ok(applied) => {
                self.status.update(|facts| {
                    facts.record_applied(subsystem, revision, applied.artifact_hash);
                    facts.set_unit_state(subsystem, unit_state);
                });
                if applied.changed {
                    self.events.publish(Event::ServiceRestarted {
                        subsystem,
                        unit: unit_of(subsystem).to_owned(),
                    });
                }
                if applied.changed || cause == Cause::Change {
                    self.events.publish(Event::Applied {
                        subsystem,
                        revision,
                    });
                }
            }
            Err(failure) => {
                let rolled_back = failure.rollback == Rollback::Done;
                let error = full_error(failure);
                self.status.update(|facts| {
                    facts.record_failed(subsystem, error.clone(), rolled_back);
                    facts.set_unit_state(subsystem, unit_state);
                });
                self.events.publish(Event::ApplyFailed {
                    subsystem,
                    revision,
                    error,
                });
                if rolled_back {
                    self.events.publish(Event::RolledBack {
                        subsystem,
                        revision,
                    });
                }
            }
        }
    }

    // ---- start and stop ----

    fn report_origin(&self) {
        if let Origin::Recovered(recovery) = &self.origin {
            self.events.publish(Event::StateRecovered {
                restored_from: recovery.restored_from.clone(),
                quarantined: recovery
                    .rejected
                    .iter()
                    .find_map(|file| file.quarantined.clone()),
            });
        }
    }

    /// Cutting off a run is safe, because the next start repairs it, but could leave the service
    /// down until then.
    async fn finish_runs(mut self) {
        let runs = async {
            while self.lanes.iter().any(|lane| lane.schedule.is_running()) {
                // Requests are dropped, which tells the callers.
                if let Some(Input::Finished(finished)) = self.inputs.recv().await {
                    self.run_finished(finished);
                }
            }
        };
        if timeout(SHUTDOWN_GRACE, runs).await.is_err() {
            tracing::warn!("stopping although an apply has not finished");
        }
    }
}

fn unit_of(subsystem: SubsystemId) -> &'static str {
    match subsystem {
        SubsystemId::Dns => units::DNSMASQ,
    }
}

fn address_of(state: &State) -> Option<Ipv4Addr> {
    match state.node.advertised_address? {
        IpAddr::V4(address) => Some(address),
        IpAddr::V6(_) => None,
    }
}

/// What the subsystems render from. `None` until an address is known.
fn desired(state: &State, config: &Config) -> Option<DesiredState> {
    Some(DesiredState {
        advertised_address: address_of(state)?,
        zones: managed_zones(&config.zones, &state.zones),
        dns: config.dns.clone(),
    })
}

/// The status has room for one error, but what the service runs with now depends on the second.
fn full_error(failure: Failure) -> DaemonError {
    let mut error = failure.error;
    if let Rollback::Failed(rollback) = failure.rollback {
        error.message = format!("{error}; the rollback failed too: {rollback}");
        error.hint = error.hint.or(rollback.hint);
    }
    error
}

fn not_saved(error: impl std::fmt::Display) -> String {
    format!("the state is not saved, and a restart may lose the latest changes: {error}")
}

fn crashed(what: &str) -> DaemonError {
    DaemonError::new(
        ErrorCode::Internal,
        format!("{what} stopped unexpectedly, see the log"),
    )
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io;
    use std::sync::Mutex;

    use async_trait::async_trait;

    use super::*;
    use crate::service::testing::FakeUnits;

    struct NoNetwork;

    #[async_trait]
    impl NetworkSource for NoNetwork {
        async fn capture(&self) -> Result<NetworkSnapshot> {
            Ok(NetworkSnapshot::default())
        }
    }

    fn reconciler() -> Reconciler {
        Reconciler::new(Setup {
            version: "0".into(),
            config: Config::default(),
            store: StateStore::new("/nonexistent"),
            loaded: Loaded {
                state: State::new("host"),
                origin: Origin::Created,
                not_persisted: None,
            },
            subsystems: Vec::new(),
            units: Arc::new(FakeUnits::default()),
            network: Arc::new(NoNetwork),
            events: EventBus::default(),
        })
    }

    #[tokio::test]
    async fn a_revision_that_may_be_on_disk_is_never_used_for_another_state() {
        let mut reconciler = reconciler();
        let source = || io::Error::other("no space");
        let not_synced = StateError::NotSynced {
            path: "/s".into(),
            source: source(),
        };
        let not_written = StateError::Io {
            action: "write",
            path: "/s".into(),
            source: source(),
        };
        let results = VecDeque::from([Ok(()), Err(not_synced), Err(not_written), Ok(())]);
        let results = Mutex::new(results);
        let tried = Arc::new(Mutex::new(Vec::new()));
        reconciler.store = Arc::new({
            let tried = tried.clone();
            move |state| {
                tried.lock().unwrap().push(state.revision);
                results.lock().unwrap().pop_front().unwrap()
            }
        });
        let mut adopted = Vec::new();
        for _ in 0..4 {
            let _ = reconciler.accept(reconciler.state.clone()).await;
            adopted.push(reconciler.state.revision);
        }
        assert_eq!(*tried.lock().unwrap(), [1, 2, 3, 3]);
        assert_eq!(adopted, [1, 1, 1, 3]);
    }
}
