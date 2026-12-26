//! Checks that tell the user what is wrong and what to do about it.
//!
//! The doctor runs inside the daemon, which has no privileges. It changes nothing, and says so when
//! it cannot see something instead of guessing.

use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::time::Duration;

use futures::FutureExt;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio::task::spawn_blocking;
use tokio::time::timeout;

mod caddy;

use super::port_53::{Claims, Demand, list, look_hint};
use super::port_owner::{self, PortHolder};
use super::status::{StatusSnapshot, SubsystemStatus, WarningId};
use crate::accounts;
use crate::bootstrap::{self, DnsmasqSettings, Package};
use crate::config::{self, Config, ConfigError, Upstreams};
use crate::dns::DropInFiles;
use crate::dns::render::{Forwarding, ResolvFile};
use crate::dns::verify::Verifier;
use crate::domain::hostname::Hostname;
use crate::error::{DaemonError, ErrorCode, Result};
use crate::net::NetworkSnapshot;
use crate::paths::Paths;
use crate::proxy::proof::Proof;
use crate::reconcile::{NetworkSource, Routes};
use crate::service::traits::{UnitController, UnitState};
use crate::service::units;

/// How long to look for one fact. Longer than [`Doctor::ANSWER_TIMEOUT`], which gives a better
/// message.
const FACT_TIMEOUT: Duration = Duration::from_secs(4);
/// How long to look whether something changed meanwhile.
const RECHECK_TIMEOUT: Duration = Duration::from_secs(1);
/// Zones to describe one by one. They usually share a cause.
const LISTED_ZONES: usize = 3;

const AGAIN: &str = "run `dns-manager doctor` again in a few seconds; if this stays, see \
                     `journalctl -u dns-manager`";
const LOG: &str = "see `journalctl -u dns-manager`";
const SEE_STATE: &str = "the last apply failed, see the `state` check";

/// How much a [`Check`] matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Pass,
    /// Something works less well than it could, will settle by itself, or could not be checked.
    Warn,
    /// Something does not work, or will not after the next restart.
    Fail,
    /// A value from a newer daemon. Never produced, only read.
    #[serde(other)]
    Unknown,
}

impl Severity {
    fn worst(self, other: Self) -> Self {
        match (self, other) {
            (Self::Fail, _) | (_, Self::Fail) => Self::Fail,
            (Self::Warn, _) | (_, Self::Warn) => Self::Warn,
            _ => self,
        }
    }
}

/// The result of one check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    /// Stable. A newer daemon may have checks that this version does not know.
    pub id: String,
    pub severity: Severity,
    /// What was found. Can have several lines, because errors in `config.toml` do.
    pub summary: String,
    /// What to do about it. Set exactly when the check did not pass.
    pub hint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    /// The worst severity of all checks.
    pub severity: Severity,
    /// Always the same checks in the same order.
    pub checks: Vec<Check>,
}

/// Everything the checks look at.
#[derive(Clone)]
pub struct Doctor {
    pub paths: Paths,
    pub units: Arc<dyn UnitController>,
    pub network: Arc<dyn NetworkSource>,
    pub status: watch::Receiver<Arc<StatusSnapshot>>,
    /// The running configuration.
    pub config: watch::Receiver<Arc<Config>>,
    /// Should give up after [`Doctor::ANSWER_TIMEOUT`].
    pub verifier: Verifier,
    /// What became of the stored Routes.
    pub routes: watch::Receiver<Arc<Routes>>,
    /// Should give up after [`Doctor::ANSWER_TIMEOUT`].
    pub proof: Proof,
}

impl Doctor {
    /// How long to wait for dnsmasq, for all Zones together.
    pub const ANSWER_TIMEOUT: Duration = Duration::from_secs(3);

    /// The most that [`run`](Self::run) can take: it looks twice if something changed meanwhile.
    pub const RUN_LIMIT: Duration = FACT_TIMEOUT
        .saturating_add(RECHECK_TIMEOUT)
        .saturating_mul(2);

    /// Runs every check. Takes a few milliseconds if all is well, and never fails as a whole: what
    /// cannot be found out is reported by the check that needed it.
    pub async fn run(&self) -> DoctorReport {
        let mut facts = self.gather().await;
        if self.is_outdated(&facts).await {
            facts = self.gather().await;
        }
        // Facts from before and after a change contradict each other without anything being wrong.
        let outdated = self.is_outdated(&facts).await;
        self.judge(&facts, outdated)
    }

    async fn gather(&self) -> Facts {
        let status = self.status.borrow().clone();
        let config = self.config.borrow().clone();
        let routes = self.routes.borrow().clone();
        let (
            dnsmasq,
            caddy,
            resolved,
            daemon,
            network,
            answers,
            packages,
            holders,
            drop_in,
            files,
            socket,
            web_holders,
            imports,
            caddy_file,
        ) = tokio::join!(
            self.unit(units::DNSMASQ),
            self.unit(units::CADDY),
            self.unit(units::RESOLVED),
            self.unit(units::DAEMON),
            fact("reading the network state", self.network.capture()),
            fact("asking dnsmasq", self.answers(&status, &config)),
            self.read("reading the installed packages", |doctor| {
                Ok(bootstrap::packages(&doctor.paths))
            }),
            self.read("looking for the users of port 53", |doctor| {
                port_owner::holders(&doctor.paths.host("/proc"), 53)
                    .map_err(|error| DaemonError::io("cannot read the sockets", &error))
            }),
            self.read("reading the drop-in", Self::live_drop_in),
            self.read("reading the configuration files", {
                let upstreams = config.dns.upstreams.clone();
                move |doctor| Ok(doctor.config_files(&upstreams))
            }),
            fact(
                "looking up the group of the control socket",
                self.socket_group(&config.access.socket_group)
            ),
            self.read("looking for the users of ports 80 and 443", |doctor| {
                caddy::web_holders(&doctor.paths)
            }),
            self.read("reading the Caddyfile", |doctor| {
                caddy::imports_the_caddy_file(&doctor.paths)
            }),
            fact("looking at the Caddy file", self.caddy_file(&status)),
        );
        Facts {
            status,
            config,
            dnsmasq,
            caddy,
            resolved,
            daemon,
            network,
            answers,
            packages,
            holders,
            drop_in,
            files,
            socket,
            routes,
            web_holders,
            imports,
            caddy_file,
        }
    }

    /// Whether what the facts were compared with changed while they were gathered.
    async fn is_outdated(&self, facts: &Facts) -> bool {
        let drop_in = self.read("reading the drop-in", Self::live_drop_in);
        // The files change while the status does not when the same revision is applied again.
        if let (Ok(then), Ok(Ok(now))) = (&facts.drop_in, timeout(RECHECK_TIMEOUT, drop_in).await)
            && *then != now
        {
            return true;
        }
        let caddy_file = self.read("reading the Caddy file", |doctor| {
            caddy::live_file(&doctor.paths)
        });
        if let (Ok(then), Ok(Ok(now))) = (
            &facts.caddy_file,
            timeout(RECHECK_TIMEOUT, caddy_file).await,
        ) && then.live != now
        {
            return true;
        }
        let (then, now) = (&facts.status, self.status.borrow().clone());
        then.daemon.revision != now.daemon.revision
            || then.node.advertised_address != now.node.advertised_address
            || then.zones != now.zones
            || then.subsystems != now.subsystems
            || facts.config != *self.config.borrow()
            || facts.routes != *self.routes.borrow()
    }

    /// `pending` means that differences are to be expected, and settle by themselves.
    fn judge(&self, facts: &Facts, outdated: bool) -> DoctorReport {
        let pending = outdated || is_pending(facts);
        // What Caddy has yet to do is of no concern to DNS, and the other way round.
        let proxy_pending = outdated || caddy::is_pending(facts);
        let status = &facts.status;
        let checks = vec![
            check("packages", |found| check_packages(found, facts)),
            check("units", |found| {
                check_units(found, facts, pending, proxy_pending);
            }),
            check("port-53", |found| check_port(found, facts, pending)),
            check("dropin-hash", |found| {
                check_drop_in(found, &facts.drop_in, &status.subsystems.dns, pending);
            }),
            check("dns-answers", |found| {
                let failed = status.subsystems.dns.failed();
                check_answers(found, &facts.answers, failed, pending);
            }),
            check("state", |found| check_state(found, status, &self.paths)),
            check("config", |found| check_config(found, facts)),
            check("address", |found| check_address(found, facts)),
            check("ports-80-443", |found| {
                caddy::check_ports(found, facts, proxy_pending);
            }),
            check("caddy-import", |found| {
                caddy::check_import(found, facts, proxy_pending);
            }),
            check("routes", |found| {
                caddy::check_routes(found, facts, proxy_pending)
            }),
        ];
        DoctorReport {
            severity: checks
                .iter()
                .fold(Severity::Pass, |worst, check| worst.worst(check.severity)),
            checks,
        }
    }

    async fn unit(&self, unit: &'static str) -> Result<UnitState> {
        fact(
            &format!("asking systemd about {unit}"),
            self.units.unit_state(unit),
        )
        .await
    }

    /// Reads files where that may block.
    async fn read<T: Send + 'static>(
        &self,
        what: &str,
        read: impl FnOnce(&Self) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let doctor = self.clone();
        let read = spawn_blocking(move || read(&doctor));
        fact(what, async { read.await.map_err(|_| crashed(what))? }).await
    }

    async fn answers(&self, status: &StatusSnapshot, config: &Config) -> Result<Answers> {
        if status.zones.is_empty() {
            return Ok(Answers::NoZones(self.verifier.verify("").await));
        }
        let Some(address) = status.node.advertised_address else {
            return Ok(Answers::NoAddress);
        };
        let zones: Vec<_> = status.zones.iter().map(|zone| zone.name.clone()).collect();
        let ttl = config.dns.record_ttl;
        let results = self.verifier.verify_each(&zones, address, ttl).await;
        Ok(Answers::Zones(zones.into_iter().zip(results).collect()))
    }

    fn live_drop_in(&self) -> Result<LiveDropIn> {
        let files = DropInFiles::new(&self.paths);
        let live = files.live();
        let failed = |error: &std::io::Error| {
            DaemonError::io(format!("cannot read {}", live.display()), error)
        };
        let hash = match std::fs::read(&live) {
            Ok(contents) => Some(bootstrap::sha256_hex(&contents)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(failed(&error)),
        };
        Ok(LiveDropIn {
            hash,
            unproven: files.is_unproven().map_err(|error| failed(&error))?,
        })
    }

    async fn socket_group(&self, wanted: &str) -> Result<SocketGroup> {
        let Ok(socket) = std::fs::metadata(&self.paths.control_socket) else {
            return Ok(SocketGroup::Right);
        };
        Ok(match accounts::group_id(wanted).await? {
            None => SocketGroup::Missing,
            Some(gid) if gid == socket.gid() => SocketGroup::Right,
            Some(_) => SocketGroup::Other,
        })
    }

    fn config_files(&self, upstreams: &Upstreams) -> ConfigFiles {
        ConfigFiles {
            candidate: config::load(&self.paths.config_file),
            dnsmasq: bootstrap::dnsmasq_settings(&self.paths),
            forwarding: Forwarding::resolve(upstreams, &self.paths),
        }
    }
}

// ---- facts ----

/// What one look at the host found.
struct Facts {
    status: Arc<StatusSnapshot>,
    /// The running configuration.
    config: Arc<Config>,
    dnsmasq: Result<UnitState>,
    caddy: Result<UnitState>,
    resolved: Result<UnitState>,
    daemon: Result<UnitState>,
    network: Result<NetworkSnapshot>,
    answers: Result<Answers>,
    packages: Result<Vec<Package>>,
    holders: Result<Vec<PortHolder>>,
    drop_in: Result<LiveDropIn>,
    files: Result<ConfigFiles>,
    socket: Result<SocketGroup>,
    routes: Arc<Routes>,
    /// Who listens on port 80 or 443.
    web_holders: Result<Vec<PortHolder>>,
    /// Whether the Caddyfile imports the Caddy file.
    imports: Result<bool>,
    caddy_file: Result<caddy::CaddyFacts>,
}

enum SocketGroup {
    /// Its members can use the control socket, or there is no socket.
    Right,
    Other,
    /// There is no such group.
    Missing,
}

enum Answers {
    /// Whether dnsmasq answers at all.
    NoZones(Result<()>),
    /// There is nothing to compare the answers with.
    NoAddress,
    Zones(Vec<(Hostname, Result<()>)>),
}

#[derive(PartialEq, Eq)]
struct LiveDropIn {
    /// `None` if there is no such file.
    hash: Option<String>,
    unproven: bool,
}

struct ConfigFiles {
    candidate: std::result::Result<Config, ConfigError>,
    dnsmasq: DnsmasqSettings,
    forwarding: Result<Forwarding>,
}

/// Limits the time a fact may take, and turns a panic into an error.
async fn fact<T>(what: &str, find: impl Future<Output = Result<T>>) -> Result<T> {
    match timeout(FACT_TIMEOUT, AssertUnwindSafe(find).catch_unwind()).await {
        Ok(Ok(result)) => result,
        Ok(Err(_)) => Err(crashed(what)),
        Err(_) => Err(DaemonError::new(
            ErrorCode::Timeout,
            format!("{what} took longer than {FACT_TIMEOUT:?}"),
        )),
    }
}

fn crashed(what: &str) -> DaemonError {
    DaemonError::new(ErrorCode::Internal, format!("{what} stopped unexpectedly"))
        .with_hint(format!("this is a bug in dns-manager; {LOG}"))
}

// ---- findings ----

/// What a check found. Every problem needs a hint.
#[derive(Default)]
struct Findings {
    good: String,
    problems: Vec<(Severity, String, String)>,
}

impl Findings {
    /// The summary if nothing is wrong.
    fn pass(&mut self, summary: impl Into<String>) {
        self.good = summary.into();
    }

    fn report(&mut self, severity: Severity, summary: impl Into<String>, hint: impl Into<String>) {
        self.problems.push((severity, summary.into(), hint.into()));
    }

    fn warn(&mut self, summary: impl Into<String>, hint: impl Into<String>) {
        self.problems
            .push((Severity::Warn, summary.into(), hint.into()));
    }

    fn fail(&mut self, summary: impl Into<String>, hint: impl Into<String>) {
        self.problems
            .push((Severity::Fail, summary.into(), hint.into()));
    }

    /// Something could not be found out, which says nothing about whether it works.
    fn unknown(&mut self, error: &DaemonError) {
        self.warn(
            format!("could not be checked: {error}"),
            hint_of(error, LOG),
        );
    }

    fn into_check(self, id: &str) -> Check {
        let mut check = Check {
            id: id.to_owned(),
            severity: Severity::Pass,
            summary: self.good,
            hint: None,
        };
        if self.problems.is_empty() {
            return check;
        }
        let (mut summaries, mut hints) = (Vec::new(), Vec::new());
        for (severity, summary, hint) in self.problems {
            check.severity = check.severity.worst(severity);
            summaries.push(summary);
            if !hints.contains(&hint) {
                hints.push(hint);
            }
        }
        check.summary = summaries.join("; ");
        check.hint = Some(hints.join("; "));
        check
    }
}

fn check(id: &str, judge: impl FnOnce(&mut Findings)) -> Check {
    let judged = catch_unwind(AssertUnwindSafe(|| {
        let mut found = Findings::default();
        judge(&mut found);
        found
    }));
    judged
        .unwrap_or_else(|_| {
            let mut found = Findings::default();
            found.unknown(&crashed("the check"));
            found
        })
        .into_check(id)
}

fn hint_of(error: &DaemonError, otherwise: &str) -> String {
    error.hint.clone().unwrap_or_else(|| otherwise.to_owned())
}

/// The Desired State is about to be applied, or being applied once more, so differences are to be
/// expected.
fn is_pending(facts: &Facts) -> bool {
    let again = facts.drop_in.as_ref().is_ok_and(|live| live.unproven);
    is_unapplied(&facts.status) || (again && !facts.status.subsystems.dns.failed())
}

fn is_unapplied(status: &StatusSnapshot) -> bool {
    let dns = &status.subsystems.dns;
    !dns.failed() && !dns.is_current(status.daemon.revision)
}

// ---- checks ----

fn check_packages(found: &mut Findings, facts: &Facts) {
    let packages = match &facts.packages {
        Ok(packages) => packages,
        Err(error) => return found.unknown(error),
    };
    let describe = |package: &Package| match (&package.version, package.installed) {
        (Some(version), _) => format!("{} {version}", package.name),
        (None, true) => format!("{} is installed", package.name),
        (None, false) => format!("{} is not installed", package.name),
    };
    found.pass(packages.iter().map(describe).collect::<Vec<_>>().join(", "));
    for package in packages.iter().filter(|package| !package.installed) {
        match package.name {
            "dnsmasq" => found.fail(
                "dnsmasq is not installed, so nothing answers for the zones",
                "run `sudo pacman -S dnsmasq`, then `sudo dns-manager bootstrap`",
            ),
            "polkit" => found.warn(
                "polkit is not installed, so the daemon may not restart dnsmasq",
                "run `sudo pacman -S polkit`",
            ),
            "caddy" if !facts.routes.routes.is_empty() => found.fail(
                "caddy is not installed, so no Route is served",
                "run `sudo pacman -S caddy`, then `sudo dns-manager bootstrap`",
            ),
            // Nothing needs the others yet.
            _ => {}
        }
    }
}

fn check_units(found: &mut Findings, facts: &Facts, pending: bool, proxy_pending: bool) {
    let unit = units::DNSMASQ;
    let caddy = match &facts.caddy {
        Ok(state) if !state.is_installed() => "not installed".to_owned(),
        Ok(state) => state.active.clone(),
        Err(_) => "in an unknown state".to_owned(),
    };
    if facts.routes.routes.is_empty() {
        found.pass(format!(
            "{unit} is active and enabled; {} is {caddy}, which does not matter yet",
            units::CADDY
        ));
    } else {
        found.pass(format!(
            "{unit} and {} are active and enabled",
            units::CADDY
        ));
        caddy::check_unit(found, facts, proxy_pending);
    }
    // It is not installed as a unit where somebody develops it.
    let daemon = facts.daemon.as_ref().ok().filter(|d| d.is_installed());
    if daemon.is_some_and(|daemon| !daemon.enabled) {
        found.warn(
            format!("{} does not start at boot", units::DAEMON),
            format!("run `sudo systemctl enable {}`", units::DAEMON),
        );
    }
    let state = match &facts.dnsmasq {
        Ok(state) => state,
        Err(error) => return found.unknown(error),
    };
    match (state.load.as_str(), state.active.as_str()) {
        ("not-found", _) => found.fail(
            format!("{unit} does not exist"),
            "run `sudo pacman -S dnsmasq`, then `sudo dns-manager bootstrap`",
        ),
        ("masked", _) => found.fail(
            format!("{unit} is masked, so nothing can start it"),
            format!("run `sudo systemctl unmask {unit}`, then `sudo dns-manager bootstrap`"),
        ),
        _ if state.is_active() => {
            if !state.enabled {
                // The unit of the daemon wants it, so it may start at boot all the same.
                found.warn(
                    format!("{unit} is active, but not enabled to start at boot by itself"),
                    format!("run `sudo systemctl enable {unit}`"),
                );
            }
        }
        (_, "activating" | "deactivating") => {
            found.warn(format!("{unit} is {}", state.active), AGAIN);
        }
        (_, active) if pending => {
            found.warn(
                format!("{unit} is {active} while a configuration is being applied"),
                AGAIN,
            );
        }
        (_, "failed") => found.fail(
            format!("{unit} has failed"),
            format!(
                "see `journalctl -u {unit}`, fix the cause, and run `sudo systemctl restart {unit}`"
            ),
        ),
        (_, active) => found.fail(
            format!("{unit} is {active}"),
            format!("run `sudo systemctl enable --now {unit}`"),
        ),
    }
}

/// Only root sees who holds the sockets of other users, and dnsmasq runs as one. So a holder that
/// cannot be seen counts as dnsmasq as long as nothing speaks against that.
fn check_port(found: &mut Findings, facts: &Facts, pending: bool) {
    let unit = units::DNSMASQ;
    let holders = match &facts.holders {
        Ok(holders) => holders,
        Err(error) => {
            let error = error.clone().with_hint(look_hint(true));
            return found.unknown(&error);
        }
    };
    let node = &facts.status.node;
    let advertised = node.advertised_address.map(IpAddr::from);
    let (is_active, is_down) = facts.dnsmasq.as_ref().map_or((false, false), |state| {
        // To apply a configuration is to restart it.
        let is_down = !pending && matches!(state.active.as_str(), "inactive" | "failed");
        (state.is_active(), is_down)
    });
    let claims = Claims::find(
        holders,
        Demand {
            advertised: node.advertised_address,
            starts: is_down,
            runs: !is_down,
        },
    );
    let Claims {
        open,
        foreign,
        unseen,
        ..
    } = &claims;
    // Whether dnsmasq answers on 127.0.0.1 as it should, if that is known.
    let answers = match &facts.answers {
        Ok(Answers::NoZones(result)) => Some(result.is_ok()),
        Ok(Answers::Zones(zones)) => Some(zones.iter().all(|(_, result)| result.is_ok())),
        Ok(Answers::NoAddress) | Err(_) => None,
    };

    if !foreign.is_empty() {
        found.fail(
            format!("port 53 is not held by {unit}, but by {}", list(foreign)),
            claims.foreign_hint(&format!("run `sudo systemctl restart {unit}`")),
        );
    }
    let may_be_dnsmasq = !is_down && answers.unwrap_or(is_active);
    if !unseen.is_empty() && !may_be_dnsmasq && (is_active || !pending) {
        let holders = list(unseen);
        if is_down {
            found.fail(
                format!("dnsmasq is not running, and port 53 is held by {holders}"),
                claims.unseen_hint(),
            );
        } else {
            found.warn(
                format!("port 53 may not be held by dnsmasq, but by {holders}"),
                claims.unseen_hint(),
            );
        }
    }

    // The daemon can only send queries to 127.0.0.1, so for other devices it has to do with
    // looking at the sockets. Without a LAN address, the `address` check has the better message.
    // An address that this machine does not have is up to that check, too.
    let lan = advertised.filter(|ip| {
        !ip.is_loopback() && node.degraded_reason.is_none() && has_address(facts) != Some(false)
    });
    let is_open = |address: IpAddr| open.iter().any(|ip| ip.is_unspecified() || *ip == address);
    if is_active
        && !pending
        && let Some(lan) = lan.filter(|lan| !is_open(*lan))
    {
        found.fail(
            format!(
                "{unit} is active, but does not listen on {lan}, so other devices cannot ask it"
            ),
            "look for `listen-address`, `interface`, `except-interface`, and `port` in \
             /etc/dnsmasq.conf and what it includes",
        );
    }

    let lan = lan.filter(|lan| is_open(*lan));
    let other_devices = lan.map_or(String::new(), |lan| {
        format!("; for other devices, only the open socket for {lan} was checked")
    });
    found.pass(if open.is_empty() && unseen.is_empty() {
        "port 53 is free where dnsmasq needs it".to_owned()
    } else if answers == Some(true) {
        format!("dnsmasq answers on 127.0.0.1:53{other_devices}")
    } else if unseen.is_empty() {
        "port 53 is held by dnsmasq".to_owned()
    } else if is_active {
        "port 53 is in use, and dnsmasq is active".to_owned()
    } else {
        "port 53 is in use while dnsmasq is being restarted".to_owned()
    });
}

/// Whether this machine has the Advertised Address. `None` if either is unknown.
fn has_address(facts: &Facts) -> Option<bool> {
    let advertised = facts.status.node.advertised_address?;
    let network = facts.network.as_ref().ok()?;
    Some(network.addresses.iter().any(|a| a.address == advertised))
}

fn check_drop_in(
    found: &mut Findings,
    live: &Result<LiveDropIn>,
    dns: &SubsystemStatus,
    pending: bool,
) {
    let live = match live {
        Ok(live) => live,
        Err(error) => return found.unknown(error),
    };
    let wait = if dns.failed() { SEE_STATE } else { AGAIN };
    match (&dns.artifact_hash, &live.hash) {
        (None, Some(_)) => found.warn(
            "nothing was applied yet since the daemon started, so there is nothing to compare the \
             drop-in with",
            wait,
        ),
        (None, None) => found.warn("nothing was applied yet, and there is no drop-in", wait),
        (Some(_), None) => found.fail(
            "the drop-in is missing, although it was applied",
            "run `sudo dns-manager reload` to write it again; if that fails, run \
             `sudo dns-manager bootstrap`",
        ),
        (Some(applied), Some(live_hash)) if applied == live_hash => {
            if live.unproven {
                found.warn(
                    "the drop-in is the one applied last, but dnsmasq may not use it, because \
                     applying it again has not finished",
                    wait,
                );
            }
            found.pass("the drop-in is the one applied last");
        }
        _ if pending => found.warn("a new drop-in is being applied", AGAIN),
        _ if dns.failed() => found.fail(
            "the drop-in is not the one applied last, and could not be restored",
            SEE_STATE,
        ),
        _ => found.fail(
            "something else changed the drop-in since it was applied",
            "put your own settings into /etc/dnsmasq.conf, and run `sudo dns-manager reload` to \
             restore the drop-in",
        ),
    }
}

fn check_answers(found: &mut Findings, answers: &Result<Answers>, failed: bool, pending: bool) {
    let zones = match answers {
        Err(error) => return found.unknown(error),
        Ok(Answers::NoAddress) => {
            return found.warn(
                "no address is selected yet that the zones could have",
                AGAIN,
            );
        }
        Ok(Answers::NoZones(Err(error))) if pending => {
            return found.warn(error.to_string(), AGAIN);
        }
        Ok(Answers::NoZones(Err(error))) => {
            return found.fail(error.to_string(), hint_of(error, LOG));
        }
        Ok(Answers::NoZones(Ok(()))) => {
            return found.warn(
                "dnsmasq answers, but no zone is configured",
                "add a `[[zones]]` entry to config.toml, and run `sudo dns-manager reload`",
            );
        }
        Ok(Answers::Zones(zones)) => zones,
    };
    let errors: Vec<_> = zones.iter().filter_map(|(_, r)| r.as_ref().err()).collect();
    let Some(first) = errors.first() else {
        let names: Vec<_> = zones.iter().map(|(zone, _)| zone.as_str()).collect();
        return found.pass(format!(
            "asked on 127.0.0.1, dnsmasq answers as it should for {}",
            names.join(", ")
        ));
    };
    let mut summary = format!("{} of {} zones do not work: ", errors.len(), zones.len());
    let listed: Vec<_> = errors
        .iter()
        .take(LISTED_ZONES)
        .map(ToString::to_string)
        .collect();
    summary.push_str(&listed.join("; "));
    if errors.len() > LISTED_ZONES {
        summary.push_str("; and so on");
    }
    if pending {
        found.warn(summary, AGAIN);
    } else if failed {
        found.fail(summary, SEE_STATE);
    } else {
        found.fail(summary, hint_of(first, LOG));
    }
}

fn check_state(found: &mut Findings, status: &StatusSnapshot, paths: &Paths) {
    let revision = status.daemon.revision;
    let dns = &status.subsystems.dns;
    let proxy = &status.subsystems.proxy;
    // What the proxy has not applied is up to the `caddy-import` and `routes` checks.
    let applied = if proxy.input_revision.is_none() || proxy.is_current(revision) {
        format!("revision {revision} is applied")
    } else {
        format!("dnsmasq is up to date with revision {revision}")
    };
    found.pass(format!(
        "the state was loaded without repair, and {applied}"
    ));
    for warning in &status.warnings {
        match warning.id {
            WarningId::StateRecovered => found.warn(
                &warning.message,
                "check with `dns-manager status` that nothing is missing; this stays until the \
                 daemon restarts",
            ),
            WarningId::StateNotSaved => found.fail(
                &warning.message,
                format!(
                    "check the free space and the permissions of {}",
                    paths.state_dir.display()
                ),
            ),
            _ => {}
        }
    }
    if dns.failed() {
        let (cause, hint) = match &dns.last_error {
            Some(error) => (format!(": {error}"), hint_of(error, LOG)),
            None => (String::new(), LOG.to_owned()),
        };
        // The error can be older than the revision.
        let consequence = if dns.is_current(revision) {
            String::new()
        } else {
            format!("revision {revision} is not applied: ")
        };
        found.fail(format!("{consequence}the last apply failed{cause}"), hint);
    } else if is_unapplied(status) {
        found.warn(format!("revision {revision} is not applied yet"), AGAIN);
    }
}

fn check_config(found: &mut Findings, facts: &Facts) {
    let running = &*facts.config;
    let files = match &facts.files {
        Ok(files) => files,
        Err(error) => return found.unknown(error),
    };
    found.pass("config.toml is valid and in use");
    match &files.candidate {
        Ok(candidate) if candidate == running => {}
        Ok(_) => found.warn(
            "config.toml was changed, and the daemon still uses the previous one",
            "run `sudo dns-manager reload`",
        ),
        Err(error @ ConfigError::Read { path, .. }) => found.fail(
            format!("{error}; the daemon could not start again"),
            format!(
                "make sure that {} exists and that the user `dns-manager` can read it",
                path.display()
            ),
        ),
        Err(error @ ConfigError::Invalid(_)) => found.fail(
            format!(
                "config.toml is invalid, and the daemon could not start again: {}",
                error.to_string().trim_end()
            ),
            "correct it, and run `sudo dns-manager reload`",
        ),
    }

    let group = &running.access.socket_group;
    let user = accounts::SERVICE_USER;
    match &facts.socket {
        Ok(SocketGroup::Right) => {}
        Ok(SocketGroup::Other) => found.warn(
            format!(
                "the control socket does not belong to the group `{group}` of \
                 `access.socket_group`, so its members cannot use it"
            ),
            format!(
                "run `sudo usermod -aG {group} {user}`, because the daemon can only pass the \
                 socket to a group of its own user, then `sudo systemctl restart {}`",
                units::DAEMON
            ),
        ),
        Ok(SocketGroup::Missing) => found.warn(
            format!("the group `{group}` of `access.socket_group` does not exist"),
            format!(
                "correct it, or run `sudo groupadd {group}` and `sudo usermod -aG {group} {user}`; \
                 then run `sudo systemctl restart {}`",
                units::DAEMON
            ),
        ),
        Err(error) => found.unknown(error),
    }

    let inherits = running.dns.upstreams == Upstreams::Inherit;
    let settings = &files.dnsmasq;
    let include = if settings.included {
        ""
    } else {
        ", and no file that can be read includes the drop-in"
    };
    for problem in &settings.unreadable {
        found.warn(
            format!("the settings of dnsmasq could not be checked completely: {problem}{include}"),
            "let the user `dns-manager` read that file, or look there for `bind-interfaces`, \
             `local-service`, `local-ttl`, and `no-resolv` yourself; if nothing includes the drop-in, run \
             `sudo dns-manager bootstrap`",
        );
    }
    if !settings.included && settings.unreadable.is_empty() {
        found.fail(
            "/etc/dnsmasq.conf does not include the drop-in",
            "run `sudo dns-manager bootstrap`",
        );
    }
    for conflict in &settings.conflicts {
        found.fail(
            conflict.to_string(),
            format!(
                "remove that line, and run `sudo systemctl restart {}`",
                units::DNSMASQ
            ),
        );
    }
    if let Some(problem) = settings.no_resolv.as_ref().filter(|_| inherits) {
        found.warn(
            problem,
            "remove that line, or list the servers in `dns.upstreams`",
        );
    }
    match &files.forwarding {
        Err(error) => found.fail(error.to_string(), hint_of(error, LOG)),
        Ok(Forwarding::ResolvFile(file @ ResolvFile::SystemdResolved))
            if facts
                .resolved
                .as_ref()
                .is_ok_and(|state| !state.is_active()) =>
        {
            found.warn(
                format!(
                    "the DNS Upstreams are inherited from {}, which is out of date because {} is not \
                     active",
                    file.path(),
                    units::RESOLVED
                ),
                format!(
                    "run `sudo systemctl enable --now {}`, or list the servers in `dns.upstreams`",
                    units::RESOLVED
                ),
            );
        }
        Ok(_) => {}
    }
}

fn check_address(found: &mut Findings, facts: &Facts) {
    let status = &facts.status;
    let node = &status.node;
    let Some(address) = node.advertised_address else {
        return found.warn("no address is selected yet", AGAIN);
    };
    let reason = node.reason.as_deref().unwrap_or("unknown reason");
    found.pass(format!("{address} is advertised ({reason})"));
    if let Some(problem) = &node.degraded_reason {
        found.warn(
            format!("other devices cannot use {address}: {problem}"),
            "connect this machine to the LAN, or set `network.advertised_interface`; if its \
             address is a different one afterwards, change the DNS server on the devices that use \
             the old one",
        );
    } else if has_address(facts) == Some(false) {
        let hint = if facts.config.network.advertised_address.is_some() {
            "correct `network.advertised_address`, unless another device passes on what it gets on \
             that address; then check there that other devices can ask dnsmasq"
        } else {
            AGAIN
        };
        found.warn(
            format!("this machine does not have the address {address}"),
            hint,
        );
    }
    for warning in &status.warnings {
        let hint = match warning.id {
            WarningId::AddressChangedRecently => {
                "change the DNS server on the devices that use the old address, and reserve the \
                 address in the DHCP settings of the router"
            }
            WarningId::ConfiguredInterfaceUnusable => {
                "connect that interface, or correct `network.advertised_interface`"
            }
            WarningId::NetworkUnreadable => LOG,
            _ => continue,
        };
        found.warn(&warning.message, hint);
    }
}
