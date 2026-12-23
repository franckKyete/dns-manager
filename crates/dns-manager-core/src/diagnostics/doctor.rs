//! Checks that tell the user what is wrong and what to do about it.
//!
//! The doctor runs inside the daemon, which has no privileges. It changes nothing, and says so when
//! it cannot see something instead of guessing.

use std::net::{IpAddr, Ipv4Addr};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use futures::FutureExt;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio::task::spawn_blocking;
use tokio::time::timeout;

use super::port_owner::{self, PortHolder, Protocol};
use super::status::{ApplyResult, StatusSnapshot, SubsystemStatus, WarningId};
use crate::bootstrap::{self, DnsmasqSettings, Package};
use crate::config::{self, Config, ConfigError, Upstreams};
use crate::dns::DropInFiles;
use crate::dns::render::{Forwarding, ResolvFile};
use crate::dns::verify::Verifier;
use crate::domain::hostname::Hostname;
use crate::error::{DaemonError, ErrorCode, Result};
use crate::paths::Paths;
use crate::service::traits::{UnitController, UnitState};
use crate::service::units;

/// How long to look for one fact. Longer than [`Doctor::ANSWER_TIMEOUT`], which gives a better
/// message.
const FACT_TIMEOUT: Duration = Duration::from_secs(5);
/// Zones to describe one by one. They usually share a cause.
const LISTED_ZONES: usize = 3;

const AGAIN: &str = "run `dns-manager doctor` again in a few seconds; if this stays, see \
                     `journalctl -u dns-manager.service`";
const LOG: &str = "see `journalctl -u dns-manager.service`";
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
    /// The file the daemon was started with, which can be another than `paths` says.
    pub config_file: PathBuf,
    pub units: Arc<dyn UnitController>,
    pub status: watch::Receiver<Arc<StatusSnapshot>>,
    /// The running configuration.
    pub config: watch::Receiver<Arc<Config>>,
    /// Should give up after [`Doctor::ANSWER_TIMEOUT`].
    pub verifier: Verifier,
}

impl Doctor {
    /// How long to wait for dnsmasq, for all Zones together.
    pub const ANSWER_TIMEOUT: Duration = Duration::from_secs(3);

    /// Runs every check. Takes a few seconds at most, and never fails as a whole: what cannot be
    /// found out is reported by the check that needed it.
    pub async fn run(&self) -> DoctorReport {
        let status = self.status.borrow().clone();
        let config = self.config.borrow().clone();

        let (dnsmasq, caddy, resolved, answers, packages, holders, drop_in, files) = tokio::join!(
            self.unit(units::DNSMASQ),
            self.unit(units::CADDY),
            self.unit(units::RESOLVED),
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
        );

        let checks = vec![
            check("packages", |found| check_packages(found, &packages)),
            check("units", |found| check_units(found, &dnsmasq, &caddy)),
            check("port-53", |found| {
                let advertised = status.node.advertised_address;
                check_port(found, &holders, &dnsmasq, &answers, advertised)
            }),
            check("dropin-hash", |found| {
                check_drop_in(found, &drop_in, &status.subsystems.dns, is_pending(&status))
            }),
            check("dns-answers", |found| {
                check_answers(found, &answers, &status);
            }),
            check("state", |found| check_state(found, &status, &self.paths)),
            check("config", |found| {
                check_config(found, &files, &config, &resolved);
            }),
            check("address", |found| check_address(found, &status)),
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

    fn config_files(&self, upstreams: &Upstreams) -> ConfigFiles {
        ConfigFiles {
            candidate: config::load(&self.config_file),
            dnsmasq: bootstrap::dnsmasq_settings(&self.paths),
            forwarding: Forwarding::resolve(upstreams, &self.paths),
        }
    }
}

// ---- facts ----

enum Answers {
    /// Whether dnsmasq answers at all.
    NoZones(Result<()>),
    /// There is nothing to compare the answers with.
    NoAddress,
    Zones(Vec<(Hostname, Result<()>)>),
}

struct LiveDropIn {
    /// `None` if there is no such file.
    hash: Option<String>,
    unproven: bool,
}

struct ConfigFiles {
    candidate: std::result::Result<Config, ConfigError>,
    dnsmasq: Result<DnsmasqSettings>,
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

fn has_failed(dns: &SubsystemStatus) -> bool {
    matches!(
        dns.last_result,
        Some(ApplyResult::Failed | ApplyResult::RolledBack)
    )
}

/// The Desired State is about to be applied, so differences are to be expected.
fn is_pending(status: &StatusSnapshot) -> bool {
    let dns = &status.subsystems.dns;
    !has_failed(dns) && dns.applied_revision != Some(status.daemon.revision)
}

// ---- checks ----

fn check_packages(found: &mut Findings, packages: &Result<Vec<Package>>) {
    let packages = match packages {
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
            // Nothing needs the others yet.
            _ => {}
        }
    }
}

fn check_units(found: &mut Findings, dnsmasq: &Result<UnitState>, caddy: &Result<UnitState>) {
    let unit = units::DNSMASQ;
    let caddy = match caddy {
        Ok(state) if !state.is_installed() => "not installed".to_owned(),
        Ok(state) => state.active.clone(),
        Err(_) => "in an unknown state".to_owned(),
    };
    found.pass(format!(
        "{unit} is active and enabled; {} is {caddy}, which does not matter yet",
        units::CADDY
    ));
    let state = match dnsmasq {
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
                found.warn(
                    format!("{unit} is active, but does not start at boot"),
                    format!("run `sudo systemctl enable {unit}`"),
                );
            }
        }
        (_, "activating" | "deactivating") => {
            found.warn(format!("{unit} is {}", state.active), AGAIN);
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
fn check_port(
    found: &mut Findings,
    holders: &Result<Vec<PortHolder>>,
    dnsmasq: &Result<UnitState>,
    answers: &Result<Answers>,
    advertised: Option<Ipv4Addr>,
) {
    let holders = match holders {
        Ok(holders) => holders,
        Err(error) => {
            let error = error.clone().with_hint(port_hint(true));
            return found.unknown(&error);
        }
    };
    // With `bind-dynamic`, dnsmasq has one socket per address and does without those it cannot get.
    // So the stub of systemd-resolved on 127.0.0.53, or a dnsmasq for virtual machines on their
    // bridge, is not in its way.
    let is_needed = |ip: IpAddr| {
        let ip = ip.to_canonical();
        ip.is_unspecified() || ip == Ipv4Addr::LOCALHOST || advertised.is_some_and(|a| ip == a)
    };
    let is_active = dnsmasq.as_ref().is_ok_and(UnitState::is_active);
    let is_down = dnsmasq
        .as_ref()
        .is_ok_and(|state| matches!(state.active.as_str(), "inactive" | "failed"));

    let (mut held, mut foreign, mut unseen) = (false, Vec::new(), Vec::new());
    for holder in holders {
        if !is_needed(holder.socket.address.ip()) {
            continue;
        }
        held = true;
        if holder.processes.is_empty() {
            unseen.push(holder);
        } else if is_down || !holder.processes.iter().any(|p| p.name == "dnsmasq") {
            foreign.push(holder);
        }
    }

    if !foreign.is_empty() {
        found.fail(
            format!(
                "port 53 is not held by {}, but by {}",
                units::DNSMASQ,
                list(&foreign)
            ),
            format!(
                "stop that service or keep it off port 53, then run `sudo systemctl restart {}`",
                units::DNSMASQ
            ),
        );
    }
    let (good, bad) = match answers {
        Ok(Answers::NoZones(result)) => (result.is_ok(), result.is_err()),
        Ok(Answers::NoAddress) | Err(_) => (false, false),
        Ok(Answers::Zones(zones)) => {
            let good = zones.iter().all(|(_, result)| result.is_ok());
            (good, !good)
        }
    };
    if !unseen.is_empty() && !good && !(is_active && !bad) {
        let has_udp = unseen.iter().any(|h| h.socket.protocol == Protocol::Udp);
        let holders = list(&unseen);
        if is_down {
            found.fail(
                format!("dnsmasq is not running, and port 53 is held by {holders}"),
                port_hint(has_udp),
            );
        } else {
            found.warn(
                format!("port 53 may not be held by dnsmasq, but by {holders}"),
                port_hint(has_udp),
            );
        }
    }
    if !held && is_active && !good {
        found.warn(
            format!(
                "{} is active, but does not listen on port 53",
                units::DNSMASQ
            ),
            "look for `port`, `interface`, and `listen-address` in /etc/dnsmasq.conf and what it \
             includes",
        );
    }
    found.pass(match (held, unseen.is_empty()) {
        (false, _) => "port 53 is free where dnsmasq needs it",
        (true, true) => "port 53 is held by dnsmasq",
        (true, false) if good => "port 53 is in use, and dnsmasq answers on it",
        (true, false) => "port 53 is in use, and dnsmasq is active",
    });
}

fn port_hint(udp: bool) -> String {
    let option = if udp { "-lunp" } else { "-ltnp" };
    format!("run sudo ss {option} 'sport = :53'")
}

fn list(holders: &[&PortHolder]) -> String {
    let mut texts: Vec<String> = Vec::new();
    for PortHolder { socket, processes } in holders {
        let processes: Vec<_> = processes
            .iter()
            // The process chose its name, which may contain anything.
            .map(|process| format!("{} (pid {})", process.name.escape_debug(), process.pid))
            .collect();
        let who = if processes.is_empty() {
            format!("a process that only root can see (uid {})", socket.uid)
        } else {
            processes.join(", ")
        };
        let text = format!("{who} on {} {}", socket.protocol, socket.address);
        // Several threads can share an address.
        if !texts.contains(&text) {
            texts.push(text);
        }
    }
    texts.join(", ")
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
    let wait = if has_failed(dns) { SEE_STATE } else { AGAIN };
    match (&dns.artifact_hash, &live.hash) {
        (None, Some(_)) => found.warn(
            "nothing was applied yet since the daemon started, so there is nothing to compare the \
             drop-in with",
            wait,
        ),
        (None, None) => found.warn("nothing was applied yet, and there is no drop-in", wait),
        (Some(_), None) => found.fail(
            "the drop-in is missing, although it was applied",
            "run `dns-manager reload` to write it again; if that fails, run `sudo dns-manager \
             bootstrap`",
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
        _ if has_failed(dns) => found.fail(
            "the drop-in is not the one applied last, and could not be restored",
            SEE_STATE,
        ),
        _ if live.unproven || pending => {
            found.warn("a new drop-in is being applied", AGAIN);
        }
        _ => found.fail(
            "something else changed the drop-in since it was applied",
            "put your own settings into /etc/dnsmasq.conf, and run `dns-manager reload` to restore \
             the drop-in",
        ),
    }
}

fn check_answers(found: &mut Findings, answers: &Result<Answers>, status: &StatusSnapshot) {
    let zones = match answers {
        Err(error) => return found.unknown(error),
        Ok(Answers::NoAddress) => {
            return found.warn(
                "no address is selected yet that the zones could have",
                AGAIN,
            );
        }
        Ok(Answers::NoZones(Err(error))) => {
            return found.fail(error.to_string(), hint_of(error, LOG));
        }
        Ok(Answers::NoZones(Ok(()))) => {
            return found.warn(
                "dnsmasq answers, but no zone is configured",
                "add a `[[zones]]` entry to config.toml, and run `dns-manager reload`",
            );
        }
        Ok(Answers::Zones(zones)) => zones,
    };
    let errors: Vec<_> = zones.iter().filter_map(|(_, r)| r.as_ref().err()).collect();
    let Some(first) = errors.first() else {
        let names: Vec<_> = zones.iter().map(|(zone, _)| zone.as_str()).collect();
        return found.pass(format!(
            "dnsmasq answers as it should for {}",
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
    if is_pending(status) {
        found.warn(summary, AGAIN);
    } else if has_failed(&status.subsystems.dns) {
        found.fail(summary, SEE_STATE);
    } else {
        found.fail(summary, hint_of(first, LOG));
    }
}

fn check_state(found: &mut Findings, status: &StatusSnapshot, paths: &Paths) {
    let revision = status.daemon.revision;
    let dns = &status.subsystems.dns;
    found.pass(format!(
        "the state was loaded without repair, and revision {revision} is applied"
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
    if has_failed(dns) {
        let (cause, hint) = match &dns.last_error {
            Some(error) => (format!(": {error}"), hint_of(error, LOG)),
            None => (String::new(), LOG.to_owned()),
        };
        found.fail(
            format!("revision {revision} could not be applied{cause}"),
            hint,
        );
    } else if is_pending(status) {
        found.warn(format!("revision {revision} is not applied yet"), AGAIN);
    }
}

fn check_config(
    found: &mut Findings,
    files: &Result<ConfigFiles>,
    running: &Config,
    resolved: &Result<UnitState>,
) {
    let files = match files {
        Ok(files) => files,
        Err(error) => return found.unknown(error),
    };
    found.pass("config.toml is valid and in use");
    match &files.candidate {
        Ok(candidate) if candidate == running => {}
        Ok(_) => found.warn(
            "config.toml was changed, and the daemon still uses the previous one",
            "run `dns-manager reload`",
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
            "correct it, and run `dns-manager reload`",
        ),
    }

    let inherits = running.dns.upstreams == Upstreams::Inherit;
    match &files.dnsmasq {
        Ok(settings) => {
            if !settings.included {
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
        }
        Err(error) => found.unknown(error),
    }
    match &files.forwarding {
        Err(error) => found.fail(error.to_string(), hint_of(error, LOG)),
        Ok(Forwarding::ResolvFile(file @ ResolvFile::SystemdResolved))
            if resolved.as_ref().is_ok_and(|state| !state.is_active()) =>
        {
            found.warn(
                format!(
                    "the upstreams are inherited from {}, which is out of date because {} is not \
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

fn check_address(found: &mut Findings, status: &StatusSnapshot) {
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
