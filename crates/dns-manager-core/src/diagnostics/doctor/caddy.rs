//! The checks of Caddy and the Routes.
//!
//! A host that only uses DNS does not need Caddy: as long as it is not set up and no Route is
//! stored, there is nothing to complain about.

use std::fs;
use std::io;

use super::{AGAIN, Doctor, Facts, Findings, LOG, Severity, hint_of};
use crate::bootstrap;
use crate::diagnostics::port_53::list;
use crate::diagnostics::port_owner::{self, PortHolder};
use crate::diagnostics::status::{ApplyResult, StatusSnapshot, WarningId};
use crate::error::{DaemonError, Result};
use crate::managed_file::DropInFiles;
use crate::paths::Paths;
use crate::proxy::adapt::{self, CADDYFILE, IMPORT_LINE};
use crate::proxy::render::proof_version;
use crate::reconcile::RouteState;
use crate::service::traits::UnitState;
use crate::service::units;

const BOOTSTRAP: &str = "run `sudo dns-manager bootstrap`";
const UNCHECKED_HINT: &str = "see what `sudo -u dns-manager caddy adapt --config \
                              /etc/caddy/Caddyfile` says, and make it work: `import` needs absolute \
                              paths, `dns-manager` has to be able to read every file, and variables \
                              that only caddy.service has are not known; then run `sudo \
                              dns-manager reload`";

/// What is on disk and what Caddy serves.
pub(super) struct CaddyFacts {
    pub(super) live: LiveFile,
    /// Whether the proof page shows the live file. `None` if there is nothing to ask: the live file
    /// is not the applied one, or is empty.
    proof: Option<Result<()>>,
}

#[derive(PartialEq, Eq)]
pub(super) struct LiveFile {
    /// `None` if there is no such file.
    hash: Option<String>,
    unproven: bool,
    /// What its proof page answers.
    version: Option<String>,
}

impl Doctor {
    pub(super) async fn caddy_file(&self, status: &StatusSnapshot) -> Result<CaddyFacts> {
        let live = self
            .read("reading the Caddy file", |doctor| live_file(&doctor.paths))
            .await?;
        let applied = status.subsystems.proxy.artifact_hash.as_ref();
        let proof = match &live.version {
            Some(version) if applied.is_some() && applied == live.hash.as_ref() => {
                Some(self.proof.check(version).await)
            }
            _ => None,
        };
        Ok(CaddyFacts { live, proof })
    }
}

pub(super) fn live_file(paths: &Paths) -> Result<LiveFile> {
    let files = DropInFiles::caddy(paths);
    let live = files.live();
    let failed =
        |error: &io::Error| DaemonError::io(format!("cannot read {}", live.display()), error);
    let contents = match fs::read_to_string(&live) {
        Ok(contents) => Some(contents),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(failed(&error)),
    };
    Ok(LiveFile {
        hash: contents
            .as_ref()
            .map(|contents| bootstrap::sha256_hex(contents.as_bytes())),
        unproven: files.is_unproven().map_err(|error| failed(&error))?,
        version: contents.as_deref().and_then(proof_version).map(Into::into),
    })
}

pub(super) fn imports_the_caddy_file(paths: &Paths) -> Result<bool> {
    match fs::read(paths.host(CADDYFILE)) {
        Ok(contents) => Ok(adapt::imports_caddy_file(&contents)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(DaemonError::io(format!("cannot read {CADDYFILE}"), &error)
            .with_hint(format!("let the user `dns-manager` read {CADDYFILE}"))),
    }
}

pub(super) fn web_holders(paths: &Paths) -> Result<Vec<PortHolder>> {
    let mut holders = Vec::new();
    for port in [80, 443] {
        holders.extend(
            port_owner::holders(&paths.host("/proc"), port)
                .map_err(|error| DaemonError::io("cannot read the sockets", &error))?,
        );
    }
    Ok(holders)
}

/// Whether Caddy has something to do: a Route is stored, or the proxy found it set up.
fn is_needed(facts: &Facts) -> bool {
    let result = facts.status.subsystems.proxy.last_result;
    !facts.routes.routes.is_empty() || result.is_some_and(|result| result != ApplyResult::NotSetUp)
}

/// Without a Route nothing is broken yet.
fn severity(facts: &Facts) -> Severity {
    if facts.routes.routes.is_empty() {
        Severity::Warn
    } else {
        Severity::Fail
    }
}

/// Whether the proxy has yet to apply something, so that differences are to be expected.
pub(super) fn is_pending(facts: &Facts) -> bool {
    let proxy = &facts.status.subsystems.proxy;
    let behind = proxy.input_revision.is_some() && !proxy.is_current(facts.status.daemon.revision);
    let unproven = facts
        .caddy_file
        .as_ref()
        .is_ok_and(|file| file.live.unproven);
    !proxy.failed() && (behind || unproven)
}

/// The `units` check of `caddy.service`, once a Route exists.
pub(super) fn check_unit(found: &mut Findings, facts: &Facts, pending: bool) {
    let unit = units::CADDY;
    let state = match &facts.caddy {
        Ok(state) => state,
        Err(error) => return found.unknown(error),
    };
    match (state.load.as_str(), state.active.as_str()) {
        ("not-found", _) => found.fail(
            format!("{unit} does not exist, so no Route is served"),
            "run `sudo pacman -S caddy`, then `sudo dns-manager bootstrap`",
        ),
        ("masked", _) => found.fail(
            format!("{unit} is masked, so nothing can start it"),
            format!("run `sudo systemctl unmask {unit}`, then `sudo dns-manager bootstrap`"),
        ),
        _ if state.is_active() => {
            if !state.enabled {
                found.warn(
                    format!("{unit} is active, but not enabled to start at boot"),
                    format!("run `sudo systemctl enable {unit}`"),
                );
            }
        }
        (_, "activating" | "deactivating") => {
            found.warn(format!("{unit} is {}", state.active), AGAIN);
        }
        (_, active) if pending => found.warn(
            format!("{unit} is {active} while a configuration is being applied"),
            AGAIN,
        ),
        (_, "failed") => found.fail(
            format!("{unit} has failed"),
            format!(
                "see `journalctl -u {unit}`, fix the cause, and run `sudo systemctl restart {unit}`; if systemd refuses to start it, run \
                 `sudo systemctl reset-failed {unit}` first"
            ),
        ),
        (_, active) => found.fail(
            format!("{unit} is {active}"),
            format!("run `sudo systemctl enable --now {unit}`"),
        ),
    }
}

/// As for port 53, only root sees who holds the sockets of other users. A holder that cannot be
/// seen counts as Caddy while Caddy runs.
pub(super) fn check_ports(found: &mut Findings, facts: &Facts, pending: bool) {
    if !is_needed(facts) {
        return found.pass(match &facts.web_holders {
            Ok(holders) if holders.is_empty() => "ports 80 and 443 are free",
            _ => "ports 80 and 443 do not matter as long as there is no Route",
        });
    }
    let holders = match &facts.web_holders {
        Ok(holders) => holders,
        Err(error) => return found.unknown(error),
    };
    let runs = facts.caddy.as_ref().is_ok_and(|state| state.is_active());
    let is_caddy = |holder: &&PortHolder| {
        let processes = &holder.processes;
        runs && (processes.is_empty() || processes.iter().any(|p| p.name == "caddy"))
    };
    let foreign: Vec<_> = holders.iter().filter(|holder| !is_caddy(holder)).collect();
    if foreign.is_empty() {
        return found.pass(if holders.is_empty() {
            "ports 80 and 443 are free"
        } else {
            "ports 80 and 443 are free or held by Caddy"
        });
    }
    let hint = "stop that service or move it to another port, then run `sudo systemctl \
                reload-or-restart caddy`; `sudo ss -ltnup 'sport = :80 or sport = :443'` shows who \
                it is";
    let summary = format!(
        "Caddy needs ports 80 and 443, but there is {}",
        list(&foreign)
    );
    if pending {
        found.warn(summary, AGAIN);
    } else {
        found.report(severity(facts), summary, hint);
    }
}

/// The import line, the Caddyfile, and the live Caddy file.
pub(super) fn check_import(found: &mut Findings, facts: &Facts, pending: bool) {
    if !is_needed(facts) {
        return found.pass("Caddy is not set up for dns-manager, which only Routes need");
    }
    found.pass("the Caddyfile imports the Caddy file, and that is the one applied last");
    let status = &facts.status;
    for warning in &status.warnings {
        if warning.id == WarningId::CaddyfileUnchecked {
            found.warn(&warning.message, UNCHECKED_HINT);
        }
    }
    match &facts.imports {
        Ok(true) => {}
        Ok(false) => {
            return found.report(
                severity(facts),
                format!("{CADDYFILE} does not import the Caddy file (`{IMPORT_LINE}`)"),
                BOOTSTRAP,
            );
        }
        Err(error) => found.unknown(error),
    }
    let proxy = &status.subsystems.proxy;
    if let Some(error) = proxy.last_error.as_ref().filter(|_| proxy.failed()) {
        found.report(
            severity(facts),
            format!("the last apply of the Caddy file failed: {error}"),
            hint_of(error, LOG),
        );
    }
    let live = match &facts.caddy_file {
        Ok(file) => &file.live,
        Err(error) => return found.unknown(error),
    };
    match (&proxy.artifact_hash, &live.hash) {
        // The error above says why.
        (None, _) if proxy.failed() => {}
        (None, _) => found.warn("the Caddy file was not applied yet", AGAIN),
        (Some(applied), Some(hash)) if applied == hash => {
            if live.unproven && !proxy.failed() {
                found.warn(
                    "the Caddy file is being applied again, so Caddy may not use it yet",
                    AGAIN,
                );
            }
        }
        _ if pending => found.warn("a new Caddy file is being applied", AGAIN),
        (Some(_), None) => found.report(
            severity(facts),
            "the Caddy file is missing, although it was applied",
            "run `sudo dns-manager reload` to write it again; if that fails, run \
             `sudo dns-manager bootstrap`",
        ),
        // The error above says why.
        _ if proxy.failed() => {}
        _ => found.report(
            severity(facts),
            "something else changed the Caddy file since it was applied",
            "put your own sites into /etc/caddy/Caddyfile, and run `sudo dns-manager reload` to \
             restore the Caddy file",
        ),
    }
}

fn report_down(found: &mut Findings, facts: &Facts, state: &UnitState, pending: bool) {
    let unit = units::CADDY;
    let summary = if state.is_installed() {
        format!("{unit} is {}, so it serves nothing", state.active)
    } else {
        format!("{unit} does not exist, so nothing is served")
    };
    let hint = if state.is_installed() {
        format!("run `sudo systemctl enable --now {unit}`")
    } else {
        "run `sudo pacman -S caddy`, then `sudo dns-manager bootstrap`".to_owned()
    };
    if pending || state.active == "activating" {
        found.warn(summary, AGAIN);
    } else {
        found.report(severity(facts), summary, hint);
    }
}

/// Every failed Route with its reason, and whether Caddy serves the applied Caddy file.
pub(super) fn check_routes(found: &mut Findings, facts: &Facts, pending: bool) {
    let routes = &facts.routes.routes;
    let proof = match &facts.caddy_file {
        Ok(file) => file.proof.as_ref(),
        Err(error) => {
            if is_needed(facts) {
                found.unknown(error);
            }
            None
        }
    };
    // The proof page of a Caddy that does not run fails for that reason only.
    let down = facts.caddy.as_ref().ok().filter(|state| !state.is_active());
    if let Some(state) = down.filter(|_| is_needed(facts)) {
        report_down(found, facts, state, pending);
    } else if let Some(Err(error)) = proof.filter(|_| is_needed(facts)) {
        if pending {
            found.warn(error.to_string(), AGAIN);
        } else {
            found.report(severity(facts), error.to_string(), hint_of(error, LOG));
        }
    }

    let mut failed = Vec::new();
    for (hostname, status) in routes {
        if status.state != RouteState::Failed {
            continue;
        }
        let Some(error) = &status.error else { continue };
        let hint = error.hint.clone().unwrap_or_else(|| {
            format!("register {hostname} again, or remove it with `dns-manager unregister`; {LOG}")
        });
        failed.push((format!("{hostname}: {}", error.message), hint));
    }
    let count = failed.len();
    let one = if count == 1 {
        "Route fails"
    } else {
        "Routes fail"
    };
    for (index, (mut line, hint)) in failed.into_iter().enumerate() {
        if index == 0 {
            line = format!("{count} {one}:\n{line}");
        } else {
            line = format!("\n{line}");
        }
        found.fail(line, hint);
    }

    let waiting = routes
        .values()
        .filter(|status| !status.applied && status.state != RouteState::Failed)
        .count();
    if waiting > 0 {
        found.warn(
            format!("{waiting} of the Routes are not applied yet"),
            AGAIN,
        );
    }
    found.pass(match (routes.len(), proof) {
        (0, Some(Ok(()))) => {
            "no Route is registered, and the proof page shows the applied Caddy file".to_owned()
        }
        (0, _) => "no Route is registered".to_owned(),
        (count, Some(Ok(()))) => format!(
            "every Route ({count}) is applied, and the proof page shows the applied Caddy file"
        ),
        (count, _) => format!("every Route ({count}) is applied"),
    });
}
