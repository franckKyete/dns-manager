//! What bootstrap would change, computed without changing anything.

use std::fmt;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;

use super::dnsmasq_conf::{INCLUDE_LINE, Includes, with_include};
use super::inspect::Inspection;
use super::manifest::Record;
use super::{Host, Target, unified_diff};
use crate::accounts::{Account, SERVICE_USER};
use crate::dns::render::HEADER;
use crate::error::{DaemonError, ErrorCode, Result};
use crate::service::units;

const DIR_MODE: u32 = 0o755;
/// Other users may enter the state directory to reach `public`, but not list it.
const STATE_DIR_MODE: u32 = 0o751;

/// Lets dnsmasq start before the daemon has rendered its first drop-in.
///
/// Without `bind-dynamic` dnsmasq claims port 53 on every address, which fails while
/// systemd-resolved holds it on `127.0.0.53`.
fn first_drop_in() -> String {
    format!("{HEADER}\nbind-dynamic\nlocal-service\n")
}

/// One step of the bootstrap. `Display` describes it in a few words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// Creates a directory, or corrects its owner and mode.
    EnsureDir {
        path: Target,
        owner: Account,
        mode: u32,
    },
    CreateFile {
        path: Target,
        contents: String,
        owner: Account,
        mode: u32,
    },
    AppendLine {
        path: Target,
        line: &'static str,
        /// `None` if the file does not exist.
        before: Option<Vec<u8>>,
        after: Vec<u8>,
    },
    EnableUnit {
        unit: &'static str,
    },
    StartUnit {
        unit: &'static str,
    },
    /// For a unit that is active, so that it reads the new configuration.
    RestartUnit {
        unit: &'static str,
    },
}

impl Change {
    /// A unified diff, if this changes a file.
    pub fn diff(&self) -> Option<String> {
        match self {
            Self::CreateFile { path, contents, .. } => {
                Some(unified_diff(*path, None, Some(contents.as_bytes())))
            }
            Self::AppendLine {
                path,
                before,
                after,
                ..
            } => Some(unified_diff(*path, before.as_deref(), Some(after))),
            _ => None,
        }
    }
}

impl fmt::Display for Change {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EnsureDir { path, owner, mode } => {
                write!(f, "directory {path}, owner {}, mode {mode:04o}", owner.name)
            }
            Self::CreateFile {
                path, owner, mode, ..
            } => write!(f, "new file {path}, owner {}, mode {mode:04o}", owner.name),
            Self::AppendLine { path, before, .. } => {
                write!(f, "add one line to {path}")?;
                match before {
                    Some(_) => f.write_str(", after a backup"),
                    None => f.write_str(", which does not exist yet"),
                }
            }
            Self::EnableUnit { unit } => write!(f, "enable {unit}, so that it starts at boot"),
            Self::StartUnit { unit } => write!(f, "start {unit}"),
            Self::RestartUnit { unit } => {
                write!(f, "restart {unit}, so that it reads the configuration")
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// In the order to apply them. Empty if the host is prepared already.
    pub changes: Vec<Change>,
    /// What has to be fixed before the plan can be applied.
    pub blockers: Vec<DaemonError>,
}

/// Compares the host with what the daemon needs.
pub fn plan(host: &Host, inspection: &Inspection) -> Result<Plan> {
    let mut plan = Plan {
        changes: Vec::new(),
        blockers: Vec::new(),
    };
    for conflict in &inspection.conflicts {
        plan.blockers.push(blocker(
            &conflict.to_string(),
            "remove that line, and run this again",
        ));
    }
    let interrupted = match Record::open(&host.paths, host.admin_meta()) {
        Ok(Some(record)) => record.load()?.is_some_and(|manifest| !manifest.complete),
        Ok(None) => false,
        Err(error) => {
            plan.blockers.push(error);
            false
        }
    };

    plan.files(host, inspection)?;
    plan.units(inspection, interrupted);
    Ok(plan)
}

impl Plan {
    fn files(&mut self, host: &Host, inspection: &Inspection) -> Result<()> {
        let service_user = host.service_user.clone().unwrap_or_else(|| {
            self.blockers.push(blocker(
                &format!("the user `{SERVICE_USER}` does not exist"),
                "install the dns-manager package, or copy `packaging/dns-manager.conf` to \
                 `/etc/sysusers.d` and run `sudo systemd-sysusers`",
            ));
            Account {
                name: SERVICE_USER.into(),
                // Never applied. Not the id of anyone, so existing directories show as wrong.
                uid: u32::MAX,
                gid: u32::MAX,
            }
        });
        let admin = &host.admin;
        self.ensure_dir(host, Target::StateDir, &service_user, STATE_DIR_MODE, false)?;
        self.ensure_dir(host, Target::DropInParent, admin, DIR_MODE, false)?;
        self.ensure_dir(host, Target::ManagedDir, &service_user, DIR_MODE, true)?;
        if metadata(host, Target::DropIn)?.is_none() {
            self.changes.push(Change::CreateFile {
                path: Target::DropIn,
                contents: first_drop_in(),
                owner: service_user,
                mode: 0o644,
            });
        }

        let conf = &inspection.dnsmasq_conf;
        let contents = conf.contents.as_deref().unwrap_or_default();
        if Includes::find(contents).total() == 0 {
            if conf.is_link {
                self.blockers.push(blocker(
                    &format!(
                        "{} is a symbolic link, and those are not edited",
                        Target::DnsmasqConf
                    ),
                    &format!("add this line to the file it points to: {INCLUDE_LINE}"),
                ));
            }
            self.changes.push(Change::AppendLine {
                path: Target::DnsmasqConf,
                line: INCLUDE_LINE,
                before: conf.contents.clone(),
                after: with_include(contents),
            });
        }
        Ok(())
    }

    /// Unless `strict`, a directory that exists is left as it is.
    fn ensure_dir(
        &mut self,
        host: &Host,
        path: Target,
        owner: &Account,
        mode: u32,
        strict: bool,
    ) -> Result<()> {
        if let Some(found) = metadata(host, path)? {
            // A link to a directory is fine where root alone can place one.
            let is_dir = found.is_dir() || (!strict && host.path(path).is_dir());
            if !is_dir {
                self.blockers.push(blocker(
                    &format!("{path} is not a directory"),
                    "move it away, and run this again",
                ));
                return Ok(());
            }
            let correct =
                (found.uid(), found.gid(), found.mode() & 0o7777) == (owner.uid, owner.gid, mode);
            if correct || !strict {
                return Ok(());
            }
        }
        self.changes.push(Change::EnsureDir {
            path,
            owner: owner.clone(),
            mode,
        });
        Ok(())
    }

    fn units(&mut self, inspection: &Inspection, interrupted: bool) {
        let unit = units::DNSMASQ;
        let state = inspection.units.iter().find(|(name, _)| *name == unit);
        let Some((_, state)) = state else { return };
        let state = match state {
            Ok(state) => state,
            Err(error) => {
                self.blockers.push(error.clone());
                return;
            }
        };
        match state.load.as_str() {
            "not-found" => {
                self.blockers.push(blocker(
                    &format!("{unit} does not exist"),
                    "install dnsmasq: `sudo pacman -S dnsmasq`",
                ));
                return;
            }
            "masked" => {
                self.blockers.push(blocker(
                    &format!("{unit} is masked"),
                    &format!("run `sudo systemctl unmask {unit}`"),
                ));
                return;
            }
            _ => {}
        }
        let rereads = self.changes.iter().any(|change| {
            matches!(
                change,
                Change::CreateFile { .. } | Change::AppendLine { .. }
            )
        });
        if !state.enabled {
            self.changes.push(Change::EnableUnit { unit });
        }
        if !state.is_active() {
            self.changes.push(Change::StartUnit { unit });
        } else if rereads || interrupted {
            self.changes.push(Change::RestartUnit { unit });
        }
    }
}

fn metadata(host: &Host, path: Target) -> Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(host.path(path)) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(None)
        }
        Err(error) => Err(DaemonError::io(format!("cannot inspect {path}"), &error)),
    }
}

fn blocker(problem: &str, hint: &str) -> DaemonError {
    DaemonError::new(ErrorCode::ApplyFailed, problem).with_hint(hint)
}
