//! Reverses what bootstrap changed.

use std::ffi::OsString;
use std::fmt;

use super::apply::changed_meanwhile;
use super::dnsmasq_conf::without_managed_lines;
use super::files::{Dir, Meta, temporary_name};
use super::inspect::ConfFile;
use super::manifest::{Entry, Manifest, Record};
use super::{Host, Target, sha256_hex, unified_diff};
use crate::error::{DaemonError, Result};
use crate::service::traits::UnitState;
use crate::service::units;

/// One step of the teardown. `Display` describes it in a few words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Undo {
    StopUnit {
        unit: &'static str,
    },
    DisableUnit {
        unit: &'static str,
    },
    RestoreFile {
        path: Target,
        before: Vec<u8>,
        /// `None` removes the file.
        after: Option<Vec<u8>>,
        /// Whether this is the file as it was before the bootstrap. Otherwise the administrator
        /// edited it since, and only the lines of dns-manager are removed.
        original: bool,
    },
    /// Deletes the unfinished new version of a file, which an interrupted run left next to it.
    RemoveUnfinished {
        path: Target,
    },
    /// Deletes everything in the directory that belongs to the daemon.
    ClearDir {
        path: Target,
        /// The names to delete.
        entries: Vec<OsString>,
        owner: u32,
    },
    /// Removes a directory that bootstrap created, unless something else is in it by now.
    RemoveDir {
        path: Target,
    },
    /// Returns a directory to its previous owner and mode.
    RestoreDir {
        path: Target,
        uid: u32,
        gid: u32,
        mode: u32,
    },
    /// Deletes the manifest, and the backup if it was restored.
    ForgetRecord,
    /// For a unit that was active before the bootstrap, so that it reads the old configuration.
    RestartUnit {
        unit: &'static str,
    },
    /// The same for Caddy, which is never restarted.
    ReloadUnit {
        unit: &'static str,
    },
}

impl Undo {
    /// A unified diff, if this changes a text file.
    pub fn diff(&self) -> Option<String> {
        match self {
            Self::RestoreFile {
                path,
                before,
                after,
                ..
            } => Some(unified_diff(*path, Some(before), after.as_deref())),
            _ => None,
        }
    }
}

impl fmt::Display for Undo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StopUnit { unit } => write!(f, "stop {unit}"),
            Self::DisableUnit { unit } => {
                write!(f, "disable {unit}, so that it no longer starts at boot")
            }
            Self::RestoreFile {
                path, after: None, ..
            } => write!(f, "remove {path}, which did not exist before"),
            Self::RestoreFile {
                path,
                original: true,
                ..
            } => write!(f, "restore the original {path}"),
            Self::RestoreFile { path, .. } => {
                write!(f, "remove the lines of dns-manager from {path}")
            }
            Self::RemoveUnfinished { path } => {
                write!(f, "remove the unfinished copy of {path} next to it")
            }
            Self::ClearDir { path, entries, .. } => {
                write!(f, "delete the daemon's files in {path}:")?;
                for name in entries {
                    // The daemon chose the names, so they may contain anything.
                    write!(f, " {}", name.to_string_lossy().escape_debug())?;
                }
                Ok(())
            }
            Self::RemoveDir { path } => write!(f, "remove the directory {path} if it is empty"),
            Self::RestoreDir {
                path,
                uid,
                gid,
                mode,
            } => write!(f, "return {path} to uid {uid}, gid {gid}, mode {mode:04o}"),
            Self::ForgetRecord => f.write_str("delete the record of the bootstrap"),
            Self::RestartUnit { unit } => {
                write!(f, "restart {unit}, so that it reads the configuration")
            }
            Self::ReloadUnit { unit } => {
                write!(f, "reload {unit}, so that it reads the configuration")
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeardownPlan {
    /// In the order to apply them. Empty if there is nothing to reverse.
    pub steps: Vec<Undo>,
    /// What stays behind, and what the administrator may want to do about it.
    pub warnings: Vec<String>,
    /// What has to be fixed before the plan can be applied.
    pub blockers: Vec<DaemonError>,
}

/// Works out how to return to the state before the bootstrap.
///
/// Anything that carries the mark or the owner of dns-manager is found without a manifest too. The
/// manifest adds what only it can know: the original file, and what bootstrap created or enabled.
pub async fn plan(host: &Host) -> Result<TeardownPlan> {
    let mut plan = TeardownPlan {
        steps: Vec::new(),
        warnings: Vec::new(),
        blockers: Vec::new(),
    };
    let record = Record::open(&host.paths, host.admin_meta())?;
    let recorded = record.as_ref().map(Record::load).transpose()?.flatten();
    let has_manifest = recorded.is_some();
    let manifest = recorded.unwrap_or_else(Manifest::new);

    let mut files = Vec::new();
    for path in EDITED {
        plan.restore_file(host, record.as_ref(), &manifest, path, &mut files)?;
    }
    for path in [
        Target::DnsmasqConf,
        Target::Caddyfile,
        Target::CaddyfileCheck,
        Target::CaddySample,
    ] {
        if let Some((dir, name)) = Dir::parent_of(&host.path(path))?
            && dir.contains(temporary_name(&name))?
        {
            files.push(Undo::RemoveUnfinished { path });
        }
    }
    for (dir, parent) in [
        (Target::ManagedDir, Target::DropInParent),
        (Target::CaddyManagedDir, Target::CaddyDir),
    ] {
        plan.clear_managed_dir(host, &manifest, dir, &mut files)?;
        if manifest.created_dir(parent) {
            files.push(Undo::RemoveDir { path: parent });
        }
    }
    if has_manifest {
        files.push(Undo::ForgetRecord);
        if manifest.created_dir(Target::StateDir) {
            files.push(Undo::RemoveDir {
                path: Target::StateDir,
            });
        }
    }
    if !files.is_empty() {
        plan.units(host, &manifest, files).await;
    }
    Ok(plan)
}

/// The files of the administrator that bootstrap adds a line to.
const EDITED: [Target; 2] = [Target::DnsmasqConf, Target::Caddyfile];

impl TeardownPlan {
    fn restore_file(
        &mut self,
        host: &Host,
        record: Option<&Record>,
        manifest: &Manifest,
        path: Target,
        steps: &mut Vec<Undo>,
    ) -> Result<()> {
        let append = manifest.append(path);
        let conf = ConfFile::read(host, path)?;
        let Some(before) = conf.contents else {
            if let Some(backup) = append.and_then(|append| append.backup.as_deref()) {
                self.keeps_backup(host, path, backup, "does not exist any more");
            }
            return Ok(());
        };
        let sha256 = sha256_hex(&before);
        if let (Some(append), Some(record)) = (append, record)
            && append.sha256_after == sha256
        {
            let original = match (&append.backup, &append.sha256_before) {
                (Some(backup), Some(sha256)) => record.read_backup(backup, sha256)?.map(Some),
                _ => Some(None),
            };
            if let Some(after) = original {
                self.edit(path, conf.is_link, before, after, true, steps);
                return Ok(());
            }
            self.warnings.push(format!(
                "the backup of {path} is missing or damaged, so only the lines of dns-manager are \
                 removed"
            ));
        } else if let Some(append) = append
            && append.sha256_before.as_deref() != Some(&sha256)
            && let Some(backup) = &append.backup
        {
            self.keeps_backup(host, path, backup, "was edited after the bootstrap");
        }
        if let Some(after) = without_managed_lines(&before) {
            self.edit(path, conf.is_link, before, Some(after), false, steps);
        }
        Ok(())
    }

    fn edit(
        &mut self,
        path: Target,
        is_link: bool,
        before: Vec<u8>,
        after: Option<Vec<u8>>,
        original: bool,
        steps: &mut Vec<Undo>,
    ) {
        if is_link {
            self.warnings.push(format!(
                "{path} is a symbolic link by now, so it is not edited: remove the lines that end \
                 with `{}` yourself",
                super::dnsmasq_conf::MARKER
            ));
            return;
        }
        steps.push(Undo::RestoreFile {
            path,
            before,
            after,
            original,
        });
    }

    fn keeps_backup(&mut self, host: &Host, path: Target, backup: &str, reason: &str) {
        self.warnings.push(format!(
            "{path} {reason}, so it does not return to the original, which stays in {}",
            host.paths.bootstrap_dir.join(backup).display()
        ));
    }

    fn clear_managed_dir(
        &mut self,
        host: &Host,
        manifest: &Manifest,
        path: Target,
        steps: &mut Vec<Undo>,
    ) -> Result<()> {
        let Some((parent, name)) = Dir::parent_of(&host.path(path))? else {
            return Ok(());
        };
        let Some(dir) = parent.open_dir(name)? else {
            return Ok(());
        };
        // Without the account, the directory still tells which id it had.
        let owner = match &host.service_user {
            Some(user) => Some(user.uid),
            None => Some(dir.meta()?.uid).filter(|uid| *uid != host.admin.uid),
        };
        let (owned, foreign): (Vec<_>, Vec<_>) = dir
            .entries()?
            .into_iter()
            .partition(|(_, uid)| Some(*uid) == owner);
        if let Some(owner) = owner
            && !owned.is_empty()
        {
            steps.push(Undo::ClearDir {
                path,
                entries: owned.into_iter().map(|(name, _)| name).collect(),
                owner,
            });
        }
        if !foreign.is_empty() {
            let names: Vec<_> = foreign
                .iter()
                .map(|(name, _)| name.to_string_lossy().escape_debug().to_string())
                .collect();
            self.warnings.push(format!(
                "{path} stays, because these files in it are not the daemon's: {}",
                names.join(" ")
            ));
        } else if manifest.created_dir(path) {
            steps.push(Undo::RemoveDir { path });
        }
        if let Some(previous) = manifest.corrected_dir(path)
            && dir.meta()? != previous
        {
            let Meta { uid, gid, mode } = previous;
            steps.push(Undo::RestoreDir {
                path,
                uid,
                gid,
                mode,
            });
        }
        Ok(())
    }

    /// Puts the steps for the units around those for the files.
    async fn units(&mut self, host: &Host, manifest: &Manifest, files: Vec<Undo>) {
        match host.units.unit_state(units::DAEMON).await {
            Ok(daemon) => {
                if !matches!(daemon.active.as_str(), "inactive" | "failed") {
                    // It would write its files again.
                    self.steps.push(Undo::StopUnit {
                        unit: units::DAEMON,
                    });
                }
                if daemon.enabled {
                    self.warnings.push(format!(
                        "{0} still starts at boot, but applies nothing without the bootstrap: run \
                         `sudo systemctl disable {0}`",
                        units::DAEMON
                    ));
                }
            }
            Err(error) => self.blockers.push(error),
        }

        // Last, so that a configuration a service rejects does not keep the rest from being undone.
        let mut rereads = Vec::new();
        for unit in [units::DNSMASQ, units::CADDY] {
            match host.units.unit_state(unit).await {
                Ok(state) if state.is_installed() => {
                    rereads.extend(self.unit(unit, &state, manifest, &files));
                }
                Ok(_) => {}
                Err(error) => self.blockers.push(error),
            }
        }
        self.steps.extend(files);
        self.steps.append(&mut rereads);
    }

    /// Stops and disables a managed unit if bootstrap started or enabled it. Otherwise returns the
    /// step that makes it read the restored files.
    fn unit(
        &mut self,
        unit: &'static str,
        state: &UnitState,
        manifest: &Manifest,
        files: &[Undo],
    ) -> Option<Undo> {
        let started =
            manifest.has(|entry| matches!(entry, Entry::UnitStart { unit: of } if of == unit));
        let is_caddy = unit == units::CADDY;
        let mut reread = None;
        if started {
            if state.active != "inactive" {
                self.steps.push(Undo::StopUnit { unit });
            }
        } else {
            let (config, dir) = if is_caddy {
                (Target::Caddyfile, Target::CaddyManagedDir)
            } else {
                (Target::DnsmasqConf, Target::ManagedDir)
            };
            let changes = files.iter().any(|step| match step {
                Undo::RestoreFile { path, after, .. } => {
                    // Without its Caddyfile, Caddy has nothing to reload.
                    *path == config && (!is_caddy || after.is_some())
                }
                Undo::ClearDir { path, .. } => *path == dir,
                _ => false,
            });
            // Failed since the bootstrap, perhaps because of it.
            let broken = state.active == "failed"
                && manifest
                    .has(|entry| matches!(entry, Entry::UnitRestart { unit: of } if of == unit));
            if changes && (state.is_active() || broken) {
                reread = Some(if is_caddy {
                    Undo::ReloadUnit { unit }
                } else {
                    Undo::RestartUnit { unit }
                });
            }
        }
        if state.enabled
            && manifest.has(|entry| matches!(entry, Entry::UnitEnable { unit: of } if of == unit))
        {
            self.steps.push(Undo::DisableUnit { unit });
        }
        reread
    }
}

/// Applies a teardown plan. After a failure, planning and applying again does the rest.
///
/// The daemon's state is never deleted.
pub async fn teardown(host: &Host, plan: &TeardownPlan) -> Result<()> {
    host.require_admin()?;
    if let Some(blocker) = plan.blockers.first() {
        return Err(blocker.clone());
    }
    // One service that does not take the old configuration must not keep the other from it: a
    // second run would not know any more that it has to.
    let mut failure = None;
    for step in &plan.steps {
        match execute(host, step).await {
            Ok(()) => {}
            Err(error) if matches!(step, Undo::RestartUnit { .. } | Undo::ReloadUnit { .. }) => {
                failure.get_or_insert(error);
            }
            Err(error) => return Err(error),
        }
    }
    failure.map_or(Ok(()), Err)
}

async fn execute(host: &Host, step: &Undo) -> Result<()> {
    let parent = |path: Target| Dir::parent_of(&host.path(path));
    match step {
        Undo::StopUnit { unit } => host.units.stop(unit).await?,
        Undo::DisableUnit { unit } => host.units.disable(unit).await?,
        Undo::RestartUnit { unit } => host.units.restart(unit).await?,
        Undo::ReloadUnit { unit } => host.units.reload(unit).await?,
        Undo::RestoreFile {
            path,
            before,
            after,
            ..
        } => {
            let Some((dir, name)) = parent(*path)? else {
                return Err(changed_meanwhile(*path));
            };
            // Owner and mode were never changed, so those of the file are the right ones.
            let meta = match dir.read(&name)? {
                Some((current, meta)) if current == *before => meta,
                _ => return Err(changed_meanwhile(*path)),
            };
            match after {
                Some(after) => dir.stage(&name, after, meta)?.replace()?,
                None => dir.remove_file(&name)?,
            }
        }
        Undo::RemoveUnfinished { path } => {
            if let Some((dir, name)) = parent(*path)? {
                dir.remove_file(temporary_name(&name))?;
            }
        }
        Undo::ClearDir { path, owner, .. } => {
            if let Some((parent, name)) = parent(*path)?
                && let Some(dir) = parent.open_dir(name)?
            {
                dir.remove_owned(*owner)?;
            }
        }
        Undo::RemoveDir { path } => {
            if let Some((parent, name)) = parent(*path)? {
                parent.remove_dir_if_empty(name)?;
            }
        }
        Undo::RestoreDir {
            path,
            uid,
            gid,
            mode,
        } => {
            if let Some((parent, name)) = parent(*path)?
                && let Some(dir) = parent.open_dir(name)?
            {
                dir.set_meta(Meta {
                    uid: *uid,
                    gid: *gid,
                    mode: *mode,
                })?;
            }
        }
        Undo::ForgetRecord => {
            if let Some(record) = Record::open(&host.paths, host.admin_meta())? {
                forget(host, record)?;
            }
        }
    }
    Ok(())
}

fn forget(host: &Host, record: Record) -> Result<()> {
    let manifest = record.load()?;
    // A backup is needed no more once the file is the original again.
    let mut obsolete = Vec::new();
    for path in EDITED {
        let Some(append) = manifest.as_ref().and_then(|found| found.append(path)) else {
            continue;
        };
        let now = ConfFile::read(host, path)?.contents;
        if append.sha256_before == now.as_deref().map(sha256_hex) {
            obsolete.extend(append.backup.as_deref());
        }
    }
    record.forget(&host.paths, &obsolete)
}
