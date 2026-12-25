//! Carries out a bootstrap plan.

use std::ffi::OsString;

use super::dnsmasq_conf::MARKER;
use super::files::{Dir, Meta};
use super::manifest::{AppendLine, Entry, Manifest, Record};
use super::plan::{Change, Plan};
use super::{Host, Target, caddyfile, sha256_hex};
use crate::accounts::Account;
use crate::error::{DaemonError, ErrorCode, Result};

/// Applies a plan, and records it so that teardown can reverse it.
///
/// The record is complete before the first change, so it also covers a run that is interrupted or
/// fails half-way. Running bootstrap again then finishes the job.
pub async fn apply(host: &Host, plan: &Plan) -> Result<()> {
    host.require_admin()?;
    if let Some(blocker) = plan.blockers.first() {
        return Err(blocker.clone());
    }
    if plan.changes.is_empty() {
        return Ok(());
    }

    // Before the first change, so that a Caddyfile that cannot take the line leaves the host as it
    // was.
    for change in &plan.changes {
        if let Change::AppendLine {
            path: Target::Caddyfile,
            before: Some(before),
            ..
        } = change
        {
            caddyfile::check(host, before).await?;
        }
    }

    for change in &plan.changes {
        if let Change::EnsureDir {
            path: Target::StateDir,
            ..
        } = change
        {
            execute(host, change).await?;
        }
    }
    let state_dir = Dir::open(&host.paths.state_dir)?.ok_or_else(|| missing(Target::StateDir))?;
    let record = Record::open_or_create(&state_dir, &host.paths, host.admin_meta())?;
    let mut manifest = record.load()?.unwrap_or_else(Manifest::new);
    manifest.complete = false;
    for change in &plan.changes {
        note(host, &record, &mut manifest, change)?;
    }
    record.save(&manifest)?;

    for change in &plan.changes {
        execute(host, change).await.map_err(|error| {
            let mut hint = error.hint.clone().unwrap_or_default();
            if !hint.is_empty() {
                hint.push_str("; ");
            }
            hint.push_str(
                "then run bootstrap again to finish, or `sudo dns-manager teardown` to go back",
            );
            error.with_hint(hint)
        })?;
    }
    manifest.complete = true;
    record.save(&manifest)
}

/// Records a change that is about to happen, with what it takes to reverse it.
fn note(host: &Host, record: &Record, manifest: &mut Manifest, change: &Change) -> Result<()> {
    let entry = match change {
        Change::EnsureDir { path, owner, mode } => {
            let previous = match path {
                // Planned only if it did not exist, and created by now.
                Target::StateDir => None,
                _ => existing_dir(host, *path)?
                    .map(|dir| dir.meta())
                    .transpose()?,
            };
            Entry::EnsureDir {
                path: *path,
                owner: owner.name.clone(),
                mode: format!("{mode:04o}"),
                previous,
            }
        }
        Change::CreateFile { path, contents, .. } => Entry::CreateFile {
            path: *path,
            sha256: sha256_hex(contents.as_bytes()),
        },
        Change::AppendLine {
            path,
            before,
            after,
            ..
        } => {
            let sha256_before = before.as_deref().map(sha256_hex);
            if manifest
                .append(*path)
                .is_some_and(|known| known.sha256_before == sha256_before)
            {
                return Ok(());
            }
            // The administrator replaced the file since the last run. Teardown must return to the
            // file as it is now; the older backup stays on disk.
            manifest.forget_append(*path);
            let backup = match before {
                Some(before) => {
                    let (dir, name) = parent(host, *path)?;
                    let mode = match path {
                        // May hold secrets, and the backup is in a directory others can enter.
                        Target::Caddyfile => 0o600,
                        _ => dir.read(&name)?.map_or(0o600, |(_, meta)| meta.mode),
                    };
                    Some(record.back_up(*path, before, mode)?)
                }
                None => None,
            };
            Entry::AppendLine(AppendLine {
                path: *path,
                marker: MARKER.into(),
                backup,
                sha256_before,
                sha256_after: sha256_hex(after),
            })
        }
        Change::EnableUnit { unit } => Entry::UnitEnable {
            unit: (*unit).into(),
        },
        Change::StartUnit { unit } => Entry::UnitStart {
            unit: (*unit).into(),
        },
        Change::RestartUnit { unit } => Entry::UnitRestart {
            unit: (*unit).into(),
        },
        Change::ReloadUnit { unit } => Entry::UnitReload {
            unit: (*unit).into(),
        },
    };
    manifest.add(entry);
    Ok(())
}

async fn execute(host: &Host, change: &Change) -> Result<()> {
    match change {
        Change::EnsureDir { path, owner, mode } => {
            let meta = meta(owner, *mode);
            let (parent, name) = parent(host, *path)?;
            let dir = parent.make_dir(&name, meta)?;
            if dir.meta()? != meta {
                dir.set_meta(meta)?;
            }
            Ok(())
        }
        Change::CreateFile {
            path,
            contents,
            owner,
            mode,
        } => {
            let (dir, name) = parent(host, *path)?;
            dir.clear_staging(&name, owner.uid)?;
            let staged = dir.stage(name, contents.as_bytes(), meta(owner, *mode))?;
            staged.create()
        }
        Change::AppendLine {
            path,
            before,
            after,
            ..
        } => edit(host, *path, before.as_deref(), after).await,
        Change::EnableUnit { unit } => host.units.enable(unit).await,
        Change::StartUnit { unit } => host.units.start(unit).await,
        Change::RestartUnit { unit } => host.units.restart(unit).await,
        Change::ReloadUnit { unit } => host.units.reload(unit).await,
    }
}

/// Writes a file of the administrator with the added line. The Caddyfile was checked before the
/// first change; the dnsmasq configuration is checked here, if dnsmasq accepts the new one.
///
/// The check of dnsmasq runs on the complete file under a temporary name, so a rejected one is never live.
async fn edit(host: &Host, path: Target, before: Option<&[u8]>, after: &[u8]) -> Result<()> {
    let (dir, name) = parent(host, path)?;
    let current = dir.read(&name)?;
    if current.as_ref().map(|(contents, _)| &**contents) != before {
        return Err(changed_meanwhile(path));
    }
    let meta = current.map_or(meta(&host.admin, 0o644), |(_, meta)| meta);
    let staged = dir.stage(&name, after, meta)?;
    if path != Target::DnsmasqConf {
        return staged.replace();
    }
    let Err(mut error) = host.syntax_check.run(&staged.path()).await else {
        return staged.replace();
    };
    let staged_path = staged.path().display().to_string();
    error.message = error.message.replace(&staged_path, path.as_str());
    let was_valid = before.is_none() || host.syntax_check.run(&host.path(path)).await.is_ok();
    Err(error.with_hint(if was_valid {
        format!("{path} is unchanged; without the line of dns-manager it is valid")
    } else {
        format!("{path} was already invalid and is unchanged; repair it")
    }))
}

pub(super) fn changed_meanwhile(path: Target) -> DaemonError {
    DaemonError::new(
        ErrorCode::ApplyFailed,
        format!("{path} changed after the plan was made, so it was not written"),
    )
    .with_hint("run the command again to see the current changes")
}

/// The open directory that holds `path`, and the name of `path` in it.
fn parent(host: &Host, path: Target) -> Result<(Dir, OsString)> {
    Dir::parent_of(&host.path(path))?.ok_or_else(|| missing(path))
}

pub(super) fn missing(path: Target) -> DaemonError {
    DaemonError::new(
        ErrorCode::ApplyFailed,
        format!("the directory of {path} does not exist"),
    )
}

fn existing_dir(host: &Host, path: Target) -> Result<Option<Dir>> {
    match Dir::parent_of(&host.path(path))? {
        Some((parent, name)) => parent.open_dir(name),
        None => Ok(None),
    }
}

fn meta(owner: &Account, mode: u32) -> Meta {
    Meta {
        uid: owner.uid,
        gid: owner.gid,
        mode,
    }
}
