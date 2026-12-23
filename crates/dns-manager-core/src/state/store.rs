//! Crash-safe reads and writes of `state.json`.
//!
//! A write goes to a temporary file that replaces the live one in a single rename, so the live
//! name always refers to a complete file. Backups are hard links to files that were live before;
//! no file is ever modified in place.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde_json::Value;

use super::migrate::{MIGRATIONS, MigrateError, Migration, upgrade};
use super::model::{SCHEMA_VERSION, State};
use crate::error::{DaemonError, ErrorCode};
use crate::time::Timestamp;

const LIVE: &str = "state.json";
const BACKUPS: u8 = 5;

/// Reads and writes the state files of one directory.
///
/// Both operations write, so only the holder of the [`InstanceLock`](super::InstanceLock) may use
/// it. Even loading writes: a status or doctor command must not load the state, but report the
/// [`Origin`] seen at startup and the result of the last save. All calls block on disk I/O.
#[derive(Debug)]
pub struct StateStore {
    dir: PathBuf,
    migrations: &'static [Migration],
}

/// A state, and how it was obtained.
#[derive(Debug)]
pub struct Loaded {
    pub state: State,
    pub origin: Origin,
    /// Why a repaired, migrated, or new state could not be written. The state is still the one to
    /// use, and the next successful save stores it. Until then a new node id is not permanent.
    pub not_persisted: Option<StateError>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    /// Read from the live file.
    Live,
    /// There were no state files, so an empty state with a new node id was created.
    Created,
    /// The live file was damaged, or missing while backups exist.
    Recovered(Recovery),
}

/// What happened when the live file could not be used. `Display` describes it in one line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recovery {
    /// The backup that was used. `None` means every copy was lost: the state is empty and the node
    /// has a new id.
    pub restored_from: Option<PathBuf>,
    /// The files that could not be used, newest first.
    pub rejected: Vec<RejectedFile>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectedFile {
    pub path: PathBuf,
    pub reason: String,
    /// Where the file was moved to. `None` if it is still in place, because it could not be read
    /// or could not be moved.
    pub quarantined: Option<PathBuf>,
}

impl fmt::Display for Recovery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.restored_from {
            Some(backup) => write!(f, "state restored from {}", backup.display())?,
            None => f.write_str("no usable state file, started empty with a new node id")?,
        }
        for file in &self.rejected {
            write!(f, "; rejected {}: {}", file.path.display(), file.reason)?;
            if let Some(quarantined) = &file.quarantined {
                write!(f, " (kept as {})", quarantined.display())?;
            }
        }
        Ok(())
    }
}

/// Why the state could not be loaded or saved. Damaged files are not an error, see [`Recovery`].
#[derive(Debug, thiserror::Error)]
pub enum StateError {
    #[error("cannot {action} {}: {source}", path.display())]
    Io {
        action: &'static str,
        path: PathBuf,
        source: io::Error,
    },
    /// The new state is in place, but a power loss could still undo it.
    #[error("cannot sync {}: {source}", path.display())]
    NotSynced { path: PathBuf, source: io::Error },
    /// Nothing was changed on disk.
    #[error(
        "{} has schema version {found}, but this version of dns-manager supports up to {SCHEMA_VERSION}",
        path.display()
    )]
    NewerSchema { path: PathBuf, found: u64 },
    #[error("cannot serialize the state: {0}")]
    Serialize(#[from] serde_json::Error),
}

impl StateError {
    fn io(action: &'static str, path: &Path) -> impl FnOnce(io::Error) -> Self {
        move |source| Self::Io {
            action,
            path: path.to_owned(),
            source,
        }
    }
}

impl From<StateError> for DaemonError {
    fn from(error: StateError) -> Self {
        let daemon_error = Self::new(ErrorCode::Internal, error.to_string());
        match error {
            StateError::NewerSchema { .. } => {
                daemon_error.with_hint("install the dns-manager version that wrote this file")
            }
            _ => daemon_error,
        }
    }
}

/// One directory change of a commit. Each is atomic, so a crash can only fall between two.
#[derive(Debug)]
enum Step {
    Rename(PathBuf, PathBuf),
    Link(PathBuf, PathBuf),
}

impl Step {
    fn run(&self) -> Result<(), StateError> {
        match self {
            Self::Rename(from, to) => {
                fs::rename(from, to).map_err(StateError::io("replace", to))?;
            }
            Self::Link(from, to) => {
                fs::hard_link(from, to).map_err(StateError::io("create", to))?;
            }
        }
        Ok(())
    }
}

/// A file that could be read: a state, or the reason why it is not one.
type Parsed = Result<Document, String>;

struct Document {
    state: State,
    migrated: bool,
}

impl StateStore {
    /// A store in `state_dir`, which must exist.
    pub fn new(state_dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: state_dir.into(),
            migrations: MIGRATIONS,
        }
    }

    /// Loads the newest usable state, and repairs the live file if it is not that one.
    ///
    /// `node_name` names the node if a new state has to be created. Unless
    /// [`Loaded::not_persisted`] is set, the state is on disk when this returns, so the node id
    /// stays the same from then on.
    ///
    /// Fails if a file that may hold the current state cannot be read or has a newer schema. After
    /// an error the caller must never save a fresh state: that would replace data, and a node
    /// identity, that may be intact.
    pub fn load(&self, node_name: &str) -> Result<Loaded, StateError> {
        // Without its directory a store looks new, but the state may be on a volume that is not
        // mounted yet.
        fs::read_dir(&self.dir).map_err(StateError::io("open", &self.dir))?;
        let live = self.live();
        let mut rejected = Vec::new();
        let mut unreadable = None;
        let mut found = None;
        let backups = (1..=BACKUPS).map(|generation| self.backup(generation));
        for path in std::iter::once(live.clone()).chain(backups) {
            let reason = match self.read(&path) {
                Ok(None) => continue,
                Ok(Some(Ok(document))) => {
                    found = Some((path, document));
                    break;
                }
                Ok(Some(Err(reason))) => reason,
                Err(StateError::Io { source, .. }) if path != live => {
                    let reason = format!("cannot be read: {source}");
                    unreadable.get_or_insert(StateError::io("read", &path)(source));
                    reason
                }
                Err(error) => return Err(error),
            };
            rejected.push(RejectedFile {
                path,
                reason,
                quarantined: None,
            });
        }
        if let (None, Some(error)) = (&found, unreadable) {
            return Err(error);
        }
        self.remove_stale_temporaries();

        let (restored_from, state) = match found {
            Some((path, Document { state, migrated })) if path == live => {
                let persisted = if migrated {
                    self.replace(&state)
                } else {
                    Ok(())
                };
                return Ok(Loaded {
                    state,
                    origin: Origin::Live,
                    not_persisted: persisted.err(),
                });
            }
            Some((path, Document { state, .. })) => (Some(path), state),
            None => (None, State::new(node_name)),
        };
        let not_persisted = self.repair(&state, &mut rejected).err();
        let origin = if restored_from.is_none() && rejected.is_empty() {
            Origin::Created
        } else {
            Origin::Recovered(Recovery {
                restored_from,
                rejected,
            })
        };
        Ok(Loaded {
            state,
            origin,
            not_persisted,
        })
    }

    /// Durably replaces the stored state, and keeps the previous one as the newest backup.
    ///
    /// After an error the disk holds either the previous state or this one, never a mix. It can be
    /// this one after [`StateError::NotSynced`], so the caller must not use its revision again for
    /// a different state.
    pub fn save(&self, state: &mut State) -> Result<(), StateError> {
        state.updated_at = Timestamp::now();
        self.replace(state)
    }

    fn live(&self) -> PathBuf {
        self.dir.join(LIVE)
    }

    fn backup(&self, generation: u8) -> PathBuf {
        self.dir.join(format!("{LIVE}.bak.{generation}"))
    }

    fn read(&self, path: &Path) -> Result<Option<Parsed>, StateError> {
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(StateError::io("read", path)(error)),
        };
        let mut document: Value = match serde_json::from_slice(&bytes) {
            Ok(document) => document,
            Err(error) => return Ok(Some(Err(error.to_string()))),
        };
        let migrated = match upgrade(&mut document, self.migrations, SCHEMA_VERSION) {
            Ok(migrated) => migrated,
            Err(MigrateError::Malformed(reason)) => return Ok(Some(Err(reason))),
            Err(MigrateError::Newer(found)) => {
                return Err(StateError::NewerSchema {
                    path: path.to_owned(),
                    found,
                });
            }
        };
        Ok(Some(
            serde_path_to_error::deserialize(document)
                .map(|state| Document { state, migrated })
                .map_err(|error| error.to_string()),
        ))
    }

    fn replace(&self, state: &State) -> Result<(), StateError> {
        self.commit(state, &self.rotation()?)
    }

    /// Puts `state` in place of a live file that is missing or damaged, and moves the damaged
    /// files out of the way.
    fn repair(&self, state: &State, rejected: &mut [RejectedFile]) -> Result<(), StateError> {
        let live = self.live();
        match rejected.iter_mut().find(|file| file.path == live) {
            None => self.commit(state, &[])?,
            Some(file) => {
                let (target, step) = self.quarantine_live()?;
                let result = self.commit(state, &[step]);
                file.quarantined = inode(&target)?.map(|_| target);
                result?;
            }
        }
        // Only now, so that an interrupted repair finds the same damage again. What fails here is
        // left for the next save.
        for file in rejected.iter_mut().filter(|file| file.path != live) {
            if let Ok(Some(Err(_))) = self.read(&file.path)
                && let Ok(target) = free_quarantine_path(&file.path)
                && fs::rename(&file.path, &target).is_ok()
            {
                file.quarantined = Some(target);
            }
        }
        Ok(())
    }

    /// Writes `state` beside the live file, runs `before`, then puts the new file in place.
    fn commit(&self, state: &State, before: &[Step]) -> Result<(), StateError> {
        // Opened first, so that only the sync itself can fail once the new file is in place.
        let dir = File::open(&self.dir).map_err(StateError::io("open", &self.dir))?;
        let temporary = self.dir.join(format!("{LIVE}.tmp.{}", std::process::id()));
        write_new(&temporary, state)
            .and_then(|()| before.iter().try_for_each(Step::run))
            .and_then(|()| Step::Rename(temporary.clone(), self.live()).run())
            .inspect_err(|_| {
                let _ = fs::remove_file(&temporary);
            })?;
        dir.sync_all().map_err(|source| StateError::NotSynced {
            path: self.dir.clone(),
            source,
        })
    }

    /// The steps that make the live file also the newest backup.
    ///
    /// Damaged files are quarantined instead, so they never push out a good backup. Only the
    /// generations before the first unused one move up, so a rotation that was interrupted
    /// half-way continues without losing a backup.
    fn rotation(&self) -> Result<Vec<Step>, StateError> {
        let live = self.live();
        let mut steps = Vec::new();
        // The outer option tells whether there is a live file, the inner one why it is damaged.
        let live_damage = self.read(&live)?.map(Result::err);

        let mut last = BACKUPS;
        for generation in (1..=BACKUPS).rev() {
            let path = self.backup(generation);
            match self.read(&path) {
                Ok(None) => last = generation,
                Ok(Some(Err(reason))) => {
                    let target = free_quarantine_path(&path)?;
                    warn_quarantined(&path, &reason, &target);
                    steps.push(Step::Rename(path, target));
                    last = generation;
                }
                // A backup that cannot be read, or has a newer schema, may be intact.
                Ok(Some(Ok(_))) | Err(_) => {}
            }
        }

        match live_damage {
            None => return Ok(steps),
            Some(Some(reason)) => {
                let (target, step) = self.quarantine_live()?;
                warn_quarantined(&live, &reason, &target);
                steps.push(step);
                return Ok(steps);
            }
            Some(None) => {}
        }
        if inode(&self.backup(1))? == inode(&live)? {
            // An earlier commit got as far as the backup but not to the final rename.
            return Ok(steps);
        }
        steps.extend(
            (1..last).rev().map(|generation| {
                Step::Rename(self.backup(generation), self.backup(generation + 1))
            }),
        );
        steps.push(Step::Link(live, self.backup(1)));
        Ok(steps)
    }

    /// Links the damaged live file to its new name. It keeps the live name until a good file
    /// replaces it, so an interrupted repair starts over instead of looking like a missing file.
    fn quarantine_live(&self) -> Result<(PathBuf, Step), StateError> {
        let live = self.live();
        let target = free_quarantine_path(&live)?;
        Ok((target.clone(), Step::Link(live, target)))
    }

    /// Best effort: a leftover file wastes space but does no harm.
    fn remove_stale_temporaries(&self) {
        let prefix = format!("{LIVE}.tmp.");
        for entry in fs::read_dir(&self.dir).into_iter().flatten().flatten() {
            if entry.file_name().to_string_lossy().starts_with(&prefix) {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
}

/// Writes a complete, synced file that only the daemon can read.
fn write_new(path: &Path, state: &State) -> Result<(), StateError> {
    let mut json = serde_json::to_vec_pretty(state)?;
    json.push(b'\n');
    // A leftover would keep its old mode.
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => {
            return Err(StateError::io("replace", path)(error));
        }
        _ => {}
    }
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut file| {
            file.write_all(&json)?;
            file.sync_all()
        })
        .map_err(StateError::io("write", path))
}

/// `<file>.corrupt.<unix time>`, with a counter if that name is taken.
fn free_quarantine_path(damaged: &Path) -> Result<PathBuf, StateError> {
    let mut base = damaged.as_os_str().to_owned();
    base.push(format!(".corrupt.{}", Timestamp::now().unix_seconds()));
    let mut path = PathBuf::from(&base);
    let mut attempt = 0;
    while inode(&path)?.is_some() {
        attempt += 1;
        let mut numbered = base.clone();
        numbered.push(format!(".{attempt}"));
        path = numbered.into();
    }
    Ok(path)
}

fn warn_quarantined(path: &Path, reason: &str, target: &Path) {
    tracing::warn!(
        path = %path.display(),
        quarantined = %target.display(),
        reason,
        "damaged state file found while saving"
    );
}

/// Device and inode of a file, or `None` if it does not exist.
fn inode(path: &Path) -> Result<Option<(u64, u64)>, StateError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some((metadata.dev(), metadata.ino()))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(StateError::io("inspect", path)(error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A store holding revisions `1..=revisions`, the last one live.
    fn store(revisions: u64) -> (tempfile::TempDir, StateStore, State) {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::new(dir.path());
        let mut state = store.load("host").unwrap().state;
        for revision in 1..=revisions {
            state.revision = revision;
            store.save(&mut state).unwrap();
        }
        (dir, store, state)
    }

    fn backup_revisions(store: &StateStore) -> Vec<Option<u64>> {
        (1..=BACKUPS)
            .map(|generation| {
                let document = store.read(&store.backup(generation)).unwrap()?;
                Some(document.ok()?.state.revision)
            })
            .collect()
    }

    #[test]
    fn a_crash_between_any_two_steps_keeps_the_previous_state_and_every_backup() {
        // The five renames and links of a full rotation.
        for completed in 0..=5 {
            let (_dir, store, mut state) = store(6);
            let before = backup_revisions(&store);
            assert_eq!(before, [5, 4, 3, 2, 1].map(Some));

            state.revision = 7;
            write_new(&store.dir.join("state.json.tmp.1"), &state).unwrap();
            let steps = store.rotation().unwrap();
            assert_eq!(steps.len(), 5);
            for step in &steps[..completed] {
                step.run().unwrap();
            }

            let loaded = store.load("host").unwrap();
            assert_eq!(loaded.origin, Origin::Live, "after {completed} steps");
            assert_eq!(loaded.state.revision, 6);
            assert_eq!(loaded.state.node, state.node);

            // Saving again completes the interrupted rotation instead of repeating it.
            store.save(&mut state).unwrap();
            assert_eq!(
                backup_revisions(&store),
                [6, 5, 4, 3, 2].map(Some),
                "after {completed} steps"
            );
            assert_eq!(store.load("host").unwrap().state.revision, 7);
        }
    }

    #[test]
    fn a_partial_temporary_file_is_ignored_and_removed() {
        let (_dir, store, state) = store(1);
        let leftovers = ["state.json.tmp.1", "state.json.tmp.99999999"];
        for name in leftovers {
            fs::write(store.dir.join(name), "{\"schema_ver").unwrap();
        }
        assert_eq!(store.load("host").unwrap().state, state);
        for name in leftovers {
            assert!(!store.dir.join(name).exists());
        }
    }

    #[test]
    fn a_crash_during_repair_repeats_the_repair() {
        let (_dir, store, state) = store(2);
        fs::write(store.live(), "garbage").unwrap();
        write_new(&store.dir.join("state.json.tmp.1"), &state).unwrap();
        let (interrupted, step) = store.quarantine_live().unwrap();
        step.run().unwrap();

        let Origin::Recovered(recovery) = store.load("host").unwrap().origin else {
            panic!("the damage was not reported");
        };
        assert_eq!(recovery.restored_from, Some(store.backup(1)));
        let quarantined = recovery.rejected[0].quarantined.clone().unwrap();
        assert_ne!(quarantined, interrupted);
        assert_eq!(fs::read_to_string(quarantined).unwrap(), "garbage");
        assert_eq!(store.load("host").unwrap().origin, Origin::Live);
    }

    #[test]
    fn a_migration_keeps_the_original_file_as_a_backup() {
        let (_dir, mut store, state) = store(0);
        store.migrations = &[Migration {
            from_version: 0,
            apply: |document| {
                document["revision"] = document["rev"].take();
                Ok(())
            },
        }];
        let mut old = serde_json::to_value(&state).unwrap();
        old["schema_version"] = 0.into();
        old["rev"] = 9.into();
        let original = old.to_string();
        fs::write(store.live(), &original).unwrap();

        let blocker = store
            .dir
            .join(format!("state.json.tmp.{}", std::process::id()));
        fs::create_dir(&blocker).unwrap();
        let loaded = store.load("host").unwrap();
        assert_eq!(loaded.state.revision, 9);
        assert!(loaded.not_persisted.is_some());
        assert_eq!(fs::read_to_string(store.live()).unwrap(), original);
        fs::remove_dir(&blocker).unwrap();

        let loaded = store.load("host").unwrap();
        assert!(loaded.not_persisted.is_none());
        assert_eq!(loaded.origin, Origin::Live);
        assert_eq!(loaded.state.revision, 9);
        assert_eq!(fs::read_to_string(store.backup(1)).unwrap(), original);

        store.migrations = MIGRATIONS;
        assert_eq!(store.load("host").unwrap().state, loaded.state);
    }
}
