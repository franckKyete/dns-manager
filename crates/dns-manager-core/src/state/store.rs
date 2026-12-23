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
/// it. All calls block on disk I/O.
#[derive(Debug)]
pub struct StateStore {
    dir: PathBuf,
    migrations: &'static [Migration],
}

/// A state, and how it was obtained.
#[derive(Debug, Clone, PartialEq)]
pub struct Loaded {
    pub state: State,
    pub origin: Origin,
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
    /// The backup that was restored. `None` means every copy was lost: the state is empty and the
    /// node has a new id.
    pub restored_from: Option<PathBuf>,
    /// Where the damaged live file was moved to. `None` if the live file was missing.
    pub quarantined: Option<PathBuf>,
    /// The files that were rejected, newest first.
    pub damaged: Vec<DamagedFile>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DamagedFile {
    pub path: PathBuf,
    pub reason: String,
}

impl fmt::Display for Recovery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.restored_from {
            Some(backup) => write!(f, "state restored from {}", backup.display())?,
            None => f.write_str("no usable state file, started empty with a new node id")?,
        }
        for DamagedFile { path, reason } in &self.damaged {
            write!(f, "; {} is damaged: {reason}", path.display())?;
        }
        if let Some(quarantined) = &self.quarantined {
            write!(f, "; damaged file kept as {}", quarantined.display())?;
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
    /// `node_name` names the node if a new state has to be created. When this returns, the state
    /// is on disk, so the node id stays the same from then on.
    ///
    /// A file that exists but cannot be read is an error, not damage: its content may be fine.
    pub fn load(&self, node_name: &str) -> Result<Loaded, StateError> {
        let mut damaged = Vec::new();
        let mut found = None;
        let backups = (1..=BACKUPS).map(|generation| self.backup(generation));
        for path in std::iter::once(self.live()).chain(backups) {
            match self.read(&path)? {
                None => {}
                Some(Ok(document)) => {
                    found = Some((path, document));
                    break;
                }
                Some(Err(reason)) => damaged.push(DamagedFile { path, reason }),
            }
        }
        self.remove_stale_temporaries();

        let live = self.live();
        let (restored_from, state) = match found {
            Some((path, Document { state, migrated })) if path == live => {
                if migrated {
                    self.commit(&state, self.rotation()?)?;
                }
                return Ok(Loaded {
                    state,
                    origin: Origin::Live,
                });
            }
            Some((path, Document { state, .. })) => (Some(path), state),
            None => (None, State::new(node_name)),
        };

        let quarantined = damaged
            .iter()
            .any(|file| file.path == live)
            .then(|| self.free_quarantine_path())
            .transpose()?;
        // Linking keeps the damaged file under the live name until the repaired one replaces it, so
        // an interrupted repair starts over instead of looking like a missing file.
        let quarantine = quarantined
            .iter()
            .map(|path| Step::Link(live.clone(), path.clone()))
            .collect();
        self.commit(&state, quarantine)?;

        let origin = if restored_from.is_none() && damaged.is_empty() {
            Origin::Created
        } else {
            Origin::Recovered(Recovery {
                restored_from,
                quarantined,
                damaged,
            })
        };
        Ok(Loaded { state, origin })
    }

    /// Durably replaces the stored state, and keeps the previous one as the newest backup.
    ///
    /// After an error the disk holds either the previous state or this one, never a mix.
    pub fn save(&self, state: &mut State) -> Result<(), StateError> {
        state.updated_at = Timestamp::now();
        self.commit(state, self.rotation()?)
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

    /// Writes `state` beside the live file, runs `before`, then puts the new file in place.
    fn commit(&self, state: &State, before: Vec<Step>) -> Result<(), StateError> {
        let temporary = self.write_temporary(state)?;
        for step in before {
            step.run()?;
        }
        Step::Rename(temporary, self.live()).run()?;
        File::open(&self.dir)
            .and_then(|dir| dir.sync_all())
            .map_err(StateError::io("sync", &self.dir))
    }

    fn write_temporary(&self, state: &State) -> Result<PathBuf, StateError> {
        let mut json = serde_json::to_vec_pretty(state)?;
        json.push(b'\n');
        let path = self.dir.join(format!("{LIVE}.tmp.{}", std::process::id()));
        // Left behind by a failed commit. A new file is needed to be sure of its mode.
        match fs::remove_file(&path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                return Err(StateError::io("replace", &path)(error));
            }
            _ => {}
        }
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .and_then(|mut file| {
                file.write_all(&json)?;
                file.sync_all()
            })
            .map_err(StateError::io("write", &path))?;
        Ok(path)
    }

    /// The steps that make the live file also the newest backup.
    ///
    /// Only the generations before the first unused one move up, so a rotation that was
    /// interrupted half-way continues without losing a backup.
    fn rotation(&self) -> Result<Vec<Step>, StateError> {
        let live = self.live();
        let Some(live_inode) = inode(&live)? else {
            return Ok(Vec::new());
        };
        if inode(&self.backup(1))? == Some(live_inode) {
            // An earlier commit got as far as the backup but not to the final rename.
            return Ok(Vec::new());
        }
        let mut last = 1;
        while last < BACKUPS && inode(&self.backup(last))?.is_some() {
            last += 1;
        }
        let mut steps: Vec<_> = (1..last)
            .rev()
            .map(|generation| Step::Rename(self.backup(generation), self.backup(generation + 1)))
            .collect();
        steps.push(Step::Link(live, self.backup(1)));
        Ok(steps)
    }

    fn free_quarantine_path(&self) -> Result<PathBuf, StateError> {
        let base = format!("{LIVE}.corrupt.{}", Timestamp::now().unix_seconds());
        let mut path = self.dir.join(&base);
        let mut attempt = 0;
        while inode(&path)?.is_some() {
            attempt += 1;
            path = self.dir.join(format!("{base}.{attempt}"));
        }
        Ok(path)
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
            store.write_temporary(&state).unwrap();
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
        store.write_temporary(&state).unwrap();
        let interrupted = store.free_quarantine_path().unwrap();
        Step::Link(store.live(), interrupted.clone()).run().unwrap();

        let Origin::Recovered(recovery) = store.load("host").unwrap().origin else {
            panic!("the damage was not reported");
        };
        assert_eq!(recovery.restored_from, Some(store.backup(1)));
        let quarantined = recovery.quarantined.unwrap();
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

        let loaded = store.load("host").unwrap();
        assert_eq!(loaded.origin, Origin::Live);
        assert_eq!(loaded.state.revision, 9);
        assert_eq!(fs::read_to_string(store.backup(1)).unwrap(), original);

        store.migrations = MIGRATIONS;
        assert_eq!(store.load("host").unwrap().state, loaded.state);
    }
}
