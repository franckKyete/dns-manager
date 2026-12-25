//! The record of what bootstrap changed.
//!
//! It is written before the changes it describes, so an interrupted run can be undone too.
//! Teardown acts on it as root, although it lies in a directory of the unprivileged daemon.
//! Therefore the record is used only if root alone can write to it, and even then it can name
//! nothing but the few locations bootstrap knows.

use serde::{Deserialize, Serialize};

use super::files::{Dir, Meta, temporary_name};
use super::{Target, sha256_hex};
use crate::error::{DaemonError, ErrorCode, Result};
use crate::paths::Paths;
use crate::service::units;
use crate::time::Timestamp;

/// Version 2 tells the entries of the two services apart, by unit and by path.
const VERSION: u32 = 2;
/// Written by Milestone 1, which knew dnsmasq only. It reads the same way.
const OLDEST_VERSION: u32 = 1;
const FILE: &str = "manifest.json";
const BACKUPS: &str = "backups";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Manifest {
    version: u32,
    pub created_at: Timestamp,
    /// Whether the last run got to its end.
    pub complete: bool,
    pub changes: Vec<Entry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub(super) enum Entry {
    EnsureDir {
        path: Target,
        owner: String,
        mode: String,
        /// Owner and mode of a directory that was there already. Absent if bootstrap created it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        previous: Option<Meta>,
    },
    AppendLine(AppendLine),
    CreateFile {
        path: Target,
        sha256: String,
    },
    /// The unit was not enabled before.
    UnitEnable {
        unit: String,
    },
    /// The unit was not active before.
    UnitStart {
        unit: String,
    },
    /// The unit was active before, and read the new configuration through a restart.
    UnitRestart {
        unit: String,
    },
    /// The unit was active before, and read the new configuration through a reload.
    UnitReload {
        unit: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AppendLine {
    pub path: Target,
    pub marker: String,
    /// Copy of the original file, relative to the manifest. Absent if there was none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup: Option<String>,
    /// Absent if there was no file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256_before: Option<String>,
    pub sha256_after: String,
}

impl Manifest {
    pub fn new() -> Self {
        Self {
            version: VERSION,
            created_at: Timestamp::now(),
            complete: false,
            changes: Vec::new(),
        }
    }

    /// Adds an entry, unless an earlier run recorded the same change: the state before the first
    /// run is the one to return to.
    pub fn add(&mut self, entry: Entry) {
        let known = self.changes.iter().any(|known| match (known, &entry) {
            (Entry::EnsureDir { path: a, .. }, Entry::EnsureDir { path: b, .. })
            | (
                Entry::AppendLine(AppendLine { path: a, .. }),
                Entry::AppendLine(AppendLine { path: b, .. }),
            )
            | (Entry::CreateFile { path: a, .. }, Entry::CreateFile { path: b, .. }) => a == b,
            (Entry::UnitEnable { unit: a }, Entry::UnitEnable { unit: b }) => a == b,
            (
                Entry::UnitStart { unit: a }
                | Entry::UnitRestart { unit: a }
                | Entry::UnitReload { unit: a },
                Entry::UnitStart { unit: b }
                | Entry::UnitRestart { unit: b }
                | Entry::UnitReload { unit: b },
            ) => a == b,
            _ => false,
        });
        if !known {
            self.changes.push(entry);
        }
    }

    /// The line added to `target`.
    pub fn append(&self, target: Target) -> Option<&AppendLine> {
        self.changes.iter().find_map(|entry| match entry {
            Entry::AppendLine(append) if append.path == target => Some(append),
            _ => None,
        })
    }

    pub fn forget_append(&mut self, target: Target) {
        self.changes
            .retain(|entry| !matches!(entry, Entry::AppendLine(append) if append.path == target));
    }

    /// Whether bootstrap created the directory.
    pub fn created_dir(&self, target: Target) -> bool {
        self.has(|entry| {
            matches!(entry, Entry::EnsureDir { path, previous: None, .. } if *path == target)
        })
    }

    /// How the directory was before bootstrap corrected it.
    pub fn corrected_dir(&self, target: Target) -> Option<Meta> {
        self.changes.iter().find_map(|entry| match entry {
            Entry::EnsureDir { path, previous, .. } if *path == target => *previous,
            _ => None,
        })
    }

    pub fn has(&self, predicate: impl Fn(&Entry) -> bool) -> bool {
        self.changes.iter().any(predicate)
    }

    /// Fails if an entry is one that bootstrap never writes.
    fn check(&self) -> std::result::Result<(), String> {
        if !(OLDEST_VERSION..=VERSION).contains(&self.version) {
            return Err(format!("version {} is not supported", self.version));
        }
        for entry in &self.changes {
            let expected = match entry {
                Entry::EnsureDir { path, .. } => path.is_dir(),
                Entry::AppendLine(append) => {
                    matches!(append.path, Target::DnsmasqConf | Target::Caddyfile)
                        && append
                            .backup
                            .as_deref()
                            .is_none_or(|backup| is_backup_path(backup, append.path))
                }
                Entry::CreateFile { path, .. } => *path == Target::DropIn,
                Entry::UnitEnable { unit } | Entry::UnitStart { unit } => {
                    unit == units::DNSMASQ || unit == units::CADDY
                }
                Entry::UnitRestart { unit } => unit == units::DNSMASQ,
                Entry::UnitReload { unit } => unit == units::CADDY,
            };
            if !expected {
                return Err(format!("unexpected change {entry:?}"));
            }
        }
        Ok(())
    }
}

/// The directory that holds the manifest and the backups.
#[derive(Debug)]
pub(super) struct Record {
    dir: Dir,
    admin: Meta,
}

impl Record {
    /// `admin` owns the record. `None` if there is no record.
    pub fn open(paths: &Paths, admin: Meta) -> Result<Option<Self>> {
        let Some((state_dir, name)) = Dir::parent_of(&paths.bootstrap_dir)? else {
            return Ok(None);
        };
        let Some(dir) = state_dir.open_dir(name)? else {
            return Ok(None);
        };
        dir.require_trusted(admin.uid)?;
        Ok(Some(Self { dir, admin }))
    }

    /// Opens the record, or starts one in `state_dir`.
    pub fn open_or_create(state_dir: &Dir, paths: &Paths, admin: Meta) -> Result<Self> {
        let name = paths.bootstrap_dir.file_name().unwrap_or_default();
        let dir = state_dir.make_dir(name, admin.with_mode(0o755))?;
        dir.require_trusted(admin.uid)?;
        Ok(Self { dir, admin })
    }

    pub fn load(&self) -> Result<Option<Manifest>> {
        let Some(text) = self.dir.read_trusted(FILE, self.admin.uid)? else {
            return Ok(None);
        };
        let manifest = serde_json::from_slice::<Manifest>(&text)
            .map_err(|error| error.to_string())
            .and_then(|manifest| manifest.check().map(|()| manifest))
            // Saved again, it is in the current form.
            .map(|manifest| Manifest {
                version: VERSION,
                ..manifest
            });
        manifest.map(Some).map_err(|problem| {
            DaemonError::new(
                ErrorCode::ApplyFailed,
                format!("cannot use the bootstrap manifest: {problem}"),
            )
            .with_hint(
                "use the dns-manager version that wrote it, or move it away; the originals are \
                 in `/var/lib/dns-manager/bootstrap/backups`",
            )
        })
    }

    pub fn save(&self, manifest: &Manifest) -> Result<()> {
        let mut text = serde_json::to_vec_pretty(manifest).map_err(|error| {
            DaemonError::new(
                ErrorCode::Internal,
                format!("cannot serialize the bootstrap manifest: {error}"),
            )
        })?;
        text.push(b'\n');
        let meta = self.admin.with_mode(0o644);
        self.dir.stage(FILE, &text, meta)?.replace()
    }

    /// Stores a copy of an original in a new directory, and returns its path in the record.
    ///
    /// The copy belongs to root, and is as readable as the original.
    pub fn back_up(&self, target: Target, contents: &[u8], mode: u32) -> Result<String> {
        let meta = self.admin.with_mode(0o755);
        let backups = self.dir.make_dir(BACKUPS, meta)?;
        let mut id = Timestamp::now().unix_seconds();
        while backups.contains(id.to_string())? {
            id += 1;
        }
        let path = format!("{BACKUPS}/{id}{}", target.as_str());
        let (dirs, file) = split(&path);
        let mut dir = backups;
        for name in dirs.iter().skip(1) {
            dir = dir.make_dir(name, meta)?;
        }
        let meta = self.admin.with_mode(mode & 0o644);
        dir.stage(file, contents, meta)?.create()?;
        Ok(path)
    }

    /// `None` if the copy is gone, or is not the file with this hash.
    pub fn read_backup(&self, path: &str, sha256: &str) -> Result<Option<Vec<u8>>> {
        let Some(dirs) = self.open_backup_dirs(path)? else {
            return Ok(None);
        };
        let (_, file) = split(path);
        let dir = dirs.last().unwrap_or(&self.dir);
        let contents = dir.read_trusted(file, self.admin.uid)?;
        Ok(contents.filter(|contents| sha256_hex(contents) == sha256))
    }

    /// Deletes the manifest, and with it the backups that are not needed any more. Other backups
    /// stay.
    pub fn forget(self, paths: &Paths, obsolete_backups: &[&str]) -> Result<()> {
        for path in obsolete_backups {
            let Some(dirs) = self.open_backup_dirs(path)? else {
                continue;
            };
            let (names, file) = split(path);
            if let Some(dir) = dirs.last() {
                dir.remove_file(file)?;
            }
            for (index, name) in names.iter().enumerate().rev() {
                let parent = if index == 0 {
                    &self.dir
                } else {
                    &dirs[index - 1]
                };
                parent.remove_dir_if_empty(name)?;
            }
        }
        self.dir.remove_file(FILE)?;
        self.dir.remove_file(temporary_name(FILE.as_ref()))?;
        match Dir::parent_of(&paths.bootstrap_dir)? {
            Some((state_dir, name)) => state_dir.remove_dir_if_empty(name),
            None => Ok(()),
        }
    }

    /// Every directory on the way to a backup, outermost first.
    fn open_backup_dirs(&self, path: &str) -> Result<Option<Vec<Dir>>> {
        let mut dirs: Vec<Dir> = Vec::new();
        for name in split(path).0 {
            let Some(dir) = dirs.last().unwrap_or(&self.dir).open_dir(name)? else {
                return Ok(None);
            };
            dir.require_trusted(self.admin.uid)?;
            dirs.push(dir);
        }
        Ok(Some(dirs))
    }
}

/// The directories of a relative path, and the name of the file.
fn split(path: &str) -> (Vec<&str>, &str) {
    let mut names: Vec<_> = path.split('/').collect();
    let file = names.pop().unwrap_or_default();
    (names, file)
}

/// Whether this is a path that [`Record::back_up`] returns.
fn is_backup_path(path: &str, target: Target) -> bool {
    path.strip_prefix(BACKUPS)
        .and_then(|path| path.strip_prefix('/'))
        .and_then(|path| path.strip_suffix(target.as_str()))
        .is_some_and(|id| !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_digit()))
}
