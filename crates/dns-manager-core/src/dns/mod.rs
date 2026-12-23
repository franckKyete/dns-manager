//! The dnsmasq drop-in: rendering, validation, application, and verification.

pub mod apply;
pub mod render;
pub mod validate;
pub mod verify;

use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use uuid::Uuid;

use crate::error::{DaemonError, ErrorCode, Result};
use crate::paths::Paths;

const FILE_NAME: &str = "dns-manager.conf";
/// dnsmasq reads the files as its own user.
const FILE_MODE: u32 = 0o644;
const DIR_MODE: u32 = 0o755;

/// Where the drop-in and its other generations live inside the Managed Directory.
///
/// They share one filesystem, so a swap is a rename. dnsmasq includes only `*.conf` directly in
/// the directory, so it sees the live file alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DropInFiles {
    dir: PathBuf,
}

impl DropInFiles {
    pub fn new(paths: &Paths) -> Self {
        Self {
            dir: paths.dnsmasq_dir.clone(),
        }
    }

    /// The file dnsmasq reads.
    pub fn live(&self) -> PathBuf {
        self.dir.join(FILE_NAME)
    }

    /// The last known good file.
    pub fn previous(&self) -> PathBuf {
        self.previous_dir().join(FILE_NAME)
    }

    /// Writes a new generation next to the live file, durably, and returns its path.
    ///
    /// Discards whatever an earlier run left staged. Also makes sure the directory of
    /// [`previous`](Self::previous) exists, so that the swap needs nothing but renames.
    pub fn stage(&self, contents: &str) -> Result<PathBuf> {
        let staging = self.staging_dir();
        let staged = staging.join(format!("{FILE_NAME}.{}", Uuid::new_v4()));
        create_dir(&self.previous_dir())
            .and_then(|()| create_dir(&staging))
            .and_then(|()| clear(&staging))
            .and_then(|()| write_new(&staged, contents))
            .map_err(|error| self.stage_error(&error))?;
        Ok(staged)
    }

    fn previous_dir(&self) -> PathBuf {
        self.dir.join(".prev")
    }

    fn staging_dir(&self) -> PathBuf {
        self.dir.join(".staging")
    }

    fn stage_error(&self, error: &io::Error) -> DaemonError {
        let dir = self.dir.display();
        let result = DaemonError::new(
            ErrorCode::ApplyFailed,
            format!("cannot stage the dnsmasq drop-in in {dir}: {error}"),
        );
        match error.kind() {
            io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied => result.with_hint(format!(
                "run `dns-manager bootstrap` as root to create {dir} for the daemon"
            )),
            _ => result,
        }
    }
}

/// The modes are set explicitly because the daemon's umask removes access for others.
fn create_dir(path: &Path) -> io::Result<()> {
    match fs::create_dir(path) {
        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(error),
        _ => {}
    }
    fs::set_permissions(path, Permissions::from_mode(DIR_MODE))
}

fn clear(dir: &Path) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        fs::remove_file(entry?.path())?;
    }
    Ok(())
}

fn write_new(path: &Path, contents: &str) -> io::Result<()> {
    let mut file: File = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(FILE_MODE)
        .open(path)?;
    file.set_permissions(Permissions::from_mode(FILE_MODE))?;
    file.write_all(contents.as_bytes())?;
    file.sync_all()
}
