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
use crate::reconcile::pipeline::Artifact;

const FILE_NAME: &str = "dns-manager.conf";
/// dnsmasq reads the files as its own user.
const FILE_MODE: u32 = 0o644;
const DIR_MODE: u32 = 0o755;

/// Where the drop-in and its other generations live inside the Managed Directory.
///
/// They share one filesystem, so a swap is a rename. dnsmasq includes only `*.conf` directly in
/// the directory, so it sees the live file alone.
///
/// The previous file changes only once a new one is verified. So while the two differ, the live
/// file is unproven, for example because the daemon stopped in the middle of an apply.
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
    /// [`previous`](Self::previous) exists.
    pub fn stage(&self, contents: &str) -> Result<PathBuf> {
        let staging = self.staging_dir();
        let staged = self.staged(contents);
        create_dir(&self.previous_dir())
            .and_then(|()| create_dir(&staging))
            .and_then(|()| clear(&staging))
            .and_then(|()| write_new(&staged, contents.as_bytes()))
            .map_err(|error| self.stage_error(&error))?;
        Ok(staged)
    }

    /// Whether `contents` are both live and known to be good.
    fn is_committed(&self, contents: &str) -> Result<bool> {
        let holds = |path: &Path| -> Result<bool> {
            let found = read(path).map_err(|error| failed("read", path, &error))?;
            Ok(found.is_some_and(|found| found == contents.as_bytes()))
        };
        Ok(holds(&self.live())? && holds(&self.previous())?)
    }

    /// Replaces the live file with the staged `contents`, durably. There is a complete live file at
    /// every moment.
    fn swap(&self, contents: &str) -> Result<()> {
        let live = self.live();
        self.keep_first()
            .and_then(|()| fs::rename(self.staged(contents), &live))
            .and_then(|()| sync_dir(&self.dir))
            .map_err(|error| failed("replace", &live, &error))
    }

    /// Without a previous file, the live one, such as the one from bootstrap, is all there is to
    /// go back to.
    fn keep_first(&self) -> io::Result<()> {
        if read(&self.previous())?.is_some() {
            return Ok(());
        }
        match read(&self.live())? {
            Some(live) => self.replace_previous(&live),
            None => Ok(()),
        }
    }

    /// Makes `contents` the file to go back to, durably.
    fn commit(&self, contents: &str) -> Result<()> {
        self.replace_previous(contents.as_bytes())
            .map_err(|error| failed("replace", &self.previous(), &error))
    }

    /// Puts the previous file into place again, durably, and returns its contents. If there is
    /// none, removes the live file.
    fn restore(&self) -> Result<String> {
        let live = self.live();
        let previous = match fs::read_to_string(self.previous()) {
            Ok(contents) => Some(contents),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(failed("read", &self.previous(), &error)),
        };
        match &previous {
            Some(contents) => self.replace(&live, contents.as_bytes()),
            None => match fs::remove_file(&live) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
                _ => Ok(()),
            },
        }
        .and_then(|()| sync_dir(&self.dir))
        .map_err(|error| failed("restore", &live, &error))?;
        Ok(previous.unwrap_or_default())
    }

    fn replace_previous(&self, contents: &[u8]) -> io::Result<()> {
        self.replace(&self.previous(), contents)?;
        sync_dir(&self.previous_dir())
    }

    /// Copies rather than links, so that an edit of one generation in place spares the other.
    fn replace(&self, target: &Path, contents: &[u8]) -> io::Result<()> {
        let copy = self
            .staging_dir()
            .join(format!("{FILE_NAME}.{}", Uuid::new_v4()));
        write_new(&copy, contents)?;
        fs::rename(copy, target)
    }

    /// The name follows from the contents, so a swap can only pick up the file that was checked.
    fn staged(&self, contents: &str) -> PathBuf {
        let hash = Artifact::new(contents).hash();
        self.staging_dir().join(format!("{FILE_NAME}.{hash}"))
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

fn write_new(path: &Path, contents: &[u8]) -> io::Result<()> {
    let mut file: File = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(FILE_MODE)
        .open(path)?;
    file.set_permissions(Permissions::from_mode(FILE_MODE))?;
    file.write_all(contents)?;
    file.sync_all()
}

/// Makes the renames in `dir` survive a power loss.
fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

/// The bytes of a file, or `None` if it does not exist.
fn read(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(contents) => Ok(Some(contents)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn failed(action: &str, path: &Path, error: &io::Error) -> DaemonError {
    DaemonError::new(
        ErrorCode::ApplyFailed,
        format!("cannot {action} {}: {error}", path.display()),
    )
}
