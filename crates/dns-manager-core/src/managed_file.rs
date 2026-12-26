//! The files a subsystem generates in its Managed Directory: live, `.prev`, `.staging`, and
//! `.unproven`.

use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use uuid::Uuid;

use crate::error::{DaemonError, ErrorCode, Result};
use crate::paths::Paths;
use crate::reconcile::pipeline::Artifact;

/// dnsmasq and Caddy read the files as their own users.
const FILE_MODE: u32 = 0o644;
const DIR_MODE: u32 = 0o755;

/// Where the drop-in of one service and its other generations live inside its Managed Directory.
///
/// They share one filesystem, so a swap is a rename. The service includes only the files of one
/// extension directly in the directory, so it sees the live file alone.
///
/// The previous file changes only once a new one is verified. From just before a swap until then, or
/// until a rollback is verified, a marker file says that the service may run with something else
/// than the live file. It outlives a crash of the daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DropInFiles {
    dir: PathBuf,
    file_name: &'static str,
    /// What error messages call the file.
    description: &'static str,
}

impl DropInFiles {
    /// The files of the dnsmasq drop-in.
    pub fn new(paths: &Paths) -> Self {
        Self {
            dir: paths.dnsmasq_dir.clone(),
            file_name: "dns-manager.conf",
            description: "dnsmasq drop-in",
        }
    }

    /// The files that the Caddyfile imports.
    pub fn caddy(paths: &Paths) -> Self {
        Self {
            dir: paths.caddy_dir.clone(),
            file_name: "dns-manager.caddy",
            description: "Caddy file",
        }
    }

    /// The file the service reads.
    pub fn live(&self) -> PathBuf {
        self.dir.join(self.file_name)
    }

    /// The last known good file.
    pub fn previous(&self) -> PathBuf {
        self.previous_dir().join(self.file_name)
    }

    /// Whether the service may run with something else than the live file, because an apply is in
    /// progress or was left unfinished.
    pub fn is_unproven(&self) -> io::Result<bool> {
        self.marker().try_exists()
    }

    /// Writes a new generation next to the live file, durably, and returns its path.
    ///
    /// Discards whatever an earlier run left staged. Also makes sure that there is a
    /// [`previous`](Self::previous) file, before anything needs it: the first time that is a copy of
    /// the live file, or an empty one, which means the same to the service as none.
    pub fn stage(&self, contents: &str) -> Result<PathBuf> {
        let staging = self.staging_dir();
        let staged = self.staged(contents);
        create_dir(&self.previous_dir())
            .and_then(|()| create_dir(&staging))
            .and_then(|()| clear(&staging))
            .and_then(|()| self.keep_first())
            .and_then(|()| write_new(&staged, contents.as_bytes()))
            .map_err(|error| self.stage_error(&error))?;
        Ok(staged)
    }

    pub(crate) fn is_live(&self, contents: &str) -> Result<bool> {
        let live = self.live();
        let found = read(&live).map_err(|error| failed("read", &live, &error))?;
        Ok(found.is_some_and(|found| found == contents.as_bytes()))
    }

    /// Whether the live file was verified, no apply or rollback was left unfinished since, and
    /// nobody else changed the file.
    pub(crate) fn is_proven(&self) -> Result<bool> {
        let check = || -> io::Result<bool> {
            let live = read(&self.live())?.unwrap_or_default();
            Ok(!self.is_unproven()? && read(&self.previous())? == Some(live))
        };
        check().map_err(|error| failed("inspect", &self.dir, &error))
    }

    /// Replaces the live file with the staged `contents`, durably. There is a complete live file at
    /// every moment.
    pub(crate) fn swap(&self, contents: &str) -> Result<()> {
        let live = self.live();
        self.mark_unproven()
            .and_then(|()| fs::rename(self.staged(contents), &live))
            .and_then(|()| sync_dir(&self.dir))
            .map_err(|error| failed("replace", &live, &error))
    }

    fn keep_first(&self) -> io::Result<()> {
        if read(&self.previous())?.is_some() {
            return Ok(());
        }
        self.replace_previous(&read(&self.live())?.unwrap_or_default())
    }

    /// The marker is on disk before the swap can be.
    fn mark_unproven(&self) -> io::Result<()> {
        File::create(self.marker())?;
        sync_dir(&self.dir)
    }

    /// Makes `contents` the file to go back to, durably, and the live file a proven one.
    pub(crate) fn commit(&self, contents: &str) -> Result<()> {
        self.replace_previous(contents.as_bytes())
            .and_then(|()| match fs::remove_file(self.marker()) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
                _ => sync_dir(&self.dir),
            })
            .map_err(|error| failed("replace", &self.previous(), &error))
    }

    /// Puts the previous file into place again, durably, and returns its contents. It stays unproven
    /// until the next [`commit`](Self::commit).
    pub(crate) fn restore(&self) -> Result<String> {
        let previous = self.previous();
        let contents =
            fs::read_to_string(&previous).map_err(|error| failed("read", &previous, &error))?;
        let live = self.live();
        self.replace(&live, contents.as_bytes())
            .and_then(|()| sync_dir(&self.dir))
            .map_err(|error| failed("restore", &live, &error))?;
        Ok(contents)
    }

    fn replace_previous(&self, contents: &[u8]) -> io::Result<()> {
        self.replace(&self.previous(), contents)?;
        sync_dir(&self.previous_dir())
    }

    /// Copies rather than links, so that an edit of one generation in place spares the other.
    fn replace(&self, target: &Path, contents: &[u8]) -> io::Result<()> {
        let copy = self
            .staging_dir()
            .join(format!("{}.{}", self.file_name, Uuid::new_v4()));
        write_new(&copy, contents)?;
        fs::rename(copy, target)
    }

    /// The name follows from the contents, so a swap can only pick up the file that was checked.
    fn staged(&self, contents: &str) -> PathBuf {
        let hash = Artifact::new(contents).hash();
        self.staging_dir()
            .join(format!("{}.{hash}", self.file_name))
    }

    fn marker(&self) -> PathBuf {
        self.dir.join(".unproven")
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
            format!("cannot stage the {} in {dir}: {error}", self.description),
        );
        match error.kind() {
            io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied => result.with_hint(format!(
                "run `dns-manager bootstrap` as root to create {dir} for the daemon"
            )),
            // The sandbox of the unit does not let the daemon write there.
            io::ErrorKind::ReadOnlyFilesystem => result.with_hint(format!(
                "the unit of the daemon is older than the daemon: install the current \
                 `dns-manager.service`, which may write to {dir}, then run \
                 `sudo systemctl daemon-reload` and `sudo systemctl restart dns-manager`"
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
