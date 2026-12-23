//! File operations that stay safe in directories an untrusted user can write to.
//!
//! Bootstrap runs as root, but the state directory and the Managed Directory belong to the
//! daemon's user, who could swap a path for a symbolic link at any moment. So every operation
//! works on an open directory and a single name in it, and never follows a link in that name.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use rustix::fs::{self as sys, AtFlags, FileType, Gid, Mode, OFlags, RenameFlags, Uid};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};

use crate::error::{DaemonError, ErrorCode, Result};

/// Owner and permissions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Meta {
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
}

impl Meta {
    pub fn with_mode(self, mode: u32) -> Self {
        Self { mode, ..self }
    }

    fn of(stat: &sys::Stat) -> Self {
        Self {
            uid: stat.st_uid,
            gid: stat.st_gid,
            mode: stat.st_mode & 0o7777,
        }
    }
}

/// An open directory.
#[derive(Debug)]
pub(super) struct Dir {
    fd: OwnedFd,
    /// Only for messages and for programs that need a path.
    path: PathBuf,
}

impl Dir {
    /// Opens a directory whose path no untrusted user can change. `None` if it does not exist.
    pub fn open(path: &Path) -> Result<Option<Self>> {
        match sys::open(path, directory_flags(), Mode::empty()) {
            Ok(fd) => Ok(Some(Self {
                fd,
                path: path.to_owned(),
            })),
            Err(Errno::NOENT) => Ok(None),
            Err(error) => Err(failed("open", path, error)),
        }
    }

    /// Opens the directory that holds `path`, and returns the name of `path` in it. `None` if that
    /// directory does not exist.
    pub fn parent_of(path: &Path) -> Result<Option<(Self, OsString)>> {
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(failed("open", path, Errno::INVAL));
        };
        Ok(Self::open(parent)?.map(|dir| (dir, name.to_owned())))
    }

    pub fn open_dir(&self, name: impl AsRef<OsStr>) -> Result<Option<Self>> {
        let name = name.as_ref();
        let path = self.path.join(name);
        match sys::openat(
            &self.fd,
            name,
            directory_flags() | OFlags::NOFOLLOW,
            Mode::empty(),
        ) {
            Ok(fd) => Ok(Some(Self { fd, path })),
            Err(Errno::NOENT) => Ok(None),
            Err(error) => Err(self.refused("open", name, error)),
        }
    }

    /// Creates a directory. One that exists already is only opened, and keeps its owner and mode.
    pub fn make_dir(&self, name: impl AsRef<OsStr>, meta: Meta) -> Result<Self> {
        let name = name.as_ref();
        let path = self.path.join(name);
        let created = match sys::mkdirat(&self.fd, name, Mode::RWXU) {
            Ok(()) => true,
            Err(Errno::EXIST) => false,
            Err(error) => return Err(failed("create", &path, error)),
        };
        let dir = self
            .open_dir(name)?
            .ok_or_else(|| failed("open", &path, Errno::NOENT))?;
        if created {
            // Whoever may write here can have replaced it. Handing over their directory would make
            // its contents look trustworthy.
            dir.require_trusted(rustix::process::geteuid().as_raw())?;
            dir.set_meta(meta)?;
            self.sync()?;
        }
        Ok(dir)
    }

    pub fn meta(&self) -> Result<Meta> {
        let stat = sys::fstat(&self.fd).map_err(|error| failed("inspect", &self.path, error))?;
        Ok(Meta::of(&stat))
    }

    pub fn set_meta(&self, meta: Meta) -> Result<()> {
        set_meta(&self.fd, meta).map_err(|error| failed("set the owner of", &self.path, error))
    }

    /// Fails unless only `uid` can write here.
    pub fn require_trusted(&self, uid: u32) -> Result<()> {
        require_trusted(&self.path, self.meta()?, uid)
    }

    /// The contents and metadata of a regular file. `None` if it does not exist.
    pub fn read(&self, name: impl AsRef<OsStr>) -> Result<Option<(Vec<u8>, Meta)>> {
        let name = name.as_ref();
        let path = self.path.join(name);
        // Opening a FIFO would otherwise wait for a writer.
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let fd = match sys::openat(&self.fd, name, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(error) => return Err(self.refused("read", name, error)),
        };
        let stat = sys::fstat(&fd).map_err(|error| failed("inspect", &path, error))?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Err(unsafe_path(&path, "is not a regular file"));
        }
        let mut contents = Vec::new();
        File::from(fd)
            .read_to_end(&mut contents)
            .map_err(|error| failed("read", &path, error))?;
        Ok(Some((contents, Meta::of(&stat))))
    }

    /// Like [`read`](Self::read), but fails unless only `uid` can write to the file.
    pub fn read_trusted(&self, name: &str, uid: u32) -> Result<Option<Vec<u8>>> {
        let Some((contents, meta)) = self.read(name)? else {
            return Ok(None);
        };
        require_trusted(&self.path.join(name), meta, uid)?;
        Ok(Some(contents))
    }

    /// Whether the name is taken, by whatever kind of file.
    pub fn contains(&self, name: impl AsRef<OsStr>) -> Result<bool> {
        let name = name.as_ref();
        match sys::statat(&self.fd, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => Ok(true),
            Err(Errno::NOENT) => Ok(false),
            Err(error) => Err(failed("inspect", &self.path.join(name), error)),
        }
    }

    /// Writes a complete file next to its destination, to be moved there in one step.
    pub fn stage(
        &self,
        name: impl AsRef<OsStr>,
        contents: &[u8],
        meta: Meta,
    ) -> Result<Staged<'_>> {
        let name = name.as_ref();
        let temporary = temporary_name(name);
        let path = self.path.join(&temporary);
        // Left behind by an interrupted run.
        match sys::unlinkat(&self.fd, &temporary, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(Errno::ISDIR) => return Err(unsafe_path(&path, "is a directory")),
            Err(error) => return Err(failed("remove", &path, error)),
        }

        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
        let fd = sys::openat(&self.fd, &temporary, flags, Mode::RUSR | Mode::WUSR)
            .map_err(|error| failed("create", &path, error))?;
        let staged = Staged {
            dir: self,
            name: name.to_owned(),
            temporary,
            pending: true,
        };
        let mut file = File::from(fd);
        file.write_all(contents)
            .and_then(|()| Ok(set_meta(&file, meta)?))
            .and_then(|()| file.sync_all())
            .map_err(|error| failed("write", &path, error))?;
        Ok(staged)
    }

    /// Succeeds if there is no such file.
    pub fn remove_file(&self, name: impl AsRef<OsStr>) -> Result<()> {
        let name = name.as_ref();
        match sys::unlinkat(&self.fd, name, AtFlags::empty()) {
            Ok(()) => self.sync(),
            Err(Errno::NOENT) => Ok(()),
            Err(error) => Err(failed("remove", &self.path.join(name), error)),
        }
    }

    /// Removes a directory, unless it still holds something.
    pub fn remove_dir_if_empty(&self, name: impl AsRef<OsStr>) -> Result<()> {
        let name = name.as_ref();
        match sys::unlinkat(&self.fd, name, AtFlags::REMOVEDIR) {
            Ok(()) => self.sync(),
            Err(Errno::NOENT | Errno::NOTEMPTY | Errno::EXIST) => Ok(()),
            Err(error) => Err(failed("remove", &self.path.join(name), error)),
        }
    }

    /// The names in this directory, each with the owner of what it refers to.
    pub fn entries(&self) -> Result<Vec<(OsString, u32)>> {
        let failed = |error| failed("list", &self.path, error);
        let mut entries = Vec::new();
        for entry in sys::Dir::read_from(&self.fd).map_err(failed)? {
            let entry = entry.map_err(failed)?;
            let name = OsStr::from_bytes(entry.file_name().to_bytes());
            if name == "." || name == ".." {
                continue;
            }
            match sys::statat(&self.fd, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) => entries.push((name.to_owned(), stat.st_uid)),
                Err(Errno::NOENT) => {}
                Err(error) => return Err(failed(error)),
            }
        }
        entries.sort();
        Ok(entries)
    }

    /// Deletes everything in here that belongs to `uid`, except directories that hold files of
    /// someone else.
    pub fn remove_owned(&self, uid: u32) -> Result<()> {
        for name in self.unlink_owned(uid)? {
            self.remove_tree(&name, uid)?;
        }
        self.sync()
    }

    /// Removes whatever `uid` put where [`stage`](Self::stage) writes its temporary file.
    pub fn clear_staging(&self, name: impl AsRef<OsStr>, uid: u32) -> Result<()> {
        let temporary = temporary_name(name.as_ref());
        match sys::statat(&self.fd, &temporary, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat)
                if stat.st_uid == uid
                    && FileType::from_raw_mode(stat.st_mode) == FileType::Directory =>
            {
                self.remove_tree(&temporary, uid)
            }
            // `stage` replaces everything else.
            _ => Ok(()),
        }
    }

    /// Removes a directory with everything in it that belongs to `uid`.
    ///
    /// The owner decides how deep it is nested, so this neither recurses nor keeps a descriptor
    /// per level. It climbs back through `..`, and stops if that is not where it came from.
    fn remove_tree(&self, name: &OsStr, uid: u32) -> Result<()> {
        struct Level {
            /// Of the directory above, and the name in it.
            parent: (u64, u64),
            name: OsString,
            subdirectories: Vec<OsString>,
        }

        let failed = |error| failed("empty", &self.path, error);
        let descend = |from: &Self, name: OsString| -> Result<Option<(Self, Level)>> {
            let Some(mut dir) = from.open_dir(&name)? else {
                return Ok(None);
            };
            // The full path of a deep directory would be too long to be of use.
            dir.path.clone_from(&self.path);
            let level = Level {
                parent: from.id()?,
                name,
                subdirectories: dir.unlink_owned(uid)?,
            };
            Ok(Some((dir, level)))
        };

        let Some((mut current, top)) = descend(self, name.to_owned())? else {
            return Ok(());
        };
        let mut levels = vec![top];
        while let Some(level) = levels.last_mut() {
            if let Some(name) = level.subdirectories.pop() {
                if let Some((dir, level)) = descend(&current, name)? {
                    current = dir;
                    levels.push(level);
                }
                continue;
            }
            let above = Self {
                fd: sys::openat(&current.fd, "..", directory_flags(), Mode::empty())
                    .map_err(failed)?,
                path: self.path.clone(),
            };
            if above.id()? != level.parent {
                return Err(unsafe_path(
                    &self.path,
                    "holds directories that are being moved",
                ));
            }
            match sys::unlinkat(&above.fd, &level.name, AtFlags::REMOVEDIR) {
                Ok(()) | Err(Errno::NOENT | Errno::NOTEMPTY | Errno::EXIST) => {}
                Err(error) => return Err(failed(error)),
            }
            current = above;
            levels.pop();
        }
        Ok(())
    }

    /// Deletes the files that belong to `uid`, and returns the names of its directories.
    fn unlink_owned(&self, uid: u32) -> Result<Vec<OsString>> {
        let mut directories = Vec::new();
        for (name, owner) in self.entries()? {
            if owner != uid {
                continue;
            }
            match sys::unlinkat(&self.fd, &name, AtFlags::empty()) {
                Ok(()) | Err(Errno::NOENT) => {}
                Err(Errno::ISDIR) => directories.push(name),
                Err(error) => return Err(failed("remove", &self.path.join(name), error)),
            }
        }
        Ok(directories)
    }

    /// Device and inode, which tell directories apart.
    fn id(&self) -> Result<(u64, u64)> {
        let stat = sys::fstat(&self.fd).map_err(|error| failed("inspect", &self.path, error))?;
        Ok((stat.st_dev, stat.st_ino))
    }

    fn sync(&self) -> Result<()> {
        sys::fsync(&self.fd).map_err(|error| failed("sync", &self.path, error))
    }

    /// The error of an open that must not follow links, which the kernel reports in several ways.
    fn refused(&self, action: &str, name: &OsStr, error: Errno) -> DaemonError {
        let path = self.path.join(name);
        let is_link = sys::statat(&self.fd, name, AtFlags::SYMLINK_NOFOLLOW)
            .is_ok_and(|stat| FileType::from_raw_mode(stat.st_mode) == FileType::Symlink);
        if is_link {
            unsafe_path(&path, "is a symbolic link")
        } else {
            failed(action, &path, error)
        }
    }
}

/// A complete file that does not have its final name yet. Dropping it deletes it.
#[derive(Debug)]
pub(super) struct Staged<'a> {
    dir: &'a Dir,
    name: OsString,
    temporary: OsString,
    pending: bool,
}

impl Staged<'_> {
    pub fn path(&self) -> PathBuf {
        self.dir.path.join(&self.temporary)
    }

    /// Replaces the destination, if there is one.
    pub fn replace(self) -> Result<()> {
        self.commit(RenameFlags::empty())
    }

    /// Fails if the destination exists.
    pub fn create(self) -> Result<()> {
        self.commit(RenameFlags::NOREPLACE)
    }

    fn commit(mut self, flags: RenameFlags) -> Result<()> {
        let fd = &self.dir.fd;
        sys::renameat_with(fd, &self.temporary, fd, &self.name, flags)
            .map_err(|error| failed("write", &self.dir.path.join(&self.name), error))?;
        self.pending = false;
        self.dir.sync()
    }
}

impl Drop for Staged<'_> {
    fn drop(&mut self) {
        if self.pending {
            // The next run removes it otherwise.
            let _ = self.dir.remove_file(&self.temporary);
        }
    }
}

/// The name under which [`Dir::stage`] writes. An interrupted run leaves it behind.
pub(super) fn temporary_name(name: &OsStr) -> OsString {
    let mut temporary = OsString::from(".");
    temporary.push(name);
    temporary.push(".dns-manager-new");
    temporary
}

fn directory_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC
}

/// The owner goes first, because changing it can clear mode bits.
fn set_meta(fd: &impl std::os::fd::AsFd, meta: Meta) -> std::result::Result<(), Errno> {
    let (uid, gid) = (Uid::from_raw(meta.uid), Gid::from_raw(meta.gid));
    sys::fchown(fd, Some(uid), Some(gid))?;
    sys::fchmod(fd, Mode::from_raw_mode(meta.mode))
}

fn require_trusted(path: &Path, meta: Meta, uid: u32) -> Result<()> {
    if meta.uid != uid {
        return Err(unsafe_path(
            path,
            &format!("belongs to uid {}, not to uid {uid}", meta.uid),
        ));
    }
    if meta.mode & 0o022 != 0 {
        return Err(unsafe_path(path, "can be written by other users"));
    }
    Ok(())
}

fn unsafe_path(path: &Path, problem: &str) -> DaemonError {
    DaemonError::new(
        ErrorCode::ApplyFailed,
        format!("refusing to use {}: it {problem}", path.display()),
    )
    .with_hint("find out how it came to be, move it away, and run the command again")
}

fn failed(action: &str, path: &Path, error: impl Into<io::Error>) -> DaemonError {
    DaemonError::io(
        format_args!("cannot {action} {}", path.display()),
        &error.into(),
    )
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    use super::*;

    fn me(mode: u32) -> Meta {
        Meta {
            uid: rustix::process::geteuid().as_raw(),
            gid: rustix::process::getegid().as_raw(),
            mode,
        }
    }

    fn temporary() -> (tempfile::TempDir, Dir) {
        let root = tempfile::tempdir().unwrap();
        let dir = Dir::open(root.path()).unwrap().unwrap();
        (root, dir)
    }

    #[test]
    fn staged_files_appear_complete_or_not_at_all() {
        let (root, dir) = temporary();
        let file = root.path().join("a.conf");
        drop(dir.stage("a.conf", b"one", me(0o644)).unwrap());
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);

        let staged = dir.stage("a.conf", b"one", me(0o604)).unwrap();
        assert_eq!(fs::read(staged.path()).unwrap(), b"one");
        assert!(!file.exists());
        staged.create().unwrap();
        assert_eq!(fs::metadata(&file).unwrap().mode() & 0o7777, 0o604);

        let taken = dir.stage("a.conf", b"two", me(0o644)).unwrap().create();
        assert!(taken.is_err());
        assert_eq!(fs::read(&file).unwrap(), b"one");
        let staged = dir.stage("a.conf", b"two", me(0o644)).unwrap();
        staged.replace().unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"two");
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
    }

    #[test]
    fn links_are_never_followed() {
        let (root, dir) = temporary();
        let outside = tempfile::tempdir().unwrap();
        let victim = outside.path().join("victim");
        fs::write(&victim, "precious").unwrap();
        symlink(&victim, root.path().join("file")).unwrap();
        symlink(outside.path(), root.path().join("dir")).unwrap();

        for error in [
            dir.read("file").unwrap_err(),
            dir.open_dir("dir").unwrap_err(),
            dir.make_dir("dir", me(0o755)).unwrap_err(),
        ] {
            assert!(error.message.contains("symbolic link"), "{error}");
        }
        // A link at the temporary name is replaced, not written through.
        symlink(&victim, root.path().join(".file.dns-manager-new")).unwrap();
        let staged = dir.stage("file", b"new", me(0o644)).unwrap();
        staged.replace().unwrap();
        assert_eq!(fs::read(root.path().join("file")).unwrap(), b"new");

        dir.remove_owned(me(0).uid).unwrap();
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
        assert_eq!(fs::read(&victim).unwrap(), b"precious");
    }

    #[test]
    fn only_files_nobody_else_can_write_are_trusted() {
        let (root, dir) = temporary();
        let me = me(0).uid;
        let set_mode = |path: &Path, mode| {
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        };
        let file = root.path().join("file");
        fs::write(&file, "x").unwrap();
        set_mode(&file, 0o644);
        set_mode(root.path(), 0o755);
        assert!(dir.require_trusted(me).is_ok());
        assert!(dir.read_trusted("file", me).unwrap().is_some());

        assert!(dir.require_trusted(me + 1).is_err());
        assert!(dir.read_trusted("file", me + 1).is_err());
        set_mode(&file, 0o664);
        assert!(dir.read_trusted("file", me).is_err());
        set_mode(root.path(), 0o757);
        assert!(dir.require_trusted(me).is_err());
    }

    #[test]
    fn existing_directories_keep_their_mode() {
        let (root, dir) = temporary();
        dir.make_dir("new", me(0o751)).unwrap();
        let mode = |name| fs::metadata(root.path().join(name)).unwrap().mode() & 0o7777;
        assert_eq!(mode("new"), 0o751);
        dir.make_dir("new", me(0o700)).unwrap();
        assert_eq!(mode("new"), 0o751);
    }

    #[test]
    fn a_fifo_does_not_block() {
        let (_root, dir) = temporary();
        sys::mknodat(&dir.fd, "fifo", FileType::Fifo, Mode::RUSR, 0).unwrap();
        assert!(dir.read("fifo").unwrap_err().message.contains("regular"));
    }

    /// Returns the names from the outside in. Their path is too long for the kernel.
    fn nest(dir: &Dir, depth: usize) -> String {
        let name = "d".repeat(100);
        let mut inner = dir.make_dir(&name, me(0o755)).unwrap();
        for _ in 1..depth {
            inner = inner.make_dir(&name, me(0o755)).unwrap();
            inner
                .stage("file", b"", me(0o644))
                .unwrap()
                .create()
                .unwrap();
            inner.path = dir.path.clone();
        }
        name
    }

    #[test]
    fn nesting_deeper_than_any_limit_is_removed() {
        let (_root, dir) = temporary();
        nest(&dir, 1500);
        dir.make_dir("sibling", me(0o755)).unwrap();
        dir.remove_owned(me(0).uid).unwrap();
        assert_eq!(dir.entries().unwrap(), []);
    }

    #[test]
    fn a_directory_in_place_of_the_temporary_file_is_named_or_cleared() {
        let (_root, dir) = temporary();
        let blocking = dir.make_dir(".a.dns-manager-new", me(0o755)).unwrap();
        nest(&blocking, 3);
        dir.clear_staging("a", me(0).uid + 1).unwrap();
        let error = dir.stage("a", b"", me(0o644)).unwrap_err();
        assert!(error.message.contains(".a.dns-manager-new"), "{error}");
        assert!(error.hint.is_some());
        dir.clear_staging("a", me(0).uid).unwrap();
        dir.stage("a", b"", me(0o644)).unwrap().create().unwrap();
    }

    #[test]
    fn files_of_others_are_kept() {
        let (root, dir) = temporary();
        fs::create_dir(root.path().join("sub")).unwrap();
        fs::write(root.path().join("sub/file"), "").unwrap();
        dir.remove_owned(me(0).uid + 1).unwrap();
        assert!(root.path().join("sub/file").exists());
        dir.remove_owned(me(0).uid).unwrap();
        assert_eq!(dir.entries().unwrap(), []);
    }
}
