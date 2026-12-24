//! The lock that keeps a second daemon instance from starting.

use std::fs::{File, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use rustix::fs::{FlockOperation, flock};
use rustix::io::Errno;

use crate::error::{DaemonError, ErrorCode, Result};

/// Proof that this process is the only daemon instance. Dropping it lets another one start.
///
/// The lock belongs to the open file, not to its path, so the kernel releases it even if the
/// process is killed, and the file is left in place on purpose. The descriptor is closed on
/// `exec`, so child processes do not keep the lock.
///
/// If the file or its directory is removed while the lock is held, another process can create and
/// lock a new file. The systemd unit must therefore keep the runtime directory when a second
/// instance fails to start (`RuntimeDirectoryPreserve=yes`), and must not restart the daemon after
/// exit status 3 (`RestartPreventExitStatus=3`).
#[derive(Debug)]
pub struct InstanceLock {
    _file: File,
}

impl InstanceLock {
    /// Takes the lock without waiting. Fails with [`ErrorCode::AlreadyRunning`] if it is held.
    pub fn acquire(path: &Path) -> Result<Self> {
        let failed = |error: std::io::Error| {
            DaemonError::io(format_args!("cannot lock {}", path.display()), &error)
        };
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path)
            .map_err(failed)?;
        match flock(&file, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => Ok(Self { _file: file }),
            Err(Errno::WOULDBLOCK) => Err(DaemonError::new(
                ErrorCode::AlreadyRunning,
                format!("another dns-manager daemon holds {}", path.display()),
            )
            .with_hint("stop the running daemon first")),
            Err(errno) => Err(failed(errno.into())),
        }
    }
}
