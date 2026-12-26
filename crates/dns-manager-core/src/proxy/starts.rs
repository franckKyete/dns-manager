//! How often a stopped Caddy is started (ADR-0007 §6).
//!
//! systemd counts every start of `caddy.service`, and Arch's unit allows 10 in 4 hours. Once they
//! are used up, it refuses the administrator too, until `systemctl reset-failed`. So a start that
//! failed is not repeated while nothing changed, and the starts of the daemon have a bound of their
//! own. What was tried is kept on disk, so that a restart of the daemon does not forget it.

use std::fs::{self, DirBuilder};
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::adapt::CADDYFILE;
use crate::error::{DaemonError, ErrorCode};
use crate::managed_file::DropInFiles;
use crate::paths::Paths;

/// The window of systemd's limit in Arch's unit, `StartLimitIntervalSec=14400`.
const WINDOW: i64 = 4 * 60 * 60;
/// The most starts within [`WINDOW`]. Arch's unit has `StartLimitBurst=10`, so this leaves some
/// for the boot and for the administrator.
const MAX_STARTS: usize = 6;
/// When a failed start is tried again although nothing changed that is looked at.
const RETRY_AFTER: i64 = 60 * 60;

pub(super) const RESET_HINT: &str = "if systemd refuses to start it, run \
                                     `sudo systemctl reset-failed caddy` first";

/// The time in seconds since 1970.
pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Record {
    /// When the daemon started Caddy, within the last [`WINDOW`].
    starts: Vec<i64>,
    /// The last start, until Caddy is seen to run.
    failed: Option<Failed>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Failed {
    /// Of the Caddyfile and the Caddy file, as they were then.
    files: String,
    at: i64,
    error: String,
}

pub(super) struct Starts {
    paths: Paths,
    clock: Clock,
    /// Read from disk when first needed.
    record: Mutex<Option<Record>>,
}

impl Starts {
    pub(super) fn new(paths: Paths, clock: Clock) -> Self {
        Self {
            paths,
            clock,
            record: Mutex::default(),
        }
    }

    pub(super) fn set_clock(&mut self, clock: Clock) {
        self.clock = clock;
    }

    /// Counts a start that is about to happen, or refuses it. `asked` if the user asked for it,
    /// which tries again although nothing changed. Blocking.
    pub(super) fn admit(&self, asked: bool) -> Result<(), DaemonError> {
        let files = self.files();
        let now = (self.clock)();
        let mut guard = self.record();
        let record = guard.get_or_insert_with(|| self.load());
        // A clock that was set back must not make the wait longer.
        for at in &mut record.starts {
            *at = (*at).min(now);
        }
        record.starts.retain(|at| now - at < WINDOW);
        if record.starts.len() >= MAX_STARTS {
            return Err(held(&format!(
                "dns-manager already started it {MAX_STARTS} times in the last 4 hours, and \
                 systemd soon refuses more"
            )));
        }
        if let Some(failed) = &record.failed
            && !asked
            && failed.files == files
            && now - failed.at.min(now) < RETRY_AFTER
        {
            return Err(held(&format!(
                "it did not start, and neither {CADDYFILE} nor the Caddy file changed since: {}",
                failed.error
            )));
        }
        record.starts.push(now);
        // Before the start, so that a daemon that dies during it knows of it.
        record.failed = Some(Failed {
            files,
            at: now,
            error: "no result is known".into(),
        });
        self.save(record);
        Ok(())
    }

    /// The start that [`admit`](Self::admit) counted failed with `error`.
    pub(super) fn failed(&self, error: &DaemonError) {
        let mut guard = self.record();
        if let Some(record) = guard.as_mut()
            && let Some(failed) = &mut record.failed
        {
            failed.error.clone_from(&error.message);
            self.save(record);
        }
    }

    /// Caddy was seen to run, so the next time it does not, nothing speaks against a start.
    pub(super) fn running(&self) {
        let mut guard = self.record();
        let record = guard.get_or_insert_with(|| self.load());
        if record.failed.take().is_some() {
            self.save(record);
        }
    }

    fn files(&self) -> String {
        let live = DropInFiles::caddy(&self.paths).live();
        let digest = |path: PathBuf| {
            // A file that is missing or cannot be read is a state of its own.
            fs::read(path).map_or_else(|_| "-".into(), |bytes| hex::encode(Sha256::digest(bytes)))
        };
        format!("{} {}", digest(self.paths.host(CADDYFILE)), digest(live))
    }

    fn record(&self) -> MutexGuard<'_, Option<Record>> {
        self.record.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn path(&self) -> PathBuf {
        self.paths.state_dir.join("caddy/starts.json")
    }

    fn load(&self) -> Record {
        let path = self.path();
        let read = match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(io::Error::from),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Record::default()),
            Err(error) => Err(error),
        };
        read.unwrap_or_else(|error| {
            tracing::warn!(path = %path.display(), %error, "the starts of Caddy are not known");
            Record::default()
        })
    }

    /// What cannot be saved still holds until the daemon stops.
    fn save(&self, record: &Record) {
        let path = self.path();
        let write = || -> io::Result<()> {
            if let Some(dir) = path.parent() {
                DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
            }
            let next = path.with_extension("tmp");
            fs::write(&next, serde_json::to_vec(record)?)?;
            fs::rename(next, &path)
        };
        if let Err(error) = write() {
            tracing::warn!(path = %path.display(), %error, "cannot save the starts of Caddy");
        }
    }
}

fn held(reason: &str) -> DaemonError {
    DaemonError::new(
        ErrorCode::ApplyFailed,
        format!("caddy.service is not started again: {reason}"),
    )
    .with_hint(
        "see `journalctl -u caddy` and repair the cause, then run \
         `sudo systemctl reset-failed caddy` and `sudo systemctl start caddy`; \
         `sudo dns-manager reload` makes dns-manager try once",
    )
}
