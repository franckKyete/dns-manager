//! Validation of dnsmasq configuration through `dnsmasq --test`.

use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use tokio::process::Command;
use tokio::time;

use crate::error::{DaemonError, ErrorCode, Result};

/// Asks dnsmasq itself whether it accepts a configuration file.
///
/// The check covers the syntax of the file and of everything it includes. It does not open what
/// `resolv-file` names, and does not bind any port. It also accepts two settings in the main
/// configuration that conflict with the drop-in: with `bind-interfaces` dnsmasq then refuses to
/// start, and with `no-resolv` it ignores inherited DNS Upstreams.
#[derive(Debug, Clone)]
pub struct SyntaxCheck {
    program: PathBuf,
    timeout: Duration,
}

impl SyntaxCheck {
    /// Uses the `dnsmasq` found through `PATH`.
    pub fn new(timeout: Duration) -> Self {
        Self::with_program("dnsmasq", timeout)
    }

    pub fn with_program(program: impl Into<PathBuf>, timeout: Duration) -> Self {
        Self {
            program: program.into(),
            timeout,
        }
    }

    /// Checks one file: a staged drop-in, or the main configuration with all it includes.
    pub async fn run(&self, file: &Path) -> Result<()> {
        let mut conf_file = std::ffi::OsString::from("--conf-file=");
        conf_file.push(file);
        let output = Command::new(&self.program)
            .arg("--test")
            .arg(conf_file)
            // The message ends up in errors and logs, which are in English.
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output();
        let output = time::timeout(self.timeout, output)
            .await
            .map_err(|_| {
                DaemonError::new(
                    ErrorCode::Timeout,
                    format!(
                        "dnsmasq did not finish checking {} within {:?}",
                        file.display(),
                        self.timeout
                    ),
                )
            })?
            .map_err(|error| self.spawn_error(&error))?;
        if output.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        let reason = match stderr.trim() {
            "" => output.status.to_string(),
            message => message.to_owned(),
        };
        Err(DaemonError::new(
            ErrorCode::ApplyFailed,
            format!("dnsmasq rejects {}: {reason}", file.display()),
        ))
    }

    fn spawn_error(&self, error: &io::Error) -> DaemonError {
        let result = DaemonError::new(
            ErrorCode::ApplyFailed,
            format!("cannot run `{}`: {error}", self.program.display()),
        );
        if error.kind() == io::ErrorKind::NotFound {
            result.with_hint("install the `dnsmasq` package")
        } else {
            result
        }
    }
}
