//! `dns-manager version`.

use std::process::ExitCode;

use dns_manager_core::error::{DaemonError, Result};
use dns_manager_core::paths::Paths;
use serde::Serialize;
use serde_json::Value;

use crate::api::{self, VersionReport};
use crate::cli::client::{self, Reply};
use crate::cli::{args::OutputArgs, output};

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The version of this command, and what could be learned about the daemon.
#[derive(Serialize)]
struct Versions {
    version: &'static str,
    /// The daemon's own report, or null.
    daemon: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    daemon_error: Option<DaemonError>,
}

/// Succeeds without a daemon, too: the version of the command itself is always known.
pub fn run(args: &OutputArgs, paths: &Paths) -> ExitCode {
    let reply = client::get(paths, api::VERSION);
    if args.json { json(reply) } else { text(reply) }
}

fn json(reply: Result<Reply>) -> ExitCode {
    let (daemon, daemon_error) = match reply.and_then(|reply| reply.data()) {
        Ok(report) => (Some(report), None),
        Err(error) => (None, Some(error)),
    };
    let versions = Versions {
        version: VERSION,
        daemon,
        daemon_error,
    };
    match api::success(&versions) {
        Ok(envelope) => output::result(&envelope),
        Err(error) => output::failure(&error),
    }
}

fn text(reply: Result<Reply>) -> ExitCode {
    let mut text = format!("dns-manager {VERSION}");
    if let Ok(report) = reply.and_then(|reply| reply.data::<VersionReport>()) {
        let capabilities = report.capabilities.join(", ");
        text.push_str(&format!("\ndaemon {} ({capabilities})", report.version));
    }
    output::result(&output::printable(&text))
}
