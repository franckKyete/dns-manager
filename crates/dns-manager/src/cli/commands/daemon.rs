//! `dns-manager daemon`.

use std::process::ExitCode;

use dns_manager_core::paths::Paths;

use crate::cli::{args::DaemonArgs, output};
use crate::daemon::runtime;

pub fn run(args: DaemonArgs, mut paths: Paths) -> ExitCode {
    if let Some(config) = args.config {
        paths.config_file = config;
    }
    match runtime::run(paths) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => output::failure(&error),
    }
}
