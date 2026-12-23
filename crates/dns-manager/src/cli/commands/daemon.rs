//! `dns-manager daemon`.

use std::process::ExitCode;

use crate::cli::{args::DaemonArgs, output};

pub fn run(_args: &DaemonArgs) -> ExitCode {
    output::not_implemented("daemon")
}
