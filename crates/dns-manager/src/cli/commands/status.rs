//! `dns-manager status`.

use std::process::ExitCode;

use crate::cli::{args::OutputArgs, output};

pub fn run(_args: &OutputArgs) -> ExitCode {
    output::not_implemented("status")
}
