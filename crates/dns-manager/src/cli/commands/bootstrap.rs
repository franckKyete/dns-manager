//! `dns-manager bootstrap`.

use std::process::ExitCode;

use crate::cli::{args::ChangeArgs, output};

pub fn run(_args: &ChangeArgs) -> ExitCode {
    output::not_implemented("bootstrap")
}
