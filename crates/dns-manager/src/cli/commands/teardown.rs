//! `dns-manager teardown`.

use std::process::ExitCode;

use crate::cli::{args::ChangeArgs, output};

pub fn run(_args: &ChangeArgs) -> ExitCode {
    output::not_implemented("teardown")
}
