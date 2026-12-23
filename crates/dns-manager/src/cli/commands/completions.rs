//! `dns-manager completions`.

use std::process::ExitCode;

use crate::cli::{args::CompletionsArgs, output};

pub fn run(_args: &CompletionsArgs) -> ExitCode {
    output::not_implemented("completions")
}
