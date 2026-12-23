//! `dns-manager version`.

use std::process::ExitCode;

use crate::cli::{args::OutputArgs, output};

pub fn run(args: &OutputArgs) -> ExitCode {
    if args.json {
        return output::not_implemented("version --json");
    }
    output::result(concat!("dns-manager ", env!("CARGO_PKG_VERSION")))
}
