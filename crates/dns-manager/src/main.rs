//! `dns-manager`: the daemon and its command line.

mod api;
mod cli;
mod daemon;

use std::process::ExitCode;

fn main() -> ExitCode {
    cli::run()
}
