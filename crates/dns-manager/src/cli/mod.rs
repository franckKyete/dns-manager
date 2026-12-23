//! Command line entry point.

pub mod args;
mod changes;
pub mod client;
pub mod commands;
pub mod output;

use std::process::ExitCode;

use clap::Parser;

use args::{Cli, Command};

/// Parses the arguments and runs the selected command.
pub fn run() -> ExitCode {
    match Cli::parse().command {
        Command::Status(args) => commands::status::run(&args),
        Command::Doctor(args) => commands::doctor::run(&args),
        Command::Reload => commands::reload::run(),
        Command::Version(args) => commands::version::run(&args),
        Command::Completions(args) => commands::completions::run(&args),
        Command::Bootstrap(args) => commands::bootstrap::run(&args),
        Command::Teardown(args) => commands::teardown::run(&args),
        Command::Daemon(args) => commands::daemon::run(&args),
    }
}
