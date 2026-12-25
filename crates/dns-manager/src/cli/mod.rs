//! Command line entry point.

pub mod args;
mod changes;
pub mod client;
pub mod commands;
pub mod output;
mod routes;

use std::process::ExitCode;

use clap::Parser;
use dns_manager_core::error::{DaemonError, ErrorCode};
use dns_manager_core::paths::Paths;

use args::{Cli, Command};

/// Parses the arguments and runs the selected command.
pub fn run() -> ExitCode {
    let cli = Cli::parse();
    let on_host = matches!(cli.command, Command::Bootstrap(_) | Command::Teardown(_));
    if on_host && cli.root.is_some() {
        return output::failure(&DaemonError::new(
            ErrorCode::InvalidRequest,
            "`--root` does not apply to this command, which would change the real host",
        ));
    }
    let paths = cli.root.map_or_else(Paths::system, Paths::with_root);
    match cli.command {
        Command::Register(args) => commands::register::run(&args, &paths),
        Command::Unregister(args) => commands::unregister::run(&args, &paths),
        Command::List(args) => commands::list::run(&args, &paths),
        Command::Get(args) => commands::get::run(&args, &paths),
        Command::Zone(args) => commands::zone::run(&args, &paths),
        Command::Port(args) => commands::port::run(&args, &paths),
        Command::Status(args) => commands::status::run(&args, &paths),
        Command::Doctor(args) => commands::doctor::run(&args, &paths),
        Command::Reload(args) => commands::reload::run(&args, &paths),
        Command::Version(args) => commands::version::run(&args, &paths),
        Command::Completions(args) => commands::completions::run(&args),
        Command::Slug(args) => commands::slug::run(&args),
        Command::Bootstrap(args) => commands::bootstrap::run(&args),
        Command::Teardown(args) => commands::teardown::run(&args),
        Command::Daemon(args) => commands::daemon::run(args, paths),
    }
}
