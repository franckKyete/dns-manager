//! Command line grammar.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

/// Local names daemon: manages dnsmasq for development hostnames across address changes.
#[derive(Debug, Parser)]
#[command(name = "dns-manager", version, arg_required_else_help = true)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Show the state of the daemon, its zones, and its subsystems
    Status(OutputArgs),
    /// Check the host and the daemon, with a hint for each problem
    Doctor(OutputArgs),
    /// Ask the daemon to re-read its configuration
    Reload,
    /// Print the version
    Version(OutputArgs),
    /// Print a shell completion script
    Completions(CompletionsArgs),
    /// Prepare this host for the daemon (run as root)
    Bootstrap(ChangeArgs),
    /// Reverse everything bootstrap changed (run as root)
    Teardown(ChangeArgs),
    /// Run the daemon in the foreground
    Daemon(DaemonArgs),
}

/// Options of commands that print a result.
#[derive(Debug, Args)]
pub struct OutputArgs {
    /// Print the result as JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct CompletionsArgs {
    /// Shell to generate the script for
    pub shell: clap_complete::Shell,
}

/// Options of commands that change the host.
#[derive(Debug, Args)]
pub struct ChangeArgs {
    /// Print the changes without making them
    #[arg(long)]
    pub dry_run: bool,
    /// Make the changes without asking for confirmation
    #[arg(long)]
    pub yes: bool,
}

#[derive(Debug, Args)]
pub struct DaemonArgs {
    /// Configuration file
    #[arg(
        long,
        value_name = "PATH",
        default_value = "/etc/dns-manager/config.toml"
    )]
    pub config: PathBuf,
}
