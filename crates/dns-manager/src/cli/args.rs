//! Command line grammar.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

/// Local names daemon: manages dnsmasq for development hostnames across address changes.
#[derive(Debug, Parser)]
#[command(name = "dns-manager", version, arg_required_else_help = true)]
pub struct Cli {
    /// Uses the file layout below this directory instead of `/`, for development and tests.
    ///
    /// A flag, not an environment variable: sudo checks and logs the arguments, while a variable
    /// could redirect a privileged command unnoticed. The commands that run as root to change the
    /// host refuse it.
    #[arg(long, global = true, hide = true, value_name = "DIR")]
    pub root: Option<PathBuf>,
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
    Reload(OutputArgs),
    /// Print the version
    Version(OutputArgs),
    /// Print a shell completion script
    Completions(CompletionsArgs),
    /// Turn any text, such as a branch name, into a hostname label
    Slug(SlugArgs),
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

#[derive(Debug, Args)]
pub struct SlugArgs {
    /// Text to make the label from
    pub text: String,
    /// Print the result as JSON
    #[arg(long)]
    pub json: bool,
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
    /// Configuration file [default: /etc/dns-manager/config.toml]
    #[arg(long, value_name = "PATH")]
    pub config: Option<PathBuf>,
}
