//! Command line grammar.

use std::path::PathBuf;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};

/// Local names daemon: manages dnsmasq and Caddy for development hostnames across address changes.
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
    /// Serve a hostname of a managed Zone from an Upstream
    Register(RegisterArgs),
    /// Remove a Route
    Unregister(UnregisterArgs),
    /// List the Routes
    List(ListArgs),
    /// Show one Route
    Get(GetArgs),
    /// Add, remove, and list Zones
    Zone(ZoneArgs),
    /// Reserve ports for apps, or release them
    Port(PortArgs),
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

/// Options of commands that change something which then has to be applied.
#[derive(Debug, Args)]
pub struct WaitArgs {
    /// Return as soon as the change is saved, without waiting for it to be applied
    #[arg(long)]
    pub no_wait: bool,
    /// How long to wait for the change to be applied, for example `20s`: 10s unless given, and at
    /// most 50s
    #[arg(long, value_name = "DURATION", value_parser = wait_limit, conflicts_with = "no_wait")]
    pub timeout: Option<Duration>,
}

fn wait_limit(text: &str) -> Result<Duration, String> {
    let limit = humantime::parse_duration(text).map_err(|error| error.to_string())?;
    if limit > crate::api::MAX_WAIT {
        return Err(format!(
            "at most {} s can be waited",
            crate::api::MAX_WAIT.as_secs()
        ));
    }
    Ok(limit)
}

#[derive(Debug, Args)]
#[command(
    group(clap::ArgGroup::new("destination")
        .required(true)
        .args(["upstream", "port", "allocate_port"])),
    after_help = "Registering again as the same user with the same label updates the Route.\n\n\
                  Each `register` waits for Caddy to reload, and reloads are at least a second \
                  apart. A script that registers many Routes in a loop is much faster with \
                  `--no-wait`: the Routes then share one reload, and `dns-manager list` shows \
                  when they are applied. The daemon takes 16 connections of one user at a \
                  time, so do not run more than that side by side."
)]
pub struct RegisterArgs {
    /// Name in a managed Zone
    pub hostname: String,
    /// Where to send the requests, for example `http://localhost:3005`
    #[arg(long, value_name = "URL")]
    pub upstream: Option<String>,
    /// Short for `--upstream http://localhost:<PORT>`
    #[arg(long, value_name = "PORT", value_parser = clap::value_parser!(u16).range(1..))]
    pub port: Option<u16>,
    /// Reserve a free port, and send to it as with `--port`
    #[arg(long)]
    pub allocate_port: bool,
    /// Owner label, which keeps scripts of one user from overwriting each other [default: default]
    #[arg(long, value_name = "TEXT")]
    pub label: Option<String>,
    /// Also serve every name below the hostname
    #[arg(long)]
    pub wildcard: bool,
    /// The `Host` header sent to the Upstream, instead of the name that was asked for
    #[arg(long, value_name = "HOST")]
    pub host_header: Option<String>,
    /// Accept any certificate from an HTTPS Upstream
    #[arg(long)]
    pub insecure_upstream_tls: bool,
    /// Allow an Upstream on another machine (administrators only)
    #[arg(long)]
    pub allow_remote: bool,
    /// Take the hostname from another Owner
    #[arg(long = "override")]
    pub override_owner: bool,
    #[command(flatten)]
    pub wait: WaitArgs,
    /// Print the result as JSON
    #[arg(long)]
    pub json: bool,
    #[command(flatten)]
    pub bindings: BindingArgs,
}

/// Known, so that nobody believes a Route expires when it does not (ADR-0012). The daemon refuses
/// them.
#[derive(Debug, Args)]
pub struct BindingArgs {
    #[arg(long, hide = true, value_name = "DURATION")]
    pub lease: Option<String>,
    #[arg(long, hide = true, value_name = "PID", num_args = 0..=1)]
    pub bind_pid: Option<Option<u32>>,
    #[arg(long, hide = true, value_name = "PATH")]
    pub bind_path: Option<PathBuf>,
    #[arg(long, hide = true)]
    pub pin: bool,
}

#[derive(Debug, Args)]
pub struct UnregisterArgs {
    /// Name of the Route
    pub hostname: String,
    #[command(flatten)]
    pub wait: WaitArgs,
    /// Print the result as JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ListArgs {
    /// Only the Routes of this Zone
    #[arg(long)]
    pub zone: Option<String>,
    /// Only the Routes in this state
    #[arg(long, value_parser = ["pending", "healthy", "unhealthy", "failed"])]
    pub state: Option<String>,
    /// Only the Routes of this Owner, by uid or label
    #[arg(long, value_name = "UID|LABEL")]
    pub owner: Option<String>,
    /// Print the result as JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct GetArgs {
    /// Name of the Route
    pub hostname: String,
    /// Print the result as JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct PortArgs {
    #[command(subcommand)]
    pub command: PortCommand,
}

#[derive(Debug, Subcommand)]
pub enum PortCommand {
    /// Reserve a free port and print it
    Allocate(PortAllocateArgs),
    /// Give a reserved port back
    Release(PortReleaseArgs),
}

#[derive(Debug, Args)]
#[command(
    after_help = "The number is only reserved: your app still has to listen on it. A reservation \
                  that no Route uses is released after an hour, unless something listens on the \
                  port then."
)]
pub struct PortAllocateArgs {
    /// The hostname the port is for. It gets the same port every time
    #[arg(long, value_name = "HOSTNAME")]
    pub name: Option<String>,
    /// Owner label. Give the same one to `register` [default: default]
    #[arg(long, value_name = "TEXT")]
    pub label: Option<String>,
    /// Print the result as JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct PortReleaseArgs {
    #[arg(value_parser = clap::value_parser!(u16).range(1..))]
    pub port: u16,
    /// Print the result as JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ZoneArgs {
    #[command(subcommand)]
    pub command: ZoneCommand,
}

#[derive(Debug, Subcommand)]
pub enum ZoneCommand {
    /// Add a Zone, or change how an added one is served (administrators only)
    Add(ZoneAddArgs),
    /// Stop managing an added Zone; its Routes are kept (administrators only)
    Remove(ZoneRemoveArgs),
    /// List the Zones and where each comes from
    List(OutputArgs),
}

#[derive(Debug, Args)]
pub struct ZoneAddArgs {
    /// Base domain, for example `myapp.test`
    pub name: String,
    /// `internal` serves HTTPS with certificates of the local authority, `http-only` plain HTTP
    /// [default: internal]
    #[arg(long, value_name = "MODE", value_parser = ["internal", "http-only"])]
    pub tls: Option<String>,
    #[command(flatten)]
    pub wait: WaitArgs,
    /// Print the result as JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ZoneRemoveArgs {
    /// Name of the Zone
    pub name: String,
    #[command(flatten)]
    pub wait: WaitArgs,
    /// Print the result as JSON
    #[arg(long)]
    pub json: bool,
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
