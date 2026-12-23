//! `dns-manager bootstrap`.

use std::fmt::Write as _;
use std::process::ExitCode;

use dns_manager_core::bootstrap::{self, Change, Inspection};
use dns_manager_core::diagnostics::port_owner::PortHolder;
use dns_manager_core::error::Result;

use crate::cli::changes::{self, Decision};
use crate::cli::{args::ChangeArgs, output};

pub fn run(args: &ChangeArgs) -> ExitCode {
    changes::run(bootstrap(args))
}

async fn bootstrap(args: &ChangeArgs) -> Result<ExitCode> {
    let host = changes::open_host(args).await?;
    let inspection = bootstrap::inspect(&host).await?;
    let plan = bootstrap::plan(&host, &inspection)?;

    let mut text = describe_host(&inspection);
    text.push('\n');
    if plan.changes.is_empty() && plan.blockers.is_empty() {
        text.push_str("This host is prepared. Nothing to change.");
        return Ok(output::result(&text));
    }
    changes::describe(&mut text, &plan.changes, Change::diff);
    if let Decision::Exit(code) = changes::decide(args, &text, &plan.blockers)? {
        return Ok(code);
    }
    bootstrap::apply(&host, &plan).await?;
    Ok(output::result(
        "\nThis host is prepared. `sudo dns-manager teardown` reverses the changes.",
    ))
}

fn describe_host(inspection: &Inspection) -> String {
    let mut text = String::from("This host:\n");
    let mut row = |name: &str, value: &str| {
        let _ = writeln!(text, "  {name:<12} {value}");
    };
    for package in &inspection.packages {
        let state = match (&package.version, package.installed) {
            (Some(version), _) => version.as_str(),
            (None, true) => "installed",
            (None, false) => "not installed",
        };
        row("package", &format!("{} {state}", package.name));
    }
    for (unit, state) in &inspection.units {
        let state = match state {
            Ok(state) if !state.is_installed() => "not installed".to_owned(),
            Ok(state) => {
                let enabled = if state.enabled {
                    "enabled"
                } else {
                    "not enabled"
                };
                format!("{}, {enabled}", state.active)
            }
            Err(error) => format!("unknown: {error}"),
        };
        row("unit", &format!("{unit} {state}"));
    }
    if inspection.port_53.is_empty() {
        row("port 53", "free");
    }
    for holder in &inspection.port_53 {
        row("port 53", &describe_holder(holder));
    }
    if let Some(target) = &inspection.resolv_conf {
        row(
            "resolver",
            &format!("/etc/resolv.conf links to {}", target.display()),
        );
    } else {
        row("resolver", "/etc/resolv.conf is not a link");
    }
    if let Some(admin) = &inspection.caddy_admin {
        let reach = if admin.local {
            "reachable from this machine only"
        } else {
            "REACHABLE FROM THE NETWORK"
        };
        row("caddy admin", &format!("{}, {reach}", admin.address));
    }
    match inspection.interfaces.as_slice() {
        [] => row("interfaces", "none that is up"),
        names => row("interfaces", &names.join(", ")),
    }
    for mention in &inspection.mentions {
        row(
            "zone",
            &format!(
                "{} is also set in {}:{}: {}",
                mention.zone,
                mention.file.display(),
                mention.line,
                mention.text
            ),
        );
    }
    changes::describe_warnings(&mut text, &inspection.warnings);
    text
}

fn describe_holder(holder: &PortHolder) -> String {
    let socket = &holder.socket;
    let processes: Vec<_> = holder
        .processes
        .iter()
        // The process chose its name, which may contain anything.
        .map(|process| format!("{} (pid {})", process.name.escape_debug(), process.pid))
        .collect();
    let holders = if processes.is_empty() {
        format!("a process that only root can see, uid {}", socket.uid)
    } else {
        processes.join(", ")
    };
    format!("{} {} {holders}", socket.protocol, socket.address)
}
