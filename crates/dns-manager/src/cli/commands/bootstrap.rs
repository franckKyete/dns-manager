//! `dns-manager bootstrap`.

use std::fmt::Write as _;
use std::path::Path;
use std::process::ExitCode;

use dns_manager_core::bootstrap::{self, Change, Inspection};
use dns_manager_core::config::{Config, ConfigError};
use dns_manager_core::error::Result;
use dns_manager_core::paths::Paths;
use dns_manager_core::service::traits::UnitState;
use dns_manager_core::service::units::DAEMON;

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
    for note in &plan.notes {
        let _ = writeln!(text, "{note}");
    }
    text.push('\n');
    if plan.changes.is_empty() && plan.blockers.is_empty() {
        text.push_str("This host is prepared. Nothing to change.");
        text.push_str(&next_steps(&host.paths, &inspection, false));
        return Ok(output::result(&text));
    }
    changes::describe(&mut text, &plan.changes, Change::diff);
    if let Decision::Exit(code) = changes::decide(args, &text, &plan.blockers)? {
        return Ok(code);
    }
    bootstrap::apply(&host, &plan).await?;
    Ok(output::result(&format!(
        "\nThis host is prepared. `sudo dns-manager teardown` reverses the changes.{}",
        next_steps(&host.paths, &inspection, plan.changes_caddy())
    )))
}

fn next_steps(paths: &Paths, inspection: &Inspection, changed_caddy: bool) -> String {
    let daemon = inspection.units.iter().find(|(unit, _)| *unit == DAEMON);
    let daemon = daemon.and_then(|(_, state)| state.as_ref().ok());
    describe_next_steps(
        &paths.config_file,
        &inspection.config,
        daemon,
        changed_caddy,
    )
}

/// What is left to do until the daemon serves a zone.
fn describe_next_steps(
    file: &Path,
    config: &std::result::Result<Config, ConfigError>,
    daemon: Option<&UnitState>,
    changed_caddy: bool,
) -> String {
    let file = file.display();
    let mut steps = Vec::new();
    if let Err(error) = config {
        let error = error.to_string();
        let error = output::printable(error.trim_end());
        steps.push(format!("provide a valid {file}: {error}"));
    }
    let has_no_zone = match config {
        Ok(config) => config.zones.is_empty(),
        Err(ConfigError::Read { .. }) => true,
        // The message above has the better advice.
        Err(ConfigError::Invalid(_)) => false,
    };
    if has_no_zone {
        steps.push(format!("add a `[[zones]]` entry to {file}"));
    }
    if let Some(daemon) = daemon.filter(|daemon| daemon.is_installed()) {
        if daemon.is_active() && changed_caddy {
            // A restart reads the configuration as well.
            steps.push(
                "run `sudo systemctl restart dns-manager`, so that it can write the Caddy file"
                    .into(),
            );
        } else if daemon.is_active() && !steps.is_empty() {
            steps.push("run `sudo dns-manager reload`".into());
        }
        if !daemon.is_active() || !daemon.enabled {
            steps.push("run `sudo systemctl enable --now dns-manager`".into());
        }
    }
    if steps.is_empty() {
        return String::new();
    }
    let problem = if config.is_err() {
        "The daemon cannot start with this configuration. "
    } else {
        ""
    };
    let mut text = format!("\n\n{problem}Next:");
    for (index, step) in steps.iter().enumerate() {
        let _ = write!(text, "\n  {}. {step}", index + 1);
    }
    text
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
        row("port 53", &holder.to_string());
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
    for (port, holders) in &inspection.web_ports {
        let name = format!("port {port}");
        if holders.is_empty() {
            row(&name, "free");
        }
        for holder in holders {
            row(&name, &holder.to_string());
        }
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

#[cfg(test)]
mod tests {
    use dns_manager_core::config::{load, parse};

    use super::*;

    fn next(
        config: &std::result::Result<Config, ConfigError>,
        daemon: (&str, &str, bool),
    ) -> String {
        let (load, active, enabled) = daemon;
        let daemon = UnitState {
            load: load.into(),
            active: active.into(),
            enabled,
        };
        describe_next_steps(Path::new("/c.toml"), config, Some(&daemon), false)
    }

    #[test]
    fn the_end_says_what_is_left_to_do() {
        const START: &str = "run `sudo systemctl enable --now dns-manager`";
        let stopped = ("loaded", "inactive", false);
        let running = ("loaded", "active", true);
        let missing = ("not-found", "inactive", false);
        let zone = parse("[[zones]]\nname = \"a.test\"\n");
        assert_eq!(next(&zone, running), "");
        assert_eq!(next(&zone, missing), "");
        assert_eq!(next(&zone, stopped), format!("\n\nNext:\n  1. {START}"));

        let empty = parse("");
        let add = "add a `[[zones]]` entry to /c.toml";
        assert_eq!(
            next(&empty, stopped),
            format!("\n\nNext:\n  1. {add}\n  2. {START}")
        );
        assert_eq!(
            next(&empty, running),
            format!("\n\nNext:\n  1. {add}\n  2. run `sudo dns-manager reload`")
        );
        assert_eq!(next(&empty, missing), format!("\n\nNext:\n  1. {add}"));
    }

    #[test]
    fn a_running_daemon_is_restarted_after_caddy_was_prepared() {
        let running = UnitState {
            load: "loaded".into(),
            active: "active".into(),
            enabled: true,
        };
        let zone = parse("[[zones]]\nname = \"a.test\"\n");
        let text = describe_next_steps(Path::new("/c.toml"), &zone, Some(&running), true);
        assert!(
            text.contains("sudo systemctl restart dns-manager"),
            "{text}"
        );
        let text = describe_next_steps(Path::new("/c.toml"), &parse(""), Some(&running), true);
        assert!(
            text.contains("restart") && !text.contains("reload"),
            "{text}"
        );
    }

    #[test]
    fn an_unusable_configuration_is_named_at_the_end() {
        let stopped = ("loaded", "inactive", false);
        let text = next(&parse("dns.record_ttl = \"soon\""), stopped);
        let start = "\n\nThe daemon cannot start with this configuration. Next:\n  \
                     1. provide a valid /c.toml: dns.record_ttl: ";
        assert!(text.starts_with(start), "{text}");
        assert!(text.contains("\n  2. run `sudo systemctl enable"), "{text}");
        let text = next(&load(Path::new("/nonexistent/c.toml")), stopped);
        assert!(text.contains("cannot read /nonexistent/c.toml"), "{text}");
        assert!(text.contains("2. add a `[[zones]]` entry"), "{text}");
    }
}
