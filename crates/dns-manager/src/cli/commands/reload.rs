//! `dns-manager reload`.

use std::process::ExitCode;

use dns_manager_core::paths::Paths;

use crate::api::{self, ReloadReport};
use crate::cli::{args::OutputArgs, client, output};

pub fn run(args: &OutputArgs, paths: &Paths) -> ExitCode {
    output::reply(args.json, client::post(paths, api::RELOAD), describe)
}

fn describe(report: &ReloadReport) -> String {
    let revision = report.revision;
    let mut text = if report.changed {
        format!("Configuration reloaded, now at revision {revision}.")
    } else {
        format!("The configuration has not changed, still at revision {revision}.")
    };
    if !report.restart_required.is_empty() {
        text.push_str("\nOnly used after `sudo systemctl restart dns-manager`: ");
        text.push_str(&report.restart_required.join(", "));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_that_need_a_restart_are_named() {
        let report = ReloadReport {
            revision: 4,
            changed: true,
            restart_required: vec!["access.socket_group".into()],
        };
        assert_eq!(
            describe(&report),
            "Configuration reloaded, now at revision 4.\n\
             Only used after `sudo systemctl restart dns-manager`: access.socket_group"
        );
    }
}
