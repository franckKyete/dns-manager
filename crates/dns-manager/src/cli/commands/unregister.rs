//! `dns-manager unregister`.

use std::process::ExitCode;

use dns_manager_core::paths::Paths;

use crate::api::{self, UnregisterReport};
use crate::cli::args::UnregisterArgs;
use crate::cli::{client, output, routes};

pub fn run(args: &UnregisterArgs, paths: &Paths) -> ExitCode {
    let reply = routes::hostname(&args.hostname).and_then(|hostname| {
        let path = args.wait.params().append_to(&api::route(hostname.as_str()));
        client::delete(paths, &path, args.wait.limit())
    });
    output::reply(args.json, reply, describe)
}

fn describe(report: &UnregisterReport) -> String {
    let hostname = &report.hostname;
    let mut text = if report.removed {
        format!("{hostname} is unregistered.")
    } else {
        format!("{hostname} was not registered.")
    };
    if !report.applied {
        text.push_str(" Caddy may serve it a little longer.");
    }
    text
}
