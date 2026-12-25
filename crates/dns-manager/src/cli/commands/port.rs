//! `dns-manager port allocate` and `port release`.

use std::process::ExitCode;
use std::time::Duration;

use dns_manager_core::error::{DaemonError, ErrorCode, Result};
use dns_manager_core::paths::Paths;

use crate::api::{self, PortReleaseReport, PortReport, PortRequest};
use crate::cli::args::{PortAllocateArgs, PortArgs, PortCommand, PortReleaseArgs};
use crate::cli::{client, output, routes};

pub fn run(args: &PortArgs, paths: &Paths) -> ExitCode {
    match &args.command {
        PortCommand::Allocate(args) => allocate(args, paths),
        PortCommand::Release(args) => release(args, paths),
    }
}

fn allocate(args: &PortAllocateArgs, paths: &Paths) -> ExitCode {
    let reply = send(args, paths);
    // Only the number, so that a script can take it as it is.
    output::reply(args.json, reply, |report: &PortReport| {
        report.port.to_string()
    })
}

fn send(args: &PortAllocateArgs, paths: &Paths) -> Result<client::Reply> {
    let hostname = args.name.as_deref().map(routes::hostname).transpose()?;
    let request = PortRequest {
        hostname: hostname.map(|name| name.as_str().to_owned()),
        label: args.label.clone(),
    };
    let body = serde_json::to_string(&request).map_err(|error| {
        let message = format!("cannot serialize the request: {error}");
        DaemonError::new(ErrorCode::Internal, message)
    })?;
    client::post_json(paths, api::PORTS, body)
}

fn release(args: &PortReleaseArgs, paths: &Paths) -> ExitCode {
    // Nothing has to be applied, so there is nothing to wait for.
    let reply = client::delete(paths, &api::port(args.port), Duration::ZERO);
    output::reply(args.json, reply, |report: &PortReleaseReport| {
        let port = report.port;
        if report.released {
            format!("Port {port} is released.")
        } else {
            format!("Port {port} was not reserved.")
        }
    })
}
