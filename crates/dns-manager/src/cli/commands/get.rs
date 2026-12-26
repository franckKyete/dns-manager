//! `dns-manager get`.

use std::process::ExitCode;

use dns_manager_core::paths::Paths;

use crate::api;
use crate::cli::args::GetArgs;
use crate::cli::{client, output, routes};

pub fn run(args: &GetArgs, paths: &Paths) -> ExitCode {
    let reply = routes::hostname(&args.hostname)
        .and_then(|hostname| client::get(paths, &api::route(hostname.as_str())));
    output::reply(args.json, reply, routes::describe)
}
