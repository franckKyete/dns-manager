//! `dns-manager slug`.

use std::process::ExitCode;

use dns_manager_core::domain::slug::slug;
use dns_manager_core::error::{DaemonError, ErrorCode};
use serde::Serialize;

use crate::api;
use crate::cli::{args::SlugArgs, output};

#[derive(Serialize)]
struct Slug {
    slug: String,
}

/// Works without a daemon.
pub fn run(args: &SlugArgs) -> ExitCode {
    let outcome = slug(&args.text)
        .map_err(|error| DaemonError::new(ErrorCode::InvalidRequest, error.to_string()))
        .and_then(|slug| {
            if args.json {
                api::success(&Slug { slug }).map(|envelope| output::json(&envelope))
            } else {
                Ok(output::result(&slug))
            }
        });
    outcome.unwrap_or_else(|error| {
        if args.json {
            let _ = output::json(&api::failure(&error));
        }
        output::failure(&error)
    })
}
