//! `dns-manager teardown`.

use std::process::ExitCode;

use dns_manager_core::bootstrap::{self, Undo};
use dns_manager_core::error::Result;

use crate::cli::changes::{self, Decision};
use crate::cli::{args::ChangeArgs, output};

pub fn run(args: &ChangeArgs) -> ExitCode {
    changes::run(teardown(args))
}

async fn teardown(args: &ChangeArgs) -> Result<ExitCode> {
    let host = changes::open_host(args).await?;
    let plan = bootstrap::plan_teardown(&host).await?;

    let mut text = String::new();
    changes::describe_warnings(&mut text, &plan.warnings);
    if plan.steps.is_empty() {
        text.push_str("There is nothing to reverse.");
        return Ok(output::result(&text));
    }
    changes::describe(&mut text, &plan.steps, Undo::diff);
    if let Decision::Exit(code) = changes::decide(args, &text, &plan.blockers)? {
        return Ok(code);
    }
    bootstrap::teardown(&host, &plan).await?;
    Ok(output::result(
        "\nThe changes of bootstrap are reversed. Any state of the daemon in /var/lib/dns-manager was kept.",
    ))
}
