//! What `bootstrap` and `teardown` share: they show what they would do, ask, and then do it.

use std::fmt::{self, Write as _};
use std::io::{self, IsTerminal, Write as _};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use dns_manager_core::accounts::{self, SERVICE_USER};
use dns_manager_core::bootstrap::Host;
use dns_manager_core::error::{DaemonError, ErrorCode, Result};
use dns_manager_core::service::systemd::SystemdUnits;

use super::args::ChangeArgs;
use super::output;

/// Longer than the daemon waits, because nothing else depends on this command.
const UNIT_TIMEOUT: Duration = Duration::from_secs(60);

/// Runs a command to its end and reports how it went.
pub fn run(command: impl Future<Output = Result<ExitCode>>) -> ExitCode {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| DaemonError::io("cannot start the async runtime", &error));
    runtime
        .and_then(|runtime| runtime.block_on(command))
        .unwrap_or_else(|error| output::failure(&error))
}

/// Opens the host, if these arguments can lead to a change at all.
pub async fn open_host(args: &ChangeArgs) -> Result<Host> {
    let units = Arc::new(SystemdUnits::with_fixed_timeout(UNIT_TIMEOUT));
    let host = Host::system(units, accounts::user(SERVICE_USER).await?);
    if !args.dry_run {
        host.require_admin()?;
        if !args.yes && !io::stdin().is_terminal() {
            return Err(DaemonError::new(
                ErrorCode::InvalidRequest,
                "cannot ask for confirmation without a terminal",
            )
            .with_hint("add `--yes` to make the changes, or `--dry-run` to only see them"));
        }
    }
    Ok(host)
}

/// Writes the numbered steps, followed by the diff of each file.
pub fn describe<T: fmt::Display>(
    text: &mut String,
    steps: &[T],
    diff: impl Fn(&T) -> Option<String>,
) {
    text.push_str("Changes:\n");
    for (index, step) in steps.iter().enumerate() {
        let _ = writeln!(text, "  {}. {step}", index + 1);
    }
    for diff in steps.iter().filter_map(diff) {
        let _ = write!(text, "\n{diff}");
    }
}

pub fn describe_warnings(text: &mut String, warnings: &[String]) {
    for warning in warnings {
        let _ = writeln!(text, "warning: {warning}");
    }
}

/// What to do after the plan was shown.
pub enum Decision {
    Apply,
    Exit(ExitCode),
}

/// Prints the plan, and decides whether to apply it.
pub fn decide(args: &ChangeArgs, text: &str, blockers: &[DaemonError]) -> Result<Decision> {
    let printed = output::result(text.trim_end());
    if let Some((last, others)) = blockers.split_last() {
        for blocker in others {
            output::report(blocker);
        }
        return Err(last.clone());
    }
    if args.dry_run {
        return Ok(Decision::Exit(printed));
    }
    if args.yes || confirm()? {
        return Ok(Decision::Apply);
    }
    Ok(Decision::Exit(output::result("Nothing was changed.")))
}

fn confirm() -> Result<bool> {
    let failed = |error| DaemonError::io("cannot ask for confirmation", &error);
    let mut stderr = io::stderr().lock();
    write!(stderr, "\nMake these changes? [y/N] ").map_err(failed)?;
    stderr.flush().map_err(failed)?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer).map_err(failed)?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}
