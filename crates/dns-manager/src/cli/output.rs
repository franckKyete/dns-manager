//! Results on stdout, diagnostics on stderr.

use std::io::{self, Write};
use std::process::ExitCode;

use dns_manager_core::error::DaemonError;

/// Prints a result line. A closed pipe is not an error.
pub fn result(line: &str) -> ExitCode {
    match writeln!(io::stdout().lock(), "{line}") {
        Err(error) if error.kind() != io::ErrorKind::BrokenPipe => ExitCode::FAILURE,
        _ => ExitCode::SUCCESS,
    }
}

/// Reports a failure with its code and hint, and exits with the category of the code.
pub fn failure(error: &DaemonError) -> ExitCode {
    report(error);
    ExitCode::from(error.code.exit_category().code())
}

/// Reports a failure without deciding the exit status.
pub fn report(error: &DaemonError) {
    let mut stderr = io::stderr().lock();
    // Nothing useful can be done if stderr itself is gone.
    let _ = writeln!(stderr, "error[{}]: {}", error.code, error.message);
    if let Some(hint) = &error.hint {
        let _ = writeln!(stderr, "hint: {hint}");
    }
}

/// Reports a command that a later ticket delivers.
pub fn not_implemented(command: &str) -> ExitCode {
    // Nothing useful can be done if stderr itself is gone.
    let _ = writeln!(
        io::stderr().lock(),
        "dns-manager {command}: not implemented"
    );
    ExitCode::FAILURE
}
