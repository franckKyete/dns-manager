//! Results on stdout, diagnostics on stderr.

use std::io::{self, Write};
use std::process::ExitCode;

/// Prints a result line. A closed pipe is not an error.
pub fn result(line: &str) -> ExitCode {
    match writeln!(io::stdout().lock(), "{line}") {
        Err(error) if error.kind() != io::ErrorKind::BrokenPipe => ExitCode::FAILURE,
        _ => ExitCode::SUCCESS,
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
