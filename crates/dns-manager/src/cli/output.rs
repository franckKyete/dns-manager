//! Results on stdout, diagnostics on stderr.

use std::borrow::Cow;
use std::io::{self, Write};
use std::process::ExitCode;

use dns_manager_core::error::{DaemonError, Result};
use serde::de::{DeserializeOwned, IgnoredAny};

use super::client::Reply;
use crate::api;

/// Prints a result line. A closed pipe is not an error.
pub fn result(line: &str) -> ExitCode {
    match writeln!(io::stdout().lock(), "{line}") {
        Err(error) if error.kind() != io::ErrorKind::BrokenPipe => ExitCode::FAILURE,
        _ => ExitCode::SUCCESS,
    }
}

/// Prints an answer of the daemon: as it is for `--json`, or else as `describe` puts it.
///
/// With `--json`, failures are an envelope on stdout as well, wherever they come from.
pub fn reply<T: DeserializeOwned>(
    json: bool,
    reply: Result<Reply>,
    describe: impl FnOnce(&T) -> String,
) -> ExitCode {
    let outcome = match reply {
        Ok(reply) if json => {
            let printed = result(reply.body.trim_end());
            reply.data::<IgnoredAny>().map(|_| printed)
        }
        Ok(reply) => reply
            .data()
            .map(|data| result(&printable(&describe(&data)))),
        Err(error) => {
            if json {
                let _ = result(&api::failure(&error));
            }
            Err(error)
        }
    };
    outcome.unwrap_or_else(|error| failure(&error))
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
    let _ = writeln!(
        stderr,
        "error[{}]: {}",
        error.code,
        printable(&error.message)
    );
    if let Some(hint) = &error.hint {
        let _ = writeln!(stderr, "hint: {}", printable(hint));
    }
}

/// Escapes what could control the terminal. Messages quote other programs and names they chose.
pub fn printable(text: &str) -> Cow<'_, str> {
    let harmless = |character: char| !character.is_control() || matches!(character, '\n' | '\t');
    if text.chars().all(harmless) {
        return text.into();
    }
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        if harmless(character) {
            escaped.push(character);
        } else {
            escaped.extend(character.escape_default());
        }
    }
    escaped.into()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_cannot_control_the_terminal() {
        assert_eq!(printable("a\n\tb é"), "a\n\tb é");
        assert_eq!(printable("\u{1b}[31m\r\u{9b}x"), "\\u{1b}[31m\\r\\u{9b}x");
    }
}
