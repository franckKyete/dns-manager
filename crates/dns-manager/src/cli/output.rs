//! Results on stdout, diagnostics on stderr.

use std::borrow::Cow;
use std::fmt::Write as _;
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

/// Prints a JSON envelope on one line.
///
/// JSON allows a few characters in strings that can still control a terminal.
pub fn json(envelope: &str) -> ExitCode {
    result(&escape_json(envelope.trim_end()))
}

/// Prints an answer of the daemon: as it is for `--json`, or else as `describe` puts it.
///
/// With `--json`, failures are an envelope on stdout as well, wherever they come from.
pub fn reply<T: DeserializeOwned>(
    as_json: bool,
    reply: Result<Reply>,
    describe: impl FnOnce(&T) -> String,
) -> ExitCode {
    let outcome = match reply {
        Ok(reply) if as_json => {
            let printed = json(&reply.body);
            reply.data::<IgnoredAny>().map(|_| printed)
        }
        Ok(reply) => reply
            .data()
            .map(|data| result(&printable(&describe(&data)))),
        Err(error) => {
            if as_json {
                let _ = json(&api::failure(&error));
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

/// Escapes DEL and the C1 controls, which can only be inside strings.
fn escape_json(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        if matches!(character, '\u{7f}'..='\u{9f}') {
            let _ = write!(escaped, "\\u{:04x}", u32::from(character));
        } else {
            escaped.push(character);
        }
    }
    escaped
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
    fn json_cannot_control_the_terminal_and_keeps_its_meaning() {
        let text = "{\"a\":\"\u{7f}\u{9b}31m é\"}";
        let escaped = escape_json(text);
        assert_eq!(escaped, r#"{"a":"\u007f\u009b31m é"}"#);
        let [before, after] =
            [text, &escaped].map(|text| serde_json::from_str::<serde_json::Value>(text).unwrap());
        assert_eq!(before, after);
    }

    #[test]
    fn text_cannot_control_the_terminal() {
        assert_eq!(printable("a\n\tb é"), "a\n\tb é");
        assert_eq!(printable("\u{1b}[31m\r\u{9b}x"), "\\u{1b}[31m\\r\\u{9b}x");
    }
}
