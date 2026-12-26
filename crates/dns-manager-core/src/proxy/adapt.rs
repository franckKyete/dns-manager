//! `caddy adapt`, the check of a Caddy configuration (ADR-0007), and the import line that brings
//! the Caddy file into the user's Caddyfile.
//!
//! The Caddyfile may hold secrets, and so may everything `caddy` prints about it. Its standard
//! error is thrown away, and its output is only ever parsed: neither reaches a log or an error.

use std::ffi::OsStr;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use async_trait::async_trait;
use tokio::process::Command;
use tokio::time;

use crate::error::{DaemonError, ErrorCode};

/// The line that makes Caddy read the Caddy file, as bootstrap writes it.
pub const IMPORT_LINE: &str = "import /etc/caddy/dns-manager/*.caddy # managed by dns-manager";

/// Where the user's Caddyfile is on a real host.
pub const CADDYFILE: &str = "/etc/caddy/Caddyfile";

/// The Managed Directory on a real host, as the Caddyfile names it.
const MANAGED_DIR: &str = "/etc/caddy/dns-manager";

/// Turns a Caddyfile into the JSON Caddy would run.
#[async_trait]
pub trait Adapt: Send + Sync {
    async fn adapt(&self, caddyfile: &Path) -> std::result::Result<Vec<u8>, AdaptError>;
}

/// Why there is no JSON.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AdaptError {
    /// `caddy` read the file and does not accept it.
    #[error("`caddy adapt` rejects it ({0})")]
    Rejected(String),
    /// The check did not happen, which says nothing about the file.
    #[error("{0}")]
    Failed(DaemonError),
}

/// The `caddy adapt` of the installed Caddy.
#[derive(Debug, Clone)]
pub struct CaddyAdapt {
    program: PathBuf,
    timeout: Duration,
}

impl CaddyAdapt {
    /// Uses the `caddy` found through `PATH`. `timeout` is `lifecycle.apply_timeout`.
    pub fn new(timeout: Duration) -> Self {
        Self::with_program("caddy", timeout)
    }

    pub fn with_program(program: impl Into<PathBuf>, timeout: Duration) -> Self {
        Self {
            program: program.into(),
            timeout,
        }
    }

    fn spawn_error(&self, error: &io::Error) -> DaemonError {
        let result = DaemonError::new(
            ErrorCode::ApplyFailed,
            format!("cannot run `{}`: {error}", self.program.display()),
        );
        if error.kind() == io::ErrorKind::NotFound {
            result.with_hint("install the `caddy` package")
        } else {
            result
        }
    }
}

#[async_trait]
impl Adapt for CaddyAdapt {
    async fn adapt(&self, caddyfile: &Path) -> std::result::Result<Vec<u8>, AdaptError> {
        let output = Command::new(&self.program)
            .args(["adapt", "--adapter", "caddyfile", "--config"])
            .arg(caddyfile)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .output();
        let output = time::timeout(self.timeout, output)
            .await
            .map_err(|_| {
                AdaptError::Failed(DaemonError::new(
                    ErrorCode::Timeout,
                    format!("`caddy adapt` did not finish within {:?}", self.timeout),
                ))
            })?
            .map_err(|error| AdaptError::Failed(self.spawn_error(&error)))?;
        if output.status.success() {
            Ok(output.stdout)
        } else if output.status.code().is_some() {
            Err(AdaptError::Rejected(output.status.to_string()))
        } else {
            // Killed, for example when memory ran out: it did not judge the file.
            Err(AdaptError::Failed(DaemonError::new(
                ErrorCode::ApplyFailed,
                format!("`caddy adapt` was killed ({})", output.status),
            )))
        }
    }
}

/// Whether the Caddyfile `contents` imports the Caddy file.
pub fn imports_caddy_file(contents: &[u8]) -> bool {
    lines(contents).any(|line| import_argument(line).is_some_and(is_managed_dir))
}

/// The Caddyfile with every import of the Managed Directory replaced by an import of `candidate`,
/// or taken out if there is none.
pub(super) fn with_import_of(contents: &[u8], candidate: Option<&Path>) -> Vec<u8> {
    let mut result = Vec::with_capacity(contents.len());
    for line in lines(contents) {
        if !import_argument(line).is_some_and(is_managed_dir) {
            result.extend_from_slice(line);
        } else if let Some(candidate) = candidate {
            result.extend_from_slice(b"import ");
            result.extend_from_slice(candidate.as_os_str().as_bytes());
            result.push(b'\n');
        } else {
            // Keeps the line numbers of everything else.
            result.push(b'\n');
        }
    }
    result
}

/// Whether the Caddyfile imports files by a path relative to its own directory, which a copy of it
/// elsewhere does not find. A glob that matches nothing only warns, so `caddy adapt` would not tell.
pub(super) fn has_relative_import(contents: &[u8]) -> bool {
    lines(contents).filter_map(import_argument).any(|argument| {
        let is_path = argument.contains(&b'/') || argument.contains(&b'*');
        // A placeholder may stand for an absolute path.
        is_path
            && !argument.starts_with(b"/")
            && !argument.starts_with(b"{")
            && !is_managed_dir(argument)
    })
}

fn lines(contents: &[u8]) -> impl Iterator<Item = &[u8]> {
    contents.split_inclusive(|byte| *byte == b'\n')
}

/// What an `import` line names, without quotes.
fn import_argument(line: &[u8]) -> Option<&[u8]> {
    let mut words = line
        .split(u8::is_ascii_whitespace)
        .filter(|word| !word.is_empty());
    if words.next()? != b"import" {
        return None;
    }
    let argument = words.next().filter(|word| !word.starts_with(b"#"))?;
    let quoted = [b"\"", b"`"].into_iter().find_map(|quote| {
        argument
            .strip_prefix(quote)
            .and_then(|rest| rest.strip_suffix(quote))
    });
    Some(quoted.unwrap_or(argument))
}

/// Whether the argument names files directly in the Managed Directory.
fn is_managed_dir(argument: &[u8]) -> bool {
    let caddyfile_dir = Path::new(CADDYFILE).parent().unwrap_or(Path::new("/"));
    let path = caddyfile_dir.join(OsStr::from_bytes(argument));
    path.parent() == Some(Path::new(MANAGED_DIR))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_import_of_the_caddy_file_is_found_and_replaced() {
        assert!(imports_caddy_file(IMPORT_LINE.as_bytes()));
        for line in [
            "  import \"/etc/caddy/dns-manager/*.caddy\"\n",
            "import dns-manager/*.caddy\r\n",
            "import ./dns-manager/*\n",
            "import `/etc/caddy/dns-manager/*.caddy`\n",
        ] {
            assert!(imports_caddy_file(line.as_bytes()), "{line:?}");
        }
        for line in [
            "# import /etc/caddy/dns-manager/*.caddy\n",
            "import /etc/caddy/conf.d/*\n",
            "import # nothing\n",
            "import common\n",
        ] {
            assert!(!imports_caddy_file(line.as_bytes()), "{line:?}");
        }

        let caddyfile = format!("a.test {{\n}}\n{IMPORT_LINE}\nb.test {{\n}}");
        let replaced = with_import_of(caddyfile.as_bytes(), Some(Path::new("/x/candidate")));
        assert_eq!(replaced, b"a.test {\n}\nimport /x/candidate\nb.test {\n}");
        let removed = with_import_of(caddyfile.as_bytes(), None);
        assert_eq!(removed, b"a.test {\n}\n\nb.test {\n}");
    }

    #[test]
    fn only_relative_paths_are_relative_imports() {
        for (line, relative) in [
            ("import sites/*.caddy", true),
            ("import *.conf", true),
            ("import ../other/site", true),
            ("import /etc/caddy/conf.d/*", false),
            ("import {$SITES}/*", false),
            ("import dns-manager/*.caddy", false),
            ("import snippet", false),
        ] {
            assert_eq!(has_relative_import(line.as_bytes()), relative, "{line}");
        }
    }
}
