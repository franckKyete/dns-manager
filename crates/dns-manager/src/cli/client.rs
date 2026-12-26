//! Client of the daemon's control socket.

use std::io::ErrorKind;
use std::time::Duration;

use dns_manager_core::accounts;
use dns_manager_core::config;
use dns_manager_core::error::{DaemonError, ErrorCode, Result};
use dns_manager_core::paths::Paths;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::{Method, Request, header};
use hyper_util::rt::TokioIo;
use rustix::process::{getegid, geteuid, getgroups};
use serde::de::{DeserializeOwned, IgnoredAny};
use tokio::net::UnixStream;
use tokio::time::timeout;

use crate::api;

const READ_TIMEOUT: Duration = Duration::from_secs(10);
/// A change is on disk before the daemon answers.
const CHANGE_TIMEOUT: Duration = Duration::from_secs(30);
/// Far more than any answer needs. Commands run as root, the daemon does not.
const MAX_ANSWER: usize = 8 * 1024 * 1024;

/// What a daemon answers to a request it does not have, as one that was not restarted after an
/// update does.
const UNKNOWN_PATH: &str = "no such path";
const OUTDATED_HINT: &str = "the running daemon is older than this command: restart it with \
                             `sudo systemctl restart dns-manager`";

fn is_unknown_path(error: &DaemonError) -> bool {
    error.code == ErrorCode::NotFound && error.message == UNKNOWN_PATH
}

/// An answer of the daemon, which may be a refusal.
#[derive(Debug)]
pub struct Reply {
    /// The envelope exactly as received, with whatever a newer daemon put into it.
    pub body: String,
}

impl Reply {
    pub fn data<T: DeserializeOwned>(&self) -> Result<T> {
        api::parse(&self.body).unwrap_or_else(|error| Err(incompatible(&error.to_string())))
    }
}

/// Asks the daemon for something. Fails if there is no answer.
pub fn get(paths: &Paths, path: &str) -> Result<Reply> {
    run(paths, Method::GET, path, None, READ_TIMEOUT)
}

/// Like [`get`], for an answer that can take the daemon up to `work` to find.
pub fn get_after(paths: &Paths, path: &str, work: Duration) -> Result<Reply> {
    run(paths, Method::GET, path, None, work + READ_TIMEOUT)
}

/// Asks the daemon to do something. Fails if there is no answer.
pub fn post(paths: &Paths, path: &str) -> Result<Reply> {
    run(paths, Method::POST, path, None, CHANGE_TIMEOUT)
}

/// Like [`post`], with `body`, which is JSON.
pub fn post_json(paths: &Paths, path: &str, body: String) -> Result<Reply> {
    run(paths, Method::POST, path, Some(body), CHANGE_TIMEOUT)
}

/// Puts `body`, which is JSON. The daemon can take up to `wait` to see the change applied.
pub fn put(paths: &Paths, path: &str, body: String, wait: Duration) -> Result<Reply> {
    run(paths, Method::PUT, path, Some(body), change_limit(wait))
}

/// Like [`put`], to remove something.
pub fn delete(paths: &Paths, path: &str, wait: Duration) -> Result<Reply> {
    run(paths, Method::DELETE, path, None, change_limit(wait))
}

/// Longer than the wait, so that it is the daemon that says when that was too long.
fn change_limit(wait: Duration) -> Duration {
    wait + CHANGE_TIMEOUT
}

fn run(
    paths: &Paths,
    method: Method,
    path: &str,
    body: Option<String>,
    limit: Duration,
) -> Result<Reply> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| DaemonError::io("cannot start the async runtime", &error))?;
    let answer = async { timeout(limit, exchange(paths, method, path, body)).await };
    runtime.block_on(answer).unwrap_or_else(|_| {
        Err(DaemonError::new(
            ErrorCode::Timeout,
            format!("the daemon did not answer within {} s", limit.as_secs()),
        )
        .with_hint("see `journalctl -u dns-manager`"))
    })
}

async fn exchange(
    paths: &Paths,
    method: Method,
    path: &str,
    body: Option<String>,
) -> Result<Reply> {
    let stream = UnixStream::connect(&paths.control_socket).await;
    let stream = match stream {
        Ok(stream) => stream,
        Err(error) => return Err(connect_error(paths, &error).await),
    };
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|error| interrupted(&error))?;
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, "localhost")
        .body(Full::<Bytes>::from(body.unwrap_or_default()))
        .map_err(|error| DaemonError::new(ErrorCode::Internal, error.to_string()))?;
    let response = async {
        let response = sender
            .send_request(request)
            .await
            .map_err(|error| interrupted(&error))?;
        let status = response.status();
        let body = Limited::new(response.into_body(), MAX_ANSWER)
            .collect()
            .await
            .map_err(|error| interrupted(&error))?;
        let body = String::from_utf8_lossy(&body.to_bytes()).into_owned();
        match api::parse::<IgnoredAny>(&body) {
            Ok(Err(error)) if is_unknown_path(&error) => Err(error.with_hint(OUTDATED_HINT)),
            Ok(_) => Ok(Reply { body }),
            Err(_) => Err(incompatible(&format!("HTTP status {status}"))),
        }
    };
    let connection = async {
        // Its errors also reach the request.
        let _ = connection.await;
        std::future::pending::<()>().await;
    };
    tokio::select! {
        reply = response => reply,
        () = connection => Err(interrupted(&"the connection ended")),
    }
}

async fn connect_error(paths: &Paths, error: &std::io::Error) -> DaemonError {
    let socket = paths.control_socket.display();
    match error.kind() {
        ErrorKind::NotFound | ErrorKind::ConnectionRefused => DaemonError::new(
            ErrorCode::DaemonUnreachable,
            format!("the daemon is not running: nothing listens on {socket}"),
        )
        .with_hint(
            "start it with `sudo systemctl start dns-manager`, or see why it stopped with \
             `journalctl -u dns-manager`",
        ),
        ErrorKind::PermissionDenied => {
            // The daemon reads the same file, but may have started with an older one.
            let group = config::load(&paths.config_file)
                .unwrap_or_default()
                .access
                .socket_group;
            DaemonError::new(
                ErrorCode::Forbidden,
                format!("you may not use the control socket {socket}"),
            )
            .with_hint(Membership::of_caller(&group).await.hint(&group))
        }
        _ => DaemonError::new(
            ErrorCode::DaemonUnreachable,
            format!("cannot connect to {socket}: {error}"),
        ),
    }
}

/// How this process relates to the socket group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Membership {
    None,
    /// The user joined after this session began.
    NotInSession,
    Full,
}

impl Membership {
    async fn of_caller(group: &str) -> Self {
        let (uid, gid) = (geteuid().as_raw(), getegid().as_raw());
        // Whoever cannot be looked up is told how to join.
        if !matches!(accounts::is_member(uid, gid, group).await, Ok(true)) {
            return Self::None;
        }
        let Ok(Some(wanted)) = accounts::group_id(group).await else {
            return Self::None;
        };
        let groups = getgroups().unwrap_or_default();
        if gid == wanted || groups.iter().any(|group| group.as_raw() == wanted) {
            Self::Full
        } else {
            Self::NotInSession
        }
    }

    fn hint(self, group: &str) -> String {
        match self {
            Self::None => format!(
                "run it with sudo, or join the group with `sudo usermod -aG {group} $USER` and \
                 log in again"
            ),
            Self::NotInSession => format!(
                "you joined the group `{group}` after this session began: log in again, or run it \
                 with sudo"
            ),
            Self::Full => format!(
                "you are in the group `{group}`, but the socket does not belong to it: \
                 `sudo dns-manager doctor` says why"
            ),
        }
    }
}

fn interrupted(error: &dyn std::fmt::Display) -> DaemonError {
    DaemonError::new(
        ErrorCode::DaemonUnreachable,
        format!("the daemon ended the connection without an answer: {error}"),
    )
    .with_hint("it may be restarting, or you have too many connections open: try again")
}

fn incompatible(problem: &str) -> DaemonError {
    DaemonError::new(
        ErrorCode::Internal,
        format!("the daemon gave an answer that this command does not understand: {problem}"),
    )
    .with_hint(
        "the daemon may be of another version: compare with `dns-manager version`, and restart it \
         after an update",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_change_is_given_longer_than_the_longest_wait() {
        assert!(change_limit(api::MAX_WAIT) > api::MAX_WAIT);
        assert!(change_limit(Duration::ZERO) >= CHANGE_TIMEOUT);
    }

    #[tokio::test]
    async fn only_who_is_not_in_the_group_is_told_to_join_it() {
        let own = tokio::process::Command::new("id").arg("-gn").output();
        let own = String::from_utf8(own.await.unwrap().stdout).unwrap();
        assert_eq!(Membership::of_caller(own.trim()).await, Membership::Full);
        let missing = Membership::of_caller("no-such-group").await;
        assert_eq!(missing, Membership::None);
        assert!(missing.hint("g").contains("usermod -aG g"));
        for member in [Membership::Full, Membership::NotInSession] {
            assert!(!member.hint("g").contains("usermod"));
        }
    }
}
