//! Client of the daemon's control socket.

use std::io::ErrorKind;
use std::time::Duration;

use dns_manager_core::config;
use dns_manager_core::error::{DaemonError, ErrorCode, Result};
use dns_manager_core::paths::Paths;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::body::Bytes;
use hyper::{Method, Request, header};
use hyper_util::rt::TokioIo;
use serde::de::{DeserializeOwned, IgnoredAny};
use tokio::net::UnixStream;
use tokio::time::timeout;

use crate::api;

const READ_TIMEOUT: Duration = Duration::from_secs(10);
/// A change is on disk before the daemon answers.
const CHANGE_TIMEOUT: Duration = Duration::from_secs(30);
/// Far more than any answer needs. Commands run as root, the daemon does not.
const MAX_ANSWER: usize = 8 * 1024 * 1024;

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
    run(paths, Method::GET, path, READ_TIMEOUT)
}

/// Like [`get`], for an answer that can take the daemon up to `work` to find.
pub fn get_after(paths: &Paths, path: &str, work: Duration) -> Result<Reply> {
    run(paths, Method::GET, path, work + READ_TIMEOUT)
}

/// Asks the daemon to do something. Fails if there is no answer.
pub fn post(paths: &Paths, path: &str) -> Result<Reply> {
    run(paths, Method::POST, path, CHANGE_TIMEOUT)
}

fn run(paths: &Paths, method: Method, path: &str, limit: Duration) -> Result<Reply> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| DaemonError::io("cannot start the async runtime", &error))?;
    let answer = async { timeout(limit, exchange(paths, method, path)).await };
    runtime.block_on(answer).unwrap_or_else(|_| {
        Err(DaemonError::new(
            ErrorCode::Timeout,
            format!("the daemon did not answer within {} s", limit.as_secs()),
        )
        .with_hint("see `journalctl -u dns-manager`"))
    })
}

async fn exchange(paths: &Paths, method: Method, path: &str) -> Result<Reply> {
    let stream = UnixStream::connect(&paths.control_socket)
        .await
        .map_err(|error| connect_error(paths, &error))?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|error| interrupted(&error))?;
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, "localhost")
        .body(Empty::<Bytes>::new())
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
        api::parse::<IgnoredAny>(&body)
            .map_err(|_| incompatible(&format!("HTTP status {status}")))
            .map(|_| Reply { body })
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

fn connect_error(paths: &Paths, error: &std::io::Error) -> DaemonError {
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
            .with_hint(format!(
                "run it with sudo, or join the group with `sudo usermod -aG {group} $USER` and \
                 log in again"
            ))
        }
        _ => DaemonError::new(
            ErrorCode::DaemonUnreachable,
            format!("cannot connect to {socket}: {error}"),
        ),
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
