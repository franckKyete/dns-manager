//! The proof page: the Caddy file names its own version, and one request to it tells whether Caddy
//! serves that file (ADR-0011 section 7).

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use http_body_util::{BodyExt, Empty, Limited};
use hyper::body::Bytes;
use hyper::header::{CONNECTION, HOST};
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;
use tokio::time::{Instant, sleep, timeout, timeout_at};

use super::render::PROOF_HOST;
use crate::error::{DaemonError, ErrorCode, Result};

/// A running Caddy on this machine answers within milliseconds. A Caddy that does not listen where
/// expected never does, and the caller of `register` waits meanwhile.
const TIME_LIMIT: Duration = Duration::from_secs(3);
const ATTEMPT_TIMEOUT: Duration = Duration::from_millis(500);
const RETRY_INTERVAL: Duration = Duration::from_millis(50);
/// More than a version, which is 64 characters.
const MAX_BODY: usize = 1024;

const HINT: &str = "see that the global options in /etc/caddy/Caddyfile neither change `http_port` \
                    nor set a `default_bind` without 127.0.0.1, and that nothing else listens on \
                    port 80";

/// Asks a web server which version of the Caddy file it serves.
#[derive(Debug, Clone)]
pub struct Proof {
    server: SocketAddr,
    timeout: Duration,
}

impl Proof {
    /// Asks the Caddy of this machine. `timeout` is `lifecycle.apply_timeout`; a few seconds are
    /// enough, so a longer one is not waited for.
    pub fn new(timeout: Duration) -> Self {
        Self::with_server((Ipv4Addr::LOCALHOST, 80).into(), timeout)
    }

    pub fn with_server(server: SocketAddr, timeout: Duration) -> Self {
        Self {
            server,
            timeout: timeout.min(TIME_LIMIT),
        }
    }

    /// Succeeds if the proof page answers `version`. Asks again until then, within the time limit:
    /// an old server may still answer for a moment after a reload.
    ///
    /// The error is `timeout` if nothing answered in time, and `apply-failed` otherwise.
    pub async fn check(&self, version: &str) -> Result<()> {
        let deadline = Instant::now() + self.timeout;
        loop {
            let attempt = timeout(ATTEMPT_TIMEOUT, self.ask());
            let error = match timeout_at(deadline, attempt).await {
                Ok(Ok(Ok((StatusCode::OK, body)))) if body == version.as_bytes() => return Ok(()),
                Ok(Ok(Ok((status, _)))) => self.wrong(status),
                Ok(Ok(Err(reason))) => self.unreachable(ErrorCode::ApplyFailed, &reason),
                Ok(Err(_)) | Err(_) => self.unreachable(ErrorCode::Timeout, "no answer in time"),
            };
            if Instant::now() + RETRY_INTERVAL >= deadline {
                return Err(error);
            }
            sleep(RETRY_INTERVAL).await;
        }
    }

    async fn ask(&self) -> std::result::Result<(StatusCode, Bytes), String> {
        let stream = TcpStream::connect(self.server)
            .await
            .map_err(|error| error.to_string())?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|error| error.to_string())?;
        let request = Request::get("/")
            .header(HOST, PROOF_HOST)
            .header(CONNECTION, "close")
            .body(Empty::<Bytes>::new())
            .map_err(|error| error.to_string())?;
        let exchange = async {
            let response = sender
                .send_request(request)
                .await
                .map_err(|error| error.to_string())?;
            let status = response.status();
            let body = Limited::new(response.into_body(), MAX_BODY)
                .collect()
                .await
                .map_err(|error| error.to_string())?;
            Ok((status, body.to_bytes()))
        };
        let mut exchange = std::pin::pin!(exchange);
        // The connection has to be driven for the exchange to get anywhere.
        tokio::select! {
            result = &mut exchange => result,
            _ = connection => exchange.await,
        }
    }

    fn unreachable(&self, code: ErrorCode, reason: &str) -> DaemonError {
        let server = self.server;
        DaemonError::new(
            code,
            format!(
                "the proof page on {server} cannot be reached ({reason}); a changed `http_port` \
                 or `default_bind` in /etc/caddy/Caddyfile is a possible cause"
            ),
        )
        .with_hint(HINT)
    }

    /// The body is not repeated: it may be that of anything listening there.
    fn wrong(&self, status: StatusCode) -> DaemonError {
        let server = self.server;
        DaemonError::new(
            ErrorCode::ApplyFailed,
            format!(
                "the proof page on {server} does not show the applied Caddy file (status \
                 {status}): Caddy does not serve it, or `http_port` or `default_bind` lead the \
                 request elsewhere"
            ),
        )
        .with_hint(HINT)
    }
}
