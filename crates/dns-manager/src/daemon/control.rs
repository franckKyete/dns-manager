//! The control server on the local Unix socket.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use axum::Extension;
use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{get, post};
use dns_manager_core::accounts;
use dns_manager_core::diagnostics::status::StatusSnapshot;
use dns_manager_core::error::{DaemonError, ErrorCode, Result};
use dns_manager_core::reconcile::ReconcilerHandle;
use futures::FutureExt;
use http_body_util::{BodyExt, LengthLimitError, Limited};
use hyper::server::conn::http1;
use hyper::service::{Service, service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use serde::Serialize;
use tokio::net::unix::UCred;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::access::{Access, LOOKUP_TIMEOUT, Role};
use super::doctor::SharedDoctor;
use super::ports;
use super::reload::Reloader;
use super::routes;
use super::zones;
use crate::api::{self, VersionReport};

const SOCKET_MODE: u32 = 0o660;
/// Of a request body, and also of the request line with all headers.
const MAX_REQUEST: usize = 64 * 1024;
/// Of all users but root together, and of root on its own.
const MAX_CONNECTIONS: usize = 64;
/// Of one user who is not root.
const MAX_CONNECTIONS_PER_USER: usize = 16;
/// How long a client may take to send the headers, and then the body.
const SEND_TIMEOUT: Duration = Duration::from_secs(10);
/// A connection carries one request, and takes a slot from others for no longer than this.
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a request in progress may hold up the shutdown.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
/// Accepting fails for lack of descriptors or memory, and only time can help.
const ACCEPT_RETRY: Duration = Duration::from_secs(1);

/// The listening socket. Its file goes away with it.
pub struct ControlSocket {
    listener: UnixListener,
    path: PathBuf,
}

impl ControlSocket {
    /// Listens at `path` for the members of `group`.
    ///
    /// Only the holder of the instance lock may call this: a socket that is already there is taken
    /// for a leftover of a crash. The umask must deny everything to group and others.
    pub async fn bind(path: &Path, group: &str) -> Result<Self> {
        let failed = |error: io::Error| {
            DaemonError::io(format_args!("cannot listen on {}", path.display()), &error)
        };
        match std::fs::remove_file(path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(failed(error)),
            _ => {}
        }
        let listener = UnixListener::bind(path).map_err(failed)?;
        let socket = Self {
            listener,
            path: path.to_owned(),
        };
        // DNS works without the group, and root can use the socket anyway. So this is no reason to
        // give up.
        if let Err(problem) = hand_to_group(path, group).await {
            tracing::error!(
                group,
                "only root can use the control socket: {problem}; check `access.socket_group`"
            );
        }
        // Last, so that the socket is never open to a group that it is not meant for.
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(SOCKET_MODE))
            .map_err(failed)?;
        Ok(socket)
    }

    /// Answers requests until `stop`, then lets those in progress end, within a limit.
    pub async fn serve(self, router: Router, stop: CancellationToken) {
        let slots = Slots::default();
        let connections = TaskTracker::new();
        loop {
            let accepted = tokio::select! {
                () = stop.cancelled() => break,
                accepted = self.listener.accept() => accepted,
            };
            match accepted {
                Ok((stream, _)) => {
                    let caller = match stream.peer_cred() {
                        Ok(caller) => caller,
                        Err(error) => {
                            tracing::warn!(%error, "cannot identify a caller");
                            continue;
                        }
                    };
                    let Some(slot) = slots.take(caller.uid()) else {
                        tracing::debug!(uid = caller.uid(), "too many connections");
                        continue;
                    };
                    let connection = serve_connection(stream, caller, router.clone(), stop.clone());
                    connections.spawn(async move {
                        connection.await;
                        drop(slot);
                    });
                }
                Err(error) => {
                    tracing::warn!(%error, "cannot accept a connection");
                    tokio::select! {
                        () = stop.cancelled() => break,
                        () = sleep(ACCEPT_RETRY) => {}
                    }
                }
            }
        }
        drop(self);
        connections.close();
        if timeout(DRAIN_TIMEOUT, connections.wait()).await.is_err() {
            tracing::warn!("stopping although a request has not finished");
        }
    }
}

impl Drop for ControlSocket {
    fn drop(&mut self) {
        // The next start replaces it if this fails.
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Gives the socket and its directory to the group. The daemon owns both, but may only pass them
/// to a group that it belongs to itself.
///
/// Without the directory, which only its group may enter, the group could not reach the socket.
async fn hand_to_group(socket: &Path, group: &str) -> std::result::Result<(), String> {
    let gid = timeout(LOOKUP_TIMEOUT, accounts::group_id(group))
        .await
        .map_err(|_| "looking up the group took too long".to_owned())?
        .map_err(|error| error.to_string())?
        .ok_or("the group does not exist")?;
    for path in socket.parent().into_iter().chain([socket]) {
        let change = || -> io::Result<()> {
            if std::fs::metadata(path)?.gid() != gid {
                chown(path, None, Some(gid))?;
            }
            Ok(())
        };
        change().map_err(|error| {
            format!(
                "cannot give {} to the group: {error}; the daemon's user has to be a member of it",
                path.display()
            )
        })?;
    }
    Ok(())
}

/// The open connections by user. A user, or several, cannot keep root out by holding them.
#[derive(Debug, Clone, Default)]
struct Slots(Arc<Mutex<HashMap<u32, usize>>>);

/// Room for one connection, until it is dropped.
#[derive(Debug)]
struct Slot {
    slots: Slots,
    uid: u32,
}

impl Slots {
    fn take(&self, uid: u32) -> Option<Slot> {
        let mut open = self.open();
        let own = open.get(&uid).copied().unwrap_or_default();
        let has_room = if uid == 0 {
            own < MAX_CONNECTIONS
        } else {
            let others = open.iter().filter(|(uid, _)| **uid != 0);
            own < MAX_CONNECTIONS_PER_USER
                && others.map(|(_, count)| count).sum::<usize>() < MAX_CONNECTIONS
        };
        has_room.then(|| {
            open.insert(uid, own + 1);
            Slot {
                slots: self.clone(),
                uid,
            }
        })
    }

    fn open(&self) -> MutexGuard<'_, HashMap<u32, usize>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut open = self.slots.open();
        if let Entry::Occupied(mut count) = open.entry(self.uid) {
            *count.get_mut() -= 1;
            if *count.get() == 0 {
                count.remove();
            }
        }
    }
}

async fn serve_connection(
    stream: UnixStream,
    caller: UCred,
    router: Router,
    stop: CancellationToken,
) {
    let router = TowerToHyperService::new(router.layer(Extension(caller)));
    let has_request = AtomicBool::new(false);
    let service = service_fn(|request| {
        has_request.store(true, Ordering::Relaxed);
        router.call(request)
    });
    let connection = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(SEND_TIMEOUT)
        .max_buf_size(MAX_REQUEST)
        .keep_alive(false)
        .serve_connection(TokioIo::new(stream), service);
    let mut connection = std::pin::pin!(connection);
    let finished = async {
        tokio::select! {
            result = &mut connection => return result,
            () = stop.cancelled() => {}
        }
        // Nobody waits for an answer to half a request.
        if has_request.load(Ordering::Relaxed) {
            connection.await
        } else {
            Ok(())
        }
    };
    match timeout(CONNECTION_TIMEOUT, finished).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            tracing::debug!(%error, uid = caller.uid(), "a connection failed");
        }
        Err(_) => tracing::debug!(uid = caller.uid(), "a connection took too long"),
    }
}

/// What the request handlers work with.
#[derive(Clone)]
pub struct Api {
    pub access: Access,
    pub status: watch::Receiver<Arc<StatusSnapshot>>,
    pub doctor: SharedDoctor,
    pub reloader: Reloader,
    /// For changes of the Desired State, and to wait until they are applied.
    pub reconciler: ReconcilerHandle,
}

impl Api {
    /// Every route. Each request comes with the [`UCred`] of its caller as an extension.
    pub fn router(self) -> Router {
        let routes = Router::new()
            .route(api::STATUS, get(status))
            .route(api::DOCTOR, get(doctor))
            .route(api::RELOAD, post(reload))
            .route(api::VERSION, get(version))
            .merge(routes::router())
            .merge(zones::router())
            .merge(ports::router());
        guarded(routes, self.access.clone()).with_state(self)
    }
}

async fn status(State(api): State<Api>) -> Response {
    let snapshot = api.status.borrow().clone();
    respond(Ok(&*snapshot))
}

async fn doctor(State(api): State<Api>) -> Response {
    respond(Ok(&*api.doctor.run().await))
}

async fn reload(State(api): State<Api>, Extension(caller): Extension<UCred>) -> Response {
    if let Err(error) = api.access.require(Role::Admin, caller).await {
        return fail(&error);
    }
    tracing::info!(uid = caller.uid(), pid = caller.pid(), "reload requested");
    respond(api.reloader.reload().await)
}

async fn version() -> Response {
    respond(Ok(VersionReport {
        version: env!("CARGO_PKG_VERSION").into(),
        capabilities: api::CAPABILITIES.iter().map(ToString::to_string).collect(),
    }))
}

/// Adds what holds for every request, so that a handler cannot forget it: strangers are refused,
/// the size of the body is limited, and all failures come in an envelope.
fn guarded<S: Clone + Send + Sync + 'static>(routes: Router<S>, access: Access) -> Router<S> {
    routes
        .method_not_allowed_fallback(async || {
            let message = "this path does not support the method";
            refuse(StatusCode::METHOD_NOT_ALLOWED, &invalid(message))
        })
        .fallback(async || fail(&DaemonError::new(ErrorCode::NotFound, "no such path")))
        .layer(middleware::from_fn_with_state(access, guard))
}

async fn guard(
    State(access): State<Access>,
    Extension(caller): Extension<UCred>,
    request: Request,
    next: Next,
) -> Response {
    if let Err(error) = access.require(Role::Standard, caller).await {
        return fail(&error);
    }
    let (parts, body) = request.into_parts();
    let body = match timeout(SEND_TIMEOUT, Limited::new(body, MAX_REQUEST).collect()).await {
        Ok(Ok(body)) => body.to_bytes(),
        Ok(Err(error)) if error.is::<LengthLimitError>() => {
            let message = format!("the request is larger than {MAX_REQUEST} bytes");
            return refuse(StatusCode::PAYLOAD_TOO_LARGE, &invalid(message));
        }
        Ok(Err(error)) => return fail(&invalid(format!("cannot read the request: {error}"))),
        Err(_) => {
            let error = DaemonError::new(ErrorCode::Timeout, "the request came in too slowly");
            return refuse(StatusCode::REQUEST_TIMEOUT, &error);
        }
    };
    let request = Request::from_parts(parts, Body::from(body));
    AssertUnwindSafe(next.run(request))
        .catch_unwind()
        .await
        .unwrap_or_else(|_| {
            let error = DaemonError::new(ErrorCode::Internal, "the daemon failed unexpectedly");
            fail(&error.with_hint("see `journalctl -u dns-manager`"))
        })
}

pub(super) fn invalid(message: impl Into<String>) -> DaemonError {
    DaemonError::new(ErrorCode::InvalidRequest, message)
}

pub(super) fn respond(result: Result<impl Serialize>) -> Response {
    match result.and_then(|data| api::success(&data)) {
        Ok(envelope) => json(StatusCode::OK, envelope),
        Err(error) => fail(&error),
    }
}

fn fail(error: &DaemonError) -> Response {
    refuse(http_status(error.code), error)
}

fn refuse(status: StatusCode, error: &DaemonError) -> Response {
    json(status, api::failure(error))
}

fn json(status: StatusCode, envelope: String) -> Response {
    let mut response = Response::new(Body::from(envelope));
    *response.status_mut() = status;
    let json = HeaderValue::from_static("application/json");
    response.headers_mut().insert(header::CONTENT_TYPE, json);
    response
}

/// Only a transport signal. Clients go by the code.
fn http_status(code: ErrorCode) -> StatusCode {
    match code {
        ErrorCode::InvalidRequest | ErrorCode::InvalidHostname | ErrorCode::Unsupported => {
            StatusCode::BAD_REQUEST
        }
        ErrorCode::Forbidden | ErrorCode::UpstreamForbidden => StatusCode::FORBIDDEN,
        ErrorCode::NotFound | ErrorCode::ZoneNotManaged => StatusCode::NOT_FOUND,
        ErrorCode::AlreadyRunning
        | ErrorCode::NameTaken
        | ErrorCode::NameReserved
        | ErrorCode::SiteConflict
        | ErrorCode::PortConflict
        | ErrorCode::PortUnavailable => StatusCode::CONFLICT,
        ErrorCode::InvalidConfig => StatusCode::UNPROCESSABLE_ENTITY,
        ErrorCode::DaemonUnreachable => StatusCode::SERVICE_UNAVAILABLE,
        ErrorCode::Timeout => StatusCode::GATEWAY_TIMEOUT,
        ErrorCode::Internal | ErrorCode::ApplyFailed | ErrorCode::Unknown => {
            StatusCode::INTERNAL_SERVER_ERROR
        }
    }
}

#[cfg(test)]
mod tests {
    use dns_manager_core::config::Config;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[test]
    fn nobody_can_keep_root_or_one_other_user_out() {
        let slots = Slots::default();
        let take_all = |uid| std::iter::from_fn(|| slots.take(uid)).take(100).collect();
        let mut held: Vec<Vec<Slot>> = (1..=3).map(take_all).collect();
        assert!(held.iter().all(|slots| slots.len() == 16));
        assert!(slots.take(4).is_some());
        held.extend((4..=5).map(take_all));
        assert_eq!(held[3].len(), 16);
        assert!(held[4].is_empty(), "64 in total");
        assert_eq!(take_all(0).len(), 64);

        held.remove(0);
        assert_eq!(take_all(5).len(), 16);
        drop(held);
        assert!(slots.open().is_empty());
    }

    #[tokio::test]
    async fn a_panic_is_answered_like_any_other_failure() {
        let group = std::process::Command::new("id").arg("-gn").output();
        let group = String::from_utf8(group.unwrap().stdout).unwrap();
        let config = watch::Sender::new(Arc::new(Config::default()));
        let access = Access::new(group.trim().to_owned(), config.subscribe());
        let broken = get(async || -> Response { panic!("expected by this test") });
        let router = guarded(Router::new().route("/", broken), access);

        let (mut client, server) = UnixStream::pair().unwrap();
        let stop = CancellationToken::new();
        let caller = server.peer_cred().unwrap();
        let connection = tokio::spawn(serve_connection(server, caller, router, stop));
        client.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 500 "), "{response}");
        let (_, body) = response.split_once("\r\n\r\n").unwrap();
        let error = api::parse::<String>(body).unwrap().unwrap_err();
        assert_eq!(error.code, ErrorCode::Internal);
        connection.await.unwrap();
    }
}
