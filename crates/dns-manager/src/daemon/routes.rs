//! The requests about Routes: `/v1/routes` (plan §7).
//!
//! A change goes to the Reconciler, which saves it, and the request then waits on the read model
//! until the proxy has seen it (ADR-0011).

use std::sync::Arc;
use std::time::Duration;

use axum::Extension;
use axum::Router;
use axum::body::Bytes;
use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::response::Response;
use axum::routing::get;
use dns_manager_core::diagnostics::status::StatusSnapshot;
use dns_manager_core::domain::hostname::Hostname;
use dns_manager_core::domain::route::Route;
use dns_manager_core::domain::upstream::{Scheme, Upstream};
use dns_manager_core::domain::zone::{TlsMode, zone_of};
use dns_manager_core::error::{DaemonError, ErrorCode, Result};
use dns_manager_core::reconcile::{Mutated, RouteState, RouteStatus, Routes};
use dns_manager_core::registry::{Caller, DEFAULT_LABEL, Registration, Request};
use serde_json::{Map, Value};
use tokio::net::unix::UCred;

use super::access::Role;
use super::control::{Api, invalid, respond};
use super::waiting;
use crate::api::{
    self, ListParams, RegisterRequest, RouteList, RouteReport, UnregisterReport, UpstreamRequest,
    WaitParams,
};

/// Fields of a [`RouteReport`] that are not stored. A stored field of a later version must not
/// appear twice.
const DERIVED: [&str; 5] = ["hostname", "zone", "state", "applied", "error"];

/// How much of a refused name or label goes into the log.
const LOGGED_CHARACTERS: usize = 256;

type Hostpath = std::result::Result<Path<String>, PathRejection>;
type Params<T> = std::result::Result<Query<T>, QueryRejection>;

pub fn router() -> Router<Api> {
    let one = format!("{}/{{hostname}}", api::ROUTES);
    Router::new()
        .route(api::ROUTES, get(list))
        .route(&one, get(show).put(register).delete(unregister))
}

async fn register(
    State(api): State<Api>,
    Extension(cred): Extension<UCred>,
    hostname: Hostpath,
    params: Params<WaitParams>,
    body: Bytes,
) -> Response {
    let answer = async {
        let hostname = path(hostname)?;
        let limit = query(params)?.limit()?;
        let registration = registration(hostname, &body)?;
        let label = registration.label.clone();
        let label = label.unwrap_or_else(|| DEFAULT_LABEL.to_owned());
        let request = Request::Register(registration);
        let mutated = change(&api, cred, request, label).await?;
        let (Some(route), Some(hostname)) = (mutated.route, mutated.hostname) else {
            return Err(no_route("a registration left no Route behind"));
        };
        let routes = match limit {
            Some(limit) => {
                let after = mutated.after_run;
                let outcome = wait_until_served(&api, &hostname, &route, after, limit).await;
                log_outcome(cred, &hostname, &outcome);
                // What showed it served, not what a later change made of it.
                outcome?
            }
            None => api.reconciler.routes().borrow().clone(),
        };
        // Gone only if another request removed it just now.
        report(&api, &routes, &hostname).ok_or_else(|| not_registered(&hostname))
    };
    respond(answer.await)
}

async fn unregister(
    State(api): State<Api>,
    Extension(cred): Extension<UCred>,
    hostname: Hostpath,
    params: Params<WaitParams>,
) -> Response {
    let answer = async {
        let hostname = path(hostname)?;
        let limit = query(params)?.limit()?;
        let routes = api.reconciler.routes().borrow().clone();
        let stored = hostname.parse::<Hostname>().ok();
        let stored = stored.and_then(|name| routes.stored.get(&name));
        let label = stored.map_or_else(String::new, |route| route.owner.label.clone());
        let mutated = change(&api, cred, Request::Unregister(hostname), label).await?;
        let Some(hostname) = mutated.hostname.clone() else {
            return Err(no_route("an unregistration named no Route"));
        };
        let applied = match limit {
            Some(limit) => {
                let outcome = wait_until_gone(&api, &mutated, &hostname, limit).await;
                log_outcome(cred, &hostname, &outcome);
                outcome?;
                true
            }
            // What was just removed is not known to be gone before a run has seen that.
            None => {
                !mutated.changed
                    && !api
                        .reconciler
                        .routes()
                        .borrow()
                        .may_serve
                        .contains(&hostname)
            }
        };
        Ok(UnregisterReport {
            removed: mutated.changed,
            revision: mutated.revision,
            hostname,
            applied,
        })
    };
    respond(answer.await)
}

async fn show(State(api): State<Api>, hostname: Hostpath) -> Response {
    let answer = || {
        let hostname: Hostname = path(hostname)?.parse().map_err(|reason| {
            let message = format!("invalid hostname: {reason}");
            DaemonError::new(ErrorCode::InvalidHostname, message)
        })?;
        let routes = api.reconciler.routes().borrow().clone();
        report(&api, &routes, &hostname).ok_or_else(|| not_registered(&hostname))
    };
    respond(answer())
}

async fn list(State(api): State<Api>, params: Params<ListParams>) -> Response {
    let answer = || {
        let params = query(params)?;
        let state = params.state.as_deref().map(route_state).transpose()?;
        let routes = api.reconciler.routes().borrow().clone();
        let zone = params.zone.map(|zone| zone.to_ascii_lowercase());
        let listed = routes
            .stored
            .keys()
            .filter_map(|hostname| report(&api, &routes, hostname))
            .filter(|route| {
                let in_zone =
                    |zone: &String| route.zone.as_ref().is_some_and(|z| z.as_str() == zone);
                let owned_by = |owner: &String| {
                    let owned = &route.route.owner;
                    owned.label == *owner || owner.parse() == Ok(owned.uid)
                };
                zone.as_ref().is_none_or(in_zone)
                    && state.is_none_or(|state| route.state == state)
                    && params.owner.as_ref().is_none_or(owned_by)
            })
            .collect();
        Ok(RouteList { routes: listed })
    };
    respond(answer())
}

fn route_state(name: &str) -> Result<RouteState> {
    // `healthy` and `unhealthy` come with the health probes, and no Route has them yet.
    match name {
        "pending" => Ok(RouteState::Pending),
        "failed" => Ok(RouteState::Failed),
        "healthy" | "unhealthy" => Ok(RouteState::Unknown),
        _ => Err(invalid(
            "a state is `pending`, `healthy`, `unhealthy`, or `failed`",
        )),
    }
}

/// Saves what the caller asks for, and logs it. Ends even if the caller goes away, so that no
/// change goes unlogged.
pub(super) async fn change(
    api: &Api,
    cred: UCred,
    request: Request,
    label: String,
) -> Result<Mutated> {
    let admin = api.access.require(Role::Admin, cred).await.is_ok();
    let caller = Caller {
        uid: cred.uid(),
        admin,
    };
    let reconciler = api.reconciler.clone();
    let saved = tokio::spawn(async move {
        let (action, hostname) = match &request {
            Request::Register(registration) => ("register", registration.hostname.clone()),
            Request::Unregister(hostname) => ("unregister", hostname.clone()),
            // Those about Zones are saved in `zones`.
            Request::AddZone { name, .. } | Request::RemoveZone(name) => ("zone", name.clone()),
            Request::AllocatePort { hostname, .. } => {
                ("port allocate", hostname.clone().unwrap_or_default())
            }
            Request::ReleasePort(_) => ("port release", String::new()),
        };
        let asked = match &request {
            Request::ReleasePort(port) => Some(*port),
            _ => None,
        };
        let result = reconciler.mutate(caller, request).await;
        let (uid, pid) = (cred.uid(), cred.pid());
        // The name and the label are the caller's text, so they are quoted and escaped.
        match &result {
            Ok(mutated) => {
                let outcome = if mutated.changed {
                    "saved"
                } else {
                    "unchanged"
                };
                let (revision, port) = (mutated.revision, mutated.port);
                tracing::info!(
                    uid, pid, ?label, route = ?hostname, port, result = outcome, revision,
                    "{action}"
                );
            }
            Err(error) => {
                // Refused text has no limit of its own.
                let label: String = label.chars().take(LOGGED_CHARACTERS).collect();
                let hostname: String = hostname.chars().take(LOGGED_CHARACTERS).collect();
                tracing::info!(
                    uid, pid, ?label, route = ?hostname, port = asked, result = %error.code,
                    "{action} refused"
                );
            }
        }
        result
    });
    saved.await.unwrap_or_else(|_| {
        let message = "the change was interrupted";
        Err(DaemonError::new(ErrorCode::Internal, message))
    })
}

fn log_outcome<T>(cred: UCred, hostname: &Hostname, outcome: &Result<T>) {
    if let Err(error) = outcome {
        let uid = cred.uid();
        tracing::warn!(uid, route = %hostname, %error, "a saved change is not applied");
    }
}

/// Waits until the proxy serves the version `route`, or a later one of the same registration.
async fn wait_until_served(
    api: &Api,
    hostname: &Hostname,
    route: &Route,
    after_run: Option<u64>,
    limit: Duration,
) -> Result<Arc<Routes>> {
    let mut model = api.reconciler.routes();
    let served = waiting::until(&mut model, limit, |routes: &Arc<Routes>| {
        // What failed before the request says nothing about what the request asked for again.
        let last_run = routes.last_run.as_ref().map(|run| run.number);
        if after_run.is_some_and(|after| last_run.is_none_or(|number| number <= after)) {
            return None;
        }
        let served = served(routes, hostname, route)?;
        Some(served.map(|()| routes.clone()))
    });
    served.await.and_then(|result| result).map_err(|error| {
        let what = format!("`{hostname}` is stored, but Caddy does not serve it yet");
        let advice = format!(
            "the daemon keeps trying: see `dns-manager get {hostname}`, or remove the Route with \
             `dns-manager unregister {hostname}`"
        );
        let error = advised(error, &advice);
        waiting::saved_but(&what, route.revision, error)
    })
}

/// `None` while it is not known yet.
fn served(routes: &Routes, hostname: &Hostname, route: &Route) -> Option<Result<()>> {
    let failed = |message: &str| Some(Err(DaemonError::new(ErrorCode::ApplyFailed, message)));
    let (Some(stored), Some(status)) = (routes.stored.get(hostname), routes.routes.get(hostname))
    else {
        return failed("another request removed it meanwhile");
    };
    if stored.id != route.id {
        return failed("another request registered the name anew meanwhile");
    }
    if status.revision < route.revision {
        return None;
    }
    match status {
        RouteStatus { applied: true, .. } => Some(Ok(())),
        RouteStatus { error, .. } => error.clone().map(|error| {
            // Whatever left it out, to the caller applying it failed (ADR-0011).
            Err(DaemonError {
                code: ErrorCode::ApplyFailed,
                ..error
            })
        }),
    }
}

/// Waits until the proxy no longer serves the name of an `unregister`.
async fn wait_until_gone(
    api: &Api,
    mutated: &Mutated,
    hostname: &Hostname,
    limit: Duration,
) -> Result<()> {
    // A request that changed nothing has no run of its own to wait for: the revision is global,
    // and the proxy may never reach it.
    let revision = if mutated.changed {
        mutated.revision
    } else {
        // Nothing to take away, so it succeeds whatever state the proxy is in.
        if !api
            .reconciler
            .routes()
            .borrow()
            .may_serve
            .contains(hostname)
        {
            return Ok(());
        }
        let status: Arc<StatusSnapshot> = api.reconciler.status().borrow().clone();
        let input = status.subsystems.proxy.input_revision;
        input.unwrap_or(mutated.revision)
    };
    let mut model = api.reconciler.routes();
    let gone = waiting::until(&mut model, limit, |routes: &Arc<Routes>| {
        gone(routes, hostname, revision)
    });
    gone.await.and_then(|result| result).map_err(|error| {
        let what = format!("`{hostname}` is unregistered, but Caddy may serve it a little longer");
        let error = advised(error, "the daemon keeps trying: see `dns-manager status`");
        waiting::saved_but(&what, mutated.revision, error)
    })
}

/// `None` until a run for `revision` has finished.
fn gone(routes: &Routes, hostname: &Hostname, revision: u64) -> Option<Result<()>> {
    let run = routes.last_run.as_ref()?;
    if run.revision < revision {
        return None;
    }
    match &run.error {
        Some(error) if !run.stopped => Some(Err(DaemonError {
            code: ErrorCode::ApplyFailed,
            ..error.clone()
        })),
        // A run that had nothing to do, on a host that is not set up, took nothing away.
        None if routes.may_serve.contains(hostname) && !routes.stored.contains_key(hostname) => {
            let message = "Caddy is not set up for dns-manager, and was not reloaded";
            Some(Err(DaemonError::new(ErrorCode::ApplyFailed, message)))
        }
        // A Caddy that does not run serves nothing.
        _ => Some(Ok(())),
    }
}

fn advised(mut error: DaemonError, advice: &str) -> DaemonError {
    error.hint.get_or_insert_with(|| advice.to_owned());
    error
}

fn registration(hostname: String, body: &[u8]) -> Result<Registration> {
    let request: RegisterRequest = serde_json::from_slice(body)
        .map_err(|error| invalid(format!("the body is not a registration: {error}")))?;
    let upstream = match (request.upstream, request.allocate_port) {
        (Some(upstream), false) => upstream,
        // The registry puts the port it reserves into this one.
        (None, true) => UpstreamRequest {
            scheme: Scheme::Http,
            host: "localhost".into(),
            port: 0,
        },
        (None, false) => return Err(invalid("`upstream` is missing")),
        (Some(_), true) => {
            return Err(invalid("give `upstream` or `allocate_port`, not both"));
        }
    };
    let upstream = Upstream {
        scheme: upstream.scheme,
        host: upstream.host,
        port: upstream.port,
        extra: Map::new(),
    };
    let asks_for_bindings = match request.bindings {
        None | Some(Value::Null) => false,
        Some(Value::Array(bindings)) => !bindings.is_empty(),
        Some(_) => true,
    };
    Ok(Registration {
        label: request.label,
        allocate_port: request.allocate_port,
        wildcard: request.wildcard,
        insecure_upstream_tls: request.insecure_upstream_tls,
        host_header: request.host_header,
        allow_remote_upstream: request.allow_remote_upstream,
        override_owner: request.override_owner,
        bindings: asks_for_bindings,
        pinned: request.pinned == Some(true),
        ..Registration::new(hostname, upstream)
    })
}

/// The stored Route with what follows from it. `None` if the name is not registered.
fn report(api: &Api, routes: &Routes, hostname: &Hostname) -> Option<RouteReport> {
    let mut route = routes.stored.get(hostname)?.clone();
    route
        .extra
        .retain(|key, _| !DERIVED.contains(&key.as_str()));
    let status = routes.routes.get(hostname)?;
    let zones = api.status.borrow();
    // Only the names matter for which Zone a name is in.
    let zones = zones.zones.iter();
    let zones = zones.map(|zone| (zone.name.clone(), TlsMode::default()));
    let zones = zones.collect();
    Some(RouteReport {
        zone: zone_of(hostname, &zones).map(|(zone, _)| zone.clone()),
        hostname: hostname.clone(),
        route,
        state: status.state,
        applied: status.applied,
        error: status.error.clone(),
    })
}

fn no_route(message: &str) -> DaemonError {
    DaemonError::new(ErrorCode::Internal, message)
}

fn not_registered(hostname: &Hostname) -> DaemonError {
    let message = format!("`{hostname}` is not registered");
    DaemonError::new(ErrorCode::NotFound, message).with_hint("see `dns-manager list`")
}

fn path(path: Hostpath) -> Result<String> {
    path.map(|Path(path)| path)
        .map_err(|error| invalid(format!("cannot read the path: {error}")))
}

fn query<T>(query: Params<T>) -> Result<T> {
    query
        .map(|Query(query)| query)
        .map_err(|error| invalid(format!("cannot read the query: {error}")))
}

#[cfg(test)]
mod tests;
