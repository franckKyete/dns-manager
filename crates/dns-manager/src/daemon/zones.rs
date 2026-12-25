//! The requests about Zones: `/v1/zones` (plan §6.5 and §7).
//!
//! A change goes to the Reconciler, which saves it, and the request then waits on the status until
//! both DNS and the proxy have applied it.

use std::sync::Arc;
use std::time::Duration;

use axum::Extension;
use axum::Router;
use axum::body::Bytes;
use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::response::Response;
use axum::routing::{get, put};
use dns_manager_core::diagnostics::status::StatusSnapshot;
use dns_manager_core::domain::hostname::Hostname;
use dns_manager_core::domain::zone::TlsMode;
use dns_manager_core::error::{DaemonError, ErrorCode, Result};
use dns_manager_core::events::SubsystemId;
use dns_manager_core::reconcile::Mutated;
use dns_manager_core::registry::{Caller, Request};
use tokio::net::unix::UCred;

use super::access::Role;
use super::control::{Api, invalid, respond};
use super::waiting;
use crate::api::{
    self, WaitParams, ZoneEntry, ZoneList, ZoneRemovalReport, ZoneReport, ZoneRequest,
};

/// How much of a refused name goes into the log.
const LOGGED_CHARACTERS: usize = 256;

type Name = std::result::Result<Path<String>, PathRejection>;
type Params = std::result::Result<Query<WaitParams>, QueryRejection>;

pub fn router() -> Router<Api> {
    let one = format!("{}/{{name}}", api::ZONES);
    Router::new()
        .route(api::ZONES, get(list))
        .route(&one, put(add).delete(remove))
}

async fn list(State(api): State<Api>) -> Response {
    let zones = api.reconciler.zones().borrow().clone();
    let zones = zones
        .iter()
        .map(|(name, zone)| ZoneEntry {
            name: name.clone(),
            tls: zone.tls,
            source: zone.source,
        })
        .collect();
    respond(Ok(ZoneList { zones }))
}

async fn add(
    State(api): State<Api>,
    Extension(cred): Extension<UCred>,
    name: Name,
    params: Params,
    body: Bytes,
) -> Response {
    let answer = async {
        let name = path(name)?;
        let limit = query(params)?.limit()?;
        let tls = tls(&body)?;
        let mutated = change(&api, cred, Request::AddZone { name, tls }).await?;
        let name = zone_name(&mutated)?;
        let applied = follow(&api, cred, &name, mutated.revision, limit, "added").await?;
        let zones = api.reconciler.zones().borrow().clone();
        let zone = zones.get(&name).ok_or_else(|| {
            let message = "another request removed the Zone meanwhile";
            DaemonError::new(ErrorCode::NotFound, message)
        })?;
        Ok(ZoneReport {
            zone: ZoneEntry {
                name,
                tls: zone.tls,
                source: zone.source,
            },
            changed: mutated.changed,
            revision: mutated.revision,
            applied,
        })
    };
    respond(answer.await)
}

async fn remove(
    State(api): State<Api>,
    Extension(cred): Extension<UCred>,
    name: Name,
    params: Params,
) -> Response {
    let answer = async {
        let name = path(name)?;
        let limit = query(params)?.limit()?;
        let mutated = change(&api, cred, Request::RemoveZone(name)).await?;
        let name = zone_name(&mutated)?;
        let applied = follow(&api, cred, &name, mutated.revision, limit, "removed").await?;
        Ok(ZoneRemovalReport {
            removed: mutated.changed,
            revision: mutated.revision,
            name,
            applied,
        })
    };
    respond(answer.await)
}

/// Saves what the caller asks for, if that is an administrator, and logs it. Ends even if the
/// caller goes away, so that no change goes unlogged.
async fn change(api: &Api, cred: UCred, request: Request) -> Result<Mutated> {
    let api = api.clone();
    let saved = tokio::spawn(async move {
        let (action, name) = match &request {
            Request::AddZone { name, .. } => ("zone add", name.clone()),
            Request::RemoveZone(name) => ("zone remove", name.clone()),
            _ => ("zone", String::new()),
        };
        let result = match api.access.require(Role::Admin, cred).await {
            Ok(()) => {
                let caller = Caller {
                    uid: cred.uid(),
                    admin: true,
                };
                api.reconciler.mutate(caller, request).await
            }
            Err(error) => Err(error),
        };
        let (uid, pid) = (cred.uid(), cred.pid());
        // The name is the caller's text, so it is quoted and escaped, and cut.
        let name: String = name.chars().take(LOGGED_CHARACTERS).collect();
        match &result {
            Ok(mutated) => {
                let outcome = if mutated.changed {
                    "saved"
                } else {
                    "unchanged"
                };
                let revision = mutated.revision;
                tracing::info!(uid, pid, zone = ?name, result = outcome, revision, "{action}");
            }
            Err(error) => {
                tracing::info!(uid, pid, zone = ?name, result = %error.code, "{action} refused");
            }
        }
        result
    });
    saved.await.unwrap_or_else(|_| {
        let message = "the change was interrupted";
        Err(DaemonError::new(ErrorCode::Internal, message))
    })
}

/// The Zone that the request was about.
fn zone_name(mutated: &Mutated) -> Result<Hostname> {
    mutated
        .hostname
        .clone()
        .ok_or_else(|| DaemonError::new(ErrorCode::Internal, "a change of a Zone named none"))
}

/// Waits up to `limit` for the change to be applied, and tells whether it is. Without a limit it
/// only looks.
async fn follow(
    api: &Api,
    cred: UCred,
    name: &Hostname,
    revision: u64,
    limit: Option<Duration>,
    done: &str,
) -> Result<bool> {
    let mut model = api.reconciler.status();
    let Some(limit) = limit else {
        let status = model.borrow().clone();
        return Ok(matches!(applied(&status, revision), Some(Ok(()))));
    };
    let outcome = waiting::until(&mut model, limit, |status: &Arc<StatusSnapshot>| {
        applied(status, revision)
    });
    outcome
        .await
        .and_then(|result| result)
        .map(|()| true)
        .map_err(|mut error| {
            tracing::warn!(uid = cred.uid(), zone = %name, %error, "a saved change is not applied");
            let what = format!("`{name}` is {done}, but that is not applied yet");
            error
                .hint
                .get_or_insert_with(|| "the daemon keeps trying: see `dns-manager status`".into());
            waiting::saved_but(&what, revision, error)
        })
}

/// Whether DNS and the proxy have applied the change that led to `revision`, or have failed to.
/// `None` while that is not known.
fn applied(status: &StatusSnapshot, revision: u64) -> Option<Result<()>> {
    let subsystems = &status.subsystems;
    let both = [
        (SubsystemId::Dns, &subsystems.dns),
        (SubsystemId::Proxy, &subsystems.proxy),
    ];
    let mut done = true;
    for (id, subsystem) in both {
        // One that the daemon does not run has nothing to apply.
        let Some(input) = subsystem.input_revision else {
            continue;
        };
        // A request that changed nothing waits for what its subsystem has to apply anyway.
        let wanted = input.min(revision);
        if subsystem.failed_revision >= Some(wanted) {
            let error = subsystem.last_error.clone();
            let mut error = error
                .unwrap_or_else(|| DaemonError::new(ErrorCode::ApplyFailed, "the apply failed"));
            error.code = ErrorCode::ApplyFailed;
            error.message = format!("{id}: {}", error.message);
            return Some(Err(error));
        }
        done &= subsystem.applied_revision >= Some(wanted);
    }
    done.then_some(Ok(()))
}

fn tls(body: &[u8]) -> Result<TlsMode> {
    let request: ZoneRequest = serde_json::from_slice(body)
        .map_err(|error| invalid(format!("the body is not a Zone: {error}")))?;
    Ok(request.tls.unwrap_or_default())
}

fn path(path: Name) -> Result<String> {
    path.map(|Path(path)| path)
        .map_err(|error| invalid(format!("cannot read the path: {error}")))
}

fn query(query: Params) -> Result<WaitParams> {
    query
        .map(|Query(query)| query)
        .map_err(|error| invalid(format!("cannot read the query: {error}")))
}
