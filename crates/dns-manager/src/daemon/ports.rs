//! The requests about port reservations: `/v1/ports` (plan §7).

use axum::Extension;
use axum::Router;
use axum::body::Bytes;
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use axum::response::Response;
use axum::routing::{delete, post};
use dns_manager_core::error::{DaemonError, ErrorCode, Result};
use dns_manager_core::registry::{DEFAULT_LABEL, Request};
use tokio::net::unix::UCred;

use super::control::{Api, invalid, respond};
use super::routes::change;
use crate::api::{self, PortReleaseReport, PortReport, PortRequest};

pub fn router() -> Router<Api> {
    let one = format!("{}/{{port}}", api::PORTS);
    Router::new()
        .route(api::PORTS, post(allocate))
        .route(&one, delete(release))
}

async fn allocate(
    State(api): State<Api>,
    Extension(cred): Extension<UCred>,
    body: Bytes,
) -> Response {
    let answer = async {
        let request: PortRequest = serde_json::from_slice(&body)
            .map_err(|error| invalid(format!("the body is not a port request: {error}")))?;
        let label = request.label.clone();
        let label = label.unwrap_or_else(|| DEFAULT_LABEL.to_owned());
        let request = Request::AllocatePort {
            hostname: request.hostname,
            label: request.label,
        };
        let mutated = change(&api, cred, request, label).await?;
        Ok(PortReport {
            port: port_of(mutated.port)?,
            hostname: mutated.hostname,
            revision: mutated.revision,
        })
    };
    respond(answer.await)
}

async fn release(
    State(api): State<Api>,
    Extension(cred): Extension<UCred>,
    port: std::result::Result<Path<String>, PathRejection>,
) -> Response {
    let answer = async {
        let port = port.ok().and_then(|Path(port)| port.parse::<u16>().ok());
        let port = port
            .filter(|port| *port != 0)
            .ok_or_else(|| invalid("a port is a number from 1 to 65535"))?;
        let mutated = change(&api, cred, Request::ReleasePort(port), String::new()).await?;
        Ok(PortReleaseReport {
            port,
            revision: mutated.revision,
            released: mutated.changed,
        })
    };
    respond(answer.await)
}

fn port_of(port: Option<u16>) -> Result<u16> {
    port.ok_or_else(|| DaemonError::new(ErrorCode::Internal, "an allocation gave no port"))
}
