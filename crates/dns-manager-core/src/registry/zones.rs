//! `zone add` and `zone remove` (plan §6.5). Only Zones added at runtime are in the state: those of
//! `config.toml` are the file's to change (ADR-0008).

use serde_json::Map;

use super::{Context, Outcome};
use crate::config::MAX_ZONE_NAME;
use crate::domain::hostname::{Hostname, HostnameError};
use crate::domain::zone::{TlsMode, is_reserved, managed_zones};
use crate::error::{DaemonError, ErrorCode, Result};
use crate::proxy::render::PROOF_HOST;
use crate::state::{State, ZoneRecord};

pub(super) fn add(
    state: &State,
    context: &Context<'_>,
    name: &str,
    tls: TlsMode,
) -> Result<Outcome> {
    let name = admin_name(context, name)?;
    if let Some(zone) = context.config.zones.iter().find(|zone| zone.name == name) {
        // What the file says applies, so there is nothing to store.
        if zone.tls == tls {
            return Ok(unchanged(name));
        }
        let message = format!("`{name}` is declared in config.toml with another `tls`");
        return Err(edit_the_file(message));
    }
    if name.as_str().len() > MAX_ZONE_NAME {
        let message = format!("a Zone name has at most {MAX_ZONE_NAME} characters");
        return Err(DaemonError::new(ErrorCode::InvalidHostname, message));
    }
    name.check_idna().map_err(invalid_name)?;
    let existing = state.zones.get(&name);
    let zones = managed_zones(&context.config.zones, &state.zones);
    // The daemon's own names cannot become a Zone of anybody's. One that was added before its
    // name became a Reserved Host stays as it is.
    let taken = existing.is_none() && is_reserved(&name, &zones);
    if name.as_str() == PROOF_HOST || taken {
        let message = format!("`{name}` is reserved for dns-manager");
        return Err(DaemonError::new(ErrorCode::NameReserved, message));
    }

    if existing.is_some_and(|zone| zone.tls == tls) {
        return Ok(unchanged(name));
    }
    // What a later version stored about the Zone stays.
    let mut record = existing.cloned().unwrap_or_else(|| ZoneRecord {
        tls,
        settings: Map::new(),
        extra: Map::new(),
    });
    record.tls = tls;
    let mut state = state.clone();
    state.zones.insert(name.clone(), record);
    Ok(Outcome {
        hostname: Some(name),
        port: None,
        state: Some(state),
    })
}

/// Succeeds for a name that is no Zone, as `unregister` does for one that is no Route. The Routes
/// in the Zone stay.
pub(super) fn remove(state: &State, context: &Context<'_>, name: &str) -> Result<Outcome> {
    let name = admin_name(context, name)?;
    if context.config.zones.iter().any(|zone| zone.name == name) {
        return Err(edit_the_file(format!(
            "`{name}` is declared in config.toml"
        )));
    }
    if !state.zones.contains_key(&name) {
        return Ok(unchanged(name));
    }
    let mut state = state.clone();
    state.zones.remove(&name);
    Ok(Outcome {
        hostname: Some(name),
        port: None,
        state: Some(state),
    })
}

fn admin_name(context: &Context<'_>, name: &str) -> Result<Hostname> {
    if !context.caller.admin {
        let message = "only an administrator may add or remove a Zone";
        return Err(DaemonError::new(ErrorCode::Forbidden, message).with_hint("run it with sudo"));
    }
    name.parse().map_err(invalid_name)
}

/// The name is not repeated: it may hold anything.
fn invalid_name(reason: HostnameError) -> DaemonError {
    let message = format!("invalid Zone name: {reason}");
    DaemonError::new(ErrorCode::InvalidHostname, message)
}

fn edit_the_file(message: String) -> DaemonError {
    DaemonError::new(ErrorCode::InvalidRequest, message)
        .with_hint("edit its `[[zones]]` entry in config.toml, and run `sudo dns-manager reload`")
}

fn unchanged(name: Hostname) -> Outcome {
    Outcome {
        hostname: Some(name),
        port: None,
        state: None,
    }
}
