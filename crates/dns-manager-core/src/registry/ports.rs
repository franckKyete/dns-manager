//! Port reservations (plan §6.4, ADR-0012). The ports that something listens on are given from
//! outside, so that the rules can be tested.

use std::collections::BTreeSet;

use serde_json::Map;
use sha2::{Digest, Sha256};

use super::routes::{owner_label, parse};
use super::upstream::on_this_host;
use super::{Context, Outcome};
use crate::domain::hostname::Hostname;
use crate::domain::route::{Owner, Route};
use crate::error::{DaemonError, ErrorCode, Result};
use crate::state::{PortAllocation, State};
use crate::time::Timestamp;

/// How long a reservation that no Route ever used is kept.
const UNUSED_FOR_SECONDS: i64 = 60 * 60;
/// How many reservations without a Route a user can hold, so that none takes the whole range.
const MAX_UNUSED_PER_USER: usize = 64;

pub(super) fn allocate(
    state: &State,
    context: &Context<'_>,
    hostname: Option<&str>,
    label: Option<&str>,
) -> Result<Outcome> {
    let hostname = hostname.map(parse).transpose()?;
    let label = owner_label(label)?;
    let uid = context.caller.uid;
    if let Some(port) = hostname
        .as_ref()
        .and_then(|name| reserved_for(state, context, uid, label, name))
    {
        return Ok(Outcome {
            hostname,
            port: Some(port),
            state: None,
        });
    }
    let unused = state.port_allocations.values();
    let unused = unused.filter(|a| a.owner.uid == uid && a.route_id.is_none());
    if unused.count() >= MAX_UNUSED_PER_USER {
        let message = format!("you hold {MAX_UNUSED_PER_USER} reservations that no Route uses");
        return Err(DaemonError::new(ErrorCode::PortUnavailable, message)
            .with_hint("release one with `dns-manager port release`"));
    }
    let port = find(state, context, hostname.as_ref())?;
    let mut state = state.clone();
    insert(&mut state, context, port, label, hostname.clone());
    Ok(Outcome {
        hostname,
        port: Some(port),
        state: Some(state),
    })
}

/// Succeeds for a port that is not reserved.
pub(super) fn release(state: &State, context: &Context<'_>, port: u16) -> Result<Outcome> {
    let outcome = |state| Outcome {
        hostname: None,
        port: Some(port),
        state,
    };
    let Some(allocation) = state.port_allocations.get(&port) else {
        return Ok(outcome(None));
    };
    let caller = context.caller;
    if allocation.owner.uid != caller.uid && !caller.admin {
        let message = format!("port {port} is reserved by another user");
        return Err(DaemonError::new(ErrorCode::Forbidden, message)
            .with_hint("run it with sudo, or ask its owner"));
    }
    if let Some((hostname, _)) = users(state, port).next() {
        let message = format!("`{hostname}` still uses port {port}");
        return Err(DaemonError::new(ErrorCode::PortConflict, message)
            .with_hint("unregister the Routes that use it, which also releases it"));
    }
    let mut state = state.clone();
    state.port_allocations.remove(&port);
    Ok(outcome(Some(state)))
}

/// The port that the Owner already has for `hostname`, if it may still be handed out.
pub(super) fn reserved_for(
    state: &State,
    context: &Context<'_>,
    uid: u32,
    label: &str,
    hostname: &Hostname,
) -> Option<u16> {
    state
        .port_allocations
        .iter()
        .find(|(port, allocation)| {
            owns(allocation, uid, label)
                && allocation.hostname.as_ref() == Some(hostname)
                && !context.config.ports.reserved.contains(port)
        })
        .map(|(port, _)| *port)
}

pub(super) fn owns(allocation: &PortAllocation, uid: u32, label: &str) -> bool {
    allocation.owner.uid == uid && allocation.owner.label == label
}

/// A free port of the range. The search starts at a place that only depends on the hostname, so
/// that a name keeps its port across releases, and goes upwards.
pub(super) fn find(
    state: &State,
    context: &Context<'_>,
    hostname: Option<&Hostname>,
) -> Result<u16> {
    let ports = &context.config.ports;
    let [first, last] = ports.range;
    let count = u32::from(last - first) + 1;
    let start = hostname.map_or(0, |name| {
        let digest = Sha256::digest(name.as_str());
        let number = digest.iter().take(8);
        let number = number.fold(0, |number, byte| number << 8 | u64::from(*byte));
        (number % u64::from(count)) as u32
    });
    let used: BTreeSet<u16> = state
        .routes
        .values()
        .filter(|route| is_local(state, route))
        .map(|route| route.upstream.port)
        .collect();
    (0..count)
        // Below `count`, so the sum is a port of the range.
        .map(|step| first + ((start + step) % count) as u16)
        .find(|port| {
            !ports.reserved.contains(port)
                && !state.port_allocations.contains_key(port)
                && !used.contains(port)
                && !context.listening.contains(port)
        })
        .ok_or_else(|| {
            let message = format!("no port from {first} to {last} is free");
            DaemonError::new(ErrorCode::PortUnavailable, message).with_hint(
                "release one with `dns-manager port release`, or widen `ports.range` in the \
                 configuration",
            )
        })
}

pub(super) fn insert(
    state: &mut State,
    context: &Context<'_>,
    port: u16,
    label: &str,
    hostname: Option<Hostname>,
) {
    let allocation = PortAllocation {
        owner: Owner {
            uid: context.caller.uid,
            label: label.to_owned(),
            extra: Map::new(),
        },
        hostname,
        route_id: None,
        created_at: context.now,
        extra: Map::new(),
    };
    state.port_allocations.insert(port, allocation);
}

/// Brings the reservation of `port` up to date after a change of the Routes: it belongs to one of
/// the Routes that use the port, and goes with the last one of them.
pub(super) fn settle(state: &mut State, port: u16) {
    let Some(allocation) = state.port_allocations.get(&port) else {
        return;
    };
    let held = allocation.route_id;
    let ids: Vec<_> = users(state, port).map(|(_, route)| route.id).collect();
    match ids.first() {
        None if held.is_some() => {
            state.port_allocations.remove(&port);
        }
        Some(first) if !held.is_some_and(|held| ids.contains(&held)) => {
            let first = *first;
            if let Some(allocation) = state.port_allocations.get_mut(&port) {
                allocation.route_id = Some(first);
            }
        }
        _ => {}
    }
}

/// The state without the reservations that no Route ever used, that are older than an hour, and
/// whose port nothing listens on. `None` if there is none to release.
pub fn release_unused(state: &State, now: Timestamp, listening: &BTreeSet<u16>) -> Option<State> {
    let unused = |port: &u16, allocation: &PortAllocation| {
        allocation.route_id.is_none()
            && now.unix_seconds() - allocation.created_at.unix_seconds() > UNUSED_FOR_SECONDS
            && !listening.contains(port)
            && users(state, *port).next().is_none()
    };
    if !state.port_allocations.iter().any(|(p, a)| unused(p, a)) {
        return None;
    }
    let mut changed = state.clone();
    changed
        .port_allocations
        .retain(|port, allocation| !unused(port, allocation));
    Some(changed)
}

/// Whether the Route of `hostname` is the one that sends to `port` of this host.
pub(super) fn only_user(state: &State, port: u16, hostname: &Hostname) -> bool {
    let mut users = users(state, port);
    users.next().is_some_and(|(name, _)| name == hostname) && users.next().is_none()
}

/// The Routes that send to `port` of this host.
fn users(state: &State, port: u16) -> impl Iterator<Item = (&Hostname, &Route)> {
    state
        .routes
        .iter()
        .filter(move |(_, route)| route.upstream.port == port && is_local(state, route))
}

fn is_local(state: &State, route: &Route) -> bool {
    on_this_host(&route.upstream, state.node.advertised_address)
}
