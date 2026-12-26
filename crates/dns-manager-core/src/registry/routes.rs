//! `register` and `unregister`.

use serde_json::Map;

use super::upstream::{self, Site};
use super::{Context, DEFAULT_LABEL, Outcome, Registration, ports};
use crate::domain::hostname::{Hostname, HostnameError};
use crate::domain::route::{Owner, Route, RouteOptions};
use crate::domain::upstream::Upstream;
use crate::domain::zone::{is_reserved, managed_zones, zone_of};
use crate::error::{DaemonError, ErrorCode, Result};
use crate::ids::RouteId;
use crate::state::State;

const MAX_LABEL_CHARACTERS: usize = 64;
/// How many Routes a user who is no administrator can hold, so that none makes the list of all of
/// them too long to be read.
const MAX_ROUTES_PER_USER: usize = 256;

/// The checks run in the order of the implementation plan, §6.1, so that a request with several
/// faults always gets the same answer.
pub(super) fn register(
    state: &State,
    context: &Context<'_>,
    request: &Registration,
) -> Result<Outcome> {
    let hostname = parse(&request.hostname)?;
    hostname.check_idna().map_err(invalid_hostname)?;
    let zones = managed_zones(&context.config.zones, &state.zones);
    let Some((_, tls)) = zone_of(&hostname, &zones) else {
        let message = format!("`{hostname}` is in no managed Zone");
        return Err(DaemonError::new(ErrorCode::ZoneNotManaged, message)
            .with_hint("use a name below a managed Zone, see `dns-manager status`"));
    };
    let label = owner_label(request.label.as_deref())?;
    if request.bindings || request.pinned {
        let message = "bindings and pinning are not supported yet";
        return Err(DaemonError::new(ErrorCode::Unsupported, message)
            .with_hint("register without them; the Route stays until it is unregistered"));
    }
    if is_reserved(&hostname, &zones) {
        let message = format!("`{hostname}` is reserved for dns-manager");
        return Err(DaemonError::new(ErrorCode::NameReserved, message));
    }
    let user_sites = context.user_sites;
    if let Some(error) = user_sites.conflict(&hostname, tls, request.wildcard) {
        return Err(error);
    }

    let caller = context.caller;
    let existing = state.routes.get(&hostname);
    let own = existing.filter(|route| {
        route.owner_node == state.node.id
            && route.owner.uid == caller.uid
            && route.owner.label == label
    });
    if let (Some(route), None) = (existing, own) {
        check_override(context, request, "is registered by", &hostname, route)?;
    }
    if existing.is_none() {
        // A name that a wildcard Route of another Owner covers is as good as taken. One on a
        // Zone's own name yields, or its Owner would hold the whole Zone.
        let cover = hostname.as_str().split_once('.').and_then(|(_, parent)| {
            let parent: Hostname = parent.parse().ok()?;
            let route = state.routes.get(&parent)?;
            let other = route.owner_node != state.node.id
                || route.owner.uid != caller.uid
                || route.owner.label != label;
            let covers = route.options.wildcard && !zones.contains_key(&parent);
            (covers && other).then_some((parent, route))
        });
        if let Some((parent, route)) = cover {
            let how = format!("is covered by the wildcard Route `{parent}` of");
            check_override(context, request, &how, &hostname, route)?;
        }
    }
    if own.is_none() && !caller.admin {
        let held = state.routes.values();
        let held = held.filter(|route| route.owner.uid == caller.uid).count();
        // An override of another label of the same user adds none.
        let replaced = existing.is_some_and(|route| route.owner.uid == caller.uid);
        if held >= MAX_ROUTES_PER_USER && !replaced {
            let message = format!("you hold {MAX_ROUTES_PER_USER} Routes, which is the most");
            return Err(DaemonError::new(ErrorCode::Forbidden, message)
                .with_hint("unregister one, or register it as an administrator"));
        }
    }

    let mut new_upstream = request.upstream.clone();
    if request.allocate_port {
        // Stands in until the port is chosen, which is the last check.
        new_upstream.port = context.config.ports.range[0];
    }

    // Who may name a remote Upstream is the same question as who may use it.
    if request.allow_remote_upstream && !caller.admin {
        let message = "only an administrator may allow a remote Upstream";
        return Err(DaemonError::new(ErrorCode::Forbidden, message)
            .with_hint("run it with sudo, or leave out `--allow-remote`"));
    }
    let same_as_stored = |new: &Upstream| {
        own.is_some_and(|route| {
            let stored = &route.upstream;
            (stored.scheme, &stored.host, stored.port) == (new.scheme, &new.host, new.port)
        })
    };
    // A grant holds for the Upstream it was given for, unless an admin decides again.
    let allow_remote_upstream = if caller.admin {
        request.allow_remote_upstream
    } else {
        same_as_stored(&new_upstream)
            && own.is_some_and(|route| route.options.allow_remote_upstream)
    };
    let site = Site {
        hostname: &hostname,
        wildcard: request.wildcard,
        host_header: request.host_header.as_deref(),
    };
    upstream::check(
        &new_upstream,
        &site,
        allow_remote_upstream,
        state.node.advertised_address,
    )?;

    // The port of another machine is none of the ports here.
    let local = upstream::on_this_host(&new_upstream, state.node.advertised_address);
    let mut reserve = false;
    let mut overridden = false;
    if request.allocate_port {
        // The Owner keeps what it reserved for the name, as `port allocate` answers it, and else
        // a reserved port that the Route already has.
        let current = || {
            let port = own.filter(|_| local)?.upstream.port;
            let allocation = state.port_allocations.get(&port)?;
            let kept = ports::owns(allocation, caller.uid, label)
                && !context.config.ports.reserved.contains(&port);
            kept.then_some(port)
        };
        let kept =
            ports::reserved_for(state, context, caller.uid, label, &hostname).or_else(current);
        new_upstream.port = if let Some(port) = kept {
            port
        } else {
            reserve = true;
            ports::find(state, context, Some(&hostname))?
        };
    } else if local
        && let Some(allocation) = state.port_allocations.get(&new_upstream.port)
        && !ports::owns(allocation, caller.uid, label)
    {
        // An override takes away the Route that holds the reservation, and it goes with that.
        overridden = own.is_none() && ports::only_user(state, new_upstream.port, &hostname);
        if !overridden {
            let message = format!("port {} is reserved by another Owner", new_upstream.port);
            return Err(DaemonError::new(ErrorCode::PortConflict, message).with_hint(
            "use another port; your own reservation needs the same `--label` as when you made it",
        ));
        }
    }
    let same_upstream = same_as_stored(&new_upstream);
    let allocated = request.allocate_port.then_some(new_upstream.port);

    let mut options = RouteOptions {
        wildcard: request.wildcard,
        insecure_upstream_tls: request.insecure_upstream_tls,
        host_header: request.host_header.clone(),
        allow_remote_upstream,
        extra: Map::new(),
    };
    let route = if let Some(old) = own {
        options.extra.clone_from(&old.options.extra);
        if same_upstream && old.options == options && old.bindings.is_empty() {
            return Ok(unchanged(hostname, allocated));
        }
        let mut route = old.clone();
        if !same_upstream {
            route.upstream = new_upstream.clone();
            // What a later version stored about the Upstream stays (ADR-0008).
            route.upstream.extra.clone_from(&old.upstream.extra);
        }
        route.options = options;
        // The new set replaces the old one, and M2 knows only the empty set.
        route.bindings.clear();
        route.revision = context.revision;
        route.updated_at = context.now;
        route
    } else {
        // An override is a removal and a registration: nothing is inherited.
        Route {
            id: RouteId::generate(),
            owner_node: state.node.id,
            owner: Owner {
                uid: caller.uid,
                label: label.to_owned(),
                extra: Map::new(),
            },
            upstream: new_upstream.clone(),
            options,
            pinned: false,
            bindings: Vec::new(),
            revision: context.revision,
            created_at: context.now,
            updated_at: context.now,
            extra: Map::new(),
        }
    };
    let port = route.upstream.port;
    let previous = existing.map(|route| route.upstream.port);
    let mut state = state.clone();
    if overridden {
        state.port_allocations.remove(&port);
    }
    if reserve {
        ports::insert(&mut state, context, port, label, Some(hostname.clone()));
    }
    state.routes.insert(hostname.clone(), route);
    for port in previous.into_iter().chain([port]) {
        ports::settle(&mut state, port);
    }
    Ok(Outcome {
        hostname: Some(hostname),
        port: allocated,
        state: Some(state),
    })
}

/// Succeeds for an unknown name. The Zone does not matter, so that a Route of a removed Zone can
/// be unregistered.
pub(super) fn unregister(state: &State, context: &Context<'_>, hostname: &str) -> Result<Outcome> {
    let hostname = parse(hostname)?;
    let Some(route) = state.routes.get(&hostname) else {
        return Ok(unchanged(hostname, None));
    };
    let caller = context.caller;
    if route.owner.uid != caller.uid && !caller.admin {
        let message = format!("`{hostname}` belongs to another user");
        return Err(DaemonError::new(ErrorCode::Forbidden, message)
            .with_hint("run it with sudo, or ask its owner"));
    }
    let port = route.upstream.port;
    let mut state = state.clone();
    state.routes.remove(&hostname);
    ports::settle(&mut state, port);
    Ok(Outcome {
        hostname: Some(hostname),
        port: None,
        state: Some(state),
    })
}

fn unchanged(hostname: Hostname, port: Option<u16>) -> Outcome {
    Outcome {
        hostname: Some(hostname),
        port,
        state: None,
    }
}

pub(super) fn parse(hostname: &str) -> Result<Hostname> {
    hostname.parse().map_err(invalid_hostname)
}

/// The name is not repeated: it may hold anything.
fn invalid_hostname(reason: HostnameError) -> DaemonError {
    DaemonError::new(
        ErrorCode::InvalidHostname,
        format!("invalid hostname: {reason}"),
    )
}

pub(super) fn owner_label(label: Option<&str>) -> Result<&str> {
    let label = label.unwrap_or(DEFAULT_LABEL);
    let length = label.chars().count();
    if length == 0 || length > MAX_LABEL_CHARACTERS || label.chars().any(char::is_control) {
        let message = format!(
            "a label has 1 to {MAX_LABEL_CHARACTERS} characters, and no control characters"
        );
        return Err(DaemonError::new(ErrorCode::InvalidRequest, message));
    }
    Ok(label)
}

/// Another Owner has the hostname.
fn check_override(
    context: &Context<'_>,
    request: &Registration,
    how: &str,
    hostname: &Hostname,
    route: &Route,
) -> Result<()> {
    let same_user = route.owner.uid == context.caller.uid;
    if !request.override_owner {
        let owner = if same_user {
            format!("your label `{}`", route.owner.label)
        } else {
            format!("uid {}", route.owner.uid)
        };
        let message = format!("`{hostname}` {how} {owner}");
        return Err(DaemonError::new(ErrorCode::NameTaken, message)
            .with_hint("pass `--override` to take it over, or choose another name"));
    }
    if !same_user && !context.caller.admin {
        let message = format!("only an administrator may take `{hostname}` from another user");
        return Err(DaemonError::new(ErrorCode::Forbidden, message).with_hint("run it with sudo"));
    }
    Ok(())
}
