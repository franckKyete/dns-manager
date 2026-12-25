//! `register` and `unregister`.

use serde_json::Map;

use super::{Context, DEFAULT_LABEL, Outcome, Registration, upstream};
use crate::domain::hostname::Hostname;
use crate::domain::route::{Owner, Route, RouteOptions};
use crate::domain::zone::{TlsMode, managed_zones, zone_of};
use crate::error::{DaemonError, ErrorCode, Result};
use crate::ids::RouteId;
use crate::state::State;

/// Hosts that the daemon owns in every Zone (ADR-0008).
const RESERVED: [&str; 2] = ["ca", "status"];
const MAX_LABEL_CHARACTERS: usize = 64;

/// The checks run in the order of the implementation plan, §6.1, so that a request with several
/// faults always gets the same answer.
pub(super) fn register(
    state: &State,
    context: &Context<'_>,
    request: &Registration,
) -> Result<Outcome> {
    let hostname = parse(&request.hostname)?;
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
    if is_reserved(&hostname, zones.keys()) {
        let message = format!("`{hostname}` is reserved for dns-manager");
        return Err(DaemonError::new(ErrorCode::NameReserved, message));
    }
    check_user_sites(context, &hostname, request.wildcard, tls)?;

    let caller = context.caller;
    let existing = state.routes.get(&hostname);
    let own = existing.filter(|route| {
        route.owner_node == state.node.id
            && route.owner.uid == caller.uid
            && route.owner.label == label
    });
    if let (Some(route), None) = (existing, own) {
        check_override(context, request, &hostname, route)?;
    }

    // Who may name a remote Upstream is the same question as who may use it.
    if request.allow_remote_upstream && !caller.admin {
        let message = "only an administrator may allow a remote Upstream";
        return Err(DaemonError::new(ErrorCode::Forbidden, message)
            .with_hint("run it with sudo, or leave out `--allow-remote`"));
    }
    let same_upstream = own.is_some_and(|route| {
        let stored = &route.upstream;
        let new = &request.upstream;
        (stored.scheme, &stored.host, stored.port) == (new.scheme, &new.host, new.port)
    });
    // A grant holds for the Upstream it was given for, unless an admin decides again.
    let allow_remote_upstream = if caller.admin {
        request.allow_remote_upstream
    } else {
        same_upstream && own.is_some_and(|route| route.options.allow_remote_upstream)
    };
    upstream::check(
        &request.upstream,
        request.host_header.as_deref(),
        allow_remote_upstream,
        state.node.advertised_address,
    )?;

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
            return Ok(unchanged(hostname));
        }
        let mut route = old.clone();
        if !same_upstream {
            route.upstream = request.upstream.clone();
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
            upstream: request.upstream.clone(),
            options,
            pinned: false,
            bindings: Vec::new(),
            revision: context.revision,
            created_at: context.now,
            updated_at: context.now,
            extra: Map::new(),
        }
    };
    let mut state = state.clone();
    state.routes.insert(hostname.clone(), route);
    Ok(Outcome {
        hostname,
        state: Some(state),
    })
}

/// Succeeds for an unknown name. The Zone does not matter, so that a Route of a removed Zone can
/// be unregistered.
pub(super) fn unregister(state: &State, context: &Context<'_>, hostname: &str) -> Result<Outcome> {
    let hostname = parse(hostname)?;
    let Some(route) = state.routes.get(&hostname) else {
        return Ok(unchanged(hostname));
    };
    let caller = context.caller;
    if route.owner.uid != caller.uid && !caller.admin {
        let message = format!("`{hostname}` belongs to another user");
        return Err(DaemonError::new(ErrorCode::Forbidden, message)
            .with_hint("run it with sudo, or ask its owner"));
    }
    let mut state = state.clone();
    state.routes.remove(&hostname);
    Ok(Outcome {
        hostname,
        state: Some(state),
    })
}

fn unchanged(hostname: Hostname) -> Outcome {
    Outcome {
        hostname,
        state: None,
    }
}

fn parse(hostname: &str) -> Result<Hostname> {
    hostname.parse().map_err(|reason| {
        // The name is not repeated: it may hold anything.
        DaemonError::new(
            ErrorCode::InvalidHostname,
            format!("invalid hostname: {reason}"),
        )
    })
}

fn owner_label(label: Option<&str>) -> Result<&str> {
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

fn is_reserved<'a>(hostname: &Hostname, mut zones: impl Iterator<Item = &'a Hostname>) -> bool {
    let Some((first, rest)) = hostname.as_str().split_once('.') else {
        return false;
    };
    RESERVED.contains(&first) && zones.any(|zone| zone.as_str() == rest)
}

fn check_user_sites(
    context: &Context<'_>,
    hostname: &Hostname,
    wildcard: bool,
    tls: TlsMode,
) -> Result<()> {
    let port = match tls {
        TlsMode::Internal => 443,
        TlsMode::HttpOnly => 80,
    };
    let below = wildcard.then(|| format!("*.{hostname}"));
    let mut hosts = std::iter::once(hostname.as_str()).chain(below.as_deref());
    let Some(host) = hosts.find(|host| context.user_sites.serves(host, port)) else {
        return Ok(());
    };
    let message = format!("your own Caddyfile already serves `{host}`");
    Err(DaemonError::new(ErrorCode::SiteConflict, message)
        .with_hint("remove the site from the Caddyfile, or register another name"))
}

/// Another Owner has the hostname.
fn check_override(
    context: &Context<'_>,
    request: &Registration,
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
        let message = format!("`{hostname}` is registered by {owner}");
        return Err(DaemonError::new(ErrorCode::NameTaken, message)
            .with_hint("pass `--override` to take it over, or choose another name"));
    }
    if !same_user && !context.caller.admin {
        let message = format!("only an administrator may take `{hostname}` from another user");
        return Err(DaemonError::new(ErrorCode::Forbidden, message).with_hint("run it with sudo"));
    }
    Ok(())
}
