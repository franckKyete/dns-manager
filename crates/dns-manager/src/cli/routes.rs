//! What the commands about Routes share.

use std::fmt::Write as _;
use std::time::Duration;

use dns_manager_core::domain::hostname::Hostname;
use dns_manager_core::domain::upstream::{Upstream, UpstreamHost};
use dns_manager_core::error::{DaemonError, ErrorCode, Result};
use dns_manager_core::reconcile::RouteState;
use dns_manager_core::registry::DEFAULT_LABEL;

use super::args::WaitArgs;
use crate::api::{self, RouteReport, WaitParams};

impl WaitArgs {
    /// The query of the request.
    pub fn params(&self) -> WaitParams {
        WaitParams {
            wait: self.no_wait.then_some(false),
            // No more than `MAX_WAIT`, so it fits.
            timeout_ms: self.timeout.map(|limit| limit.as_millis() as u64),
        }
    }

    /// How long the daemon may take before it answers.
    pub fn limit(&self) -> Duration {
        if self.no_wait {
            Duration::ZERO
        } else {
            self.timeout.unwrap_or(api::DEFAULT_WAIT)
        }
    }
}

/// The name as the daemon stores it. Checked here, so that nothing odd gets into a path.
pub fn hostname(name: &str) -> Result<Hostname> {
    name.parse().map_err(|reason| {
        let message = format!("invalid hostname: {reason}");
        DaemonError::new(ErrorCode::InvalidHostname, message)
    })
}

/// The Upstream as a URL.
pub fn url(upstream: &Upstream) -> String {
    let scheme = upstream.scheme.as_str();
    let host = upstream.host.parse::<UpstreamHost>();
    // A URL has an IPv6 address in brackets.
    let host = host.map_or_else(|_| upstream.host.clone(), |host| host.to_string());
    format!("{scheme}://{host}:{}", upstream.port)
}

pub fn state(state: RouteState) -> &'static str {
    match state {
        RouteState::Pending => "pending",
        RouteState::Failed => "failed",
        RouteState::Unknown => "unknown",
    }
}

/// The uid, and the label if it is not the usual one.
pub fn owner(route: &RouteReport) -> String {
    let owner = &route.route.owner;
    if owner.label == DEFAULT_LABEL {
        format!("uid {}", owner.uid)
    } else {
        format!("uid {} ({})", owner.uid, owner.label)
    }
}

/// One Route with everything about it.
pub fn describe(route: &RouteReport) -> String {
    let mut text = String::new();
    let mut row = |name: &str, value: &str| {
        let _ = writeln!(text, "{name:<10} {value}");
    };
    let stored = &route.route;
    row("Hostname", route.hostname.as_str());
    let zone = route.zone.as_ref().map(Hostname::as_str);
    row("Zone", zone.unwrap_or("not managed"));
    row("Upstream", &url(&stored.upstream));
    row("Owner", &owner(route));
    let options = &stored.options;
    let mut set = Vec::new();
    if options.wildcard {
        set.push("wildcard".to_owned());
    }
    if let Some(header) = &options.host_header {
        set.push(format!("Host header {header}"));
    }
    if options.insecure_upstream_tls {
        set.push("any Upstream certificate".to_owned());
    }
    if options.allow_remote_upstream {
        set.push("remote Upstream allowed".to_owned());
    }
    if !set.is_empty() {
        row("Options", &set.join(", "));
    }
    let applied = if route.applied { "yes" } else { "no" };
    row("Applied", applied);
    row("State", state(route.state));
    if let Some(error) = &route.error {
        row("Error", &format!("{}: {}", error.code, error.message));
        if let Some(hint) = &error.hint {
            row("", &format!("-> {hint}"));
        }
    }
    row("Revision", &stored.revision.to_string());
    row("Updated", &stored.updated_at.to_string());
    text.truncate(text.trim_end().len());
    text
}

#[cfg(test)]
pub mod tests {
    use serde_json::{Value, json};

    use super::*;

    /// A Route as the daemon reports it.
    pub fn report(hostname: &str, host: &str) -> Value {
        json!({
            "hostname": hostname,
            "zone": "a.test",
            "id": "00000000-0000-0000-0000-000000000000",
            "owner_node": "00000000-0000-0000-0000-000000000000",
            "owner": { "uid": 1000, "label": "default" },
            "upstream": { "scheme": "http", "host": host, "port": 3000 },
            "options": {
                "wildcard": false, "insecure_upstream_tls": false,
                "host_header": null, "allow_remote_upstream": false
            },
            "pinned": false, "bindings": [], "revision": 4,
            "created_at": "2026-12-23T15:00:00Z", "updated_at": "2026-12-23T15:00:00Z",
            "state": "pending", "applied": true
        })
    }

    #[test]
    fn a_report_round_trips_and_is_described() {
        let mut value = report("api.a.test", "::1");
        value["state"] = "failed".into();
        value["applied"] = false.into();
        value["error"] =
            json!({ "code": "apply-failed", "message": "no Caddy", "hint": "install" });
        let route: RouteReport = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(&route).unwrap(), value);
        assert_eq!(
            describe(&route),
            "Hostname   api.a.test\n\
             Zone       a.test\n\
             Upstream   http://[::1]:3000\n\
             Owner      uid 1000\n\
             Applied    no\n\
             State      failed\n\
             Error      apply-failed: no Caddy\n\
             \x20          -> install\n\
             Revision   4\n\
             Updated    2026-12-23T15:00:00Z"
        );
    }
}
