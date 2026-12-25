//! `dns-manager status`.

use std::fmt::Write as _;
use std::process::ExitCode;
use std::time::Duration;

use dns_manager_core::diagnostics::status::{
    ApplyResult, DaemonState, StatusSnapshot, SubsystemStatus, Subsystems, WarningId, ZoneDnsState,
    ZoneProxyState,
};
use dns_manager_core::paths::Paths;
use time::OffsetDateTime;

use crate::api;
use crate::cli::{args::OutputArgs, client, output};

pub fn run(args: &OutputArgs, paths: &Paths) -> ExitCode {
    output::reply(args.json, client::get(paths, api::STATUS), |status| {
        describe(status, OffsetDateTime::now_utc())
    })
}

fn describe(status: &StatusSnapshot, now: OffsetDateTime) -> String {
    let mut text = String::new();
    let mut row = |name: &str, value: &str| {
        let _ = writeln!(text, "{name:<10} {value}");
    };

    let daemon = &status.daemon;
    let state = match daemon.state {
        DaemonState::Ready => "ready",
        DaemonState::Reconciling => "reconciling",
        DaemonState::Degraded => "degraded",
        DaemonState::Unknown => "unknown",
    };
    let uptime = describe_duration(daemon.uptime(now));
    row("State", &format!("{state}, up {uptime}"));
    row(
        "Daemon",
        &format!("version {}, revision {}", daemon.version, daemon.revision),
    );
    let address = match (&status.node.advertised_address, &status.node.reason) {
        (None, _) => "not selected yet".to_owned(),
        (Some(address), None) => address.to_string(),
        (Some(address), Some(reason)) => format!("{address} ({reason})"),
    };
    row("Address", &address);

    if status.zones.is_empty() {
        row("Zones", "none configured");
    }
    let width = status.zones.iter().map(|zone| zone.name.as_str().len());
    let width = width.max().unwrap_or_default();
    for (index, zone) in status.zones.iter().enumerate() {
        let dns = match zone.dns {
            ZoneDnsState::Applied => "applied",
            ZoneDnsState::Pending => "pending",
            ZoneDnsState::Failed => "failed",
            ZoneDnsState::Unknown => "unknown",
        };
        let proxy = match zone.proxy {
            Some(ZoneProxyState::Applied) => ", proxy applied",
            Some(ZoneProxyState::Pending) => ", proxy pending",
            Some(ZoneProxyState::Failed) => ", proxy failed",
            Some(ZoneProxyState::Unknown) => ", proxy unknown",
            // A host that only uses DNS has no use for it.
            Some(ZoneProxyState::NotSetUp) | None => "",
        };
        let label = if index == 0 { "Zones" } else { "" };
        row(
            label,
            &format!("{:<width$}  {dns}{proxy}", zone.name.as_str()),
        );
    }
    let subsystems = &status.subsystems;
    row("DNS", &describe_subsystem(&subsystems.dns, "dnsmasq"));
    if subsystems.proxy.last_result.is_some() {
        row("Proxy", &describe_subsystem(&subsystems.proxy, "caddy"));
    }
    let routes = &status.routes;
    let counts: Vec<_> = [
        (routes.pending, "pending"),
        (routes.healthy, "healthy"),
        (routes.unhealthy, "unhealthy"),
        (routes.failed, "failed"),
    ]
    .into_iter()
    .filter(|(count, _)| *count > 0)
    .map(|(count, state)| format!("{count} {state}"))
    .collect();
    if !counts.is_empty() {
        let why = if routes.failed > 0 {
            " (`dns-manager doctor` says why)"
        } else {
            ""
        };
        row("Routes", &format!("{}{why}", counts.join(", ")));
    }

    for (index, warning) in status.warnings.iter().enumerate() {
        row(if index == 0 { "Warnings" } else { "" }, &warning.message);
        if let Some(advice) = advice(warning.id, subsystems) {
            row("", &format!("-> {advice}"));
        }
    }
    text.truncate(text.trim_end().len());
    text
}

fn describe_subsystem(status: &SubsystemStatus, unit: &str) -> String {
    let revision = status
        .applied_revision
        .map(|revision| format!(" revision {revision}"))
        .unwrap_or_default();
    let mut text = match status.last_result {
        None => "nothing applied yet".to_owned(),
        Some(ApplyResult::Applied) => format!("applied{revision}"),
        Some(ApplyResult::Failed) => "the last apply failed".to_owned(),
        Some(ApplyResult::RolledBack) => {
            "the last apply failed, the previous configuration is in use".to_owned()
        }
        Some(ApplyResult::NotSetUp) => "not set up".to_owned(),
        Some(ApplyResult::Unknown) => "unknown".to_owned(),
    };
    if let Some(state) = &status.unit_state {
        let _ = write!(text, ", {unit} is {state}");
    }
    text
}

/// What to do about a warning, unless its message says so.
fn advice(warning: WarningId, subsystems: &Subsystems) -> Option<String> {
    let text = match warning {
        WarningId::NoLanAddress => Some(
            "other devices cannot reach the zones: connect to a network, or set \
             `network.advertised_address`",
        ),
        WarningId::ConfiguredInterfaceUnusable => Some("check `network.advertised_interface`"),
        WarningId::ApplyFailed => {
            let mut hints = Vec::new();
            for status in [&subsystems.dns, &subsystems.proxy] {
                let Some(error) = &status.last_error else {
                    continue;
                };
                let hint = error
                    .hint
                    .as_deref()
                    .unwrap_or("see `journalctl -u dns-manager`; the daemon tries again by itself");
                if !hints.contains(&hint) {
                    hints.push(hint);
                }
            }
            return (!hints.is_empty()).then(|| hints.join("; "));
        }
        WarningId::UnitNotActive => {
            let units = [(&subsystems.dns, "dnsmasq"), (&subsystems.proxy, "caddy")];
            let down: Vec<_> = units
                .into_iter()
                .filter(|(status, _)| status.inactive_unit_state().is_some())
                .map(|(_, unit)| format!("`systemctl status {unit}`"))
                .collect();
            return (!down.is_empty()).then(|| format!("see {}", down.join(" and ")));
        }
        WarningId::SiteReplacesPage => Some(
            "nothing to do if that is meant; else remove or rename that site in your Caddyfile",
        ),
        WarningId::CaddyfileUnchecked => Some(
            "a name that your Caddyfile takes too stops every Route change; `dns-manager doctor` \
             says what to do",
        ),
        WarningId::ConfigReloadFailed => Some("correct it and run `sudo dns-manager reload`"),
        WarningId::StateNotSaved => {
            Some("check the free space and the permissions of the state directory")
        }
        WarningId::RevisionBehind
        | WarningId::AddressChangedRecently
        | WarningId::StateRecovered
        | WarningId::NetworkUnreadable
        | WarningId::Unknown => None,
    };
    text.map(Into::into)
}

/// The two largest units, for example `2h 5m`.
fn describe_duration(duration: Duration) -> String {
    let seconds = duration.as_secs();
    let (days, hours) = (seconds / 86_400, seconds / 3600 % 24);
    let (minutes, seconds) = (seconds / 60 % 60, seconds % 60);
    match (days, hours, minutes) {
        (0, 0, 0) => format!("{seconds}s"),
        (0, 0, _) => format!("{minutes}m {seconds}s"),
        (0, _, _) => format!("{hours}h {minutes}m"),
        _ => format!("{days}d {hours}h"),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn text(status: Value) -> String {
        let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        describe(&serde_json::from_value(status).unwrap(), now)
    }

    fn status() -> Value {
        json!({
            "daemon": {
                "state": "ready", "version": "0.1.0", "revision": 4,
                "started_at": "2027-01-15T05:55:00Z"
            },
            "node": {
                "id": "00000000-0000-0000-0000-000000000000", "name": "workstation",
                "advertised_address": "192.168.1.20", "degraded_reason": null,
                "reason": "default-route interface wlan0"
            },
            "zones": [
                { "name": "a.test", "advertised_address": "192.168.1.20", "dns": "applied" },
                { "name": "long.test", "advertised_address": "192.168.1.20", "dns": "applied" }
            ],
            "subsystems": { "dns": {
                "applied_revision": 4, "last_result": "applied", "unit_state": "active"
            }}
        })
    }

    #[test]
    fn a_healthy_daemon_takes_few_lines() {
        assert_eq!(
            text(status()),
            "\
State      ready, up 2h 5m
Daemon     version 0.1.0, revision 4
Address    192.168.1.20 (default-route interface wlan0)
Zones      a.test     applied
           long.test  applied
DNS        applied revision 4, dnsmasq is active"
        );
    }

    #[test]
    fn problems_come_with_advice() {
        let mut status = status();
        status["daemon"]["state"] = "degraded".into();
        status["node"]["advertised_address"] = Value::Null;
        status["zones"] = json!([]);
        status["subsystems"]["dns"] = json!({
            "last_result": "rolled-back", "unit_state": "failed",
            "last_error": { "code": "apply-failed", "message": "bad", "hint": "look there" }
        });
        status["warnings"] = json!([
            { "id": "apply-failed", "message": "dns: bad" },
            { "id": "of-the-future", "message": "new" },
            { "id": "unit-not-active", "message": "dns: the service is failed" }
        ]);
        assert_eq!(
            text(status),
            "\
State      degraded, up 2h 5m
Daemon     version 0.1.0, revision 4
Address    not selected yet
Zones      none configured
DNS        the last apply failed, the previous configuration is in use, dnsmasq is failed
Warnings   dns: bad
           -> look there
           new
           dns: the service is failed
           -> see `systemctl status dnsmasq`"
        );
    }

    #[test]
    fn routes_and_the_proxy_have_their_rows() {
        let mut status = status();
        status["zones"][0]["proxy"] = "failed".into();
        status["zones"][1]["proxy"] = "applied".into();
        status["subsystems"]["proxy"] = json!({
            "last_result": "failed", "unit_state": "failed",
            "last_error": { "code": "apply-failed", "message": "bad", "hint": "see port 80" }
        });
        status["routes"] = json!({ "pending": 2, "failed": 1 });
        status["warnings"] = json!([
            { "id": "apply-failed", "message": "proxy: bad" },
            { "id": "unit-not-active", "message": "proxy: the service is failed" },
            { "id": "caddyfile-unchecked", "message": "cannot check" }
        ]);
        let text = text(status);
        assert!(
            text.contains(
                "\
Zones      a.test     applied, proxy failed
           long.test  applied, proxy applied
DNS        applied revision 4, dnsmasq is active
Proxy      the last apply failed, caddy is failed
Routes     2 pending, 1 failed (`dns-manager doctor` says why)
Warnings   proxy: bad
           -> see port 80
           proxy: the service is failed
           -> see `systemctl status caddy`
           cannot check
           -> "
            ),
            "{text}"
        );
    }

    #[test]
    fn a_host_without_caddy_shows_no_proxy_state_for_its_zones() {
        let mut status = status();
        status["zones"][0]["proxy"] = "not-set-up".into();
        status["subsystems"]["proxy"] = json!({ "last_result": "not-set-up" });
        let text = text(status);
        assert!(text.contains("a.test     applied\n"), "{text}");
        assert!(text.ends_with("Proxy      not set up"), "{text}");
    }

    #[test]
    fn durations_show_two_units() {
        let shown = |seconds| describe_duration(Duration::from_secs(seconds));
        assert_eq!(shown(59), "59s");
        assert_eq!(shown(61), "1m 1s");
        assert_eq!(shown(3600), "1h 0m");
        assert_eq!(shown(90_000), "1d 1h");
    }
}
