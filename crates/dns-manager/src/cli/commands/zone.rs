//! `dns-manager zone add`, `zone remove`, and `zone list`.

use std::fmt::Write as _;
use std::process::ExitCode;

use dns_manager_core::domain::hostname::Hostname;
use dns_manager_core::domain::zone::{TlsMode, ZoneSource};
use dns_manager_core::error::{DaemonError, ErrorCode, Result};
use dns_manager_core::paths::Paths;

use crate::api::{self, ZoneList, ZoneRemovalReport, ZoneReport, ZoneRequest};
use crate::cli::args::{ZoneAddArgs, ZoneArgs, ZoneCommand, ZoneRemoveArgs};
use crate::cli::{client, output};

pub fn run(args: &ZoneArgs, paths: &Paths) -> ExitCode {
    match &args.command {
        ZoneCommand::Add(args) => output::reply(args.json, add(args, paths), added),
        ZoneCommand::Remove(args) => output::reply(args.json, remove(args, paths), removed),
        ZoneCommand::List(args) => output::reply(args.json, client::get(paths, api::ZONES), table),
    }
}

fn add(args: &ZoneAddArgs, paths: &Paths) -> Result<client::Reply> {
    let path = args.wait.params().append_to(&zone_path(&args.name)?);
    let tls = args.tls.as_deref().map(|mode| match mode {
        "http-only" => TlsMode::HttpOnly,
        _ => TlsMode::Internal,
    });
    let body = serde_json::to_string(&ZoneRequest { tls }).map_err(|error| {
        let message = format!("cannot serialize the request: {error}");
        DaemonError::new(ErrorCode::Internal, message)
    })?;
    client::put(paths, &path, body, args.wait.limit())
}

fn remove(args: &ZoneRemoveArgs, paths: &Paths) -> Result<client::Reply> {
    let path = args.wait.params().append_to(&zone_path(&args.name)?);
    client::delete(paths, &path, args.wait.limit())
}

/// Checked here, so that nothing odd gets into a path.
fn zone_path(name: &str) -> Result<String> {
    let name: Hostname = name.parse().map_err(|reason| {
        let message = format!("invalid Zone name: {reason}");
        DaemonError::new(ErrorCode::InvalidHostname, message)
    })?;
    Ok(api::zone(name.as_str()))
}

fn mode(tls: TlsMode) -> &'static str {
    match tls {
        TlsMode::Internal => "internal",
        TlsMode::HttpOnly => "http-only",
    }
}

fn source(source: ZoneSource) -> &'static str {
    match source {
        ZoneSource::Config => "config.toml",
        ZoneSource::Runtime => "zone add",
        ZoneSource::Unknown => "unknown",
    }
}

fn added(report: &ZoneReport) -> String {
    let (name, tls) = (&report.zone.name, mode(report.zone.tls));
    let mut text = if report.changed {
        format!("{name} is added ({tls}).")
    } else {
        format!("{name} is a Zone already ({tls}).")
    };
    if !report.applied {
        text.push_str(" It is not applied yet: see `dns-manager status`.");
    }
    text
}

fn removed(report: &ZoneRemovalReport) -> String {
    let name = &report.name;
    let mut text = if report.removed {
        format!("{name} is removed. Routes in it are kept, and are not served without it.")
    } else {
        format!("{name} was not a Zone.")
    };
    if !report.applied {
        text.push_str(" It is not applied yet: see `dns-manager status`.");
    }
    text
}

fn table(list: &ZoneList) -> String {
    if list.zones.is_empty() {
        return "No Zones.".to_owned();
    }
    let names = list.zones.iter().map(|zone| zone.name.as_str().len());
    let width = names.fold("ZONE".len(), usize::max);
    let mut text = format!("{:<width$}  TLS        SOURCE", "ZONE");
    for zone in &list.zones {
        let (name, tls) = (zone.name.as_str(), mode(zone.tls));
        let _ = write!(text, "\n{name:<width$}  {tls:<9}  {}", source(zone.source));
    }
    text
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn zones_are_listed_with_where_they_come_from() {
        let list = json!({ "zones": [
            { "name": "a.test", "tls": "internal", "source": "config" },
            { "name": "longer.test", "tls": "http-only", "source": "runtime" },
        ] });
        let list: ZoneList = serde_json::from_value(list).unwrap();
        assert_eq!(
            table(&list),
            "ZONE         TLS        SOURCE\n\
             a.test       internal   config.toml\n\
             longer.test  http-only  zone add"
        );
        assert_eq!(table(&ZoneList { zones: Vec::new() }), "No Zones.");
    }
}
