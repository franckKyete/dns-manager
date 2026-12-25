//! `dns-manager register`.

use std::process::ExitCode;

use dns_manager_core::domain::upstream::Scheme;
use dns_manager_core::error::{DaemonError, ErrorCode, Result};
use dns_manager_core::paths::Paths;
use serde_json::{Value, json};

use crate::api::{self, RegisterRequest, RouteReport, UpstreamRequest};
use crate::cli::args::{BindingArgs, RegisterArgs};
use crate::cli::{client, output, routes};

pub fn run(args: &RegisterArgs, paths: &Paths) -> ExitCode {
    let reply = send(args, paths);
    output::reply(args.json, reply, describe)
}

fn send(args: &RegisterArgs, paths: &Paths) -> Result<client::Reply> {
    let hostname = routes::hostname(&args.hostname)?;
    let body = serde_json::to_string(&request(args)?).map_err(|error| {
        let message = format!("cannot serialize the request: {error}");
        DaemonError::new(ErrorCode::Internal, message)
    })?;
    let path = args.wait.params().append_to(&api::route(hostname.as_str()));
    client::put(paths, &path, body, args.wait.limit())
}

fn request(args: &RegisterArgs) -> Result<RegisterRequest> {
    let upstream = match (&args.upstream, args.port) {
        (Some(url), _) => Some(upstream(url)?),
        (None, Some(port)) => Some(UpstreamRequest {
            scheme: Scheme::Http,
            host: "localhost".into(),
            port,
        }),
        (None, None) if args.allocate_port => None,
        (None, None) => return Err(invalid("an Upstream is missing")),
    };
    Ok(RegisterRequest {
        upstream,
        allocate_port: args.allocate_port,
        label: args.label.clone(),
        wildcard: args.wildcard,
        insecure_upstream_tls: args.insecure_upstream_tls,
        host_header: args.host_header.clone(),
        allow_remote_upstream: args.allow_remote,
        override_owner: args.override_owner,
        bindings: bindings(&args.bindings),
        pinned: args.bindings.pin.then_some(true),
    })
}

fn bindings(args: &BindingArgs) -> Option<Value> {
    let mut bindings = Vec::new();
    if let Some(ttl) = &args.lease {
        bindings.push(json!({ "type": "lease", "ttl": ttl }));
    }
    if let Some(pid) = args.bind_pid {
        bindings.push(json!({ "type": "pid", "pid": pid }));
    }
    if let Some(path) = &args.bind_path {
        bindings.push(json!({ "type": "path", "path": path.to_string_lossy() }));
    }
    (!bindings.is_empty()).then(|| bindings.into())
}

/// Takes `http://host:port` or `https://host:port` apart. What the host may be is for the daemon
/// to say.
fn upstream(url: &str) -> Result<UpstreamRequest> {
    let wrong = || {
        invalid(format!(
            "`{url}` is not an Upstream: give `http://<host>:<port>` or `https://<host>:<port>`, \
             without a path"
        ))
    };
    let (scheme, rest) = url.split_once("://").ok_or_else(wrong)?;
    let (scheme, usual_port) = match scheme.to_ascii_lowercase().as_str() {
        "http" => (Scheme::Http, 80),
        "https" => (Scheme::Https, 443),
        _ => return Err(wrong()),
    };
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.contains(['/', '?', '#', '@']) {
        return Err(wrong());
    }
    // The colons of an IPv6 address are inside its brackets.
    let (host, port) = match authority.strip_prefix('[') {
        Some(bracketed) => {
            let (host, after) = bracketed.split_once(']').ok_or_else(wrong)?;
            let port = match after {
                "" => None,
                _ => Some(after.strip_prefix(':').ok_or_else(wrong)?),
            };
            (host, port)
        }
        None => match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        },
    };
    let port = match port {
        None => usual_port,
        Some(port) => port
            .parse()
            .ok()
            .filter(|port| *port != 0)
            .ok_or_else(wrong)?,
    };
    if host.is_empty() {
        return Err(wrong());
    }
    Ok(UpstreamRequest {
        scheme,
        host: host.to_owned(),
        port,
    })
}

fn invalid(message: impl Into<String>) -> DaemonError {
    DaemonError::new(ErrorCode::InvalidRequest, message)
}

fn describe(route: &RouteReport) -> String {
    let (hostname, upstream) = (&route.hostname, routes::url(&route.route.upstream));
    if route.applied {
        format!("{hostname} -> {upstream} is served.")
    } else {
        format!(
            "{hostname} -> {upstream} is stored at revision {}, and not served yet.\n\
             Follow up with `dns-manager get {hostname}`.",
            route.route.revision
        )
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;
    use crate::cli::args::{Cli, Command};

    #[test]
    fn an_upstream_url_has_a_scheme_a_host_and_a_port() {
        for (url, scheme, host, port) in [
            ("http://localhost:3005", Scheme::Http, "localhost", 3005),
            ("HTTPS://nas.lan:8443/", Scheme::Https, "nas.lan", 8443),
            ("http://[::1]:3000", Scheme::Http, "::1", 3000),
            ("http://[fd00::2]", Scheme::Http, "fd00::2", 80),
            ("https://10.0.0.1", Scheme::Https, "10.0.0.1", 443),
        ] {
            let parsed = upstream(url).unwrap();
            assert_eq!(
                (parsed.scheme, parsed.host.as_str(), parsed.port),
                (scheme, host, port),
                "{url}"
            );
        }
        for url in [
            "localhost:3005",
            "ftp://localhost:21",
            "http://",
            "http://:80",
            "http://localhost:0",
            "http://localhost:65536",
            "http://localhost:x",
            "http://localhost:3000/api",
            "http://localhost:3000?a",
            "http://user@localhost:3000",
            "http://::1:3000",
            "http://[::1",
            "http://[::1]3000",
        ] {
            assert_eq!(
                upstream(url).unwrap_err().code,
                ErrorCode::InvalidRequest,
                "{url}"
            );
        }
    }

    #[test]
    fn an_allocated_port_replaces_the_upstream() {
        let parse = |args: &[&str]| {
            let line = ["dns-manager", "register", "a.test"].iter().chain(args);
            Cli::try_parse_from(line)
        };
        let Command::Register(args) = parse(&["--allocate-port"]).unwrap().command else {
            panic!("not register");
        };
        let request = request(&args).unwrap();
        assert_eq!((request.upstream, request.allocate_port), (None, true));
        assert!(parse(&["--allocate-port", "--port", "3005"]).is_err());
        assert!(parse(&[]).is_err());
    }
}
