//! The check of the user's Caddyfile with the import line, before that line goes live.
//!
//! While the Managed Directory is empty, a Caddyfile with a single site without braces accepts the
//! line, and breaks once the first Route is imported. So the check imports a sample site in its
//! place, and requires that site in what `caddy adapt` makes of the whole. It never runs
//! `caddy validate`, which opens log files and would leave some behind that Caddy cannot write to.
//!
//! The Caddyfile may hold secrets: both files of the check are readable by root alone and removed,
//! and nothing `caddy` prints is repeated.

use std::path::Path;

use super::apply::{changed_meanwhile, missing};
use super::dnsmasq_conf::with_line;
use super::files::{Dir, Meta};
use super::{Host, Target};
use crate::domain::zone::TlsMode;
use crate::error::{DaemonError, ErrorCode, Result};
use crate::proxy::adapt::{AdaptError, IMPORT_LINE};
use crate::proxy::collisions::UserSites;

/// What whoever adds the line by hand has to see to first: nothing checks it then.
pub(super) const BRACE_FIRST: &str =
    "if it holds a single site without braces, put braces around that site first";

/// The top-level name `invalid` is reserved, so no real site can have this one.
const SAMPLE_HOST: &str = "dns-manager-check.invalid";

/// Fails unless Caddy keeps the sites of the Caddy file apart from those of `before`.
pub(super) async fn check(host: &Host, before: &[u8]) -> Result<()> {
    let caddyfile = host.path(Target::Caddyfile);
    let Some((dir, name)) = Dir::parent_of(&caddyfile)? else {
        return Err(missing(Target::Caddyfile));
    };
    if dir
        .read(&name)?
        .is_none_or(|(current, _)| current != before)
    {
        return Err(changed_meanwhile(Target::Caddyfile));
    }
    // Next to the Caddyfile, so that its relative imports mean the same.
    let private = Meta {
        uid: host.admin.uid,
        gid: host.admin.gid,
        mode: 0o600,
    };
    let sample_name = host.path(Target::CaddySample);
    let sample_name = sample_name.file_name().unwrap_or_default();
    let site = format!("http://{SAMPLE_HOST} {{\n}}\n");
    let sample = dir.stage(sample_name, site.as_bytes(), private)?;
    let import = format!("import {}", sample.path().display());
    let copy_name = host.path(Target::CaddyfileCheck);
    let copy_name = copy_name.file_name().unwrap_or_default();
    let copy = dir.stage(copy_name, &with_line(before, &import), private)?;

    let rejected = match adapt(host, &copy.path()).await {
        Ok(json) => {
            let sites = UserSites::from_adapted(&json);
            if sites.is_ok_and(|sites| sites.serves(SAMPLE_HOST, TlsMode::HttpOnly)) {
                return Ok(());
            }
            None
        }
        Err(AdaptError::Failed(error)) => return Err(error),
        Err(rejected @ AdaptError::Rejected(_)) => Some(rejected),
    };
    drop(copy);
    // Tells a Caddyfile that only breaks with the import apart from one that is broken already.
    if let Some(rejected) = rejected {
        let alone = dir.stage(copy_name, before, private)?;
        match adapt(host, &alone.path()).await {
            Ok(_) => {}
            Err(AdaptError::Failed(error)) => return Err(error),
            Err(AdaptError::Rejected(_)) => {
                let caddyfile = Target::Caddyfile;
                return Err(refused(
                    &format!("{caddyfile} is unchanged: {rejected}, with or without the new line"),
                    &format!(
                        "see why with `sudo caddy adapt --config {caddyfile}` and repair it, or, \
                         if only caddy.service can read it, add this line yourself: {IMPORT_LINE} \
                         ({BRACE_FIRST})"
                    ),
                ));
            }
        }
    }
    Err(refused(
        &format!(
            "{} is unchanged: Caddy would not read the sites that it imports",
            Target::Caddyfile
        ),
        "if it holds a single site without braces, put braces around that site, as in \
         `example.com { ... }`, and run bootstrap again",
    ))
}

async fn adapt(host: &Host, copy: &Path) -> std::result::Result<Vec<u8>, AdaptError> {
    host.adapt.adapt(copy).await
}

fn refused(problem: &str, hint: &str) -> DaemonError {
    DaemonError::new(ErrorCode::ApplyFailed, problem).with_hint(hint)
}
