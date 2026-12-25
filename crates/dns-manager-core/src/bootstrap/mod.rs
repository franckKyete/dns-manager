//! Host preparation and its reversal.
//!
//! Bootstrap is the only step that changes files outside the daemon's directories. It inspects
//! the host, plans [`Change`]s that can be shown as diffs, and applies them after recording them
//! in a manifest. Teardown plans and applies the way back.
//!
//! Applying runs as root; inspecting and planning write nothing and work without privileges.

mod apply;
mod caddyfile;
mod dnsmasq_conf;
mod files;
mod inspect;
mod manifest;
mod plan;
mod teardown;

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use similar::TextDiff;

pub use apply::apply;
pub use inspect::{
    CaddyAdmin, Conflict, DnsmasqSettings, Inspection, Mention, Package, dnsmasq_settings, inspect,
    packages,
};
pub use plan::{Change, Plan, plan};
pub use teardown::{TeardownPlan, Undo, plan as plan_teardown, teardown};

use crate::accounts::Account;
use crate::dns::validate::SyntaxCheck;
use crate::error::{DaemonError, ErrorCode, Result};
use crate::paths::Paths;
use crate::proxy::adapt::{self, Adapt, CaddyAdapt};
use crate::service::traits::UnitController;
use files::Meta;

const SYNTAX_CHECK_TIMEOUT: Duration = Duration::from_secs(10);

/// The host that bootstrap and teardown work on.
#[derive(Clone)]
pub struct Host {
    pub paths: Paths,
    pub units: Arc<dyn UnitController>,
    /// The user the daemon runs as. `None` if the account does not exist.
    pub service_user: Option<Account>,
    /// Owns the system's files and must run the changes: root, except in tests.
    pub admin: Account,
    pub syntax_check: SyntaxCheck,
    /// Checks the Caddyfile. Never `caddy validate`, which opens log files (ADR-0007).
    pub adapt: Arc<dyn Adapt>,
}

impl Host {
    /// The host this process runs on.
    pub fn system(units: Arc<dyn UnitController>, service_user: Option<Account>) -> Self {
        Self {
            paths: Paths::system(),
            units,
            service_user,
            admin: Account {
                name: "root".into(),
                uid: 0,
                gid: 0,
            },
            syntax_check: SyntaxCheck::new(SYNTAX_CHECK_TIMEOUT),
            adapt: Arc::new(CaddyAdapt::new(SYNTAX_CHECK_TIMEOUT)),
        }
    }

    /// Fails unless this process may change the host.
    pub fn require_admin(&self) -> Result<()> {
        if rustix::process::geteuid().as_raw() == self.admin.uid {
            return Ok(());
        }
        Err(
            DaemonError::new(ErrorCode::Forbidden, "changing this host needs root")
                .with_hint("run it with sudo, or add `--dry-run` to only see the changes"),
        )
    }

    fn path(&self, target: Target) -> PathBuf {
        self.paths.host(target.as_str())
    }

    fn admin_meta(&self) -> Meta {
        Meta {
            uid: self.admin.uid,
            gid: self.admin.gid,
            mode: 0o755,
        }
    }
}

/// A location that bootstrap may change. There are no others, whatever a manifest says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Target {
    #[serde(rename = "/etc/dnsmasq.conf")]
    DnsmasqConf,
    #[serde(rename = "/etc/dnsmasq.d")]
    DropInParent,
    /// The Managed Directory of dnsmasq.
    #[serde(rename = "/etc/dnsmasq.d/dns-manager")]
    ManagedDir,
    #[serde(rename = "/etc/dnsmasq.d/dns-manager/dns-manager.conf")]
    DropIn,
    #[serde(rename = "/var/lib/dns-manager")]
    StateDir,
    #[serde(rename = "/etc/caddy")]
    CaddyDir,
    #[serde(rename = "/etc/caddy/Caddyfile")]
    Caddyfile,
    /// The Managed Directory of Caddy.
    #[serde(rename = "/etc/caddy/dns-manager")]
    CaddyManagedDir,
    /// The copy of the Caddyfile that is checked before the edit goes live. It never exists under
    /// this name, only under the temporary one next to it, like the next one.
    #[serde(rename = "/etc/caddy/Caddyfile.check")]
    CaddyfileCheck,
    /// The sample site that the check imports.
    #[serde(rename = "/etc/caddy/dns-manager-sample")]
    CaddySample,
}

impl Target {
    /// The absolute path on a real host.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DnsmasqConf => "/etc/dnsmasq.conf",
            Self::DropInParent => "/etc/dnsmasq.d",
            Self::ManagedDir => "/etc/dnsmasq.d/dns-manager",
            Self::DropIn => "/etc/dnsmasq.d/dns-manager/dns-manager.conf",
            Self::StateDir => "/var/lib/dns-manager",
            Self::CaddyDir => "/etc/caddy",
            Self::Caddyfile => adapt::CADDYFILE,
            Self::CaddyManagedDir => "/etc/caddy/dns-manager",
            Self::CaddyfileCheck => "/etc/caddy/Caddyfile.check",
            Self::CaddySample => "/etc/caddy/dns-manager-sample",
        }
    }

    const fn is_dir(self) -> bool {
        matches!(
            self,
            Self::DropInParent
                | Self::ManagedDir
                | Self::StateDir
                | Self::CaddyDir
                | Self::CaddyManagedDir
        )
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A unified diff of one file. `None` stands for a file that does not exist.
fn unified_diff(target: Target, before: Option<&[u8]>, after: Option<&[u8]>) -> String {
    let name = |contents: Option<&[u8]>| contents.map_or("/dev/null", |_| target.as_str());
    let text = |contents: Option<&[u8]>| {
        String::from_utf8_lossy(contents.unwrap_or_default()).into_owned()
    };
    let (old, new) = (text(before), text(after));
    TextDiff::from_lines(&old, &new)
        .unified_diff()
        .header(name(before), name(after))
        .to_string()
}

pub(crate) fn sha256_hex(contents: &[u8]) -> String {
    hex::encode(Sha256::digest(contents))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::DropInFiles;

    #[test]
    fn targets_match_the_paths_of_the_daemon() {
        let paths = Paths::system();
        assert_eq!(paths.dnsmasq_dir, paths.host(Target::ManagedDir.as_str()));
        assert_eq!(paths.state_dir, paths.host(Target::StateDir.as_str()));
        let live = DropInFiles::new(&paths).live();
        assert_eq!(live, paths.host(Target::DropIn.as_str()));
        assert_eq!(
            paths.caddy_dir,
            paths.host(Target::CaddyManagedDir.as_str())
        );
        for target in [
            Target::DnsmasqConf,
            Target::DropInParent,
            Target::ManagedDir,
            Target::DropIn,
            Target::StateDir,
            Target::CaddyDir,
            Target::Caddyfile,
            Target::CaddyManagedDir,
            Target::CaddyfileCheck,
            Target::CaddySample,
        ] {
            assert_eq!(serde_json::to_value(target).unwrap(), target.as_str());
        }
    }
}
