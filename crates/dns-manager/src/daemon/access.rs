//! Who may use the control socket, and for what (ADR-0003).

use std::sync::Arc;
use std::time::Duration;

use dns_manager_core::accounts;
use dns_manager_core::config::Config;
use dns_manager_core::error::{DaemonError, ErrorCode, Result};
use tokio::net::unix::UCred;
use tokio::sync::watch;
use tokio::time::timeout;

/// A name service such as LDAP may hang.
pub const LOOKUP_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Reads, and later manages its own Routes.
    Standard,
    /// Changes the daemon itself.
    Admin,
}

/// Decides by the ids that the kernel reports for a caller, and by the groups of its user.
///
/// The groups are looked up for each request, so a removed member loses access at once.
#[derive(Debug, Clone)]
pub struct Access {
    socket_group: String,
    config: watch::Receiver<Arc<Config>>,
}

impl Access {
    /// `socket_group` is the one the socket was created for, while the admin group follows the
    /// configuration.
    pub fn new(socket_group: String, config: watch::Receiver<Arc<Config>>) -> Self {
        Self {
            socket_group,
            config,
        }
    }

    /// Fails unless the caller has the role. An admin has both. If a lookup fails, the caller is
    /// taken for a stranger.
    pub async fn require(&self, role: Role, caller: UCred) -> Result<()> {
        if caller.uid() == 0 {
            return Ok(());
        }
        let admin_group = self.config.borrow().access.admin_group.clone();
        if role == Role::Standard && is_member(caller, &self.socket_group).await {
            return Ok(());
        }
        if is_member(caller, &admin_group).await {
            return Ok(());
        }
        let (message, group) = match role {
            Role::Standard => ("you may not use the control socket", &self.socket_group),
            Role::Admin => ("only an administrator may do this", &admin_group),
        };
        Err(
            DaemonError::new(ErrorCode::Forbidden, message).with_hint(format!(
                "run it with sudo, or as a member of the group `{group}`"
            )),
        )
    }
}

async fn is_member(caller: UCred, group: &str) -> bool {
    let lookup = accounts::is_member(caller.uid(), caller.gid(), group);
    match timeout(LOOKUP_TIMEOUT, lookup).await {
        Ok(Ok(is_member)) => is_member,
        Ok(Err(error)) => {
            tracing::warn!(%error, uid = caller.uid(), group, "cannot check a caller");
            false
        }
        Err(_) => {
            tracing::warn!(uid = caller.uid(), group, "checking a caller took too long");
            false
        }
    }
}
