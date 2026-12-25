//! Watching the network, and when a different Advertised Address counts.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::path::Path;
use std::time::Duration;

use async_trait::async_trait;
use tokio::task::spawn_blocking;
use tokio::time::Instant;

use crate::config::NetworkConfig;
use crate::diagnostics::status::AddressFacts;
use crate::error::{DaemonError, ErrorCode, Result};
use crate::net::{NetworkSnapshot, Selection, listening, select};

/// Where the Reconciler gets its network facts from.
#[async_trait]
pub trait NetworkSource: Send + Sync {
    async fn capture(&self) -> Result<NetworkSnapshot>;

    /// The TCP ports that something on this host listens on. None, unless the source can tell.
    async fn listening_ports(&self) -> Result<BTreeSet<u16>> {
        Ok(BTreeSet::new())
    }
}

/// The network state of this machine.
#[derive(Debug, Clone, Copy, Default)]
pub struct KernelNetwork;

#[async_trait]
impl NetworkSource for KernelNetwork {
    async fn capture(&self) -> Result<NetworkSnapshot> {
        NetworkSnapshot::capture().await
    }

    async fn listening_ports(&self) -> Result<BTreeSet<u16>> {
        let read = spawn_blocking(|| listening::tcp_ports(Path::new("/proc"))).await;
        let failed = |problem: &dyn std::fmt::Display| {
            let message = format!("cannot see which ports are in use: {problem}");
            DaemonError::new(ErrorCode::Internal, message)
        };
        read.map_err(|error| failed(&error))?
            .map_err(|error| failed(&error))
    }
}

/// The latest network facts, and the address change that has yet to prove itself.
#[derive(Debug, Default)]
pub(super) struct AddressWatch {
    snapshot: Option<NetworkSnapshot>,
    /// A new address, and when it was first seen.
    pending: Option<(Ipv4Addr, Instant)>,
}

impl AddressWatch {
    pub(super) fn record(&mut self, snapshot: NetworkSnapshot) {
        self.snapshot = Some(snapshot);
    }

    /// The address for the latest facts. `None` if there are none, and `config` does not settle it
    /// either.
    pub(super) fn select(&self, config: &NetworkConfig) -> Option<Selection> {
        if config.advertised_address.is_some() {
            return Some(select(&NetworkSnapshot::default(), config));
        }
        Some(select(self.snapshot.as_ref()?, config))
    }

    /// Whether `address`, as just selected, can be used: it is the `current` one, or every
    /// selection of the last `debounce` agreed on it.
    pub(super) fn is_settled(
        &mut self,
        address: Ipv4Addr,
        current: Option<Ipv4Addr>,
        debounce: Duration,
        now: Instant,
    ) -> bool {
        let since = match self.pending {
            Some((pending, since)) if pending == address => since,
            _ => now,
        };
        let settled = current == Some(address) || now >= since + debounce;
        self.pending = (!settled).then_some((address, since));
        settled
    }

    /// When to look again to confirm a change.
    pub(super) fn confirm_at(&self, debounce: Duration) -> Option<Instant> {
        self.pending.map(|(_, since)| since + debounce)
    }

    /// Forgets the unconfirmed change. The next different selection starts a new wait.
    pub(super) fn start_over(&mut self) {
        self.pending = None;
    }
}

/// Whether [`select`] follows the same rules for both.
pub(super) fn same_policy(a: &NetworkConfig, b: &NetworkConfig) -> bool {
    a.advertised_address == b.advertised_address
        && a.advertised_interface == b.advertised_interface
        && a.include_interfaces == b.include_interfaces
        && a.exclude_interfaces == b.exclude_interfaces
}

pub(super) fn facts(selection: &Selection) -> AddressFacts {
    AddressFacts {
        address: selection.address,
        reason: selection.reason.to_string(),
        degraded: selection.degraded.clone(),
        notice: selection.notice.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_change_must_hold_for_the_whole_debounce_interval() {
        let [a, b, c] = [1, 2, 3].map(|last| Ipv4Addr::new(192, 0, 2, last));
        let debounce = Duration::from_secs(2);
        let start = Instant::now();
        let mut watch = AddressWatch::default();
        let mut settled = |address, at| {
            let now = start + Duration::from_secs(at);
            watch.is_settled(address, Some(a), debounce, now)
        };
        assert!(settled(a, 0));
        assert!(!settled(b, 1));
        assert!(!settled(b, 2));
        // Another address, or the old one, starts over.
        assert!(!settled(c, 3));
        assert!(!settled(b, 4));
        assert!(settled(a, 5));
        assert!(!settled(b, 6));
        assert!(settled(b, 8));
        assert!(watch.is_settled(c, Some(b), Duration::ZERO, start));
        assert_eq!(watch.confirm_at(debounce), None);
    }
}
