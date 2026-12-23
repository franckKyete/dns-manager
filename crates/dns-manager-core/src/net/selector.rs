//! Pure selection of the Advertised Address.

use std::fmt;
use std::net::Ipv4Addr;

use super::classify::candidates;
use super::snapshot::{AddressInfo, LinkInfo, NetworkSnapshot};
use crate::config::NetworkConfig;

/// The Advertised Address and why it was chosen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selection {
    pub address: Ipv4Addr,
    pub reason: SelectionReason,
    /// Set exactly when the address is loopback, so other devices cannot use it.
    pub degraded: Option<String>,
    /// A problem with the configured interface, whatever address was chosen in the end.
    pub notice: Option<String>,
}

/// The rule that produced an address. Displays as the text that status and doctor show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelectionReason {
    ConfiguredOverride,
    DefaultRoute { interface: String },
    FirstPrivate { interface: String },
    NoLanAddress,
}

impl fmt::Display for SelectionReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConfiguredOverride => f.write_str("configured override"),
            Self::DefaultRoute { interface } => write!(f, "default-route interface {interface}"),
            Self::FirstPrivate { interface } => {
                write!(f, "fallback: first private address on {interface}")
            }
            Self::NoLanAddress => write!(f, "degraded: {NO_LAN_ADDRESS}"),
        }
    }
}

const NO_LAN_ADDRESS: &str = "no LAN address";

/// Selects the Advertised Address by the priorities of ADR-0004.
///
/// If the configured interface has no usable address, the automatic rules apply and `notice` says
/// so.
pub fn select(snapshot: &NetworkSnapshot, config: &NetworkConfig) -> Selection {
    if let Some(address) = config.advertised_address {
        return configured(address, None);
    }
    let Some(name) = &config.advertised_interface else {
        return select_automatically(snapshot, config);
    };
    match configured_interface(snapshot, name) {
        Ok(selection) => selection,
        Err(problem) => {
            let mut selection = select_automatically(snapshot, config);
            selection.notice = Some(problem);
            selection
        }
    }
}

fn configured(address: Ipv4Addr, notice: Option<String>) -> Selection {
    Selection {
        address,
        reason: SelectionReason::ConfiguredOverride,
        degraded: address
            .is_loopback()
            .then(|| format!("configured address {address} is loopback")),
        notice,
    }
}

/// The administrator's choice holds for virtual and excluded interfaces too, and survives an
/// unplugged cable. An interface that is down does not even accept local connections.
fn configured_interface(snapshot: &NetworkSnapshot, name: &str) -> Result<Selection, String> {
    let link = snapshot
        .links
        .iter()
        .find(|link| link.name == name)
        .ok_or_else(|| format!("configured interface {name} does not exist"))?;
    if !link.up {
        return Err(format!("configured interface {name} is down"));
    }
    let address = primary(snapshot, link, |address| {
        link.loopback || is_lan_address(address)
    })
    .ok_or_else(|| format!("configured interface {name} has no usable IPv4 address"))?;
    let notice = (!link.carrier).then(|| format!("configured interface {name} has no carrier"));
    Ok(configured(address, notice))
}

fn select_automatically(snapshot: &NetworkSnapshot, config: &NetworkConfig) -> Selection {
    let candidates = candidates(snapshot, config);

    // A VPN that owns the best default route is no candidate, so the next route counts.
    let mut routes: Vec<_> = snapshot.default_routes.iter().collect();
    routes.sort_by_key(|route| (route.metric, route.link));
    let by_route = routes.into_iter().find_map(|route| {
        let link = candidates.iter().find(|link| link.index == route.link)?;
        let address = primary(snapshot, link, is_lan_address)?;
        let interface = link.name.clone();
        Some((address, SelectionReason::DefaultRoute { interface }))
    });

    let (address, reason) = by_route
        .or_else(|| {
            candidates.iter().find_map(|link| {
                let address = primary(snapshot, link, |address| {
                    is_lan_address(address) && address.address.is_private()
                })?;
                let interface = link.name.clone();
                Some((address, SelectionReason::FirstPrivate { interface }))
            })
        })
        .unwrap_or((Ipv4Addr::LOCALHOST, SelectionReason::NoLanAddress));
    let degraded = (reason == SelectionReason::NoLanAddress).then(|| NO_LAN_ADDRESS.to_owned());
    Selection {
        address,
        reason,
        degraded,
        notice: None,
    }
}

/// The first settled address of `link` that is `usable`, in kernel order.
///
/// A secondary address counts only if there is no other, for example while the primary one is
/// deprecated.
fn primary(
    snapshot: &NetworkSnapshot,
    link: &LinkInfo,
    usable: impl Fn(&AddressInfo) -> bool,
) -> Option<Ipv4Addr> {
    snapshot
        .addresses
        .iter()
        .filter(|address| address.link == link.index)
        .filter(|address| !address.tentative && !address.deprecated)
        .filter(|address| usable(address))
        .min_by_key(|address| address.secondary)
        .map(|address| address.address)
}

/// Whether other devices on the network could use the address. A self-assigned 169.254.0.0/16
/// address usually means that DHCP failed.
fn is_lan_address(info: &AddressInfo) -> bool {
    let address = info.address;
    !info.local_scope
        && !address.is_loopback()
        && !address.is_link_local()
        && !address.is_unspecified()
}
