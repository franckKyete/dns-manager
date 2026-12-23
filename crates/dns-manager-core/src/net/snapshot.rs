//! One-shot netlink snapshot of links, addresses, and routes.

use std::net::{IpAddr, Ipv4Addr};

use futures::TryStreamExt;
use netlink_packet_route::AddressFamily;
use netlink_packet_route::address::{AddressAttribute, AddressFlags, AddressMessage, AddressScope};
use netlink_packet_route::link::{
    LinkAttribute, LinkFlags, LinkInfo as InfoAttribute, LinkMessage,
};
use netlink_packet_route::route::{RouteAttribute, RouteHeader, RouteMessage, RouteType};
use rtnetlink::RouteMessageBuilder;

use crate::error::{DaemonError, ErrorCode, Result};

/// The kernel's IPv4 network state at one moment.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NetworkSnapshot {
    pub links: Vec<LinkInfo>,
    /// In kernel order, which decides which address of a link is the primary one.
    pub addresses: Vec<AddressInfo>,
    pub default_routes: Vec<DefaultRoute>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkInfo {
    pub index: u32,
    pub name: String,
    /// `IFLA_INFO_KIND`, for example `bridge`. Network cards, Wi-Fi included, have none.
    pub kind: Option<String>,
    /// Administratively up.
    pub up: bool,
    pub carrier: bool,
    pub loopback: bool,
    pub point_to_point: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressInfo {
    /// Index of the link that has the address.
    pub link: u32,
    pub address: Ipv4Addr,
    pub secondary: bool,
    pub tentative: bool,
    pub deprecated: bool,
    /// The kernel considers the address valid only on this host or link.
    pub local_scope: bool,
}

/// An IPv4 default route of the main routing table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultRoute {
    /// Index of the link that packets leave through.
    pub link: u32,
    /// The kernel prefers the lowest.
    pub metric: u32,
}

impl NetworkSnapshot {
    /// Reads the current state from the kernel. Needs a Tokio runtime but no privileges.
    ///
    /// The kernel answers the three queries separately, so a change in between can leave an
    /// address or route without its link. Consumers must ignore those; the next snapshot is
    /// consistent again.
    pub async fn capture() -> Result<Self> {
        let (connection, handle, _) = rtnetlink::new_connection()
            .map_err(|error| DaemonError::io("cannot open a netlink socket", &error))?;
        // Ends by itself once `handle` and its requests are dropped.
        tokio::spawn(connection);

        let links = handle
            .link()
            .get()
            .execute()
            .try_filter_map(async |message| Ok(parse_link(message)))
            .try_collect()
            .await
            .map_err(|error| query_failed("links", &error))?;

        let mut request = handle.address().get();
        request.message_mut().header.family = AddressFamily::Inet;
        let addresses = request
            .execute()
            .try_filter_map(async |message| Ok(parse_address(&message)))
            .try_collect()
            .await
            .map_err(|error| query_failed("addresses", &error))?;

        let query = RouteMessageBuilder::<Ipv4Addr>::new().build();
        let routes: Vec<Vec<DefaultRoute>> = handle
            .route()
            .get(query)
            .execute()
            .map_ok(|message| parse_default_route(&message))
            .try_collect()
            .await
            .map_err(|error| query_failed("routes", &error))?;

        Ok(Self {
            links,
            addresses,
            default_routes: routes.into_iter().flatten().collect(),
        })
    }
}

fn query_failed(what: &str, error: &rtnetlink::Error) -> DaemonError {
    DaemonError::new(
        ErrorCode::Internal,
        format!("cannot list network {what}: {error}"),
    )
}

fn parse_link(message: LinkMessage) -> Option<LinkInfo> {
    let flags = message.header.flags;
    let mut name = None;
    let mut kind = None;
    let mut carrier = flags.contains(LinkFlags::LowerUp);
    for attribute in message.attributes {
        match attribute {
            LinkAttribute::IfName(value) => name = Some(value),
            LinkAttribute::Carrier(value) => carrier = value != 0,
            LinkAttribute::LinkInfo(infos) => {
                kind = infos.iter().find_map(|info| match info {
                    InfoAttribute::Kind(kind) => Some(kind.to_string()),
                    _ => None,
                });
            }
            _ => {}
        }
    }
    Some(LinkInfo {
        index: message.header.index,
        name: name?,
        kind,
        up: flags.contains(LinkFlags::Up),
        carrier,
        loopback: flags.contains(LinkFlags::Loopback),
        point_to_point: flags.contains(LinkFlags::Pointopoint),
    })
}

fn parse_address(message: &AddressMessage) -> Option<AddressInfo> {
    let mut local = None;
    let mut peer = None;
    // The attribute supersedes the header, which has room for eight flags only.
    let mut flags = AddressFlags::from_bits_retain(message.header.flags.bits().into());
    for attribute in &message.attributes {
        match attribute {
            AddressAttribute::Local(IpAddr::V4(address)) => local = Some(*address),
            // On a point-to-point link this is the other end.
            AddressAttribute::Address(IpAddr::V4(address)) => peer = Some(*address),
            AddressAttribute::Flags(value) => flags = *value,
            _ => {}
        }
    }
    Some(AddressInfo {
        link: message.header.index,
        address: local.or(peer)?,
        secondary: flags.contains(AddressFlags::Secondary),
        tentative: flags.contains(AddressFlags::Tentative),
        deprecated: flags.contains(AddressFlags::Deprecated),
        local_scope: matches!(
            message.header.scope,
            AddressScope::Link | AddressScope::Host | AddressScope::Nowhere
        ),
    })
}

/// Returns one entry per next hop, and none unless this is an IPv4 default route of the main
/// table.
///
/// `wg-quick` and NetworkManager keep the default route of a WireGuard VPN in a table of its own
/// and leave the LAN's in the main table, which makes the other tables irrelevant here.
fn parse_default_route(message: &RouteMessage) -> Vec<DefaultRoute> {
    let header = &message.header;
    let mut table = u32::from(header.table);
    let mut metric = 0;
    let mut links = Vec::new();
    for attribute in &message.attributes {
        match attribute {
            RouteAttribute::Table(value) => table = *value,
            RouteAttribute::Priority(value) => metric = *value,
            RouteAttribute::Oif(index) => links.push(*index),
            RouteAttribute::MultiPath(hops) => {
                links.extend(hops.iter().map(|hop| hop.interface_index));
            }
            _ => {}
        }
    }
    let is_default = header.address_family == AddressFamily::Inet
        && header.destination_prefix_length == 0
        && header.kind == RouteType::Unicast
        && table == u32::from(RouteHeader::RT_TABLE_MAIN);
    if !is_default {
        return Vec::new();
    }
    let route = |link| DefaultRoute { link, metric };
    links.into_iter().map(route).collect()
}

#[cfg(test)]
mod tests {
    use netlink_packet_route::address::AddressHeaderFlags;
    use netlink_packet_route::link::InfoKind;
    use netlink_packet_route::route::RouteNextHop;

    use super::*;

    fn link_message(flags: LinkFlags, attributes: Vec<LinkAttribute>) -> LinkMessage {
        let mut message = LinkMessage::default();
        message.header.index = 7;
        message.header.flags = flags;
        message.attributes = attributes;
        message
    }

    #[test]
    fn a_network_card_has_no_kind() {
        let message = link_message(
            LinkFlags::Up | LinkFlags::LowerUp,
            vec![LinkAttribute::IfName("wlan0".into())],
        );
        let expected = LinkInfo {
            index: 7,
            name: "wlan0".into(),
            kind: None,
            up: true,
            carrier: true,
            loopback: false,
            point_to_point: false,
        };
        assert_eq!(parse_link(message), Some(expected));
    }

    #[test]
    fn kind_and_carrier_come_from_attributes() {
        let message = link_message(
            LinkFlags::Up,
            vec![
                LinkAttribute::IfName("ppp0".into()),
                LinkAttribute::Carrier(1),
                LinkAttribute::LinkInfo(vec![InfoAttribute::Kind(InfoKind::from("ppp"))]),
            ],
        );
        let link = parse_link(message).unwrap();
        assert_eq!(link.kind.as_deref(), Some("ppp"));
        assert!(link.carrier);
    }

    #[test]
    fn the_local_end_of_a_point_to_point_address_is_used() {
        let mut message = AddressMessage::default();
        message.header.index = 7;
        message.attributes = vec![
            AddressAttribute::Address([10, 0, 0, 1].into()),
            AddressAttribute::Local([10, 0, 0, 2].into()),
        ];
        let address = parse_address(&message).unwrap();
        assert_eq!(address.address, Ipv4Addr::new(10, 0, 0, 2));
        assert_eq!(address.link, 7);
        assert!(!address.local_scope);
    }

    #[test]
    fn address_flags_and_scope_are_read() {
        let mut message = AddressMessage::default();
        message.header.flags = AddressHeaderFlags::Secondary;
        message.header.scope = AddressScope::Link;
        message.attributes = vec![AddressAttribute::Local([10, 0, 0, 2].into())];
        let address = parse_address(&message).unwrap();
        assert!(address.secondary && address.local_scope);
        assert!(!address.tentative && !address.deprecated);

        let flags = AddressFlags::Tentative | AddressFlags::Deprecated;
        message.attributes.push(AddressAttribute::Flags(flags));
        let address = parse_address(&message).unwrap();
        assert!(address.tentative && address.deprecated && !address.secondary);
    }

    fn default_route(attributes: Vec<RouteAttribute>) -> RouteMessage {
        let mut message = RouteMessage::default();
        message.header.address_family = AddressFamily::Inet;
        message.header.table = RouteHeader::RT_TABLE_MAIN;
        message.header.kind = RouteType::Unicast;
        message.attributes = attributes;
        message
    }

    #[test]
    fn default_routes_keep_link_and_metric() {
        let message = default_route(vec![RouteAttribute::Oif(3), RouteAttribute::Priority(600)]);
        let expected = DefaultRoute {
            link: 3,
            metric: 600,
        };
        assert_eq!(parse_default_route(&message), [expected]);
    }

    #[test]
    fn every_next_hop_of_a_multipath_route_counts() {
        let hops = [3, 4].map(|index| {
            let mut hop = RouteNextHop::default();
            hop.interface_index = index;
            hop
        });
        let message = default_route(vec![RouteAttribute::MultiPath(hops.to_vec())]);
        let links: Vec<_> = parse_default_route(&message)
            .iter()
            .map(|route| route.link)
            .collect();
        assert_eq!(links, [3, 4]);
    }

    #[test]
    fn other_routes_are_ignored() {
        let mut subnet = default_route(vec![RouteAttribute::Oif(3)]);
        subnet.header.destination_prefix_length = 1;
        assert!(parse_default_route(&subnet).is_empty());

        let mut unreachable = default_route(vec![RouteAttribute::Oif(3)]);
        unreachable.header.kind = RouteType::Unreachable;
        assert!(parse_default_route(&unreachable).is_empty());

        let wireguard = default_route(vec![RouteAttribute::Oif(3), RouteAttribute::Table(51820)]);
        assert!(parse_default_route(&wireguard).is_empty());
    }
}
