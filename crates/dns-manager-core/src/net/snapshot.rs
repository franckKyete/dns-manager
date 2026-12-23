//! One-shot netlink snapshot of links, addresses, and routes.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use futures::{Stream, StreamExt};
use netlink_packet_route::address::{AddressAttribute, AddressFlags, AddressMessage, AddressScope};
use netlink_packet_route::link::{
    LinkAttribute, LinkFlags, LinkInfo as InfoAttribute, LinkMessage,
};
use netlink_packet_route::route::{RouteAttribute, RouteHeader, RouteMessage, RouteType};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use rtnetlink::Handle;
use rtnetlink::packet_core::{
    NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload,
};

use crate::error::{DaemonError, ErrorCode, Result};

/// The kernel answers within milliseconds, so this only guards against a lost reply.
const CAPTURE_TIMEOUT: Duration = Duration::from_secs(5);
/// How often to read a list that changes while the kernel sends it.
const DUMP_ATTEMPTS: usize = 5;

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
    /// consistent again. Each list by itself is complete, or this fails: a partial one could pass
    /// for a machine without a LAN.
    pub async fn capture() -> Result<Self> {
        let (mut connection, handle, _) = rtnetlink::new_connection()
            .map_err(|error| DaemonError::io("cannot open a netlink socket", &error))?;
        connection.set_forward_done(true);
        // Ends by itself once `handle` is dropped.
        tokio::spawn(connection);
        Self::read(handle).await
    }

    async fn read(mut handle: Handle) -> Result<Self> {
        let queries = async {
            let link = LinkMessage::default();
            let mut address = AddressMessage::default();
            address.header.family = AddressFamily::Inet;
            let mut route = RouteMessage::default();
            route.header.address_family = AddressFamily::Inet;

            let links = dump(&mut handle, "links", RouteNetlinkMessage::GetLink(link)).await?;
            let addresses = RouteNetlinkMessage::GetAddress(address);
            let addresses = dump(&mut handle, "addresses", addresses).await?;
            let routes = dump(&mut handle, "routes", RouteNetlinkMessage::GetRoute(route)).await?;
            Ok(Self {
                links: links.into_iter().filter_map(parse_link).collect(),
                addresses: addresses.iter().filter_map(parse_address).collect(),
                default_routes: routes.iter().flat_map(parse_default_route).collect(),
            })
        };
        tokio::time::timeout(CAPTURE_TIMEOUT, queries)
            .await
            .unwrap_or_else(|_| {
                Err(DaemonError::new(
                    ErrorCode::Timeout,
                    "the kernel did not answer the network queries in time",
                ))
            })
    }
}

/// Reads one complete kernel list.
///
/// The request methods of `rtnetlink` cannot tell a complete list from one that was cut short.
async fn dump(
    handle: &mut Handle,
    what: &str,
    query: RouteNetlinkMessage,
) -> Result<Vec<RouteNetlinkMessage>> {
    let failed = |problem: String| {
        let message = format!("cannot list network {what}: {problem}");
        DaemonError::new(ErrorCode::Internal, message)
    };
    for _ in 0..DUMP_ATTEMPTS {
        let mut request = NetlinkMessage::from(query.clone());
        request.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
        let replies = handle
            .request(request)
            .map_err(|error| failed(error.to_string()))?;
        if let Some(entries) = collect_dump(replies).await.map_err(failed)? {
            return Ok(entries);
        }
    }
    Err(failed("it keeps changing".into()))
}

/// Returns `None` if the list changed on the way and may lack entries or repeat them.
async fn collect_dump(
    replies: impl Stream<Item = NetlinkMessage<RouteNetlinkMessage>>,
) -> std::result::Result<Option<Vec<RouteNetlinkMessage>>, String> {
    let mut replies = std::pin::pin!(replies);
    let mut entries = Vec::new();
    let mut interrupted = false;
    while let Some(reply) = replies.next().await {
        interrupted |= reply.header.flags & NLM_F_DUMP_INTR != 0;
        match reply.payload {
            NetlinkPayload::InnerMessage(entry) => entries.push(entry),
            NetlinkPayload::Done(done) if done.code == 0 => {
                return Ok((!interrupted).then_some(entries));
            }
            NetlinkPayload::Done(done) => return Err(os_error(done.code)),
            NetlinkPayload::Error(error) => return Err(os_error(error.raw_code())),
            _ => return Err("unexpected reply".into()),
        }
    }
    Err("the connection closed early".into())
}

/// Netlink reports errors as negated `errno` values.
fn os_error(code: i32) -> String {
    std::io::Error::from_raw_os_error(code.saturating_neg()).to_string()
}

fn parse_link(message: RouteNetlinkMessage) -> Option<LinkInfo> {
    let RouteNetlinkMessage::NewLink(message) = message else {
        return None;
    };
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

fn parse_address(message: &RouteNetlinkMessage) -> Option<AddressInfo> {
    let RouteNetlinkMessage::NewAddress(message) = message else {
        return None;
    };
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
///
/// With the sysctl `net.ipv4.nexthop_compat_mode=0` the kernel does not say which link a route
/// through a nexthop object uses. Such a route is not seen, and selection falls back to the first
/// private address.
fn parse_default_route(message: &RouteNetlinkMessage) -> Vec<DefaultRoute> {
    let RouteNetlinkMessage::NewRoute(message) = message else {
        return Vec::new();
    };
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
    use rtnetlink::packet_core::{DoneMessage, ErrorMessage, NetlinkHeader};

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
        assert_eq!(
            parse_link(RouteNetlinkMessage::NewLink(message)),
            Some(expected)
        );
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
        let link = parse_link(RouteNetlinkMessage::NewLink(message)).unwrap();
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
        let address = parse_address(&RouteNetlinkMessage::NewAddress(message.clone())).unwrap();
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
        let address = parse_address(&RouteNetlinkMessage::NewAddress(message.clone())).unwrap();
        assert!(address.secondary && address.local_scope);
        assert!(!address.tentative && !address.deprecated);

        let flags = AddressFlags::Tentative | AddressFlags::Deprecated;
        message.attributes.push(AddressAttribute::Flags(flags));
        let address = parse_address(&RouteNetlinkMessage::NewAddress(message.clone())).unwrap();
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
        assert_eq!(
            parse_default_route(&RouteNetlinkMessage::NewRoute(message)),
            [expected]
        );
    }

    #[test]
    fn every_next_hop_of_a_multipath_route_counts() {
        let hops = [3, 4].map(|index| {
            let mut hop = RouteNextHop::default();
            hop.interface_index = index;
            hop
        });
        let message = default_route(vec![RouteAttribute::MultiPath(hops.to_vec())]);
        let links: Vec<_> = parse_default_route(&RouteNetlinkMessage::NewRoute(message))
            .iter()
            .map(|route| route.link)
            .collect();
        assert_eq!(links, [3, 4]);
    }

    #[test]
    fn other_routes_are_ignored() {
        let mut subnet = default_route(vec![RouteAttribute::Oif(3)]);
        subnet.header.destination_prefix_length = 1;
        assert!(parse_default_route(&RouteNetlinkMessage::NewRoute(subnet)).is_empty());

        let mut unreachable = default_route(vec![RouteAttribute::Oif(3)]);
        unreachable.header.kind = RouteType::Unreachable;
        assert!(parse_default_route(&RouteNetlinkMessage::NewRoute(unreachable)).is_empty());

        let wireguard = default_route(vec![RouteAttribute::Oif(3), RouteAttribute::Table(51820)]);
        assert!(parse_default_route(&RouteNetlinkMessage::NewRoute(wireguard)).is_empty());
    }

    fn reply(
        flags: u16,
        payload: NetlinkPayload<RouteNetlinkMessage>,
    ) -> NetlinkMessage<RouteNetlinkMessage> {
        let mut header = NetlinkHeader::default();
        header.flags = flags;
        NetlinkMessage::new(header, payload)
    }

    fn entry(flags: u16) -> NetlinkMessage<RouteNetlinkMessage> {
        let route = RouteNetlinkMessage::NewRoute(RouteMessage::default());
        reply(flags, NetlinkPayload::InnerMessage(route))
    }

    fn done(flags: u16, code: i32) -> NetlinkMessage<RouteNetlinkMessage> {
        let mut message = DoneMessage::default();
        message.code = code;
        reply(flags, NetlinkPayload::Done(message))
    }

    async fn collect(
        replies: Vec<NetlinkMessage<RouteNetlinkMessage>>,
    ) -> std::result::Result<Option<usize>, String> {
        let entries = collect_dump(futures::stream::iter(replies)).await?;
        Ok(entries.map(|entries| entries.len()))
    }

    #[tokio::test]
    async fn a_dump_is_complete_only_with_a_successful_end() {
        assert_eq!(collect(vec![entry(0), done(0, 0)]).await, Ok(Some(1)));
        assert_eq!(collect(vec![done(0, 0)]).await, Ok(Some(0)));

        let closed = collect(vec![entry(0)]).await.unwrap_err();
        assert_eq!(closed, "the connection closed early");
        // ENOMEM
        let failed = collect(vec![entry(0), done(0, -12)]).await.unwrap_err();
        assert!(failed.contains("os error 12"), "{failed}");
        let mut refused = ErrorMessage::default();
        refused.code = std::num::NonZeroI32::new(-1);
        let refused = reply(0, NetlinkPayload::Error(refused));
        let refused = collect(vec![refused]).await.unwrap_err();
        assert!(refused.contains("os error 1"), "{refused}");
        let overrun = reply(0, NetlinkPayload::Overrun(Vec::new()));
        assert!(collect(vec![entry(0), overrun]).await.is_err());
    }

    #[tokio::test]
    async fn an_interrupted_dump_is_not_used() {
        let on_entry = vec![entry(NLM_F_DUMP_INTR), entry(0), done(0, 0)];
        assert_eq!(collect(on_entry).await, Ok(None));
        let on_end = vec![entry(0), done(NLM_F_DUMP_INTR, 0)];
        assert_eq!(collect(on_end).await, Ok(None));
    }

    #[tokio::test]
    async fn a_dead_connection_is_an_error() {
        let (connection, handle, _) = rtnetlink::new_connection().unwrap();
        drop(connection);
        let error = NetworkSnapshot::read(handle).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::Internal);
    }

    #[tokio::test]
    async fn a_connection_that_dies_during_a_query_is_an_error() {
        let (connection, handle, _) = rtnetlink::new_connection().unwrap();
        let (result, ()) = tokio::join!(NetworkSnapshot::read(handle), async { drop(connection) });
        let error = result.unwrap_err();
        assert_eq!(error.code, ErrorCode::Internal);
        assert!(error.message.contains("closed early"), "{error}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_kernel_is_a_timeout() {
        let (_connection, handle, _) = rtnetlink::new_connection().unwrap();
        let error = NetworkSnapshot::read(handle).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::Timeout);
    }
}
