//! Who keeps dnsmasq from the addresses on port 53 that it needs.

use std::net::{IpAddr, Ipv4Addr};

use super::port_owner::{PortHolder, Protocol};

/// What dnsmasq needs at the moment.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Demand {
    pub advertised: Option<Ipv4Addr>,
    /// dnsmasq is about to start, for which it has to get the addresses of every interface.
    pub starts: bool,
    /// The unit is up, so a process called `dnsmasq` is taken for it.
    pub runs: bool,
}

/// The holders of the addresses that dnsmasq needs.
#[derive(Debug, Default)]
pub(crate) struct Claims<'a> {
    /// Addresses with an open UDP socket, whoever has it.
    pub open: Vec<IpAddr>,
    /// Certainly not our dnsmasq.
    pub foreign: Vec<&'a PortHolder>,
    /// Only root can see who it is.
    pub unseen: Vec<&'a PortHolder>,
    /// One of the addresses is not among those that the Zones are served on.
    elsewhere: bool,
}

impl<'a> Claims<'a> {
    /// With `bind-dynamic`, dnsmasq has one socket for each address of an interface. It does not
    /// start if it cannot get all of them, but once it runs it does without those that others were
    /// first to take, such as a dnsmasq for virtual machines on their bridge. The stub of
    /// systemd-resolved is never in its way: no interface has the address 127.0.0.53.
    pub fn find(holders: &'a [PortHolder], demand: Demand) -> Self {
        let mut claims = Self::default();
        for holder in holders {
            let ip = holder.socket.address.ip().to_canonical();
            let is_served = ip.is_unspecified()
                || ip == Ipv4Addr::LOCALHOST
                || demand.advertised.is_some_and(|address| ip == address);
            let is_stub = matches!(ip, IpAddr::V4(ip) if ip.is_loopback());
            if !is_served && (!demand.starts || is_stub) {
                continue;
            }
            claims.elsewhere |= !is_served;
            if holder.socket.protocol == Protocol::Udp {
                claims.open.push(ip);
            }
            if holder.processes.is_empty() {
                claims.unseen.push(holder);
            } else if !demand.runs || !holder.processes.iter().any(|p| p.name == "dnsmasq") {
                claims.foreign.push(holder);
            }
        }
        claims
    }

    /// What to do about the foreign holders, and `then` what.
    pub fn foreign_hint(&self, then: &str) -> String {
        let exception = self.exception();
        format!("stop that service or keep it off port 53, then {then}{exception}")
    }

    /// How to find out who the unseen holders are.
    pub fn unseen_hint(&self) -> String {
        let udp = |holder: &&PortHolder| holder.socket.protocol == Protocol::Udp;
        look_hint(self.unseen.iter().any(udp)) + self.exception()
    }

    fn exception(&self) -> &'static str {
        if self.elsewhere {
            "; if it serves another network, such as that of virtual machines, it can stay if \
             /etc/dnsmasq.conf has `except-interface=` with its interface"
        } else {
            ""
        }
    }
}

pub(crate) fn look_hint(udp: bool) -> String {
    let option = if udp { "-lunp" } else { "-ltnp" };
    format!("run sudo ss {option} 'sport = :53'")
}

/// The holders in one line. Several threads can share an address.
pub(crate) fn list(holders: &[&PortHolder]) -> String {
    let mut texts: Vec<String> = Vec::new();
    for holder in holders {
        let text = holder.to_string();
        if !texts.contains(&text) {
            texts.push(text);
        }
    }
    texts.join(", ")
}

/// Warns before dnsmasq is started or restarted.
pub(crate) fn start_warning(
    holders: &[PortHolder],
    advertised: Option<Ipv4Addr>,
    runs: bool,
) -> Option<String> {
    let demand = Demand {
        advertised,
        starts: true,
        runs,
    };
    let claims = Claims::find(holders, demand);
    // `may`, because dnsmasq can have been told to leave that interface alone.
    let trouble = if runs {
        "which may keep dnsmasq from restarting"
    } else {
        "which may keep dnsmasq from starting"
    };
    if !claims.foreign.is_empty() {
        return Some(format!(
            "port 53 is held by {}, {trouble}: {}",
            list(&claims.foreign),
            claims.foreign_hint("run this again")
        ));
    }
    // While dnsmasq runs, it is probably what cannot be seen.
    (!runs && !claims.unseen.is_empty()).then(|| {
        format!(
            "port 53 is held by {}, {trouble}: {}",
            list(&claims.unseen),
            claims.unseen_hint()
        )
    })
}
