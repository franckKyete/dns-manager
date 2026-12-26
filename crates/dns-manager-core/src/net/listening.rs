//! The sockets that listen, as the kernel lists them below `/proc/net`.

use std::collections::BTreeSet;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Udp,
    Tcp,
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
        })
    }
}

/// A socket that receives new traffic, as the kernel lists it for everyone to read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListeningSocket {
    pub protocol: Protocol,
    pub address: SocketAddr,
    /// The user who opened the socket. A service that drops its privileges later shows as root.
    pub uid: u32,
    pub inode: u64,
}

/// Every socket of these protocols that listens, on IPv4 and IPv6.
///
/// `proc` is the mount point of procfs.
pub fn sockets(proc: &Path, protocols: &[Protocol]) -> io::Result<Vec<ListeningSocket>> {
    let mut sockets = Vec::new();
    for &protocol in protocols {
        let tables = match protocol {
            Protocol::Udp => ["udp", "udp6"],
            Protocol::Tcp => ["tcp", "tcp6"],
        };
        for table in tables {
            match std::fs::read_to_string(proc.join("net").join(table)) {
                Ok(text) => sockets.extend(parse_table(&text, protocol)),
                // The kernel has no IPv6.
                Err(error) if error.kind() == io::ErrorKind::NotFound && table.ends_with('6') => {}
                Err(error) => return Err(error),
            }
        }
    }
    Ok(sockets)
}

/// The TCP ports that something listens on, at any address.
pub fn tcp_ports(proc: &Path) -> io::Result<BTreeSet<u16>> {
    let sockets = sockets(proc, &[Protocol::Tcp])?;
    Ok(sockets.iter().map(|socket| socket.address.port()).collect())
}

/// Parses `/proc/net/{udp,udp6,tcp,tcp6}` and keeps the sockets that listen.
///
/// A UDP socket listens unless it is connected to one peer. Lines that make no sense are skipped.
fn parse_table(text: &str, protocol: Protocol) -> Vec<ListeningSocket> {
    let listening = match protocol {
        Protocol::Udp => "07",
        Protocol::Tcp => "0A",
    };
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<_> = line.split_ascii_whitespace().collect();
            let [_, local, _, state, _, _, _, uid, _, inode, ..] = fields[..] else {
                return None;
            };
            if state != listening {
                return None;
            }
            Some(ListeningSocket {
                protocol,
                address: parse_address(local)?,
                uid: uid.parse().ok()?,
                inode: inode.parse().ok()?,
            })
        })
        .collect()
}

/// Parses `3500007F:0035`: the address as native-endian words of network-order bytes.
fn parse_address(text: &str) -> Option<SocketAddr> {
    let (address, port) = text.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let word = |index: usize| {
        let digits = address.get(index * 8..index * 8 + 8)?;
        Some(u32::from_str_radix(digits, 16).ok()?.to_ne_bytes())
    };
    let ip = match address.len() {
        8 => IpAddr::from(Ipv4Addr::from(word(0)?)),
        32 => {
            let mut bytes = [0; 16];
            for (index, chunk) in bytes.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                chunk.copy_from_slice(&word(index)?);
            }
            IpAddr::from(Ipv6Addr::from(bytes))
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use super::*;

    const HEADER: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when \
                          retrnsmt   uid  timeout inode ref pointer drops\n";

    fn table(lines: &[&str]) -> String {
        format!("{HEADER}{}\n", lines.join("\n"))
    }

    #[test]
    #[cfg(target_endian = "little")]
    fn addresses_are_decoded() {
        let udp = table(&[
            "  90: 3500007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   101        0 4711 2 0 0",
        ]);
        assert_eq!(
            parse_table(&udp, Protocol::Udp),
            [ListeningSocket {
                protocol: Protocol::Udp,
                address: "127.0.0.53:53".parse().unwrap(),
                uid: 101,
                inode: 4711,
            }]
        );
        let tcp = table(&[
            "   0: B80D0120000000000000000001000000:0035 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 99 1 0 100",
        ]);
        let address = parse_table(&tcp, Protocol::Tcp)[0].address;
        assert_eq!(address, "[2001:db8::1]:53".parse().unwrap());
    }

    #[test]
    fn connections_and_broken_lines_are_skipped() {
        let text = table(&[
            "   0: 0100007F:0035 0100007F:9999 01 0:0 00:0 0 0 0 1 1",
            "   1: nonsense 0:0 0A 0:0 00:0 0 0 0 2 1",
            "   2: 0100007F:0035 0A",
            "",
        ]);
        assert!(parse_table(&text, Protocol::Tcp).is_empty());
        assert!(parse_table("", Protocol::Tcp).is_empty());
    }

    #[test]
    fn a_tcp_listener_is_among_the_ports_in_use() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(tcp_ports(Path::new("/proc")).unwrap().contains(&port));
        assert!(tcp_ports(Path::new("/nonexistent")).is_err());
    }
}
