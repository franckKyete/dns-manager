//! Finds out who listens on a port.

use std::collections::{BTreeMap, BTreeSet};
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Process {
    pub pid: u32,
    /// The command name. The process chooses it, so escape it before printing.
    pub name: String,
}

/// A listening socket and the processes that hold it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortHolder {
    pub socket: ListeningSocket,
    /// By ascending pid. Empty if they cannot be seen: only root sees the sockets of other users.
    pub processes: Vec<Process>,
}

impl fmt::Display for PortHolder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { socket, processes } = self;
        if processes.is_empty() {
            write!(f, "a process that only root can see (uid {})", socket.uid)?;
        }
        for (index, process) in processes.iter().enumerate() {
            let separator = if index == 0 { "" } else { ", " };
            // The process chose its name, which may contain anything.
            let name = process.name.escape_debug();
            write!(f, "{separator}{name} (pid {})", process.pid)?;
        }
        write!(f, " on {} {}", socket.protocol, socket.address)
    }
}

/// Everything that listens on `port`, sorted by protocol and address.
///
/// `proc` is the mount point of procfs. Processes are looked up as far as privileges allow.
pub fn holders(proc: &Path, port: u16) -> io::Result<Vec<PortHolder>> {
    let mut sockets = Vec::new();
    for (table, protocol) in [
        ("udp", Protocol::Udp),
        ("udp6", Protocol::Udp),
        ("tcp", Protocol::Tcp),
        ("tcp6", Protocol::Tcp),
    ] {
        match std::fs::read_to_string(proc.join("net").join(table)) {
            Ok(text) => sockets.extend(parse_table(&text, protocol)),
            // The kernel has no IPv6.
            Err(error) if error.kind() == io::ErrorKind::NotFound && table.ends_with('6') => {}
            Err(error) => return Err(error),
        }
    }
    sockets.retain(|socket| socket.address.port() == port);
    sockets.sort_by_key(|socket| (socket.protocol, socket.address, socket.inode));

    let inodes = sockets.iter().map(|socket| socket.inode).collect();
    let mut processes = processes_by_inode(proc, &inodes);
    Ok(sockets
        .into_iter()
        .map(|socket| PortHolder {
            processes: processes.remove(&socket.inode).unwrap_or_default(),
            socket,
        })
        .collect())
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

/// Best effort: processes end while this runs, and those of other users are closed to it.
fn processes_by_inode(proc: &Path, inodes: &BTreeSet<u64>) -> BTreeMap<u64, Vec<Process>> {
    let mut found: BTreeMap<u64, Vec<Process>> = BTreeMap::new();
    if inodes.is_empty() {
        return found;
    }
    let mut pids: Vec<u32> = std::fs::read_dir(proc)
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
        .collect();
    pids.sort_unstable();
    for pid in pids {
        let process = proc.join(pid.to_string());
        let held: BTreeSet<u64> = std::fs::read_dir(process.join("fd"))
            .into_iter()
            .flatten()
            .filter_map(|entry| {
                let link = std::fs::read_link(entry.ok()?.path()).ok()?;
                let inode = link.to_str()?.strip_prefix("socket:[")?.strip_suffix(']')?;
                inode.parse().ok()
            })
            .filter(|inode| inodes.contains(inode))
            .collect();
        if held.is_empty() {
            continue;
        }
        let name = std::fs::read(process.join("comm")).unwrap_or_default();
        let name = String::from_utf8_lossy(&name).trim_end().to_owned();
        for inode in held {
            found.entry(inode).or_default().push(Process {
                pid,
                name: name.clone(),
            });
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::net::{TcpListener, UdpSocket};
    use std::os::unix::fs::symlink;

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
    fn processes_are_named_only_when_their_descriptors_are_readable() {
        let proc = tempfile::tempdir().unwrap();
        let net = proc.path().join("net");
        fs::create_dir(&net).unwrap();
        let line = |inode| {
            table(&[&format!(
                "1: 00000000:0035 00000000:0000 07 0:0 0:0 0 0 0 {inode} 2"
            )])
        };
        fs::write(net.join("udp"), line(7)).unwrap();
        fs::write(net.join("tcp"), HEADER).unwrap();
        for (pid, inode) in [(30, 7), (4, 7), (5, 8)] {
            let fd = proc.path().join(format!("{pid}/fd"));
            fs::create_dir_all(&fd).unwrap();
            fs::write(proc.path().join(format!("{pid}/comm")), "dnsmasq\n").unwrap();
            symlink(format!("socket:[{inode}]"), fd.join("3")).unwrap();
        }
        let pids = |holders: &[PortHolder]| -> Vec<u32> {
            holders[0].processes.iter().map(|p| p.pid).collect()
        };
        let found = holders(proc.path(), 53).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(pids(&found), [4, 30]);
        assert_eq!(found[0].processes[0].name, "dnsmasq");

        fs::write(net.join("udp"), line(9)).unwrap();
        let found = holders(proc.path(), 53).unwrap();
        assert!(found[0].processes.is_empty());
        assert!(holders(proc.path(), 54).unwrap().is_empty());
    }

    #[test]
    fn own_sockets_are_found_on_the_real_procfs() {
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let tcp = TcpListener::bind("[::1]:0").or_else(|_| TcpListener::bind("127.0.0.1:0"));
        let tcp = tcp.unwrap();
        for address in [udp.local_addr().unwrap(), tcp.local_addr().unwrap()] {
            let found = holders(Path::new("/proc"), address.port()).unwrap();
            let holder = found
                .iter()
                .find(|holder| holder.socket.address == address)
                .unwrap_or_else(|| panic!("{address} not in {found:?}"));
            let pids: Vec<_> = holder.processes.iter().map(|p| p.pid).collect();
            assert!(pids.contains(&std::process::id()), "{holder:?}");
        }
    }
}
