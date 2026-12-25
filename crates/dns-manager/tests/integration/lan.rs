//! A LAN of two machines: this host on `lan0`, and a device in a network namespace of its own.
//!
//! A veth pair rather than a dummy interface, because a dummy has no other end for the device.

use std::fs::{self, File};
use std::io::Write;
use std::net::{Ipv4Addr, UdpSocket};
use std::os::fd::AsFd;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use hickory_resolver::proto::op::{Message, Query, ResponseCode};
use hickory_resolver::proto::rr::{Name, RData, RecordType};
use rustix::thread::{LinkNameSpaceType, move_into_link_name_space};

/// Not `veth*`, which the daemon ignores by default.
pub const INTERFACE: &str = "lan0";
pub const HOST: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 1);
/// The host's address after [`Lan::move_host`].
pub const MOVED_HOST: Ipv4Addr = Ipv4Addr::new(10, 88, 0, 1);
/// The device is in both networks, as the one that follows the host to another Wi-Fi.
const DEVICES: [Ipv4Addr; 2] = [Ipv4Addr::new(10, 77, 0, 2), Ipv4Addr::new(10, 88, 0, 2)];
/// Of a device behind a router, so in no network of the host. The replies to it find their way.
const DISTANT_DEVICE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 7);
const DEVICE_NAMESPACE: &str = "/run/netns/device";
const ANSWER_TIMEOUT: Duration = Duration::from_secs(2);

/// Who asks.
#[derive(Debug, Clone, Copy)]
pub enum Machine {
    Host,
    Device,
    DistantDevice,
}

pub struct Lan(());

impl Lan {
    pub fn new() -> Self {
        ip(&format!(
            "link set lo up
             netns add device
             link add {INTERFACE} type veth peer name eth0 netns device
             addr add {HOST}/24 dev {INTERFACE}
             link set {INTERFACE} up
             route add default via {} dev {INTERFACE}",
            DEVICES[0]
        ));
        for command in [
            format!("addr add {}/24 dev eth0", DEVICES[0]),
            format!("addr add {}/24 dev eth0", DEVICES[1]),
            format!("addr add {DISTANT_DEVICE}/32 dev eth0"),
            "link set eth0 up".to_owned(),
        ] {
            ip(&format!("netns exec device ip {command}"));
        }
        resolve_names();
        Self(())
    }

    /// Gives the host an address in another network, as when it joins another Wi-Fi.
    pub fn move_host(&self) {
        ip(&format!(
            "addr del {HOST}/24 dev {INTERFACE}
             addr add {MOVED_HOST}/24 dev {INTERFACE}
             route add default via {} dev {INTERFACE}",
            DEVICES[1]
        ));
    }

    /// Sends one query to port 53 of `server`. An `Err` is a missing answer.
    pub fn ask(
        &self,
        from: Machine,
        server: Ipv4Addr,
        name: &str,
        record_type: RecordType,
    ) -> Result<Answer, String> {
        let source = match from {
            Machine::DistantDevice => DISTANT_DEVICE,
            _ => Ipv4Addr::UNSPECIFIED,
        };
        match from {
            Machine::Host => exchange(source, server, name, record_type),
            // Only the thread that enters a network namespace is in it.
            Machine::Device | Machine::DistantDevice => thread::scope(|scope| {
                let asking = scope.spawn(|| {
                    let namespace = File::open(DEVICE_NAMESPACE).unwrap();
                    let kind = Some(LinkNameSpaceType::Network);
                    move_into_link_name_space(namespace.as_fd(), kind).unwrap();
                    exchange(source, server, name, record_type)
                });
                asking.join().unwrap()
            }),
        }
        .map_err(|error| format!("{record_type} of {name} from {server} for {from:?}: {error}"))
    }
}

/// What a DNS server answered.
#[derive(Debug, PartialEq, Eq)]
pub struct Answer {
    pub code: ResponseCode,
    /// The IPv4 addresses and their TTL.
    pub addresses: Vec<(Ipv4Addr, u32)>,
    /// Records of any type.
    pub records: usize,
}

fn exchange(
    source: Ipv4Addr,
    server: Ipv4Addr,
    name: &str,
    record_type: RecordType,
) -> Result<Answer, String> {
    let mut request = Message::query();
    request.metadata.recursion_desired = true;
    let name = Name::from_ascii(format!("{name}.")).unwrap();
    request.add_query(Query::query(name, record_type));

    let socket = UdpSocket::bind((source, 0)).unwrap();
    socket.set_read_timeout(Some(ANSWER_TIMEOUT)).unwrap();
    let mut buffer = [0; 4096];
    let length = socket
        .connect((server, 53))
        .and_then(|()| socket.send(&request.to_vec().unwrap()))
        .and_then(|_| socket.recv(&mut buffer))
        .map_err(|error| error.to_string())?;
    let answer = Message::from_vec(&buffer[..length]).map_err(|error| error.to_string())?;
    Ok(Answer {
        code: answer.metadata.response_code,
        addresses: answer
            .answers
            .iter()
            .filter_map(|record| match &record.data {
                RData::A(address) => Some((address.0, record.ttl)),
                _ => None,
            })
            .collect(),
        records: answer.answers.len(),
    })
}

/// Has programs of both machines ask dnsmasq. The device gets its own file from `ip netns exec`.
fn resolve_names() {
    fs::write("/etc/resolv.conf", "nameserver 127.0.0.1\n").unwrap();
    let device = "/etc/netns/device";
    fs::create_dir_all(device).unwrap();
    fs::write(
        format!("{device}/resolv.conf"),
        format!("nameserver {HOST}\n"),
    )
    .unwrap();
}

/// Runs `ip` commands in one process, one per line, so that little time passes between them.
fn ip(commands: &str) {
    let mut child = Command::new("ip")
        .args(["-batch", "-"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(commands.as_bytes()).unwrap();
    stdin.write_all(b"\n").unwrap();
    drop(stdin);
    let status = child.wait().unwrap();
    assert!(
        status.success(),
        "[network: {INTERFACE}] ip failed on:\n{commands}"
    );
}
