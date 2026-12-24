//! What a real dnsmasq answers with a rendered drop-in. Needs no privileges.

use std::io::{BufRead, BufReader};
use std::net::{Ipv4Addr, UdpSocket};
use std::process::{Child, Command, Stdio};

use dns_manager_core::dns::render::{DropIn, Forwarding};
use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::op::ResponseCode;
use hickory_resolver::proto::rr::{RData, RecordType};
use hickory_resolver::{Resolver, TokioResolver};

const ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 42);

/// A dnsmasq on a free loopback port that runs only the given drop-in.
struct Dnsmasq {
    process: Child,
    port: u16,
    _dir: tempfile::TempDir,
}

impl Dnsmasq {
    fn start(drop_in: &DropIn) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("dns-manager.conf");
        std::fs::write(&conf, drop_in.render()).unwrap();
        let port = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .and_then(|socket| socket.local_addr())
            .unwrap()
            .port();
        let mut process = Command::new("dnsmasq")
            .arg("--keep-in-foreground")
            .arg(format!("--conf-file={}", conf.display()))
            .arg(format!("--port={port}"))
            // An empty user means no change of user; the temporary directory is private to ours.
            .args(["--listen-address=127.0.0.1", "--user=", "--pid-file="])
            .args(["--no-hosts", "--log-facility=-"])
            .env("LC_ALL", "C")
            .stderr(Stdio::piped())
            .spawn()
            .expect("the dnsmasq binary is needed for this test");
        // It logs this once its sockets are open.
        let mut log = String::new();
        let mut stderr = BufReader::new(process.stderr.take().unwrap());
        while !log.contains("started, version") {
            let read = stderr.read_line(&mut log).unwrap();
            assert_ne!(read, 0, "dnsmasq did not start: {log}");
        }
        // Keeps the pipe drained, or dnsmasq would block on its log.
        std::thread::spawn(move || std::io::copy(&mut stderr, &mut std::io::sink()));
        Self {
            process,
            port,
            _dir: dir,
        }
    }

    fn resolver(&self) -> TokioResolver {
        let mut connection = ConnectionConfig::udp();
        connection.port = self.port;
        let server = NameServerConfig::new(Ipv4Addr::LOCALHOST.into(), true, vec![connection]);
        let config = ResolverConfig::from_name_servers(vec![server]);
        Resolver::builder_with_config(config, TokioRuntimeProvider::default())
            .build()
            .unwrap()
    }
}

impl Drop for Dnsmasq {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

#[tokio::test]
async fn every_name_in_a_zone_has_the_address_and_nothing_else() {
    let dnsmasq = Dnsmasq::start(&DropIn {
        zones: ["b.a.test", "a.test", "other.test"]
            .map(|zone| zone.parse().unwrap())
            .into(),
        address: ADDRESS,
        // Nothing to forward to: an answer can only come from the drop-in.
        forwarding: Forwarding::Servers(Vec::new()),
        ttl: 7,
    });
    let resolver = dnsmasq.resolver();
    for name in [
        "a.test.",
        "x.a.test.",
        "x.y.a.test.",
        "b.a.test.",
        "x.b.a.test.",
        "other.test.",
    ] {
        let lookup = resolver.lookup(name, RecordType::A).await.unwrap();
        let answers: Vec<_> = lookup
            .answers()
            .iter()
            .map(|record| (record.data.clone(), record.ttl))
            .collect();
        assert_eq!(answers, [(RData::A(ADDRESS.into()), 7)], "{name}");

        // The name exists but has no such record. NXDOMAIN would hide the A record as well.
        for record_type in [
            RecordType::AAAA,
            RecordType::TXT,
            RecordType::MX,
            RecordType::HTTPS,
        ] {
            let error = resolver.lookup(name, record_type).await.unwrap_err();
            let NetError::Dns(DnsError::NoRecordsFound(empty)) = &error else {
                panic!("{name} {record_type}: {error}");
            };
            let code = empty.response_code;
            assert_eq!(code, ResponseCode::NoError, "{name} {record_type}");
        }
    }
    // Only a suffix of whole labels belongs to the Zone.
    for name in ["test.", "xa.test."] {
        assert!(resolver.lookup(name, RecordType::A).await.is_err());
    }
}
