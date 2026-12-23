//! Verification of the answers dnsmasq serves.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use futures::stream::{self, StreamExt};
use hickory_resolver::proto::op::{Message, Query, ResponseCode};
use hickory_resolver::proto::rr::{DNSClass, Name, RData, RecordType};
use tokio::net::UdpSocket;
use tokio::time::{Instant, sleep, timeout_at};
use uuid::Uuid;

use crate::domain::hostname::Hostname;
use crate::error::{DaemonError, ErrorCode, Result};
use crate::service::units;

/// A healthy dnsmasq on this machine answers for its own Zones within a millisecond.
const ATTEMPT_TIMEOUT: Duration = Duration::from_millis(500);
const RETRY_INTERVAL: Duration = Duration::from_millis(50);
/// Few enough not to overrun the socket of a busy dnsmasq.
const CONCURRENT_ZONES: usize = 16;
/// More than any answer to these queries needs.
const MAX_ANSWER: usize = 4096;

/// Asks a DNS server whether it serves a drop-in.
///
/// Queries go straight to the server. A resolver would add its cache, `/etc/hosts`, and search
/// domains, and could hide what the server really says.
#[derive(Debug, Clone)]
pub struct Verifier {
    server: SocketAddr,
    timeout: Duration,
}

impl Verifier {
    /// Asks the dnsmasq of this machine. `timeout` covers the whole verification, including the
    /// time dnsmasq needs to open its sockets after a restart.
    pub fn new(timeout: Duration) -> Self {
        Self::with_server((Ipv4Addr::LOCALHOST, 53).into(), timeout)
    }

    pub fn with_server(server: SocketAddr, timeout: Duration) -> Self {
        Self { server, timeout }
    }

    /// Checks one name in each Zone of a rendered drop-in, or, without Zones, that the server
    /// answers at all.
    ///
    /// The error is `timeout` if there was no answer, and `apply-failed` if it was a wrong one.
    /// Only a missing answer is asked for again.
    pub async fn verify(&self, drop_in: &str) -> Result<()> {
        let served = Served::parse(drop_in)?;
        let deadline = Instant::now() + self.timeout;
        if served.zones.is_empty() {
            return self.is_answering(deadline).await;
        }
        for (zone, address) in &served.zones {
            self.verify_zone(zone, *address, served.ttl, deadline)
                .await?;
        }
        Ok(())
    }

    /// Checks one name in each of `zones` for itself, so that one bad Zone does not hide the others.
    ///
    /// The results are in the order of `zones`, and `timeout` covers all of them together. `ttl` is
    /// the configured `dns.record_ttl`.
    pub async fn verify_each(
        &self,
        zones: &[Hostname],
        address: Ipv4Addr,
        ttl: u32,
    ) -> Vec<Result<()>> {
        let deadline = Instant::now() + self.timeout;
        // With borrowed zones, the compiler cannot tell that the future is `Send`.
        stream::iter(zones.to_vec())
            .map(|zone| async move { self.verify_zone(&zone, address, ttl, deadline).await })
            .buffered(CONCURRENT_ZONES)
            .collect()
            .await
    }

    async fn verify_zone(
        &self,
        zone: &Hostname,
        address: Ipv4Addr,
        ttl: u32,
        deadline: Instant,
    ) -> Result<()> {
        let name = probe_name(zone);
        let expected = Expected::Address(address, ttl);
        self.check(zone, &name, RecordType::A, &expected, deadline)
            .await?;
        self.check(zone, &name, RecordType::AAAA, &Expected::Nothing, deadline)
            .await
    }

    async fn is_answering(&self, deadline: Instant) -> Result<()> {
        // dnsmasq answers this by itself, so no other server has to be reachable.
        let name = Name::from_ascii("version.bind.").map_err(|error| internal(&error))?;
        let mut query = Query::query(name, RecordType::TXT);
        query.set_query_class(DNSClass::CH);
        self.ask(&query, deadline)
            .await
            .map(drop)
            .map_err(|cause| self.no_answer("any query", &cause))
    }

    async fn check(
        &self,
        zone: &Hostname,
        name: &Name,
        record_type: RecordType,
        expected: &Expected,
        deadline: Instant,
    ) -> Result<()> {
        let query = Query::query(name.clone(), record_type);
        // The random name would make every report of the same problem a different one.
        let subject = format!("zone {zone} ({record_type})");
        let answer = self
            .ask(&query, deadline)
            .await
            .map_err(|cause| self.no_answer(&subject, &cause))?;
        if expected.matches(&answer) {
            return Ok(());
        }
        Err(DaemonError::new(
            ErrorCode::ApplyFailed,
            format!(
                "dnsmasq gives a wrong answer for {subject}: expected {expected}, got {}",
                describe(&answer)
            ),
        )
        .with_hint(
            "look for other settings for this zone in /etc/dnsmasq.conf and what it includes",
        ))
    }

    /// The first answer before the deadline, whatever it says, or why there was none.
    async fn ask(&self, query: &Query, deadline: Instant) -> std::result::Result<Message, String> {
        loop {
            let attempt = deadline.min(Instant::now() + ATTEMPT_TIMEOUT);
            let cause = match timeout_at(attempt, self.exchange(query)).await {
                Ok(Ok(answer)) => return Ok(answer),
                Ok(Err(error)) => error.to_string(),
                Err(_) => "no reply".to_owned(),
            };
            if Instant::now() + RETRY_INTERVAL >= deadline {
                return Err(cause);
            }
            sleep(RETRY_INTERVAL).await;
        }
    }

    async fn exchange(&self, query: &Query) -> io::Result<Message> {
        let mut request = Message::query();
        request.metadata.recursion_desired = true;
        request.add_query(query.clone());
        let request_bytes = request.to_vec().map_err(io::Error::other)?;

        let any: SocketAddr = if self.server.is_ipv4() {
            (Ipv4Addr::UNSPECIFIED, 0).into()
        } else {
            (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
        };
        let socket = UdpSocket::bind(any).await?;
        // A connected socket reports a closed port at once, and drops what others send.
        socket.connect(self.server).await?;
        socket.send(&request_bytes).await?;
        let mut buffer = vec![0; MAX_ANSWER];
        loop {
            let length = socket.recv(&mut buffer).await?;
            match Message::from_vec(&buffer[..length]) {
                Ok(answer)
                    if answer.metadata.id == request.metadata.id
                        && answer.queries == request.queries =>
                {
                    return Ok(answer);
                }
                _ => {}
            }
        }
    }

    fn no_answer(&self, subject: &str, cause: &str) -> DaemonError {
        DaemonError::new(
            ErrorCode::Timeout,
            format!(
                "no answer from dnsmasq at {} for {subject} within {:?}: {cause}",
                self.server, self.timeout
            ),
        )
        .with_hint(format!(
            "see `journalctl -u {}`, and check that it listens on this address",
            units::DNSMASQ
        ))
    }
}

enum Expected {
    /// Exactly this address, to be cached for at most this many seconds.
    Address(Ipv4Addr, u32),
    /// The name exists without such a record. NXDOMAIN would hide its other records as well.
    Nothing,
}

impl Expected {
    fn matches(&self, answer: &Message) -> bool {
        if answer.metadata.response_code != ResponseCode::NoError {
            return false;
        }
        match (self, answer.answers.as_slice()) {
            (Self::Nothing, []) => true,
            (Self::Address(address, max_ttl), [record]) => {
                record.data == RData::A((*address).into())
                    && record.ttl <= *max_ttl
                    // A configured TTL of 0 turns caching off.
                    && (record.ttl > 0 || *max_ttl == 0)
            }
            _ => false,
        }
    }
}

impl std::fmt::Display for Expected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Address(address, 0) => write!(f, "{address} (TTL 0)"),
            Self::Address(address, ttl) => write!(f, "{address} (TTL 1 to {ttl})"),
            Self::Nothing => f.write_str("no records"),
        }
    }
}

fn describe(answer: &Message) -> String {
    let code = answer.metadata.response_code;
    if code != ResponseCode::NoError {
        return format!("{code:?}");
    }
    if answer.answers.is_empty() {
        return "no records".to_owned();
    }
    let records: Vec<_> = answer
        .answers
        .iter()
        .map(|record| format!("{} (TTL {})", record.data, record.ttl))
        .collect();
    records.join(", ")
}

/// A name in `zone` that nobody asked for before and that no other setting mentions.
fn probe_name(zone: &Hostname) -> Name {
    let id = Uuid::new_v4().simple().to_string();
    Name::from_ascii(format!("probe-{}.{zone}.", &id[..8]))
        // The Zone's own name has the same answer, and leaves no room for a label if it is long.
        .or_else(|_| Name::from_ascii(format!("{zone}.")))
        .unwrap_or_default()
}

fn internal(error: &dyn std::fmt::Display) -> DaemonError {
    DaemonError::new(ErrorCode::Internal, error.to_string())
}

/// What a drop-in makes dnsmasq answer.
///
/// Read back from the rendered text, because after a rollback that is all there is: the last known
/// good file can hold another address and other Zones, and can be older than this process.
#[derive(Debug, PartialEq, Eq)]
struct Served {
    zones: Vec<(Hostname, Ipv4Addr)>,
    ttl: u32,
}

impl Served {
    fn parse(drop_in: &str) -> Result<Self> {
        let mut served = Self {
            zones: Vec::new(),
            // What dnsmasq uses without the option.
            ttl: 0,
        };
        for line in drop_in.lines() {
            let understood = if let Some(rule) = line.strip_prefix("address=/") {
                rule.split_once('/')
                    .and_then(|(zone, address)| Some((zone.parse().ok()?, address.parse().ok()?)))
                    .map(|zone| served.zones.push(zone))
            } else if let Some(ttl) = line.strip_prefix("local-ttl=") {
                ttl.parse().ok().map(|ttl| served.ttl = ttl)
            } else {
                Some(())
            };
            if understood.is_none() {
                return Err(DaemonError::new(
                    ErrorCode::ApplyFailed,
                    format!("not a line dns-manager writes into the dnsmasq drop-in: `{line}`"),
                ));
            }
        }
        Ok(served)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use hickory_resolver::proto::rr::Record;

    use super::*;
    use crate::dns::render::{DropIn, Forwarding};

    const ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 42);
    const TIMEOUT: Duration = Duration::from_secs(10);

    fn drop_in(zones: &[&str], ttl: u32) -> String {
        DropIn {
            zones: zones.iter().map(|zone| zone.parse().unwrap()).collect(),
            address: ADDRESS,
            forwarding: Forwarding::Servers(vec![Ipv4Addr::new(1, 1, 1, 1).into()]),
            ttl,
        }
        .render()
    }

    type Answer = (ResponseCode, Vec<(RData, u32)>);

    fn a(address: [u8; 4]) -> RData {
        RData::A(Ipv4Addr::from(address).into())
    }

    fn aaaa() -> RData {
        RData::AAAA("2001:db8::1".parse().unwrap())
    }

    /// A server that ignores the first `ignored` queries. Returns its address and query count.
    async fn serve(
        ignored: usize,
        answer: impl Fn(&Query) -> Answer + Send + 'static,
    ) -> (SocketAddr, Arc<AtomicUsize>) {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = socket.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let queries = Arc::clone(&count);
        tokio::spawn(async move {
            let mut buffer = [0; 512];
            loop {
                let (length, client) = socket.recv_from(&mut buffer).await.unwrap();
                if queries.fetch_add(1, Ordering::SeqCst) < ignored {
                    continue;
                }
                let mut message = Message::from_vec(&buffer[..length])
                    .unwrap()
                    .into_response();
                let query = message.queries[0].clone();
                let (code, records) = answer(&query);
                message.metadata.response_code = code;
                for (data, ttl) in records {
                    message.add_answer(Record::from_rdata(query.name.clone(), ttl, data));
                }
                let bytes = message.to_vec().unwrap();
                socket.send_to(&bytes, client).await.unwrap();
            }
        });
        (address, count)
    }

    fn good(query: &Query) -> Answer {
        let records = match query.query_type {
            RecordType::A => vec![(a(ADDRESS.octets()), 30)],
            _ => Vec::new(),
        };
        (ResponseCode::NoError, records)
    }

    #[test]
    fn a_rendered_drop_in_is_read_back() {
        let served = Served::parse(&drop_in(&["a.test", "b.a.test"], 30)).unwrap();
        let zones = ["a.test", "b.a.test"].map(|zone| (zone.parse().unwrap(), ADDRESS));
        assert_eq!(
            served,
            Served {
                zones: zones.into(),
                ttl: 30
            }
        );
        assert_eq!(Served::parse("").unwrap().zones, []);
        for foreign in ["address=/a.test/::1", "address=/a/b", "local-ttl=x"] {
            let error = Served::parse(foreign).unwrap_err();
            assert!(error.message.contains(foreign), "{error}");
        }
    }

    #[test]
    fn a_probe_is_a_fresh_name_unless_the_zone_leaves_no_room() {
        let zone: Hostname = "a.test".parse().unwrap();
        let (first, second) = (probe_name(&zone), probe_name(&zone));
        assert_ne!(first, second);
        assert!(first.to_string().ends_with(".a.test."), "{first}");

        let label = "a".repeat(63);
        let longest = format!("{label}.{label}.{label}.{}", "a".repeat(61));
        let zone: Hostname = longest.parse().unwrap();
        assert_eq!(probe_name(&zone).to_string(), format!("{longest}."));
    }

    #[tokio::test]
    async fn every_zone_is_asked_for_both_types() {
        let (server, queries) = serve(0, good).await;
        let verifier = Verifier::with_server(server, TIMEOUT);
        verifier
            .verify(&drop_in(&["a.test", "b.test"], 30))
            .await
            .unwrap();
        assert_eq!(queries.load(Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn a_wrong_answer_names_zone_expected_and_got() {
        let no_error = ResponseCode::NoError;
        let cases: [(RecordType, Answer, &str); 8] = [
            (
                RecordType::A,
                (no_error, vec![(a([192, 0, 2, 1]), 30)]),
                "expected 192.0.2.42 (TTL 1 to 30), got 192.0.2.1 (TTL 30)",
            ),
            (
                RecordType::A,
                (
                    no_error,
                    vec![(a(ADDRESS.octets()), 30), (a([192, 0, 2, 1]), 30)],
                ),
                "got 192.0.2.42 (TTL 30), 192.0.2.1 (TTL 30)",
            ),
            (
                RecordType::A,
                (no_error, vec![(a(ADDRESS.octets()), 31)]),
                "got 192.0.2.42 (TTL 31)",
            ),
            (
                RecordType::A,
                (no_error, vec![(a(ADDRESS.octets()), 0)]),
                "got 192.0.2.42 (TTL 0)",
            ),
            (RecordType::A, (no_error, vec![]), "got no records"),
            (
                RecordType::A,
                (ResponseCode::Refused, vec![]),
                "got Refused",
            ),
            (
                RecordType::AAAA,
                (no_error, vec![(aaaa(), 30)]),
                "expected no records, got 2001:db8::1 (TTL 30)",
            ),
            (
                RecordType::AAAA,
                (ResponseCode::NXDomain, vec![]),
                "expected no records, got NXDomain",
            ),
        ];
        for (record_type, answer, expected) in cases {
            let (server, _) = serve(0, move |query| {
                if query.query_type == record_type {
                    answer.clone()
                } else {
                    good(query)
                }
            })
            .await;
            let verifier = Verifier::with_server(server, TIMEOUT);
            let error = verifier
                .verify(&drop_in(&["a.test"], 30))
                .await
                .unwrap_err();
            assert_eq!(error.code, ErrorCode::ApplyFailed);
            assert!(error.message.contains("zone a.test"), "{error}");
            assert!(error.message.contains(expected), "{expected}: {error}");
        }
    }

    #[tokio::test]
    async fn a_ttl_of_zero_is_right_when_configured() {
        let (server, _) = serve(0, |query| {
            let (code, mut records) = good(query);
            records.iter_mut().for_each(|record| record.1 = 0);
            (code, records)
        })
        .await;
        let verifier = Verifier::with_server(server, TIMEOUT);
        verifier.verify(&drop_in(&["a.test"], 0)).await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_missing_answer_is_asked_for_again() {
        let (server, queries) = serve(3, good).await;
        let verifier = Verifier::with_server(server, TIMEOUT);
        verifier.verify(&drop_in(&["a.test"], 30)).await.unwrap();
        assert_eq!(queries.load(Ordering::SeqCst), 5);
    }

    #[tokio::test(start_paused = true)]
    async fn silence_ends_at_the_deadline() {
        for zones in [&["a.test"][..], &[]] {
            let (server, _) = serve(usize::MAX, good).await;
            let started = Instant::now();
            let verifier = Verifier::with_server(server, TIMEOUT);
            let error = verifier.verify(&drop_in(zones, 30)).await.unwrap_err();
            assert_eq!(error.code, ErrorCode::Timeout);
            assert!(error.message.contains("no reply"), "{error}");
            assert_eq!(error.message.contains("zone a.test"), !zones.is_empty());
            let elapsed = started.elapsed();
            assert!(elapsed <= TIMEOUT, "{elapsed:?}");
            assert!(elapsed > TIMEOUT - ATTEMPT_TIMEOUT, "{elapsed:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn one_bad_zone_neither_hides_nor_delays_the_others() {
        let bad = |query: &Query| {
            let name = query.name.to_string();
            match name.split_once('.').unwrap().1 {
                "refused.test." => (ResponseCode::Refused, Vec::new()),
                _ => good(query),
            }
        };
        let (server, _) = serve(0, bad).await;
        let zones = ["a.test", "refused.test", "z.test"].map(|zone| zone.parse().unwrap());
        let verifier = Verifier::with_server(server, TIMEOUT);
        let results = verifier.verify_each(&zones, ADDRESS, 30).await;
        assert!(results[0].is_ok() && results[2].is_ok(), "{results:?}");
        let error = results[1].as_ref().unwrap_err();
        assert!(error.message.contains("got Refused"), "{error}");

        let (silent, _) = serve(usize::MAX, good).await;
        let zones: Vec<_> = (0..40)
            .map(|n| format!("z{n}.test").parse().unwrap())
            .collect();
        let started = Instant::now();
        let verifier = Verifier::with_server(silent, TIMEOUT);
        let results = verifier.verify_each(&zones, ADDRESS, 30).await;
        assert!(results.iter().all(Result::is_err));
        assert!(started.elapsed() <= TIMEOUT + ATTEMPT_TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn a_closed_port_is_no_answer() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let server = socket.local_addr().unwrap();
        drop(socket);
        let verifier = Verifier::with_server(server, TIMEOUT);
        let error = verifier
            .verify(&drop_in(&["a.test"], 30))
            .await
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::Timeout);
        assert!(error.message.contains("refused"), "{error}");
    }

    #[tokio::test]
    async fn without_zones_any_answer_will_do() {
        let (server, queries) = serve(0, |_| (ResponseCode::NotImp, Vec::new())).await;
        let verifier = Verifier::with_server(server, TIMEOUT);
        verifier.verify(&drop_in(&[], 30)).await.unwrap();
        assert_eq!(queries.load(Ordering::SeqCst), 1);
    }
}
