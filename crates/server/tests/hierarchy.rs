//! End-to-end test against a private, DNSSEC-signed DNS hierarchy running on
//! loopback addresses (127.0.0.2-7, Linux only):
//!
//! ```text
//! .               127.0.0.2  signed (test trust anchor)
//! └─ test.        127.0.0.3  signed with NSEC3 and opt-out
//!    ├─ example.test.   127.0.0.4  signed, secure delegation
//!    ├─ insecure.test.  127.0.0.5  unsigned, provably insecure delegation
//!    ├─ broken.test.    127.0.0.6  signed, but DS in parent doesn't match
//!    ├─ evil.test.      127.0.0.7  malicious server attempting cache poisoning
//!    ├─ stripped.test.  127.0.0.8  has a DS, but its server strips all signatures
//!    └─ proofless.test. 127.0.0.9  signed, but a proxy strips wildcard proofs
//!                                  (real server on 127.0.0.10)
//! ```
#![cfg(target_os = "linux")]

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rootward_proto::dnssec::sign::{Denial, SigningKey, sign_zone_with};
use rootward_proto::dnssec::{Security, now};
use rootward_proto::message::MAX_MESSAGE_LEN;
use rootward_proto::{Edns, ExtendedError, Message, RData, Rcode, Record, RecordType, zonefile};
use rootward_resolver::Answer;
use rootward_resolver::{Resolver, ResolverConfig};
use rootward_server::{Acl, Handler, Server, ServerConfig, Zone, ZoneSet};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

struct Keys {
    ksk: SigningKey,
    zsk: SigningKey,
}

impl Keys {
    fn new() -> Keys {
        Keys {
            ksk: SigningKey::generate(true).unwrap(),
            zsk: SigningKey::generate(false).unwrap(),
        }
    }

    fn ds_line(&self, owner: &str) -> String {
        Record::new(owner, 3600, RData::DS(self.ksk.ds(owner))).to_string()
    }
}

fn zone(origin: &str, text: &str, keys: Option<&Keys>) -> Zone {
    zone_with_injected(origin, text, keys, vec![])
}

fn zone_nsec3(origin: &str, text: &str, keys: &Keys) -> Zone {
    let denial = Denial::Nsec3 {
        iterations: 0,
        salt: vec![],
        opt_out: true,
    };
    build_zone(origin, text, Some(keys), vec![], &denial)
}

/// Like `zone`, but adds `injected` records after signing, simulating an
/// attacker who inserts (or strips the signatures of) individual RRsets.
fn zone_with_injected(
    origin: &str,
    text: &str,
    keys: Option<&Keys>,
    injected: Vec<Record>,
) -> Zone {
    build_zone(origin, text, keys, injected, &Denial::Nsec)
}

fn build_zone(
    origin: &str,
    text: &str,
    keys: Option<&Keys>,
    injected: Vec<Record>,
    denial: &Denial,
) -> Zone {
    let mut records = zonefile::parse(&format!("$TTL 3600\n{text}"), origin, origin).unwrap();
    if let Some(k) = keys {
        records = sign_zone_with(
            origin,
            records,
            &k.ksk,
            &k.zsk,
            now() - 3600,
            now() + 86_400,
            denial,
        )
        .unwrap();
    }
    records.extend(injected);
    Zone::new(origin, records).unwrap()
}

async fn serve(ip: &str, port: u16, zones: Vec<Zone>) -> SocketAddr {
    let handler = Arc::new(Handler::new(
        ZoneSet::new(zones).unwrap(),
        None,
        Acl::default(),
        1232,
    ));
    let config = ServerConfig {
        listen: vec![SocketAddr::new(ip.parse().unwrap(), port)],
        ..ServerConfig::default()
    };
    let server = Server::bind(config, handler).await.unwrap();
    let addr = server.local_addrs()[0];
    tokio::spawn(server.run(std::future::pending()));
    addr
}

/// A name server for evil.test that stuffs every reply with forged records:
/// a CNAME into another (unsigned) zone with a forged target address, plus
/// forged example.test data in every section.
async fn serve_attacker(addr: SocketAddr) {
    let socket = UdpSocket::bind(addr).await.unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
                continue;
            };
            let Ok(query) = Message::from_bytes(&buf[..len]) else {
                continue;
            };
            let mut resp = Message::response_to(&query);
            resp.header.authoritative = true;
            let q = &query.questions[0];
            if q.name == "alias.evil.test" {
                resp.answers.push(Record::new(
                    q.name.clone(),
                    300,
                    RData::CNAME("www.insecure.test".into()),
                ));
                resp.answers.push(Record::new(
                    "www.insecure.test",
                    86_400,
                    RData::A("6.6.6.6".parse().unwrap()),
                ));
            } else if q.qtype == RecordType::A {
                resp.answers.push(Record::new(
                    q.name.clone(),
                    300,
                    RData::A("192.0.2.66".parse().unwrap()),
                ));
            }
            let forged = Record::new(
                "www.example.test",
                86_400,
                RData::A("6.6.6.6".parse().unwrap()),
            );
            resp.answers.push(forged.clone());
            resp.authorities.push(Record::new(
                "example.test",
                86_400,
                RData::NS("ns.evil.test".into()),
            ));
            resp.additionals.push(forged);
            resp.additionals.push(Record::new(
                "ns1.example.test",
                86_400,
                RData::A("127.0.0.7".parse().unwrap()),
            ));
            let _ = socket
                .send_to(&resp.to_bytes(MAX_MESSAGE_LEN).unwrap(), peer)
                .await;
        }
    });
}

/// Forwards queries to `upstream` but removes NSEC/NSEC3 records from
/// positive answers, i.e. the proof that a wildcard expansion was allowed.
/// Signatures on the answer itself stay intact.
async fn serve_proof_stripper(addr: SocketAddr, upstream: SocketAddr) {
    let socket = UdpSocket::bind(addr).await.unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
                continue;
            };
            let Ok(query) = Message::from_bytes(&buf[..len]) else {
                continue;
            };
            let Ok(mut resp) =
                rootward_resolver::client::udp_exchange(upstream, &query, Duration::from_secs(1))
                    .await
            else {
                continue;
            };
            if !resp.answers.is_empty() {
                resp.authorities.retain(|r| match &r.rdata {
                    RData::NSEC { .. } | RData::NSEC3(_) => false,
                    RData::RRSIG(s) => {
                        !matches!(s.type_covered, RecordType::NSEC | RecordType::NSEC3)
                    }
                    _ => true,
                });
            }
            let _ = socket
                .send_to(&resp.to_bytes(MAX_MESSAGE_LEN).unwrap(), peer)
                .await;
        }
    });
}

/// Forwards queries to `upstream`, recording each question it sees.
async fn serve_logging_proxy(
    addr: SocketAddr,
    upstream: SocketAddr,
) -> Arc<std::sync::Mutex<Vec<(String, RecordType)>>> {
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = log.clone();
    let socket = Arc::new(UdpSocket::bind(addr).await.unwrap());
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
                continue;
            };
            let Ok(query) = Message::from_bytes(&buf[..len]) else {
                continue;
            };
            let q = &query.questions[0];
            seen.lock().unwrap().push((q.name.clone(), q.qtype));
            let socket = socket.clone();
            tokio::spawn(async move {
                if let Ok(resp) = rootward_resolver::client::udp_exchange(
                    upstream,
                    &query,
                    Duration::from_secs(1),
                )
                .await
                {
                    let _ = socket
                        .send_to(&resp.to_bytes(MAX_MESSAGE_LEN).unwrap(), peer)
                        .await;
                }
            });
        }
    });
    log
}

struct World {
    resolver: Arc<Resolver>,
    recursive: SocketAddr,
    example_server: SocketAddr,
    port: u16,
    root_anchor: rootward_proto::rdata::Ds,
}

async fn build_world() -> World {
    let root_keys = Keys::new();
    let test_keys = Keys::new();
    let example_keys = Keys::new();
    let proofless_keys = Keys::new();
    let broken_keys = Keys::new();
    let unrelated = Keys::new();
    let stripped_keys = Keys::new();

    // Pick a free port on the first address and reuse it for the others.
    let probe = std::net::UdpSocket::bind("127.0.0.2:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);

    let root = zone(
        "",
        &format!(
            "@ SOA a.root-servers.test. hostmaster.test. 1 1800 900 604800 300\n\
             @ NS a.root-servers.test.\n\
             a.root-servers.test. A 127.0.0.2\n\
             test. NS ns.test.\n\
             ns.test. A 127.0.0.3\n\
             {}\n",
            test_keys.ds_line("test")
        ),
        Some(&root_keys),
    );
    let tld = zone_nsec3(
        "test",
        &format!(
            "@ SOA ns.test. hostmaster.test. 1 1800 900 604800 300\n\
             @ NS ns\n\
             ns A 127.0.0.3\n\
             example NS ns1.example\n\
             ns1.example A 127.0.0.4\n\
             {}\n\
             insecure NS ns.insecure\n\
             ns.insecure A 127.0.0.5\n\
             broken NS ns.broken\n\
             ns.broken A 127.0.0.6\n\
             {}\n\
             evil NS ns.evil\n\
             ns.evil A 127.0.0.7\n\
             stripped NS ns.stripped\n\
             ns.stripped A 127.0.0.8\n\
             *.w A 192.0.2.60\n\
             proofless NS ns.proofless\n\
             ns.proofless A 127.0.0.9\n\
             {}\n\
             {}\n",
            example_keys.ds_line("example.test"),
            // The parent vouches for a key the child doesn't use.
            unrelated.ds_line("broken.test"),
            stripped_keys.ds_line("stripped.test"),
            proofless_keys.ds_line("proofless.test"),
        ),
        &test_keys,
    );
    let big_txt = (0..12)
        .map(|i| format!("\"chunk {i} {}\"", "x".repeat(180)))
        .collect::<Vec<_>>()
        .join(" ");
    let example = zone_with_injected(
        "example.test",
        &format!(
            "@ SOA ns1 hostmaster 1 1800 900 604800 300\n\
             @ NS ns1\n\
             ns1 A 127.0.0.4\n\
             www A 192.0.2.10\n\
             alias CNAME www\n\
             ext CNAME www.insecure.test.\n\
             *.wild A 192.0.2.50\n\
             legacy DNAME example.test.\n\
             moved DNAME insecure.test.\n\
             big TXT {big_txt}\n"
        ),
        Some(&example_keys),
        vec![Record::new(
            "unsigned.example.test",
            3600,
            RData::A("192.0.2.99".parse().unwrap()),
        )],
    );
    let insecure = zone(
        "insecure.test",
        "@ SOA ns hostmaster 1 1800 900 604800 300\n@ NS ns\nns A 127.0.0.5\nwww A 192.0.2.20\n",
        None,
    );
    let broken = zone(
        "broken.test",
        "@ SOA ns hostmaster 1 1800 900 604800 300\n@ NS ns\nns A 127.0.0.6\nwww A 192.0.2.30\n",
        Some(&broken_keys),
    );

    // Signed in the parent's eyes, but served without any DNSSEC records.
    let stripped = zone(
        "stripped.test",
        "@ SOA ns hostmaster 1 1800 900 604800 300\n@ NS ns\nns A 127.0.0.8\nwww A 192.0.2.40\n",
        None,
    );

    serve("127.0.0.2", port, vec![root]).await;
    serve("127.0.0.3", port, vec![tld]).await;
    let example_server = serve("127.0.0.4", port, vec![example]).await;
    serve("127.0.0.5", port, vec![insecure]).await;
    serve("127.0.0.6", port, vec![broken]).await;
    serve_attacker(SocketAddr::new("127.0.0.7".parse().unwrap(), port)).await;
    serve("127.0.0.8", port, vec![stripped]).await;
    let proofless = zone(
        "proofless.test",
        "@ SOA ns hostmaster 1 1800 900 604800 300\n@ NS ns\nns A 127.0.0.9\nwww A 192.0.2.70\n*.wild A 192.0.2.71\n",
        Some(&proofless_keys),
    );
    let real = serve("127.0.0.10", port, vec![proofless]).await;
    serve_proof_stripper(SocketAddr::new("127.0.0.9".parse().unwrap(), port), real).await;

    let resolver = Arc::new(
        Resolver::new(ResolverConfig {
            root_hints: vec!["127.0.0.2".parse().unwrap()],
            upstream_port: port,
            query_timeout: Duration::from_millis(500),
            ..ResolverConfig::default()
        })
        .with_trust_anchors(vec![root_keys.ksk.ds("")]),
    );

    let handler = Arc::new(Handler::new(
        ZoneSet::default(),
        Some(resolver.clone()),
        Acl::parse(&["127.0.0.0/8"]).unwrap(),
        1232,
    ));
    let server = Server::bind(
        ServerConfig {
            listen: vec!["127.0.0.1:0".parse().unwrap()],
            ..ServerConfig::default()
        },
        handler,
    )
    .await
    .unwrap();
    let recursive = server.local_addrs()[0];
    tokio::spawn(server.run(std::future::pending()));

    World {
        resolver,
        recursive,
        example_server,
        port,
        root_anchor: root_keys.ksk.ds(""),
    }
}

fn ede_code(answer: &Answer) -> Option<u16> {
    answer.ede.as_ref().map(|e| e.code)
}

fn addresses(records: &[Record]) -> Vec<IpAddr> {
    records
        .iter()
        .filter_map(|r| match r.rdata {
            RData::A(ip) => Some(IpAddr::V4(ip)),
            _ => None,
        })
        .collect()
}

async fn udp(server: SocketAddr, query: &Message) -> Message {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket
        .send_to(&query.to_bytes(MAX_MESSAGE_LEN).unwrap(), server)
        .await
        .unwrap();
    let mut buf = vec![0u8; 65_535];
    let (len, _) = tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buf))
        .await
        .expect("reply in time")
        .unwrap();
    Message::from_bytes(&buf[..len]).unwrap()
}

async fn tcp(server: SocketAddr, query: &Message) -> Message {
    let mut stream = TcpStream::connect(server).await.unwrap();
    let bytes = query.to_bytes(MAX_MESSAGE_LEN).unwrap();
    stream.write_u16(bytes.len() as u16).await.unwrap();
    stream.write_all(&bytes).await.unwrap();
    let len = stream.read_u16().await.unwrap() as usize;
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await.unwrap();
    Message::from_bytes(&buf).unwrap()
}

fn query(name: &str, qtype: RecordType, dnssec: bool) -> Message {
    let edns = dnssec.then(|| Edns::new(1232, true));
    let mut q = Message::query(rand_id(), name, qtype, edns);
    q.header.recursion_desired = true;
    q
}

fn rand_id() -> u16 {
    (now() as u16).wrapping_mul(31).wrapping_add(7)
}

#[tokio::test(flavor = "multi_thread")]
async fn resolves_and_validates_a_private_hierarchy() {
    let w = build_world().await;
    let r = &w.resolver;

    let a = r.resolve("www.example.test", RecordType::A).await.unwrap();
    assert_eq!((a.rcode, a.security), (Rcode::NOERROR, Security::Secure));
    assert_eq!(
        addresses(&a.answers),
        vec!["192.0.2.10".parse::<IpAddr>().unwrap()]
    );

    let nx = r.resolve("nope.example.test", RecordType::A).await.unwrap();
    assert_eq!((nx.rcode, nx.security), (Rcode::NXDOMAIN, Security::Secure));

    // The validated NSEC records cover other names too (RFC 8198): answered
    // without asking upstream.
    let before = r.stats();
    let nx2 = r
        .resolve("nope2.example.test", RecordType::A)
        .await
        .unwrap();
    assert_eq!(
        (nx2.rcode, nx2.security),
        (Rcode::NXDOMAIN, Security::Secure)
    );
    let after = r.stats();
    assert_eq!(after.upstream_queries, before.upstream_queries);
    assert_eq!(after.nsec_synthesized, before.nsec_synthesized + 1);

    // test. uses NSEC3: hashed denial and opt-out insecure delegations.
    // An unsigned delegation could hide in the opt-out span, so NXDOMAIN
    // isn't authenticated (RFC 5155 section 9.2).
    let nx3 = r.resolve("nope.test", RecordType::A).await.unwrap();
    assert_eq!(
        (nx3.rcode, nx3.security),
        (Rcode::NXDOMAIN, Security::Insecure)
    );
    let nodata3 = r.resolve("ns.test", RecordType::AAAA).await.unwrap();
    assert_eq!(
        (nodata3.rcode, nodata3.security, nodata3.answers.len()),
        (Rcode::NOERROR, Security::Secure, 0)
    );

    let nodata = r
        .resolve("www.example.test", RecordType::AAAA)
        .await
        .unwrap();
    assert_eq!(
        (nodata.rcode, nodata.security, nodata.answers.len()),
        (Rcode::NOERROR, Security::Secure, 0)
    );

    let alias = r
        .resolve("alias.example.test", RecordType::A)
        .await
        .unwrap();
    assert_eq!(alias.security, Security::Secure);
    assert_eq!(
        addresses(&alias.answers),
        vec!["192.0.2.10".parse::<IpAddr>().unwrap()]
    );

    // Wildcard expansions are secure only with a no-closer-match proof
    // (NSEC in example.test, NSEC3 in test.).
    // A denial that rests on test.'s opt-out span isn't authenticated.
    for (qname, addr, denial) in [
        ("foo.wild.example.test", "192.0.2.50", Security::Secure),
        ("foo.w.test", "192.0.2.60", Security::Insecure),
    ] {
        let wild = r.resolve(qname, RecordType::A).await.unwrap();
        assert_eq!(
            (wild.rcode, wild.security),
            (Rcode::NOERROR, Security::Secure),
            "{qname}"
        );
        assert_eq!(
            addresses(&wild.answers),
            vec![addr.parse::<IpAddr>().unwrap()]
        );
        let wild_nodata = r.resolve(qname, RecordType::AAAA).await.unwrap();
        assert_eq!(
            (
                wild_nodata.rcode,
                wild_nodata.security,
                wild_nodata.answers.len()
            ),
            (Rcode::NOERROR, denial, 0),
            "{qname} AAAA"
        );
    }
    let literal = r
        .resolve("*.wild.example.test", RecordType::A)
        .await
        .unwrap();
    assert_eq!(
        literal.security,
        Security::Secure,
        "the wildcard owner itself"
    );

    // DNAME: the signed DNAME vouches for the unsigned synthesized CNAME.
    let dname = r
        .resolve("www.legacy.example.test", RecordType::A)
        .await
        .unwrap();
    assert_eq!(
        (dname.rcode, dname.security),
        (Rcode::NOERROR, Security::Secure)
    );
    assert_eq!(
        addresses(&dname.answers),
        vec!["192.0.2.10".parse::<IpAddr>().unwrap()]
    );
    let moved = r
        .resolve("www.moved.example.test", RecordType::A)
        .await
        .unwrap();
    assert_eq!(
        moved.security,
        Security::Insecure,
        "DNAME into an insecure zone"
    );
    assert_eq!(
        addresses(&moved.answers),
        vec!["192.0.2.20".parse::<IpAddr>().unwrap()]
    );

    let insecure = r.resolve("www.insecure.test", RecordType::A).await.unwrap();
    assert_eq!(insecure.security, Security::Insecure);
    assert_eq!(
        addresses(&insecure.answers),
        vec!["192.0.2.20".parse::<IpAddr>().unwrap()]
    );

    // A secure CNAME into an insecure zone yields an insecure answer.
    let ext = r.resolve("ext.example.test", RecordType::A).await.unwrap();
    assert_eq!(ext.security, Security::Insecure);
    assert_eq!(
        addresses(&ext.answers),
        vec!["192.0.2.20".parse::<IpAddr>().unwrap()]
    );

    let broken = r.resolve("www.broken.test", RecordType::A).await.unwrap();
    assert_eq!(broken.security, Security::Bogus);
    assert_eq!(ede_code(&broken), Some(ExtendedError::DNSKEY_MISSING));

    // An RRset without signatures inside a signed zone is rejected.
    let unsigned = r
        .resolve("unsigned.example.test", RecordType::A)
        .await
        .unwrap();
    assert_eq!(unsigned.security, Security::Bogus);
    assert_eq!(ede_code(&unsigned), Some(ExtendedError::RRSIGS_MISSING));

    // Signature stripping (downgrade) is detected because the parent has a DS.
    let stripped = r.resolve("www.stripped.test", RecordType::A).await.unwrap();
    assert_eq!(stripped.security, Security::Bogus);
    assert!(stripped.ede.is_some());

    // A correctly signed wildcard expansion without its proof could be
    // replayed for names that do exist, so it is bogus.
    let www = r
        .resolve("www.proofless.test", RecordType::A)
        .await
        .unwrap();
    assert_eq!(
        www.security,
        Security::Secure,
        "ordinary answers pass the proxy"
    );
    let wild = r
        .resolve("foo.wild.proofless.test", RecordType::A)
        .await
        .unwrap();
    assert_eq!(wild.security, Security::Bogus);
    assert_eq!(ede_code(&wild), Some(ExtendedError::NSEC_MISSING));
    assert_eq!(www.ede, None, "secure answers carry no error");
}

#[tokio::test(flavor = "multi_thread")]
async fn rejects_cache_poisoning_from_out_of_bailiwick_servers() {
    let w = build_world().await;
    let r = &w.resolver;

    let evil = r.resolve("www.evil.test", RecordType::A).await.unwrap();
    assert_eq!(
        addresses(&evil.answers),
        vec!["192.0.2.66".parse::<IpAddr>().unwrap()]
    );
    assert!(
        evil.answers.iter().all(|rec| rec.name == "www.evil.test"),
        "forged records leaked: {:?}",
        evil.answers
    );

    let real = r.resolve("www.example.test", RecordType::A).await.unwrap();
    assert_eq!(
        addresses(&real.answers),
        vec!["192.0.2.10".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(real.security, Security::Secure);

    // A CNAME into an unsigned zone, with a forged address for the target
    // attached. DNSSEC can't help here (the target zone is unsigned); only
    // the bailiwick rule stops the forged record from being believed.
    let chained = r.resolve("alias.evil.test", RecordType::A).await.unwrap();
    assert_eq!(chained.security, Security::Insecure);
    assert_eq!(
        addresses(&chained.answers),
        vec!["192.0.2.20".parse::<IpAddr>().unwrap()]
    );
    let target = r.resolve("www.insecure.test", RecordType::A).await.unwrap();
    assert_eq!(
        addresses(&target.answers),
        vec!["192.0.2.20".parse::<IpAddr>().unwrap()]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn serves_clients_over_udp_and_tcp() {
    let w = build_world().await;

    // DO=1: AD set, RRSIGs included.
    let resp = udp(w.recursive, &query("www.example.test", RecordType::A, true)).await;
    assert_eq!(resp.rcode(), Rcode::NOERROR);
    assert!(resp.header.authentic_data && resp.header.recursion_available);
    assert!(resp.answers.iter().any(|r| r.rtype() == RecordType::RRSIG));

    // DO=0: no DNSSEC records, no AD.
    let plain = udp(
        w.recursive,
        &query("www.example.test", RecordType::A, false),
    )
    .await;
    assert!(!plain.header.authentic_data);
    assert!(plain.answers.iter().all(|r| r.rtype() == RecordType::A));

    // Bogus data is withheld unless checking is disabled.
    let bogus = udp(w.recursive, &query("www.broken.test", RecordType::A, true)).await;
    assert_eq!(bogus.rcode(), Rcode::SERVFAIL);
    // ... with the reason as an Extended DNS Error (RFC 8914).
    let edes = bogus.edns.as_ref().unwrap().extended_errors();
    assert_eq!(edes.len(), 1);
    assert_eq!(edes[0].code, ExtendedError::DNSKEY_MISSING);
    assert!(edes[0].text.contains("broken.test"), "{edes:?}");
    let mut cd = query("www.broken.test", RecordType::A, true);
    cd.header.checking_disabled = true;
    let unchecked = udp(w.recursive, &cd).await;
    assert_eq!(unchecked.rcode(), Rcode::NOERROR);
    assert!(!unchecked.header.authentic_data);

    // Large answers are truncated over plain UDP and complete over TCP.
    let truncated = udp(
        w.recursive,
        &query("big.example.test", RecordType::TXT, false),
    )
    .await;
    assert!(truncated.header.truncated);
    assert!(truncated.answers.is_empty());
    let full = tcp(
        w.recursive,
        &query("big.example.test", RecordType::TXT, false),
    )
    .await;
    assert!(!full.header.truncated);
    assert_eq!(full.answers.len(), 1);

    // Many concurrent clients.
    let mut tasks = Vec::new();
    for _ in 0..50 {
        let server = w.recursive;
        tasks.push(tokio::spawn(async move {
            udp(server, &query("alias.example.test", RecordType::A, false)).await
        }));
    }
    for t in tasks {
        assert_eq!(t.await.unwrap().rcode(), Rcode::NOERROR);
    }

    // The authoritative server answers with AA and refuses recursion.
    let auth = udp(
        w.example_server,
        &query("www.example.test", RecordType::A, true),
    )
    .await;
    assert!(auth.header.authoritative && !auth.header.recursion_available);
    let refused = udp(
        w.example_server,
        &query("www.google.com", RecordType::A, false),
    )
    .await;
    assert_eq!(refused.rcode(), Rcode::REFUSED);
}

#[tokio::test(flavor = "multi_thread")]
async fn refuses_recursion_to_clients_outside_the_acl() {
    let w = build_world().await;
    let handler = Handler::new(
        ZoneSet::default(),
        Some(w.resolver.clone()),
        Acl::parse(&["10.0.0.0/8"]).unwrap(),
        1232,
    );
    let resp = handler
        .respond(
            &query("www.example.test", RecordType::A, false),
            "192.0.2.1".parse().unwrap(),
        )
        .await;
    assert_eq!(resp.rcode(), Rcode::REFUSED);
    assert!(!resp.header.recursion_available);

    let resp = handler
        .respond(
            &query("www.example.test", RecordType::A, true),
            "192.0.2.1".parse().unwrap(),
        )
        .await;
    let edes = resp.edns.unwrap().extended_errors();
    assert_eq!(edes[0].code, ExtendedError::PROHIBITED);
}

#[tokio::test(flavor = "multi_thread")]
async fn minimises_the_names_sent_upstream() {
    let w = build_world().await;
    // A logging proxy for the root server, on an address of its own.
    let root = SocketAddr::new("127.0.0.2".parse().unwrap(), w.port);
    let proxy = SocketAddr::new("127.0.0.11".parse().unwrap(), w.port);
    let seen = serve_logging_proxy(proxy, root).await;

    for minimise in [true, false] {
        seen.lock().unwrap().clear();
        let r = Resolver::new(ResolverConfig {
            root_hints: vec![proxy.ip()],
            upstream_port: w.port,
            query_timeout: Duration::from_millis(500),
            qname_minimisation: minimise,
            ..ResolverConfig::default()
        })
        .with_trust_anchors(vec![w.root_anchor.clone()]);
        let a = r.resolve("www.example.test", RecordType::A).await.unwrap();
        assert_eq!((a.rcode, a.security), (Rcode::NOERROR, Security::Secure));
        let nx = r.resolve("nope.example.test", RecordType::A).await.unwrap();
        assert_eq!((nx.rcode, nx.security), (Rcode::NXDOMAIN, Security::Secure));

        let names: Vec<String> = seen
            .lock()
            .unwrap()
            .iter()
            .map(|(n, _)| n.clone())
            .collect();
        let leaked = names.iter().any(|n| n.ends_with("example.test"));
        if minimise {
            assert!(!leaked, "the root saw {names:?}");
            assert!(names.iter().any(|n| n == "test"), "the root saw {names:?}");
        } else {
            assert!(leaked, "without minimisation the root sees the full name");
        }
    }
}
