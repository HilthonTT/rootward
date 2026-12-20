//! Queries on one TCP connection are answered as they finish, not in turn.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use kitsunedns_proto::message::MAX_MESSAGE_LEN;
use kitsunedns_proto::{Message, Rcode, RecordType, zonefile};
use kitsunedns_resolver::{Resolver, ResolverConfig, Upstream};
use kitsunedns_server::{Acl, Handler, Server, ServerConfig, Zone, ZoneSet};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

const ZONE: &str =
    "$ORIGIN p.test.\n$TTL 300\n@ SOA ns host 1 60 30 600 60\n@ NS ns\nns A 192.0.2.1\n";

/// A server for p.test whose recursion forwards to an upstream that never
/// answers, so recursive queries are slow. Returns the server's address and
/// the silent upstream, which must stay open.
pub async fn slow_server() -> (SocketAddr, UdpSocket) {
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resolver = Resolver::new(ResolverConfig {
        forwarders: vec![Upstream::from(silent.local_addr().unwrap())],
        dnssec_validation: false,
        query_timeout: Duration::from_millis(800),
        ..ResolverConfig::default()
    })
    .into_shared();
    let zone = Zone::new("p.test", zonefile::parse(ZONE, "p.test", "t").unwrap()).unwrap();
    let handler = Arc::new(Handler::new(
        ZoneSet::new(vec![zone]).unwrap(),
        Some(resolver),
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
    let addr = server.local_addrs()[0];
    tokio::spawn(server.run(std::future::pending()));
    (addr, silent)
}

fn framed(id: u16, qname: &str) -> Vec<u8> {
    let mut msg = Message::query(id, qname, RecordType::A, None);
    msg.header.recursion_desired = true;
    let bytes = msg.to_bytes(MAX_MESSAGE_LEN).unwrap();
    let mut out = (bytes.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&bytes);
    out
}

async fn read_reply(stream: &mut TcpStream) -> Message {
    let len = stream.read_u16().await.unwrap() as usize;
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await.unwrap();
    Message::from_bytes(&buf).unwrap()
}

#[tokio::test]
async fn a_slow_query_does_not_hold_up_the_next_one() {
    let (addr, _silent) = slow_server().await;
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let start = Instant::now();
    let mut both = framed(1, "slow.example");
    both.extend(framed(2, "ns.p.test"));
    stream.write_all(&both).await.unwrap();

    let first = read_reply(&mut stream).await;
    assert_eq!(first.header.id, 2, "the local answer comes first");
    assert!(
        start.elapsed() < Duration::from_millis(400),
        "{:?}",
        start.elapsed()
    );

    let second = read_reply(&mut stream).await;
    assert_eq!(second.header.id, 1);
    assert_eq!(second.rcode(), Rcode::SERVFAIL);
}
