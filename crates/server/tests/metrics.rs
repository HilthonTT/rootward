//! The Prometheus endpoint reflects what the server did.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use kitsunedns_proto::message::MAX_MESSAGE_LEN;
use kitsunedns_proto::{Message, RecordType, zonefile};
use kitsunedns_resolver::client::{tcp_exchange, udp_exchange};
use kitsunedns_server::{
    Acl, Handler, RateLimitConfig, RateLimiter, Server, ServerConfig, Zone, ZoneSet,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

const ZONE: &str =
    "$ORIGIN m.test.\n$TTL 300\n@ SOA ns host 1 60 30 600 60\n@ NS ns\nns A 192.0.2.1\n";

async fn http_get(addr: SocketAddr, path: &str) -> (String, String) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    let mut raw = String::new();
    s.read_to_string(&mut raw).await.unwrap();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap();
    (head.to_string(), body.to_string())
}

fn value(metrics: &str, series: &str) -> u64 {
    metrics
        .lines()
        .find_map(|l| l.strip_prefix(series)?.strip_prefix(' ')?.parse().ok())
        .unwrap_or_else(|| panic!("{series} missing from:\n{metrics}"))
}

#[tokio::test]
async fn metrics_endpoint_counts_queries() {
    let zone = Zone::new("m.test", zonefile::parse(ZONE, "m.test", "t").unwrap()).unwrap();
    let limiter = RateLimiter::new(RateLimitConfig {
        responses_per_second: 1,
        slip: 0,
        ..RateLimitConfig::default()
    });
    let handler = Arc::new(
        Handler::new(
            ZoneSet::new(vec![zone]).unwrap(),
            None,
            Acl::default(),
            1232,
        )
        .with_rate_limiter(limiter),
    );
    let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let server = Server::bind(
        ServerConfig {
            listen: vec![any],
            metrics_listen: Some(any),
            ..ServerConfig::default()
        },
        handler,
    )
    .await
    .unwrap();
    let dns = server.local_addrs()[0];
    let metrics = server.metrics_addr().unwrap();
    tokio::spawn(server.run(std::future::pending()));

    let wait = Duration::from_millis(300);
    let q = |id| Message::query(id, "ns.m.test", RecordType::A, None);
    udp_exchange(dns, &q(1), wait).await.unwrap();
    tcp_exchange(dns, &q(2), wait).await.unwrap();
    tcp_exchange(
        dns,
        &Message::query(3, "nope.m.test", RecordType::A, None),
        wait,
    )
    .await
    .unwrap();
    // A refused zone transfer (the default transfer ACL is empty).
    tcp_exchange(
        dns,
        &Message::query(4, "m.test", RecordType::AXFR, None),
        wait,
    )
    .await
    .unwrap();
    // Identical UDP responses beyond 1/s are dropped (slip 0).
    let sock = UdpSocket::bind(any).await.unwrap();
    let bytes = q(9).to_bytes(MAX_MESSAGE_LEN).unwrap();
    for _ in 0..5 {
        sock.send_to(&bytes, dns).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(200)).await;

    let (head, body) = http_get(metrics, "/metrics").await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert!(
        head.to_lowercase()
            .contains("content-type: text/plain; version=0.0.4")
    );
    assert_eq!(
        value(&body, "kitsunedns_queries_total{transport=\"udp\"}"),
        6
    );
    assert_eq!(
        value(&body, "kitsunedns_queries_total{transport=\"tcp\"}"),
        3
    );
    assert_eq!(
        value(&body, "kitsunedns_responses_total{rcode=\"NXDOMAIN\"}"),
        1
    );
    assert_eq!(
        value(&body, "kitsunedns_zone_transfers_total{result=\"refused\"}"),
        1
    );
    assert!(value(&body, "kitsunedns_rate_limited_total{action=\"drop\"}") >= 3);
    assert_eq!(value(&body, "kitsunedns_zones"), 1);
    assert!(body.contains("# TYPE kitsunedns_queries_total counter"));
    assert!(
        !body.contains("kitsunedns_cache_entries"),
        "no resolver, no resolver metrics"
    );

    let (head, body) = http_get(metrics, "/health").await;
    assert!(head.starts_with("HTTP/1.1 200") && body == "ok\n");
    let (head, _) = http_get(metrics, "/elsewhere").await;
    assert!(head.starts_with("HTTP/1.1 404"));
}
