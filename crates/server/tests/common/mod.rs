//! Shared test setup.

use std::sync::Arc;
use std::time::Duration;

use kitsunedns_proto::zonefile;
use kitsunedns_resolver::{Resolver, ResolverConfig, Upstream};
use kitsunedns_server::{Acl, Handler, Zone, ZoneSet};
use tokio::net::UdpSocket;

const ZONE: &str =
    "$ORIGIN p.test.\n$TTL 300\n@ SOA ns host 1 60 30 600 60\n@ NS ns\nns A 192.0.2.1\n";

/// A handler for the zone p.test whose recursion (open to loopback) forwards
/// to an upstream that never answers, so recursive queries take about 0.8 s
/// and end in SERVFAIL. The silent upstream is returned and must stay open.
pub async fn slow_handler() -> (Arc<Handler>, UdpSocket) {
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
    (handler, silent)
}
