//! IPv4 and IPv6 listeners on one port, as in the sample configuration.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rootward_proto::{Message, RecordType, zonefile};
use rootward_resolver::client;
use rootward_server::{Acl, Handler, Server, ServerConfig, Zone, ZoneSet};
use tokio::net::UdpSocket;

fn zone() -> Zone {
    let text = "$TTL 300\n@ SOA ns host 1 60 30 600 60\n@ NS ns\nns A 192.0.2.1\n";
    Zone::new(
        "dual.test",
        zonefile::parse(text, "dual.test", "t").unwrap(),
    )
    .unwrap()
}

#[tokio::test]
async fn ipv4_and_ipv6_wildcards_share_a_port() {
    if UdpSocket::bind("[::1]:0").await.is_err() {
        return; // no IPv6 here
    }
    for v4 in ["0.0.0.0", "127.0.0.1"] {
        let port = {
            let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            probe.local_addr().unwrap().port()
        };
        let handler = Arc::new(Handler::new(
            ZoneSet::new(vec![zone()]).unwrap(),
            None,
            Acl::default(),
            1232,
        ));
        let config = ServerConfig {
            listen: vec![
                format!("{v4}:{port}").parse().unwrap(),
                format!("[::]:{port}").parse().unwrap(),
            ],
            ..ServerConfig::default()
        };
        let server = Server::bind(config, handler).await.expect("binds both");
        tokio::spawn(server.run(std::future::pending()));
        for ip in ["127.0.0.1", "::1"] {
            let addr = SocketAddr::new(ip.parse().unwrap(), port);
            let query = Message::query(1, "ns.dual.test", RecordType::A, None);
            let udp = client::udp_exchange(addr, &query, Duration::from_secs(2))
                .await
                .unwrap();
            assert_eq!(udp.answers.len(), 1, "{v4} and [::]: {ip} UDP");
            let tcp = client::tcp_exchange(addr, &query, Duration::from_secs(2))
                .await
                .unwrap();
            assert_eq!(tcp.answers.len(), 1, "{v4} and [::]: {ip} TCP");
        }
    }
}
