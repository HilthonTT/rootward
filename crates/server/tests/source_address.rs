//! UDP replies come from the address the query was sent to, even on a
//! socket bound to every address.

#![cfg(target_os = "linux")]

mod common;

use std::time::Duration;

use kitsunedns_proto::message::MAX_MESSAGE_LEN;
use kitsunedns_proto::{Message, RecordType};
use kitsunedns_server::{Server, ServerConfig};
use tokio::net::UdpSocket;

#[tokio::test]
async fn replies_come_from_the_queried_address() {
    let (handler, _silent) = common::slow_handler().await;
    let server = Server::bind(
        ServerConfig {
            listen: vec!["0.0.0.0:0".parse().unwrap()],
            ..ServerConfig::default()
        },
        handler,
    )
    .await
    .unwrap();
    let port = server.local_addrs()[0].port();
    tokio::spawn(server.run(std::future::pending()));

    // Linux routes all of 127.0.0.0/8 to loopback. Without care, a reply to
    // a query sent to 127.0.0.2 leaves from 127.0.0.1, and the connected
    // client socket never sees it.
    for (i, server_ip) in ["127.0.0.1", "127.0.0.2", "127.0.0.3"]
        .into_iter()
        .enumerate()
    {
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect((server_ip, port)).await.unwrap();
        let query = Message::query(i as u16, "ns.p.test", RecordType::A, None);
        client
            .send(&query.to_bytes(MAX_MESSAGE_LEN).unwrap())
            .await
            .unwrap();
        let mut buf = [0u8; 512];
        let len = tokio::time::timeout(Duration::from_secs(2), client.recv(&mut buf))
            .await
            .unwrap_or_else(|_| panic!("no reply from {server_ip}"))
            .unwrap();
        assert_eq!(
            Message::from_bytes(&buf[..len]).unwrap().header.id,
            i as u16
        );
    }
}
