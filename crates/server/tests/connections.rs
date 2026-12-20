//! One client can't hold every connection.

mod common;

use std::time::Duration;

use kitsunedns_proto::{Message, RecordType};
use kitsunedns_resolver::client::tcp_exchange;
use kitsunedns_server::{Server, ServerConfig};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

#[tokio::test]
async fn connections_are_limited_per_client() {
    let (handler, _silent) = common::slow_handler().await;
    let server = Server::bind(
        ServerConfig {
            listen: vec!["127.0.0.1:0".parse().unwrap()],
            max_connections_per_client: 2,
            ..ServerConfig::default()
        },
        handler,
    )
    .await
    .unwrap();
    let addr = server.local_addrs()[0];
    tokio::spawn(server.run(std::future::pending()));

    let first = TcpStream::connect(addr).await.unwrap();
    let _second = TcpStream::connect(addr).await.unwrap();
    // The third is accepted by the kernel, then closed by the server.
    let mut third = TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(2), third.read(&mut buf)).await;
    assert!(
        matches!(read, Ok(Ok(0)) | Ok(Err(_))),
        "over the limit: {read:?}"
    );

    // Closing one frees its slot.
    drop(first);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let query = Message::query(1, "ns.p.test", RecordType::A, None);
    let reply = tcp_exchange(addr, &query, Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(reply.header.id, 1);
}
