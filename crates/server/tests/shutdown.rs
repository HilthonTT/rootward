//! Shutting down lets queries in progress finish, without waiting for idle
//! connections.

mod common;

use std::time::{Duration, Instant};

use kitsunedns_proto::message::MAX_MESSAGE_LEN;
use kitsunedns_proto::{Message, Rcode, RecordType};
use kitsunedns_server::{Server, ServerConfig};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::oneshot;

#[tokio::test]
async fn shutdown_answers_queries_in_progress() {
    let (handler, _silent) = common::slow_handler().await;
    let server = Server::bind(
        ServerConfig {
            listen: vec!["127.0.0.1:0".parse().unwrap()],
            tcp_idle_timeout: Duration::from_secs(30),
            ..ServerConfig::default()
        },
        handler,
    )
    .await
    .unwrap();
    let addr = server.local_addrs()[0];
    let (stop, stopped) = oneshot::channel::<()>();
    let running = tokio::spawn(server.run(async {
        let _ = stopped.await;
    }));

    // An idle connection must not keep the server up for its idle timeout.
    let _idle = TcpStream::connect(addr).await.unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut query = Message::query(5, "slow.example", RecordType::A, None);
    query.header.recursion_desired = true;
    client
        .send_to(&query.to_bytes(MAX_MESSAGE_LEN).unwrap(), addr)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let start = Instant::now();
    stop.send(()).unwrap();

    // The query needs most of a second more: the server must still be
    // running while it finishes, since the process ends once run() returns.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!running.is_finished(), "stopped with a query in progress");

    let mut buf = vec![0u8; 2048];
    let (len, _) = tokio::time::timeout(Duration::from_secs(3), client.recv_from(&mut buf))
        .await
        .expect("the query in progress is answered")
        .unwrap();
    let reply = Message::from_bytes(&buf[..len]).unwrap();
    assert_eq!((reply.header.id, reply.rcode()), (5, Rcode::SERVFAIL));

    tokio::time::timeout(Duration::from_secs(3), running)
        .await
        .expect("the server stops without waiting out the idle connection")
        .unwrap();
    assert!(start.elapsed() < Duration::from_secs(3));
}
