//! DNS over TLS, HTTPS and QUIC end to end, with a self-signed certificate.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use data_encoding::BASE64URL_NOPAD;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rootward_proto::message::MAX_MESSAGE_LEN;
use rootward_proto::{Message, RData, RecordType, zonefile};
use rootward_server::{Acl, CertStore, Handler, Server, ServerConfig, Zone, ZoneSet};
use rustls_pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const ZONE: &str = "$ORIGIN enc.test.\n$TTL 300\n@ SOA ns host 1 60 30 600 60\n@ NS ns\nns A 192.0.2.1\nwww A 192.0.2.80\n";

struct Tls {
    der: CertificateDer<'static>,
}

fn write_cert(dir: &Path) -> Tls {
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    std::fs::write(dir.join("cert.pem"), cert.pem()).unwrap();
    std::fs::write(dir.join("key.pem"), signing_key.serialize_pem()).unwrap();
    Tls {
        der: cert.der().clone(),
    }
}

fn client_config(tls: &Tls, alpn: &[u8]) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(tls.der.clone()).unwrap();
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![alpn.to_vec()];
    Arc::new(config)
}

async fn start(dir: &Path) -> (SocketAddr, SocketAddr, SocketAddr, Arc<CertStore>) {
    start_with(dir, ServerConfig::default()).await
}

async fn start_with(
    dir: &Path,
    base: ServerConfig,
) -> (SocketAddr, SocketAddr, SocketAddr, Arc<CertStore>) {
    let zone = Zone::new("enc.test", zonefile::parse(ZONE, "enc.test", "t").unwrap()).unwrap();
    let handler = Arc::new(Handler::new(
        ZoneSet::new(vec![zone]).unwrap(),
        None,
        Acl::default(),
        1232,
    ));
    let certs = CertStore::load(&dir.join("cert.pem"), &dir.join("key.pem")).unwrap();
    let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let config = ServerConfig {
        listen: vec![any],
        dot_listen: vec![any],
        doh_listen: vec![any],
        doq_listen: vec![any],
        ..base
    };
    let server = Server::bind_with_tls(config, handler, Some(certs.clone()))
        .await
        .unwrap();
    let (dot, doh, doq) = server.encrypted_addrs();
    tokio::spawn(server.run(std::future::pending()));
    (dot[0], doh[0], doq[0], certs)
}

fn query(id: u16) -> Vec<u8> {
    Message::query(id, "www.enc.test", RecordType::A, None)
        .to_bytes(MAX_MESSAGE_LEN)
        .unwrap()
}

fn assert_www(bytes: &[u8]) {
    let msg = Message::from_bytes(bytes).unwrap();
    assert!(msg.header.authoritative);
    assert_eq!(
        msg.answers[0].rdata,
        RData::A("192.0.2.80".parse().unwrap())
    );
}

async fn dot_query(addr: SocketAddr, tls: &Tls) -> std::io::Result<Vec<u8>> {
    let connector = tokio_rustls::TlsConnector::from(client_config(tls, b"dot"));
    let tcp = TcpStream::connect(addr).await?;
    let mut stream = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await?;
    let q = query(42);
    let mut framed = (q.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(&q);
    stream.write_all(&framed).await?;
    let len = stream.read_u16().await? as usize;
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

#[tokio::test]
async fn dns_over_tls() {
    let dir = tempfile::tempdir().unwrap();
    let tls = write_cert(dir.path());
    let (dot, _, _, certs) = start(dir.path()).await;
    assert_www(&dot_query(dot, &tls).await.unwrap());

    // A renewed certificate is picked up on reload, without a restart.
    let renewed = write_cert(dir.path());
    assert!(
        dot_query(dot, &renewed).await.is_err(),
        "still the old certificate"
    );
    certs.reload().unwrap();
    assert_www(&dot_query(dot, &renewed).await.unwrap());
}

#[tokio::test]
async fn dns_over_https() {
    let dir = tempfile::tempdir().unwrap();
    let tls = write_cert(dir.path());
    let (_, doh, _, _) = start(dir.path()).await;
    let name = ServerName::try_from("localhost").unwrap();

    // HTTP/2 GET with base64url (RFC 8484 section 4.1).
    let connector = tokio_rustls::TlsConnector::from(client_config(&tls, b"h2"));
    let stream = connector
        .connect(name.clone(), TcpStream::connect(doh).await.unwrap())
        .await
        .unwrap();
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
    tokio::spawn(conn);
    let uri = format!(
        "https://localhost/dns-query?dns={}",
        BASE64URL_NOPAD.encode(&query(0))
    );
    let req = hyper::Request::get(uri)
        .header("accept", "application/dns-message")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["content-type"], "application/dns-message");
    assert_eq!(resp.headers()["cache-control"], "max-age=300");
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_www(&body);

    for (uri, status) in [
        ("https://localhost/other", 404),
        ("https://localhost/dns-query?dns=!!", 400),
        ("https://localhost/dns-query", 400),
    ] {
        let req = hyper::Request::get(uri)
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(
            sender.send_request(req).await.unwrap().status(),
            status,
            "{uri}"
        );
    }

    // HTTP/1.1 POST.
    let connector = tokio_rustls::TlsConnector::from(client_config(&tls, b"http/1.1"));
    let mut stream = connector
        .connect(name, TcpStream::connect(doh).await.unwrap())
        .await
        .unwrap();
    let q = query(0);
    let head = format!(
        "POST /dns-query HTTP/1.1\r\nhost: localhost\r\ncontent-type: application/dns-message\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        q.len()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(&q).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&raw[..split]).to_lowercase();
    assert!(head.starts_with("http/1.1 200"), "{head}");
    assert_www(&raw[split + 4..]);
}

#[tokio::test]
async fn idle_http2_connection_gives_its_slot_back() {
    let dir = tempfile::tempdir().unwrap();
    let tls = write_cert(dir.path());
    let config = ServerConfig {
        max_tcp_connections: 1,
        tcp_idle_timeout: Duration::from_secs(1),
        ..ServerConfig::default()
    };
    let (dot, doh, _, _) = start_with(dir.path(), config).await;

    // An HTTP/2 client that completes the handshake and then sends nothing.
    let connector = tokio_rustls::TlsConnector::from(client_config(&tls, b"h2"));
    let stream = connector
        .connect(
            ServerName::try_from("localhost").unwrap(),
            TcpStream::connect(doh).await.unwrap(),
        )
        .await
        .unwrap();
    let (_sender, conn) = hyper::client::conn::http2::handshake::<_, _, Full<Bytes>>(
        TokioExecutor::new(),
        TokioIo::new(stream),
    )
    .await
    .unwrap();
    let idle = tokio::spawn(conn);

    // Once it has been idle for the timeout, its slot is free again.
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_www(&dot_query(dot, &tls).await.unwrap());
    // And the server closed the idle connection.
    let closed = tokio::time::timeout(Duration::from_secs(3), idle).await;
    assert!(closed.is_ok(), "idle HTTP/2 connection still open");
}

#[tokio::test]
async fn stalled_http_request_is_timed_out() {
    let dir = tempfile::tempdir().unwrap();
    let tls = write_cert(dir.path());
    let config = ServerConfig {
        tcp_idle_timeout: Duration::from_millis(500),
        ..ServerConfig::default()
    };
    let (_, doh, _, _) = start_with(dir.path(), config).await;
    let mut stream = tokio_rustls::TlsConnector::from(client_config(&tls, b"http/1.1"))
        .connect(
            ServerName::try_from("localhost").unwrap(),
            TcpStream::connect(doh).await.unwrap(),
        )
        .await
        .unwrap();
    // Promises a body that never comes.
    stream
        .write_all(b"POST /dns-query HTTP/1.1\r\nhost: localhost\r\ncontent-type: application/dns-message\r\ncontent-length: 100\r\n\r\n")
        .await
        .unwrap();
    let mut reply = Vec::new();
    let closed = tokio::time::timeout(Duration::from_secs(4), stream.read_to_end(&mut reply)).await;
    assert!(
        closed.is_ok(),
        "connection still held after 8 idle timeouts"
    );
}

#[tokio::test]
async fn dns_over_quic() {
    let dir = tempfile::tempdir().unwrap();
    let tls = write_cert(dir.path());
    let (_, _, doq, _) = start(dir.path()).await;

    let crypto =
        quinn::crypto::rustls::QuicClientConfig::try_from(client_config(&tls, b"doq")).unwrap();
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    let conn = endpoint.connect(doq, "localhost").unwrap().await.unwrap();

    // Several queries, each on its own stream, over one connection.
    for _ in 0..3 {
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let q = query(0);
        let mut framed = (q.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&q);
        send.write_all(&framed).await.unwrap();
        send.finish().unwrap();
        let data = recv.read_to_end(65_537).await.unwrap();
        assert_eq!(
            u16::from_be_bytes([data[0], data[1]]) as usize,
            data.len() - 2
        );
        assert_www(&data[2..]);
    }

    // Cancelling one query leaves the connection open for others.
    let (mut send, _recv) = conn.open_bi().await.unwrap();
    send.write_all(&[0]).await.unwrap();
    send.reset(0u32.into()).unwrap();
    let closed = tokio::time::timeout(Duration::from_millis(300), conn.closed()).await;
    assert!(closed.is_err(), "connection closed: {closed:?}");

    // A non-zero message ID is a protocol error (RFC 9250 section 4.2.1).
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let q = query(7);
    let mut framed = (q.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(&q);
    send.write_all(&framed).await.unwrap();
    send.finish().unwrap();
    assert!(recv.read_to_end(65_537).await.is_err());
    let reason = tokio::time::timeout(Duration::from_secs(2), conn.closed())
        .await
        .unwrap();
    assert!(
        reason.to_string().contains("protocol error") || reason.to_string().contains("0x2"),
        "{reason}"
    );
}

#[tokio::test]
async fn forged_quic_packets_take_no_connection_slot() {
    let dir = tempfile::tempdir().unwrap();
    let tls = write_cert(dir.path());
    let config = ServerConfig {
        max_tcp_connections: 1,
        ..ServerConfig::default()
    };
    let (dot, _, doq, _) = start_with(dir.path(), config).await;

    // Record the first packet of a genuine client...
    let recorder = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let crypto =
        quinn::crypto::rustls::QuicClientConfig::try_from(client_config(&tls, b"doq")).unwrap();
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    let _connecting = endpoint
        .connect(recorder.local_addr().unwrap(), "localhost")
        .unwrap();
    let mut packet = vec![0u8; 2048];
    let len = recorder.recv(&mut packet).await.unwrap();

    // ...and send it from an address that never answers, as if forged.
    let forger = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    forger.send_to(&packet[..len], doq).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;

    // The only connection slot is still free.
    assert_www(&dot_query(dot, &tls).await.unwrap());
}

#[tokio::test]
async fn forwards_over_tls_and_https() {
    use rootward_resolver::{Protocol, Resolver, ResolverConfig, Upstream};

    let dir = tempfile::tempdir().unwrap();
    let tls = write_cert(dir.path());
    let (dot, doh, _, _) = start(dir.path()).await;
    let name = Some("localhost".to_string());
    let upstreams = [
        Upstream {
            addr: dot,
            protocol: Protocol::Tls {
                server_name: name.clone(),
            },
        },
        Upstream {
            addr: doh,
            protocol: Protocol::Https {
                server_name: name.clone(),
                path: "/dns-query".into(),
            },
        },
    ];
    for upstream in upstreams {
        let resolver = Arc::new(Resolver::new(ResolverConfig {
            forwarders: vec![upstream.clone()],
            forwarder_roots: vec![tls.der.clone()],
            dnssec_validation: false,
            ..ResolverConfig::default()
        }));
        // Several lookups, so kept connections get reused.
        for (i, qname) in ["www.enc.test", "ns.enc.test", "www.enc.test"]
            .iter()
            .enumerate()
        {
            resolver.clear_cache();
            let answer = resolver
                .resolve(qname, RecordType::A)
                .await
                .unwrap_or_else(|e| panic!("{upstream} lookup {i}: {e}"));
            assert_eq!(answer.answers.len(), 1, "{upstream}");
        }
        // Concurrent lookups share the connection (HTTP/2) or open more (TLS).
        let tasks: Vec<_> = (0..10)
            .map(|i| {
                let r = resolver.clone();
                tokio::spawn(
                    async move { r.resolve(&format!("n{i}.enc.test"), RecordType::A).await },
                )
            })
            .collect();
        for task in tasks {
            let answer = task.await.unwrap().unwrap();
            assert_eq!(answer.rcode, rootward_proto::Rcode::NXDOMAIN);
        }
    }

    // A certificate for another name is rejected.
    let wrong = Resolver::new(ResolverConfig {
        forwarders: vec![Upstream {
            addr: dot,
            protocol: Protocol::Tls {
                server_name: Some("example.org".into()),
            },
        }],
        forwarder_roots: vec![tls.der.clone()],
        dnssec_validation: false,
        query_timeout: Duration::from_millis(500),
        ..ResolverConfig::default()
    });
    assert!(wrong.resolve("www.enc.test", RecordType::A).await.is_err());
}

#[tokio::test]
async fn a_dead_https_connection_is_replaced() {
    use rootward_resolver::{Protocol, Resolver, ResolverConfig, Upstream};
    use std::sync::atomic::{AtomicBool, Ordering};

    let dir = tempfile::tempdir().unwrap();
    let tls = write_cert(dir.path());
    let (_, doh, _, _) = start(dir.path()).await;

    // Relays connections. Setting `dead` makes the one open at that time go
    // silent without closing, like an expired NAT binding.
    let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = relay.local_addr().unwrap();
    let dead = Arc::new(AtomicBool::new(false));
    let is_dead = dead.clone();
    tokio::spawn(async move {
        let mut first = true;
        while let Ok((mut client, _)) = relay.accept().await {
            let mut server = TcpStream::connect(doh).await.unwrap();
            let dies = std::mem::take(&mut first).then(|| is_dead.clone());
            tokio::spawn(async move {
                let (mut from_client, mut from_server) = (vec![0u8; 16_384], vec![0u8; 16_384]);
                loop {
                    let sent = tokio::select! {
                        Ok(n) = client.read(&mut from_client) => {
                            if dies.as_ref().is_some_and(|d| d.load(Ordering::SeqCst)) {
                                std::future::pending::<()>().await;
                            }
                            server.write_all(&from_client[..n]).await.is_ok() && n > 0
                        }
                        Ok(n) = server.read(&mut from_server) => {
                            client.write_all(&from_server[..n]).await.is_ok() && n > 0
                        }
                        else => false,
                    };
                    if !sent {
                        return;
                    }
                }
            });
        }
    });

    let resolver = Resolver::new(ResolverConfig {
        forwarders: vec![Upstream {
            addr,
            protocol: Protocol::Https {
                server_name: Some("localhost".into()),
                path: "/dns-query".into(),
            },
        }],
        forwarder_roots: vec![tls.der.clone()],
        dnssec_validation: false,
        query_timeout: Duration::from_millis(300),
        ..ResolverConfig::default()
    });
    resolver
        .resolve("www.enc.test", RecordType::A)
        .await
        .unwrap();
    dead.store(true, Ordering::SeqCst);
    assert!(
        resolver
            .resolve("ns.enc.test", RecordType::A)
            .await
            .is_err()
    );
    let again = resolver.resolve("ns.enc.test", RecordType::A).await;
    assert!(again.is_ok(), "still using the dead connection: {again:?}");
}
