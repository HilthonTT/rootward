use std::net::Ipv4Addr;
use std::time::Duration;

use rootward_proto::{ExtendedError, RData, Rcode, Record};

use super::response::{referral_cut, scrub};
use super::*;

fn rec(name: &str, rdata: RData) -> Record {
    Record::new(name, 300, rdata)
}

#[test]
fn scrub_drops_out_of_bailiwick_records() {
    let mut msg = Message::default();
    msg.answers
        .push(rec("www.example.com", RData::A(Ipv4Addr::LOCALHOST)));
    msg.answers
        .push(rec("www.bank.com", RData::A(Ipv4Addr::LOCALHOST)));
    msg.additionals
        .push(rec("evilexample.com", RData::A(Ipv4Addr::LOCALHOST)));
    scrub(&mut msg, "example.com");
    assert_eq!(msg.answers.len(), 1);
    assert!(msg.additionals.is_empty());
}

#[test]
fn referrals_must_go_down_towards_the_name() {
    let mut msg = Message::default();
    msg.authorities
        .push(rec("com", RData::NS("a.gtld-servers.net".into())));
    assert_eq!(
        referral_cut(&msg, "www.example.com", "").as_deref(),
        Some("com")
    );
    // Upward or sideways referrals are rejected.
    assert_eq!(referral_cut(&msg, "www.example.com", "com"), None);
    assert_eq!(referral_cut(&msg, "www.example.org", ""), None);
}

/// A forwarder that answers slowly and counts the queries it gets.
async fn slow_forwarder(count: Arc<std::sync::atomic::AtomicUsize>) -> SocketAddr {
    let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        loop {
            let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
                continue;
            };
            let Ok(query) = Message::from_bytes(&buf[..len]) else {
                continue;
            };
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let socket = socket.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(200)).await;
                let mut resp = Message::response_to(&query);
                resp.header.recursion_available = true;
                let q = &query.questions[0];
                resp.answers.push(Record::new(
                    q.name.clone(),
                    300,
                    RData::A(Ipv4Addr::LOCALHOST),
                ));
                let _ = socket.send_to(&resp.to_bytes(4096).unwrap(), peer).await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn concurrent_identical_queries_are_coalesced() {
    let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let forwarder = slow_forwarder(count.clone()).await;
    let resolver = Arc::new(Resolver::new(ResolverConfig {
        forwarders: vec![forwarder.into()],
        dnssec_validation: false,
        ..ResolverConfig::default()
    }));
    let mut tasks = Vec::new();
    for _ in 0..25 {
        let r = resolver.clone();
        tasks.push(tokio::spawn(async move {
            r.resolve("same.test", RecordType::A).await
        }));
    }
    for t in tasks {
        assert_eq!(t.await.unwrap().unwrap().answers.len(), 1);
    }
    assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(resolver.inflight.lock().unwrap().is_empty());
    let stats = resolver.stats();
    assert_eq!((stats.upstream_queries, stats.coalesced), (1, 24));

    // Different questions are not merged.
    let (a, b) = tokio::join!(
        resolver.resolve("one.test", RecordType::A),
        resolver.resolve("two.test", RecordType::A)
    );
    assert!(a.is_ok() && b.is_ok());
    assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 3);
}

/// A forwarder that answers at once.
async fn fast_forwarder() -> SocketAddr {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        loop {
            let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
                continue;
            };
            let Ok(query) = Message::from_bytes(&buf[..len]) else {
                continue;
            };
            let mut resp = Message::response_to(&query);
            resp.header.recursion_available = true;
            let q = &query.questions[0];
            resp.answers.push(Record::new(
                q.name.clone(),
                300,
                RData::A(Ipv4Addr::LOCALHOST),
            ));
            let _ = socket.send_to(&resp.to_bytes(4096).unwrap(), peer).await;
        }
    });
    addr
}

#[tokio::test]
async fn learns_to_avoid_a_dead_server() {
    // Bound but never read: queries to it time out.
    let dead = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resolver = Resolver::new(ResolverConfig {
        forwarders: vec![
            dead.local_addr().unwrap().into(),
            fast_forwarder().await.into(),
        ],
        dnssec_validation: false,
        ..ResolverConfig::default()
    });
    let mut slow = 0;
    for i in 0..20 {
        let start = Instant::now();
        let answer = resolver.resolve(&format!("n{i}.test"), RecordType::A).await;
        assert!(answer.is_ok());
        let took = start.elapsed();
        assert!(
            took < Duration::from_millis(1000),
            "query {i} took {took:?}"
        );
        if took > Duration::from_millis(100) {
            slow += 1;
        }
    }
    // Asking the dead server first costs one hedge delay, once: after
    // that its measured round trip keeps it behind the live server.
    assert!(slow <= 1, "{slow} slow queries");
    assert!(resolver.stats().upstream_hedged <= 1);
}

#[tokio::test]
async fn a_failing_server_moves_on_at_once() {
    // Answers every query with REFUSED.
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let refusing = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
            let Ok(query) = Message::from_bytes(&buf[..len]) else {
                continue;
            };
            let mut resp = Message::response_to(&query);
            resp.set_rcode(Rcode::REFUSED);
            let _ = socket.send_to(&resp.to_bytes(4096).unwrap(), peer).await;
        }
    });
    let resolver = Resolver::new(ResolverConfig {
        forwarders: vec![refusing.into(), fast_forwarder().await.into()],
        dnssec_validation: false,
        ..ResolverConfig::default()
    });
    for i in 0..5 {
        let start = Instant::now();
        assert!(
            resolver
                .resolve(&format!("r{i}.test"), RecordType::A)
                .await
                .is_ok()
        );
        assert!(start.elapsed() < Duration::from_millis(200));
    }
    assert_eq!(resolver.stats().upstream_hedged, 0);
}

/// A forwarder that answers with TTL 300 until `down` is set, then
/// stops answering. Counts the queries it gets.
async fn flaky_forwarder(
    down: Arc<std::sync::atomic::AtomicBool>,
    count: Arc<std::sync::atomic::AtomicUsize>,
) -> SocketAddr {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
            let Ok(query) = Message::from_bytes(&buf[..len]) else {
                continue;
            };
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if down.load(std::sync::atomic::Ordering::SeqCst) {
                continue;
            }
            let mut resp = Message::response_to(&query);
            let q = &query.questions[0];
            resp.answers.push(Record::new(
                q.name.clone(),
                300,
                RData::A(Ipv4Addr::LOCALHOST),
            ));
            let _ = socket.send_to(&resp.to_bytes(4096).unwrap(), peer).await;
        }
    });
    addr
}

fn cached(ttl: u32) -> Answer {
    Answer {
        rcode: Rcode::NOERROR,
        answers: vec![Record::new(
            "x.test",
            ttl,
            RData::A(Ipv4Addr::new(192, 0, 2, 1)),
        )],
        authorities: vec![],
        security: Security::Indeterminate,
        ede: None,
    }
}

#[tokio::test]
async fn serves_stale_answers_when_upstream_fails() {
    let down = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let resolver = Resolver::new(ResolverConfig {
        forwarders: vec![flaky_forwarder(down, count).await.into()],
        dnssec_validation: false,
        query_timeout: Duration::from_millis(100),
        ..ResolverConfig::default()
    });
    // Expired five minutes ago.
    let ago = Instant::now() - Duration::from_secs(600);
    resolver
        .cache
        .insert_at("x.test", RecordType::A, cached(300), ago);
    let stale = resolver.resolve("x.test", RecordType::A).await.unwrap();
    assert_eq!(stale.answers[0].ttl, crate::cache::STALE_ANSWER_TTL);
    assert_eq!(stale.ede.unwrap().code, ExtendedError::STALE_ANSWER);
    assert_eq!(resolver.stats().stale_served, 1);
    // Nothing to fall back on: the failure stands.
    assert!(resolver.resolve("y.test", RecordType::A).await.is_err());
}

#[tokio::test]
async fn prefetches_answers_close_to_expiry() {
    let down = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let resolver = Resolver::new(ResolverConfig {
        forwarders: vec![flaky_forwarder(down, count.clone()).await.into()],
        dnssec_validation: false,
        ..ResolverConfig::default()
    })
    .into_shared();
    // 95 of 100 seconds gone.
    let ago = Instant::now() - Duration::from_secs(95);
    resolver
        .cache
        .insert_at("x.test", RecordType::A, cached(100), ago);
    let hit = resolver.resolve("x.test", RecordType::A).await.unwrap();
    assert!(
        hit.answers[0].ttl <= 5,
        "the cached answer is served at once"
    );
    for _ in 0..50 {
        if resolver.cache.get("x.test", RecordType::A).unwrap().answers[0].ttl > 100 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let refreshed = resolver.cache.get("x.test", RecordType::A).unwrap();
    assert!(
        refreshed.answers[0].ttl > 100,
        "refreshed in the background"
    );
    assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(resolver.stats().prefetches, 1);
    assert_eq!(resolver.stats().cache_hits, 1);
}

#[tokio::test]
async fn a_cancelled_lookup_leaves_nothing_behind() {
    let forwarder = slow_forwarder(Arc::default()).await;
    let resolver = Arc::new(Resolver::new(ResolverConfig {
        forwarders: vec![forwarder.into()],
        dnssec_validation: false,
        ..ResolverConfig::default()
    }));
    let r = resolver.clone();
    let task = tokio::spawn(async move { r.resolve("x.test", RecordType::A).await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    task.abort();
    assert!(task.await.is_err());
    assert!(resolver.inflight.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_cancelled_leader_is_replaced() {
    let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let forwarder = slow_forwarder(count.clone()).await;
    let resolver = Arc::new(Resolver::new(ResolverConfig {
        forwarders: vec![forwarder.into()],
        dnssec_validation: false,
        ..ResolverConfig::default()
    }));
    let leader = {
        let r = resolver.clone();
        tokio::spawn(async move { r.resolve("x.test", RecordType::A).await })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    let follower = {
        let r = resolver.clone();
        tokio::spawn(async move { r.resolve("x.test", RecordType::A).await })
    };
    tokio::time::sleep(Duration::from_millis(20)).await;
    leader.abort();
    assert!(
        follower.await.unwrap().is_ok(),
        "the waiter finishes the work"
    );
}
