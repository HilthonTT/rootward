//! Answers that involve several zones, and secondaries that fall behind.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rootward_proto::dnssec::denial;
use rootward_proto::dnssec::sign::{Denial, SigningKey, sign_zone_with};
use rootward_proto::{Message, RData, Rcode, Record, RecordType, zonefile};
use rootward_resolver::{Resolver, ResolverConfig, Upstream};
use rootward_server::{
    Acl, Handler, Server, ServerConfig, Zone, ZoneConfig, ZoneManager, ZoneSet, ZoneSource,
    load_zones, transfer,
};
use tokio::net::UdpSocket;

fn zone(origin: &str, body: &str) -> Zone {
    let text = format!("$TTL 300\n@ SOA ns host 1 60 30 600 60\n@ NS ns\nns A 192.0.2.1\n{body}");
    Zone::new(origin, zonefile::parse(&text, origin, "t").unwrap()).unwrap()
}

#[tokio::test]
async fn recursive_clients_get_the_target_of_a_cname_that_leaves_the_zone() {
    // An upstream that knows an address for every name.
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let forwarder = upstream.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let (len, peer) = upstream.recv_from(&mut buf).await.unwrap();
            let query = Message::from_bytes(&buf[..len]).unwrap();
            let mut resp = Message::response_to(&query);
            resp.header.recursion_available = true;
            resp.answers.push(Record::new(
                query.questions[0].name.clone(),
                60,
                RData::A("192.0.2.99".parse().unwrap()),
            ));
            upstream
                .send_to(&resp.to_bytes(4096).unwrap(), peer)
                .await
                .unwrap();
        }
    });
    let resolver = Resolver::new(ResolverConfig {
        forwarders: vec![Upstream::from(forwarder)],
        dnssec_validation: false,
        ..ResolverConfig::default()
    })
    .into_shared();
    let handler = Handler::new(
        ZoneSet::new(vec![
            zone("a.test", "ext CNAME www.elsewhere.example.\nlocal CNAME www.b.test.\nloop CNAME loop.b.test.\n"),
            zone("b.test", "www A 192.0.2.7\nloop CNAME loop.a.test.\n"),
        ])
        .unwrap(),
        Some(resolver),
        Acl::parse(&["127.0.0.0/8"]).unwrap(),
        1232,
    );
    let ask = async |name: &str, rd: bool, client: &str| {
        let mut req = Message::query(1, name, RecordType::A, None);
        req.header.recursion_desired = rd;
        handler.respond(&req, client.parse().unwrap()).await
    };
    let last = |m: &Message| m.answers.last().unwrap().rdata.clone();

    let ext = ask("ext.a.test", true, "127.0.0.1").await;
    assert_eq!(ext.answers.len(), 2, "{:?}", ext.answers);
    assert_eq!(last(&ext), RData::A("192.0.2.99".parse().unwrap()));
    // The target is in another zone served here.
    let local = ask("local.a.test", true, "127.0.0.1").await;
    assert_eq!(last(&local), RData::A("192.0.2.7".parse().unwrap()));
    // A loop across zones ends.
    let looped = ask("loop.a.test", true, "127.0.0.1").await;
    assert_eq!(looped.answers.len(), 2);
    // No recursion for clients that didn't ask or may not.
    assert_eq!(ask("ext.a.test", false, "127.0.0.1").await.answers.len(), 1);
    assert_eq!(ask("ext.a.test", true, "192.0.2.1").await.answers.len(), 1);
}

fn secondary(primaries: Vec<SocketAddr>, file: Option<std::path::PathBuf>) -> ZoneConfig {
    ZoneConfig {
        origin: "xfer.test".into(),
        source: ZoneSource::Secondary { primaries, file },
        allow_transfer: Acl::default(),
        notify: vec![],
    }
}

fn xfer(serial: u32) -> String {
    format!(
        "$ORIGIN xfer.test.\n$TTL 300\n@ SOA ns host {serial} 60 30 600 60\n@ NS ns\nns A 192.0.2.1\n"
    )
}

async fn serve(handler: Arc<Handler>) -> SocketAddr {
    let config = ServerConfig {
        listen: vec!["127.0.0.1:0".parse().unwrap()],
        ..ServerConfig::default()
    };
    let server = Server::bind(config, handler).await.unwrap();
    let addr = server.local_addrs()[0];
    tokio::spawn(server.run(std::future::pending()));
    addr
}

async fn primary(serial: u32) -> SocketAddr {
    let zone = Zone::new(
        "xfer.test",
        zonefile::parse(&xfer(serial), "xfer.test", "t").unwrap(),
    )
    .unwrap()
    .with_transfer_acl(Acl::parse(&["127.0.0.1"]).unwrap());
    serve(Arc::new(Handler::new(
        ZoneSet::new(vec![zone]).unwrap(),
        None,
        Acl::default(),
        1232,
    )))
    .await
}

#[tokio::test]
async fn secondary_looks_past_a_primary_that_is_behind() {
    let (behind, ahead) = (primary(1).await, primary(2).await);
    let handler = Arc::new(Handler::new(ZoneSet::default(), None, Acl::default(), 1232));
    let addr = serve(handler.clone()).await;
    ZoneManager::new(vec![secondary(vec![behind, ahead], None)], handler.clone()).start();
    let serial = || handler.zones().get("xfer.test").map(|z| z.serial());
    for _ in 0..50 {
        if serial().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // The primary with the new version announces it.
    let soa = zonefile::parse(&xfer(2), "xfer.test", "t")
        .unwrap()
        .remove(0);
    transfer::notify(addr, &soa, Duration::from_secs(1))
        .await
        .unwrap();
    for _ in 0..40 {
        if serial() == Some(2) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("still at serial {:?} after NOTIFY for 2", serial());
}

#[test]
fn saved_copy_past_its_expiry_is_not_served() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("xfer.test.zone");
    std::fs::write(&file, xfer(1)).unwrap();
    let configs = [secondary(
        vec!["127.0.0.1:1".parse().unwrap()],
        Some(file.clone()),
    )];
    assert_eq!(load_zones(&configs).unwrap().len(), 1);
    // Last refreshed a day ago; the SOA's expire is ten minutes.
    let old = std::time::SystemTime::now() - Duration::from_secs(86_400);
    std::fs::File::options()
        .write(true)
        .open(&file)
        .unwrap()
        .set_modified(old)
        .unwrap();
    assert_eq!(
        load_zones(&configs).unwrap().len(),
        0,
        "expired zone served after a restart"
    );
}

#[test]
fn an_empty_wildcard_name_gives_nodata() {
    let plain = zone("w.test", "x.*.w A 192.0.2.2\n");
    let ans = plain.lookup("foo.w.w.test", RecordType::A, false);
    assert_eq!((ans.rcode, ans.answers.len()), (Rcode::NOERROR, 0));
    let ans = plain.lookup("foo.w.test", RecordType::A, false);
    assert_eq!(ans.rcode, Rcode::NXDOMAIN);

    let (ksk, zsk) = (
        SigningKey::generate(true).unwrap(),
        SigningKey::generate(false).unwrap(),
    );
    let nsec3 = Denial::Nsec3 {
        iterations: 0,
        salt: vec![],
        opt_out: false,
    };
    for how in [Denial::Nsec, nsec3] {
        let signed = sign_zone_with(
            "w.test",
            plain.records(),
            &ksk,
            &zsk,
            1000,
            2_000_000_000,
            &how,
        )
        .unwrap();
        let ans = Zone::new("w.test", signed)
            .unwrap()
            .lookup("foo.w.w.test", RecordType::A, true);
        assert_eq!(ans.rcode, Rcode::NOERROR);
        let (q, t) = ("foo.w.w.test", RecordType::A);
        assert!(
            denial::nsec_wildcard_nodata(&ans.authorities, q, t)
                || denial::nsec3_wildcard_nodata(&ans.authorities, q, t, "w.test"),
            "{how:?} proof is incomplete: {:?}",
            ans.authorities
        );
    }
}
