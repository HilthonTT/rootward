//! Primary/secondary zone transfer over loopback: AXFR, IXFR, NOTIFY, the
//! transfer ACL, and the secondary picking up changes.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use kitsunedns_proto::{RData, Rcode, RecordType};
use kitsunedns_resolver::client::{self, QueryOptions};
use kitsunedns_server::transfer;
use kitsunedns_server::{
    Acl, Handler, Server, ServerConfig, ZoneConfig, ZoneManager, ZoneSource, load_zones,
};

const ZONE_V1: &str = "$ORIGIN xfer.test.\n$TTL 300\n@ SOA ns host 1 60 30 600 60\n@ NS ns\nns A 192.0.2.1\nwww A 192.0.2.10\n";
const ZONE_V2: &str = "$ORIGIN xfer.test.\n$TTL 300\n@ SOA ns host 2 60 30 600 60\n@ NS ns\nns A 192.0.2.1\nwww A 192.0.2.10\nnew A 192.0.2.20\n";

async fn bind(handler: Arc<Handler>) -> (Server, SocketAddr) {
    let config = ServerConfig {
        listen: vec!["127.0.0.1:0".parse().unwrap()],
        ..ServerConfig::default()
    };
    let server = Server::bind(config, handler).await.unwrap();
    let addr = server.local_addrs()[0];
    (server, addr)
}

fn handler_for(configs: &[ZoneConfig]) -> Arc<Handler> {
    Arc::new(Handler::new(
        load_zones(configs).unwrap(),
        None,
        Acl::default(),
        1232,
    ))
}

async fn lookup(server: SocketAddr, name: &str) -> Option<RData> {
    let resp = client::query(server, name, RecordType::A, QueryOptions::default())
        .await
        .ok()?;
    resp.answers.into_iter().next().map(|r| r.rdata)
}

#[tokio::test]
async fn secondary_follows_primary() {
    let dir = tempfile::tempdir().unwrap();
    let primary_file = dir.path().join("xfer.test.zone");
    let saved_file = dir.path().join("secondary.zone");
    std::fs::write(&primary_file, ZONE_V1).unwrap();

    // Bind both servers first: each needs the other's address.
    let secondary_cfg = |primary: SocketAddr| ZoneConfig {
        origin: "xfer.test".into(),
        source: ZoneSource::Secondary {
            primaries: vec![primary],
            file: Some(saved_file.clone()),
        },
        allow_transfer: Acl::default(),
        notify: vec![],
    };
    let secondary_handler = handler_for(&[]);
    let (secondary, secondary_addr) = bind(secondary_handler.clone()).await;

    let primary_cfg = vec![ZoneConfig {
        origin: "xfer.test".into(),
        source: ZoneSource::Primary {
            file: primary_file.clone(),
            signing: None,
        },
        allow_transfer: Acl::parse(&["127.0.0.1"]).unwrap(),
        notify: vec![secondary_addr],
    }];
    let primary_handler = handler_for(&primary_cfg);
    let (primary, primary_addr) = bind(primary_handler.clone()).await;

    tokio::spawn(primary.run(std::future::pending()));
    tokio::spawn(secondary.run(std::future::pending()));
    let primary_mgr = ZoneManager::new(primary_cfg, primary_handler);
    primary_mgr.start();
    ZoneManager::new(vec![secondary_cfg(primary_addr)], secondary_handler).start();

    // The secondary transfers the zone at startup.
    let www = RData::A("192.0.2.10".parse().unwrap());
    let mut ok = false;
    for _ in 0..50 {
        if lookup(secondary_addr, "www.xfer.test").await == Some(www.clone()) {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ok, "secondary never served the zone");
    assert!(saved_file.exists(), "secondary saves its copy");

    // IXFR from a current client is just the SOA; AXFR is the whole zone.
    assert_eq!(
        transfer::axfr(primary_addr, "xfer.test", Duration::from_secs(5))
            .await
            .unwrap()
            .len(),
        4
    );

    // Change the zone on the primary; NOTIFY makes the secondary refresh
    // long before its 60 s refresh timer.
    std::fs::write(&primary_file, ZONE_V2).unwrap();
    assert_eq!(primary_mgr.reload().unwrap(), 1);
    let new = RData::A("192.0.2.20".parse().unwrap());
    let mut ok = false;
    for _ in 0..50 {
        if lookup(secondary_addr, "new.xfer.test").await == Some(new.clone()) {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ok, "secondary did not pick up the change after NOTIFY");
    assert_eq!(
        transfer::fetch_serial(secondary_addr, "xfer.test", Duration::from_secs(2))
            .await
            .unwrap(),
        2
    );
}

#[tokio::test]
async fn transfers_are_access_controlled() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("z.zone");
    std::fs::write(&file, ZONE_V1).unwrap();
    let configs = vec![ZoneConfig {
        origin: "xfer.test".into(),
        source: ZoneSource::Primary {
            file,
            signing: None,
        },
        allow_transfer: Acl::parse(&["192.0.2.0/24"]).unwrap(),
        notify: vec![],
    }];
    let (server, addr) = bind(handler_for(&configs)).await;
    tokio::spawn(server.run(std::future::pending()));

    let err = transfer::axfr(addr, "xfer.test", Duration::from_secs(5))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("REFUSED"), "{err}");
    let err = transfer::axfr(addr, "other.test", Duration::from_secs(5))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("NOTAUTH"), "{err}");

    // AXFR over UDP is refused; NOTIFY for a zone we don't follow too.
    let resp = client::query(addr, "xfer.test", RecordType::AXFR, QueryOptions::default())
        .await
        .unwrap();
    assert_eq!(resp.rcode(), Rcode::REFUSED);
    let soa = kitsunedns_proto::Record::new(
        "xfer.test",
        60,
        RData::SOA(kitsunedns_proto::rdata::Soa {
            mname: "ns.xfer.test".into(),
            rname: "host.xfer.test".into(),
            serial: 9,
            refresh: 1,
            retry: 1,
            expire: 1,
            minimum: 1,
        }),
    );
    let err = transfer::notify(addr, &soa, Duration::from_millis(500))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("NOTAUTH"), "{err}");
}

#[tokio::test]
async fn ixfr_from_current_serial_is_a_single_soa() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("z.zone");
    std::fs::write(&file, ZONE_V2).unwrap();
    let configs = vec![ZoneConfig {
        origin: "xfer.test".into(),
        source: ZoneSource::Primary {
            file,
            signing: None,
        },
        allow_transfer: Acl::parse(&["127.0.0.0/8"]).unwrap(),
        notify: vec![],
    }];
    let (server, addr) = bind(handler_for(&configs)).await;
    tokio::spawn(server.run(std::future::pending()));

    let soa = kitsunedns_proto::Record::new(
        "xfer.test",
        60,
        RData::SOA(kitsunedns_proto::rdata::Soa {
            mname: "ns.xfer.test".into(),
            rname: "host.xfer.test".into(),
            serial: 2,
            refresh: 1,
            retry: 1,
            expire: 1,
            minimum: 1,
        }),
    );
    let mut msg = kitsunedns_proto::Message::query(7, "xfer.test", RecordType::IXFR, None);
    msg.authorities.push(soa.clone());
    let resp = client::tcp_exchange(addr, &msg, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(resp.answers.len(), 1, "up to date: SOA only");

    msg.authorities[0] = kitsunedns_proto::Record {
        rdata: RData::SOA(kitsunedns_proto::rdata::Soa {
            serial: 1,
            ..match soa.rdata {
                RData::SOA(s) => s,
                _ => unreachable!(),
            }
        }),
        ..soa
    };
    let resp = client::tcp_exchange(addr, &msg, Duration::from_secs(2))
        .await
        .unwrap();
    assert!(resp.answers.len() > 1, "behind: full zone, AXFR style");
    assert_eq!(resp.answers[0].rtype(), RecordType::SOA);
    assert_eq!(resp.answers.last().unwrap().rtype(), RecordType::SOA);
}
