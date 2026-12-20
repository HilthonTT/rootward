//! Requests through the handler, bytes in to bytes out, as a transport
//! sees them.

use std::hint::black_box;
use std::net::IpAddr;

use criterion::{Criterion, criterion_group, criterion_main};
use kitsunedns_proto::message::MAX_MESSAGE_LEN;
use kitsunedns_proto::{Edns, Message, RecordType, zonefile};
use kitsunedns_server::{Acl, Handler, Transport, Zone, ZoneSet};

const ZONE: &str = "$ORIGIN example.test.
$TTL 300
@ SOA ns host 1 60 30 600 60
@ NS ns
ns A 192.0.2.1
www A 192.0.2.10
www A 192.0.2.11
*.wild A 192.0.2.20
";

fn query(name: &str) -> Vec<u8> {
    Message::query(7, name, RecordType::A, Some(Edns::new(1232, false)))
        .to_bytes(MAX_MESSAGE_LEN)
        .unwrap()
}

fn handler(c: &mut Criterion) {
    let zone = Zone::new(
        "example.test",
        zonefile::parse(ZONE, "example.test", "bench").unwrap(),
    )
    .unwrap();
    let handler = Handler::new(
        ZoneSet::new(vec![zone]).unwrap(),
        None,
        Acl::default(),
        1232,
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let client: IpAddr = "192.0.2.99".parse().unwrap();

    for (bench, name) in [
        ("handler/authoritative_answer", "www.example.test"),
        ("handler/wildcard", "a.wild.example.test"),
        ("handler/nxdomain", "absent.example.test"),
        ("handler/refused", "www.example.org"),
    ] {
        let request = query(name);
        c.bench_function(bench, |b| {
            b.iter(|| {
                runtime
                    .block_on(handler.handle(black_box(&request), client, Transport::Udp))
                    .unwrap()
            })
        });
    }
}

criterion_group!(benches, handler);
criterion_main!(benches);
