//! Wire format and zone file parsing.

use std::hint::black_box;
use std::net::Ipv4Addr;

use criterion::{Criterion, criterion_group, criterion_main};
use kitsunedns_proto::message::MAX_MESSAGE_LEN;
use kitsunedns_proto::{Edns, Message, RData, Record, RecordType, zonefile};

/// A typical answer: four addresses, with EDNS.
fn response() -> Message {
    let query = Message::query(
        1,
        "www.example.com",
        RecordType::A,
        Some(Edns::new(1232, true)),
    );
    let mut resp = Message::response_to(&query);
    resp.edns = Some(Edns::new(1232, true));
    for i in 0..4 {
        resp.answers.push(Record::new(
            "www.example.com",
            300,
            RData::A(Ipv4Addr::new(192, 0, 2, i)),
        ));
    }
    resp
}

fn wire(c: &mut Criterion) {
    let resp = response();
    let bytes = resp.to_bytes(MAX_MESSAGE_LEN).unwrap();
    c.bench_function("message/parse", |b| {
        b.iter(|| Message::from_bytes(black_box(&bytes)).unwrap())
    });
    c.bench_function("message/encode", |b| {
        b.iter(|| black_box(&resp).to_bytes(MAX_MESSAGE_LEN).unwrap())
    });

    let mut zone = String::from("$ORIGIN example.com.\n@ 3600 IN SOA ns host 1 60 30 600 60\n");
    for i in 0..1000 {
        zone.push_str(&format!("host{i} 300 IN A 192.0.2.{}\n", i % 250));
    }
    c.bench_function("zonefile/parse_1000_records", |b| {
        b.iter(|| zonefile::parse(black_box(&zone), "example.com", "bench").unwrap())
    });
}

criterion_group!(benches, wire);
criterion_main!(benches);
