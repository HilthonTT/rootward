//! The answer cache: hits, misses and inserts into a full cache.

use std::hint::black_box;
use std::net::Ipv4Addr;

use criterion::{Criterion, criterion_group, criterion_main};
use kitsunedns_proto::dnssec::Security;
use kitsunedns_proto::{RData, Rcode, Record, RecordType};
use kitsunedns_resolver::{Cache, CacheConfig, CachedAnswer};

const ENTRIES: usize = 10_000;

fn answer(name: &str) -> CachedAnswer {
    CachedAnswer {
        rcode: Rcode::NOERROR,
        answers: vec![Record::new(
            name,
            300,
            RData::A(Ipv4Addr::new(192, 0, 2, 1)),
        )],
        authorities: Vec::new(),
        security: Security::Insecure,
        ede: None,
    }
}

fn cache(c: &mut Criterion) {
    let cache = Cache::new(CacheConfig {
        max_entries: ENTRIES,
        ..CacheConfig::default()
    });
    let names: Vec<String> = (0..ENTRIES).map(|i| format!("n{i}.example")).collect();
    for name in &names {
        cache.insert(name, RecordType::A, answer(name));
    }

    c.bench_function("cache/hit", |b| {
        let mut i = 0;
        b.iter(|| {
            i = (i + 1) % ENTRIES;
            cache.get(black_box(&names[i]), RecordType::A).unwrap()
        })
    });
    c.bench_function("cache/miss", |b| {
        b.iter(|| cache.get(black_box("absent.example"), RecordType::A))
    });
    // The cache is full, so every insert evicts the least recently used.
    let fresh: Vec<String> = (0..ENTRIES).map(|i| format!("m{i}.example")).collect();
    let answers: Vec<CachedAnswer> = fresh.iter().map(|n| answer(n)).collect();
    c.bench_function("cache/insert_evicting", |b| {
        let mut i = 0;
        b.iter(|| {
            i = (i + 1) % ENTRIES;
            cache.insert(&fresh[i], RecordType::A, answers[i].clone())
        })
    });
}

criterion_group!(benches, cache);
criterion_main!(benches);
