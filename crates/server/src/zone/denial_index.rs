//! Finds the NSEC and NSEC3 records that prove a name or type is missing.
//!
//! A signed zone has one such record per name. Searching them all, and for
//! NSEC3 hashing the name again for each, would let a flood of queries for
//! random names keep a large zone's server busy. The index is built once,
//! when the zone loads; a lookup is then a binary search and one hash.

use std::collections::HashMap;

use rootward_proto::dnssec::denial::{
    MAX_NSEC3_ITERATIONS, nsec_covers, nsec3_hash, nsec3_owner, nsec3_span_covers,
};
use rootward_proto::name::{self, CanonicalKey};
use rootward_proto::{RData, Record};

#[derive(Debug, Default)]
pub(crate) struct DenialIndex {
    /// NSEC records in canonical order.
    nsec: Vec<(CanonicalKey, NsecSpan)>,
    /// One chain per set of hash parameters (more than one only while a zone
    /// changes its salt or iterations).
    nsec3: Vec<Nsec3Chain>,
}

#[derive(Debug)]
struct NsecSpan {
    owner: String,
    next: String,
}

#[derive(Debug)]
struct Nsec3Chain {
    salt: Vec<u8>,
    iterations: u16,
    /// Sorted by owner hash.
    spans: Vec<Nsec3Span>,
}

#[derive(Debug)]
struct Nsec3Span {
    hash: Vec<u8>,
    next: Vec<u8>,
    owner: String,
}

impl DenialIndex {
    pub(crate) fn new(origin: &str, nodes: &HashMap<String, Vec<Record>>) -> DenialIndex {
        let mut index = DenialIndex::default();
        for rec in nodes.values().flatten() {
            match &rec.rdata {
                RData::NSEC { next, .. } => index.nsec.push((
                    name::canonical_key(&rec.name),
                    NsecSpan {
                        owner: rec.name.clone(),
                        next: next.clone(),
                    },
                )),
                RData::NSEC3(n)
                    if n.hash_algorithm == 1 && n.iterations <= MAX_NSEC3_ITERATIONS =>
                {
                    let Some((hash, zone)) = nsec3_owner(&rec.name) else {
                        continue;
                    };
                    if zone != origin {
                        continue;
                    }
                    let span = Nsec3Span {
                        hash,
                        next: n.next_hashed.clone(),
                        owner: rec.name.clone(),
                    };
                    match index
                        .nsec3
                        .iter_mut()
                        .find(|c| c.iterations == n.iterations && c.salt == n.salt)
                    {
                        Some(chain) => chain.spans.push(span),
                        None => index.nsec3.push(Nsec3Chain {
                            salt: n.salt.clone(),
                            iterations: n.iterations,
                            spans: vec![span],
                        }),
                    }
                }
                _ => {}
            }
        }
        index.nsec.sort_by(|a, b| a.0.cmp(&b.0));
        for chain in &mut index.nsec3 {
            chain.spans.sort_by(|a, b| a.hash.cmp(&b.hash));
        }
        index
    }

    /// The owner of the NSEC record whose span contains `target`.
    pub(crate) fn nsec_covering(&self, target: &str) -> Option<&str> {
        let key = name::canonical_key(target);
        let after = self.nsec.partition_point(|(k, _)| *k <= key);
        // Before the first record, the last one's span wraps around.
        let (_, span) = match after {
            0 => self.nsec.last()?,
            n => &self.nsec[n - 1],
        };
        nsec_covers(&span.owner, &span.next, target).then_some(&*span.owner)
    }

    /// Owners of the NSEC3 records matching `target`'s hash, one per chain.
    pub(crate) fn nsec3_matching(&self, target: &str) -> Vec<&str> {
        self.nsec3
            .iter()
            .filter_map(|chain| {
                let hash = chain.hash(target)?;
                let at = chain.spans.binary_search_by(|s| s.hash.cmp(&hash)).ok()?;
                Some(&*chain.spans[at].owner)
            })
            .collect()
    }

    /// Owners of the NSEC3 records covering `target`'s hash, one per chain.
    pub(crate) fn nsec3_covering(&self, target: &str) -> Vec<&str> {
        self.nsec3
            .iter()
            .filter_map(|chain| {
                let hash = chain.hash(target)?;
                let after = chain.spans.partition_point(|s| s.hash <= hash);
                let span = match after {
                    0 => chain.spans.last()?,
                    n => &chain.spans[n - 1],
                };
                nsec3_span_covers(&span.hash, &span.next, &hash).then_some(&*span.owner)
            })
            .collect()
    }
}

impl Nsec3Chain {
    fn hash(&self, target: &str) -> Option<Vec<u8>> {
        nsec3_hash(target, &self.salt, self.iterations)
    }
}

#[cfg(test)]
mod tests {
    use rootward_proto::dnssec::sign::{Denial, SigningKey, sign_zone_with};
    use rootward_proto::zonefile;

    use super::*;

    /// A signed zone with 200 names.
    fn nodes(denial: &Denial) -> HashMap<String, Vec<Record>> {
        let mut text = "$TTL 60\n@ SOA ns h 1 2 3 4 60\n@ NS ns\nns A 192.0.2.1\n".to_string();
        for i in 0..200 {
            text.push_str(&format!("n{i} A 192.0.2.2\n"));
        }
        let records = zonefile::parse(&text, "example.test", "t").unwrap();
        let (ksk, zsk) = (
            SigningKey::generate(true).unwrap(),
            SigningKey::generate(false).unwrap(),
        );
        let signed = sign_zone_with("example.test", records, &ksk, &zsk, 0, 1000, denial).unwrap();
        let mut nodes: HashMap<String, Vec<Record>> = HashMap::new();
        for rec in signed {
            nodes.entry(rec.name.clone()).or_default().push(rec);
        }
        nodes
    }

    /// Names that exist, don't exist, and sort before and after all others.
    fn targets() -> Vec<String> {
        let mut out: Vec<String> = (0..250).map(|i| format!("n{i}.example.test")).collect();
        out.extend(["!.example.test", "zzz.example.test", "example.test"].map(String::from));
        out
    }

    #[test]
    fn finds_the_same_nsec_as_a_full_scan() {
        let nodes = nodes(&Denial::Nsec);
        let index = DenialIndex::new("example.test", &nodes);
        for target in targets() {
            let scan = nodes.values().flatten().find_map(|r| match &r.rdata {
                RData::NSEC { next, .. } if nsec_covers(&r.name, next, &target) => Some(&*r.name),
                _ => None,
            });
            assert_eq!(index.nsec_covering(&target), scan, "{target}");
        }
    }

    #[test]
    fn finds_the_same_nsec3_as_a_full_scan() {
        let salt = vec![0xab];
        let nodes = nodes(&Denial::Nsec3 {
            iterations: 2,
            salt: salt.clone(),
            opt_out: false,
        });
        let index = DenialIndex::new("example.test", &nodes);
        for target in targets() {
            let hash = nsec3_hash(&target, &salt, 2).unwrap();
            let scan = |wanted: &dyn Fn(&[u8], &[u8]) -> bool| -> Vec<&str> {
                nodes
                    .values()
                    .flatten()
                    .filter_map(|r| match &r.rdata {
                        RData::NSEC3(n) => {
                            let (owner, _) = nsec3_owner(&r.name).unwrap();
                            wanted(&owner, &n.next_hashed).then_some(&*r.name)
                        }
                        _ => None,
                    })
                    .collect()
            };
            assert_eq!(
                index.nsec3_matching(&target),
                scan(&|owner, _| owner == hash),
                "{target}"
            );
            assert_eq!(
                index.nsec3_covering(&target),
                scan(&|owner, next| nsec3_span_covers(owner, next, &hash)),
                "{target}"
            );
        }
    }
}
