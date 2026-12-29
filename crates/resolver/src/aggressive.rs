//! Aggressive use of DNSSEC-validated cache (RFC 8198, with the TTL rule
//! of RFC 9077): validated NSEC records prove the non-existence of every
//! name in their range, so later queries for other names in the range are
//! answered from cache without asking upstream. This saves upstream
//! traffic and blunts random-subdomain floods against signed zones.
//!
//! Only NSEC is used; NSEC3 ranges are over hashes and opt-out makes them
//! unsuitable for synthesis.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use rootward_proto::dnssec::{Security, denial};
use rootward_proto::name::{self, CanonicalKey};
use rootward_proto::{RData, Rcode, Record, RecordType};

use crate::cache::CachedAnswer;

struct Span {
    owner: String,
    next: String,
    types: Vec<RecordType>,
    /// The NSEC record and its signatures, as received.
    records: Vec<Record>,
    expires: Instant,
}

struct ZoneProofs {
    /// The zone's SOA and its signatures, for synthesized negative answers.
    soa: Vec<Record>,
    soa_expires: Instant,
    spans: BTreeMap<CanonicalKey, Span>,
}

pub(crate) struct NsecCache {
    zones: Mutex<HashMap<String, ZoneProofs>>,
    max_spans: usize,
}

impl NsecCache {
    pub(crate) fn new(max_spans: usize) -> NsecCache {
        NsecCache {
            zones: Mutex::new(HashMap::new()),
            max_spans: max_spans.max(16),
        }
    }

    /// Remembers the NSEC records of a *validated* negative answer.
    pub(crate) fn insert(&self, answer: &CachedAnswer) {
        if answer.security != Security::Secure || !answer.answers.is_empty() {
            return;
        }
        let Some((soa_rec, minimum)) = answer.authorities.iter().find_map(|r| match &r.rdata {
            RData::SOA(s) => Some((r, s.minimum)),
            _ => None,
        }) else {
            return;
        };
        let zone = soa_rec.name.clone();
        let sigs_for = |owner: &str, t: RecordType| -> Vec<Record> {
            answer
                .authorities
                .iter()
                .filter(|r| {
                    r.name == owner && matches!(&r.rdata, RData::RRSIG(s) if s.type_covered == t)
                })
                .cloned()
                .collect()
        };
        let now = Instant::now();
        let soa_ttl = soa_rec.ttl.min(minimum);
        let mut soa = vec![soa_rec.clone()];
        soa.extend(sigs_for(&zone, RecordType::SOA));

        let mut zones = self.zones.lock().expect("nsec cache lock");
        let total: usize = zones.values().map(|z| z.spans.len()).sum();
        if total >= self.max_spans {
            zones.retain(|_, z| {
                z.spans.retain(|_, s| s.expires > now);
                !z.spans.is_empty()
            });
            if zones.values().map(|z| z.spans.len()).sum::<usize>() >= self.max_spans {
                zones.clear();
            }
        }
        let entry = zones.entry(zone.clone()).or_insert_with(|| ZoneProofs {
            soa: soa.clone(),
            soa_expires: now,
            spans: BTreeMap::new(),
        });
        entry.soa = soa;
        entry.soa_expires = now + Duration::from_secs(soa_ttl as u64);

        for rec in &answer.authorities {
            let RData::NSEC { next, types } = &rec.rdata else {
                continue;
            };
            if !name::is_subdomain(&rec.name, &zone) {
                continue;
            }
            // RFC 9077: never longer than the SOA's negative TTL.
            let ttl = rec.ttl.min(soa_ttl);
            let mut records = vec![rec.clone()];
            records.extend(sigs_for(&rec.name, RecordType::NSEC));
            entry.spans.insert(
                name::canonical_key(&rec.name),
                Span {
                    owner: rec.name.clone(),
                    next: next.to_ascii_lowercase(),
                    types: types.clone(),
                    records,
                    expires: now + Duration::from_secs(ttl as u64),
                },
            );
        }
    }

    /// Synthesizes a secure NXDOMAIN or NODATA answer from cached NSEC
    /// records, if they prove one.
    pub(crate) fn lookup(&self, qname: &str, qtype: RecordType) -> Option<CachedAnswer> {
        let now = Instant::now();
        let zones = self.zones.lock().expect("nsec cache lock");
        // DS records live in the parent zone: a child's own NSECs (its apex
        // NSEC in particular) say nothing about them (RFC 4035 section 5.4).
        let search_from = if qtype == RecordType::DS {
            name::parent(qname)?
        } else {
            qname.to_string()
        };
        let (zone, proofs) = name::ancestors(&search_from)
            .into_iter()
            .find_map(|z| zones.get_key_value(&z))?;
        if proofs.soa_expires <= now {
            return None;
        }
        let live = |s: &&Span| s.expires > now;
        let covering = |target: &str| -> Option<&Span> {
            let key = name::canonical_key(target);
            let span = proofs
                .spans
                .range(..=key)
                .next_back()
                .or_else(|| proofs.spans.iter().next_back())
                .map(|(_, s)| s)
                .filter(live)?;
            Some(span)
        };

        let mut used: Vec<&Span> = Vec::new();
        let rcode;
        let span = covering(qname)?;
        if span.owner == qname {
            // NODATA, unless the name is a delegation (only DS can be denied
            // there) or a CNAME.
            let delegation =
                span.types.contains(&RecordType::NS) && !span.types.contains(&RecordType::SOA);
            if span.types.contains(&qtype)
                || span.types.contains(&RecordType::CNAME)
                || (delegation && qtype != RecordType::DS)
                || (qtype == RecordType::DS && span.types.contains(&RecordType::SOA))
                || qtype == RecordType::ANY
            {
                return None;
            }
            rcode = Rcode::NOERROR;
            used.push(span);
        } else {
            // Below a delegation or DNAME the zone's NSECs don't speak for the
            // name. And if the next name lies below it, the name exists, as
            // an empty non-terminal.
            if !denial::nsec_denies(&span.owner, &span.next, &span.types, qname) {
                return None;
            }
            // The wildcard at the closest encloser must not exist either.
            let ce_owner = common_suffix(qname, &span.owner);
            let ce_next = common_suffix(qname, &span.next);
            let encloser = if name::label_count(&ce_owner) >= name::label_count(&ce_next) {
                ce_owner
            } else {
                ce_next
            };
            if !name::is_subdomain(&encloser, zone) {
                return None;
            }
            let wildcard = name::join("*", &encloser);
            let wspan = covering(&wildcard)?;
            if !denial::nsec_denies(&wspan.owner, &wspan.next, &wspan.types, &wildcard) {
                return None;
            }
            rcode = Rcode::NXDOMAIN;
            used.push(span);
            if !std::ptr::eq(wspan, span) {
                used.push(wspan);
            }
        }

        // Decay TTLs to what's left of each entry's lifetime.
        let remaining = |expires: Instant| expires.saturating_duration_since(now).as_secs() as u32;
        let soa_left = remaining(proofs.soa_expires);
        let mut authorities: Vec<Record> = proofs
            .soa
            .iter()
            .map(|r| Record {
                ttl: r.ttl.min(soa_left),
                ..r.clone()
            })
            .collect();
        for s in used {
            let left = remaining(s.expires).min(soa_left);
            authorities.extend(s.records.iter().map(|r| Record {
                ttl: r.ttl.min(left),
                ..r.clone()
            }));
        }
        Some(CachedAnswer {
            rcode,
            answers: Vec::new(),
            authorities,
            security: Security::Secure,
            ede: None,
        })
    }

    pub(crate) fn clear(&self) {
        self.zones.lock().expect("nsec cache lock").clear();
    }
}

fn common_suffix(a: &str, b: &str) -> String {
    let la = name::split(a);
    let lb = name::split(b);
    let n = la
        .iter()
        .rev()
        .zip(lb.iter().rev())
        .take_while(|(x, y)| x.eq_ignore_ascii_case(y))
        .count();
    la[la.len() - n..].join(".")
}

#[cfg(test)]
mod tests {
    use rootward_proto::rdata::Soa;

    use super::*;

    fn nsec(owner: &str, next: &str, types: &[RecordType]) -> Record {
        Record::new(
            owner,
            300,
            RData::NSEC {
                next: next.into(),
                types: types.to_vec(),
            },
        )
    }

    fn negative(rcode: Rcode, nsecs: Vec<Record>) -> CachedAnswer {
        let mut authorities = vec![Record::new(
            "example",
            3600,
            RData::SOA(Soa {
                mname: "ns.example".into(),
                rname: "h.example".into(),
                serial: 1,
                refresh: 1,
                retry: 1,
                expire: 1,
                minimum: 120,
            }),
        )];
        authorities.extend(nsecs);
        CachedAnswer {
            rcode,
            answers: vec![],
            authorities,
            security: Security::Secure,
            ede: None,
        }
    }

    // Zone: example (apex), a.example, c.example, sub.example (unsigned
    // delegation), www.example.
    fn primed() -> NsecCache {
        let cache = NsecCache::new(1000);
        cache.insert(&negative(
            Rcode::NXDOMAIN,
            vec![
                nsec(
                    "example",
                    "a.example",
                    &[RecordType::SOA, RecordType::NS, RecordType::NSEC],
                ),
                nsec("a.example", "c.example", &[RecordType::A, RecordType::NSEC]),
            ],
        ));
        cache.insert(&negative(
            Rcode::NOERROR,
            vec![
                nsec(
                    "c.example",
                    "sub.example",
                    &[RecordType::A, RecordType::NSEC],
                ),
                nsec(
                    "sub.example",
                    "www.example",
                    &[RecordType::NS, RecordType::NSEC],
                ),
                nsec("www.example", "example", &[RecordType::A, RecordType::NSEC]),
            ],
        ));
        cache
    }

    #[test]
    fn synthesizes_nxdomain_and_nodata() {
        let cache = primed();
        let nx = cache.lookup("b.example", RecordType::A).unwrap();
        assert_eq!((nx.rcode, nx.security), (Rcode::NXDOMAIN, Security::Secure));
        assert!(nx.authorities.iter().any(|r| r.rtype() == RecordType::SOA));
        assert!(
            nx.authorities.iter().all(|r| r.ttl <= 120),
            "capped by the SOA minimum"
        );

        // After the last name, the range wraps to the apex.
        assert_eq!(
            cache.lookup("zzz.example", RecordType::A).unwrap().rcode,
            Rcode::NXDOMAIN
        );

        let nodata = cache.lookup("a.example", RecordType::AAAA).unwrap();
        assert_eq!(nodata.rcode, Rcode::NOERROR);
        assert!(
            cache.lookup("a.example", RecordType::A).is_none(),
            "the type exists"
        );
    }

    #[test]
    fn never_denies_ds_with_the_child_apex_nsec() {
        let cache = primed();
        // The apex NSEC of "example" lacks DS, but DS for "example" lives in
        // the parent zone, which this cache has no proofs for.
        assert!(cache.lookup("example", RecordType::DS).is_none());
        // The parent-side NSEC at an unsigned delegation does deny it.
        assert!(cache.lookup("sub.example", RecordType::DS).is_some());
    }

    #[test]
    fn respects_delegations_and_other_zones() {
        let cache = primed();
        // Only DS can be denied at a delegation; names below it are the
        // child zone's business.
        assert!(cache.lookup("sub.example", RecordType::DS).is_some());
        assert!(cache.lookup("sub.example", RecordType::A).is_none());
        assert!(cache.lookup("x.sub.example", RecordType::A).is_none());
        assert!(cache.lookup("b.other", RecordType::A).is_none());
    }

    #[test]
    fn empty_non_terminals_exist() {
        // Zone: example, a.b.example, z.example. b.example has no records,
        // but it exists because of the name below it.
        let cache = NsecCache::new(1000);
        cache.insert(&negative(
            Rcode::NXDOMAIN,
            vec![
                nsec("example", "a.b.example", &[RecordType::SOA]),
                nsec("a.b.example", "z.example", &[RecordType::A]),
            ],
        ));
        assert!(cache.lookup("b.example", RecordType::A).is_none());
        assert!(cache.lookup("c.example", RecordType::A).is_some());

        // Likewise *.example, which then matches every other name.
        let cache = NsecCache::new(1000);
        cache.insert(&negative(
            Rcode::NXDOMAIN,
            vec![
                nsec("example", "x.*.example", &[RecordType::SOA]),
                nsec("x.*.example", "z.example", &[RecordType::A]),
            ],
        ));
        assert!(cache.lookup("c.example", RecordType::A).is_none());
    }

    #[test]
    fn needs_wildcard_denial_and_secure_input() {
        let cache = NsecCache::new(1000);
        // A gap that doesn't cover *.example: no NXDOMAIN synthesis.
        cache.insert(&negative(
            Rcode::NXDOMAIN,
            vec![nsec("b.example", "d.example", &[RecordType::A])],
        ));
        assert!(cache.lookup("c.example", RecordType::A).is_none());

        let insecure = NsecCache::new(1000);
        let mut answer = negative(
            Rcode::NXDOMAIN,
            vec![nsec("example", "z.example", &[RecordType::SOA])],
        );
        answer.security = Security::Insecure;
        insecure.insert(&answer);
        assert!(insecure.lookup("b.example", RecordType::A).is_none());
    }
}
