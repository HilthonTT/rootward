//! Authenticated denial of existence: NSEC (RFC 4035) and NSEC3 (RFC 5155).
//!
//! These functions check the *logic* of a proof. The caller is responsible
//! for verifying the signatures on the NSEC/NSEC3 records first.

use std::cell::RefCell;
use std::cmp::Ordering;
use std::collections::HashMap;

use data_encoding::BASE32HEX_NOPAD;
use ring::digest;

use crate::name;
use crate::rdata::{Nsec3, RData};
use crate::record::Record;
use crate::types::RecordType;

/// NSEC3 hashes with more iterations than this are not computed
/// (RFC 9276 recommends treating them as unproven).
pub const MAX_NSEC3_ITERATIONS: u16 = 150;

fn nsecs(records: &[Record]) -> impl Iterator<Item = (&str, String, &[RecordType])> {
    records.iter().filter_map(|r| match &r.rdata {
        RData::NSEC { next, types } => {
            Some((r.name.as_str(), next.to_ascii_lowercase(), types.as_slice()))
        }
        _ => None,
    })
}

/// True when the NSEC interval (owner, next) contains `name`.
pub fn nsec_covers(owner: &str, next: &str, name: &str) -> bool {
    let after_owner = name::canonical_cmp(owner, name) == Ordering::Less;
    let before_next = name::canonical_cmp(name, next) == Ordering::Less;
    if name::canonical_cmp(owner, next) == Ordering::Less {
        after_owner && before_next
    } else {
        // The last NSEC in the zone wraps around to the apex, and says
        // nothing about names outside the zone.
        (after_owner || before_next) && name::is_subdomain(name, &next.to_ascii_lowercase())
    }
}

/// The longest common ancestor of two names.
fn common_ancestor(a: &str, b: &str) -> String {
    let la = name::split(a);
    let lb = name::split(b);
    let common = la
        .iter()
        .rev()
        .zip(lb.iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    la[la.len() - common..].join(".")
}

fn bitmap_denies(types: &[RecordType], qtype: RecordType) -> bool {
    if qtype == RecordType::ANY {
        // No record has type ANY; it asks for whatever there is.
        return types.is_empty();
    }
    !types.contains(&qtype) && !types.contains(&RecordType::CNAME)
}

/// Whether an NSEC/NSEC3 matching `qname` with this type bitmap may prove
/// that `qtype` is absent there (RFC 6840 section 4.4). The parent side of
/// a zone cut (NS without SOA) is only authoritative for DS, and a child
/// apex (SOA) says nothing about the DS records held by its parent.
fn nodata_bitmap_usable(types: &[RecordType], qname: &str, qtype: RecordType) -> bool {
    let has = |t| types.contains(&t);
    if has(RecordType::NS) && !has(RecordType::SOA) && qtype != RecordType::DS {
        return false;
    }
    if qtype == RecordType::DS && has(RecordType::SOA) && !qname.is_empty() {
        return false;
    }
    bitmap_denies(types, qtype)
}

/// True when the NSEC/NSEC3 at `owner` sits at a delegation (NS without
/// SOA) or a DNAME that is a strict ancestor of `name`: such a record comes
/// from a zone that is not authoritative below that point, so it can't
/// prove anything about `name` (RFC 6840 section 4.1, RFC 5155 section 8.3).
fn is_ancestor_cut(owner: &str, types: &[RecordType], name: &str) -> bool {
    let has = |t| types.contains(&t);
    owner != name
        && name::is_subdomain(name, owner)
        && ((has(RecordType::NS) && !has(RecordType::SOA)) || has(RecordType::DNAME))
}

/// True when the NSEC (owner, next) proves that `name` does not exist: the
/// interval covers it, `name` is not an empty non-terminal above `next`,
/// and the NSEC is authoritative for `name`.
pub fn nsec_denies(owner: &str, next: &str, types: &[RecordType], name: &str) -> bool {
    nsec_covers(owner, next, name)
        && !(next != name && name::is_subdomain(next, name))
        && !is_ancestor_cut(owner, types, name)
}

/// NSEC proof that `qname` exists but has no `qtype` records. An empty
/// non-terminal has no NSEC of its own; it is proven by the NSEC whose
/// interval covers it and whose next name lies below it (RFC 4035 section
/// 3.1.3.2, RFC 7129 section 3.2).
pub fn nsec_nodata(records: &[Record], qname: &str, qtype: RecordType) -> bool {
    nsecs(records).any(|(owner, next, types)| {
        if owner == qname {
            return nodata_bitmap_usable(types, qname, qtype);
        }
        nsec_covers(owner, &next, qname)
            && next != qname
            && name::is_subdomain(&next, qname)
            && !is_ancestor_cut(owner, types, qname)
    })
}

/// A bitmap describing an unsigned delegation point: NS present, no DS,
/// and not a zone apex. Requiring NS stops an attacker from presenting
/// "no DS here" for an ordinary name inside a signed zone as proof that it
/// is an insecure zone cut.
fn is_insecure_delegation(types: &[RecordType]) -> bool {
    types.contains(&RecordType::NS)
        && !types.contains(&RecordType::DS)
        && !types.contains(&RecordType::SOA)
}

/// NSEC proof that `qname` does not exist and no wildcard could match it.
pub fn nsec_nxdomain(records: &[Record], qname: &str) -> bool {
    let Some((owner, next, _)) = nsecs(records).find(|(o, n, t)| nsec_denies(o, n, t, qname))
    else {
        return false;
    };
    let ce_a = common_ancestor(qname, owner);
    let ce_b = common_ancestor(qname, &next);
    let closest_encloser = if name::label_count(&ce_a) >= name::label_count(&ce_b) {
        ce_a
    } else {
        ce_b
    };
    let wildcard = name::join("*", &closest_encloser);
    nsecs(records).any(|(o, n, t)| nsec_denies(o, &n, t, &wildcard))
        && !nsecs(records).any(|(o, _, _)| o == wildcard)
}

/// RFC 5155 section 5 hash.
pub fn nsec3_hash(name: &str, salt: &[u8], iterations: u16) -> Option<Vec<u8>> {
    let mut input = name::to_wire(name).ok()?;
    let mut hash = Vec::new();
    for _ in 0..=iterations {
        let mut ctx = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
        ctx.update(&input);
        ctx.update(salt);
        hash = ctx.finish().as_ref().to_vec();
        input = hash.clone();
    }
    Some(hash)
}

/// The NSEC3 records of one response.
///
/// Hashing is the expensive part of an NSEC3 proof, and the sender chooses
/// how many records and iterations there are (CVE-2023-50868). Each name is
/// therefore hashed at most once per set, however many records it is compared
/// with. That takes one set of hash parameters: a zone uses the same ones for
/// all NSEC3 records of a response (RFC 5155 section 7.2), so records that
/// differ from the first are ignored.
struct Nsec3Set<'a> {
    records: Vec<Nsec3Entry<'a>>,
    hashes: RefCell<HashMap<String, Option<Vec<u8>>>>,
}

struct Nsec3Entry<'a> {
    owner_hash: Vec<u8>,
    zone: String,
    data: &'a Nsec3,
}

impl<'a> Nsec3Set<'a> {
    fn new(records: &'a [Record]) -> Nsec3Set<'a> {
        let mut entries: Vec<Nsec3Entry<'a>> = Vec::new();
        for rec in records {
            let RData::NSEC3(data) = &rec.rdata else {
                continue;
            };
            if data.hash_algorithm != 1 || data.iterations > MAX_NSEC3_ITERATIONS {
                continue;
            }
            if entries.first().is_some_and(|first| {
                first.data.iterations != data.iterations || first.data.salt != data.salt
            }) {
                continue;
            }
            if let Some((owner_hash, zone)) = nsec3_owner(&rec.name) {
                entries.push(Nsec3Entry {
                    owner_hash,
                    zone,
                    data,
                });
            }
        }
        Nsec3Set {
            records: entries,
            hashes: RefCell::default(),
        }
    }

    fn hash(&self, name: &str) -> Option<Vec<u8>> {
        let params = self.records.first()?.data;
        self.hashes
            .borrow_mut()
            .entry(name.to_string())
            .or_insert_with(|| nsec3_hash(name, &params.salt, params.iterations))
            .clone()
    }

    /// The record whose owner is the hash of `name`.
    fn matching(&self, name: &str) -> Option<&'a Nsec3> {
        let hash = self.hash(name)?;
        self.records
            .iter()
            .find(|e| e.owner_hash == hash && name::is_subdomain(name, &e.zone))
            .map(|e| e.data)
    }

    /// The record whose span contains the hash of `name`.
    fn covering(&self, name: &str) -> Option<&'a Nsec3> {
        let hash = self.hash(name)?;
        self.records
            .iter()
            .find(|e| {
                nsec3_span_covers(&e.owner_hash, &e.data.next_hashed, &hash)
                    && name::is_subdomain(name, &e.zone)
            })
            .map(|e| e.data)
    }

    /// Closest-encloser proof (RFC 5155 section 8.3). Returns the closest
    /// encloser and the covering NSEC3 of the next-closer name.
    fn closest_encloser(&self, qname: &str, zone: &str) -> Option<(String, &'a Nsec3)> {
        let ancestors = name::ancestors(qname);
        for (i, candidate) in ancestors.iter().enumerate().skip(1) {
            if !name::is_subdomain(candidate, zone) {
                break;
            }
            if let Some(n) = self.matching(candidate) {
                // A closest encloser at a delegation or DNAME belongs to a zone
                // that is not authoritative for the names below it.
                if is_ancestor_cut(candidate, &n.types, qname) {
                    return None;
                }
                let cover = self.covering(&ancestors[i - 1])?;
                return Some((candidate.clone(), cover));
            }
        }
        None
    }
}

/// The hash and zone in an NSEC3 record's owner name.
pub fn nsec3_owner(owner: &str) -> Option<(Vec<u8>, String)> {
    let labels = name::split(owner);
    let first = labels.first()?.to_ascii_uppercase();
    let hash = BASE32HEX_NOPAD.decode(first.as_bytes()).ok()?;
    Some((hash, labels[1..].join(".")))
}

/// True when `hash` lies strictly between an NSEC3 record's owner hash and
/// its next hash.
pub fn nsec3_span_covers(owner_hash: &[u8], next_hash: &[u8], hash: &[u8]) -> bool {
    if owner_hash < next_hash {
        owner_hash < hash && hash < next_hash
    } else {
        // The last record in the chain wraps around to the first.
        hash > owner_hash || hash < next_hash
    }
}

/// NSEC3 proof that `qname` exists without `qtype` records.
pub fn nsec3_nodata(records: &[Record], qname: &str, qtype: RecordType) -> bool {
    Nsec3Set::new(records)
        .matching(qname)
        .is_some_and(|n| nodata_bitmap_usable(&n.types, qname, qtype))
}

/// NSEC3 proof that `qname` does not exist and no wildcard matches it.
pub fn nsec3_nxdomain(records: &[Record], qname: &str, zone: &str) -> bool {
    let set = Nsec3Set::new(records);
    let Some((ce, _)) = set.closest_encloser(qname, zone) else {
        return false;
    };
    set.covering(&name::join("*", &ce)).is_some()
}

/// Whether the denial of `qname` rests on an NSEC3 opt-out span. An unsigned
/// delegation may hide in one, so such a denial isn't authenticated: AD must
/// not be set (RFC 5155 section 9.2).
pub fn nsec3_opted_out(records: &[Record], qname: &str, zone: &str) -> bool {
    Nsec3Set::new(records)
        .closest_encloser(qname, zone)
        .is_some_and(|(_, n)| n.flags & Nsec3::OPT_OUT != 0)
}

/// Proof that a wildcard-expanded answer was legitimate (RFC 4035 section
/// 5.3.4, RFC 5155 section 8.8): `owner` doesn't exist, so the wildcard at
/// its closest encloser applied. `sig_labels` is the RRSIG labels field,
/// i.e. the label count of that closest encloser.
pub fn wildcard_answer_proven(records: &[Record], owner: &str, sig_labels: u8) -> bool {
    let labels = sig_labels as usize;
    if labels >= name::label_count(owner) {
        return false;
    }
    // The wildcard at the closest encloser applied only if the next closer
    // name doesn't exist; merely covering `owner` would also accept a
    // forged expansion below a name that does exist.
    let next_closer = name::suffix(owner, labels + 1);
    nsecs(records).any(|(o, n, t)| nsec_denies(o, &n, t, &next_closer))
        || Nsec3Set::new(records).covering(&next_closer).is_some()
}

/// NSEC proof of a NODATA answer synthesized from a wildcard: `qname`
/// doesn't exist, and the wildcard at its closest encloser lacks `qtype`.
pub fn nsec_wildcard_nodata(records: &[Record], qname: &str, qtype: RecordType) -> bool {
    let Some((owner, next, _)) = nsecs(records).find(|(o, n, t)| nsec_denies(o, n, t, qname))
    else {
        return false;
    };
    let ce_a = common_ancestor(qname, owner);
    let ce_b = common_ancestor(qname, &next);
    let closest_encloser = if name::label_count(&ce_a) >= name::label_count(&ce_b) {
        ce_a
    } else {
        ce_b
    };
    let wildcard = name::join("*", &closest_encloser);
    // The wildcard may itself be an empty non-terminal (x.*.example exists).
    nsecs(records).any(|(o, _, types)| o == wildcard && bitmap_denies(types, qtype))
        || nsec_nodata(records, &wildcard, qtype)
}

/// NSEC3 version of [`nsec_wildcard_nodata`] (RFC 5155 section 8.7).
pub fn nsec3_wildcard_nodata(
    records: &[Record],
    qname: &str,
    qtype: RecordType,
    zone: &str,
) -> bool {
    let set = Nsec3Set::new(records);
    let Some((ce, _)) = set.closest_encloser(qname, zone) else {
        return false;
    };
    set.matching(&name::join("*", &ce))
        .is_some_and(|n| bitmap_denies(&n.types, qtype))
}

/// Proof that the delegation `child` has no DS records, making the child
/// zone provably insecure. Accepts NSEC/NSEC3 exact matches and NSEC3
/// opt-out spans (RFC 5155 section 6).
pub fn proves_no_ds(records: &[Record], child: &str, parent_zone: &str) -> bool {
    if nsecs(records).any(|(owner, _, types)| owner == child && is_insecure_delegation(types)) {
        return true;
    }
    let set = Nsec3Set::new(records);
    if set
        .matching(child)
        .is_some_and(|n| is_insecure_delegation(&n.types))
    {
        return true;
    }
    matches!(
        set.closest_encloser(child, parent_zone),
        Some((_, cover)) if cover.flags & Nsec3::OPT_OUT != 0
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nsec3_hash_matches_rfc5155_appendix_a() {
        // H(example) with salt aabbccdd and 12 iterations.
        let salt = [0xAA, 0xBB, 0xCC, 0xDD];
        let h = nsec3_hash("example", &salt, 12).unwrap();
        assert_eq!(
            BASE32HEX_NOPAD.encode(&h).to_ascii_lowercase(),
            "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom"
        );
        let h = nsec3_hash("a.example", &salt, 12).unwrap();
        assert_eq!(
            BASE32HEX_NOPAD.encode(&h).to_ascii_lowercase(),
            "35mthgpgcu1qg68fab165klnsnk3dpvl"
        );
    }

    #[test]
    fn nsec3_records_with_other_parameters_are_ignored() {
        // One zone, two chains: only the first one's parameters are hashed.
        let rec = |salt: &[u8]| {
            let hash = nsec3_hash("www.example", salt, 0).unwrap();
            Record::new(
                format!(
                    "{}.example",
                    BASE32HEX_NOPAD.encode(&hash).to_ascii_lowercase()
                ),
                60,
                RData::NSEC3(Nsec3 {
                    hash_algorithm: 1,
                    flags: 0,
                    iterations: 0,
                    salt: salt.to_vec(),
                    next_hashed: hash,
                    types: vec![RecordType::A],
                }),
            )
        };
        let records = [rec(&[1]), rec(&[2]), rec(&[1])];
        let set = Nsec3Set::new(&records);
        assert_eq!(set.records.len(), 2);
        assert!(set.matching("www.example").is_some());
        assert!(set.covering("www.example").is_none());
        assert_eq!(set.hashes.borrow().len(), 1, "hashed once");
        assert!(nsec3_nodata(&records, "www.example", RecordType::AAAA));
        assert!(!nsec3_nodata(&records, "www.example", RecordType::A));
    }

    #[test]
    fn no_ds_proof_requires_a_delegation_point() {
        let nsec = |types: Vec<RecordType>| {
            vec![Record::new(
                "child.example",
                300,
                RData::NSEC {
                    next: "d.example".into(),
                    types,
                },
            )]
        };
        let delegation = nsec(vec![RecordType::NS, RecordType::RRSIG, RecordType::NSEC]);
        assert!(proves_no_ds(&delegation, "child.example", "example"));
        // An ordinary name without NS is not a zone cut.
        let plain = nsec(vec![RecordType::A, RecordType::RRSIG, RecordType::NSEC]);
        assert!(!proves_no_ds(&plain, "child.example", "example"));
        // A signed delegation is not insecure.
        let signed = nsec(vec![
            RecordType::NS,
            RecordType::DS,
            RecordType::RRSIG,
            RecordType::NSEC,
        ]);
        assert!(!proves_no_ds(&signed, "child.example", "example"));
    }

    #[test]
    fn any_is_only_denied_where_nothing_exists() {
        let www = [nsec("www.example", "z.example", &[RecordType::A])];
        assert!(nsec_nodata(&www, "www.example", RecordType::AAAA));
        assert!(!nsec_nodata(&www, "www.example", RecordType::ANY));
    }

    #[test]
    fn nsec_cover_handles_wraparound() {
        assert!(nsec_covers("a.example", "c.example", "b.example"));
        assert!(!nsec_covers("a.example", "c.example", "d.example"));
        // Last NSEC: z.example -> example (apex).
        assert!(nsec_covers("z.example", "example", "zz.example"));
    }

    #[test]
    fn nsec_nxdomain_requires_wildcard_denial() {
        let rec = |owner: &str, next: &str| {
            Record::new(
                owner,
                300,
                RData::NSEC {
                    next: next.into(),
                    types: vec![RecordType::A],
                },
            )
        };
        // b.example does not exist: a.example -> c.example covers it, and the
        // apex NSEC example -> a.example covers *.example.
        let proof = vec![rec("a.example", "c.example"), rec("example", "a.example")];
        assert!(nsec_nxdomain(&proof, "b.example"));
        // Without the wildcard denial the proof is incomplete.
        assert!(!nsec_nxdomain(&proof[..1], "b.example"));
    }

    fn nsec(owner: &str, next: &str, types: &[RecordType]) -> Record {
        Record::new(
            owner,
            60,
            RData::NSEC {
                next: next.into(),
                types: types.to_vec(),
            },
        )
    }

    #[test]
    fn delegation_nsec_proves_nothing_below_the_cut() {
        let cut = nsec(
            "child.example",
            "d.example",
            &[RecordType::NS, RecordType::RRSIG, RecordType::NSEC],
        );
        let proof = vec![cut.clone()];
        assert!(!nsec_nxdomain(&proof, "www.child.example"));
        // Nor "no data" for anything but DS at the cut itself.
        assert!(!nsec_nodata(&proof, "child.example", RecordType::A));
        assert!(nsec_nodata(&proof, "child.example", RecordType::DS));

        // The child's apex NSEC can't deny the parent-side DS.
        let apex = vec![nsec(
            "child.example",
            "a.child.example",
            &[RecordType::SOA, RecordType::NS, RecordType::DNSKEY],
        )];
        assert!(!nsec_nodata(&apex, "child.example", RecordType::DS));
        assert!(nsec_nodata(&apex, "child.example", RecordType::A));
    }

    #[test]
    fn empty_non_terminal_nodata() {
        // Zone: example, a.b.example; b.example is an empty non-terminal.
        let proof = vec![nsec(
            "example",
            "a.b.example",
            &[RecordType::SOA, RecordType::NS],
        )];
        assert!(nsec_nodata(&proof, "b.example", RecordType::A));
        // ...which is not proof that it doesn't exist.
        assert!(!nsec_nxdomain(&proof, "b.example"));
        assert!(!nsec_nodata(&proof, "c.example", RecordType::A));
    }

    #[test]
    fn wildcard_answer_below_an_existing_name_is_rejected() {
        // Zone: example, *.example, b.example, c.example.
        let proof = vec![nsec("b.example", "c.example", &[RecordType::A])];
        // a.b.example can't be an expansion of *.example: b.example exists.
        assert!(!wildcard_answer_proven(&proof, "a.b.example", 1));
    }

    #[test]
    fn rrsig_labels_ignores_only_a_leftmost_wildcard() {
        use crate::dnssec::verify::rrsig_labels;
        assert_eq!(rrsig_labels("*.example.test"), 2);
        assert_eq!(rrsig_labels("a.*.example.test"), 4);
        assert_eq!(rrsig_labels(""), 0);
    }

    #[test]
    fn wildcard_answers_need_a_no_closer_match_proof() {
        // Zone: example. *.example. www.example.
        let chain = vec![
            nsec("example", "*.example", &[RecordType::SOA, RecordType::NS]),
            nsec("*.example", "www.example", &[RecordType::A]),
            nsec("www.example", "example", &[RecordType::A]),
        ];
        // foo.example was expanded from *.example (RRSIG labels = 1).
        assert!(wildcard_answer_proven(&chain, "foo.example", 1));
        // Without the covering NSEC there's no proof...
        assert!(!wildcard_answer_proven(&chain[2..], "foo.example", 1));
        // ...and a name that exists can't be a wildcard expansion.
        assert!(!wildcard_answer_proven(&chain, "www.example", 1));
        // Labels must be fewer than the owner's.
        assert!(!wildcard_answer_proven(&chain, "foo.example", 2));

        assert!(nsec_wildcard_nodata(
            &chain,
            "foo.example",
            RecordType::AAAA
        ));
        assert!(!nsec_wildcard_nodata(&chain, "foo.example", RecordType::A));
    }
}
