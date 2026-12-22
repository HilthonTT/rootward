//! A small zone signer: ECDSA P-256/SHA-256 (algorithm 13) keys, NSEC
//! (RFC 4034) or NSEC3 (RFC 5155) chains, and RRSIGs over every
//! authoritative RRset.

use std::collections::{BTreeSet, HashMap, HashSet};

use data_encoding::BASE32HEX_NOPAD;

use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};

use super::crypto;
use super::denial::{MAX_NSEC3_ITERATIONS, nsec3_hash};
use super::verify::signed_data;
use crate::error::{Error, Result};
use crate::name;
use crate::rdata::{Dnskey, Ds, Nsec3, RData, Rrsig};
use crate::record::Record;
use crate::types::RecordType;

pub const ALGORITHM: u8 = 13;

/// A DNSSEC signing key held in memory.
pub struct SigningKey {
    pair: EcdsaKeyPair,
    pkcs8: Vec<u8>,
    pub dnskey: Dnskey,
}

impl SigningKey {
    /// Generates a new key. `ksk` sets the SEP flag (key-signing key).
    pub fn generate(ksk: bool) -> Result<SigningKey> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| Error::Dnssec("key generation failed".into()))?;
        SigningKey::from_pkcs8(pkcs8.as_ref(), ksk)
    }

    pub fn from_pkcs8(pkcs8: &[u8], ksk: bool) -> Result<SigningKey> {
        let rng = SystemRandom::new();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8, &rng)
            .map_err(|_| Error::Dnssec("invalid PKCS#8 ECDSA P-256 key".into()))?;
        // Uncompressed point: 0x04 || X || Y. DNSKEY carries X || Y.
        let public_key = pair.public_key().as_ref()[1..].to_vec();
        let flags = Dnskey::ZONE_KEY | if ksk { Dnskey::SEP } else { 0 };
        Ok(SigningKey {
            pair,
            pkcs8: pkcs8.to_vec(),
            dnskey: Dnskey {
                flags,
                protocol: 3,
                algorithm: ALGORITHM,
                public_key,
            },
        })
    }

    pub fn pkcs8(&self) -> &[u8] {
        &self.pkcs8
    }

    pub fn key_tag(&self) -> u16 {
        crypto::key_tag(&self.dnskey)
    }

    /// The SHA-256 DS record to publish in the parent zone.
    pub fn ds(&self, owner: &str) -> Ds {
        Ds {
            key_tag: self.key_tag(),
            algorithm: ALGORITHM,
            digest_type: 2,
            digest: crypto::ds_digest(owner, &self.dnskey, 2).expect("SHA-256 is supported"),
        }
    }

    fn sign(
        &self,
        rrset: &[Record],
        signer: &str,
        inception: u32,
        expiration: u32,
    ) -> Result<Record> {
        let owner = &rrset[0].name;
        let labels = super::verify::rrsig_labels(owner) as u8;
        let mut sig = Rrsig {
            type_covered: rrset[0].rtype(),
            algorithm: ALGORITHM,
            labels,
            original_ttl: rrset[0].ttl,
            expiration,
            inception,
            key_tag: self.key_tag(),
            signer_name: signer.to_string(),
            signature: Vec::new(),
        };
        let data = signed_data(rrset, &sig)?;
        sig.signature = self
            .pair
            .sign(&SystemRandom::new(), &data)
            .map_err(|_| Error::Dnssec("signing failed".into()))?
            .as_ref()
            .to_vec();
        Ok(Record::new(owner.clone(), rrset[0].ttl, RData::RRSIG(sig)))
    }
}

/// How the signed zone proves that names and types don't exist.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Denial {
    #[default]
    Nsec,
    /// Hashed denial (RFC 5155). RFC 9276 recommends no salt and zero
    /// extra iterations; opt-out leaves unsigned delegations out of the
    /// chain, which keeps large delegation-only zones small.
    Nsec3 {
        iterations: u16,
        salt: Vec<u8>,
        opt_out: bool,
    },
}

/// Signs a zone with NSEC. See [`sign_zone_with`].
pub fn sign_zone(
    origin: &str,
    records: Vec<Record>,
    ksk: &SigningKey,
    zsk: &SigningKey,
    inception: u32,
    expiration: u32,
) -> Result<Vec<Record>> {
    sign_zone_with(
        origin,
        records,
        ksk,
        zsk,
        inception,
        expiration,
        &Denial::Nsec,
    )
}

/// Signs a zone. Existing DNSSEC records (RRSIG, NSEC, NSEC3, NSEC3PARAM,
/// DNSKEY) are discarded and regenerated. Returns the signed records.
pub fn sign_zone_with(
    origin: &str,
    records: Vec<Record>,
    ksk: &SigningKey,
    zsk: &SigningKey,
    inception: u32,
    expiration: u32,
    denial: &Denial,
) -> Result<Vec<Record>> {
    let origin = name::normalize(origin)?;
    if let Denial::Nsec3 {
        iterations, salt, ..
    } = denial
    {
        if *iterations > MAX_NSEC3_ITERATIONS {
            return Err(Error::Dnssec(format!(
                "NSEC3 iterations above {MAX_NSEC3_ITERATIONS} make the zone unverifiable"
            )));
        }
        if salt.len() > 255 {
            return Err(Error::Dnssec("NSEC3 salt is longer than 255 bytes".into()));
        }
    }
    let mut records: Vec<Record> = records
        .into_iter()
        .filter(|r| {
            !matches!(
                r.rtype(),
                RecordType::RRSIG
                    | RecordType::NSEC
                    | RecordType::NSEC3
                    | RecordType::NSEC3PARAM
                    | RecordType::DNSKEY
            )
        })
        .collect();

    let soa = records
        .iter()
        .find(|r| r.name == origin && r.rtype() == RecordType::SOA)
        .ok_or_else(|| Error::Dnssec("zone has no SOA at the apex".into()))?;
    let RData::SOA(soa_data) = &soa.rdata else {
        unreachable!()
    };
    let neg_ttl = soa.ttl.min(soa_data.minimum);
    let dnskey_ttl = soa.ttl;

    for key in [ksk, zsk] {
        records.push(Record::new(
            origin.clone(),
            dnskey_ttl,
            RData::DNSKEY(key.dnskey.clone()),
        ));
    }
    if let Denial::Nsec3 {
        iterations, salt, ..
    } = denial
    {
        // Flags are 0 in NSEC3PARAM (opt-out lives in each NSEC3).
        let mut data = vec![1, 0];
        data.extend_from_slice(&iterations.to_be_bytes());
        data.push(salt.len() as u8);
        data.extend_from_slice(salt);
        records.push(Record::new(
            origin.clone(),
            0,
            RData::Unknown {
                rtype: RecordType::NSEC3PARAM.to_u16(),
                data,
            },
        ));
    }

    // Delegation points (non-apex NS owners); names below them are glue.
    let cuts: Vec<String> = records
        .iter()
        .filter(|r| r.rtype() == RecordType::NS && r.name != origin)
        .map(|r| r.name.clone())
        .collect();
    let below_cut = |n: &str| cuts.iter().any(|c| n != c && name::is_subdomain(n, c));

    let mut by_name: HashMap<String, Vec<Record>> = HashMap::new();
    for rec in &records {
        by_name
            .entry(rec.name.clone())
            .or_default()
            .push(rec.clone());
    }

    let owners: Vec<String> = by_name.keys().filter(|n| !below_cut(n)).cloned().collect();
    match denial {
        Denial::Nsec => add_nsec_chain(owners, &cuts, &mut by_name, neg_ttl),
        Denial::Nsec3 {
            iterations,
            salt,
            opt_out,
        } => add_nsec3_chain(
            &origin,
            owners,
            &cuts,
            &mut by_name,
            neg_ttl,
            *iterations,
            salt,
            *opt_out,
        )?,
    }

    // Sign every authoritative RRset.
    let mut out = Vec::new();
    for (owner, recs) in &by_name {
        let mut types: Vec<RecordType> = recs.iter().map(|r| r.rtype()).collect();
        types.sort_by_key(|t| t.to_u16());
        types.dedup();
        for rtype in types {
            let rrset: Vec<Record> = recs
                .iter()
                .filter(|r| r.rtype() == rtype)
                .cloned()
                .collect();
            let authoritative = if rtype == RecordType::NSEC3 {
                true
            } else if below_cut(owner) {
                false
            } else if cuts.contains(owner) {
                matches!(rtype, RecordType::DS | RecordType::NSEC)
            } else {
                true
            };
            if authoritative {
                // CDS and CDNSKEY must be signed by a key the parent's DS
                // set refers to (RFC 7344 section 4.1).
                let key = if matches!(
                    rtype,
                    RecordType::DNSKEY | RecordType::CDS | RecordType::CDNSKEY
                ) {
                    ksk
                } else {
                    zsk
                };
                out.push(key.sign(&rrset, &origin, inception, expiration)?);
            }
            out.extend(rrset);
        }
    }
    // Canonical name order; SOA first within the apex for readability.
    let rank = |r: &Record| (r.rtype() != RecordType::SOA, r.rtype().to_u16());
    out.sort_by(|a, b| name::canonical_cmp(&a.name, &b.name).then(rank(a).cmp(&rank(b))));
    Ok(out)
}

/// NSEC chain over authoritative names and delegation points.
fn add_nsec_chain(
    mut owners: Vec<String>,
    cuts: &[String],
    by_name: &mut HashMap<String, Vec<Record>>,
    neg_ttl: u32,
) {
    owners.sort_by(|a, b| name::canonical_cmp(a, b));
    for (i, owner) in owners.iter().enumerate() {
        let next = owners[(i + 1) % owners.len()].clone();
        let is_cut = cuts.contains(owner);
        let mut types: BTreeSet<u16> = by_name[owner]
            .iter()
            .map(|r| r.rtype())
            .filter(|t| !is_cut || matches!(t, RecordType::NS | RecordType::DS))
            .map(|t| t.to_u16())
            .collect();
        types.insert(RecordType::NSEC.to_u16());
        types.insert(RecordType::RRSIG.to_u16());
        let nsec = Record::new(
            owner.clone(),
            neg_ttl,
            RData::NSEC {
                next,
                types: types.into_iter().map(RecordType::from).collect(),
            },
        );
        by_name.get_mut(owner).expect("owner exists").push(nsec);
    }
}

/// NSEC3 chain (RFC 5155 section 7.1): one record per authoritative name
/// and empty non-terminal, ordered by hash.
#[allow(clippy::too_many_arguments)]
fn add_nsec3_chain(
    origin: &str,
    owners: Vec<String>,
    cuts: &[String],
    by_name: &mut HashMap<String, Vec<Record>>,
    neg_ttl: u32,
    iterations: u16,
    salt: &[u8],
    opt_out: bool,
) -> Result<()> {
    let is_insecure_cut = |n: &str| {
        cuts.iter().any(|c| c == n) && !by_name[n].iter().any(|r| r.rtype() == RecordType::DS)
    };
    // With opt-out, unsigned delegations (and empty non-terminals that
    // exist only because of them) are left out of the chain.
    let included: Vec<&String> = owners
        .iter()
        .filter(|n| !(opt_out && is_insecure_cut(n)))
        .collect();
    let mut names: HashSet<String> = HashSet::new();
    for owner in &included {
        for anc in name::ancestors(owner) {
            if !name::is_subdomain(&anc, origin) || !names.insert(anc) {
                break;
            }
        }
    }

    let mut entries: Vec<(Vec<u8>, BTreeSet<u16>)> = Vec::new();
    for n in &names {
        let hash = nsec3_hash(n, salt, iterations)
            .ok_or_else(|| Error::Dnssec(format!("cannot hash {}", name::fqdn(n))))?;
        let mut types: BTreeSet<u16> = BTreeSet::new();
        if let Some(recs) = by_name.get(n) {
            let is_cut = cuts.iter().any(|c| c == n);
            for t in recs.iter().map(|r| r.rtype()) {
                if !is_cut || matches!(t, RecordType::NS | RecordType::DS) {
                    types.insert(t.to_u16());
                }
            }
            // Everything here is signed except an unsigned delegation.
            if !is_insecure_cut(n) {
                types.insert(RecordType::RRSIG.to_u16());
            }
        }
        entries.push((hash, types));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    if entries.windows(2).any(|w| w[0].0 == w[1].0) {
        return Err(Error::Dnssec(
            "NSEC3 hash collision; choose another salt".into(),
        ));
    }
    for (i, (hash, types)) in entries.iter().enumerate() {
        let next = entries[(i + 1) % entries.len()].0.clone();
        let owner = name::join(&BASE32HEX_NOPAD.encode(hash).to_ascii_lowercase(), origin);
        let rec = Record::new(
            owner.clone(),
            neg_ttl,
            RData::NSEC3(Nsec3 {
                hash_algorithm: 1,
                flags: if opt_out { Nsec3::OPT_OUT } else { 0 },
                iterations,
                salt: salt.to_vec(),
                next_hashed: next,
                types: types.iter().map(|t| RecordType::from(*t)).collect(),
            }),
        );
        by_name.entry(owner).or_default().push(rec);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dnssec::{denial, verify};
    use crate::zonefile;

    #[test]
    fn signed_zone_verifies() {
        let zone = "$TTL 300\n@ SOA ns h 1 2 3 4 60\n@ NS ns\nns A 192.0.2.1\nwww A 192.0.2.2\nsub NS ns.sub\nns.sub A 192.0.2.3\n";
        let records = zonefile::parse(zone, "example.test", "t").unwrap();
        let ksk = SigningKey::generate(true).unwrap();
        let zsk = SigningKey::generate(false).unwrap();
        let signed = sign_zone("example.test", records, &ksk, &zsk, 1000, 2_000_000_000).unwrap();

        let rrset = |owner: &str, t: RecordType| -> Vec<Record> {
            signed
                .iter()
                .filter(|r| r.name == owner && r.rtype() == t)
                .cloned()
                .collect()
        };
        let sig = |owner: &str, t: RecordType| -> Rrsig {
            verify::signatures_for(&signed, owner, t)[0].clone()
        };

        verify::verify_rrset(
            &rrset("www.example.test", RecordType::A),
            &sig("www.example.test", RecordType::A),
            &zsk.dnskey,
            5000,
        )
        .unwrap();
        verify::verify_rrset(
            &rrset("example.test", RecordType::DNSKEY),
            &sig("example.test", RecordType::DNSKEY),
            &ksk.dnskey,
            5000,
        )
        .unwrap();
        assert!(crypto::ds_matches(
            "example.test",
            &ksk.dnskey,
            &ksk.ds("example.test")
        ));

        // Glue and delegation NS are not signed; the delegation's NSEC is.
        assert!(verify::signatures_for(&signed, "ns.sub.example.test", RecordType::A).is_empty());
        assert!(verify::signatures_for(&signed, "sub.example.test", RecordType::NS).is_empty());
        assert!(denial::proves_no_ds(
            &signed,
            "sub.example.test",
            "example.test"
        ));

        // The NSEC chain proves non-existence.
        let nsecs: Vec<Record> = signed
            .iter()
            .filter(|r| r.rtype() == RecordType::NSEC)
            .cloned()
            .collect();
        assert!(denial::nsec_nxdomain(&nsecs, "nope.example.test"));
        assert!(denial::nsec_nodata(
            &nsecs,
            "www.example.test",
            RecordType::AAAA
        ));
    }

    #[test]
    fn nsec3_signed_zone_proves_denial() {
        let zone = "$TTL 300\n@ SOA ns h 1 2 3 4 60\n@ NS ns\nns A 192.0.2.1\nwww A 192.0.2.2\na.b.c A 192.0.2.4\nsub NS ns.sub\nns.sub A 192.0.2.3\nsecure NS ns.secure\nsecure DS 1 13 2 00\n";
        let records = zonefile::parse(zone, "example.test", "t").unwrap();
        let ksk = SigningKey::generate(true).unwrap();
        let zsk = SigningKey::generate(false).unwrap();
        for opt_out in [false, true] {
            let denial = Denial::Nsec3 {
                iterations: 0,
                salt: vec![0xab, 0xcd],
                opt_out,
            };
            let signed = sign_zone_with(
                "example.test",
                records.clone(),
                &ksk,
                &zsk,
                1000,
                2_000_000_000,
                &denial,
            )
            .unwrap();
            assert!(!signed.iter().any(|r| r.rtype() == RecordType::NSEC));
            let nsec3: Vec<Record> = signed
                .iter()
                .filter(|r| r.rtype() == RecordType::NSEC3)
                .cloned()
                .collect();
            // apex, ns, www, a.b.c, b.c (ENT), c (ENT), secure, and sub
            // unless it is opted out.
            assert_eq!(nsec3.len(), if opt_out { 7 } else { 8 });
            for rec in &nsec3 {
                let sig = verify::signatures_for(&signed, &rec.name, RecordType::NSEC3)[0].clone();
                verify::verify_rrset(std::slice::from_ref(rec), &sig, &zsk.dnskey, 5000).unwrap();
            }
            assert!(
                verify::signatures_for(&signed, "example.test", RecordType::NSEC3PARAM).len() == 1
            );

            assert!(denial::nsec3_nxdomain(
                &nsec3,
                "nope.example.test",
                "example.test"
            ));
            assert!(!denial::nsec3_nxdomain(
                &nsec3,
                "www.example.test",
                "example.test"
            ));
            assert!(denial::nsec3_nodata(
                &nsec3,
                "www.example.test",
                RecordType::AAAA
            ));
            assert!(!denial::nsec3_nodata(
                &nsec3,
                "www.example.test",
                RecordType::A
            ));
            assert!(
                denial::nsec3_nodata(&nsec3, "b.c.example.test", RecordType::A),
                "empty non-terminal"
            );
            assert!(
                denial::proves_no_ds(&nsec3, "sub.example.test", "example.test"),
                "opt_out={opt_out}"
            );
            assert!(!denial::proves_no_ds(
                &nsec3,
                "secure.example.test",
                "example.test"
            ));
        }

        let too_many = Denial::Nsec3 {
            iterations: 500,
            salt: vec![],
            opt_out: false,
        };
        assert!(sign_zone_with("example.test", records, &ksk, &zsk, 0, 1, &too_many).is_err());
    }
}
