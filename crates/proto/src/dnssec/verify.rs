//! RRset signature verification (RFC 4035 section 5.3).

use super::crypto;
use crate::name;
use crate::rdata::{Dnskey, RData, Rrsig, encode_rrsig_header};
use crate::record::Record;
use crate::time::serial_le;
use crate::wire::Writer;

/// The RRSIG labels value for `owner` (RFC 4034 section 3.1.3): its label
/// count, not counting a leftmost `*` label. A `*` anywhere else is an
/// ordinary label.
pub fn rrsig_labels(owner: &str) -> usize {
    let labels = name::split(owner);
    labels.len() - usize::from(labels.first() == Some(&"*"))
}

/// Checks that `sig` is a valid, current signature by `key` over `rrset`
/// (all records sharing one owner, type and class).
pub fn verify_rrset(rrset: &[Record], sig: &Rrsig, key: &Dnskey, now: u32) -> Result<(), String> {
    let first = rrset.first().ok_or("empty RRset")?;
    let owner = &first.name;
    if rrset
        .iter()
        .any(|r| &r.name != owner || r.rtype() != first.rtype() || r.class != first.class)
    {
        return Err("records do not form a single RRset".into());
    }
    if sig.type_covered != first.rtype() {
        return Err("RRSIG covers a different type".into());
    }
    if !name::is_subdomain(owner, &sig.signer_name) {
        return Err("signer is not an ancestor of the owner".into());
    }
    // An NSEC interval may not reach outside the zone that signed it.
    if rrset.iter().any(|r| {
        matches!(&r.rdata, RData::NSEC { next, .. }
            if !name::is_subdomain(&next.to_ascii_lowercase(), &sig.signer_name))
    }) {
        return Err("NSEC next name is outside the signer's zone".into());
    }
    let owner_labels = rrsig_labels(owner);
    if sig.labels as usize > owner_labels {
        return Err("RRSIG labels field exceeds owner label count".into());
    }
    if !serial_le(sig.inception, now) {
        return Err("signature not yet valid".into());
    }
    if !serial_le(now, sig.expiration) {
        return Err("signature expired".into());
    }
    if key.algorithm != sig.algorithm || crypto::key_tag(key) != sig.key_tag {
        return Err("key does not match signature".into());
    }
    if key.flags & Dnskey::ZONE_KEY == 0 || key.protocol != 3 {
        return Err("not a zone key".into());
    }

    let data = signed_data(rrset, sig).map_err(|e| e.to_string())?;
    crypto::verify(sig.algorithm, &key.public_key, &data, &sig.signature)
}

/// Builds the byte string covered by an RRSIG (RFC 4034 section 3.1.8.1).
pub fn signed_data(rrset: &[Record], sig: &Rrsig) -> crate::error::Result<Vec<u8>> {
    let mut w = Writer::uncompressed();
    encode_rrsig_header(sig, &mut w)?;

    let owner = &rrset[0].name;
    // Wildcard-expanded answers are verified against the wildcard owner.
    let signed_owner = if (sig.labels as usize) < name::label_count(owner) {
        name::join("*", &name::suffix(owner, sig.labels as usize))
    } else {
        owner.clone()
    };
    let owner_wire = name::to_wire(&signed_owner)?;

    let mut rdatas: Vec<Vec<u8>> = rrset
        .iter()
        .map(|r| r.rdata.to_canonical())
        .collect::<crate::error::Result<_>>()?;
    rdatas.sort();
    rdatas.dedup();

    for rdata in rdatas {
        w.write_bytes(&owner_wire)?;
        w.write_u16(rrset[0].rtype().to_u16())?;
        w.write_u16(rrset[0].class)?;
        w.write_u32(sig.original_ttl)?;
        w.write_u16(rdata.len() as u16)?;
        w.write_bytes(&rdata)?;
    }
    Ok(w.into_bytes())
}

/// RRSIG records in `records` covering `owner`/`rtype`.
pub fn signatures_for<'a>(
    records: &'a [Record],
    owner: &str,
    rtype: crate::RecordType,
) -> Vec<&'a Rrsig> {
    records
        .iter()
        .filter(|r| r.name == owner)
        .filter_map(|r| match &r.rdata {
            RData::RRSIG(sig) if sig.type_covered == rtype => Some(sig),
            _ => None,
        })
        .collect()
}
