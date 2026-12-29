//! Record data to and from the wire.

use std::net::{Ipv4Addr, Ipv6Addr};

use super::{Dnskey, Ds, Nsec3, RData, Rrsig, Soa, decode_type_bitmap, encode_type_bitmap};
use crate::error::{Error, Result};
use crate::types::RecordType;
use crate::wire::{Reader, Writer};

impl RData {
    pub fn decode(rtype: RecordType, r: &mut Reader<'_>, rdlen: usize) -> Result<RData> {
        let start = r.pos();
        let end = start + rdlen;
        if rdlen > r.remaining() {
            return Err(Error::EndOfBuffer);
        }
        let rest = |r: &mut Reader<'_>| -> Result<Vec<u8>> {
            let n = end
                .checked_sub(r.pos())
                .ok_or_else(|| Error::malformed("rdata overrun"))?;
            Ok(r.read_bytes(n)?.to_vec())
        };

        let rdata = match rtype {
            RecordType::A => {
                let b = r.read_bytes(4)?;
                RData::A(Ipv4Addr::new(b[0], b[1], b[2], b[3]))
            }
            RecordType::AAAA => {
                let b: [u8; 16] = r.read_bytes(16)?.try_into().expect("16 bytes");
                RData::AAAA(Ipv6Addr::from(b))
            }
            RecordType::NS => RData::NS(r.read_name()?),
            RecordType::CNAME => RData::CNAME(r.read_name()?),
            RecordType::PTR => RData::PTR(r.read_name()?),
            RecordType::DNAME => RData::DNAME(r.read_name()?),
            RecordType::MX => RData::MX {
                preference: r.read_u16()?,
                exchange: r.read_name()?,
            },
            RecordType::SOA => RData::SOA(Soa {
                mname: r.read_name()?,
                rname: r.read_name()?,
                serial: r.read_u32()?,
                refresh: r.read_u32()?,
                retry: r.read_u32()?,
                expire: r.read_u32()?,
                minimum: r.read_u32()?,
            }),
            RecordType::TXT => {
                let mut strings = Vec::new();
                while r.pos() < end {
                    let len = r.read_u8()? as usize;
                    strings.push(r.read_bytes(len)?.to_vec());
                }
                RData::TXT(strings)
            }
            RecordType::SRV => RData::SRV {
                priority: r.read_u16()?,
                weight: r.read_u16()?,
                port: r.read_u16()?,
                target: r.read_name()?,
            },
            RecordType::OPT => RData::OPT(rest(r)?),
            RecordType::DS => RData::DS(Ds {
                key_tag: r.read_u16()?,
                algorithm: r.read_u8()?,
                digest_type: r.read_u8()?,
                digest: rest(r)?,
            }),
            RecordType::DNSKEY => RData::DNSKEY(Dnskey {
                flags: r.read_u16()?,
                protocol: r.read_u8()?,
                algorithm: r.read_u8()?,
                public_key: rest(r)?,
            }),
            RecordType::RRSIG => RData::RRSIG(Rrsig {
                type_covered: RecordType::from(r.read_u16()?),
                algorithm: r.read_u8()?,
                labels: r.read_u8()?,
                original_ttl: r.read_u32()?,
                expiration: r.read_u32()?,
                inception: r.read_u32()?,
                key_tag: r.read_u16()?,
                signer_name: r.read_name()?,
                signature: rest(r)?,
            }),
            RecordType::NSEC => RData::NSEC {
                next: r.read_name_cased()?,
                types: decode_type_bitmap(&rest(r)?)?,
            },
            RecordType::NSEC3 => {
                let hash_algorithm = r.read_u8()?;
                let flags = r.read_u8()?;
                let iterations = r.read_u16()?;
                let salt_len = r.read_u8()? as usize;
                let salt = r.read_bytes(salt_len)?.to_vec();
                let hash_len = r.read_u8()? as usize;
                let next_hashed = r.read_bytes(hash_len)?.to_vec();
                RData::NSEC3(Nsec3 {
                    hash_algorithm,
                    flags,
                    iterations,
                    salt,
                    next_hashed,
                    types: decode_type_bitmap(&rest(r)?)?,
                })
            }
            other => RData::Unknown {
                rtype: other.to_u16(),
                data: match decode_embedded_names(other.to_u16(), r)? {
                    Some(data) => data,
                    None => rest(r)?,
                },
            },
        };

        if r.pos() != end {
            return Err(Error::malformed(format!("{rtype} rdata length mismatch")));
        }
        Ok(rdata)
    }

    /// Encodes the rdata. `compress` permits name compression for the types
    /// where RFC 3597 allows it; it must be false for DNSSEC canonical form.
    pub fn encode(&self, w: &mut Writer, compress: bool) -> Result<()> {
        match self {
            RData::A(a) => w.write_bytes(&a.octets()),
            RData::AAAA(a) => w.write_bytes(&a.octets()),
            RData::NS(n) | RData::CNAME(n) | RData::PTR(n) => w.write_name(n, compress),
            RData::DNAME(n) => w.write_name(n, false),
            RData::MX {
                preference,
                exchange,
            } => {
                w.write_u16(*preference)?;
                w.write_name(exchange, compress)
            }
            RData::SOA(s) => {
                w.write_name(&s.mname, compress)?;
                w.write_name(&s.rname, compress)?;
                for v in [s.serial, s.refresh, s.retry, s.expire, s.minimum] {
                    w.write_u32(v)?;
                }
                Ok(())
            }
            RData::TXT(strings) => {
                for s in strings {
                    let len = u8::try_from(s.len())
                        .map_err(|_| Error::malformed("TXT string longer than 255 bytes"))?;
                    w.write_u8(len)?;
                    w.write_bytes(s)?;
                }
                Ok(())
            }
            RData::SRV {
                priority,
                weight,
                port,
                target,
            } => {
                w.write_u16(*priority)?;
                w.write_u16(*weight)?;
                w.write_u16(*port)?;
                w.write_name(target, false)
            }
            RData::OPT(data) => w.write_bytes(data),
            RData::DS(ds) => {
                w.write_u16(ds.key_tag)?;
                w.write_u8(ds.algorithm)?;
                w.write_u8(ds.digest_type)?;
                w.write_bytes(&ds.digest)
            }
            RData::DNSKEY(k) => {
                w.write_u16(k.flags)?;
                w.write_u8(k.protocol)?;
                w.write_u8(k.algorithm)?;
                w.write_bytes(&k.public_key)
            }
            RData::RRSIG(sig) => {
                encode_rrsig_header(sig, w)?;
                w.write_bytes(&sig.signature)
            }
            RData::NSEC { next, types } => {
                w.write_name_cased(next)?;
                w.write_bytes(&encode_type_bitmap(types))
            }
            RData::NSEC3(n) => {
                w.write_u8(n.hash_algorithm)?;
                w.write_u8(n.flags)?;
                w.write_u16(n.iterations)?;
                let salt_len = u8::try_from(n.salt.len())
                    .map_err(|_| Error::malformed("NSEC3 salt longer than 255 bytes"))?;
                let hash_len = u8::try_from(n.next_hashed.len())
                    .map_err(|_| Error::malformed("NSEC3 hash longer than 255 bytes"))?;
                w.write_u8(salt_len)?;
                w.write_bytes(&n.salt)?;
                w.write_u8(hash_len)?;
                w.write_bytes(&n.next_hashed)?;
                w.write_bytes(&encode_type_bitmap(&n.types))
            }
            RData::Unknown { data, .. } => w.write_bytes(data),
        }
    }

    /// Canonical (uncompressed, lowercase) wire form, used by DNSSEC.
    pub fn to_canonical(&self) -> Result<Vec<u8>> {
        let mut w = Writer::uncompressed();
        self.encode(&mut w, false)?;
        Ok(w.into_bytes())
    }
}

/// Rdata of the types kept as opaque bytes that contain domain names, with
/// the names decompressed (RFC 3597 section 4) and lowercased (RFC 4034
/// section 6.2). `None` for every other type.
fn decode_embedded_names(rtype: u16, r: &mut Reader<'_>) -> Result<Option<Vec<u8>>> {
    // Leading fixed bytes, then character strings, then names.
    let (fixed, strings, names) = match rtype {
        3 | 4 | 7 | 8 | 9 => (0, 0, 1), // MD, MF, MB, MG, MR
        14 | 17 => (0, 0, 2),           // MINFO, RP
        18 | 21 | 36 => (2, 0, 1),      // AFSDB, RT, KX
        26 => (2, 0, 2),                // PX
        35 => (4, 3, 1),                // NAPTR
        _ => return Ok(None),
    };
    let mut w = Writer::uncompressed();
    w.write_bytes(r.read_bytes(fixed)?)?;
    for _ in 0..strings {
        let len = r.read_u8()?;
        w.write_u8(len)?;
        w.write_bytes(r.read_bytes(len as usize)?)?;
    }
    for _ in 0..names {
        w.write_name(&r.read_name()?, false)?;
    }
    Ok(Some(w.into_bytes()))
}

/// The RRSIG rdata fields that precede the signature (RFC 4034 3.1.8.1).
pub fn encode_rrsig_header(sig: &Rrsig, w: &mut Writer) -> Result<()> {
    w.write_u16(sig.type_covered.to_u16())?;
    w.write_u8(sig.algorithm)?;
    w.write_u8(sig.labels)?;
    w.write_u32(sig.original_ttl)?;
    w.write_u32(sig.expiration)?;
    w.write_u32(sig.inception)?;
    w.write_u16(sig.key_tag)?;
    w.write_name(&sig.signer_name, false)
}
