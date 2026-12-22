//! Typed record data.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use data_encoding::{BASE32HEX_NOPAD, BASE64, HEXUPPER};

use crate::error::{Error, Result};
use crate::name::fqdn;
use crate::time::format_timestamp;
use crate::types::RecordType;
use crate::wire::{Reader, Writer};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Soa {
    pub mname: String,
    pub rname: String,
    pub serial: u32,
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
    pub minimum: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Ds {
    pub key_tag: u16,
    pub algorithm: u8,
    pub digest_type: u8,
    pub digest: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Dnskey {
    pub flags: u16,
    pub protocol: u8,
    pub algorithm: u8,
    pub public_key: Vec<u8>,
}

impl Dnskey {
    pub const ZONE_KEY: u16 = 0x0100;
    pub const SEP: u16 = 0x0001;
    pub const REVOKE: u16 = 0x0080;
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Rrsig {
    pub type_covered: RecordType,
    pub algorithm: u8,
    pub labels: u8,
    pub original_ttl: u32,
    pub expiration: u32,
    pub inception: u32,
    pub key_tag: u16,
    pub signer_name: String,
    pub signature: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Nsec3 {
    pub hash_algorithm: u8,
    pub flags: u8,
    pub iterations: u16,
    pub salt: Vec<u8>,
    pub next_hashed: Vec<u8>,
    pub types: Vec<RecordType>,
}

impl Nsec3 {
    pub const OPT_OUT: u8 = 0x01;
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum RData {
    A(Ipv4Addr),
    AAAA(Ipv6Addr),
    NS(String),
    CNAME(String),
    PTR(String),
    DNAME(String),
    MX {
        preference: u16,
        exchange: String,
    },
    SOA(Soa),
    TXT(Vec<Vec<u8>>),
    SRV {
        priority: u16,
        weight: u16,
        port: u16,
        target: String,
    },
    /// Raw EDNS options; see `message::Edns`.
    OPT(Vec<u8>),
    DS(Ds),
    DNSKEY(Dnskey),
    RRSIG(Rrsig),
    NSEC {
        /// Kept in its original case, unlike other names: it is signed that
        /// way (RFC 6840 section 5.1).
        next: String,
        types: Vec<RecordType>,
    },
    NSEC3(Nsec3),
    /// Any other type, kept as opaque bytes (RFC 3597).
    Unknown {
        rtype: u16,
        data: Vec<u8>,
    },
}

impl RData {
    pub fn rtype(&self) -> RecordType {
        match self {
            RData::A(_) => RecordType::A,
            RData::AAAA(_) => RecordType::AAAA,
            RData::NS(_) => RecordType::NS,
            RData::CNAME(_) => RecordType::CNAME,
            RData::PTR(_) => RecordType::PTR,
            RData::DNAME(_) => RecordType::DNAME,
            RData::MX { .. } => RecordType::MX,
            RData::SOA(_) => RecordType::SOA,
            RData::TXT(_) => RecordType::TXT,
            RData::SRV { .. } => RecordType::SRV,
            RData::OPT(_) => RecordType::OPT,
            RData::DS(_) => RecordType::DS,
            RData::DNSKEY(_) => RecordType::DNSKEY,
            RData::RRSIG(_) => RecordType::RRSIG,
            RData::NSEC { .. } => RecordType::NSEC,
            RData::NSEC3(_) => RecordType::NSEC3,
            RData::Unknown { rtype, .. } => RecordType::from(*rtype),
        }
    }

    /// The domain name this record points at, for additional-section
    /// processing and delegation following.
    pub fn target_name(&self) -> Option<&str> {
        match self {
            RData::NS(n) | RData::CNAME(n) | RData::PTR(n) | RData::DNAME(n) => Some(n),
            RData::MX { exchange, .. } => Some(exchange),
            RData::SRV { target, .. } => Some(target),
            _ => None,
        }
    }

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

pub fn decode_type_bitmap(data: &[u8]) -> Result<Vec<RecordType>> {
    let mut types = Vec::new();
    let mut i = 0;
    let mut previous: Option<u16> = None;
    while i < data.len() {
        let window = *data.get(i).ok_or(Error::EndOfBuffer)? as u16;
        let len = *data.get(i + 1).ok_or(Error::EndOfBuffer)? as usize;
        if len == 0 || len > 32 {
            return Err(Error::malformed("bad type bitmap window length"));
        }
        // RFC 4034 section 4.1.2: windows appear once, in increasing order.
        if previous.is_some_and(|p| window <= p) {
            return Err(Error::malformed("type bitmap windows out of order"));
        }
        previous = Some(window);
        let bits = data.get(i + 2..i + 2 + len).ok_or(Error::EndOfBuffer)?;
        for (byte_idx, &byte) in bits.iter().enumerate() {
            for bit in 0..8 {
                if byte & (0x80 >> bit) != 0 {
                    types.push(RecordType::from(window * 256 + byte_idx as u16 * 8 + bit));
                }
            }
        }
        i += 2 + len;
    }
    Ok(types)
}

pub fn encode_type_bitmap(types: &[RecordType]) -> Vec<u8> {
    let mut nums: Vec<u16> = types.iter().map(|t| t.to_u16()).collect();
    nums.sort_unstable();
    nums.dedup();
    let mut out = Vec::new();
    let mut idx = 0;
    while idx < nums.len() {
        let window = nums[idx] >> 8;
        let mut bitmap = [0u8; 32];
        let mut max = 0;
        while idx < nums.len() && nums[idx] >> 8 == window {
            let low = (nums[idx] & 0xFF) as usize;
            bitmap[low / 8] |= 0x80 >> (low % 8);
            max = max.max(low / 8);
            idx += 1;
        }
        out.push(window as u8);
        out.push(max as u8 + 1);
        out.extend_from_slice(&bitmap[..=max]);
    }
    out
}

fn fmt_types(types: &[RecordType]) -> String {
    types
        .iter()
        .map(|t| t.to_string())
        .collect::<Vec<_>>()
        .join(" ")
}

fn fmt_char_string(s: &[u8]) -> String {
    let mut out = String::from("\"");
    for &b in s {
        match b {
            b'"' | b'\\' => {
                out.push('\\');
                out.push(b as char);
            }
            0x20..=0x7E => out.push(b as char),
            _ => out.push_str(&format!("\\{b:03}")),
        }
    }
    out.push('"');
    out
}

impl fmt::Display for RData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RData::A(a) => write!(f, "{a}"),
            RData::AAAA(a) => write!(f, "{a}"),
            RData::NS(n) | RData::CNAME(n) | RData::PTR(n) | RData::DNAME(n) => {
                write!(f, "{}", fqdn(n))
            }
            RData::MX {
                preference,
                exchange,
            } => write!(f, "{preference} {}", fqdn(exchange)),
            RData::SOA(s) => write!(
                f,
                "{} {} {} {} {} {} {}",
                fqdn(&s.mname),
                fqdn(&s.rname),
                s.serial,
                s.refresh,
                s.retry,
                s.expire,
                s.minimum
            ),
            RData::TXT(strings) => {
                if strings.is_empty() {
                    // Zero-length rdata from the wire; print it so it parses back.
                    return f.write_str("\"\"");
                }
                let parts: Vec<String> = strings.iter().map(|s| fmt_char_string(s)).collect();
                write!(f, "{}", parts.join(" "))
            }
            RData::SRV {
                priority,
                weight,
                port,
                target,
            } => write!(f, "{priority} {weight} {port} {}", fqdn(target)),
            RData::OPT(data) => write!(f, "<OPT {} bytes>", data.len()),
            RData::DS(ds) => write!(
                f,
                "{} {} {} {}",
                ds.key_tag,
                ds.algorithm,
                ds.digest_type,
                HEXUPPER.encode(&ds.digest)
            ),
            RData::DNSKEY(k) => write!(
                f,
                "{} {} {} {}",
                k.flags,
                k.protocol,
                k.algorithm,
                BASE64.encode(&k.public_key)
            ),
            RData::RRSIG(s) => write!(
                f,
                "{} {} {} {} {} {} {} {} {}",
                s.type_covered,
                s.algorithm,
                s.labels,
                s.original_ttl,
                format_timestamp(s.expiration),
                format_timestamp(s.inception),
                s.key_tag,
                fqdn(&s.signer_name),
                BASE64.encode(&s.signature)
            ),
            RData::NSEC { next, types } => write!(f, "{} {}", fqdn(next), fmt_types(types)),
            RData::NSEC3(n) => write!(
                f,
                "{} {} {} {} {} {}",
                n.hash_algorithm,
                n.flags,
                n.iterations,
                if n.salt.is_empty() {
                    "-".to_string()
                } else {
                    HEXUPPER.encode(&n.salt)
                },
                BASE32HEX_NOPAD.encode(&n.next_hashed),
                fmt_types(&n.types)
            ),
            RData::Unknown { data, .. } => {
                write!(f, "\\# {} {}", data.len(), HEXUPPER.encode(data))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn type_bitmap_round_trips() {
        let types = vec![
            RecordType::A,
            RecordType::MX,
            RecordType::RRSIG,
            RecordType::NSEC,
            RecordType::Unknown(1234),
        ];
        let encoded = encode_type_bitmap(&types);
        // RFC 4034 section 4.3 example prefix: window 0, length 6.
        assert_eq!(&encoded[..2], &[0, 6]);
        assert_eq!(decode_type_bitmap(&encoded).unwrap(), types);
    }

    #[test]
    fn type_bitmap_windows_must_increase() {
        // Window 1 (type 256) before window 0 (type A): found by fuzzing.
        // Re-encoding would reorder them and break the RRSIG over the NSEC.
        assert!(decode_type_bitmap(&[1, 1, 0x80, 0, 1, 0x40]).is_err());
        assert!(
            decode_type_bitmap(&[0, 1, 0x40, 0, 1, 0x20]).is_err(),
            "repeated window"
        );
        assert!(decode_type_bitmap(&[0, 1, 0x40, 1, 1, 0x80]).is_ok());
    }

    #[test]
    fn rejects_rdata_length_mismatch() {
        // An A record claiming 6 bytes of rdata.
        let data = [1, 2, 3, 4, 5, 6];
        let mut r = Reader::new(&data);
        assert!(RData::decode(RecordType::A, &mut r, 6).is_err());
    }

    #[test]
    fn unknown_types_are_preserved() {
        let data = [0xAB, 0xCD];
        let mut r = Reader::new(&data);
        let rd = RData::decode(RecordType::Unknown(65280), &mut r, 2).unwrap();
        assert_eq!(rd.to_canonical().unwrap(), data);
        assert_eq!(rd.to_string(), "\\# 2 ABCD");
    }
}
