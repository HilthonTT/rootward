//! Record data in presentation format.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use data_encoding::{BASE32HEX_NOPAD, BASE64, HEXUPPER_PERMISSIVE};

use super::lexer::{Token, decode_char_string, decode_escaped};
use super::{absolute_name, parse_ttl, resolve_name};
use crate::name;
use crate::rdata::{Dnskey, Ds, Nsec3, RData, Rrsig, Soa};
use crate::time::parse_timestamp;
use crate::types::RecordType;
use crate::wire::{Reader, Writer};

pub(super) fn parse_rdata(
    rtype: RecordType,
    toks: &[Token],
    origin: &str,
) -> std::result::Result<RData, String> {
    // RFC 3597 generic encoding works for every type.
    if toks.first().is_some_and(|t| t.text == "\\#" && !t.quoted) {
        let len: usize = toks
            .get(1)
            .and_then(|t| t.text.parse().ok())
            .ok_or("bad \\# length")?;
        let hex: String = toks[2..].iter().map(|t| t.text.as_str()).collect();
        let data = HEXUPPER_PERMISSIVE
            .decode(hex.as_bytes())
            .map_err(|e| format!("bad hex: {e}"))?;
        if data.len() != len {
            return Err("\\# length does not match data".into());
        }
        let mut r = Reader::new(&data);
        return RData::decode(rtype, &mut r, data.len()).map_err(|e| e.to_string());
    }

    let mut it = toks.iter();
    let mut next = |what: &str| -> std::result::Result<&str, String> {
        it.next()
            .map(|t| t.text.as_str())
            .ok_or_else(|| format!("missing {what} in {rtype} record"))
    };
    let host = |s: &str| resolve_name(s, origin).map_err(|e| e.to_string());

    let rdata = match rtype {
        RecordType::A => RData::A(Ipv4Addr::from_str(next("address")?).map_err(|e| e.to_string())?),
        RecordType::AAAA => {
            RData::AAAA(Ipv6Addr::from_str(next("address")?).map_err(|e| e.to_string())?)
        }
        RecordType::NS => RData::NS(host(next("name")?)?),
        RecordType::CNAME => RData::CNAME(host(next("name")?)?),
        RecordType::PTR => RData::PTR(host(next("name")?)?),
        RecordType::DNAME => RData::DNAME(host(next("name")?)?),
        RecordType::MX => RData::MX {
            preference: num::<u16>(next("preference")?, "preference")?,
            exchange: host(next("exchange")?)?,
        },
        RecordType::SOA => {
            let mname = host(next("mname")?)?;
            let rname = host(next("rname")?)?;
            let mut vals = [0u32; 5];
            for (i, label) in ["serial", "refresh", "retry", "expire", "minimum"]
                .iter()
                .enumerate()
            {
                let tok = next(label)?;
                vals[i] = if i == 0 {
                    num::<u32>(tok, label)?
                } else {
                    // Plain numbers may use all 32 bits, unlike a TTL.
                    tok.parse()
                        .ok()
                        .or_else(|| parse_ttl(tok))
                        .ok_or_else(|| format!("bad {label}: {tok:?}"))?
                };
            }
            RData::SOA(Soa {
                mname,
                rname,
                serial: vals[0],
                refresh: vals[1],
                retry: vals[2],
                expire: vals[3],
                minimum: vals[4],
            })
        }
        RecordType::TXT => {
            let strings = toks
                .iter()
                .map(|t| decode_char_string(&t.text))
                .collect::<std::result::Result<Vec<_>, _>>()?;
            if strings.is_empty() {
                return Err("TXT record needs at least one string".into());
            }
            return Ok(RData::TXT(strings));
        }
        RecordType::SRV => RData::SRV {
            priority: num::<u16>(next("priority")?, "priority")?,
            weight: num::<u16>(next("weight")?, "weight")?,
            port: num::<u16>(next("port")?, "port")?,
            target: host(next("target")?)?,
        },
        RecordType::DS | RecordType::CDS => {
            let ds = Ds {
                key_tag: num::<u16>(next("key tag")?, "key tag")?,
                algorithm: num::<u8>(next("algorithm")?, "algorithm")?,
                digest_type: num::<u8>(next("digest type")?, "digest type")?,
                digest: decode_rest_hex(&mut it)?,
            };
            return Ok(retype(rtype, RData::DS(ds)));
        }
        RecordType::DNSKEY | RecordType::CDNSKEY => {
            let key = Dnskey {
                flags: num::<u16>(next("flags")?, "flags")?,
                protocol: num::<u8>(next("protocol")?, "protocol")?,
                algorithm: num::<u8>(next("algorithm")?, "algorithm")?,
                public_key: decode_rest_base64(&mut it)?,
            };
            return Ok(retype(rtype, RData::DNSKEY(key)));
        }
        RecordType::RRSIG => {
            let type_covered = RecordType::from_str(next("type covered")?)?;
            let algorithm = num::<u8>(next("algorithm")?, "algorithm")?;
            let labels = num::<u8>(next("labels")?, "labels")?;
            let original_ttl = num::<u32>(next("original ttl")?, "original ttl")?;
            let expiration = parse_timestamp(next("expiration")?).ok_or("bad expiration")?;
            let inception = parse_timestamp(next("inception")?).ok_or("bad inception")?;
            let key_tag = num::<u16>(next("key tag")?, "key tag")?;
            let signer_name = host(next("signer")?)?;
            RData::RRSIG(Rrsig {
                type_covered,
                algorithm,
                labels,
                original_ttl,
                expiration,
                inception,
                key_tag,
                signer_name,
                signature: decode_rest_base64(&mut it)?,
            })
        }
        RecordType::NSEC => {
            let next_name = absolute_name(next("next name")?, origin);
            let next_name = name::to_labels_cased(&next_name)
                .map(|l| name::from_labels_cased(&l))
                .map_err(|e| e.to_string())?;
            RData::NSEC {
                next: next_name,
                types: parse_types(&mut it)?,
            }
        }
        RecordType::NSEC3 => {
            let hash_algorithm = num::<u8>(next("hash algorithm")?, "hash algorithm")?;
            let flags = num::<u8>(next("flags")?, "flags")?;
            let iterations = num::<u16>(next("iterations")?, "iterations")?;
            let salt = parse_salt(next("salt")?)?;
            let next_tok = next("next hashed owner")?.to_ascii_uppercase();
            let next_hashed = BASE32HEX_NOPAD
                .decode(next_tok.as_bytes())
                .map_err(|e| format!("bad next hashed owner: {e}"))?;
            if next_hashed.is_empty() || next_hashed.len() > 255 {
                return Err("next hashed owner must be 1 to 255 bytes".into());
            }
            RData::NSEC3(Nsec3 {
                hash_algorithm,
                flags,
                iterations,
                salt,
                next_hashed,
                types: parse_types(&mut it)?,
            })
        }
        RecordType::NSEC3PARAM => {
            let mut w = Writer::uncompressed();
            let alg = num::<u8>(next("hash algorithm")?, "hash algorithm")?;
            let flags = num::<u8>(next("flags")?, "flags")?;
            let iterations = num::<u16>(next("iterations")?, "iterations")?;
            let salt = parse_salt(next("salt")?)?;
            let mut encode = || -> crate::error::Result<()> {
                w.write_u8(alg)?;
                w.write_u8(flags)?;
                w.write_u16(iterations)?;
                w.write_u8(salt.len() as u8)?;
                w.write_bytes(&salt)
            };
            encode().map_err(|e| e.to_string())?;
            RData::Unknown {
                rtype: rtype.to_u16(),
                data: w.into_bytes(),
            }
        }
        RecordType::CAA => {
            let flags = num::<u8>(next("flags")?, "flags")?;
            let tag = next("tag")?.to_string();
            // CAA values are not character-strings (RFC 8659 section 4.1.1):
            // they run to the end of the rdata and may exceed 255 bytes.
            let value = decode_escaped(next("value")?)?;
            let tag_len = u8::try_from(tag.len())
                .ok()
                .filter(|l| *l > 0)
                .ok_or("CAA tag must be 1 to 255 bytes")?;
            let mut data = vec![flags, tag_len];
            data.extend_from_slice(tag.as_bytes());
            data.extend_from_slice(&value);
            RData::Unknown {
                rtype: rtype.to_u16(),
                data,
            }
        }
        other => {
            return Err(format!(
                "type {other} is not supported in presentation form; use \\# syntax"
            ));
        }
    };

    if let Some(extra) = it.next() {
        return Err(format!("unexpected {:?} after {rtype} rdata", extra.text));
    }
    Ok(rdata)
}

/// Re-tags DS/DNSKEY-shaped data for CDS/CDNSKEY.
fn retype(rtype: RecordType, rdata: RData) -> RData {
    if rdata.rtype() == rtype {
        return rdata;
    }
    RData::Unknown {
        rtype: rtype.to_u16(),
        data: rdata.to_canonical().expect("no names to encode"),
    }
}

fn decode_rest_hex<'a>(
    it: &mut impl Iterator<Item = &'a Token>,
) -> std::result::Result<Vec<u8>, String> {
    let s: String = it.map(|t| t.text.as_str()).collect();
    HEXUPPER_PERMISSIVE
        .decode(s.as_bytes())
        .map_err(|e| format!("bad hex: {e}"))
}

fn decode_rest_base64<'a>(
    it: &mut impl Iterator<Item = &'a Token>,
) -> std::result::Result<Vec<u8>, String> {
    let s: String = it.map(|t| t.text.as_str()).collect();
    BASE64
        .decode(s.as_bytes())
        .map_err(|e| format!("bad base64: {e}"))
}

fn parse_types<'a>(
    it: &mut impl Iterator<Item = &'a Token>,
) -> std::result::Result<Vec<RecordType>, String> {
    it.map(|t| RecordType::from_str(&t.text)).collect()
}

fn parse_salt(s: &str) -> std::result::Result<Vec<u8>, String> {
    if s == "-" {
        return Ok(Vec::new());
    }
    let salt = HEXUPPER_PERMISSIVE
        .decode(s.as_bytes())
        .map_err(|e| format!("bad salt: {e}"))?;
    if salt.len() > 255 {
        return Err("salt longer than 255 bytes".into());
    }
    Ok(salt)
}

/// Parses an unsigned field into its exact width, rejecting out-of-range values
/// instead of silently truncating them.
fn num<T: FromStr>(s: &str, what: &str) -> std::result::Result<T, String> {
    s.parse::<T>().map_err(|_| format!("bad {what}: {s:?}"))
}
