//! Master-file (zone file) parser, RFC 1035 section 5.
//!
//! Supports `$ORIGIN`, `$TTL`, comments, parenthesized multi-line records,
//! quoted strings, relative names, `@`, omitted owners/TTLs/classes, TTL units
//! (`1h30m`), and the RFC 3597 generic syntax (`\# <len> <hex>`) for any type.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use data_encoding::{BASE32HEX_NOPAD, BASE64, HEXUPPER_PERMISSIVE};

use crate::error::{Error, Result};
use crate::name;
use crate::rdata::{Dnskey, Ds, Nsec3, RData, Rrsig, Soa};
use crate::record::Record;
use crate::time::parse_timestamp;
use crate::types::{CLASS_IN, RecordType};
use crate::wire::{Reader, Writer};

#[derive(Debug, Clone)]
struct Token {
    text: String,
    quoted: bool,
}

struct Line {
    number: usize,
    indented: bool,
    tokens: Vec<Token>,
}

/// Parses zone file text into records. `origin` is the initial
/// `$ORIGIN`; `file` is only used in error messages.
pub fn parse(text: &str, origin: &str, file: &str) -> Result<Vec<Record>> {
    let err = |line: usize, msg: String| Error::Zone {
        file: file.to_string(),
        line,
        msg,
    };

    let mut origin = name::normalize(origin).map_err(|e| err(0, e.to_string()))?;
    let mut default_ttl: Option<u32> = None;
    let mut last_owner: Option<String> = None;
    let mut last_ttl: Option<u32> = None;
    let mut records = Vec::new();

    for line in tokenize(text).map_err(|(l, m)| err(l, m))? {
        let n = line.number;
        let mut tokens = line.tokens.into_iter().peekable();
        let Some(first) = tokens.peek().cloned() else {
            continue;
        };

        if !line.indented && !first.quoted && first.text.starts_with('$') {
            tokens.next();
            let arg = tokens
                .next()
                .ok_or_else(|| err(n, format!("{} needs an argument", first.text)))?;
            match first.text.to_ascii_uppercase().as_str() {
                "$ORIGIN" => {
                    origin = resolve_name(&arg.text, &origin).map_err(|e| err(n, e.to_string()))?
                }
                "$TTL" => {
                    default_ttl =
                        Some(parse_ttl(&arg.text).ok_or_else(|| err(n, "bad $TTL".into()))?)
                }
                other => return Err(err(n, format!("unsupported directive {other}"))),
            }
            continue;
        }

        let owner = if line.indented {
            last_owner
                .clone()
                .ok_or_else(|| err(n, "record without an owner".into()))?
        } else {
            let tok = tokens.next().expect("peeked");
            resolve_name(&tok.text, &origin).map_err(|e| err(n, e.to_string()))?
        };

        // Optional TTL and class, in either order.
        let mut ttl = None;
        let mut class = CLASS_IN;
        for _ in 0..2 {
            let Some(tok) = tokens.peek() else { break };
            let upper = tok.text.to_ascii_uppercase();
            if upper == "IN" {
                tokens.next();
            } else if matches!(upper.as_str(), "CH" | "CS" | "HS") {
                class = match upper.as_str() {
                    "CH" => 3,
                    "CS" => 2,
                    _ => 4,
                };
                tokens.next();
            } else if let Some(c) = upper
                .strip_prefix("CLASS")
                .and_then(|n| n.parse::<u16>().ok())
            {
                // RFC 3597 generic class syntax, as `Record`'s Display prints it.
                class = c;
                tokens.next();
            } else if ttl.is_none()
                && let Some(t) = parse_ttl(&tok.text)
            {
                ttl = Some(t);
                tokens.next();
            }
        }

        let type_tok = tokens
            .next()
            .ok_or_else(|| err(n, "missing record type".into()))?;
        let rtype = RecordType::from_str(&type_tok.text).map_err(|e| err(n, e))?;
        let rest: Vec<Token> = tokens.collect();
        let rdata = parse_rdata(rtype, &rest, &origin).map_err(|m| err(n, m))?;

        let ttl = match (ttl, default_ttl, last_ttl, &rdata) {
            (Some(t), ..) => t,
            (None, Some(t), ..) => t,
            (None, None, Some(t), _) => t,
            (None, None, None, RData::SOA(soa)) => soa.minimum,
            _ => return Err(err(n, "no TTL and no $TTL default".into())),
        };

        last_owner = Some(owner.clone());
        last_ttl = Some(ttl);
        records.push(Record {
            name: owner,
            class,
            ttl,
            rdata,
        });
    }
    Ok(records)
}

fn tokenize(text: &str) -> std::result::Result<Vec<Line>, (usize, String)> {
    let mut lines = Vec::new();
    let mut current: Option<Line> = None;
    let mut depth = 0usize;

    for (idx, raw) in text.lines().enumerate() {
        let number = idx + 1;
        let bytes = raw.as_bytes();
        if current.is_none() {
            current = Some(Line {
                number,
                indented: bytes.first().is_some_and(|b| *b == b' ' || *b == b'\t'),
                tokens: Vec::new(),
            });
        }
        let line = current.as_mut().expect("set above");
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b' ' | b'\t' | b'\r' => i += 1,
                b';' => break,
                b'(' => {
                    depth += 1;
                    i += 1;
                }
                b')' => {
                    depth = depth
                        .checked_sub(1)
                        .ok_or((number, "unbalanced ')'".to_string()))?;
                    i += 1;
                }
                b'"' => {
                    i += 1;
                    let start = i;
                    // Escapes are kept as written (decoded later); slicing at
                    // the ASCII quotes keeps multi-byte UTF-8 text intact.
                    let end = loop {
                        match bytes.get(i) {
                            None => return Err((number, "unterminated string".into())),
                            Some(b'"') => break i,
                            Some(b'\\') => i += 2,
                            Some(_) => i += 1,
                        }
                    };
                    i = end + 1;
                    line.tokens.push(Token {
                        text: raw[start..end].to_string(),
                        quoted: true,
                    });
                }
                _ => {
                    let start = i;
                    while i < bytes.len() && !b" \t\r;()\"".contains(&bytes[i]) {
                        i += if bytes[i] == b'\\' { 2 } else { 1 };
                    }
                    let end = i.min(bytes.len());
                    line.tokens.push(Token {
                        text: raw[start..end].to_string(),
                        quoted: false,
                    });
                }
            }
        }
        if depth == 0 {
            lines.push(current.take().expect("set above"));
        }
    }
    if depth != 0 {
        return Err((text.lines().count(), "unbalanced '('".into()));
    }
    if let Some(line) = current {
        lines.push(line);
    }
    Ok(lines)
}

/// Resolves a possibly-relative name against `origin`.
pub fn resolve_name(token: &str, origin: &str) -> Result<String> {
    name::normalize(&absolute_name(token, origin))
}

fn absolute_name(token: &str, origin: &str) -> String {
    if token == "@" {
        return origin.to_string();
    }
    // The trailing dot is a separator (not an escaped dot) when it is
    // preceded by an even number of backslashes.
    let absolute = token
        .strip_suffix('.')
        .is_some_and(|rest| rest.bytes().rev().take_while(|b| *b == b'\\').count() % 2 == 0);
    if absolute || origin.is_empty() {
        token.to_string()
    } else {
        format!("{token}.{origin}")
    }
}

/// Parses a TTL: plain seconds or unit-suffixed (`1w2d3h4m5s`).
pub fn parse_ttl(s: &str) -> Option<u32> {
    if s.is_empty() {
        return None;
    }
    if let Ok(v) = s.parse::<u32>() {
        return (v <= i32::MAX as u32).then_some(v);
    }
    let mut total: u64 = 0;
    let mut num: Option<u64> = None;
    for c in s.chars() {
        if let Some(d) = c.to_digit(10) {
            num = Some(num.unwrap_or(0).checked_mul(10)?.checked_add(d as u64)?);
            continue;
        }
        let mult = match c.to_ascii_lowercase() {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 86_400,
            'w' => 604_800,
            _ => return None,
        };
        total = total.checked_add(num.take()?.checked_mul(mult)?)?;
    }
    if num.is_some() {
        return None;
    }
    u32::try_from(total).ok().filter(|v| *v <= i32::MAX as u32)
}

/// Parses an unsigned field into its exact width, rejecting out-of-range values
/// instead of silently truncating them.
fn num<T: FromStr>(s: &str, what: &str) -> std::result::Result<T, String> {
    s.parse::<T>().map_err(|_| format!("bad {what}: {s:?}"))
}

fn decode_char_string(s: &str) -> std::result::Result<Vec<u8>, String> {
    let out = decode_escaped(s)?;
    if out.len() > 255 {
        return Err("character string longer than 255 bytes".into());
    }
    Ok(out)
}

/// Decodes `\c` and `\DDD` escapes, with no length limit.
fn decode_escaped(s: &str) -> std::result::Result<Vec<u8>, String> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            let rest = &bytes[i + 1..];
            if rest.len() >= 3 && rest[..3].iter().all(u8::is_ascii_digit) {
                let v: u16 = std::str::from_utf8(&rest[..3]).unwrap().parse().unwrap();
                out.push(u8::try_from(v).map_err(|_| "bad \\DDD escape".to_string())?);
                i += 4;
            } else if let Some(&c) = rest.first() {
                out.push(c);
                i += 2;
            } else {
                return Err("dangling backslash".into());
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok(out)
}

fn parse_rdata(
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

#[cfg(test)]
mod tests {
    use super::*;

    const ZONE: &str = r#"
$ORIGIN example.test.
$TTL 1h
@   IN SOA ns1 hostmaster (
        2024010101 ; serial
        2h 15m 2w 300 )
    IN NS ns1
    IN NS ns2.example.net.
    IN MX 10 mail
ns1     300 IN A 192.0.2.1
www         A 192.0.2.10
            AAAA 2001:db8::10
alias   IN 60 CNAME www
txt     TXT "hello world" "semi;colon" "quote\"d" plain
_sip._tcp SRV 10 5 5060 sip
weird   TYPE65280 \# 3 ABCDEF
"#;

    #[test]
    fn parses_a_typical_zone() {
        let recs = parse(ZONE, "example.test", "test.zone").unwrap();
        assert_eq!(recs.len(), 11);

        let soa = &recs[0];
        assert_eq!(soa.name, "example.test");
        assert_eq!(soa.ttl, 3600);
        let RData::SOA(s) = &soa.rdata else { panic!() };
        assert_eq!(s.mname, "ns1.example.test");
        assert_eq!(
            (s.serial, s.refresh, s.retry, s.expire, s.minimum),
            (2024010101, 7200, 900, 1_209_600, 300)
        );

        assert_eq!(recs[2].rdata, RData::NS("ns2.example.net".into()));
        assert_eq!(recs[4].ttl, 300);
        // Owner and TTL carry over to indented lines.
        assert_eq!(recs[5].name, "www.example.test");
        assert_eq!(recs[6].name, "www.example.test");
        assert_eq!(recs[7].ttl, 60);
        assert_eq!(
            recs[8].rdata,
            RData::TXT(vec![
                b"hello world".to_vec(),
                b"semi;colon".to_vec(),
                b"quote\"d".to_vec(),
                b"plain".to_vec()
            ])
        );
        assert_eq!(recs[9].name, "_sip._tcp.example.test");
        assert!(matches!(recs[9].rdata, RData::SRV { port: 5060, .. }));
    }

    #[test]
    fn generic_syntax_and_errors() {
        let recs = parse("$TTL 60\nx TYPE65280 \\# 3 ABCDEF\n", "t", "f").unwrap();
        assert_eq!(
            recs[0].rdata.to_canonical().unwrap(),
            vec![0xAB, 0xCD, 0xEF]
        );

        let err = parse("$TTL 60\nx A not-an-ip\n", "t", "f.zone").unwrap_err();
        assert!(err.to_string().starts_with("f.zone:2:"), "{err}");
        assert!(parse("x A 192.0.2.1\n", "t", "f").is_err(), "missing TTL");
        assert!(parse("$TTL 60\nx ( A 192.0.2.1\n", "t", "f").is_err());
    }

    #[test]
    fn ttl_units() {
        assert_eq!(parse_ttl("1h30m"), Some(5400));
        assert_eq!(parse_ttl("1W"), Some(604_800));
        assert_eq!(parse_ttl("5"), Some(5));
        assert_eq!(parse_ttl("h"), None);
        assert_eq!(parse_ttl("10x"), None);
    }

    #[test]
    fn rejects_out_of_range_numbers_and_overflowing_ttls() {
        assert_eq!(parse_ttl("99999999999999999999999h"), None);
        assert_eq!(parse_ttl("4294967296s"), None);
        assert!(parse("$TTL 60\nx MX 65537 m\n", "t", "f").is_err());
        assert!(parse("$TTL 60\nx DS 65536 8 2 AB\n", "t", "f").is_err());
        let soa = "$TTL 60\n@ SOA ns h 4294967297 1 1 1 1\n";
        assert!(parse(soa, "t", "f").is_err());
        let salt = "AB".repeat(256);
        let nsec3 = format!("$TTL 60\nx NSEC3 1 0 0 {salt} 2T7B4G4VSA5SMI47K61MV5BV1A22BOJR A\n");
        assert!(parse(&nsec3, "t", "f").is_err());
    }

    #[test]
    fn quoted_utf8_and_long_caa_values() {
        let recs = parse("$TTL 60\nx TXT \"é\"\n", "t", "f").unwrap();
        assert_eq!(recs[0].rdata, RData::TXT(vec!["é".as_bytes().to_vec()]));

        let value = "a".repeat(300);
        let recs = parse(&format!("$TTL 60\nx CAA 0 issue \"{value}\"\n"), "t", "f").unwrap();
        assert_eq!(recs[0].rdata.to_canonical().unwrap().len(), 2 + 5 + 300);
    }

    #[test]
    fn escaped_backslash_before_final_dot_is_absolute() {
        assert_eq!(resolve_name(r"a\\.", "org").unwrap(), r"a\\");
        assert_eq!(resolve_name(r"a\.", "org").unwrap(), r"a\..org");
    }

    #[test]
    fn awkward_records_survive_print_and_reparse() {
        let recs = vec![
            Record::new("a\\;b.t", 60, RData::A("192.0.2.1".parse().unwrap())),
            Record::new("\\$x.t", 60, RData::CNAME("q\\\"x.t".into())),
            Record::new("\\@.t", 60, RData::TXT(vec![])),
            Record {
                class: 3,
                ..Record::new("ch.t", 60, RData::A("192.0.2.2".parse().unwrap()))
            },
        ];
        for rec in recs {
            let name = name::from_labels(&name::to_labels(&rec.name).unwrap());
            let rec = Record { name, ..rec };
            let text = format!("{rec}\n");
            let again = parse(&text, "", "z").unwrap_or_else(|e| panic!("{text}: {e}"));
            assert_eq!(again[0].name, rec.name, "{text}");
            assert_eq!(again[0].class, rec.class, "{text}");
        }
    }

    #[test]
    fn presentation_round_trip() {
        for rec in parse(ZONE, "example.test", "z").unwrap() {
            let text = format!("$TTL 1\n{rec}\n");
            let again = parse(&text, "", "z").unwrap();
            assert_eq!(again[0].rdata, rec.rdata, "{text}");
        }
    }
}
