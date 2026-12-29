//! Presentation format, as in zone files.

use std::fmt;

use data_encoding::{BASE32HEX_NOPAD, BASE64, HEXUPPER};

use super::RData;
use crate::name::fqdn;
use crate::time::format_timestamp;
use crate::types::RecordType;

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
