//! Master-file (zone file) parser, RFC 1035 section 5.
//!
//! Supports `$ORIGIN`, `$TTL`, comments, parenthesized multi-line records,
//! quoted strings, relative names, `@`, omitted owners/TTLs/classes, TTL units
//! (`1h30m`), and the RFC 3597 generic syntax (`\# <len> <hex>`) for any type.

mod lexer;
mod rdata;
#[cfg(test)]
mod tests;

use std::str::FromStr;

use crate::error::{Error, Result};
use crate::name;
use crate::rdata::RData;
use crate::record::Record;
use crate::types::{CLASS_IN, RecordType};
use lexer::{Token, tokenize};
use rdata::parse_rdata;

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
