//! Domain name helpers.
//!
//! Throughout the crate, names are kept in *normalized presentation form*:
//! lowercase, without the trailing dot, with special bytes escaped
//! (`\.`, `\\`, `\DDD`). The root name is the empty string.

use std::cmp::Ordering;

use crate::error::{Error, Result};

pub const MAX_LABEL_LEN: usize = 63;
pub const MAX_NAME_LEN: usize = 255;

/// Parses a presentation-format name into its raw label bytes (lowercased),
/// validating label and total length.
pub fn to_labels(name: &str) -> Result<Vec<Vec<u8>>> {
    let mut labels = to_labels_cased(name)?;
    for label in &mut labels {
        label.make_ascii_lowercase();
    }
    Ok(labels)
}

/// Like [`to_labels`], but keeps the case of the name.
pub fn to_labels_cased(name: &str) -> Result<Vec<Vec<u8>>> {
    let mut labels = Vec::new();
    if name.is_empty() || name == "." {
        return Ok(labels);
    }

    let bytes = name.as_bytes();
    let mut cur = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                let rest = &bytes[i + 1..];
                if rest.len() >= 3 && rest[..3].iter().all(u8::is_ascii_digit) {
                    let v = (rest[0] - b'0') as u16 * 100
                        + (rest[1] - b'0') as u16 * 10
                        + (rest[2] - b'0') as u16;
                    if v > 255 {
                        return Err(Error::InvalidName(format!("bad escape in {name:?}")));
                    }
                    cur.push(v as u8);
                    i += 4;
                } else if let Some(&c) = rest.first() {
                    cur.push(c);
                    i += 2;
                } else {
                    return Err(Error::InvalidName(format!(
                        "trailing backslash in {name:?}"
                    )));
                }
            }
            b'.' => {
                if cur.is_empty() {
                    return Err(Error::InvalidName(format!("empty label in {name:?}")));
                }
                labels.push(std::mem::take(&mut cur));
                i += 1;
            }
            c => {
                cur.push(c);
                i += 1;
            }
        }
    }
    if !cur.is_empty() {
        labels.push(cur);
    }

    let mut wire_len = 1;
    for label in &labels {
        if label.len() > MAX_LABEL_LEN {
            return Err(Error::InvalidName(format!(
                "label longer than 63 bytes in {name:?}"
            )));
        }
        wire_len += label.len() + 1;
    }
    if wire_len > MAX_NAME_LEN {
        return Err(Error::InvalidName(format!(
            "name longer than 255 bytes: {name:?}"
        )));
    }
    Ok(labels)
}

/// Builds a normalized presentation-form name from raw labels.
pub fn from_labels<L: AsRef<[u8]>>(labels: &[L]) -> String {
    from_labels_cased(labels).to_ascii_lowercase()
}

/// Like [`from_labels`], but keeps the case of the labels.
pub fn from_labels_cased<L: AsRef<[u8]>>(labels: &[L]) -> String {
    let mut out = String::new();
    for (i, label) in labels.iter().enumerate() {
        if i > 0 {
            out.push('.');
        }
        for &b in label.as_ref() {
            match b {
                // Besides the label separator and the escape character, also
                // escape what the zone-file syntax gives a meaning to, so a
                // printed name always parses back (e.g. when saving AXFR data).
                b'.' | b'\\' | b';' | b'"' | b'(' | b')' | b'$' | b'@' => {
                    out.push('\\');
                    out.push(b as char);
                }
                0x21..=0x7E => out.push(b as char),
                _ => out.push_str(&format!("\\{b:03}")),
            }
        }
    }
    out
}

/// Normalizes user-supplied input (any case, optional trailing dot).
pub fn normalize(name: &str) -> Result<String> {
    Ok(from_labels(&to_labels(name.trim())?))
}

/// Splits a normalized name into its presentation labels, honoring escapes.
pub fn split(name: &str) -> Vec<&str> {
    if name.is_empty() {
        return Vec::new();
    }
    let bytes = name.as_bytes();
    let mut out = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'.' => {
                out.push(&name[start..i]);
                start = i + 1;
                i += 1;
            }
            _ => i += 1,
        }
    }
    out.push(&name[start..]);
    out
}

pub fn label_count(name: &str) -> usize {
    split(name).len()
}

/// True when `child` is `parent` or lies below it (label-wise, so
/// `evilexample.com` is *not* below `example.com`).
pub fn is_subdomain(child: &str, parent: &str) -> bool {
    if parent.is_empty() {
        return true;
    }
    let c = split(child);
    let p = split(parent);
    c.len() >= p.len() && c[c.len() - p.len()..] == p[..]
}

/// The name with its leftmost label removed; `None` for the root.
pub fn parent(name: &str) -> Option<String> {
    if name.is_empty() {
        return None;
    }
    let labels = split(name);
    Some(labels[1..].join("."))
}

/// The name itself followed by each ancestor, ending with the root.
pub fn ancestors(name: &str) -> Vec<String> {
    let labels = split(name);
    (0..=labels.len()).map(|i| labels[i..].join(".")).collect()
}

/// The rightmost `n` labels of a name.
pub fn suffix(name: &str, n: usize) -> String {
    let labels = split(name);
    labels[labels.len().saturating_sub(n)..].join(".")
}

/// Prepends a label to a name.
pub fn join(label: &str, name: &str) -> String {
    if name.is_empty() {
        label.to_string()
    } else {
        format!("{label}.{name}")
    }
}

/// DNAME substitution (RFC 6672 section 2.2): replaces the `owner` suffix of
/// `name` with `target`. `None` if `name` isn't strictly below `owner` or
/// the result would be too long.
pub fn dname_substitute(name: &str, owner: &str, target: &str) -> Option<String> {
    if name == owner || !is_subdomain(name, owner) {
        return None;
    }
    let labels = split(name);
    let prefix = labels[..labels.len() - label_count(owner)].join(".");
    let out = join(&prefix, target);
    to_wire(&out).ok().filter(|w| w.len() <= 255)?;
    Some(out)
}

/// Fully-qualified display form (with trailing dot).
pub fn fqdn(name: &str) -> String {
    format!("{name}.")
}

/// DNSSEC canonical ordering (RFC 4034 section 6.1).
pub fn canonical_cmp(a: &str, b: &str) -> Ordering {
    let la = to_labels(a).unwrap_or_default();
    let lb = to_labels(b).unwrap_or_default();
    la.iter().rev().cmp(lb.iter().rev())
}

/// A name in a form that sorts in canonical DNSSEC order: its lowercase
/// labels, rightmost first.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanonicalKey(Vec<Vec<u8>>);

/// The sort key equivalent to [`canonical_cmp`], for sorting and searching
/// many names without parsing them again for each comparison.
pub fn canonical_key(name: &str) -> CanonicalKey {
    let mut labels = to_labels(name).unwrap_or_default();
    labels.reverse();
    CanonicalKey(labels)
}

/// Uncompressed lowercase wire form of a name.
pub fn to_wire(name: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for label in to_labels(name)? {
        out.push(label.len() as u8);
        out.extend_from_slice(&label);
    }
    out.push(0);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_case_and_trailing_dot() {
        assert_eq!(normalize("WWW.Example.COM.").unwrap(), "www.example.com");
        assert_eq!(normalize(".").unwrap(), "");
        assert_eq!(normalize("").unwrap(), "");
    }

    #[test]
    fn rejects_bad_names() {
        assert!(normalize("a..b").is_err());
        assert!(normalize(&"a".repeat(64)).is_err());
        assert!(normalize(&["abcdefghij"; 26].join(".")).is_err());
    }

    #[test]
    fn escapes_round_trip() {
        let labels = to_labels(r"a\.b.c").unwrap();
        assert_eq!(labels, vec![b"a.b".to_vec(), b"c".to_vec()]);
        assert_eq!(from_labels(&labels), r"a\.b.c");
        assert_eq!(split(r"a\.b.c"), vec![r"a\.b", "c"]);
        assert_eq!(from_labels(&[vec![0u8, b' ']]), r"\000\032");
    }

    #[test]
    fn subdomain_is_label_aware() {
        assert!(is_subdomain("www.example.com", "example.com"));
        assert!(is_subdomain("example.com", "example.com"));
        assert!(is_subdomain("example.com", ""));
        assert!(!is_subdomain("evilexample.com", "example.com"));
        assert!(!is_subdomain("com", "example.com"));
    }

    #[test]
    fn ancestors_and_parent() {
        assert_eq!(ancestors("a.b"), vec!["a.b", "b", ""]);
        assert_eq!(parent("a.b").unwrap(), "b");
        assert_eq!(parent("b").unwrap(), "");
        assert_eq!(parent(""), None);
        assert_eq!(suffix("a.b.c", 2), "b.c");
    }

    #[test]
    fn canonical_order_matches_rfc4034_example() {
        let mut names = vec![
            "z.example",
            "zabc.a.example",
            "a.example",
            "*.z.example",
            "yljkjljk.a.example",
            "example",
            r"\001.z.example",
            "z.a.example",
            r"\200.z.example",
        ];
        names.sort_by(|a, b| canonical_cmp(a, b));
        assert_eq!(
            names,
            vec![
                "example",
                "a.example",
                "yljkjljk.a.example",
                "z.a.example",
                "zabc.a.example",
                "z.example",
                r"\001.z.example",
                "*.z.example",
                r"\200.z.example",
            ]
        );
        assert!(names.is_sorted_by_key(|n| canonical_key(n)));
    }
}
