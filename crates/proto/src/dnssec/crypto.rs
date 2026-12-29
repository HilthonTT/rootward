//! Cryptographic primitives: key tags, DS digests and signature checks.

use ring::digest;
use ring::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};

use crate::name;
use crate::rdata::{Dnskey, Ds};

/// DNSSEC algorithm numbers we can validate (RFC 8624 "MUST"/"RECOMMENDED").
pub fn algorithm_supported(alg: u8) -> bool {
    matches!(alg, 5 | 7 | 8 | 10 | 13 | 14 | 15)
}

/// The DS digest type SHA-1, too weak to rely on when there is another.
pub const DIGEST_SHA1: u8 = 1;

pub fn digest_supported(digest_type: u8) -> bool {
    matches!(digest_type, DIGEST_SHA1 | 2 | 4)
}

/// RFC 4034 appendix B key tag.
pub fn key_tag(key: &Dnskey) -> u16 {
    let mut rdata = Vec::with_capacity(4 + key.public_key.len());
    rdata.extend_from_slice(&key.flags.to_be_bytes());
    rdata.push(key.protocol);
    rdata.push(key.algorithm);
    rdata.extend_from_slice(&key.public_key);

    let mut ac: u32 = 0;
    for (i, &b) in rdata.iter().enumerate() {
        ac += if i & 1 == 1 {
            b as u32
        } else {
            (b as u32) << 8
        };
    }
    ac += (ac >> 16) & 0xFFFF;
    (ac & 0xFFFF) as u16
}

/// Computes the DS digest of `key` owned by `owner`.
pub fn ds_digest(owner: &str, key: &Dnskey, digest_type: u8) -> Option<Vec<u8>> {
    let alg = match digest_type {
        1 => &digest::SHA1_FOR_LEGACY_USE_ONLY,
        2 => &digest::SHA256,
        4 => &digest::SHA384,
        _ => return None,
    };
    let mut ctx = digest::Context::new(alg);
    ctx.update(&name::to_wire(owner).ok()?);
    ctx.update(&key.flags.to_be_bytes());
    ctx.update(&[key.protocol, key.algorithm]);
    ctx.update(&key.public_key);
    Some(ctx.finish().as_ref().to_vec())
}

/// True when `ds` refers to `key`.
pub fn ds_matches(owner: &str, key: &Dnskey, ds: &Ds) -> bool {
    ds.algorithm == key.algorithm
        && ds.key_tag == key_tag(key)
        && ds_digest(owner, key, ds.digest_type).is_some_and(|d| d == ds.digest)
}

/// Verifies `sig` over `msg` with a DNSKEY public key.
pub fn verify(alg: u8, public_key: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), String> {
    let ok = match alg {
        5 | 7 => verify_rsa(
            &signature::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY,
            public_key,
            msg,
            sig,
        ),
        8 => verify_rsa(
            &signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
            public_key,
            msg,
            sig,
        ),
        10 => verify_rsa(
            &signature::RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY,
            public_key,
            msg,
            sig,
        ),
        13 => verify_ecdsa(
            &signature::ECDSA_P256_SHA256_FIXED,
            64,
            public_key,
            msg,
            sig,
        ),
        14 => verify_ecdsa(
            &signature::ECDSA_P384_SHA384_FIXED,
            96,
            public_key,
            msg,
            sig,
        ),
        15 => UnparsedPublicKey::new(&signature::ED25519, public_key)
            .verify(msg, sig)
            .is_ok(),
        other => return Err(format!("unsupported algorithm {other}")),
    };
    if ok {
        Ok(())
    } else {
        Err("signature verification failed".into())
    }
}

fn verify_rsa(
    params: &'static signature::RsaParameters,
    key: &[u8],
    msg: &[u8],
    sig: &[u8],
) -> bool {
    // RFC 3110: exponent length (1 byte, or 0 followed by 2 bytes), exponent, modulus.
    let (e_len, rest) = match key {
        [0, hi, lo, rest @ ..] => (((*hi as usize) << 8) | *lo as usize, rest),
        [len, rest @ ..] => (*len as usize, rest),
        [] => return false,
    };
    if e_len == 0 || rest.len() <= e_len {
        return false;
    }
    let strip = |b: &[u8]| -> Vec<u8> {
        let start = b.iter().position(|&x| x != 0).unwrap_or(b.len());
        b[start..].to_vec()
    };
    let (e, n) = rest.split_at(e_len);
    RsaPublicKeyComponents {
        n: strip(n),
        e: strip(e),
    }
    .verify(params, msg, sig)
    .is_ok()
}

fn verify_ecdsa(
    alg: &'static signature::EcdsaVerificationAlgorithm,
    key_len: usize,
    key: &[u8],
    msg: &[u8],
    sig: &[u8],
) -> bool {
    if key.len() != key_len {
        return false;
    }
    let mut point = Vec::with_capacity(key_len + 1);
    point.push(0x04);
    point.extend_from_slice(key);
    UnparsedPublicKey::new(alg, point).verify(msg, sig).is_ok()
}
