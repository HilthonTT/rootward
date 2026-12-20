//! DNSSEC verification against real, captured root zone data.

use kitsunedns_proto::dnssec::{anchors, crypto, verify};
use kitsunedns_proto::rdata::{Dnskey, RData, Rrsig};
use kitsunedns_proto::time::parse_timestamp;
use kitsunedns_proto::{Record, RecordType, zonefile};

fn load(path: &str) -> Vec<Record> {
    let text = std::fs::read_to_string(path).unwrap();
    zonefile::parse(&text, "", path).unwrap()
}

fn split(records: &[Record], rtype: RecordType) -> (Vec<Record>, Vec<Rrsig>) {
    let rrset = records
        .iter()
        .filter(|r| r.rtype() == rtype)
        .cloned()
        .collect();
    let sigs = records
        .iter()
        .filter_map(|r| match &r.rdata {
            RData::RRSIG(s) if s.type_covered == rtype => Some(s.clone()),
            _ => None,
        })
        .collect();
    (rrset, sigs)
}

fn keys(records: &[Record]) -> Vec<Dnskey> {
    records
        .iter()
        .filter_map(|r| match &r.rdata {
            RData::DNSKEY(k) => Some(k.clone()),
            _ => None,
        })
        .collect()
}

fn during_validity() -> u32 {
    parse_timestamp("20261220000000").unwrap()
}

#[test]
fn root_ksks_match_builtin_trust_anchors() {
    let records = load("tests/fixtures/root-dnskey.zone");
    let keys = keys(&records);
    for anchor in anchors::root_anchors() {
        assert!(
            keys.iter().any(|k| crypto::ds_matches("", k, &anchor)),
            "no key matches anchor {}",
            anchor.key_tag
        );
    }
}

#[test]
fn root_dnskey_rrset_signature_verifies() {
    let records = load("tests/fixtures/root-dnskey.zone");
    let (rrset, sigs) = split(&records, RecordType::DNSKEY);
    let keys = keys(&records);
    let sig = &sigs[0];
    let key = keys
        .iter()
        .find(|k| crypto::key_tag(k) == sig.key_tag)
        .unwrap();
    verify::verify_rrset(&rrset, sig, key, during_validity()).unwrap();
}

#[test]
fn tampered_or_expired_data_fails() {
    let records = load("tests/fixtures/root-dnskey.zone");
    let (mut rrset, sigs) = split(&records, RecordType::DNSKEY);
    let keys = keys(&records);
    let sig = &sigs[0];
    let key = keys
        .iter()
        .find(|k| crypto::key_tag(k) == sig.key_tag)
        .unwrap();

    let expired = parse_timestamp("20270101000000").unwrap();
    assert!(verify::verify_rrset(&rrset, sig, key, expired).is_err());

    rrset.pop();
    assert!(verify::verify_rrset(&rrset, sig, key, during_validity()).is_err());
}

#[test]
fn com_ds_is_signed_by_root_zsk() {
    let root = load("tests/fixtures/root-dnskey.zone");
    let com = load("tests/fixtures/com-ds.zone");
    let (rrset, sigs) = split(&com, RecordType::DS);
    let keys = keys(&root);
    let sig = &sigs[0];
    let zsk = keys
        .iter()
        .find(|k| crypto::key_tag(k) == sig.key_tag)
        .unwrap();
    verify::verify_rrset(&rrset, sig, zsk, during_validity()).unwrap();
}

#[test]
fn ed25519_and_ecdsa_round_trip() {
    use ring::rand::SystemRandom;
    use ring::signature::{self, EcdsaKeyPair, Ed25519KeyPair, KeyPair};

    let rng = SystemRandom::new();
    let rrset = vec![Record::new(
        "www.example",
        300,
        RData::A("192.0.2.1".parse().unwrap()),
    )];

    // Ed25519 (algorithm 15)
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let key = Dnskey {
        flags: 256,
        protocol: 3,
        algorithm: 15,
        public_key: pair.public_key().as_ref().to_vec(),
    };
    let mut sig = Rrsig {
        type_covered: RecordType::A,
        algorithm: 15,
        labels: 2,
        original_ttl: 300,
        expiration: 2_000_000_000,
        inception: 1_000_000_000,
        key_tag: crypto::key_tag(&key),
        signer_name: "example".into(),
        signature: Vec::new(),
    };
    sig.signature = pair
        .sign(&verify::signed_data(&rrset, &sig).unwrap())
        .as_ref()
        .to_vec();
    verify::verify_rrset(&rrset, &sig, &key, 1_500_000_000).unwrap();

    // ECDSA P-256 (algorithm 13)
    let pkcs8 =
        EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let pair = EcdsaKeyPair::from_pkcs8(
        &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        pkcs8.as_ref(),
        &rng,
    )
    .unwrap();
    let key = Dnskey {
        flags: 256,
        protocol: 3,
        algorithm: 13,
        public_key: pair.public_key().as_ref()[1..].to_vec(),
    };
    sig.algorithm = 13;
    sig.key_tag = crypto::key_tag(&key);
    sig.signature = pair
        .sign(&rng, &verify::signed_data(&rrset, &sig).unwrap())
        .unwrap()
        .as_ref()
        .to_vec();
    verify::verify_rrset(&rrset, &sig, &key, 1_500_000_000).unwrap();

    // A wildcard-expanded answer verifies against the wildcard owner.
    let expanded = vec![Record::new(
        "foo.www.example",
        300,
        RData::A("192.0.2.1".parse().unwrap()),
    )];
    let wildcard = vec![Record::new(
        "*.www.example",
        300,
        RData::A("192.0.2.1".parse().unwrap()),
    )];
    sig.labels = 2;
    sig.signature = pair
        .sign(&rng, &verify::signed_data(&wildcard, &sig).unwrap())
        .unwrap()
        .as_ref()
        .to_vec();
    verify::verify_rrset(&expanded, &sig, &key, 1_500_000_000).unwrap();
}
