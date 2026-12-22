//! Regression tests for wire, DNSSEC and denial-of-existence bugs.

use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use rootward_proto::dnssec::sign::{SigningKey, sign_zone};
use rootward_proto::dnssec::{denial, verify};
use rootward_proto::rdata::{Rrsig, encode_rrsig_header};
use rootward_proto::wire::{Reader, Writer};
use rootward_proto::{Message, RData, Record, RecordType, name, zonefile};

/// Signs RRset data (everything after the RRSIG header) by hand, so a test
/// controls the exact bytes a foreign signer would have signed.
fn sign_raw(key: &SigningKey, rtype: RecordType, owner: &str, signer: &str, rdata: &[u8]) -> Rrsig {
    let mut sig = Rrsig {
        type_covered: rtype,
        algorithm: 13,
        labels: name::label_count(owner) as u8,
        original_ttl: 300,
        expiration: 2_000_000_000,
        inception: 1000,
        key_tag: key.key_tag(),
        signer_name: signer.into(),
        signature: vec![],
    };
    let mut w = Writer::uncompressed();
    encode_rrsig_header(&sig, &mut w).unwrap();
    w.write_bytes(&name::to_wire(owner).unwrap()).unwrap();
    w.write_u16(rtype.to_u16()).unwrap();
    w.write_u16(1).unwrap();
    w.write_u32(300).unwrap();
    w.write_u16(rdata.len() as u16).unwrap();
    w.write_bytes(rdata).unwrap();
    let rng = SystemRandom::new();
    let pair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, key.pkcs8(), &rng).unwrap();
    sig.signature = pair.sign(&rng, &w.into_bytes()).unwrap().as_ref().to_vec();
    sig
}

fn decode(rtype: RecordType, rdata: &[u8]) -> RData {
    RData::decode(rtype, &mut Reader::new(rdata), rdata.len()).unwrap()
}

fn signed(origin: &str, zone: &str) -> (Vec<Record>, SigningKey, SigningKey) {
    let (ksk, zsk) = (
        SigningKey::generate(true).unwrap(),
        SigningKey::generate(false).unwrap(),
    );
    let records = zonefile::parse(zone, origin, "t").unwrap();
    let out = sign_zone(origin, records, &ksk, &zsk, 1000, 2_000_000_000).unwrap();
    (out, ksk, zsk)
}

#[test]
fn last_nsec_of_a_zone_denies_nothing_outside_it() {
    let (zone, _, _) = signed(
        "evil.com",
        "$TTL 300\n@ SOA ns h 1 2 3 4 60\n@ NS ns\nns A 192.0.2.1\n",
    );
    assert!(denial::nsec_nxdomain(&zone, "zzz.evil.com"));
    assert!(!denial::nsec_nxdomain(&zone, "www.victim.com"));
    assert!(!denial::nsec_nodata(&zone, "com", RecordType::DNSKEY));
    assert!(!denial::wildcard_answer_proven(&zone, "www.victim.com", 1));
}

#[test]
fn nsec_pointing_outside_its_zone_is_rejected() {
    let key = SigningKey::generate(false).unwrap();
    let rdata = [&name::to_wire("zzz.com").unwrap()[..], &[0, 1, 0x40]].concat();
    let sig = sign_raw(&key, RecordType::NSEC, "a.evil.com", "evil.com", &rdata);
    let rec = Record::new("a.evil.com", 300, decode(RecordType::NSEC, &rdata));
    assert!(verify::verify_rrset(&[rec], &sig, &key.dnskey, 5000).is_err());
}

#[test]
fn nsec_next_name_keeps_its_case() {
    let key = SigningKey::generate(false).unwrap();
    // RFC 6840 section 5.1: signed as sent, not lowercased.
    let rdata = b"\x04Host\x07example\x00\x00\x01\x40";
    let sig = sign_raw(&key, RecordType::NSEC, "a.example", "example", rdata);
    let rec = Record::new("a.example", 300, decode(RecordType::NSEC, rdata));
    assert_eq!(rec.rdata.to_canonical().unwrap(), rdata);
    verify::verify_rrset(std::slice::from_ref(&rec), &sig, &key.dnskey, 5000).unwrap();
    // It survives a zone file, and proofs still ignore case.
    let again = zonefile::parse(&format!("{rec}\n"), "", "t").unwrap();
    assert_eq!(again[0].rdata.to_canonical().unwrap(), rdata);
    let ent = Record::new(
        "a.example",
        300,
        decode(
            RecordType::NSEC,
            b"\x01x\x04Host\x07example\x00\x00\x01\x40",
        ),
    );
    assert!(denial::nsec_nodata(&[ent], "host.example", RecordType::A));
}

#[test]
fn names_in_opaque_types_are_canonicalized() {
    let key = SigningKey::generate(false).unwrap();
    let naptr = |host: &[u8]| {
        [
            b"\x00\x0a\x00\x64\x01S\x07SIP+D2U\x00\x04".as_slice(),
            host,
            b"\x07example\x00",
        ]
        .concat()
    };
    let t = RecordType::from(35);
    // The signer covers the lowercased replacement (RFC 4034 section 6.2).
    let sig = sign_raw(&key, t, "a.example", "example", &naptr(b"host"));
    let rec = Record::new("a.example", 300, decode(t, &naptr(b"Host")));
    verify::verify_rrset(&[rec], &sig, &key.dnskey, 5000).unwrap();
}

#[test]
fn compressed_names_in_opaque_types_are_expanded() {
    // Response with one AFSDB record: 1 <pointer to the question name>.
    let mut data = b"\x00\x01\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00".to_vec();
    data.extend_from_slice(b"\x07example\x00\x00\x12\x00\x01");
    data.extend_from_slice(b"\xc0\x0c\x00\x12\x00\x01\x00\x00\x00\x3c\x00\x04\x00\x01\xc0\x0c");
    let msg = Message::from_bytes(&data).unwrap();
    assert_eq!(
        msg.answers[0].rdata.to_canonical().unwrap(),
        b"\x00\x01\x07example\x00"
    );
}

#[test]
fn dropping_in_domain_glue_sets_tc() {
    let mut msg = Message::default();
    msg.header.response = true;
    let a = |n: &str| Record::new(n, 300, RData::A("192.0.2.1".parse().unwrap()));
    msg.authorities.push(Record::new(
        "sub.example",
        300,
        RData::NS("ns.sub.example".into()),
    ));
    msg.additionals.push(a("ns.sub.example"));
    let limit = msg.to_bytes(512).unwrap().len() - 1;
    let sent = Message::from_bytes(&msg.to_bytes_truncated(limit).unwrap()).unwrap();
    assert!(sent.header.truncated, "RFC 9471 section 3.1");

    // Optional additional data can still go quietly.
    msg.authorities[0].rdata = RData::NS("ns.other".into());
    msg.additionals[0] = a("ns.other");
    let limit = msg.to_bytes(512).unwrap().len() - 1;
    let sent = Message::from_bytes(&msg.to_bytes_truncated(limit).unwrap()).unwrap();
    assert!(!sent.header.truncated);
}

#[test]
fn cds_is_signed_by_the_key_signing_key() {
    let (zone, ksk, _) = signed(
        "example",
        "$TTL 300\n@ SOA ns h 1 2 3 4 60\n@ NS ns\n@ CDS 1 13 2 00\n@ CDNSKEY 257 3 13 AAAA\nns A 192.0.2.1\n",
    );
    for t in [RecordType::CDS, RecordType::CDNSKEY] {
        let sigs = verify::signatures_for(&zone, "example", t);
        assert!(sigs.iter().any(|s| s.key_tag == ksk.key_tag()), "{t}");
    }
}

#[test]
fn soa_timers_use_all_32_bits() {
    let text = "example. 300 IN SOA ns.example. h.example. 1 2 3 4294967295 2147483648\n";
    let recs = zonefile::parse(text, "", "t").unwrap();
    // A saved secondary zone must load again.
    let again = zonefile::parse(&format!("{}\n", recs[0]), "", "t").unwrap();
    assert_eq!(recs, again);
}

#[test]
fn an_empty_wildcard_name_proves_nodata() {
    let (zone, _, _) = signed(
        "example",
        "$TTL 300\n@ SOA ns h 1 2 3 4 60\n@ NS ns\nns A 192.0.2.1\nx.*.w A 192.0.2.2\n",
    );
    // foo.w matches *.w, which exists but has no records.
    assert!(denial::nsec_wildcard_nodata(
        &zone,
        "foo.w.example",
        RecordType::A
    ));
    assert!(!denial::nsec_nxdomain(&zone, "foo.w.example"));
    assert!(!denial::nsec_wildcard_nodata(
        &zone,
        "foo.example",
        RecordType::A
    ));
}
