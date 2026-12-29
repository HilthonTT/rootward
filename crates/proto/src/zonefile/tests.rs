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
