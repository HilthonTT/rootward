use rootward_proto::Rcode;

use super::*;

const ZONE: &str = r#"
$ORIGIN example.test.
$TTL 300
@       SOA ns1 hostmaster 1 7200 900 1209600 60
        NS  ns1
        NS  ns2.elsewhere.test.
        MX  10 mail
ns1     A   192.0.2.1
mail    A   192.0.2.2
www     A   192.0.2.3
        AAAA 2001:db8::3
alias   CNAME www
outside CNAME www.other.test.
*.wild  TXT "wildcard"
a.b.c   A   192.0.2.4
sub     NS  ns.sub
ns.sub  A   192.0.2.5
"#;

fn zone() -> Zone {
    Zone::new(
        "example.test",
        zonefile::parse(ZONE, "example.test", "t").unwrap(),
    )
    .unwrap()
}

#[test]
fn exact_answers_are_authoritative() {
    let a = zone().lookup("www.example.test", RecordType::A, false);
    assert!(a.authoritative);
    assert_eq!(a.rcode, Rcode::NOERROR);
    assert_eq!(a.answers.len(), 1);
}

#[test]
fn cname_chain_is_followed_within_the_zone() {
    let a = zone().lookup("alias.example.test", RecordType::A, false);
    assert_eq!(a.answers.len(), 2);
    assert_eq!(a.answers[0].rtype(), RecordType::CNAME);
    assert_eq!(a.answers[1].name, "www.example.test");

    let out = zone().lookup("outside.example.test", RecordType::A, false);
    assert_eq!(
        out.answers.len(),
        1,
        "targets outside the zone are left to the resolver"
    );
}

#[test]
fn nxdomain_and_nodata_carry_the_soa() {
    let z = zone();
    let nx = z.lookup("nope.example.test", RecordType::A, false);
    assert_eq!(nx.rcode, Rcode::NXDOMAIN);
    assert_eq!(nx.authorities[0].rtype(), RecordType::SOA);
    assert_eq!(
        nx.authorities[0].ttl, 60,
        "negative TTL is min(TTL, MINIMUM)"
    );

    let nodata = z.lookup("www.example.test", RecordType::MX, false);
    assert_eq!(nodata.rcode, Rcode::NOERROR);
    assert!(nodata.answers.is_empty());

    // b.c.example.test exists only as an empty non-terminal.
    let ent = z.lookup("b.c.example.test", RecordType::A, false);
    assert_eq!(ent.rcode, Rcode::NOERROR);
}

#[test]
fn wildcards_are_synthesized() {
    let a = zone().lookup("anything.wild.example.test", RecordType::TXT, false);
    assert_eq!(a.answers.len(), 1);
    assert_eq!(a.answers[0].name, "anything.wild.example.test");
}

#[test]
fn delegations_produce_referrals_with_glue() {
    let z = zone();
    let r = z.lookup("host.sub.example.test", RecordType::A, false);
    assert!(!r.authoritative);
    assert!(r.answers.is_empty());
    assert_eq!(r.authorities[0].rtype(), RecordType::NS);
    assert_eq!(r.additionals[0].name, "ns.sub.example.test");

    // Glue is never served as an authoritative answer.
    let glue = z.lookup("ns.sub.example.test", RecordType::A, false);
    assert!(!glue.authoritative);
}

#[test]
fn mx_targets_get_additional_addresses() {
    let a = zone().lookup("example.test", RecordType::MX, false);
    assert!(a.additionals.iter().any(|r| r.name == "mail.example.test"));
}

#[test]
fn rejects_inconsistent_zones() {
    let parse = |s: &str| zonefile::parse(s, "x.test", "t").unwrap();
    assert!(
        Zone::new("x.test", parse("$TTL 1\n@ NS ns\n")).is_err(),
        "no SOA"
    );
    assert!(
        Zone::new("x.test", parse("$TTL 1\n@ SOA a b 1 1 1 1 1\n")).is_err(),
        "no NS"
    );
    assert!(
        Zone::new(
            "x.test",
            parse("$TTL 1\n@ SOA a b 1 1 1 1 1\n@ NS ns\nfoo.y.test. A 1.2.3.4\n")
        )
        .is_err(),
        "out of zone"
    );
    assert!(
        Zone::new(
            "x.test",
            parse("$TTL 1\n@ SOA a b 1 1 1 1 1\n@ NS ns\nc CNAME d\nc A 1.2.3.4\n")
        )
        .is_err(),
        "CNAME and other data"
    );
}

#[test]
fn dname_redirects_the_subtree() {
    let z = Zone::new(
        "example.test",
        zonefile::parse(
            "$TTL 300\n@ SOA ns h 1 2 3 4 60\n@ NS ns\nns A 192.0.2.1\nold DNAME new\nwww.new A 192.0.2.7\n",
            "example.test",
            "t",
        )
        .unwrap(),
    )
    .unwrap();
    let ans = z.lookup("www.old.example.test", RecordType::A, false);
    let types: Vec<RecordType> = ans.answers.iter().map(|r| r.rtype()).collect();
    assert_eq!(types, [RecordType::DNAME, RecordType::CNAME, RecordType::A]);
    assert_eq!(
        ans.answers[1].rdata,
        RData::CNAME("www.new.example.test".into())
    );
    // The DNAME owner itself is not redirected.
    let own = z.lookup("old.example.test", RecordType::DNAME, false);
    assert_eq!(own.answers.len(), 1);
}

#[test]
fn zoneset_picks_most_specific_zone() {
    let parent = zone();
    let child = Zone::new(
        "sub.example.test",
        zonefile::parse(
            "$TTL 1\n@ SOA ns x 1 1 1 1 1\n@ NS ns\nns A 192.0.2.9\n",
            "sub.example.test",
            "t",
        )
        .unwrap(),
    )
    .unwrap();
    let set = ZoneSet::new(vec![parent, child]).unwrap();
    assert_eq!(
        set.find("a.sub.example.test", RecordType::A)
            .unwrap()
            .origin(),
        "sub.example.test"
    );
    assert_eq!(
        set.find("sub.example.test", RecordType::DS)
            .unwrap()
            .origin(),
        "example.test"
    );
    assert!(set.find("other.test", RecordType::A).is_none());
}
