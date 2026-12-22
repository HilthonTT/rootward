//! Forged denials built from genuinely signed NSEC records must be bogus.

use rootward_proto::dnssec::sign::{SigningKey, sign_zone};
use rootward_proto::dnssec::{Security, now};
use rootward_proto::{Edns, Message, RData, Rcode, Record, RecordType, zonefile};
use rootward_resolver::{Resolver, ResolverConfig};

fn pick(zone: &[Record], owner: &str, t: RecordType) -> Vec<Record> {
    zone.iter()
        .filter(|r| {
            r.name == owner
                && (r.rtype() == t || matches!(&r.rdata, RData::RRSIG(s) if s.type_covered == t))
        })
        .cloned()
        .collect()
}

/// A resolver whose only upstream serves a signed root and "evil." zone,
/// but lies about victim. and host.wild.
async fn resolver() -> Resolver {
    let key = |ksk| SigningKey::generate(ksk).unwrap();
    let (rk, rz, ek, ez) = (key(true), key(false), key(true), key(false));
    let (from, to) = (now() - 3600, now() + 86_400);
    let evil = zonefile::parse(
        "$TTL 300\n@ SOA ns h 1 2 3 4 60\n@ NS ns\nns A 192.0.2.9\n",
        "evil",
        "t",
    )
    .unwrap();
    let evil = sign_zone("evil", evil, &ek, &ez, from, to).unwrap();
    let mut root = zonefile::parse(
        "$TTL 300\n@ SOA ns. h. 1 2 3 4 60\n@ NS ns.\nns A 192.0.2.8\nevil NS ns.evil.\nvictim A 192.0.2.1\n*.wild TXT x\nhost.wild A 192.0.2.2\n",
        ".",
        "t",
    )
    .unwrap();
    root.push(Record::new("evil", 300, RData::DS(ek.ds("evil"))));
    let root = sign_zone("", root, &rk, &rz, from, to).unwrap();

    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
            let query = Message::from_bytes(&buf[..len]).unwrap();
            let q = query.questions[0].clone();
            let mut resp = Message::response_to(&query);
            resp.header.recursion_available = true;
            resp.edns = Some(Edns::new(4096, true));
            match (q.name.as_str(), q.qtype) {
                // Another zone's last NSEC "proves" that victim. is missing.
                ("victim", _) => {
                    resp.set_rcode(Rcode::NXDOMAIN);
                    resp.authorities = pick(&root, "", RecordType::SOA);
                    resp.authorities
                        .extend(pick(&evil, "ns.evil", RecordType::NSEC));
                }
                // The wildcard's NSEC, passed off as an expansion at a name
                // that exists, "proves" that it has no A record.
                ("host.wild", _) => {
                    resp.authorities = pick(&root, "", RecordType::SOA);
                    let nsec = pick(&root, "*.wild", RecordType::NSEC);
                    resp.authorities.extend(nsec.into_iter().map(|r| Record {
                        name: "host.wild".into(),
                        ..r
                    }));
                }
                (n, RecordType::DNSKEY) if n == "evil" => {
                    resp.answers = pick(&evil, n, RecordType::DNSKEY)
                }
                (n, t) => resp.answers = pick(&root, n, t),
            }
            let _ = socket.send_to(&resp.to_bytes(4096).unwrap(), peer).await;
        }
    });
    Resolver::new(ResolverConfig {
        forwarders: vec![addr.into()],
        ..ResolverConfig::default()
    })
    .with_trust_anchors(vec![rk.ds("")])
}

#[tokio::test]
async fn nsec_of_an_unrelated_zone_cannot_deny_a_name() {
    let r = resolver().await;
    let ok = r.resolve("ns", RecordType::A).await.unwrap();
    assert_eq!(ok.security, Security::Secure, "the test zone validates");
    let ans = r.resolve("victim", RecordType::A).await.unwrap();
    assert_eq!(ans.security, Security::Bogus);
}

#[tokio::test]
async fn wildcard_expanded_nsec_cannot_deny_a_type() {
    let ans = resolver()
        .await
        .resolve("host.wild", RecordType::A)
        .await
        .unwrap();
    assert_eq!(ans.security, Security::Bogus);
}
