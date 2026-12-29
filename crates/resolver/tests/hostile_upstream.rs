//! An upstream that serves a genuinely signed root zone, with changes made
//! by each test.

use std::net::SocketAddr;

use rootward_proto::dnssec::crypto::ds_digest;
use rootward_proto::dnssec::sign::{SigningKey, sign_zone};
use rootward_proto::dnssec::{Security, now};
use rootward_proto::message::MAX_MESSAGE_LEN;
use rootward_proto::rdata::Ds;
use rootward_proto::{Edns, Message, RData, Record, RecordType, zonefile};
use rootward_resolver::{Resolver, ResolverConfig};
use tokio::net::{TcpListener, UdpSocket};

const ROOT: &str = "$TTL 300\n@ SOA ns. h. 1 2 3 4 60\n@ NS ns.\nns A 192.0.2.8\nwww A 192.0.2.1\n";

/// The records of owner/type with their signatures.
fn pick(zone: &[Record], owner: &str, t: RecordType) -> Vec<Record> {
    zone.iter()
        .filter(|r| {
            r.name == owner
                && (r.rtype() == t || matches!(&r.rdata, RData::RRSIG(s) if s.type_covered == t))
        })
        .cloned()
        .collect()
}

/// A resolver that forwards to a server for the signed zone `ROOT`. `tamper`
/// may change each answer before it is sent.
async fn resolver(
    tamper: impl Fn(&str, RecordType, &mut Vec<Record>) + Send + Sync + 'static,
) -> Resolver {
    let ksk = SigningKey::generate(true).unwrap();
    let zsk = SigningKey::generate(false).unwrap();
    let records = zonefile::parse(ROOT, ".", "t").unwrap();
    let root = sign_zone("", records, &ksk, &zsk, now() - 3600, now() + 86_400).unwrap();
    let addr = serve(move |query| {
        let q = &query.questions[0];
        let mut resp = Message::response_to(query);
        resp.edns = Some(Edns::new(4096, true));
        resp.answers = match q.qtype {
            RecordType::RRSIG => pick(&root, &q.name, RecordType::A),
            t => pick(&root, &q.name, t),
        };
        resp.answers
            .retain(|r| q.qtype != RecordType::RRSIG || r.rtype() == RecordType::RRSIG);
        tamper(&q.name, q.qtype, &mut resp.answers);
        resp
    })
    .await;
    Resolver::new(ResolverConfig {
        forwarders: vec![addr.into()],
        ..ResolverConfig::default()
    })
    .with_trust_anchors(vec![ksk.ds("")])
}

/// Answers over UDP, with TC set for big answers, and TCP.
async fn serve(answer: impl Fn(&Message) -> Message + Send + Sync + 'static) -> SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = udp.local_addr().unwrap();
    let tcp = TcpListener::bind(addr).await.unwrap();
    let answer = std::sync::Arc::new(answer);
    let over_udp = answer.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        while let Ok((len, peer)) = udp.recv_from(&mut buf).await {
            let resp = over_udp(&Message::from_bytes(&buf[..len]).unwrap());
            let bytes = resp.to_bytes_truncated(4096).unwrap();
            udp.send_to(&bytes, peer).await.unwrap();
        }
    });
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = tcp.accept().await {
            let len = stream.read_u16().await.unwrap();
            let mut buf = vec![0u8; len as usize];
            stream.read_exact(&mut buf).await.unwrap();
            let resp = answer(&Message::from_bytes(&buf).unwrap());
            let bytes = resp.to_bytes(MAX_MESSAGE_LEN).unwrap();
            stream.write_u16(bytes.len() as u16).await.unwrap();
            stream.write_all(&bytes).await.unwrap();
        }
    });
    addr
}

/// Puts `count` signatures that don't verify in front of the genuine one.
fn add_bad_signatures(answers: &mut Vec<Record>, count: usize) {
    let genuine = answers
        .iter()
        .find(|r| r.rtype() == RecordType::RRSIG)
        .cloned()
        .expect("signed answer");
    for i in 0..count {
        let mut bad = genuine.clone();
        if let RData::RRSIG(s) = &mut bad.rdata {
            s.signature[..4].copy_from_slice(&(i as u32).to_be_bytes());
        }
        answers.insert(0, bad);
    }
}

#[tokio::test]
async fn signature_checks_are_bounded() {
    // A few signatures that fail are tolerated...
    let r = resolver(|name, _, answers| {
        if name == "www" {
            add_bad_signatures(answers, 5);
        }
    })
    .await;
    let a = r.resolve("www", RecordType::A).await.unwrap();
    assert_eq!(a.security, Security::Secure);

    // ...but not hundreds, each of which costs a public-key operation.
    let r = resolver(|name, _, answers| {
        if name == "www" {
            add_bad_signatures(answers, 400);
        }
    })
    .await;
    let a = r.resolve("www", RecordType::A).await.unwrap();
    assert_eq!(a.security, Security::Bogus);
}

#[tokio::test]
async fn a_forged_signature_record_is_not_authenticated() {
    // Nothing signs an RRSIG record, so this one can't be told from a real
    // one and the answer must not claim to be secure.
    let r = resolver(|name, qtype, answers| {
        if (name, qtype) == ("www", RecordType::RRSIG) {
            for r in answers {
                if let RData::RRSIG(s) = &mut r.rdata {
                    s.signature = vec![0; 64];
                }
            }
        }
    })
    .await;
    let a = r.resolve("www", RecordType::RRSIG).await.unwrap();
    assert!(!a.answers.is_empty());
    assert_eq!(a.security, Security::Insecure);
}

/// Resolves www. with only the given digest types in the trust anchors. The
/// SHA-256 one is for a key the zone doesn't have.
async fn security_with_anchors(digests: &[u8]) -> Security {
    let key = SigningKey::generate(true).unwrap();
    let zsk = SigningKey::generate(false).unwrap();
    let records = zonefile::parse(ROOT, ".", "t").unwrap();
    let root = sign_zone("", records, &key, &zsk, now() - 3600, now() + 86_400).unwrap();
    let addr = serve(move |query| {
        let q = &query.questions[0];
        let mut resp = Message::response_to(query);
        resp.answers = pick(&root, &q.name, q.qtype);
        resp
    })
    .await;
    let anchors = digests
        .iter()
        .map(|&digest_type| {
            let digest = ds_digest("", &key.dnskey, digest_type).unwrap();
            Ds {
                digest_type,
                digest: match digest_type {
                    2 => vec![0; digest.len()],
                    _ => digest,
                },
                ..key.ds("")
            }
        })
        .collect();
    let r = Resolver::new(ResolverConfig {
        forwarders: vec![addr.into()],
        ..ResolverConfig::default()
    })
    .with_trust_anchors(anchors);
    r.resolve("www", RecordType::A).await.unwrap().security
}

#[tokio::test]
async fn sha1_digests_are_ignored_beside_stronger_ones() {
    assert_eq!(security_with_anchors(&[1]).await, Security::Secure);
    assert_eq!(security_with_anchors(&[1, 2]).await, Security::Bogus);
}
