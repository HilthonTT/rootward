//! Resolution against the real internet. Run with:
//! `cargo test -p kitsunedns-resolver --test live -- --ignored --nocapture`

use kitsunedns_proto::dnssec::Security;
use kitsunedns_proto::{Rcode, RecordType};
use kitsunedns_resolver::{Resolver, ResolverConfig, Upstream};

async fn check(r: &Resolver, name: &str, qtype: RecordType) -> (Rcode, Security, usize) {
    let a = r
        .resolve(name, qtype)
        .await
        .unwrap_or_else(|e| panic!("{name} {qtype}: {e}"));
    println!(
        "{name:<32} {qtype:<6} {:<9} {:<10} {} records",
        a.rcode,
        a.security,
        a.answers.len()
    );
    (a.rcode, a.security, a.answers.len())
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs internet access"]
async fn iterative_resolution_with_dnssec() {
    let r = Resolver::new(ResolverConfig::default());
    assert_eq!(
        check(&r, "example.com", RecordType::A).await.1,
        Security::Secure
    );
    assert_eq!(
        check(&r, "www.isc.org", RecordType::AAAA).await.1,
        Security::Secure
    );
    assert_eq!(
        check(&r, "cloudflare.com", RecordType::A).await.1,
        Security::Secure
    );
    assert_eq!(
        check(&r, "google.com", RecordType::A).await.1,
        Security::Insecure
    );
    assert_eq!(
        check(&r, "www.github.com", RecordType::A).await.1,
        Security::Insecure
    );
    assert_eq!(
        check(&r, "dnssec-failed.org", RecordType::A).await.1,
        Security::Bogus
    );

    let (rcode, sec, _) = check(&r, "does-not-exist.isc.org", RecordType::A).await;
    assert_eq!((rcode, sec), (Rcode::NXDOMAIN, Security::Secure));
    let (rcode, sec, _) = check(&r, "this-name-surely-does-not-exist-123.com", RecordType::A).await;
    assert_eq!((rcode, sec), (Rcode::NXDOMAIN, Security::Secure));
    let (rcode, sec, n) = check(&r, "example.com", RecordType::Unknown(65280)).await;
    assert_eq!((rcode, sec, n), (Rcode::NOERROR, Security::Secure, 0));

    // Second lookup is served from the cache.
    let before = r.cache().len();
    check(&r, "example.com", RecordType::A).await;
    assert_eq!(r.cache().len(), before);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs internet access"]
async fn forwarding_over_tls_and_https() {
    for forwarder in [
        "tls://1.1.1.1#cloudflare-dns.com",
        "https://9.9.9.9/dns-query#dns.quad9.net",
    ] {
        let r = Resolver::new(ResolverConfig {
            forwarders: vec![Upstream::parse(forwarder).unwrap()],
            ..ResolverConfig::default()
        });
        assert_eq!(
            check(&r, "example.com", RecordType::A).await.1,
            Security::Secure,
            "{forwarder}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs internet access"]
async fn forwarding_with_dnssec() {
    let r = Resolver::new(ResolverConfig {
        forwarders: vec![
            "1.1.1.1:53".parse::<std::net::SocketAddr>().unwrap().into(),
            "8.8.8.8:53".parse::<std::net::SocketAddr>().unwrap().into(),
        ],
        ..ResolverConfig::default()
    });
    assert_eq!(
        check(&r, "example.com", RecordType::A).await.1,
        Security::Secure
    );
    assert_eq!(
        check(&r, "google.com", RecordType::A).await.1,
        Security::Insecure
    );
    assert_eq!(
        check(&r, "dnssec-failed.org", RecordType::A).await.1,
        Security::Bogus
    );
    let (rcode, sec, _) = check(&r, "does-not-exist.isc.org", RecordType::A).await;
    assert_eq!((rcode, sec), (Rcode::NXDOMAIN, Security::Secure));
    // Cloudflare ("black lies") answers missing names with a signed NODATA.
    let (rcode, sec, n) = check(&r, "does-not-exist.example.com", RecordType::A).await;
    assert_eq!((rcode, sec, n), (Rcode::NOERROR, Security::Secure, 0));
    let (rcode, sec, _) = check(&r, "this-name-surely-does-not-exist-123.com", RecordType::A).await;
    assert_eq!((rcode, sec), (Rcode::NXDOMAIN, Security::Secure));
    let (_, sec, _) = check(&r, "www.isc.org", RecordType::AAAA).await;
    assert_eq!(sec, Security::Secure);
}
