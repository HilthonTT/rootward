//! Resolver settings and the root server addresses.

use std::net::IpAddr;
use std::time::Duration;

use crate::cache::CacheConfig;
use crate::encrypted::Upstream;

/// IANA root server addresses (<https://www.iana.org/domains/root/servers>).
pub const ROOT_HINTS: &[&str] = &[
    "198.41.0.4",
    "170.247.170.2",
    "192.33.4.12",
    "199.7.91.13",
    "192.203.230.10",
    "192.5.5.241",
    "192.112.36.4",
    "198.97.190.53",
    "192.36.148.17",
    "192.58.128.30",
    "193.0.14.129",
    "199.7.83.42",
    "202.12.27.33",
    "2001:503:ba3e::2:30",
    "2801:1b8:10::b",
    "2001:500:2::c",
    "2001:500:2d::d",
    "2001:500:a8::e",
    "2001:500:2f::f",
    "2001:500:12::d0d",
    "2001:500:1::53",
    "2001:7fe::53",
    "2001:503:c27::2:30",
    "2001:7fd::1",
    "2001:500:9f::42",
    "2001:dc3::35",
];

#[derive(Clone, Debug)]
pub struct ResolverConfig {
    /// When non-empty, queries are sent (with RD set) to these servers
    /// instead of being resolved iteratively from the root, over plain DNS,
    /// DNS-over-TLS or DNS-over-HTTPS.
    pub forwarders: Vec<Upstream>,
    /// Certificates trusted for encrypted forwarders besides the system's
    /// root certificates (for example a private CA).
    pub forwarder_roots: Vec<rustls_pki_types::CertificateDer<'static>>,
    pub root_hints: Vec<IpAddr>,
    pub dnssec_validation: bool,
    pub query_timeout: Duration,
    /// Whether to contact name servers over IPv6.
    pub ipv6: bool,
    /// Port used for root hints and delegated name servers (53 except in
    /// tests). Forwarders carry their own port.
    pub upstream_port: u16,
    /// Upper bound on upstream queries per client request (protects against
    /// resolution loops and amplification by crafted delegations).
    pub max_queries_per_request: u32,
    /// Answer from validated NSEC records already in the cache instead of
    /// asking upstream (RFC 8198).
    pub aggressive_nsec: bool,
    /// Send each server only the labels it needs to see (RFC 9156).
    pub qname_minimisation: bool,
    pub cache: CacheConfig,
}

impl Default for ResolverConfig {
    fn default() -> Self {
        ResolverConfig {
            forwarders: Vec::new(),
            forwarder_roots: Vec::new(),
            root_hints: ROOT_HINTS
                .iter()
                .map(|s| s.parse().expect("valid IP"))
                .collect(),
            dnssec_validation: true,
            query_timeout: Duration::from_millis(1500),
            ipv6: false,
            upstream_port: 53,
            max_queries_per_request: 150,
            aggressive_nsec: true,
            qname_minimisation: true,
            cache: CacheConfig::default(),
        }
    }
}
