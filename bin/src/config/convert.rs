//! From the configuration file to the settings of the library crates.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use rootward_proto::dnssec::sign::Denial;
use rootward_resolver::{CacheConfig, ROOT_HINTS, ResolverConfig, Upstream};
use rootward_server::{Acl, RateLimitConfig, ServerConfig, SigningConfig, ZoneConfig, ZoneSource};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;

use super::{Config, DnssecSection};

impl Config {
    /// The zones to serve, with paths resolved and addresses parsed.
    pub fn zone_configs(&self) -> Result<Vec<ZoneConfig>, String> {
        self.zones
            .iter()
            .map(|z| {
                let what = format!("zone {}", z.origin);
                let file = z.file.as_deref().map(|f| self.resolve_path(f));
                let source = if z.primaries.is_empty() {
                    ZoneSource::Primary {
                        file: file.ok_or_else(|| {
                            format!("{what}: needs a file (or primaries for a secondary zone)")
                        })?,
                        signing: z
                            .dnssec
                            .as_ref()
                            .map(|d| self.signing_config(d))
                            .transpose()
                            .map_err(|e| format!("{what}: dnssec: {e}"))?,
                    }
                } else if z.dnssec.is_some() {
                    return Err(format!(
                        "{what}: a secondary zone is signed by its primary, not here"
                    ));
                } else {
                    ZoneSource::Secondary {
                        primaries: parse_addrs(&z.primaries)
                            .map_err(|e| format!("{what}: primaries: {e}"))?,
                        file,
                    }
                };
                Ok(ZoneConfig {
                    origin: rootward_proto::name::normalize(&z.origin)
                        .map_err(|e| format!("{what}: {e}"))?,
                    source,
                    allow_transfer: Acl::parse(&z.allow_transfer)
                        .map_err(|e| format!("{what}: allow_transfer: {e}"))?,
                    notify: parse_addrs(&z.notify).map_err(|e| format!("{what}: notify: {e}"))?,
                })
            })
            .collect()
    }

    fn signing_config(&self, d: &DnssecSection) -> Result<SigningConfig, String> {
        if d.validity_days < 2 {
            return Err("validity_days must be at least 2".into());
        }
        let denial = if d.nsec3 {
            Denial::Nsec3 {
                iterations: d.nsec3_iterations,
                salt: data_encoding::HEXLOWER_PERMISSIVE
                    .decode(d.nsec3_salt.as_bytes())
                    .map_err(|e| format!("nsec3_salt: {e}"))?,
                opt_out: d.opt_out,
            }
        } else {
            Denial::Nsec
        };
        Ok(SigningConfig {
            keys: self.resolve_path(&d.keys),
            denial,
            validity: Duration::from_secs(d.validity_days as u64 * 86_400),
        })
    }

    /// Forwarders with their protocol; a bare IP means plain DNS on port 53.
    pub fn forwarders(&self) -> Result<Vec<Upstream>, String> {
        self.recursion
            .forwarders
            .iter()
            .map(|f| Upstream::parse(f).map_err(|e| format!("forwarders: {e}")))
            .collect()
    }

    /// The extra CA certificates for encrypted forwarders.
    fn forwarder_roots(&self) -> Result<Vec<CertificateDer<'static>>, String> {
        let Some(file) = &self.recursion.forwarder_ca_file else {
            return Ok(Vec::new());
        };
        let path = self.resolve_path(file);
        let certs = CertificateDer::pem_file_iter(&path)
            .and_then(|certs| certs.collect::<Result<Vec<_>, _>>())
            .map_err(|e| format!("forwarder_ca_file {}: {e}", path.display()))?;
        if certs.is_empty() {
            return Err(format!(
                "forwarder_ca_file {}: no certificates",
                path.display()
            ));
        }
        Ok(certs)
    }

    pub fn server_config(&self) -> ServerConfig {
        ServerConfig {
            listen: self.server.listen.clone(),
            max_concurrent_queries: self.server.max_concurrent_queries,
            max_tcp_connections: self.server.max_tcp_connections,
            max_connections_per_client: self.server.max_connections_per_client,
            tcp_idle_timeout: Duration::from_secs(self.server.tcp_idle_timeout_secs),
            dot_listen: self.server.dot_listen.clone(),
            doh_listen: self.server.doh_listen.clone(),
            doh_path: self.server.doh_path.clone(),
            doq_listen: self.server.doq_listen.clone(),
            metrics_listen: self.server.metrics_listen,
            ..ServerConfig::default()
        }
    }

    /// Certificate and key paths, when both are configured.
    pub fn tls_files(&self) -> Option<(PathBuf, PathBuf)> {
        Some((
            self.resolve_path(self.tls.cert_file.as_deref()?),
            self.resolve_path(self.tls.key_file.as_deref()?),
        ))
    }

    pub fn rate_limit_config(&self) -> RateLimitConfig {
        RateLimitConfig {
            responses_per_second: self.rate_limit.responses_per_second,
            slip: self.rate_limit.slip,
            queries_per_second: self.rate_limit.queries_per_second,
            ipv4_prefix_len: self.rate_limit.ipv4_prefix_len,
            ipv6_prefix_len: self.rate_limit.ipv6_prefix_len,
            ..RateLimitConfig::default()
        }
    }

    pub fn resolver_config(&self) -> Result<ResolverConfig, String> {
        Ok(ResolverConfig {
            forwarders: self.forwarders()?,
            forwarder_roots: self.forwarder_roots()?,
            root_hints: ROOT_HINTS
                .iter()
                .map(|s| s.parse().expect("valid IP"))
                .collect(),
            dnssec_validation: self.recursion.dnssec_validation,
            query_timeout: Duration::from_millis(self.recursion.query_timeout_ms),
            ipv6: self.recursion.ipv6,
            upstream_port: 53,
            max_queries_per_request: self.recursion.max_queries_per_request,
            aggressive_nsec: self.recursion.aggressive_nsec,
            qname_minimisation: self.recursion.qname_minimisation,
            cache: CacheConfig {
                max_entries: self.cache.max_entries,
                max_ttl: self.cache.max_ttl_secs,
                min_ttl: self.cache.min_ttl_secs,
                max_negative_ttl: self.cache.max_negative_ttl_secs,
                stale_ttl: self.cache.serve_stale_secs,
                prefetch: self.cache.prefetch,
                ..CacheConfig::default()
            },
        })
    }
}

/// Parses `ip`, `ip:port` or `[v6]:port`; a bare IP means port 53.
fn parse_addrs(list: &[String]) -> Result<Vec<SocketAddr>, String> {
    list.iter()
        .map(|a| {
            a.parse::<SocketAddr>()
                .or_else(|_| {
                    a.parse::<std::net::IpAddr>()
                        .map(|ip| SocketAddr::new(ip, 53))
                })
                .map_err(|_| format!("invalid address {a:?}"))
        })
        .collect()
}
