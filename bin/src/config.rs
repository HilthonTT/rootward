//! TOML configuration file.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rootward_proto::dnssec::sign::Denial;
use rootward_resolver::{CacheConfig, ROOT_HINTS, ResolverConfig, Upstream};
use rootward_server::{Acl, RateLimitConfig, ServerConfig, SigningConfig, ZoneConfig, ZoneSource};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub server: ServerSection,
    pub recursion: RecursionSection,
    pub cache: CacheSection,
    pub rate_limit: RateLimitSection,
    pub tls: TlsSection,
    pub zones: Vec<ZoneSection>,
    /// Directory the config was loaded from; relative zone paths resolve
    /// against it.
    #[serde(skip)]
    pub base_dir: PathBuf,
}

#[derive(Debug, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerSection {
    pub listen: Vec<SocketAddr>,
    pub max_udp_payload: u16,
    pub max_concurrent_queries: usize,
    pub max_tcp_connections: usize,
    /// Of those, how many one client address may hold.
    pub max_connections_per_client: usize,
    pub tcp_idle_timeout_secs: u64,
    /// DNS-over-TLS addresses (needs the `[tls]` section).
    pub dot_listen: Vec<SocketAddr>,
    /// DNS-over-HTTPS addresses (needs the `[tls]` section).
    pub doh_listen: Vec<SocketAddr>,
    pub doh_path: String,
    /// DNS-over-QUIC addresses (needs the `[tls]` section).
    pub doq_listen: Vec<SocketAddr>,
    /// Prometheus `/metrics` and `/health` over plain HTTP.
    pub metrics_listen: Option<SocketAddr>,
}

/// Certificate for DoT, DoH and DoQ (PEM files; reloaded on SIGHUP).
#[derive(Debug, Default, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TlsSection {
    pub cert_file: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RecursionSection {
    pub enabled: bool,
    /// Clients allowed to use recursion (CIDR notation).
    pub allow: Vec<String>,
    /// Forward to these resolvers instead of resolving from the root:
    /// `ip[:port]`, `tls://ip[:port][#name]` or `https://ip[:port][/path][#name]`.
    pub forwarders: Vec<String>,
    /// Extra CA certificates (PEM) trusted for DoT/DoH forwarders.
    pub forwarder_ca_file: Option<PathBuf>,
    pub dnssec_validation: bool,
    pub query_timeout_ms: u64,
    pub ipv6: bool,
    pub max_queries_per_request: u32,
    /// Answer from cached, validated NSEC records (RFC 8198).
    pub aggressive_nsec: bool,
    /// Send each name server only the labels it needs (RFC 9156).
    pub qname_minimisation: bool,
}

#[derive(Debug, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CacheSection {
    pub max_entries: usize,
    pub max_ttl_secs: u32,
    pub min_ttl_secs: u32,
    pub max_negative_ttl_secs: u32,
    /// Serve expired answers for this long when upstream fails (RFC 8767).
    pub serve_stale_secs: u32,
    /// Refresh popular answers before they expire.
    pub prefetch: bool,
}

/// Response rate limiting and per-client query quotas.
#[derive(Debug, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RateLimitSection {
    pub responses_per_second: u32,
    pub slip: u32,
    pub queries_per_second: u32,
    pub ipv4_prefix_len: u8,
    pub ipv6_prefix_len: u8,
}

impl Default for RateLimitSection {
    fn default() -> Self {
        let d = RateLimitConfig::default();
        RateLimitSection {
            responses_per_second: d.responses_per_second,
            slip: d.slip,
            queries_per_second: d.queries_per_second,
            ipv4_prefix_len: d.ipv4_prefix_len,
            ipv6_prefix_len: d.ipv6_prefix_len,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZoneSection {
    pub origin: String,
    /// Zone file. For a secondary zone, optional: where the transferred
    /// copy is saved.
    pub file: Option<PathBuf>,
    /// Makes this a secondary zone transferred from these servers.
    #[serde(default)]
    pub primaries: Vec<String>,
    /// Clients allowed to transfer the zone (CIDR notation).
    #[serde(default)]
    pub allow_transfer: Vec<String>,
    /// Servers to NOTIFY when the zone changes.
    #[serde(default)]
    pub notify: Vec<String>,
    /// Sign the zone online with DNSSEC and keep its signatures fresh.
    pub dnssec: Option<DnssecSection>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnssecSection {
    /// Key directory (created, with new keys, if missing).
    pub keys: PathBuf,
    #[serde(default = "default_validity_days")]
    pub validity_days: u32,
    #[serde(default)]
    pub nsec3: bool,
    #[serde(default)]
    pub nsec3_iterations: u16,
    /// Hex; RFC 9276 recommends no salt.
    #[serde(default)]
    pub nsec3_salt: String,
    #[serde(default)]
    pub opt_out: bool,
}

fn default_validity_days() -> u32 {
    14
}

impl Default for Config {
    fn default() -> Self {
        Config {
            server: ServerSection::default(),
            recursion: RecursionSection::default(),
            cache: CacheSection::default(),
            rate_limit: RateLimitSection::default(),
            tls: TlsSection::default(),
            zones: Vec::new(),
            base_dir: PathBuf::from("."),
        }
    }
}

impl Default for ServerSection {
    fn default() -> Self {
        let defaults = ServerConfig::default();
        ServerSection {
            listen: defaults.listen,
            max_udp_payload: 1232,
            max_concurrent_queries: defaults.max_concurrent_queries,
            max_tcp_connections: defaults.max_tcp_connections,
            max_connections_per_client: defaults.max_connections_per_client,
            tcp_idle_timeout_secs: defaults.tcp_idle_timeout.as_secs(),
            dot_listen: defaults.dot_listen,
            doh_listen: defaults.doh_listen,
            doh_path: defaults.doh_path,
            doq_listen: defaults.doq_listen,
            metrics_listen: defaults.metrics_listen,
        }
    }
}

impl Default for RecursionSection {
    fn default() -> Self {
        let defaults = ResolverConfig::default();
        RecursionSection {
            enabled: true,
            allow: ["127.0.0.0/8", "::1/128"].map(String::from).to_vec(),
            forwarders: Vec::new(),
            forwarder_ca_file: None,
            dnssec_validation: defaults.dnssec_validation,
            query_timeout_ms: defaults.query_timeout.as_millis() as u64,
            ipv6: defaults.ipv6,
            max_queries_per_request: defaults.max_queries_per_request,
            aggressive_nsec: defaults.aggressive_nsec,
            qname_minimisation: defaults.qname_minimisation,
        }
    }
}

impl Default for CacheSection {
    fn default() -> Self {
        let defaults = CacheConfig::default();
        CacheSection {
            max_entries: defaults.max_entries,
            max_ttl_secs: defaults.max_ttl,
            min_ttl_secs: defaults.min_ttl,
            max_negative_ttl_secs: defaults.max_negative_ttl,
            serve_stale_secs: defaults.stale_ttl,
            prefetch: defaults.prefetch,
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Config, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let mut config: Config =
            toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        config.base_dir = path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), String> {
        if self.server.listen.is_empty() {
            return Err("server.listen must contain at least one address".into());
        }
        if self.server.max_udp_payload < 512 {
            return Err("server.max_udp_payload must be at least 512".into());
        }
        if self.server.max_concurrent_queries == 0
            || self.server.max_tcp_connections == 0
            || self.server.max_connections_per_client == 0
        {
            return Err("server limits must be greater than zero".into());
        }
        if self.rate_limit.ipv4_prefix_len > 32 || self.rate_limit.ipv6_prefix_len > 128 {
            return Err(
                "rate_limit prefix lengths must be at most 32 (IPv4) and 128 (IPv6)".into(),
            );
        }
        if self.server.tcp_idle_timeout_secs == 0 {
            // Zero would close TCP/DoT connections before a query arrives,
            // and means "no idle timeout" to QUIC.
            return Err("server.tcp_idle_timeout_secs must be greater than zero".into());
        }
        if self.recursion.query_timeout_ms == 0 || self.recursion.max_queries_per_request == 0 {
            return Err(
                "recursion.query_timeout_ms and max_queries_per_request must be greater than zero"
                    .into(),
            );
        }
        if self.cache.max_entries == 0 {
            return Err("cache.max_entries must be greater than zero".into());
        }
        if !self.recursion.enabled && self.zones.is_empty() {
            return Err(
                "nothing to serve: recursion is disabled and no zones are configured".into(),
            );
        }
        self.forwarders()?;
        self.zone_configs()?;
        if !self.server.doh_path.starts_with('/') {
            return Err("server.doh_path must start with /".into());
        }
        if self.server_config().needs_tls() && self.tls_files().is_none() {
            return Err(
                "dot_listen/doh_listen/doq_listen need [tls] cert_file and key_file".into(),
            );
        }
        Ok(())
    }

    fn resolve_path(&self, path: &Path) -> PathBuf {
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            self.base_dir.join(path)
        }
    }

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

    /// Sections that differ from `old` in ways only a restart applies. A
    /// reload applies zones, `recursion.allow` and `[rate_limit]`, and
    /// re-reads the TLS files it already had.
    pub fn needs_restart(&self, old: &Config) -> Vec<&'static str> {
        let recursion = RecursionSection {
            allow: old.recursion.allow.clone(),
            ..self.recursion.clone()
        };
        [
            ("server", self.server != old.server),
            ("tls", self.tls != old.tls),
            ("recursion", recursion != old.recursion),
            ("cache", self.cache != old.cache),
        ]
        .into_iter()
        .filter_map(|(name, changed)| changed.then_some(name))
        .collect()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_config_parses() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../config/rootward.toml");
        let config = Config::load(&path).unwrap();
        assert!(config.recursion.enabled);
        assert!(!config.zones.is_empty());
        let zones = config.zone_configs().unwrap();
        let ZoneSource::Primary { file, .. } = &zones[0].source else {
            panic!("example zone is a primary zone");
        };
        assert!(file.exists());
    }

    #[test]
    fn reloads_tell_what_needs_a_restart() {
        let old: Config = toml::from_str("").unwrap();
        let acl: Config =
            toml::from_str("[recursion]\nallow = [\"10.0.0.0/8\"]\n[rate_limit]\nslip = 1\n")
                .unwrap();
        assert!(acl.needs_restart(&old).is_empty(), "applied by a reload");
        let moved: Config =
            toml::from_str("[server]\nlisten = [\"127.0.0.1:5300\"]\n[cache]\nmax_entries = 5\n")
                .unwrap();
        assert_eq!(moved.needs_restart(&old), ["server", "cache"]);
    }

    #[test]
    fn rejects_unknown_keys_and_bad_values() {
        assert!(toml::from_str::<Config>("[server]\nlisen = []\n").is_err());
        let mut c: Config =
            toml::from_str("[recursion]\nforwarders = [\"1.1.1.1\", \"[::1]:5353\"]\n").unwrap();
        assert_eq!(c.forwarders().unwrap()[0].addr.port(), 53);
        c.recursion.forwarders = vec!["tls://9.9.9.9#dns.quad9.net".into()];
        assert_eq!(c.forwarders().unwrap()[0].addr.port(), 853);
        c.recursion.forwarders.push("nope".into());
        assert!(c.forwarders().is_err());
        let c: Config = toml::from_str("[recursion]\nenabled = false\n").unwrap();
        assert!(c.validate().is_err());

        let c: Config = toml::from_str("[[zones]]\norigin = \"a.test\"\n").unwrap();
        assert!(c.zone_configs().is_err(), "a primary zone needs a file");
        let c: Config = toml::from_str(
            "[[zones]]\norigin = \"a.test\"\nprimaries = [\"192.0.2.1\"]\nnotify = [\"[2001:db8::1]:5300\"]\n",
        )
        .unwrap();
        let z = &c.zone_configs().unwrap()[0];
        assert!(
            matches!(&z.source, ZoneSource::Secondary { primaries, file: None } if primaries[0].port() == 53)
        );
        assert_eq!(z.notify[0].port(), 5300);

        let c: Config = toml::from_str(
            "[[zones]]\norigin = \"a.test\"\nfile = \"a.zone\"\ndnssec = { keys = \"keys\", nsec3 = true, opt_out = true }\n",
        )
        .unwrap();
        let z = &c.zone_configs().unwrap()[0];
        let ZoneSource::Primary {
            signing: Some(s), ..
        } = &z.source
        else {
            panic!("signed primary expected");
        };
        assert!(matches!(
            s.denial,
            Denial::Nsec3 {
                opt_out: true,
                iterations: 0,
                ..
            }
        ));
        assert_eq!(s.validity, Duration::from_secs(14 * 86_400));

        let c: Config = toml::from_str("[server]\ndot_listen = [\"127.0.0.1:853\"]\n").unwrap();
        assert!(
            c.validate().is_err(),
            "encrypted transports need a certificate"
        );
    }
}
