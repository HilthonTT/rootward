//! TOML configuration file.

mod convert;
#[cfg(test)]
mod tests;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use rootward_resolver::{CacheConfig, ResolverConfig};
use rootward_server::{RateLimitConfig, ServerConfig};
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
}
