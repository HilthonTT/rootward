//! Listener settings and limits.

use std::net::SocketAddr;
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub listen: Vec<SocketAddr>,
    /// In-flight UDP queries; excess datagrams are dropped.
    pub max_concurrent_queries: usize,
    /// Open TCP, DoT, DoH and DoQ connections; excess connections are
    /// closed immediately.
    pub max_tcp_connections: usize,
    /// Of those, how many one client address may hold.
    pub max_connections_per_client: usize,
    /// How long an idle TCP connection is kept open (RFC 7766).
    pub tcp_idle_timeout: Duration,
    /// DNS-over-TLS listeners (RFC 7858; port 853 by convention).
    pub dot_listen: Vec<SocketAddr>,
    /// DNS-over-HTTPS listeners (RFC 8484; port 443 by convention).
    pub doh_listen: Vec<SocketAddr>,
    /// URL path for DoH requests.
    pub doh_path: String,
    /// DNS-over-QUIC listeners (RFC 9250; UDP port 853 by convention).
    pub doq_listen: Vec<SocketAddr>,
    /// Time allowed for a TLS handshake.
    pub tls_handshake_timeout: Duration,
    /// Plain-HTTP listener for `/metrics` (Prometheus) and `/health`.
    pub metrics_listen: Option<SocketAddr>,
    /// On shutdown, how long queries already being answered get to finish.
    pub shutdown_grace: Duration,
}

impl ServerConfig {
    pub fn needs_tls(&self) -> bool {
        !(self.dot_listen.is_empty() && self.doh_listen.is_empty() && self.doq_listen.is_empty())
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        ServerConfig {
            listen: vec!["127.0.0.1:2053".parse().expect("valid address")],
            max_concurrent_queries: 4096,
            max_tcp_connections: 512,
            max_connections_per_client: 64,
            tcp_idle_timeout: Duration::from_secs(10),
            dot_listen: Vec::new(),
            doh_listen: Vec::new(),
            doh_path: "/dns-query".into(),
            doq_listen: Vec::new(),
            tls_handshake_timeout: Duration::from_secs(5),
            metrics_listen: None,
            shutdown_grace: Duration::from_secs(5),
        }
    }
}
