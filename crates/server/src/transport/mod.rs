//! Listeners: UDP, TCP, and the encrypted transports DNS-over-TLS,
//! DNS-over-HTTPS and DNS-over-QUIC. Each request runs on its own task;
//! concurrency is bounded so overload degrades by dropping work instead of
//! exhausting memory.

mod config;
pub mod doh;
mod doq;
mod limits;
mod socket;
mod stream;
pub mod tls;
mod udp;

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use quinn_udp::UdpSocketState;
use socket2::Type;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

use crate::handler::Handler;
use crate::transport::tls::{ALPN_DOQ, ALPN_DOT, ALPN_H2, ALPN_HTTP11, CertStore};
use doh::serve_doh;
use limits::{ConnectionSlots, permits};
use socket::{bind_socket, listen_tcp, shares_port};
use stream::{serve_dot, serve_tcp};
use udp::serve_udp;

pub use config::ServerConfig;

pub struct Server {
    config: ServerConfig,
    handler: Arc<Handler>,
    udp: Vec<(Arc<UdpSocket>, Arc<UdpSocketState>)>,
    tcp: Vec<TcpListener>,
    dot: Vec<(TcpListener, TlsAcceptor)>,
    doh: Vec<(TcpListener, TlsAcceptor)>,
    doq: Vec<quinn::Endpoint>,
    metrics: Option<TcpListener>,
}

impl Server {
    /// Binds UDP and TCP on every listen address. With port 0, TCP is bound
    /// to the same port the OS picked for UDP.
    pub async fn bind(config: ServerConfig, handler: Arc<Handler>) -> io::Result<Server> {
        Server::bind_with_tls(config, handler, None).await
    }

    /// Like [`Server::bind`], also binding the encrypted transports, which
    /// need a certificate.
    pub async fn bind_with_tls(
        config: ServerConfig,
        handler: Arc<Handler>,
        certs: Option<Arc<CertStore>>,
    ) -> io::Result<Server> {
        let mut udp = Vec::new();
        let mut tcp = Vec::new();
        for addr in &config.listen {
            let v6only = shares_port(*addr, &config.listen);
            let socket = UdpSocket::from_std(bind_socket(*addr, Type::DGRAM, v6only)?.into())?;
            let actual = socket.local_addr()?;
            // Asks the kernel which address each query was sent to, so the
            // reply can come from it (see serve_udp).
            let state = UdpSocketState::new((&socket).into())?;
            tcp.push(listen_tcp(actual, v6only)?);
            udp.push((Arc::new(socket), Arc::new(state)));
        }
        let (mut dot, mut doh, mut doq) = (Vec::new(), Vec::new(), Vec::new());
        if config.needs_tls() {
            let certs = certs.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "DoT/DoH/DoQ need a TLS certificate",
                )
            })?;
            let dot_tls = TlsAcceptor::from(certs.server_config(&[ALPN_DOT], false));
            for addr in &config.dot_listen {
                let v6only = shares_port(*addr, &config.dot_listen);
                dot.push((listen_tcp(*addr, v6only)?, dot_tls.clone()));
            }
            let doh_tls = TlsAcceptor::from(certs.server_config(&[ALPN_H2, ALPN_HTTP11], false));
            for addr in &config.doh_listen {
                let v6only = shares_port(*addr, &config.doh_listen);
                doh.push((listen_tcp(*addr, v6only)?, doh_tls.clone()));
            }
            let quic = doq::server_config(
                certs.server_config(&[ALPN_DOQ], true),
                config.tcp_idle_timeout,
            )
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            for addr in &config.doq_listen {
                let v6only = shares_port(*addr, &config.doq_listen);
                doq.push(quinn::Endpoint::new(
                    quinn::EndpointConfig::default(),
                    Some(quic.clone()),
                    bind_socket(*addr, Type::DGRAM, v6only)?.into(),
                    Arc::new(quinn::TokioRuntime),
                )?);
            }
        }
        let metrics = match config.metrics_listen {
            Some(addr) => Some(TcpListener::bind(addr).await?),
            None => None,
        };
        Ok(Server {
            config,
            handler,
            udp,
            tcp,
            dot,
            doh,
            doq,
            metrics,
        })
    }

    /// Bound metrics address (useful with port 0).
    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics.as_ref().and_then(|l| l.local_addr().ok())
    }

    /// Bound DoT, DoH and DoQ addresses (useful with port 0).
    pub fn encrypted_addrs(&self) -> (Vec<SocketAddr>, Vec<SocketAddr>, Vec<SocketAddr>) {
        (
            self.dot
                .iter()
                .filter_map(|(l, _)| l.local_addr().ok())
                .collect(),
            self.doh
                .iter()
                .filter_map(|(l, _)| l.local_addr().ok())
                .collect(),
            self.doq
                .iter()
                .filter_map(|e| e.local_addr().ok())
                .collect(),
        )
    }

    pub fn local_addrs(&self) -> Vec<SocketAddr> {
        self.udp
            .iter()
            .filter_map(|(s, _)| s.local_addr().ok())
            .collect()
    }

    pub fn handler(&self) -> &Arc<Handler> {
        &self.handler
    }

    /// Serves until `shutdown` completes, then stops taking new queries and
    /// waits (up to `shutdown_grace`) for those already being answered.
    pub async fn run(self, shutdown: impl Future<Output = ()>) {
        let mut tasks = JoinSet::new();
        let max_queries = permits(self.config.max_concurrent_queries);
        let max_connections = permits(self.config.max_tcp_connections);
        let queries = Arc::new(Semaphore::new(max_queries as usize));
        let connections = Arc::new(Semaphore::new(max_connections as usize));
        let slots =
            ConnectionSlots::new(connections.clone(), self.config.max_connections_per_client);
        let (stop_tx, stop) = watch::channel(false);

        for (socket, state) in self.udp {
            tracing::info!(addr = %socket.local_addr().map(|a| a.to_string()).unwrap_or_default(), "listening on UDP");
            tasks.spawn(serve_udp(
                socket,
                state,
                self.handler.clone(),
                queries.clone(),
            ));
        }
        for listener in self.tcp {
            tracing::info!(addr = %listener.local_addr().map(|a| a.to_string()).unwrap_or_default(), "listening on TCP");
            tasks.spawn(serve_tcp(
                listener,
                self.handler.clone(),
                slots.clone(),
                self.config.tcp_idle_timeout,
                stop.clone(),
            ));
        }

        for (listener, tls) in self.dot {
            tracing::info!(addr = %listener.local_addr().map(|a| a.to_string()).unwrap_or_default(), "listening for DNS-over-TLS");
            tasks.spawn(serve_dot(
                listener,
                tls,
                self.handler.clone(),
                slots.clone(),
                self.config.clone(),
                stop.clone(),
            ));
        }
        let doh_path: Arc<str> = self.config.doh_path.clone().into();
        for (listener, tls) in self.doh {
            tracing::info!(addr = %listener.local_addr().map(|a| a.to_string()).unwrap_or_default(), path = %doh_path, "listening for DNS-over-HTTPS");
            tasks.spawn(serve_doh(
                listener,
                tls,
                self.handler.clone(),
                slots.clone(),
                self.config.clone(),
                doh_path.clone(),
                stop.clone(),
            ));
        }
        if let Some(listener) = self.metrics {
            tracing::info!(addr = %listener.local_addr().map(|a| a.to_string()).unwrap_or_default(), "serving metrics on /metrics");
            tasks.spawn(crate::metrics::serve(listener, self.handler.clone()));
        }
        for endpoint in self.doq {
            tracing::info!(addr = %endpoint.local_addr().map(|a| a.to_string()).unwrap_or_default(), "listening for DNS-over-QUIC");
            tasks.spawn(doq::serve(
                endpoint,
                self.handler.clone(),
                slots.clone(),
                stop.clone(),
            ));
        }

        shutdown.await;
        tracing::info!("shutting down");
        // Stop accepting, tell open connections to finish what they were
        // asked, then wait until every query and connection has let go.
        tasks.shutdown().await;
        let _ = stop_tx.send(true);
        let drained = async {
            let _queries = queries.acquire_many(max_queries).await;
            let _connections = connections.acquire_many(max_connections).await;
        };
        if timeout(self.config.shutdown_grace, drained).await.is_err() {
            tracing::warn!("gave up waiting for queries in progress");
        }
    }
}

/// Resolves once the server is shutting down.
async fn stopping(stop: &mut watch::Receiver<bool>) {
    // An error means the server is gone, which is a stop too.
    let _ = stop.wait_for(|stopped| *stopped).await;
}
