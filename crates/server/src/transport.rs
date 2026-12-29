//! Listeners: UDP, TCP, and the encrypted transports DNS-over-TLS,
//! DNS-over-HTTPS and DNS-over-QUIC. Each request runs on its own task;
//! concurrency is bounded so overload degrades by dropping work instead of
//! exhausting memory.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use quinn_udp::{RecvMeta, Transmit, UdpSocketState};
use rootward_proto::header::HEADER_LEN;
use socket2::{Domain, Socket, Type};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, Interest};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::timeout;

use tokio_rustls::TlsAcceptor;

use crate::handler::{Handler, Transport};
use crate::tls::{ALPN_DOQ, ALPN_DOT, ALPN_H2, ALPN_HTTP11, CertStore};
use crate::{doh, doq};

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

/// Whether `addr` is `[::]` and `listen` has an IPv4 address on the same port.
/// An IPv6 wildcard socket normally takes IPv4 traffic too, so the two only
/// fit side by side when the IPv6 one is limited to IPv6.
fn shares_port(addr: SocketAddr, listen: &[SocketAddr]) -> bool {
    addr.is_ipv6()
        && addr.ip().is_unspecified()
        && listen
            .iter()
            .any(|a| a.is_ipv4() && a.port() == addr.port())
}

/// Binds a non-blocking socket.
fn bind_socket(addr: SocketAddr, kind: Type, v6only: bool) -> io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(addr), kind, None)?;
    if v6only {
        socket.set_only_v6(true)?;
    }
    #[cfg(unix)]
    if kind == Type::STREAM {
        // As TcpListener::bind does, so a restart can bind at once.
        socket.set_reuse_address(true)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    Ok(socket)
}

fn listen_tcp(addr: SocketAddr, v6only: bool) -> io::Result<TcpListener> {
    let socket = bind_socket(addr, Type::STREAM, v6only)?;
    socket.listen(1024)?;
    TcpListener::from_std(socket.into())
}

/// A limit as a semaphore permit count.
fn permits(limit: usize) -> u32 {
    limit.clamp(1, Semaphore::MAX_PERMITS.min(u32::MAX as usize)) as u32
}

/// Resolves once the server is shutting down.
pub(crate) async fn stopping(stop: &mut watch::Receiver<bool>) {
    // An error means the server is gone, which is a stop too.
    let _ = stop.wait_for(|stopped| *stopped).await;
}

/// Serves UDP queries.
///
/// Replies leave from the address each query was sent to. On a socket bound
/// to a wildcard address (`0.0.0.0`, `[::]`) of a host with several
/// addresses, the kernel would otherwise pick the source address by route,
/// and clients drop replies from an address they didn't ask.
async fn serve_udp(
    socket: Arc<UdpSocket>,
    state: Arc<UdpSocketState>,
    handler: Arc<Handler>,
    limit: Arc<Semaphore>,
) {
    // With receive offload (GRO), one read can return several datagrams
    // from the same client, laid end to end.
    let mut buf = vec![0u8; 65_535 * state.gro_segments().max(1)];
    loop {
        let mut meta = [RecvMeta::default()];
        let received = socket
            .async_io(Interest::READABLE, || {
                let mut bufs = [std::io::IoSliceMut::new(&mut buf)];
                state.recv((&*socket).into(), &mut bufs, &mut meta)
            })
            .await;
        if let Err(e) = received {
            // e.g. ICMP port unreachable surfacing on some platforms.
            tracing::debug!(error = %e, "UDP receive error");
            continue;
        }
        let [meta] = meta;
        let stride = if meta.stride == 0 {
            meta.len
        } else {
            meta.stride
        };
        for datagram in buf[..meta.len].chunks(stride.max(1)) {
            if datagram.len() < HEADER_LEN {
                continue;
            }
            let peer = meta.addr;
            let Ok(permit) = limit.clone().try_acquire_owned() else {
                tracing::warn!(%peer, "query limit reached, dropping UDP query");
                continue;
            };
            let data = datagram.to_vec();
            let (socket, state, handler) = (socket.clone(), state.clone(), handler.clone());
            let local = meta.dst_ip;
            tokio::spawn(async move {
                let _permit = permit;
                let Some(resp) = handler.handle(&data, peer.ip(), Transport::Udp).await else {
                    return;
                };
                let transmit = Transmit {
                    destination: peer,
                    ecn: None,
                    contents: &resp,
                    segment_size: None,
                    src_ip: local,
                };
                let sent = socket
                    .async_io(Interest::WRITABLE, || {
                        state.try_send((&*socket).into(), &transmit)
                    })
                    .await;
                if let Err(e) = sent {
                    tracing::debug!(%peer, error = %e, "UDP send failed");
                }
            });
        }
    }
}

async fn serve_tcp(
    listener: TcpListener,
    handler: Arc<Handler>,
    limit: Arc<ConnectionSlots>,
    idle: Duration,
    stop: watch::Receiver<bool>,
) {
    loop {
        let Some((stream, peer, permit)) = accept(&listener, &limit).await else {
            continue;
        };
        tokio::spawn(serve_connection(
            stream,
            peer,
            handler.clone(),
            idle,
            permit,
            Transport::Tcp,
            stop.clone(),
        ));
    }
}

/// Connection limits: a total, and a share of it per client address, so
/// one client can't hold every connection.
pub(crate) struct ConnectionSlots {
    total: Arc<Semaphore>,
    per_client: std::sync::Mutex<std::collections::HashMap<IpAddr, usize>>,
    max_per_client: usize,
}

/// One open connection's place within the limits, given back when dropped.
pub(crate) struct Slot {
    _permit: OwnedSemaphorePermit,
    slots: Arc<ConnectionSlots>,
    client: IpAddr,
}

impl ConnectionSlots {
    fn new(total: Arc<Semaphore>, max_per_client: usize) -> Arc<ConnectionSlots> {
        Arc::new(ConnectionSlots {
            total,
            per_client: Default::default(),
            max_per_client: max_per_client.max(1),
        })
    }

    /// A slot for a new connection from `client`, if both limits allow one.
    pub(crate) fn take(self: &Arc<Self>, client: IpAddr) -> Option<Slot> {
        // Peers on a dual-stack socket show up as IPv4-mapped addresses.
        let client = client.to_canonical();
        let mut per_client = self.per_client.lock().unwrap_or_else(|e| e.into_inner());
        let open = per_client.get(&client).copied().unwrap_or(0);
        if open >= self.max_per_client {
            tracing::warn!(%client, "per-client connection limit reached, closing connection");
            return None;
        }
        let Ok(permit) = self.total.clone().try_acquire_owned() else {
            tracing::warn!(%client, "connection limit reached, closing connection");
            return None;
        };
        // Only now, so that refused clients leave no entry behind.
        per_client.insert(client, open + 1);
        Some(Slot {
            _permit: permit,
            slots: self.clone(),
            client,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut per_client = self
            .slots
            .per_client
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(open) = per_client.get_mut(&self.client) {
            *open -= 1;
            if *open == 0 {
                per_client.remove(&self.client);
            }
        }
    }
}

/// Accepts a TCP connection within the connection limits.
async fn accept(
    listener: &TcpListener,
    limit: &Arc<ConnectionSlots>,
) -> Option<(TcpStream, SocketAddr, Slot)> {
    let (stream, peer) = match listener.accept().await {
        Ok(x) => x,
        Err(e) => {
            tracing::warn!(error = %e, "accept failed");
            tokio::time::sleep(Duration::from_millis(50)).await;
            return None;
        }
    };
    let slot = limit.take(peer.ip())?;
    Some((stream, peer, slot))
}

async fn serve_dot(
    listener: TcpListener,
    tls: TlsAcceptor,
    handler: Arc<Handler>,
    limit: Arc<ConnectionSlots>,
    config: ServerConfig,
    stop: watch::Receiver<bool>,
) {
    loop {
        let Some((stream, peer, permit)) = accept(&listener, &limit).await else {
            continue;
        };
        let tls = tls.clone();
        let handler = handler.clone();
        let config = config.clone();
        let stop = stop.clone();
        tokio::spawn(async move {
            match timeout(config.tls_handshake_timeout, tls.accept(stream)).await {
                Ok(Ok(stream)) => {
                    serve_connection(
                        stream,
                        peer,
                        handler,
                        config.tcp_idle_timeout,
                        permit,
                        Transport::Tls,
                        stop,
                    )
                    .await
                }
                _ => tracing::debug!(%peer, "TLS handshake failed"),
            }
        });
    }
}

async fn serve_doh(
    listener: TcpListener,
    tls: TlsAcceptor,
    handler: Arc<Handler>,
    limit: Arc<ConnectionSlots>,
    config: ServerConfig,
    path: Arc<str>,
    stop: watch::Receiver<bool>,
) {
    use hyper_util::rt::{TokioExecutor, TokioIo};
    loop {
        let Some((stream, peer, permit)) = accept(&listener, &limit).await else {
            continue;
        };
        let tls = tls.clone();
        let handler = handler.clone();
        let path = path.clone();
        let config = config.clone();
        let mut stop = stop.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(Ok(stream)) = timeout(config.tls_handshake_timeout, tls.accept(stream)).await
            else {
                tracing::debug!(%peer, "TLS handshake failed");
                return;
            };
            let activity = Arc::new(Activity::new());
            let service = {
                let activity = activity.clone();
                hyper::service::service_fn(move |req| {
                    let busy = activity.begin();
                    let fut = doh::handle_request(
                        req,
                        handler.clone(),
                        peer.ip(),
                        path.clone(),
                        config.tcp_idle_timeout,
                    );
                    async move {
                        let resp = fut.await;
                        drop(busy);
                        resp
                    }
                })
            };
            let mut builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
            builder
                .http1()
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(config.tcp_idle_timeout);
            builder.http2().max_concurrent_streams(100);
            let conn = builder.serve_connection(TokioIo::new(stream), service);
            tokio::pin!(conn);
            // HTTP/2 has no idle limit of its own, and an idle connection
            // holds one of the shared connection slots: close it (gracefully)
            // once no request has been seen for the idle timeout.
            let idle = config.tcp_idle_timeout;
            let result = loop {
                let deadline = activity.idle_deadline(idle);
                tokio::select! {
                    res = conn.as_mut() => break res,
                    // Answers requests in progress, then closes.
                    _ = stopping(&mut stop) => {
                        conn.as_mut().graceful_shutdown();
                        break match timeout(config.shutdown_grace, conn.as_mut()).await {
                            Ok(res) => res,
                            Err(_) => Ok(()),
                        };
                    }
                    _ = tokio::time::sleep_until(deadline) => {
                        if activity.is_idle(idle) {
                            conn.as_mut().graceful_shutdown();
                            // Don't let a peer stall the shutdown forever.
                            break match timeout(idle, conn.as_mut()).await {
                                Ok(res) => res,
                                Err(_) => Ok(()),
                            };
                        }
                    }
                }
            };
            if let Err(e) = result {
                tracing::debug!(%peer, error = %e, "DoH connection ended");
            }
        });
    }
}

/// Request activity on one DoH connection, for the idle timeout.
struct Activity {
    in_flight: std::sync::atomic::AtomicUsize,
    last: std::sync::Mutex<tokio::time::Instant>,
}

/// Marks a request as in flight until dropped.
struct Busy(Arc<Activity>);

impl Activity {
    fn new() -> Activity {
        Activity {
            in_flight: Default::default(),
            last: std::sync::Mutex::new(tokio::time::Instant::now()),
        }
    }

    fn begin(self: &Arc<Self>) -> Busy {
        self.in_flight
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.touch();
        Busy(self.clone())
    }

    fn touch(&self) {
        *self.last.lock().unwrap_or_else(|e| e.into_inner()) = tokio::time::Instant::now();
    }

    /// When to check for idleness next.
    fn idle_deadline(&self, idle: Duration) -> tokio::time::Instant {
        if self.in_flight.load(std::sync::atomic::Ordering::SeqCst) > 0 {
            // Not idle, however old the last activity is: a deadline in the
            // past would make the caller spin.
            return tokio::time::Instant::now() + idle;
        }
        *self.last.lock().unwrap_or_else(|e| e.into_inner()) + idle
    }

    fn is_idle(&self, idle: Duration) -> bool {
        self.in_flight.load(std::sync::atomic::Ordering::SeqCst) == 0
            && tokio::time::Instant::now() >= self.idle_deadline(idle)
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.touch();
        self.0
            .in_flight
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// How long saying goodbye may take when closing a connection.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);

/// Queries answered at once on one connection; more wait to be read.
const MAX_PIPELINED: usize = 32;

/// Serves length-prefixed queries on one connection until it goes idle.
///
/// Queries are answered concurrently and each reply is sent as soon as it is
/// ready (RFC 7766 section 6.2.1.1), so a slow recursive lookup doesn't hold
/// up the answers behind it.
async fn serve_connection<S>(
    stream: S,
    peer: SocketAddr,
    handler: Arc<Handler>,
    idle: Duration,
    _slot: Slot,
    transport: Transport,
    mut stop: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    // Reading runs on its own task, so a message half read when a reply is
    // ready isn't lost.
    let (frames, mut incoming) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
    let read = tokio::spawn(async move {
        while let Some(frame) = read_frame(&mut reader, idle).await {
            if frames.send(frame).await.is_err() {
                return;
            }
        }
    });
    let mut answering = JoinSet::new();
    let mut reading = true;
    loop {
        tokio::select! {
            frame = incoming.recv(), if reading && answering.len() < MAX_PIPELINED => match frame {
                Some(data) => {
                    let handler = handler.clone();
                    answering.spawn(async move {
                        handler.handle_stream(&data, peer.ip(), transport).await
                    });
                }
                // The client went quiet or closed: finish what was asked.
                None => reading = false,
            },
            // Shutting down: answer what was asked, read nothing more.
            _ = stopping(&mut stop), if reading => {
                reading = false;
                read.abort();
            }
            Some(done) = answering.join_next() => {
                let Ok(replies) = done else { continue };
                if write_replies(&mut writer, replies, idle).await.is_err() {
                    break;
                }
            }
            else => break,
        }
    }
    read.abort();
    // Over TLS this tells the client that nothing was cut off.
    let _ = timeout(CLOSE_TIMEOUT, writer.shutdown()).await;
}

/// Reads one length-prefixed message, or `None` when the connection is
/// closed, idle for too long, or sends something too short to be DNS.
async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R, idle: Duration) -> Option<Vec<u8>> {
    let len = timeout(idle, reader.read_u16()).await.ok()?.ok()? as usize;
    if len < HEADER_LEN {
        return None;
    }
    let mut buf = vec![0u8; len];
    timeout(idle, reader.read_exact(&mut buf))
        .await
        .ok()?
        .ok()?;
    Some(buf)
}

async fn write_replies<W: AsyncWrite + Unpin>(
    writer: &mut W,
    replies: Vec<Vec<u8>>,
    idle: Duration,
) -> io::Result<()> {
    for resp in replies {
        let mut framed = Vec::with_capacity(resp.len() + 2);
        framed.extend_from_slice(&(resp.len() as u16).to_be_bytes());
        framed.extend_from_slice(&resp);
        timeout(idle, writer.write_all(&framed))
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    }
    // A TLS stream may still hold the end of a reply that the socket had no
    // room for; only a flush is sure to send it.
    timeout(idle, writer.flush())
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn long_replies_over_tls_arrive_whole() {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                rustls_pki_types::PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
            )
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let client = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();

        // A connection that takes only 1 KiB until the client reads.
        let (near, far) = tokio::io::duplex(1024);
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
        let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
        let (writer, reader) = tokio::join!(
            TlsAcceptor::from(Arc::new(server)).accept(near),
            connector.connect(name, far)
        );
        let (mut writer, mut reader) = (writer.unwrap(), reader.unwrap());
        // The writer stays open, as on a connection waiting for more queries.
        let write = async {
            let sent = write_replies(&mut writer, vec![vec![7; 9000]], Duration::from_secs(5));
            sent.await.unwrap();
            std::future::pending::<()>().await
        };
        let read = async {
            let mut buf = vec![0; 9002];
            reader.read_exact(&mut buf).await.unwrap();
        };
        tokio::select! {
            _ = write => unreachable!(),
            read = timeout(Duration::from_secs(3), read) => read.expect("the whole reply"),
        }
    }

    #[tokio::test]
    async fn refused_connections_leave_no_trace() {
        let slots = ConnectionSlots::new(Arc::new(Semaphore::new(1)), 8);
        let ip = |n: u8| IpAddr::from([192, 0, 2, n]);
        let held = slots.take(ip(1)).unwrap();
        for n in 2..10 {
            assert!(slots.take(ip(n)).is_none());
        }
        assert_eq!(slots.per_client.lock().unwrap().len(), 1);
        drop(held);
        assert!(slots.per_client.lock().unwrap().is_empty());
        assert!(slots.take(ip(2)).is_some());
    }
}
