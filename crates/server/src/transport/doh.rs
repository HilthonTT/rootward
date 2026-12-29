//! DNS over HTTPS (RFC 8484): GET with `?dns=<base64url>` or POST with an
//! `application/dns-message` body, over HTTP/2 or HTTP/1.1.

use std::convert::Infallible;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use data_encoding::{BASE64URL, BASE64URL_NOPAD};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{CACHE_CONTROL, CONTENT_TYPE};
use hyper::{Method, Request, Response, StatusCode};
use rootward_proto::Message;
use rootward_proto::message::MAX_MESSAGE_LEN;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

use super::limits::{ConnectionSlots, accept};
use super::{ServerConfig, stopping};
use crate::handler::{Handler, Transport};

pub const CONTENT_TYPE_DNS: &str = "application/dns-message";

pub(super) async fn serve_doh(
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
                    let fut = handle_request(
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

fn plain(status: StatusCode, text: &'static str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "text/plain")
        .body(Full::new(Bytes::from_static(text.as_bytes())))
        .expect("valid response")
}

/// Handles one HTTP request.
pub async fn handle_request(
    req: Request<Incoming>,
    handler: Arc<Handler>,
    client: IpAddr,
    path: Arc<str>,
    body_timeout: Duration,
) -> Result<Response<Full<Bytes>>, Infallible> {
    if req.uri().path() != &*path {
        return Ok(plain(StatusCode::NOT_FOUND, "not found\n"));
    }
    let query = match *req.method() {
        Method::GET => {
            let param = req
                .uri()
                .query()
                .unwrap_or_default()
                .split('&')
                .find_map(|kv| kv.strip_prefix("dns="));
            let Some(encoded) = param else {
                return Ok(plain(StatusCode::BAD_REQUEST, "missing dns parameter\n"));
            };
            let decoded = BASE64URL_NOPAD
                .decode(encoded.as_bytes())
                .or_else(|_| BASE64URL.decode(encoded.as_bytes()));
            match decoded {
                Ok(bytes) => bytes,
                Err(_) => return Ok(plain(StatusCode::BAD_REQUEST, "invalid base64url\n")),
            }
        }
        Method::POST => {
            let is_dns = req
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| {
                    v.split(';')
                        .next()
                        .is_some_and(|t| t.trim().eq_ignore_ascii_case(CONTENT_TYPE_DNS))
                });
            if !is_dns {
                return Ok(plain(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "expected application/dns-message\n",
                ));
            }
            // A client that stops sending must not hold its connection forever.
            let body = Limited::new(req.into_body(), MAX_MESSAGE_LEN).collect();
            match tokio::time::timeout(body_timeout, body).await {
                Err(_) => return Ok(plain(StatusCode::REQUEST_TIMEOUT, "request timed out\n")),
                Ok(Ok(body)) => body.to_bytes().to_vec(),
                Ok(Err(_)) => {
                    return Ok(plain(StatusCode::PAYLOAD_TOO_LARGE, "message too large\n"));
                }
            }
        }
        _ => return Ok(plain(StatusCode::METHOD_NOT_ALLOWED, "use GET or POST\n")),
    };

    let Some(answer) = handler.handle(&query, client, Transport::Https).await else {
        return Ok(plain(StatusCode::BAD_REQUEST, "not a DNS query\n"));
    };
    // Cacheable for as long as the shortest TTL in the answer (RFC 8484
    // section 5.1).
    let max_age = Message::from_bytes(&answer)
        .ok()
        .and_then(|m| m.answers.iter().chain(&m.authorities).map(|r| r.ttl).min())
        .unwrap_or(0);
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, CONTENT_TYPE_DNS)
        .header(CACHE_CONTROL, format!("max-age={max_age}"))
        .body(Full::new(Bytes::from(answer)))
        .expect("valid response"))
}
