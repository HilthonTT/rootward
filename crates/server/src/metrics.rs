//! Prometheus metrics, served as text on `GET /metrics` (plus a
//! `GET /health` liveness probe) from a separate plain-HTTP listener.

use std::convert::Infallible;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::header::CONTENT_TYPE;
use hyper::{Method, Request, Response, StatusCode};
use kitsunedns_proto::Rcode;
use kitsunedns_proto::dnssec::Security;
use tokio::net::TcpListener;

use crate::handler::{Handler, Transport};
use crate::ratelimit::Verdict;

const TRANSPORTS: [(Transport, &str); 5] = [
    (Transport::Udp, "udp"),
    (Transport::Tcp, "tcp"),
    (Transport::Tls, "tls"),
    (Transport::Https, "https"),
    (Transport::Quic, "quic"),
];

/// Rcodes are counted individually up to this value; anything above it is
/// counted as `other`.
const RCODES: usize = 24;

fn transport_index(t: Transport) -> usize {
    TRANSPORTS
        .iter()
        .position(|(x, _)| *x == t)
        .expect("listed")
}

fn bump(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}

/// Server-side counters. All updates are relaxed atomic increments.
#[derive(Default)]
pub struct Metrics {
    queries: [AtomicU64; 5],
    responses: [AtomicU64; RCODES + 1],
    rrl_dropped: AtomicU64,
    rrl_slipped: AtomicU64,
    quota_exceeded: AtomicU64,
    authoritative: AtomicU64,
    recursive: AtomicU64,
    /// Indexed by [`security_index`].
    recursive_security: [AtomicU64; 4],
    transfers: AtomicU64,
    transfers_refused: AtomicU64,
    notifies: AtomicU64,
    zone_refreshes: AtomicU64,
    zone_refresh_failures: AtomicU64,
    zone_signings: AtomicU64,
}

fn security_index(s: Security) -> usize {
    match s {
        Security::Secure => 0,
        Security::Insecure => 1,
        Security::Bogus => 2,
        Security::Indeterminate => 3,
    }
}

const SECURITY_LABELS: [&str; 4] = ["secure", "insecure", "bogus", "indeterminate"];

impl Metrics {
    pub(crate) fn query(&self, t: Transport) {
        bump(&self.queries[transport_index(t)]);
    }

    pub(crate) fn response(&self, rcode: Rcode) {
        bump(&self.responses[(rcode.0 as usize).min(RCODES)]);
    }

    pub(crate) fn rate_limited(&self, verdict: Verdict) {
        match verdict {
            Verdict::Send => {}
            Verdict::Slip => bump(&self.rrl_slipped),
            Verdict::Drop => bump(&self.rrl_dropped),
        }
    }

    pub(crate) fn quota_exceeded(&self) {
        bump(&self.quota_exceeded);
    }

    pub(crate) fn authoritative(&self) {
        bump(&self.authoritative);
    }

    pub(crate) fn recursive(&self, security: Security) {
        bump(&self.recursive);
        bump(&self.recursive_security[security_index(security)]);
    }

    pub(crate) fn transfer(&self, served: bool) {
        bump(if served {
            &self.transfers
        } else {
            &self.transfers_refused
        });
    }

    pub(crate) fn notify(&self) {
        bump(&self.notifies);
    }

    pub(crate) fn zone_refresh(&self, ok: bool) {
        bump(if ok {
            &self.zone_refreshes
        } else {
            &self.zone_refresh_failures
        });
    }

    pub(crate) fn zone_signed(&self) {
        bump(&self.zone_signings);
    }
}

fn get(c: &AtomicU64) -> u64 {
    c.load(Ordering::Relaxed)
}

struct Text(String);

impl Text {
    fn family(&mut self, name: &str, kind: &str, help: &str) {
        let _ = writeln!(
            self.0,
            "# HELP kitsunedns_{name} {help}\n# TYPE kitsunedns_{name} {kind}"
        );
    }

    fn sample(&mut self, name: &str, labels: &str, value: u64) {
        if labels.is_empty() {
            let _ = writeln!(self.0, "kitsunedns_{name} {value}");
        } else {
            let _ = writeln!(self.0, "kitsunedns_{name}{{{labels}}} {value}");
        }
    }

    fn one(&mut self, name: &str, kind: &str, help: &str, value: u64) {
        self.family(name, kind, help);
        self.sample(name, "", value);
    }
}

/// Renders all metrics in the Prometheus text exposition format.
pub fn render(handler: &Handler) -> String {
    let m = handler.metrics();
    let mut t = Text(String::new());

    t.family(
        "queries_total",
        "counter",
        "DNS requests received, by transport.",
    );
    for (i, (_, label)) in TRANSPORTS.iter().enumerate() {
        t.sample(
            "queries_total",
            &format!("transport=\"{label}\""),
            get(&m.queries[i]),
        );
    }
    t.family("responses_total", "counter", "Responses sent, by rcode.");
    for (code, c) in m.responses.iter().enumerate() {
        let n = get(c);
        if n == 0 {
            continue;
        }
        let label = if code == RCODES {
            "other".to_string()
        } else {
            Rcode(code as u16).to_string()
        };
        t.sample("responses_total", &format!("rcode=\"{label}\""), n);
    }
    t.one(
        "authoritative_answers_total",
        "counter",
        "Answers from local zones.",
        get(&m.authoritative),
    );
    t.family(
        "recursive_answers_total",
        "counter",
        "Answers from the resolver, by DNSSEC validation outcome.",
    );
    for (i, label) in SECURITY_LABELS.iter().enumerate() {
        t.sample(
            "recursive_answers_total",
            &format!("security=\"{label}\""),
            get(&m.recursive_security[i]),
        );
    }
    t.family(
        "rate_limited_total",
        "counter",
        "UDP responses withheld by response rate limiting.",
    );
    t.sample("rate_limited_total", "action=\"drop\"", get(&m.rrl_dropped));
    t.sample("rate_limited_total", "action=\"slip\"", get(&m.rrl_slipped));
    t.one(
        "query_quota_exceeded_total",
        "counter",
        "Requests over a client's query quota.",
        get(&m.quota_exceeded),
    );
    t.family(
        "zone_transfers_total",
        "counter",
        "Outgoing AXFR/IXFR, by result.",
    );
    t.sample(
        "zone_transfers_total",
        "result=\"served\"",
        get(&m.transfers),
    );
    t.sample(
        "zone_transfers_total",
        "result=\"refused\"",
        get(&m.transfers_refused),
    );
    t.one(
        "notify_received_total",
        "counter",
        "NOTIFY messages accepted from primaries.",
        get(&m.notifies),
    );
    t.family(
        "zone_refreshes_total",
        "counter",
        "Secondary zone refresh attempts, by result.",
    );
    t.sample(
        "zone_refreshes_total",
        "result=\"ok\"",
        get(&m.zone_refreshes),
    );
    t.sample(
        "zone_refreshes_total",
        "result=\"failed\"",
        get(&m.zone_refresh_failures),
    );
    t.one(
        "zone_signings_total",
        "counter",
        "Zones (re-)signed online.",
        get(&m.zone_signings),
    );
    t.one(
        "zones",
        "gauge",
        "Zones being served.",
        handler.zones().len() as u64,
    );

    if let Some(resolver) = handler.resolver() {
        let s = resolver.stats();
        t.family(
            "cache_lookups_total",
            "counter",
            "Resolver cache lookups, by result.",
        );
        t.sample("cache_lookups_total", "result=\"hit\"", s.cache_hits);
        t.sample("cache_lookups_total", "result=\"miss\"", s.cache_misses);
        t.one(
            "cache_entries",
            "gauge",
            "Answers in the resolver cache.",
            s.cache_entries,
        );
        t.one(
            "coalesced_queries_total",
            "counter",
            "Questions that joined a resolution already in progress.",
            s.coalesced,
        );
        t.one(
            "nsec_synthesized_total",
            "counter",
            "Negative answers synthesized from cached NSEC/NSEC3 (RFC 8198).",
            s.nsec_synthesized,
        );
        t.family(
            "upstream_queries_total",
            "counter",
            "Queries sent to upstream servers, by result.",
        );
        t.sample(
            "upstream_queries_total",
            "result=\"sent\"",
            s.upstream_queries,
        );
        t.sample(
            "upstream_queries_total",
            "result=\"failed\"",
            s.upstream_failures,
        );
        t.one(
            "upstream_hedged_queries_total",
            "counter",
            "Upstream queries sent in parallel because the server asked first was slow.",
            s.upstream_hedged,
        );
        t.one(
            "stale_answers_total",
            "counter",
            "Expired answers served because upstream servers failed (RFC 8767).",
            s.stale_served,
        );
        t.one(
            "prefetches_total",
            "counter",
            "Cached answers refreshed in the background before expiring.",
            s.prefetches,
        );
    }
    t.0
}

async fn route(
    req: Request<Incoming>,
    handler: Arc<Handler>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let (status, ctype, body) = match (req.method(), req.uri().path()) {
        (&Method::GET, "/metrics") => (
            StatusCode::OK,
            "text/plain; version=0.0.4",
            render(&handler),
        ),
        (&Method::GET, "/health") => (StatusCode::OK, "text/plain", "ok\n".to_string()),
        _ => (
            StatusCode::NOT_FOUND,
            "text/plain",
            "not found\n".to_string(),
        ),
    };
    Ok(Response::builder()
        .status(status)
        .header(CONTENT_TYPE, ctype)
        .body(Full::new(Bytes::from(body)))
        .expect("valid response"))
}

pub(crate) async fn serve(listener: TcpListener, handler: Arc<Handler>) {
    use hyper_util::rt::{TokioIo, TokioTimer};
    loop {
        let (stream, peer): (_, SocketAddr) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                tracing::warn!(error = %e, "metrics accept failed");
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                continue;
            }
        };
        let handler = handler.clone();
        tokio::spawn(async move {
            let service = hyper::service::service_fn(move |req| route(req, handler.clone()));
            let conn = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(std::time::Duration::from_secs(10))
                .serve_connection(TokioIo::new(stream), service);
            if let Err(e) = conn.await {
                tracing::debug!(%peer, error = %e, "metrics connection ended");
            }
        });
    }
}
