//! Iterative (or forwarding) resolution with bailiwick checking.

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use rand::seq::SliceRandom;
use rootward_proto::dnssec::{Security, anchors};
use rootward_proto::rdata::Ds;
use rootward_proto::{
    Error, ExtendedError, Message, RData, Rcode, Record, RecordType, Result, name,
};
use tokio::task::JoinSet;

use crate::aggressive::NsecCache;
use crate::cache::{Cache, CacheConfig, CachedAnswer};
use crate::client::{self, QueryOptions};
use crate::encrypted::{EncryptedClient, Protocol, Upstream};
use crate::lru::Lru;
use crate::servers::ServerStats;
use crate::stats::{Counters, Stats};
use crate::validator::ZoneTrust;

/// The answer to a question, as produced by the resolver.
pub type Answer = CachedAnswer;

pub(crate) type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

const MAX_DEPTH: u32 = 16;
const MAX_REFERRALS: usize = 30;
const MAX_CNAME_CHAIN: usize = 12;
const SERVERS_PER_STEP: usize = 4;
/// Queries to different servers in flight at once for one question.
const MAX_PARALLEL: usize = 3;
/// Minimised queries per resolution before the full name is sent anyway
/// (RFC 9156 section 2.3, MAX_MINIMISE_COUNT).
const MAX_MINIMISE_QUERIES: usize = 10;
const MAX_DELEGATIONS: usize = 10_000;
/// Signature checks per client request. Checking is slow, and a hostile
/// zone can send any number of keys and signatures that all have to be tried
/// against each other (KeyTrap, CVE-2023-50387). Ordinary requests need one
/// or two per zone and record set.
const MAX_SIGNATURE_CHECKS: u32 = 200;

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

/// Per-request bookkeeping shared by every nested lookup.
#[derive(Default)]
pub(crate) struct Ctx {
    queries: u32,
    /// A background refresh: this question skips the cache once.
    refresh: Option<(String, RecordType)>,
    /// This request ran into its own query budget or nesting limit, so a
    /// validation failure says nothing about the zone and isn't cached.
    pub(crate) exhausted: bool,
    /// Signatures checked so far.
    signature_checks: u32,
    /// The first DNSSEC failure seen, reported as an Extended DNS Error.
    bogus_reason: Option<ExtendedError>,
}

impl Ctx {
    /// Accounts for checking one more signature. False when this request
    /// has checked as many as it may, which makes what's left bogus.
    pub(crate) fn may_check_signature(&mut self) -> bool {
        if self.signature_checks >= MAX_SIGNATURE_CHECKS {
            self.exhausted = true;
            return false;
        }
        self.signature_checks += 1;
        true
    }

    /// Records why validation failed, unless an earlier failure (usually
    /// the root cause) is already recorded.
    pub(crate) fn bogus(&mut self, code: u16, text: impl Into<String>) {
        if self.bogus_reason.is_none() {
            self.bogus_reason = Some(ExtendedError::new(code, text));
        }
    }
}

pub(crate) struct Fetched {
    msg: Message,
    /// The zone whose servers produced the response (iterative mode only).
    zone: Option<String>,
}

struct Delegation {
    servers: Vec<SocketAddr>,
    expires: Instant,
}

type InFlight = tokio::sync::OnceCell<std::result::Result<Answer, String>>;
type InFlightMap = Mutex<HashMap<(String, RecordType), Arc<InFlight>>>;

struct InflightGuard<'a> {
    map: &'a InFlightMap,
    key: (String, RecordType),
    /// Taken on drop.
    cell: Option<Arc<InFlight>>,
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        let Some(cell) = self.cell.take() else {
            return;
        };
        // References: the map's, this guard's and one per other waiter.
        let last_waiter = Arc::strong_count(&cell) <= 2;
        if map.get(&self.key).is_some_and(|c| Arc::ptr_eq(c, &cell))
            && (cell.initialized() || last_waiter)
        {
            map.remove(&self.key);
        }
        // Given up before the lock is, so the next guard counts right.
        drop(cell);
        drop(map);
    }
}

pub struct Resolver {
    pub(crate) config: ResolverConfig,
    cache: Cache,
    nsec_cache: NsecCache,
    counters: Counters,
    /// Resolutions in progress, shared by concurrent identical requests.
    inflight: InFlightMap,
    delegations: Mutex<Lru<String, Delegation>>,
    /// Round-trip times and failures of upstream servers.
    servers: ServerStats,
    pub(crate) trust: Mutex<Lru<String, (ZoneTrust, Instant)>>,
    pub(crate) anchors: Vec<Ds>,
    /// TLS state and open connections for DoT/DoH forwarders.
    encrypted: Option<Arc<EncryptedClient>>,
    /// Set by `into_shared`, so cache hits can start background refreshes.
    this: OnceLock<Weak<Resolver>>,
}

impl Resolver {
    pub fn new(config: ResolverConfig) -> Resolver {
        let encrypted = config
            .forwarders
            .iter()
            .any(|f| f.protocol != Protocol::Plain)
            .then(|| Arc::new(EncryptedClient::new(&config.forwarder_roots)));
        Resolver {
            cache: Cache::new(config.cache.clone()),
            nsec_cache: NsecCache::new(config.cache.max_entries),
            inflight: Mutex::new(HashMap::new()),
            counters: Counters::default(),
            config,
            delegations: Mutex::new(Lru::new(MAX_DELEGATIONS)),
            servers: ServerStats::default(),
            trust: Mutex::new(Lru::new(crate::validator::MAX_TRUST_ENTRIES)),
            anchors: anchors::root_anchors(),
            this: OnceLock::new(),
            encrypted,
        }
    }

    /// Wraps the resolver in an `Arc`, which also lets it prefetch: refresh
    /// popular answers in the background before they expire
    /// (`CacheConfig::prefetch`). A resolver wrapped with plain `Arc::new`
    /// never prefetches.
    pub fn into_shared(self) -> Arc<Resolver> {
        Arc::new_cyclic(|this| {
            let _ = self.this.set(this.clone());
            self
        })
    }

    /// Replaces the built-in root trust anchors.
    pub fn with_trust_anchors(mut self, anchors: Vec<Ds>) -> Resolver {
        self.anchors = anchors;
        self
    }

    pub fn config(&self) -> &ResolverConfig {
        &self.config
    }

    pub fn cache(&self) -> &Cache {
        &self.cache
    }

    /// Counters since startup.
    pub fn stats(&self) -> Stats {
        Stats {
            cache_entries: self.cache.len() as u64,
            ..self.counters.snapshot()
        }
    }

    /// Empties the answer cache and the cached NSEC proofs.
    pub fn clear_cache(&self) {
        self.cache.clear();
        self.nsec_cache.clear();
    }

    /// Resolves `qname`/`qtype`, validating with DNSSEC when enabled.
    ///
    /// Concurrent calls for the same question share one resolution, so a
    /// burst of identical queries (a popular name expiring, or a flood)
    /// costs one set of upstream queries. When resolution fails, an expired
    /// answer still in the cache is served instead (RFC 8767), marked with
    /// the *Stale Answer* extended error.
    pub async fn resolve(&self, qname: &str, qtype: RecordType) -> Result<Answer> {
        let qname = name::normalize(qname)?;
        if let Some(hit) = self.cache.get_for_prefetch(&qname, qtype)
            && (!self.config.dnssec_validation || hit.answer.security != Security::Indeterminate)
        {
            Counters::bump(&self.counters.cache_hits);
            if hit.prefetch {
                self.prefetch(qname, qtype);
            }
            return Ok(hit.answer);
        }
        Counters::bump(&self.counters.cache_misses);
        match self.coalesced(qname.clone(), qtype, false).await {
            // Internal lookups cache data they didn't validate: never serve
            // that to a client.
            Err(e) => {
                match self.cache.get_stale(&qname, qtype).filter(|a| {
                    !self.config.dnssec_validation || a.security != Security::Indeterminate
                }) {
                    Some(stale) => {
                        tracing::debug!(qname = %name::fqdn(&qname), %qtype, error = %e, "serving stale answer");
                        Counters::bump(&self.counters.stale_served);
                        Ok(stale)
                    }
                    None => Err(e),
                }
            }
            ok => ok,
        }
    }

    /// Refreshes a cached answer in the background.
    fn prefetch(&self, qname: String, qtype: RecordType) {
        let Some(this) = self.this.get().and_then(Weak::upgrade) else {
            return;
        };
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let key = (qname, qtype);
        if self
            .inflight
            .lock()
            .expect("inflight lock")
            .contains_key(&key)
        {
            return; // already being resolved
        }
        Counters::bump(&self.counters.prefetches);
        runtime.spawn(async move {
            let (qname, qtype) = key;
            if let Err(e) = this.coalesced(qname.clone(), qtype, true).await {
                tracing::debug!(qname = %name::fqdn(&qname), %qtype, error = %e, "prefetch failed");
            }
        });
    }

    /// Resolves through the shared in-flight map. `refresh` bypasses the
    /// cache for the question itself.
    async fn coalesced(&self, qname: String, qtype: RecordType, refresh: bool) -> Result<Answer> {
        let key = (qname.clone(), qtype);
        let cell = {
            let mut inflight = self.inflight.lock().expect("inflight lock");
            if inflight.contains_key(&key) {
                Counters::bump(&self.counters.coalesced);
            }
            inflight.entry(key.clone()).or_default().clone()
        };
        // Removes the entry once the result is in, or when the last caller
        // waiting on it goes away (a cancelled request must not leave an
        // orphaned entry behind). If the task doing the work is cancelled
        // while others wait, one of the waiters takes over.
        let guard = InflightGuard {
            map: &self.inflight,
            key,
            cell: Some(cell),
        };
        let result = guard
            .cell
            .as_ref()
            .expect("taken on drop only")
            .get_or_init(|| async {
                let mut ctx = Ctx {
                    refresh: refresh.then(|| (qname.clone(), qtype)),
                    ..Ctx::default()
                };
                self.resolve_inner(qname, qtype, true, 0, &mut ctx)
                    .await
                    .map_err(|e| e.to_string())
            })
            .await
            .clone();
        result.map_err(Error::Resolve)
    }

    pub(crate) fn resolve_inner<'a>(
        &'a self,
        qname: String,
        qtype: RecordType,
        validate: bool,
        depth: u32,
        ctx: &'a mut Ctx,
    ) -> BoxFut<'a, Result<Answer>> {
        Box::pin(async move {
            if depth > MAX_DEPTH {
                ctx.exhausted = true;
                return Err(Error::Resolve("resolution nested too deeply".into()));
            }
            let validate = validate && self.config.dnssec_validation;
            let refresh = ctx
                .refresh
                .take_if(|(n, t)| *n == qname && *t == qtype)
                .is_some();
            if !refresh
                && let Some(hit) = self.cache.get(&qname, qtype)
                && (!validate || hit.security != Security::Indeterminate)
            {
                return Ok(hit);
            }
            if validate
                && !refresh
                && self.config.aggressive_nsec
                && let Some(synth) = self.nsec_cache.lookup(&qname, qtype)
            {
                tracing::debug!(qname = %name::fqdn(&qname), %qtype, rcode = %synth.rcode, "synthesized from cached NSEC");
                Counters::bump(&self.counters.nsec_synthesized);
                return Ok(synth);
            }

            let fetched = self.fetch(&qname, qtype, depth, ctx).await?;
            let answer = self
                .assemble(&qname, qtype, fetched, validate, depth, ctx)
                .await?;
            tracing::debug!(
                qname = %name::fqdn(&qname), %qtype, rcode = %answer.rcode,
                security = %answer.security, "resolved"
            );
            if !(ctx.exhausted && answer.security == Security::Bogus) {
                self.cache.insert(&qname, qtype, answer.clone());
            }
            if validate && self.config.aggressive_nsec {
                self.nsec_cache.insert(&answer);
            }
            Ok(answer)
        })
    }

    async fn fetch(
        &self,
        qname: &str,
        qtype: RecordType,
        depth: u32,
        ctx: &mut Ctx,
    ) -> Result<Fetched> {
        if !self.config.forwarders.is_empty() {
            let servers: Vec<SocketAddr> = self.config.forwarders.iter().map(|f| f.addr).collect();
            let msg = self
                .query_servers(&servers, qname, qtype, true, ctx)
                .await?;
            return Ok(Fetched { msg, zone: None });
        }
        self.iterate(qname, qtype, depth, ctx).await
    }

    /// Asks `servers`, best first by round-trip time, until one gives a
    /// usable answer. When a server is slow to answer, the next one is asked
    /// in parallel (up to `MAX_PARALLEL` at once) and the first good reply
    /// wins.
    async fn query_servers(
        &self,
        servers: &[SocketAddr],
        qname: &str,
        qtype: RecordType,
        recursion_desired: bool,
        ctx: &mut Ctx,
    ) -> Result<Message> {
        let order = self.servers.order(servers);
        let limit = if recursion_desired {
            order.len()
        } else {
            SERVERS_PER_STEP
        };
        let opts = QueryOptions {
            recursion_desired,
            dnssec_ok: self.config.dnssec_validation,
            // We validate ourselves, so ask forwarders for unvalidated data.
            checking_disabled: recursion_desired && self.config.dnssec_validation,
            timeout: self.config.query_timeout,
        };

        let mut next = order.into_iter().take(limit).peekable();
        let mut set: JoinSet<(SocketAddr, Duration, Result<Message>)> = JoinSet::new();
        let mut started: Vec<(SocketAddr, Instant)> = Vec::new();
        let mut last_err = Error::Resolve("no name servers to ask".into());
        loop {
            if set.is_empty() {
                let Some(server) = next.next() else {
                    return Err(last_err);
                };
                self.start_query(&mut set, &mut started, server, qname, qtype, opts, ctx)?;
            }
            let hedge = match (started.last(), next.peek()) {
                (Some(&(last, _)), Some(_)) if set.len() < MAX_PARALLEL => {
                    Some(self.servers.hedge_delay(last, opts.timeout))
                }
                _ => None,
            };
            let done = tokio::select! {
                done = set.join_next() => done,
                _ = tokio::time::sleep(hedge.unwrap_or_default()), if hedge.is_some() => {
                    let server = next.next().expect("peeked");
                    tracing::debug!(%server, "upstream slow, asking another server in parallel");
                    Counters::bump(&self.counters.upstream_hedged);
                    self.start_query(&mut set, &mut started, server, qname, qtype, opts, ctx)?;
                    continue;
                }
            };
            let Some(done) = done else { continue };
            let (server, rtt, result) = match done {
                Ok(done) => done,
                Err(e) => {
                    last_err = Error::Resolve(format!("upstream query task failed: {e}"));
                    continue;
                }
            };
            started.retain(|&(s, _)| s != server);
            match result {
                Ok(resp) if matches!(resp.rcode(), Rcode::NOERROR | Rcode::NXDOMAIN) => {
                    self.servers.success(server, rtt);
                    // The servers still running were slower than this one.
                    for (other, since) in started {
                        self.servers.outrun(other, since.elapsed());
                    }
                    return Ok(resp);
                }
                Ok(resp) => {
                    Counters::bump(&self.counters.upstream_failures);
                    self.servers.failure(server, rtt);
                    tracing::debug!(%server, rcode = %resp.rcode(), "upstream error");
                    last_err = Error::Resolve(format!("{server} answered {}", resp.rcode()));
                }
                Err(e) => {
                    Counters::bump(&self.counters.upstream_failures);
                    self.servers.failure(server, rtt);
                    tracing::debug!(%server, error = %e, "upstream query failed");
                    last_err = e;
                }
            }
            // A failure moves on to the next server at once.
            if let Some(server) = next.next() {
                self.start_query(&mut set, &mut started, server, qname, qtype, opts, ctx)?;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn start_query(
        &self,
        set: &mut JoinSet<(SocketAddr, Duration, Result<Message>)>,
        started: &mut Vec<(SocketAddr, Instant)>,
        server: SocketAddr,
        qname: &str,
        qtype: RecordType,
        opts: QueryOptions,
        ctx: &mut Ctx,
    ) -> Result<()> {
        ctx.queries += 1;
        if ctx.queries > self.config.max_queries_per_request {
            ctx.exhausted = true;
            return Err(Error::Resolve("query budget exhausted".into()));
        }
        Counters::bump(&self.counters.upstream_queries);
        let qname = qname.to_string();
        started.push((server, Instant::now()));
        let encrypted = opts
            .recursion_desired
            .then(|| {
                self.config
                    .forwarders
                    .iter()
                    .find(|f| f.addr == server && f.protocol != Protocol::Plain)
            })
            .flatten()
            .cloned()
            .zip(self.encrypted.clone());
        set.spawn(async move {
            let start = Instant::now();
            let result = match encrypted {
                Some((upstream, client)) => {
                    let msg = client::build_query(&qname, qtype, &opts, true);
                    client.query(&upstream, &msg, opts.timeout).await
                }
                None => client::query(server, &qname, qtype, opts).await,
            };
            (server, start.elapsed(), result)
        });
        Ok(())
    }

    /// Walks down the delegation tree from the closest known zone cut.
    ///
    /// With QNAME minimisation (RFC 9156), each zone's servers are asked
    /// about one more label of the name (type A) until they refer us
    /// further down; only the servers of the zone that holds the name see
    /// it whole. Servers that answer such queries with NXDOMAIN or an error
    /// are asked the full question instead.
    async fn iterate(
        &self,
        qname: &str,
        qtype: RecordType,
        depth: u32,
        ctx: &mut Ctx,
    ) -> Result<Fetched> {
        // DS records live in the parent zone, so start above the name.
        let start = if qtype == RecordType::DS {
            name::parent(qname).unwrap_or_default()
        } else {
            qname.to_string()
        };
        let (mut zone, mut servers) = self.closest_delegation(&start);
        let mut minimise = self.config.qname_minimisation;
        let mut minimised = 0;
        // The deepest name on the way to qname known to be inside `zone`.
        let mut known = zone.clone();

        for _ in 0..MAX_REFERRALS {
            let step = (minimise && minimised < MAX_MINIMISE_QUERIES)
                .then(|| name::suffix(qname, name::label_count(&known) + 1))
                .filter(|next| next != qname);
            let (ask, ask_type) = match &step {
                Some(next) => (next.as_str(), RecordType::A),
                None => (qname, qtype),
            };
            let mut msg = match self
                .query_servers(&servers, ask, ask_type, false, ctx)
                .await
            {
                Ok(msg) => msg,
                Err(e) if step.is_some() => {
                    tracing::debug!(zone = %name::fqdn(&zone), error = %e, "minimised query failed, sending the full name");
                    minimise = false;
                    continue;
                }
                Err(e) => return Err(e),
            };
            scrub(&mut msg, &zone);

            if let Some(next) = step {
                minimised += 1;
                match referral_cut(&msg, qname, &zone) {
                    // Some servers volunteer a deeper referral; a DS question
                    // must not follow one into the child zone itself.
                    Some(cut) if !(qtype == RecordType::DS && cut == qname) => {}
                    Some(_) => {
                        minimise = false;
                        continue;
                    }
                    // The name exists inside this zone: one label deeper.
                    None if msg.rcode() == Rcode::NOERROR => {
                        known = next;
                        continue;
                    }
                    // NXDOMAIN for a name on the way: either it's true (and
                    // the full question proves it, with DNSSEC) or the server
                    // mishandles empty non-terminals. Ask the full question.
                    None => {
                        minimise = false;
                        continue;
                    }
                }
            } else if msg.rcode() == Rcode::NXDOMAIN || answers_question(&msg, qname, qtype) {
                return Ok(Fetched {
                    msg,
                    zone: Some(zone),
                });
            }
            let Some(cut) = referral_cut(&msg, qname, &zone) else {
                // NODATA (or a lame server, which looks the same to us).
                return Ok(Fetched {
                    msg,
                    zone: Some(zone),
                });
            };
            if qtype == RecordType::DS && cut == qname {
                // The parent answered with a referral to the child itself:
                // the DS RRset (or its denial) is in the authority section.
                return Ok(Fetched {
                    msg: ds_from_referral(msg, qname),
                    zone: Some(zone),
                });
            }

            let ns: Vec<&Record> = msg
                .authorities
                .iter()
                .filter(|r| r.name == cut && r.rtype() == RecordType::NS)
                .collect();
            let ns_ttl = ns.iter().map(|r| r.ttl).min().unwrap_or(0);
            let mut ns_names: Vec<String> = ns
                .iter()
                .filter_map(|r| r.rdata.target_name().map(str::to_string))
                .collect();

            let mut addrs = self.glue_addresses(&msg, &ns_names);
            if addrs.is_empty() {
                ns_names.shuffle(&mut rand::rng());
                for ns_name in ns_names.iter().take(3) {
                    if name::is_subdomain(ns_name, &cut) {
                        continue; // in-bailiwick server without glue: unusable
                    }
                    match self
                        .resolve_inner(ns_name.clone(), RecordType::A, false, depth + 1, ctx)
                        .await
                    {
                        Ok(a) => addrs.extend(a.answers.iter().filter_map(|r| match r.rdata {
                            RData::A(ip) => {
                                Some(SocketAddr::new(IpAddr::V4(ip), self.config.upstream_port))
                            }
                            _ => None,
                        })),
                        Err(e) => {
                            tracing::debug!(ns = %ns_name, error = %e, "cannot resolve name server")
                        }
                    }
                    if !addrs.is_empty() {
                        break;
                    }
                }
            }
            if addrs.is_empty() {
                return Err(Error::Resolve(format!(
                    "no reachable name servers for {}",
                    name::fqdn(&cut)
                )));
            }
            self.remember_delegation(&cut, &addrs, ns_ttl);
            known = cut.clone();
            zone = cut;
            servers = addrs;
        }
        Err(Error::Resolve("too many referrals".into()))
    }

    fn glue_addresses(&self, msg: &Message, ns_names: &[String]) -> Vec<SocketAddr> {
        msg.additionals
            .iter()
            .filter(|r| ns_names.contains(&r.name))
            .filter_map(|r| match r.rdata {
                RData::A(ip) => Some(SocketAddr::new(IpAddr::V4(ip), self.config.upstream_port)),
                RData::AAAA(ip) if self.config.ipv6 => {
                    Some(SocketAddr::new(IpAddr::V6(ip), self.config.upstream_port))
                }
                _ => None,
            })
            .collect()
    }

    fn closest_delegation(&self, qname: &str) -> (String, Vec<SocketAddr>) {
        let now = Instant::now();
        {
            let mut map = self.delegations.lock().expect("delegation lock");
            for zone in name::ancestors(qname) {
                if zone.is_empty() {
                    break;
                }
                if let Some(d) = map.get_mut(&zone)
                    && d.expires > now
                {
                    return (zone, d.servers.clone());
                }
            }
        }
        let roots = self
            .config
            .root_hints
            .iter()
            .filter(|ip| ip.is_ipv4() || self.config.ipv6)
            .map(|ip| SocketAddr::new(*ip, self.config.upstream_port))
            .collect();
        (String::new(), roots)
    }

    fn remember_delegation(&self, zone: &str, servers: &[SocketAddr], ttl: u32) {
        let ttl = ttl.clamp(30, self.config.cache.max_ttl.max(30));
        // Bounded: delegations come from upstream data, and a flood of
        // lookups in random zones must only push out the least used ones.
        self.delegations.lock().expect("delegation lock").insert(
            zone.to_string(),
            Delegation {
                servers: servers.to_vec(),
                expires: Instant::now() + Duration::from_secs(ttl as u64),
            },
        );
    }

    /// Turns an upstream response into an answer: follows CNAME chains,
    /// keeps only records relevant to the question, and validates.
    async fn assemble(
        &self,
        qname: &str,
        qtype: RecordType,
        fetched: Fetched,
        validate: bool,
        depth: u32,
        ctx: &mut Ctx,
    ) -> Result<Answer> {
        let Fetched { msg, zone } = fetched;
        let mut rcode = msg.rcode();

        let relevant = |r: &Record| {
            let rt = r.rtype();
            rt == qtype
                || rt == RecordType::CNAME
                || (qtype == RecordType::ANY && rt != RecordType::RRSIG)
                || matches!(&r.rdata, RData::RRSIG(s)
                    if s.type_covered == qtype || s.type_covered == RecordType::CNAME
                        || qtype == RecordType::ANY)
        };

        let mut answers: Vec<Record> = Vec::new();
        let mut current = qname.to_string();
        let mut seen = vec![current.clone()];
        for _ in 0..MAX_CNAME_CHAIN {
            // A DNAME at an ancestor of the current name (with its
            // signatures) is what vouches for a synthesized CNAME.
            let dname = msg.answers.iter().find(|r| {
                r.rtype() == RecordType::DNAME
                    && r.name != current
                    && name::is_subdomain(&current, &r.name)
            });
            if let Some(d) = dname {
                for r in msg.answers.iter().filter(|r| {
                    r.name == d.name
                        && (r.rtype() == RecordType::DNAME
                            || matches!(&r.rdata, RData::RRSIG(s) if s.type_covered == RecordType::DNAME))
                }) {
                    if !answers.contains(r) {
                        answers.push(r.clone());
                    }
                }
            }
            let here: Vec<&Record> = msg.answers.iter().filter(|r| r.name == current).collect();
            answers.extend(here.iter().filter(|r| relevant(r)).map(|r| (*r).clone()));
            let has_data = here.iter().any(|r| {
                r.rtype() == qtype || (qtype == RecordType::ANY && r.rtype() != RecordType::RRSIG)
            });
            if has_data || qtype == RecordType::CNAME {
                break;
            }
            let mut target = here.iter().find_map(|r| match &r.rdata {
                RData::CNAME(t) => Some(t.clone()),
                _ => None,
            });
            if target.is_none()
                && let Some(d) = dname
                && let RData::DNAME(dt) = &d.rdata
                && let Some(new) = name::dname_substitute(&current, &d.name, dt)
            {
                // The server sent the DNAME without synthesizing the CNAME.
                answers.push(Record::new(
                    current.clone(),
                    d.ttl,
                    RData::CNAME(new.clone()),
                ));
                target = Some(new);
            }
            match target {
                Some(t) if seen.contains(&t) => {
                    return Err(Error::Resolve("CNAME loop".into()));
                }
                Some(t) => {
                    seen.push(t.clone());
                    current = t;
                }
                None => break,
            }
        }

        let ends_in_data = answers.iter().any(|r| {
            r.name == current
                && (r.rtype() == qtype
                    || (qtype == RecordType::ANY && r.rtype() != RecordType::RRSIG))
        });
        let has_soa = msg.authorities.iter().any(|r| r.rtype() == RecordType::SOA);
        // The chain leaves the responding zone: continue resolving the target.
        // Whatever the server says about a name outside its zone (its rcode is
        // about the end of the chain, RFC 6604) doesn't count.
        let left_zone = zone
            .as_deref()
            .is_some_and(|z| !name::is_subdomain(&current, z));
        let chase = current != qname
            && !ends_in_data
            && (left_zone || (rcode == Rcode::NOERROR && !has_soa));
        let negative = !ends_in_data && !chase;

        let mut authorities: Vec<Record> = if negative {
            msg.authorities
                .iter()
                .filter(|r| {
                    matches!(
                        r.rtype(),
                        RecordType::SOA | RecordType::NSEC | RecordType::NSEC3 | RecordType::RRSIG
                    )
                })
                .cloned()
                .collect()
        } else {
            // Positive answers keep NSEC/NSEC3 proofs: a wildcard expansion
            // must come with proof that no closer name exists.
            msg.authorities
                .iter()
                .filter(|r| match &r.rdata {
                    RData::NSEC { .. } | RData::NSEC3(_) => true,
                    RData::RRSIG(s) => {
                        matches!(s.type_covered, RecordType::NSEC | RecordType::NSEC3)
                    }
                    _ => false,
                })
                .cloned()
                .collect()
        };

        let mut security = if validate {
            self.validate_response(
                qtype,
                rcode,
                &answers,
                &authorities,
                &current,
                negative,
                zone.as_deref(),
                depth,
                ctx,
            )
            .await
        } else {
            Security::Indeterminate
        };

        if chase {
            let next = self
                .resolve_inner(current, qtype, validate, depth + 1, ctx)
                .await?;
            answers.extend(next.answers);
            // Added to, not replaced: what is here proves the wildcard
            // expansions in this part of the chain, and validating clients
            // need that too.
            for rec in next.authorities {
                if !authorities.contains(&rec) {
                    authorities.push(rec);
                }
            }
            rcode = next.rcode;
            security = security.and(next.security);
        }

        if security == Security::Secure {
            cap_to_signatures(&mut answers);
            cap_to_signatures(&mut authorities);
        }
        let ede = (security == Security::Bogus).then(|| {
            ctx.bogus_reason
                .clone()
                .unwrap_or_else(|| ExtendedError::new(ExtendedError::DNSSEC_BOGUS, ""))
        });
        Ok(Answer {
            rcode,
            answers,
            authorities,
            security,
            ede,
        })
    }
}

/// Validated records live no longer than their signature allows: neither its
/// original TTL nor its expiration (RFC 4035 section 5.3.3).
fn cap_to_signatures(records: &mut [Record]) {
    let now = rootward_proto::dnssec::now();
    let caps: Vec<(String, RecordType, u32)> = records
        .iter()
        .filter_map(|r| match &r.rdata {
            RData::RRSIG(s) => {
                // An expired signature isn't the one that was validated: a
                // zone may keep it beside a newer one for a while.
                let left = s.expiration.wrapping_sub(now) as i32;
                let cap = r.ttl.min(s.original_ttl).min(left.max(0) as u32);
                (left > 0).then(|| (r.name.clone(), s.type_covered, cap))
            }
            _ => None,
        })
        .collect();
    for r in records {
        let covered = match &r.rdata {
            RData::RRSIG(s) => s.type_covered,
            other => other.rtype(),
        };
        for (_, _, cap) in caps
            .iter()
            .filter(|(n, t, _)| *n == r.name && *t == covered)
        {
            r.ttl = r.ttl.min(*cap);
        }
    }
}

/// Bailiwick rule: a server for `zone` may only tell us about names in
/// `zone`. Everything else is dropped to prevent cache poisoning.
fn scrub(msg: &mut Message, zone: &str) {
    let in_zone = |r: &Record| name::is_subdomain(&r.name, zone);
    msg.answers.retain(in_zone);
    msg.authorities.retain(in_zone);
    msg.additionals.retain(in_zone);
}

fn answers_question(msg: &Message, qname: &str, qtype: RecordType) -> bool {
    msg.answers.iter().any(|r| {
        r.name == qname
            && (r.rtype() == qtype || r.rtype() == RecordType::CNAME || qtype == RecordType::ANY)
    })
}

/// The delegated zone if `msg` is a referral further down towards `qname`.
fn referral_cut(msg: &Message, qname: &str, zone: &str) -> Option<String> {
    if !msg.answers.is_empty() || msg.rcode() != Rcode::NOERROR {
        return None;
    }
    msg.authorities
        .iter()
        .filter(|r| r.rtype() == RecordType::NS)
        .map(|r| r.name.as_str())
        .filter(|cut| {
            *cut != zone && name::is_subdomain(cut, zone) && name::is_subdomain(qname, cut)
        })
        .max_by_key(|cut| name::label_count(cut))
        .map(str::to_string)
}

fn ds_from_referral(msg: Message, qname: &str) -> Message {
    let covers = |r: &Record, types: &[RecordType]| match &r.rdata {
        RData::RRSIG(s) => types.contains(&s.type_covered),
        other => types.contains(&other.rtype()),
    };
    let answers = msg
        .authorities
        .iter()
        .filter(|r| r.name == qname && covers(r, &[RecordType::DS]))
        .cloned()
        .collect();
    let authorities = msg
        .authorities
        .iter()
        .filter(|r| covers(r, &[RecordType::NSEC, RecordType::NSEC3]))
        .cloned()
        .collect();
    Message {
        answers,
        authorities,
        additionals: Vec::new(),
        ..msg
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn rec(name: &str, rdata: RData) -> Record {
        Record::new(name, 300, rdata)
    }

    #[test]
    fn scrub_drops_out_of_bailiwick_records() {
        let mut msg = Message::default();
        msg.answers
            .push(rec("www.example.com", RData::A(Ipv4Addr::LOCALHOST)));
        msg.answers
            .push(rec("www.bank.com", RData::A(Ipv4Addr::LOCALHOST)));
        msg.additionals
            .push(rec("evilexample.com", RData::A(Ipv4Addr::LOCALHOST)));
        scrub(&mut msg, "example.com");
        assert_eq!(msg.answers.len(), 1);
        assert!(msg.additionals.is_empty());
    }

    #[test]
    fn referrals_must_go_down_towards_the_name() {
        let mut msg = Message::default();
        msg.authorities
            .push(rec("com", RData::NS("a.gtld-servers.net".into())));
        assert_eq!(
            referral_cut(&msg, "www.example.com", "").as_deref(),
            Some("com")
        );
        // Upward or sideways referrals are rejected.
        assert_eq!(referral_cut(&msg, "www.example.com", "com"), None);
        assert_eq!(referral_cut(&msg, "www.example.org", ""), None);
    }

    /// A forwarder that answers slowly and counts the queries it gets.
    async fn slow_forwarder(count: Arc<std::sync::atomic::AtomicUsize>) -> SocketAddr {
        let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            loop {
                let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
                    continue;
                };
                let Ok(query) = Message::from_bytes(&buf[..len]) else {
                    continue;
                };
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let socket = socket.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    let mut resp = Message::response_to(&query);
                    resp.header.recursion_available = true;
                    let q = &query.questions[0];
                    resp.answers.push(Record::new(
                        q.name.clone(),
                        300,
                        RData::A(Ipv4Addr::LOCALHOST),
                    ));
                    let _ = socket.send_to(&resp.to_bytes(4096).unwrap(), peer).await;
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn concurrent_identical_queries_are_coalesced() {
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let forwarder = slow_forwarder(count.clone()).await;
        let resolver = Arc::new(Resolver::new(ResolverConfig {
            forwarders: vec![forwarder.into()],
            dnssec_validation: false,
            ..ResolverConfig::default()
        }));
        let mut tasks = Vec::new();
        for _ in 0..25 {
            let r = resolver.clone();
            tasks.push(tokio::spawn(async move {
                r.resolve("same.test", RecordType::A).await
            }));
        }
        for t in tasks {
            assert_eq!(t.await.unwrap().unwrap().answers.len(), 1);
        }
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(resolver.inflight.lock().unwrap().is_empty());
        let stats = resolver.stats();
        assert_eq!((stats.upstream_queries, stats.coalesced), (1, 24));

        // Different questions are not merged.
        let (a, b) = tokio::join!(
            resolver.resolve("one.test", RecordType::A),
            resolver.resolve("two.test", RecordType::A)
        );
        assert!(a.is_ok() && b.is_ok());
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 3);
    }

    /// A forwarder that answers at once.
    async fn fast_forwarder() -> SocketAddr {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            loop {
                let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
                    continue;
                };
                let Ok(query) = Message::from_bytes(&buf[..len]) else {
                    continue;
                };
                let mut resp = Message::response_to(&query);
                resp.header.recursion_available = true;
                let q = &query.questions[0];
                resp.answers.push(Record::new(
                    q.name.clone(),
                    300,
                    RData::A(Ipv4Addr::LOCALHOST),
                ));
                let _ = socket.send_to(&resp.to_bytes(4096).unwrap(), peer).await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn learns_to_avoid_a_dead_server() {
        // Bound but never read: queries to it time out.
        let dead = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = Resolver::new(ResolverConfig {
            forwarders: vec![
                dead.local_addr().unwrap().into(),
                fast_forwarder().await.into(),
            ],
            dnssec_validation: false,
            ..ResolverConfig::default()
        });
        let mut slow = 0;
        for i in 0..20 {
            let start = Instant::now();
            let answer = resolver.resolve(&format!("n{i}.test"), RecordType::A).await;
            assert!(answer.is_ok());
            let took = start.elapsed();
            assert!(
                took < Duration::from_millis(1000),
                "query {i} took {took:?}"
            );
            if took > Duration::from_millis(100) {
                slow += 1;
            }
        }
        // Asking the dead server first costs one hedge delay, once: after
        // that its measured round trip keeps it behind the live server.
        assert!(slow <= 1, "{slow} slow queries");
        assert!(resolver.stats().upstream_hedged <= 1);
    }

    #[tokio::test]
    async fn a_failing_server_moves_on_at_once() {
        // Answers every query with REFUSED.
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let refusing = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
                let Ok(query) = Message::from_bytes(&buf[..len]) else {
                    continue;
                };
                let mut resp = Message::response_to(&query);
                resp.set_rcode(Rcode::REFUSED);
                let _ = socket.send_to(&resp.to_bytes(4096).unwrap(), peer).await;
            }
        });
        let resolver = Resolver::new(ResolverConfig {
            forwarders: vec![refusing.into(), fast_forwarder().await.into()],
            dnssec_validation: false,
            ..ResolverConfig::default()
        });
        for i in 0..5 {
            let start = Instant::now();
            assert!(
                resolver
                    .resolve(&format!("r{i}.test"), RecordType::A)
                    .await
                    .is_ok()
            );
            assert!(start.elapsed() < Duration::from_millis(200));
        }
        assert_eq!(resolver.stats().upstream_hedged, 0);
    }

    /// A forwarder that answers with TTL 300 until `down` is set, then
    /// stops answering. Counts the queries it gets.
    async fn flaky_forwarder(
        down: Arc<std::sync::atomic::AtomicBool>,
        count: Arc<std::sync::atomic::AtomicUsize>,
    ) -> SocketAddr {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
                let Ok(query) = Message::from_bytes(&buf[..len]) else {
                    continue;
                };
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if down.load(std::sync::atomic::Ordering::SeqCst) {
                    continue;
                }
                let mut resp = Message::response_to(&query);
                let q = &query.questions[0];
                resp.answers.push(Record::new(
                    q.name.clone(),
                    300,
                    RData::A(Ipv4Addr::LOCALHOST),
                ));
                let _ = socket.send_to(&resp.to_bytes(4096).unwrap(), peer).await;
            }
        });
        addr
    }

    fn cached(ttl: u32) -> Answer {
        Answer {
            rcode: Rcode::NOERROR,
            answers: vec![Record::new(
                "x.test",
                ttl,
                RData::A(Ipv4Addr::new(192, 0, 2, 1)),
            )],
            authorities: vec![],
            security: Security::Indeterminate,
            ede: None,
        }
    }

    #[tokio::test]
    async fn serves_stale_answers_when_upstream_fails() {
        let down = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let resolver = Resolver::new(ResolverConfig {
            forwarders: vec![flaky_forwarder(down, count).await.into()],
            dnssec_validation: false,
            query_timeout: Duration::from_millis(100),
            ..ResolverConfig::default()
        });
        // Expired five minutes ago.
        let ago = Instant::now() - Duration::from_secs(600);
        resolver
            .cache
            .insert_at("x.test", RecordType::A, cached(300), ago);
        let stale = resolver.resolve("x.test", RecordType::A).await.unwrap();
        assert_eq!(stale.answers[0].ttl, crate::cache::STALE_ANSWER_TTL);
        assert_eq!(stale.ede.unwrap().code, ExtendedError::STALE_ANSWER);
        assert_eq!(resolver.stats().stale_served, 1);
        // Nothing to fall back on: the failure stands.
        assert!(resolver.resolve("y.test", RecordType::A).await.is_err());
    }

    #[tokio::test]
    async fn prefetches_answers_close_to_expiry() {
        let down = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let resolver = Resolver::new(ResolverConfig {
            forwarders: vec![flaky_forwarder(down, count.clone()).await.into()],
            dnssec_validation: false,
            ..ResolverConfig::default()
        })
        .into_shared();
        // 95 of 100 seconds gone.
        let ago = Instant::now() - Duration::from_secs(95);
        resolver
            .cache
            .insert_at("x.test", RecordType::A, cached(100), ago);
        let hit = resolver.resolve("x.test", RecordType::A).await.unwrap();
        assert!(
            hit.answers[0].ttl <= 5,
            "the cached answer is served at once"
        );
        for _ in 0..50 {
            if resolver.cache.get("x.test", RecordType::A).unwrap().answers[0].ttl > 100 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let refreshed = resolver.cache.get("x.test", RecordType::A).unwrap();
        assert!(
            refreshed.answers[0].ttl > 100,
            "refreshed in the background"
        );
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(resolver.stats().prefetches, 1);
        assert_eq!(resolver.stats().cache_hits, 1);
    }

    #[tokio::test]
    async fn a_cancelled_lookup_leaves_nothing_behind() {
        let forwarder = slow_forwarder(Arc::default()).await;
        let resolver = Arc::new(Resolver::new(ResolverConfig {
            forwarders: vec![forwarder.into()],
            dnssec_validation: false,
            ..ResolverConfig::default()
        }));
        let r = resolver.clone();
        let task = tokio::spawn(async move { r.resolve("x.test", RecordType::A).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        task.abort();
        assert!(task.await.is_err());
        assert!(resolver.inflight.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_cancelled_leader_is_replaced() {
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let forwarder = slow_forwarder(count.clone()).await;
        let resolver = Arc::new(Resolver::new(ResolverConfig {
            forwarders: vec![forwarder.into()],
            dnssec_validation: false,
            ..ResolverConfig::default()
        }));
        let leader = {
            let r = resolver.clone();
            tokio::spawn(async move { r.resolve("x.test", RecordType::A).await })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        let follower = {
            let r = resolver.clone();
            tokio::spawn(async move { r.resolve("x.test", RecordType::A).await })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        leader.abort();
        assert!(
            follower.await.unwrap().is_ok(),
            "the waiter finishes the work"
        );
    }
}
