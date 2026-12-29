//! Iterative (or forwarding) resolution with bailiwick checking.

mod assemble;
mod config;
mod context;
mod iterate;
mod response;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Instant;

use rootward_proto::dnssec::{Security, anchors};
use rootward_proto::rdata::Ds;
use rootward_proto::{Error, Message, RecordType, Result, name};

use crate::aggressive::NsecCache;
use crate::cache::{Cache, CachedAnswer};
use crate::encrypted::{EncryptedClient, Protocol};
use crate::lru::Lru;
use crate::servers::ServerStats;
use crate::stats::{Counters, Stats};
use crate::validator::ZoneTrust;

pub use config::{ROOT_HINTS, ResolverConfig};
pub(crate) use context::Ctx;

/// The answer to a question, as produced by the resolver.
pub type Answer = CachedAnswer;

pub(crate) type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

const MAX_DEPTH: u32 = 16;
const MAX_DELEGATIONS: usize = 10_000;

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
}
