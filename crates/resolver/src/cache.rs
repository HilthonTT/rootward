//! In-memory answer cache with TTL decay, negative caching (RFC 2308) and
//! bounded size.
//!
//! The cache is split into shards, each behind its own lock and each evicting
//! its least recently used answer when full, so lookups on different names
//! don't contend and no insert ever scans the whole cache.

use std::hash::{BuildHasher, RandomState};
use std::sync::Mutex;
use std::time::Instant;

use rootward_proto::dnssec::Security;
use rootward_proto::{ExtendedError, Rcode, Record, RecordType};

use crate::lru::Lru;

/// Upper bound on the number of shards (fewer when the cache is tiny).
const MAX_SHARDS: usize = 16;

#[derive(Clone, Debug)]
pub struct CacheConfig {
    pub max_entries: usize,
    /// Upper bound for positive answers, in seconds.
    pub max_ttl: u32,
    /// Lower bound, so very short TTLs don't defeat the cache.
    pub min_ttl: u32,
    /// Upper bound for NXDOMAIN/NODATA answers.
    pub max_negative_ttl: u32,
    /// Upper bound for answers that failed DNSSEC validation.
    pub max_bogus_ttl: u32,
    /// How long past expiry an answer is kept to be served when upstream
    /// servers can't be reached (RFC 8767). 0 disables serve-stale.
    pub stale_ttl: u32,
    /// Refresh popular answers in the background shortly before they
    /// expire.
    pub prefetch: bool,
}

impl Default for CacheConfig {
    fn default() -> Self {
        CacheConfig {
            max_entries: 100_000,
            max_ttl: 86_400,
            min_ttl: 0,
            max_negative_ttl: 3_600,
            max_bogus_ttl: 60,
            stale_ttl: 86_400,
            prefetch: true,
        }
    }
}

/// A complete answer to one question, as served to clients.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachedAnswer {
    pub rcode: Rcode,
    pub answers: Vec<Record>,
    pub authorities: Vec<Record>,
    pub security: Security,
    /// Why the answer is what it is (RFC 8914), e.g. why it is bogus.
    pub ede: Option<ExtendedError>,
}

/// TTL of a stale answer as served (RFC 8767 section 4 suggests 30 s).
pub const STALE_ANSWER_TTL: u32 = 30;
/// Answers live this long at least to be worth prefetching.
const MIN_PREFETCH_TTL: u32 = 10;

struct Entry {
    answer: CachedAnswer,
    stored: Instant,
    ttl: u32,
    /// A background refresh was already started for this entry.
    prefetching: bool,
}

/// A fresh cache hit.
pub struct Hit {
    pub answer: CachedAnswer,
    /// The answer is close to expiry, and this caller is the one to refresh
    /// it (only one caller per entry is told so).
    pub prefetch: bool,
}

type Shard = Lru<(String, RecordType), Entry>;

pub struct Cache {
    config: CacheConfig,
    hasher: RandomState,
    shards: Box<[Mutex<Shard>]>,
}

impl Cache {
    pub fn new(config: CacheConfig) -> Cache {
        let max = config.max_entries.max(1);
        let count = max.min(MAX_SHARDS);
        // Spread the capacity so the shards add up to exactly max_entries.
        let shards = (0..count)
            .map(|i| Mutex::new(Lru::new(max / count + usize::from(i < max % count))))
            .collect();
        Cache {
            config,
            hasher: RandomState::new(),
            shards,
        }
    }

    fn shard(&self, name: &str, qtype: RecordType) -> std::sync::MutexGuard<'_, Shard> {
        let idx = self.hasher.hash_one((name, qtype)) as usize % self.shards.len();
        self.shards[idx].lock().expect("cache lock")
    }

    pub fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.lock().expect("cache lock").len())
            .sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear(&self) {
        for shard in self.shards.iter() {
            shard.lock().expect("cache lock").clear();
        }
    }

    /// Looks up an unexpired answer; record TTLs are decremented by the
    /// time spent in the cache.
    pub fn get(&self, name: &str, qtype: RecordType) -> Option<CachedAnswer> {
        self.lookup(name, qtype, false).map(|hit| hit.answer)
    }

    /// Like [`Cache::get`], but also says when the answer should be
    /// refreshed in the background: in the last tenth of its lifetime, once.
    pub fn get_for_prefetch(&self, name: &str, qtype: RecordType) -> Option<Hit> {
        self.lookup(name, qtype, self.config.prefetch)
    }

    fn lookup(&self, name: &str, qtype: RecordType, claim_prefetch: bool) -> Option<Hit> {
        let mut shard = self.shard(name, qtype);
        let key = (name.to_string(), qtype);
        let entry = shard.get_mut(&key)?;
        let elapsed = entry.stored.elapsed().as_secs() as u32;
        if elapsed >= entry.ttl {
            // Expired answers stay for serve-stale, within limits.
            let keep = entry.answer.security != Security::Bogus
                && elapsed - entry.ttl < self.config.stale_ttl;
            if !keep {
                shard.remove(&key);
            }
            return None;
        }
        let remaining = entry.ttl - elapsed;
        let prefetch = claim_prefetch
            && !entry.prefetching
            && entry.ttl >= MIN_PREFETCH_TTL
            && remaining * 10 <= entry.ttl;
        if prefetch {
            entry.prefetching = true;
        }
        let mut answer = entry.answer.clone();
        for rec in answer
            .answers
            .iter_mut()
            .chain(answer.authorities.iter_mut())
        {
            rec.ttl = rec.ttl.saturating_sub(elapsed).min(remaining);
        }
        Some(Hit { answer, prefetch })
    }

    /// An expired answer still inside the serve-stale window, for when
    /// fresh data can't be had (RFC 8767). Its records get a short TTL.
    pub fn get_stale(&self, name: &str, qtype: RecordType) -> Option<CachedAnswer> {
        let mut shard = self.shard(name, qtype);
        let entry = shard.get_mut(&(name.to_string(), qtype))?;
        let elapsed = entry.stored.elapsed().as_secs() as u32;
        let stale = elapsed >= entry.ttl
            && elapsed - entry.ttl < self.config.stale_ttl
            && entry.answer.security != Security::Bogus;
        if !stale {
            return None;
        }
        let mut answer = entry.answer.clone();
        for rec in answer
            .answers
            .iter_mut()
            .chain(answer.authorities.iter_mut())
        {
            rec.ttl = STALE_ANSWER_TTL;
        }
        answer.ede = Some(ExtendedError::new(ExtendedError::STALE_ANSWER, ""));
        Some(answer)
    }

    /// Stores an answer. The cache lifetime is derived from the records
    /// (or the SOA for negative answers) and clamped by the configuration.
    pub fn insert(&self, name: &str, qtype: RecordType, answer: CachedAnswer) {
        self.insert_at(name, qtype, answer, Instant::now());
    }

    /// Stores an answer as if it had arrived at `stored` (for tests).
    pub(crate) fn insert_at(
        &self,
        name: &str,
        qtype: RecordType,
        answer: CachedAnswer,
        stored: Instant,
    ) {
        let Some(ttl) = self.ttl_for(&answer) else {
            return;
        };
        if ttl == 0 {
            return;
        }
        self.shard(name, qtype).insert(
            (name.to_string(), qtype),
            Entry {
                answer,
                stored,
                ttl,
                prefetching: false,
            },
        );
    }

    fn ttl_for(&self, answer: &CachedAnswer) -> Option<u32> {
        if !matches!(answer.rcode, Rcode::NOERROR | Rcode::NXDOMAIN) {
            return None;
        }
        let records = answer
            .answers
            .iter()
            .map(|r| r.ttl.min(self.config.max_ttl))
            .min();
        // RFC 2308: negative TTL is min(SOA TTL, SOA MINIMUM).
        let negative = answer.authorities.iter().find_map(|r| match &r.rdata {
            rootward_proto::RData::SOA(s) => {
                Some(r.ttl.min(s.minimum).min(self.config.max_negative_ttl))
            }
            _ => None,
        });
        let ttl = match (records, negative) {
            // A CNAME chain ending in a negative answer: both parts expire.
            (Some(records), Some(negative)) => records.min(negative),
            (Some(records), None) if answer.rcode == Rcode::NOERROR => records,
            (None, Some(negative)) => negative,
            _ => return None,
        };
        let ttl = ttl.max(self.config.min_ttl);
        Some(if answer.security == Security::Bogus {
            ttl.min(self.config.max_bogus_ttl)
        } else {
            ttl
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use rootward_proto::RData;
    use rootward_proto::rdata::Soa;

    use super::*;

    fn positive(ttl: u32) -> CachedAnswer {
        CachedAnswer {
            rcode: Rcode::NOERROR,
            answers: vec![Record::new("a.test", ttl, RData::A(Ipv4Addr::LOCALHOST))],
            authorities: vec![],
            security: Security::Insecure,
            ede: None,
        }
    }

    #[test]
    fn stores_and_expires() {
        let cache = Cache::new(CacheConfig::default());
        cache.insert("a.test", RecordType::A, positive(300));
        assert!(cache.get("a.test", RecordType::A).is_some());
        assert!(cache.get("a.test", RecordType::AAAA).is_none());

        cache.insert("b.test", RecordType::A, positive(0));
        assert!(
            cache.get("b.test", RecordType::A).is_none(),
            "TTL 0 is not cached"
        );
    }

    #[test]
    fn negative_ttl_uses_soa_minimum() {
        let cache = Cache::new(CacheConfig::default());
        let soa = Record::new(
            "test",
            3600,
            RData::SOA(Soa {
                mname: "ns.test".into(),
                rname: "h.test".into(),
                serial: 1,
                refresh: 1,
                retry: 1,
                expire: 1,
                minimum: 30,
            }),
        );
        let answer = CachedAnswer {
            rcode: Rcode::NXDOMAIN,
            answers: vec![],
            authorities: vec![soa],
            security: Security::Insecure,
            ede: None,
        };
        assert_eq!(cache.ttl_for(&answer), Some(30));

        let no_soa = CachedAnswer {
            authorities: vec![],
            ..answer
        };
        assert_eq!(cache.ttl_for(&no_soa), None, "negative answers need an SOA");
    }

    #[test]
    fn negative_answers_behind_a_cname_use_the_shortest_ttl() {
        let cache = Cache::new(CacheConfig::default());
        let answer = |rcode, cname_ttl, minimum| CachedAnswer {
            rcode,
            answers: vec![Record::new(
                "a.test",
                cname_ttl,
                RData::CNAME("b.test".into()),
            )],
            authorities: vec![Record::new(
                "test",
                3600,
                RData::SOA(Soa {
                    mname: "ns.test".into(),
                    rname: "h.test".into(),
                    serial: 1,
                    refresh: 1,
                    retry: 1,
                    expire: 1,
                    minimum,
                }),
            )],
            security: Security::Insecure,
            ede: None,
        };
        // NODATA: no longer than the SOA allows.
        assert_eq!(cache.ttl_for(&answer(Rcode::NOERROR, 86_400, 60)), Some(60));
        // NXDOMAIN: no longer than the CNAME lives.
        assert_eq!(cache.ttl_for(&answer(Rcode::NXDOMAIN, 5, 3600)), Some(5));
    }

    #[test]
    fn bogus_and_max_ttl_are_capped() {
        let cache = Cache::new(CacheConfig::default());
        assert_eq!(cache.ttl_for(&positive(1_000_000)), Some(86_400));
        let bogus = CachedAnswer {
            security: Security::Bogus,
            ..positive(3600)
        };
        assert_eq!(cache.ttl_for(&bogus), Some(60));
    }

    #[test]
    fn evicts_when_full() {
        let cache = Cache::new(CacheConfig {
            max_entries: 10,
            ..CacheConfig::default()
        });
        for i in 0..25 {
            cache.insert(&format!("n{i}.test"), RecordType::A, positive(300 + i));
        }
        assert!(cache.len() <= 10);
        assert!(
            cache.get("n24.test", RecordType::A).is_some(),
            "newest entry kept"
        );
    }

    fn ago(secs: u64) -> Instant {
        Instant::now() - std::time::Duration::from_secs(secs)
    }

    #[test]
    fn serves_stale_answers_within_the_window() {
        let cache = Cache::new(CacheConfig {
            stale_ttl: 600,
            ..CacheConfig::default()
        });
        cache.insert_at("a.test", RecordType::A, positive(300), ago(400));
        assert!(cache.get("a.test", RecordType::A).is_none(), "expired");
        let stale = cache.get_stale("a.test", RecordType::A).unwrap();
        assert_eq!(stale.answers[0].ttl, STALE_ANSWER_TTL);
        assert_eq!(stale.ede.unwrap().code, ExtendedError::STALE_ANSWER);

        // Fresh answers aren't stale; too old ones are gone.
        cache.insert("b.test", RecordType::A, positive(300));
        assert!(cache.get_stale("b.test", RecordType::A).is_none());
        cache.insert_at("c.test", RecordType::A, positive(300), ago(1000));
        assert!(cache.get_stale("c.test", RecordType::A).is_none());
        assert!(cache.get("c.test", RecordType::A).is_none());
        assert!(cache.get_stale("c.test", RecordType::A).is_none());

        // Bogus answers are never served stale.
        let bogus = CachedAnswer {
            security: Security::Bogus,
            ..positive(30)
        };
        cache.insert_at("d.test", RecordType::A, bogus, ago(100));
        assert!(cache.get_stale("d.test", RecordType::A).is_none());

        let off = Cache::new(CacheConfig {
            stale_ttl: 0,
            ..CacheConfig::default()
        });
        off.insert_at("a.test", RecordType::A, positive(300), ago(301));
        assert!(off.get_stale("a.test", RecordType::A).is_none());
    }

    #[test]
    fn prefetch_is_claimed_once_near_expiry() {
        let cache = Cache::new(CacheConfig::default());
        cache.insert_at("a.test", RecordType::A, positive(100), ago(50));
        assert!(
            !cache
                .get_for_prefetch("a.test", RecordType::A)
                .unwrap()
                .prefetch
        );
        cache.insert_at("a.test", RecordType::A, positive(100), ago(95));
        assert!(cache.get("a.test", RecordType::A).is_some());
        assert!(
            cache
                .get_for_prefetch("a.test", RecordType::A)
                .unwrap()
                .prefetch
        );
        assert!(
            !cache
                .get_for_prefetch("a.test", RecordType::A)
                .unwrap()
                .prefetch,
            "only the first caller refreshes"
        );
        // Very short TTLs aren't worth it.
        cache.insert_at("b.test", RecordType::A, positive(5), ago(4));
        assert!(
            !cache
                .get_for_prefetch("b.test", RecordType::A)
                .unwrap()
                .prefetch
        );

        let off = Cache::new(CacheConfig {
            prefetch: false,
            ..CacheConfig::default()
        });
        off.insert_at("a.test", RecordType::A, positive(100), ago(95));
        assert!(
            !off.get_for_prefetch("a.test", RecordType::A)
                .unwrap()
                .prefetch
        );
    }

    #[test]
    fn keeps_recently_used_answers() {
        // One shard, so the eviction order is fully determined.
        let cache = Cache::new(CacheConfig {
            max_entries: 1,
            ..CacheConfig::default()
        });
        assert_eq!(cache.shards.len(), 1);
        let cache = Cache::new(CacheConfig {
            max_entries: 16 * 3,
            ..CacheConfig::default()
        });
        for i in 0..2000 {
            cache.insert(&format!("n{i}.test"), RecordType::A, positive(300));
            // A popular name used all the time survives the churn.
            assert!(cache.get("n0.test", RecordType::A).is_some(), "after {i}");
        }
        assert_eq!(cache.len(), 48);
    }
}
