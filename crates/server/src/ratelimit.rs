//! Response rate limiting (RRL) and per-client query quotas.
//!
//! Both use token buckets keyed by the client's network prefix (/24 for
//! IPv4, /56 for IPv6 by default), so one host can't dodge the limit by
//! rotating through its neighbours' addresses.
//!
//! * **Query quota**: caps how many queries one client network may send per
//!   second over any transport. Excess UDP queries are dropped; excess
//!   stream queries are answered with REFUSED.
//! * **RRL**: caps identical *responses* per second to one client network
//!   over UDP, which is what a reflection/amplification attack produces
//!   when it spoofs a victim's address. Every `slip`-th limited response is
//!   replaced by a tiny truncated reply (TC=1), so a legitimate client behind
//!   the spoofed prefix can still retry over TCP; the rest are dropped.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use rootward_proto::{Message, Rcode, RecordType};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RateLimitConfig {
    /// Identical responses per second per client network (0 disables RRL).
    pub responses_per_second: u32,
    /// Every n-th limited response is sent truncated instead of dropped
    /// (0 drops all, 1 truncates all).
    pub slip: u32,
    /// Queries per second per client network, any response (0 disables).
    pub queries_per_second: u32,
    pub ipv4_prefix_len: u8,
    pub ipv6_prefix_len: u8,
    /// Upper bound on tracked buckets; idle ones are evicted first.
    pub max_tracked: usize,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        RateLimitConfig {
            responses_per_second: 20,
            slip: 2,
            queries_per_second: 0,
            ipv4_prefix_len: 24,
            ipv6_prefix_len: 56,
            max_tracked: 100_000,
        }
    }
}

/// Idle buckets are looked for at most this often.
const SWEEP_INTERVAL: Duration = Duration::from_secs(1);

/// What to do with a response under RRL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Send,
    /// Send an empty truncated reply instead.
    Slip,
    Drop,
}

#[derive(Clone, Copy)]
struct Bucket {
    tokens: f64,
    updated: Instant,
    /// Responses limited so far (drives the slip ratio).
    limited: u64,
}

impl Bucket {
    fn full(rate: u32, now: Instant) -> Bucket {
        Bucket {
            tokens: rate as f64,
            updated: now,
            limited: 0,
        }
    }

    /// Refills at `rate` tokens/second (burst = one second's worth) and
    /// takes one token if available.
    fn take(&mut self, rate: u32, now: Instant) -> bool {
        let elapsed = now.duration_since(self.updated).as_secs_f64();
        self.tokens = (self.tokens + elapsed * rate as f64).min(rate as f64);
        self.updated = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    fn idle(&self, rate: u32, now: Instant) -> bool {
        self.tokens + now.duration_since(self.updated).as_secs_f64() * rate as f64 >= rate as f64
    }
}

/// The client network a request is accounted to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Prefix(IpAddr);

/// Responses that look the same to an attacker share a bucket: answers
/// per (name, type), negative answers per zone, errors per rcode.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum ResponseKey {
    Answer(String, RecordType),
    Negative(String),
    Referral(String),
    Error(u16),
}

pub struct RateLimiter {
    config: RateLimitConfig,
    queries: Mutex<Buckets<Prefix>>,
    responses: Mutex<Buckets<(Prefix, ResponseKey)>>,
}

/// A bounded table of token buckets.
struct Buckets<K> {
    map: HashMap<K, Bucket>,
    swept: Option<Instant>,
}

impl<K> Default for Buckets<K> {
    fn default() -> Self {
        Buckets {
            map: HashMap::new(),
            swept: None,
        }
    }
}

impl<K: Hash + Eq> Buckets<K> {
    /// The bucket for `key`, or `None` when the table is full of buckets in
    /// use.
    fn get(&mut self, key: K, rate: u32, max: usize, now: Instant) -> Option<&mut Bucket> {
        if self.map.len() >= max && !self.map.contains_key(&key) {
            // Looking for idle buckets visits all of them, under the lock.
            // A flood from ever-new (spoofed) prefixes must not cause that
            // for each packet; a bucket takes a second to go idle anyway.
            if self
                .swept
                .is_some_and(|at| now.duration_since(at) < SWEEP_INTERVAL)
            {
                return None;
            }
            self.swept = Some(now);
            self.map.retain(|_, b| !b.idle(rate, now));
            if self.map.len() >= max {
                return None;
            }
        }
        Some(
            self.map
                .entry(key)
                .or_insert_with(|| Bucket::full(rate, now)),
        )
    }
}

impl RateLimiter {
    pub fn new(config: RateLimitConfig) -> RateLimiter {
        RateLimiter {
            config,
            queries: Mutex::default(),
            responses: Mutex::default(),
        }
    }

    pub fn config(&self) -> &RateLimitConfig {
        &self.config
    }

    pub fn prefix(&self, ip: IpAddr) -> Prefix {
        let ip = match ip {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            },
            v4 => v4,
        };
        Prefix(match ip {
            IpAddr::V4(v4) => {
                let len = self.config.ipv4_prefix_len.min(32) as u32;
                let mask = u32::MAX.checked_shl(32 - len).unwrap_or(0);
                IpAddr::V4((u32::from(v4) & mask).into())
            }
            IpAddr::V6(v6) => {
                let len = self.config.ipv6_prefix_len.min(128) as u32;
                let mask = u128::MAX.checked_shl(128 - len).unwrap_or(0);
                IpAddr::V6((u128::from(v6) & mask).into())
            }
        })
    }

    /// Accounts one query against the client's quota. False means the
    /// client is over its quota.
    pub fn allow_query(&self, client: IpAddr) -> bool {
        let rate = self.config.queries_per_second;
        if rate == 0 {
            return true;
        }
        let now = Instant::now();
        let prefix = self.prefix(client);
        let mut buckets = self.queries.lock().expect("rate limit lock");
        // Under a flood of distinct prefixes, fail open rather than grow
        // without bound; RRL still bounds amplification.
        buckets
            .get(prefix, rate, self.config.max_tracked, now)
            .is_none_or(|b| b.take(rate, now))
    }

    /// Decides whether a UDP response may be sent.
    pub fn check_response(&self, client: IpAddr, resp: &Message) -> Verdict {
        let rate = self.config.responses_per_second;
        if rate == 0 {
            return Verdict::Send;
        }
        let now = Instant::now();
        let key = (self.prefix(client), response_key(resp));
        let mut buckets = self.responses.lock().expect("rate limit lock");
        let Some(bucket) = buckets.get(key, rate, self.config.max_tracked, now) else {
            return Verdict::Send;
        };
        if bucket.take(rate, now) {
            return Verdict::Send;
        }
        bucket.limited += 1;
        match self.config.slip {
            0 => Verdict::Drop,
            n if bucket.limited.is_multiple_of(n as u64) => Verdict::Slip,
            _ => Verdict::Drop,
        }
    }
}

fn response_key(resp: &Message) -> ResponseKey {
    let qname = resp
        .questions
        .first()
        .map(|q| q.name.clone())
        .unwrap_or_default();
    let qtype = resp.questions.first().map_or(RecordType::ANY, |q| q.qtype);
    let rcode = resp.rcode();
    let soa_owner = || {
        resp.authorities
            .iter()
            .find(|r| r.rtype() == RecordType::SOA)
            .map(|r| r.name.clone())
    };
    if rcode == Rcode::NXDOMAIN {
        return ResponseKey::Negative(soa_owner().unwrap_or(qname));
    }
    if rcode != Rcode::NOERROR {
        return ResponseKey::Error(rcode.0);
    }
    if !resp.answers.is_empty() {
        return ResponseKey::Answer(qname, qtype);
    }
    if let Some(zone) = soa_owner() {
        return ResponseKey::Negative(zone);
    }
    match resp
        .authorities
        .iter()
        .find(|r| r.rtype() == RecordType::NS)
    {
        Some(ns) => ResponseKey::Referral(ns.name.clone()),
        None => ResponseKey::Error(rcode.0),
    }
}

/// An empty, truncated copy of `resp` telling the client to retry over TCP.
pub fn slipped(resp: &Message) -> Message {
    let mut out = Message {
        header: resp.header.clone(),
        questions: resp.questions.clone(),
        edns: resp.edns.clone(),
        ..Message::default()
    };
    out.header.truncated = true;
    out
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use rootward_proto::{RData, Record};

    use super::*;

    fn answer(name: &str) -> Message {
        let q = Message::query(1, name, RecordType::A, None);
        let mut r = Message::response_to(&q);
        r.answers
            .push(Record::new(name, 60, RData::A(Ipv4Addr::LOCALHOST)));
        r
    }

    #[test]
    fn prefixes_group_neighbours() {
        let rl = RateLimiter::new(RateLimitConfig::default());
        assert_eq!(
            rl.prefix("192.0.2.1".parse().unwrap()),
            rl.prefix("192.0.2.200".parse().unwrap())
        );
        assert_ne!(
            rl.prefix("192.0.2.1".parse().unwrap()),
            rl.prefix("192.0.3.1".parse().unwrap())
        );
        assert_eq!(
            rl.prefix("::ffff:192.0.2.9".parse().unwrap()),
            rl.prefix("192.0.2.1".parse().unwrap()),
            "v4-mapped addresses share the IPv4 bucket"
        );
        assert_eq!(
            rl.prefix("2001:db8:0:1::1".parse().unwrap()),
            rl.prefix("2001:db8:0:ff::2".parse().unwrap())
        );
    }

    #[test]
    fn rrl_limits_identical_responses_and_slips() {
        let rl = RateLimiter::new(RateLimitConfig {
            responses_per_second: 5,
            slip: 2,
            ..RateLimitConfig::default()
        });
        let client: IpAddr = "198.51.100.7".parse().unwrap();
        let resp = answer("victim.test");
        let verdicts: Vec<Verdict> = (0..11).map(|_| rl.check_response(client, &resp)).collect();
        assert!(verdicts[..5].iter().all(|v| *v == Verdict::Send));
        assert_eq!(
            &verdicts[5..],
            &[
                Verdict::Drop,
                Verdict::Slip,
                Verdict::Drop,
                Verdict::Slip,
                Verdict::Drop,
                Verdict::Slip
            ]
        );
        // A different answer has its own bucket; another network too.
        assert_eq!(
            rl.check_response(client, &answer("other.test")),
            Verdict::Send
        );
        assert_eq!(
            rl.check_response("203.0.113.1".parse().unwrap(), &resp),
            Verdict::Send
        );

        let s = slipped(&resp);
        assert!(s.header.truncated && s.answers.is_empty());
        assert_eq!(s.questions, resp.questions);
    }

    #[test]
    fn query_quota() {
        let rl = RateLimiter::new(RateLimitConfig {
            queries_per_second: 3,
            ..RateLimitConfig::default()
        });
        let client: IpAddr = "192.0.2.1".parse().unwrap();
        let allowed = (0..10).filter(|_| rl.allow_query(client)).count();
        assert_eq!(allowed, 3);
        assert!(RateLimiter::new(RateLimitConfig::default()).allow_query(client));
    }

    #[test]
    fn tracking_is_bounded() {
        let rl = RateLimiter::new(RateLimitConfig {
            queries_per_second: 1,
            ipv4_prefix_len: 32,
            max_tracked: 16,
            ..RateLimitConfig::default()
        });
        for i in 0..100u32 {
            rl.allow_query(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i)));
        }
        assert!(rl.queries.lock().unwrap().map.len() <= 16);
    }

    #[test]
    fn a_full_table_is_swept_once_per_interval() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut buckets: Buckets<u32> = Buckets::default();
        for key in 0..4 {
            assert!(buckets.get(key, 1, 4, start).unwrap().take(1, start));
        }
        assert!(buckets.get(100, 1, 4, at(500)).is_none(), "all in use");
        // Idle by now, but not looked at again so soon.
        assert!(buckets.get(101, 1, 4, at(1400)).is_none());
        assert_eq!(buckets.map.len(), 4);
        assert!(buckets.get(102, 1, 4, at(1600)).is_some());
        assert_eq!(buckets.map.len(), 1);
    }
}
