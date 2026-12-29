//! Turns a request into a response: policy checks, then authoritative data,
//! then (for permitted clients) recursion.

mod reply;
#[cfg(test)]
mod tests;
mod transfer;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

use rootward_proto::dnssec::Security;
use rootward_proto::message::{MAX_MESSAGE_LEN, MIN_UDP_PAYLOAD};
use rootward_proto::types::{CLASS_IN, OPCODE_NOTIFY, OPCODE_QUERY};
use rootward_proto::{Edns, ExtendedError, Message, RData, Rcode, RecordType, name};
use rootward_resolver::Resolver;

use crate::acl::Acl;
use crate::metrics::Metrics;
use crate::ratelimit::{RateLimiter, Verdict, slipped};
use crate::zone::{Zone, ZoneSet};
use reply::{add_ede, echo_question_case, failure_ede, formerr_for, strip_dnssec};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Udp,
    Tcp,
    /// DNS over TLS.
    Tls,
    /// DNS over HTTPS.
    Https,
    /// DNS over QUIC.
    Quic,
}

pub struct Handler {
    zones: RwLock<Arc<ZoneSet>>,
    resolver: Option<Arc<Resolver>>,
    recursion_acl: RwLock<Acl>,
    max_udp_payload: u16,
    rate_limiter: RwLock<Option<Arc<RateLimiter>>>,
    metrics: Metrics,
    /// Secondary zones: who may NOTIFY us, and how to wake the refresher.
    secondaries: RwLock<HashMap<String, Secondary>>,
}

struct Secondary {
    primaries: Vec<IpAddr>,
    wake: Arc<tokio::sync::Notify>,
}

/// How many hosted zones a CNAME chain may lead through.
const MAX_ZONE_HOPS: usize = 8;

impl Handler {
    pub fn new(
        zones: ZoneSet,
        resolver: Option<Arc<Resolver>>,
        recursion_acl: Acl,
        max_udp_payload: u16,
    ) -> Handler {
        Handler {
            zones: RwLock::new(Arc::new(zones)),
            resolver,
            recursion_acl: RwLock::new(recursion_acl),
            max_udp_payload: max_udp_payload.max(MIN_UDP_PAYLOAD),
            rate_limiter: RwLock::new(None),
            metrics: Metrics::default(),
            secondaries: RwLock::new(HashMap::new()),
        }
    }

    /// Enables response rate limiting and per-client query quotas.
    pub fn with_rate_limiter(self, limiter: RateLimiter) -> Handler {
        self.set_rate_limiter(Some(limiter));
        self
    }

    /// Replaces the rate limiter (`None` turns rate limiting off).
    pub fn set_rate_limiter(&self, limiter: Option<RateLimiter>) {
        *self.rate_limiter.write().expect("rate limiter lock") = limiter.map(Arc::new);
    }

    fn rate_limiter(&self) -> Option<Arc<RateLimiter>> {
        self.rate_limiter.read().expect("rate limiter lock").clone()
    }

    /// Replaces the clients allowed to use recursion.
    pub fn set_recursion_acl(&self, acl: Acl) {
        *self.recursion_acl.write().expect("recursion ACL lock") = acl;
    }

    /// Atomically swaps in a new set of zones (used for reloads).
    pub fn replace_zones(&self, zones: ZoneSet) {
        *self.zones.write().expect("zones lock") = Arc::new(zones);
    }

    pub fn zones(&self) -> Arc<ZoneSet> {
        self.zones.read().expect("zones lock").clone()
    }

    /// Adds or replaces one zone.
    pub fn put_zone(&self, zone: Arc<Zone>) {
        let mut zones = self.zones.write().expect("zones lock");
        *zones = Arc::new(zones.with_zone(zone));
    }

    /// Stops serving a zone.
    pub fn remove_zone(&self, origin: &str) {
        let mut zones = self.zones.write().expect("zones lock");
        *zones = Arc::new(zones.without(origin));
    }

    /// Registers a secondary zone: NOTIFY from one of `primaries` wakes
    /// `wake`.
    pub fn register_secondary(
        &self,
        origin: &str,
        primaries: Vec<IpAddr>,
        wake: Arc<tokio::sync::Notify>,
    ) {
        self.secondaries.write().expect("secondaries lock").insert(
            origin.to_string(),
            Secondary {
                primaries: primaries.iter().map(|p| p.to_canonical()).collect(),
                wake,
            },
        );
    }

    /// Forgets a secondary zone registered with [`Handler::register_secondary`].
    pub fn unregister_secondary(&self, origin: &str) {
        self.secondaries
            .write()
            .expect("secondaries lock")
            .remove(origin);
    }

    pub fn metrics(&self) -> &Metrics {
        &self.metrics
    }

    pub fn resolver(&self) -> Option<&Arc<Resolver>> {
        self.resolver.as_ref()
    }

    fn recursion_allowed(&self, client: IpAddr) -> bool {
        self.resolver.is_some()
            && self
                .recursion_acl
                .read()
                .expect("recursion ACL lock")
                .allows(client)
    }

    /// Handles one request on a stream transport, where zone transfers can
    /// produce several response messages.
    pub async fn handle_stream(
        &self,
        data: &[u8],
        client: IpAddr,
        transport: Transport,
    ) -> Vec<Vec<u8>> {
        if let Ok(req) = Message::from_bytes(data)
            && !req.header.response
            && req.header.opcode == OPCODE_QUERY
            && let [q] = req.questions.as_slice()
            && matches!(q.qtype, RecordType::AXFR | RecordType::IXFR)
            && q.qclass == CLASS_IN
        {
            self.metrics.query(transport);
            let mut out = self.transfer(&req, client);
            for resp in &mut out {
                echo_question_case(data, resp);
            }
            return out;
        }
        self.handle(data, client, transport)
            .await
            .into_iter()
            .collect()
    }

    /// Handles one wire-format request. Returns `None` when no reply
    /// should be sent (e.g. the packet was itself a response).
    pub async fn handle(
        &self,
        data: &[u8],
        client: IpAddr,
        transport: Transport,
    ) -> Option<Vec<u8>> {
        let mut resp = self.handle_message(data, client, transport).await?;
        echo_question_case(data, &mut resp);
        Some(resp)
    }

    async fn handle_message(
        &self,
        data: &[u8],
        client: IpAddr,
        transport: Transport,
    ) -> Option<Vec<u8>> {
        let req = match Message::from_bytes(data) {
            Ok(req) => req,
            Err(e) => {
                tracing::debug!(%client, error = %e, "unparseable request");
                return formerr_for(data);
            }
        };
        if req.header.response {
            return None;
        }
        self.metrics.query(transport);
        let rate_limiter = self.rate_limiter();
        if let Some(rl) = &rate_limiter
            && !rl.allow_query(client)
        {
            tracing::debug!(%client, "query quota exceeded");
            self.metrics.quota_exceeded();
            if transport == Transport::Udp {
                return None;
            }
            let mut refused = Message::response_to(&req);
            refused.set_rcode(Rcode::REFUSED);
            return refused.to_bytes(MAX_MESSAGE_LEN).ok();
        }
        let mut resp = self.respond(&req, client).await;
        if transport == Transport::Udp
            && let Some(rl) = &rate_limiter
        {
            let verdict = rl.check_response(client, &resp);
            self.metrics.rate_limited(verdict);
            match verdict {
                Verdict::Send => {}
                Verdict::Slip => resp = slipped(&resp),
                Verdict::Drop => {
                    tracing::debug!(%client, "response rate limited");
                    return None;
                }
            }
        }

        let limit = match transport {
            Transport::Tcp | Transport::Tls | Transport::Https | Transport::Quic => MAX_MESSAGE_LEN,
            Transport::Udp => req
                .edns
                .as_ref()
                .map_or(MIN_UDP_PAYLOAD, |e| e.udp_payload.min(self.max_udp_payload))
                as usize,
        };
        self.metrics.response(resp.rcode());
        match resp.to_bytes_truncated(limit) {
            Ok(bytes) => Some(bytes),
            Err(e) => {
                tracing::warn!(error = %e, "failed to encode response");
                let mut fail = Message::response_to(&req);
                fail.set_rcode(Rcode::SERVFAIL);
                fail.to_bytes(limit).ok()
            }
        }
    }

    pub async fn respond(&self, req: &Message, client: IpAddr) -> Message {
        let mut resp = Message::response_to(req);
        resp.header.recursion_available = self.recursion_allowed(client);
        if let Some(edns) = &req.edns {
            resp.edns = Some(Edns::new(self.max_udp_payload, edns.dnssec_ok));
            if edns.version > 0 {
                resp.set_rcode(Rcode::BADVERS);
                return resp;
            }
        }
        if req.header.opcode == OPCODE_NOTIFY {
            return self.notify(req, client, resp);
        }
        if req.header.opcode != OPCODE_QUERY {
            resp.set_rcode(Rcode::NOTIMP);
            return resp;
        }
        let [question] = req.questions.as_slice() else {
            resp.set_rcode(Rcode::FORMERR);
            return resp;
        };
        if question.qclass != CLASS_IN {
            resp.set_rcode(Rcode::REFUSED);
            return resp;
        }
        if matches!(question.qtype, RecordType::AXFR | RecordType::OPT) {
            // AXFR needs a stream transport (see handle_stream).
            resp.set_rcode(Rcode::REFUSED);
            return resp;
        }
        if question.qtype == RecordType::IXFR {
            // Over UDP, answer with just the SOA: the client then retries
            // over TCP if it is behind (RFC 1995 section 2).
            let zones = self.zones();
            match zones.get(&question.name) {
                Some(zone) if zone.allows_transfer(client) => {
                    resp.header.authoritative = true;
                    resp.answers.push(zone.soa().clone());
                }
                Some(_) => resp.set_rcode(Rcode::REFUSED),
                None => resp.set_rcode(Rcode::NOTAUTH),
            }
            return resp;
        }

        let qname = &question.name;
        let qtype = question.qtype;
        let dnssec_ok = req.dnssec_ok();

        let zones = self.zones();
        if let Some(zone) = zones.find(qname, qtype) {
            let ans = zone.lookup(qname, qtype, dnssec_ok);
            let referral = !ans.authoritative;
            // A referral is useless to a client that wants recursion.
            if !(referral && req.header.recursion_desired && self.recursion_allowed(client)) {
                resp.header.authoritative = ans.authoritative;
                resp.set_rcode(ans.rcode);
                resp.answers = ans.answers;
                resp.authorities = ans.authorities;
                resp.additionals = ans.additionals;
                self.metrics.authoritative();
                if req.header.recursion_desired && self.recursion_allowed(client) {
                    self.chase_cname(req, &zones, &mut resp).await;
                }
                tracing::debug!(%client, qname = %name::fqdn(qname), %qtype, rcode = %resp.rcode(), "authoritative");
                return resp;
            }
        }

        if !req.header.recursion_desired || !self.recursion_allowed(client) {
            resp.set_rcode(Rcode::REFUSED);
            let why = if self.resolver.is_none() {
                ExtendedError::new(ExtendedError::NOT_AUTHORITATIVE, "recursion is disabled")
            } else if !self
                .recursion_acl
                .read()
                .expect("recursion ACL lock")
                .allows(client)
            {
                ExtendedError::new(ExtendedError::PROHIBITED, "recursion not allowed")
            } else {
                ExtendedError::new(ExtendedError::NOT_AUTHORITATIVE, "recursion not desired")
            };
            add_ede(&mut resp, &why);
            return resp;
        }
        let resolver = self
            .resolver
            .as_ref()
            .expect("checked by recursion_allowed");
        match resolver.resolve(qname, qtype).await {
            Ok(answer) => {
                self.metrics.recursive(answer.security);
                let cd = req.header.checking_disabled;
                if answer.security == Security::Bogus && !cd {
                    tracing::info!(%client, qname = %name::fqdn(qname), %qtype, "bogus answer, SERVFAIL");
                    resp.set_rcode(Rcode::SERVFAIL);
                    let why = answer
                        .ede
                        .unwrap_or_else(|| ExtendedError::new(ExtendedError::DNSSEC_BOGUS, ""));
                    add_ede(&mut resp, &why);
                    return resp;
                }
                if answer.security != Security::Bogus
                    && let Some(ede) = &answer.ede
                {
                    add_ede(&mut resp, ede);
                }
                resp.set_rcode(answer.rcode);
                resp.header.authentic_data = answer.security == Security::Secure
                    && (dnssec_ok || req.header.authentic_data)
                    && !cd;
                resp.answers = strip_dnssec(answer.answers, dnssec_ok, qtype);
                resp.authorities = strip_dnssec(answer.authorities, dnssec_ok, qtype);
                tracing::debug!(%client, qname = %name::fqdn(qname), %qtype, rcode = %answer.rcode, security = %answer.security, "recursive");
            }
            Err(e) => {
                tracing::debug!(%client, qname = %name::fqdn(qname), %qtype, error = %e, "resolution failed");
                resp.set_rcode(Rcode::SERVFAIL);
                add_ede(&mut resp, &failure_ede(&e.to_string()));
            }
        }
        resp
    }
}

impl Handler {
    /// Completes an authoritative answer that ends in a CNAME leaving its
    /// zone, for clients that may use recursion: stub resolvers don't chase
    /// CNAMEs themselves (RFC 1034 section 4.3.2, step 3a).
    async fn chase_cname(&self, req: &Message, zones: &ZoneSet, resp: &mut Message) {
        let qtype = req.questions[0].qtype;
        let dnssec_ok = req.dnssec_ok();
        for _ in 0..MAX_ZONE_HOPS {
            let Some(target) = dangling_cname(resp, qtype) else {
                return;
            };
            if let Some(zone) = zones.find(&target, qtype) {
                let ans = zone.lookup(&target, qtype, dnssec_ok);
                if ans.authoritative {
                    resp.set_rcode(ans.rcode);
                    resp.answers.extend(ans.answers);
                    resp.authorities.extend(ans.authorities);
                    resp.additionals.extend(ans.additionals);
                    continue;
                }
            }
            let resolver = self.resolver.as_ref().expect("recursion is allowed");
            let why = match resolver.resolve(&target, qtype).await {
                Ok(answer)
                    if answer.security != Security::Bogus || req.header.checking_disabled =>
                {
                    self.metrics.recursive(answer.security);
                    resp.set_rcode(answer.rcode);
                    resp.answers
                        .extend(strip_dnssec(answer.answers, dnssec_ok, qtype));
                    resp.authorities
                        .extend(strip_dnssec(answer.authorities, dnssec_ok, qtype));
                    return;
                }
                Ok(answer) => {
                    self.metrics.recursive(answer.security);
                    answer
                        .ede
                        .unwrap_or_else(|| ExtendedError::new(ExtendedError::DNSSEC_BOGUS, ""))
                }
                Err(e) => failure_ede(&e.to_string()),
            };
            resp.answers.clear();
            resp.authorities.clear();
            resp.additionals.clear();
            resp.header.authoritative = false;
            resp.set_rcode(Rcode::SERVFAIL);
            add_ede(resp, &why);
            return;
        }
    }
}

/// The target of the CNAME an answer ends in, if the answer says nothing
/// about that target yet.
fn dangling_cname(resp: &Message, qtype: RecordType) -> Option<String> {
    if matches!(qtype, RecordType::CNAME | RecordType::ANY)
        || resp.rcode() != Rcode::NOERROR
        || resp
            .authorities
            .iter()
            .any(|r| r.rtype() == RecordType::SOA)
    {
        return None;
    }
    let last = resp
        .answers
        .iter()
        .rfind(|r| r.rtype() != RecordType::RRSIG)?;
    let RData::CNAME(target) = &last.rdata else {
        return None;
    };
    // A CNAME back to a name already answered is a loop.
    let seen = resp.answers.iter().any(|r| r.name == *target);
    (!seen).then(|| target.clone())
}
