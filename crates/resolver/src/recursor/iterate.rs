//! Getting a response for a name: from forwarders, or by walking down from
//! the closest known delegation.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use rand::seq::SliceRandom;
use rootward_proto::{Error, Message, RData, Rcode, Record, RecordType, Result, name};
use tokio::task::JoinSet;

use super::response::{answers_question, ds_from_referral, referral_cut, scrub};
use super::{Ctx, Delegation, Fetched, Resolver};
use crate::client::{self, QueryOptions};
use crate::encrypted::Protocol;
use crate::stats::Counters;

const MAX_REFERRALS: usize = 30;
const SERVERS_PER_STEP: usize = 4;

/// Queries to different servers in flight at once for one question.
const MAX_PARALLEL: usize = 3;

/// Minimised queries per resolution before the full name is sent anyway
/// (RFC 9156 section 2.3, MAX_MINIMISE_COUNT).
const MAX_MINIMISE_QUERIES: usize = 10;

impl Resolver {
    pub(super) async fn fetch(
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
}
