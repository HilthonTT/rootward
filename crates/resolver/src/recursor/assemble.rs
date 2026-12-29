//! Turning responses into a validated answer: following CNAMEs across zones,
//! validating every link, and capping the TTLs.

use rootward_proto::dnssec::Security;
use rootward_proto::{Error, ExtendedError, RData, Rcode, Record, RecordType, Result, name};

use super::{Answer, Ctx, Fetched, Resolver};

const MAX_CNAME_CHAIN: usize = 12;

impl Resolver {
    /// Turns an upstream response into an answer: follows CNAME chains,
    /// keeps only records relevant to the question, and validates.
    pub(super) async fn assemble(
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
