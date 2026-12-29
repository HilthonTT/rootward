//! DNSSEC chain-of-trust validation (RFC 4035 section 5).
//!
//! A zone's keys are trusted when its DNSKEY RRset is self-signed by a key
//! matching a validated DS record from the parent (or a root trust anchor).
//! A zone is *insecure* only when the parent provably has no DS for it.

use std::time::{Duration, Instant};

use rootward_proto::dnssec::{Security, crypto, denial, now, verify};
use rootward_proto::rdata::{Dnskey, Ds, Rrsig};
use rootward_proto::{ExtendedError, RData, Rcode, Record, RecordType, name};

use crate::recursor::{Ctx, Resolver};

#[derive(Clone, Debug)]
pub(crate) enum ZoneTrust {
    Secure(Vec<Dnskey>),
    Insecure,
    Bogus,
}

const INSECURE_TTL: Duration = Duration::from_secs(3600);
const BOGUS_TTL: Duration = Duration::from_secs(60);
const FAILURE_TTL: Duration = Duration::from_secs(10);
/// Upper bound on cached zone-trust entries.
pub(crate) const MAX_TRUST_ENTRIES: usize = 10_000;

/// Signature checks for one record set. More than a few are only needed when
/// keys share a key tag, which honest zones avoid.
const MAX_CHECKS_PER_RRSET: usize = 16;

/// Distinct (owner, type) pairs of non-RRSIG records, in order.
fn rrsets(records: &[Record]) -> Vec<(String, RecordType)> {
    let mut out: Vec<(String, RecordType)> = Vec::new();
    for r in records.iter().filter(|r| r.rtype() != RecordType::RRSIG) {
        let key = (r.name.clone(), r.rtype());
        if !out.contains(&key) {
            out.push(key);
        }
    }
    out
}

/// True when `cname` (a single CNAME) is exactly what a DNAME in
/// `records` synthesizes for its owner (RFC 6672 section 5.3.1).
fn synthesized_from_dname(records: &[Record], cname: &[Record]) -> bool {
    let [rec] = cname else {
        return false;
    };
    let RData::CNAME(target) = &rec.rdata else {
        return false;
    };
    records.iter().any(|d| match &d.rdata {
        RData::DNAME(dt) => name::dname_substitute(&rec.name, &d.name, dt).as_ref() == Some(target),
        _ => false,
    })
}

fn rrset_of(records: &[Record], owner: &str, rtype: RecordType) -> Vec<Record> {
    records
        .iter()
        .filter(|r| r.name == owner && r.rtype() == rtype)
        .cloned()
        .collect()
}

impl Resolver {
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn validate_response(
        &self,
        qtype: RecordType,
        rcode: Rcode,
        answers: &[Record],
        authorities: &[Record],
        negative_name: &str,
        negative: bool,
        zone_hint: Option<&str>,
        depth: u32,
        ctx: &mut Ctx,
    ) -> Security {
        let mut security = Security::Secure;
        for (owner, rtype) in rrsets(answers) {
            let rrset = rrset_of(answers, &owner, rtype);
            let sigs: Vec<Rrsig> = verify::signatures_for(answers, &owner, rtype)
                .into_iter()
                .cloned()
                .collect();
            if rtype == RecordType::CNAME
                && sigs.is_empty()
                && synthesized_from_dname(answers, &rrset)
            {
                // Vouched for by the DNAME, which is validated on its own.
                continue;
            }
            let (rrset_security, wildcard_labels) = self
                .validate_rrset(&rrset, &sigs, zone_hint, depth, ctx)
                .await;
            let mut rrset_security = rrset_security;
            if rrset_security == Security::Secure
                && let Some(labels) = wildcard_labels
            {
                rrset_security = self
                    .validate_wildcard_proof(&owner, labels, authorities, zone_hint, depth, ctx)
                    .await;
            }
            security = security.and(rrset_security);
            if security == Security::Bogus {
                tracing::info!(owner = %name::fqdn(&owner), %rtype, "DNSSEC validation failed");
                return security;
            }
        }
        // Signatures aren't signed themselves, so nothing vouches for one
        // that comes without the records it covers (as in answers to RRSIG
        // questions).
        let unvouched = answers.iter().any(|r| match &r.rdata {
            RData::RRSIG(s) => !answers
                .iter()
                .any(|c| c.name == r.name && c.rtype() == s.type_covered),
            _ => false,
        });
        if unvouched {
            security = security.and(Security::Insecure);
        }
        if negative {
            security = security.and(
                self.validate_negative(
                    qtype,
                    rcode,
                    authorities,
                    negative_name,
                    zone_hint,
                    depth,
                    ctx,
                )
                .await,
            );
        }
        security
    }

    /// A secure wildcard expansion needs authentic proof that the queried
    /// name itself doesn't exist (RFC 4035 section 5.3.4).
    async fn validate_wildcard_proof(
        &self,
        owner: &str,
        labels: u8,
        authorities: &[Record],
        zone_hint: Option<&str>,
        depth: u32,
        ctx: &mut Ctx,
    ) -> Security {
        if !denial::wildcard_answer_proven(authorities, owner, labels) {
            tracing::debug!(owner = %name::fqdn(owner), "wildcard answer without a no-closer-match proof");
            ctx.bogus(
                ExtendedError::NSEC_MISSING,
                format!("no proof that {} has no closer match", name::fqdn(owner)),
            );
            return Security::Bogus;
        }
        let mut security = Security::Secure;
        for (proof_owner, rtype) in rrsets(authorities) {
            let rrset = rrset_of(authorities, &proof_owner, rtype);
            let sigs: Vec<Rrsig> = verify::signatures_for(authorities, &proof_owner, rtype)
                .into_iter()
                .cloned()
                .collect();
            security = security.and(
                self.validate_proof_rrset(&rrset, &sigs, zone_hint, depth, ctx)
                    .await,
            );
            if security == Security::Bogus {
                break;
            }
        }
        if security == Security::Secure {
            Security::Secure
        } else {
            Security::Bogus
        }
    }

    /// Validates an RRset offered as (part of) a denial of existence. One
    /// expanded from a wildcard proves nothing: anybody can present the
    /// wildcard's own NSEC as that of a name that exists.
    async fn validate_proof_rrset(
        &self,
        rrset: &[Record],
        sigs: &[Rrsig],
        zone_hint: Option<&str>,
        depth: u32,
        ctx: &mut Ctx,
    ) -> Security {
        let (security, wildcard) = self
            .validate_rrset(rrset, sigs, zone_hint, depth, ctx)
            .await;
        if security == Security::Secure && wildcard.is_some() {
            ctx.bogus(
                ExtendedError::DNSSEC_BOGUS,
                format!(
                    "denial at {} is a wildcard expansion",
                    name::fqdn(&rrset[0].name)
                ),
            );
            return Security::Bogus;
        }
        security
    }

    /// Validates one RRset. The second value is the RRSIG labels count when
    /// the RRset was expanded from a wildcard (fewer labels than the owner).
    async fn validate_rrset(
        &self,
        rrset: &[Record],
        sigs: &[Rrsig],
        zone_hint: Option<&str>,
        depth: u32,
        ctx: &mut Ctx,
    ) -> (Security, Option<u8>) {
        let owner = &rrset[0].name;
        let rtype = rrset[0].rtype();
        let supported: Vec<&Rrsig> = sigs
            .iter()
            .filter(|s| crypto::algorithm_supported(s.algorithm))
            // DS records belong to the parent zone. The child can't vouch for
            // its own (RFC 4035 section 2.4), and trusting its keys to do so
            // would be circular.
            .filter(|s| rtype != RecordType::DS || s.signer_name != *owner)
            .take(MAX_CHECKS_PER_RRSET)
            .collect();

        if supported.is_empty() {
            // Unsigned (or signed only with algorithms we can't check): fine
            // only if the enclosing zone is provably insecure. DS records
            // belong to the parent zone, so look there for them.
            let lookup = if rtype == RecordType::DS {
                name::parent(owner).unwrap_or_default()
            } else {
                owner.clone()
            };
            let mut zone = self.zone_of(&lookup, zone_hint, depth, ctx).await;
            // The hint names the zone whose servers answered, but they may
            // also serve a child zone below it (no referral happens then). An
            // unsigned answer under a secure hint gets a second chance with
            // the zone found by an SOA lookup, which a provably insecure
            // child zone passes and a stripped signed answer does not.
            if zone_hint.is_some()
                && lookup != zone
                && matches!(
                    self.zone_trust(&zone, depth, ctx).await,
                    ZoneTrust::Secure(_)
                )
            {
                zone = self.zone_of(&lookup, None, depth, ctx).await;
            }
            let security = match self.zone_trust(&zone, depth, ctx).await {
                ZoneTrust::Insecure => Security::Insecure,
                ZoneTrust::Secure(_) if sigs.is_empty() => {
                    tracing::debug!(owner = %name::fqdn(owner), %rtype, "missing RRSIG in signed zone");
                    ctx.bogus(
                        ExtendedError::RRSIGS_MISSING,
                        format!("no RRSIG for {} {rtype}", name::fqdn(owner)),
                    );
                    Security::Bogus
                }
                // A zone with a supported DS algorithm must carry signatures
                // we can check (zone_trust reports zones whose DS set uses
                // only unsupported algorithms as Insecure, per RFC 4035 5.2).
                ZoneTrust::Secure(_) | ZoneTrust::Bogus => {
                    ctx.bogus(
                        ExtendedError::DNSSEC_BOGUS,
                        format!("no usable RRSIG for {} {rtype}", name::fqdn(owner)),
                    );
                    Security::Bogus
                }
            };
            return (security, None);
        }

        let now = now();
        let mut last_error: Option<String> = None;
        let mut checks = 0;
        'signatures: for sig in supported {
            if !name::is_subdomain(owner, &sig.signer_name) {
                continue;
            }
            match self.zone_trust(&sig.signer_name, depth, ctx).await {
                ZoneTrust::Insecure => return (Security::Insecure, None),
                ZoneTrust::Bogus => continue,
                ZoneTrust::Secure(keys) => {
                    for key in keys.iter().filter(|k| {
                        k.algorithm == sig.algorithm && crypto::key_tag(k) == sig.key_tag
                    }) {
                        checks += 1;
                        if checks > MAX_CHECKS_PER_RRSET || !ctx.may_check_signature() {
                            last_error = Some("too many signatures to check".into());
                            break 'signatures;
                        }
                        match verify::verify_rrset(rrset, sig, key, now) {
                            Ok(()) => {
                                // RRSIG labels exclude a leading "*"; fewer
                                // labels than that means an expansion.
                                let own = verify::rrsig_labels(owner);
                                let wildcard = (sig.labels as usize) < own;
                                return (Security::Secure, wildcard.then_some(sig.labels));
                            }
                            Err(e) => {
                                tracing::debug!(owner = %name::fqdn(owner), %rtype, error = %e, "RRSIG rejected");
                                last_error = Some(e);
                            }
                        }
                    }
                }
            }
        }
        let code = match last_error.as_deref() {
            Some("signature expired") => ExtendedError::SIGNATURE_EXPIRED,
            Some("signature not yet valid") => ExtendedError::SIGNATURE_NOT_YET_VALID,
            _ => ExtendedError::DNSSEC_BOGUS,
        };
        let why = last_error.unwrap_or_else(|| "no trusted key for its RRSIGs".into());
        ctx.bogus(code, format!("{} {rtype}: {why}", name::fqdn(owner)));
        (Security::Bogus, None)
    }

    #[allow(clippy::too_many_arguments)]
    async fn validate_negative(
        &self,
        qtype: RecordType,
        rcode: Rcode,
        authorities: &[Record],
        qname: &str,
        zone_hint: Option<&str>,
        depth: u32,
        ctx: &mut Ctx,
    ) -> Security {
        let soa_zone = authorities
            .iter()
            .find(|r| r.rtype() == RecordType::SOA && name::is_subdomain(qname, &r.name))
            .map(|r| r.name.clone());
        let zone = match soa_zone {
            Some(z) => z,
            None => {
                let lookup = if qtype == RecordType::DS {
                    name::parent(qname).unwrap_or_default()
                } else {
                    qname.to_string()
                };
                self.zone_of(&lookup, zone_hint, depth, ctx).await
            }
        };

        match self.zone_trust(&zone, depth, ctx).await {
            ZoneTrust::Insecure => return Security::Insecure,
            ZoneTrust::Bogus => return Security::Bogus,
            ZoneTrust::Secure(_) => {}
        }

        // Every record offered as proof must itself be authentic.
        let mut security = Security::Secure;
        for (owner, rtype) in rrsets(authorities) {
            let rrset = rrset_of(authorities, &owner, rtype);
            let sigs: Vec<Rrsig> = verify::signatures_for(authorities, &owner, rtype)
                .into_iter()
                .cloned()
                .collect();
            security = security.and(
                self.validate_proof_rrset(&rrset, &sigs, Some(&zone), depth, ctx)
                    .await,
            );
            if security == Security::Bogus {
                break;
            }
        }
        if security != Security::Secure {
            return Security::Bogus;
        }

        let proven = if rcode == Rcode::NXDOMAIN {
            denial::nsec_nxdomain(authorities, qname)
                || denial::nsec3_nxdomain(authorities, qname, &zone)
        } else {
            denial::nsec_nodata(authorities, qname, qtype)
                || denial::nsec3_nodata(authorities, qname, qtype)
                || denial::nsec_wildcard_nodata(authorities, qname, qtype)
                || denial::nsec3_wildcard_nodata(authorities, qname, qtype, &zone)
                || (qtype == RecordType::DS && denial::proves_no_ds(authorities, qname, &zone))
        };
        if proven {
            // DS denials are judged by `proves_no_ds`, which knows opt-out.
            if qtype != RecordType::DS && denial::nsec3_opted_out(authorities, qname, &zone) {
                Security::Insecure
            } else {
                Security::Secure
            }
        } else {
            tracing::debug!(qname = %name::fqdn(qname), %qtype, %rcode, "denial of existence not proven");
            ctx.bogus(
                ExtendedError::NSEC_MISSING,
                format!("no proof of {rcode} for {} {qtype}", name::fqdn(qname)),
            );
            Security::Bogus
        }
    }

    /// The zone containing `name`: the hint from iterative resolution when
    /// it applies, otherwise discovered with an SOA query.
    async fn zone_of(&self, owner: &str, hint: Option<&str>, depth: u32, ctx: &mut Ctx) -> String {
        if let Some(zone) = hint
            && name::is_subdomain(owner, zone)
        {
            return zone.to_string();
        }
        match self
            .resolve_inner(owner.to_string(), RecordType::SOA, false, depth + 1, ctx)
            .await
        {
            Ok(a) => a
                .answers
                .iter()
                .chain(&a.authorities)
                .find(|r| r.rtype() == RecordType::SOA && name::is_subdomain(owner, &r.name))
                .map(|r| r.name.clone())
                // Fail closed: the root is signed, so an unknown zone
                // makes unsigned data bogus rather than insecure.
                .unwrap_or_default(),
            Err(_) => String::new(),
        }
    }

    pub(crate) async fn zone_trust(&self, zone: &str, depth: u32, ctx: &mut Ctx) -> ZoneTrust {
        if let Some((trust, expires)) = self.trust.lock().expect("trust lock").get_mut(zone)
            && *expires > Instant::now()
        {
            return trust.clone();
        }
        let (trust, ttl) = self.compute_trust(zone, depth, ctx).await;
        tracing::debug!(zone = %name::fqdn(zone), trust = ?std::mem::discriminant(&trust), "zone trust");
        if ctx.exhausted && matches!(trust, ZoneTrust::Bogus) {
            return trust; // this request's limits, not the zone's fault
        }
        // Zone names come from upstream data (signer names, SOA owners), so
        // the map is bounded like the delegation cache.
        self.trust
            .lock()
            .expect("trust lock")
            .insert(zone.to_string(), (trust.clone(), Instant::now() + ttl));
        trust
    }

    async fn compute_trust(&self, zone: &str, depth: u32, ctx: &mut Ctx) -> (ZoneTrust, Duration) {
        let ds_set: Vec<Ds> = if zone.is_empty() {
            self.anchors.clone()
        } else {
            let answer = match self
                .resolve_inner(zone.to_string(), RecordType::DS, true, depth + 1, ctx)
                .await
            {
                Ok(a) => a,
                Err(e) => {
                    tracing::debug!(zone = %name::fqdn(zone), error = %e, "DS lookup failed");
                    ctx.bogus(
                        ExtendedError::DNSSEC_BOGUS,
                        format!("DS lookup for {} failed", name::fqdn(zone)),
                    );
                    return (ZoneTrust::Bogus, FAILURE_TTL);
                }
            };
            match answer.security {
                Security::Insecure => return (ZoneTrust::Insecure, INSECURE_TTL),
                Security::Secure => {}
                _ => return (ZoneTrust::Bogus, BOGUS_TTL),
            }
            let ds: Vec<Ds> = answer
                .answers
                .iter()
                .filter(|r| r.name == zone)
                .filter_map(|r| match &r.rdata {
                    RData::DS(ds) => Some(ds.clone()),
                    _ => None,
                })
                .collect();
            if ds.is_empty() {
                let parent = answer
                    .authorities
                    .iter()
                    .find(|r| r.rtype() == RecordType::SOA)
                    .map(|r| r.name.clone())
                    .unwrap_or_else(|| name::parent(zone).unwrap_or_default());
                return if denial::proves_no_ds(&answer.authorities, zone, &parent) {
                    (ZoneTrust::Insecure, INSECURE_TTL)
                } else {
                    (ZoneTrust::Bogus, BOGUS_TTL)
                };
            }
            ds
        };

        // SHA-1 digests don't count when a stronger one is there (RFC 4509
        // section 3); accepting either would only be as strong as SHA-1.
        let stronger = ds_set.iter().any(|d| {
            d.digest_type != crypto::DIGEST_SHA1
                && crypto::digest_supported(d.digest_type)
                && crypto::algorithm_supported(d.algorithm)
        });
        let usable: Vec<&Ds> = ds_set
            .iter()
            .filter(|d| {
                crypto::algorithm_supported(d.algorithm) && crypto::digest_supported(d.digest_type)
            })
            .filter(|d| !(stronger && d.digest_type == crypto::DIGEST_SHA1))
            .take(MAX_CHECKS_PER_RRSET)
            .collect();
        if usable.is_empty() {
            return (ZoneTrust::Insecure, INSECURE_TTL);
        }

        let answer = match self
            .resolve_inner(zone.to_string(), RecordType::DNSKEY, false, depth + 1, ctx)
            .await
        {
            Ok(a) => a,
            Err(_) => {
                ctx.bogus(
                    ExtendedError::DNSKEY_MISSING,
                    format!("DNSKEY lookup for {} failed", name::fqdn(zone)),
                );
                return (ZoneTrust::Bogus, FAILURE_TTL);
            }
        };
        let rrset = rrset_of(&answer.answers, zone, RecordType::DNSKEY);
        let keys: Vec<Dnskey> = rrset
            .iter()
            .filter_map(|r| match &r.rdata {
                RData::DNSKEY(k) if k.flags & Dnskey::REVOKE == 0 => Some(k.clone()),
                _ => None,
            })
            .collect();
        let sigs = verify::signatures_for(&answer.answers, zone, RecordType::DNSKEY);
        let now = now();

        let mut checks = 0;
        'keys: for ds in usable {
            for key in keys.iter().filter(|k| crypto::ds_matches(zone, k, ds)) {
                for sig in sigs
                    .iter()
                    .filter(|s| s.key_tag == ds.key_tag && s.algorithm == key.algorithm)
                {
                    checks += 1;
                    if checks > MAX_CHECKS_PER_RRSET || !ctx.may_check_signature() {
                        break 'keys;
                    }
                    if verify::verify_rrset(&rrset, sig, key, now).is_ok() {
                        let ttl = rrset
                            .iter()
                            .map(|r| r.ttl)
                            .min()
                            .unwrap_or(60)
                            .clamp(60, 3600);
                        return (ZoneTrust::Secure(keys), Duration::from_secs(ttl as u64));
                    }
                }
            }
        }
        tracing::info!(zone = %name::fqdn(zone), "no DNSKEY matches the DS set");
        ctx.bogus(
            ExtendedError::DNSKEY_MISSING,
            format!("no DNSKEY of {} matches its DS set", name::fqdn(zone)),
        );
        (ZoneTrust::Bogus, BOGUS_TTL)
    }
}
