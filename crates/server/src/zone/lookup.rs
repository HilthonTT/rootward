//! Answering from a zone: the algorithm of RFC 1034 section 4.3.2, with
//! DNAME, wildcards and the DNSSEC records that go with each answer.

use rootward_proto::{RData, Rcode, Record, RecordType, name};

use super::Zone;

const MAX_CNAME_CHAIN: usize = 8;

/// The result of an authoritative lookup.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AuthAnswer {
    pub rcode: Rcode,
    /// False for referrals to a delegated child zone.
    pub authoritative: bool,
    pub answers: Vec<Record>,
    pub authorities: Vec<Record>,
    pub additionals: Vec<Record>,
}

enum Step {
    Done,
    Follow(String),
}

impl Zone {
    fn rrset(&self, owner: &str, rtype: RecordType) -> Vec<Record> {
        self.nodes
            .get(owner)
            .map(|recs| {
                recs.iter()
                    .filter(|r| r.rtype() == rtype)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    fn sigs(&self, owner: &str, rtype: RecordType) -> Vec<Record> {
        self.nodes
            .get(owner)
            .map(|recs| {
                recs.iter()
                    .filter(|r| matches!(&r.rdata, RData::RRSIG(s) if s.type_covered == rtype))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// An RRset plus, when requested, its signatures.
    fn signed_rrset(&self, owner: &str, rtype: RecordType, dnssec: bool) -> Vec<Record> {
        let mut out = self.rrset(owner, rtype);
        if dnssec && !out.is_empty() {
            out.extend(self.sigs(owner, rtype));
        }
        out
    }

    /// Answers a query for a name inside this zone.
    pub fn lookup(&self, qname: &str, qtype: RecordType, dnssec: bool) -> AuthAnswer {
        let dnssec = dnssec && self.signed;
        if let Some(cut) = self.find_cut(qname, qtype) {
            return self.referral(&cut, dnssec);
        }

        let mut ans = AuthAnswer {
            authoritative: true,
            ..AuthAnswer::default()
        };
        let mut current = qname.to_string();
        let mut seen = vec![current.clone()];
        for _ in 0..MAX_CNAME_CHAIN {
            match self.lookup_name(&current, qtype, dnssec, &mut ans) {
                Step::Done => break,
                Step::Follow(target) => {
                    // Stop at the zone boundary; the resolver chases the rest.
                    if !name::is_subdomain(&target, &self.origin)
                        || self.find_cut(&target, qtype).is_some()
                        || seen.contains(&target)
                    {
                        break;
                    }
                    seen.push(target.clone());
                    current = target;
                }
            }
        }
        self.add_additionals(&mut ans, dnssec);
        dedup(&mut ans.authorities);
        ans
    }

    /// The topmost delegation point between the apex and `qname`.
    fn find_cut(&self, qname: &str, qtype: RecordType) -> Option<String> {
        let ancestors = name::ancestors(qname);
        let below_apex = ancestors
            .iter()
            .rev()
            .skip_while(|a| !name::is_subdomain(a, &self.origin) || **a == self.origin);
        for anc in below_apex {
            let is_cut = self
                .nodes
                .get(anc)
                .is_some_and(|recs| recs.iter().any(|r| r.rtype() == RecordType::NS));
            if is_cut {
                // The parent side of a cut is authoritative for DS.
                if anc == qname && qtype == RecordType::DS {
                    return None;
                }
                return Some(anc.clone());
            }
        }
        None
    }

    fn referral(&self, cut: &str, dnssec: bool) -> AuthAnswer {
        let mut ans = AuthAnswer {
            authoritative: false,
            authorities: self.rrset(cut, RecordType::NS),
            ..AuthAnswer::default()
        };
        if dnssec {
            let ds = self.signed_rrset(cut, RecordType::DS, true);
            if ds.is_empty() {
                // Prove the delegation is unsigned.
                ans.authorities
                    .extend(self.signed_rrset(cut, RecordType::NSEC, true));
                ans.authorities.extend(self.nsec3_matching(cut));
                if !self.has_nsec3_match(cut) {
                    self.nsec3_closest_encloser_proof(cut, &mut ans.authorities);
                }
            } else {
                ans.authorities.extend(ds);
            }
        }
        self.add_additionals(&mut ans, false);
        dedup(&mut ans.authorities);
        ans
    }

    fn lookup_name(
        &self,
        qname: &str,
        qtype: RecordType,
        dnssec: bool,
        ans: &mut AuthAnswer,
    ) -> Step {
        // A DNAME redirects everything below its owner (RFC 6672).
        for anc in name::ancestors(qname).into_iter().skip(1) {
            if !name::is_subdomain(&anc, &self.origin) {
                break;
            }
            let dname = self.rrset(&anc, RecordType::DNAME);
            let Some(RData::DNAME(target)) = dname.first().map(|r| &r.rdata) else {
                continue;
            };
            ans.answers
                .extend(self.signed_rrset(&anc, RecordType::DNAME, dnssec));
            let Some(new) = name::dname_substitute(qname, &anc, target) else {
                ans.rcode = Rcode::YXDOMAIN;
                return Step::Done;
            };
            // The synthesized CNAME is unsigned; validators check the DNAME.
            ans.answers.push(Record::new(
                qname.to_string(),
                dname[0].ttl,
                RData::CNAME(new.clone()),
            ));
            return if qtype == RecordType::CNAME {
                Step::Done
            } else {
                Step::Follow(new)
            };
        }
        if let Some(node) = self.nodes.get(qname) {
            return self.answer_from_node(qname, qname, node, qtype, dnssec, ans);
        }
        if self.names.contains(qname) {
            // Empty non-terminal: the name exists but owns no records.
            self.add_negative(qname, qname, false, dnssec, ans);
            return Step::Done;
        }

        let encloser = name::ancestors(qname)
            .into_iter()
            .skip(1)
            .find(|a| self.names.contains(a))
            .unwrap_or_else(|| self.origin.clone());
        let wildcard = name::join("*", &encloser);
        if let Some(node) = self.nodes.get(&wildcard) {
            if dnssec {
                // Prove that no closer match exists.
                ans.authorities.extend(self.nsec_covering(qname));
                self.nsec3_closest_encloser_proof(qname, &mut ans.authorities);
            }
            return self.answer_from_node(qname, &wildcard, node, qtype, dnssec, ans);
        }
        if self.names.contains(&wildcard) {
            // The wildcard is an empty non-terminal: it matches, but has no
            // records to give (RFC 4592 section 2.2.2).
            if dnssec {
                ans.authorities.extend(self.nsec_covering(qname));
                self.nsec3_closest_encloser_proof(qname, &mut ans.authorities);
            }
            self.add_negative(qname, &wildcard, false, dnssec, ans);
            return Step::Done;
        }

        ans.rcode = Rcode::NXDOMAIN;
        self.add_negative(qname, &encloser, true, dnssec, ans);
        Step::Done
    }

    fn answer_from_node(
        &self,
        qname: &str,
        owner: &str,
        node: &[Record],
        qtype: RecordType,
        dnssec: bool,
        ans: &mut AuthAnswer,
    ) -> Step {
        let rename = |r: &Record| Record {
            name: qname.to_string(),
            ..r.clone()
        };
        let is_meta =
            |t: RecordType| matches!(t, RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3);

        let matching: Vec<&Record> = node
            .iter()
            .filter(|r| r.rtype() == qtype || (qtype == RecordType::ANY && !is_meta(r.rtype())))
            .collect();
        if !matching.is_empty() {
            ans.answers.extend(matching.iter().map(|r| rename(r)));
            if dnssec && qtype != RecordType::RRSIG {
                let covered: Vec<RecordType> = matching.iter().map(|r| r.rtype()).collect();
                ans.answers.extend(
                    node.iter()
                        .filter(|r| matches!(&r.rdata, RData::RRSIG(s) if covered.contains(&s.type_covered)))
                        .map(rename),
                );
            }
            return Step::Done;
        }

        if qtype != RecordType::CNAME
            && let Some(cname) = node.iter().find(|r| r.rtype() == RecordType::CNAME)
        {
            ans.answers.push(rename(cname));
            if dnssec {
                ans.answers
                    .extend(self.sigs(owner, RecordType::CNAME).iter().map(rename));
            }
            if let RData::CNAME(target) = &cname.rdata {
                return Step::Follow(target.clone());
            }
        }

        self.add_negative(qname, owner, false, dnssec, ans);
        Step::Done
    }

    /// Adds the SOA (and denial-of-existence records) for NXDOMAIN/NODATA.
    fn add_negative(
        &self,
        qname: &str,
        owner: &str,
        nxdomain: bool,
        dnssec: bool,
        ans: &mut AuthAnswer,
    ) {
        let mut soa = self.soa.clone();
        if let RData::SOA(s) = &soa.rdata {
            soa.ttl = soa.ttl.min(s.minimum);
        }
        ans.authorities.push(soa);
        if !dnssec {
            return;
        }
        ans.authorities
            .extend(self.sigs(&self.origin, RecordType::SOA));
        if nxdomain {
            // owner is the closest encloser here.
            ans.authorities.extend(self.nsec_covering(qname));
            ans.authorities
                .extend(self.nsec_covering(&name::join("*", owner)));
            self.nsec3_closest_encloser_proof(qname, &mut ans.authorities);
            ans.authorities
                .extend(self.nsec3_covering(&name::join("*", owner)));
        } else if self.has_nsec(owner) {
            ans.authorities
                .extend(self.signed_rrset(owner, RecordType::NSEC, true));
        } else if self.has_nsec3_match(owner) {
            ans.authorities.extend(self.nsec3_matching(owner));
        } else {
            // Empty non-terminal in an NSEC zone: the covering NSEC proves it.
            ans.authorities.extend(self.nsec_covering(owner));
            // A name without its own NSEC3 (an opted-out delegation, asked
            // for its DS): closest provable encloser proof, whose next-closer
            // NSEC3 has the opt-out bit (RFC 5155 section 7.2.4).
            self.nsec3_closest_encloser_proof(owner, &mut ans.authorities);
        }
    }

    fn has_nsec(&self, owner: &str) -> bool {
        !self.rrset(owner, RecordType::NSEC).is_empty()
    }

    fn nsec_covering(&self, target: &str) -> Vec<Record> {
        self.denial
            .nsec_covering(target)
            .map(|owner| self.signed_rrset(owner, RecordType::NSEC, true))
            .unwrap_or_default()
    }

    fn nsec3_records(&self, owners: Vec<&str>) -> Vec<Record> {
        owners
            .into_iter()
            .flat_map(|owner| self.signed_rrset(owner, RecordType::NSEC3, true))
            .collect()
    }

    fn has_nsec3_match(&self, target: &str) -> bool {
        !self.denial.nsec3_matching(target).is_empty()
    }

    fn nsec3_matching(&self, target: &str) -> Vec<Record> {
        self.nsec3_records(self.denial.nsec3_matching(target))
    }

    fn nsec3_covering(&self, target: &str) -> Vec<Record> {
        self.nsec3_records(self.denial.nsec3_covering(target))
    }

    /// RFC 5155 closest-encloser proof: NSEC3 matching the closest encloser
    /// and NSEC3 covering the next-closer name.
    fn nsec3_closest_encloser_proof(&self, qname: &str, out: &mut Vec<Record>) {
        let ancestors = name::ancestors(qname);
        for i in 1..ancestors.len() {
            let candidate = &ancestors[i];
            if !name::is_subdomain(candidate, &self.origin) {
                break;
            }
            let matching = self.nsec3_matching(candidate);
            if !matching.is_empty() {
                out.extend(matching);
                out.extend(self.nsec3_covering(&ancestors[i - 1]));
                return;
            }
        }
    }

    /// Adds addresses for NS/MX/SRV targets inside the zone.
    fn add_additionals(&self, ans: &mut AuthAnswer, dnssec: bool) {
        let targets: Vec<String> = ans
            .answers
            .iter()
            .chain(&ans.authorities)
            .filter(|r| matches!(r.rtype(), RecordType::NS | RecordType::MX | RecordType::SRV))
            .filter_map(|r| r.rdata.target_name().map(str::to_string))
            .filter(|t| name::is_subdomain(t, &self.origin))
            .collect();
        for target in targets {
            for rtype in [RecordType::A, RecordType::AAAA] {
                for rec in self.signed_rrset(&target, rtype, dnssec) {
                    if !ans.answers.contains(&rec) && !ans.additionals.contains(&rec) {
                        ans.additionals.push(rec);
                    }
                }
            }
        }
    }
}

fn dedup(records: &mut Vec<Record>) {
    let mut seen = Vec::with_capacity(records.len());
    records.retain(|r| {
        if seen.contains(r) {
            false
        } else {
            seen.push(r.clone());
            true
        }
    });
}
