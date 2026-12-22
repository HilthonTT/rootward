//! Authoritative zone data and the RFC 1034 section 4.3.2 lookup algorithm,
//! extended with DNSSEC (RFC 4035 section 3.1) for pre-signed zones.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use rootward_proto::dnssec::denial;
use rootward_proto::{RData, Rcode, Record, RecordType, name, zonefile};

use crate::acl::Acl;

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

/// One zone loaded into memory.
#[derive(Debug)]
pub struct Zone {
    origin: String,
    nodes: HashMap<String, Vec<Record>>,
    /// Every name that exists, including empty non-terminals.
    names: HashSet<String>,
    soa: Record,
    signed: bool,
    /// Clients allowed to transfer the zone (AXFR/IXFR).
    allow_transfer: Acl,
}

enum Step {
    Done,
    Follow(String),
}

impl Zone {
    /// Loads and validates a zone file.
    pub fn load(origin: &str, path: &Path) -> Result<Zone, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let records = zonefile::parse(&text, origin, &path.display().to_string())
            .map_err(|e| e.to_string())?;
        Zone::new(origin, records).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Builds a zone from records, enforcing basic consistency rules.
    pub fn new(origin: &str, records: Vec<Record>) -> Result<Zone, String> {
        let origin = name::normalize(origin).map_err(|e| e.to_string())?;
        let mut nodes: HashMap<String, Vec<Record>> = HashMap::new();
        for rec in records {
            if !name::is_subdomain(&rec.name, &origin) {
                return Err(format!(
                    "{} is outside the zone {}",
                    name::fqdn(&rec.name),
                    name::fqdn(&origin)
                ));
            }
            if rec.class != rootward_proto::types::CLASS_IN {
                return Err(format!(
                    "{}: only class IN is supported",
                    name::fqdn(&rec.name)
                ));
            }
            let node = nodes.entry(rec.name.clone()).or_default();
            if !node.contains(&rec) {
                node.push(rec);
            }
        }

        let apex = nodes
            .get(&origin)
            .ok_or_else(|| "zone has no records at its apex".to_string())?;
        let soas: Vec<&Record> = apex
            .iter()
            .filter(|r| r.rtype() == RecordType::SOA)
            .collect();
        if soas.len() != 1 {
            return Err("the apex needs exactly one SOA record".into());
        }
        if !apex.iter().any(|r| r.rtype() == RecordType::NS) {
            return Err("the apex needs at least one NS record".into());
        }
        let soa = soas[0].clone();

        for (owner, recs) in &nodes {
            let has_cname = recs.iter().any(|r| r.rtype() == RecordType::CNAME);
            let other = recs.iter().any(|r| {
                !matches!(
                    r.rtype(),
                    RecordType::CNAME | RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3
                )
            });
            if has_cname && (other || owner == &origin) {
                return Err(format!(
                    "{} has a CNAME alongside other data",
                    name::fqdn(owner)
                ));
            }
        }

        let mut names = HashSet::new();
        for owner in nodes.keys() {
            for anc in name::ancestors(owner) {
                if !name::is_subdomain(&anc, &origin) || !names.insert(anc) {
                    break;
                }
            }
        }
        let signed = nodes
            .get(&origin)
            .is_some_and(|recs| recs.iter().any(|r| r.rtype() == RecordType::DNSKEY));

        Ok(Zone {
            origin,
            nodes,
            names,
            soa,
            signed,
            allow_transfer: Acl::default(),
        })
    }

    /// Sets which clients may transfer this zone.
    pub fn with_transfer_acl(mut self, acl: Acl) -> Zone {
        self.allow_transfer = acl;
        self
    }

    pub fn allows_transfer(&self, client: IpAddr) -> bool {
        self.allow_transfer.allows(client)
    }

    pub fn soa(&self) -> &Record {
        &self.soa
    }

    /// SOA refresh, retry and expire timers, in seconds.
    pub fn timers(&self) -> (u32, u32, u32) {
        match &self.soa.rdata {
            RData::SOA(s) => (s.refresh, s.retry, s.expire),
            _ => (3600, 600, 604_800),
        }
    }

    /// Every record, SOA first, then in canonical order (for transfers and
    /// for writing the zone back to disk).
    pub fn records(&self) -> Vec<Record> {
        let mut out: Vec<Record> = self
            .nodes
            .values()
            .flatten()
            .filter(|r| r.rtype() != RecordType::SOA || r.name != self.origin)
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            name::canonical_cmp(&a.name, &b.name).then(a.rtype().to_u16().cmp(&b.rtype().to_u16()))
        });
        out.insert(0, self.soa.clone());
        out
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub fn serial(&self) -> u32 {
        match &self.soa.rdata {
            RData::SOA(s) => s.serial,
            _ => 0,
        }
    }

    pub fn is_signed(&self) -> bool {
        self.signed
    }

    pub fn record_count(&self) -> usize {
        self.nodes.values().map(Vec::len).sum()
    }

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

    fn all_of(&self, rtype: RecordType) -> impl Iterator<Item = &Record> {
        self.nodes
            .values()
            .flatten()
            .filter(move |r| r.rtype() == rtype)
    }

    fn nsec_covering(&self, target: &str) -> Vec<Record> {
        let mut out = Vec::new();
        for rec in self.all_of(RecordType::NSEC) {
            if let RData::NSEC { next, .. } = &rec.rdata
                && denial::nsec_covers(&rec.name, next, target)
            {
                out.push(rec.clone());
                out.extend(self.sigs(&rec.name, RecordType::NSEC));
            }
        }
        out
    }

    fn nsec3_where(
        &self,
        pred: impl Fn(&Record, &rootward_proto::rdata::Nsec3) -> bool,
    ) -> Vec<Record> {
        let mut out = Vec::new();
        for rec in self.all_of(RecordType::NSEC3) {
            if let RData::NSEC3(n) = &rec.rdata
                && pred(rec, n)
            {
                out.push(rec.clone());
                out.extend(self.sigs(&rec.name, RecordType::NSEC3));
            }
        }
        out
    }

    fn has_nsec3_match(&self, target: &str) -> bool {
        !self.nsec3_matching(target).is_empty()
    }

    fn nsec3_matching(&self, target: &str) -> Vec<Record> {
        self.nsec3_where(|r, n| denial::nsec3_matches(r, n, target))
    }

    fn nsec3_covering(&self, target: &str) -> Vec<Record> {
        self.nsec3_where(|r, n| denial::nsec3_covers(r, n, target))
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

/// All loaded zones.
#[derive(Debug, Default, Clone)]
pub struct ZoneSet {
    zones: Vec<Arc<Zone>>,
}

impl ZoneSet {
    /// Number of zones.
    pub fn len(&self) -> usize {
        self.zones.len()
    }

    pub fn new(zones: Vec<Zone>) -> Result<ZoneSet, String> {
        ZoneSet::from_shared(zones.into_iter().map(Arc::new).collect())
    }

    pub fn from_shared(zones: Vec<Arc<Zone>>) -> Result<ZoneSet, String> {
        let mut seen = HashSet::new();
        for z in &zones {
            if !seen.insert(z.origin.clone()) {
                return Err(format!(
                    "zone {} is configured twice",
                    name::fqdn(&z.origin)
                ));
            }
        }
        Ok(ZoneSet { zones })
    }

    pub fn zones(&self) -> &[Arc<Zone>] {
        &self.zones
    }

    /// The zone whose origin is exactly `origin`.
    pub fn get(&self, origin: &str) -> Option<&Arc<Zone>> {
        self.zones.iter().find(|z| z.origin == origin)
    }

    /// A copy with `zone` added, replacing any zone with the same origin.
    pub fn with_zone(&self, zone: Arc<Zone>) -> ZoneSet {
        let mut zones: Vec<Arc<Zone>> = self
            .zones
            .iter()
            .filter(|z| z.origin != zone.origin)
            .cloned()
            .collect();
        zones.push(zone);
        ZoneSet { zones }
    }

    /// A copy without the zone `origin`.
    pub fn without(&self, origin: &str) -> ZoneSet {
        ZoneSet {
            zones: self
                .zones
                .iter()
                .filter(|z| z.origin != origin)
                .cloned()
                .collect(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.zones.is_empty()
    }

    /// The most specific zone that contains `qname`. DS queries for the
    /// apex of a hosted child go to the hosted parent, if there is one.
    pub fn find(&self, qname: &str, qtype: RecordType) -> Option<&Zone> {
        let mut candidates: Vec<&Zone> = self
            .zones
            .iter()
            .map(|z| z.as_ref())
            .filter(|z| name::is_subdomain(qname, &z.origin))
            .collect();
        candidates.sort_by_key(|z| std::cmp::Reverse(name::label_count(&z.origin)));
        if qtype == RecordType::DS && candidates.len() > 1 && candidates[0].origin == qname {
            return Some(candidates[1]);
        }
        candidates.first().copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ZONE: &str = r#"
$ORIGIN example.test.
$TTL 300
@       SOA ns1 hostmaster 1 7200 900 1209600 60
        NS  ns1
        NS  ns2.elsewhere.test.
        MX  10 mail
ns1     A   192.0.2.1
mail    A   192.0.2.2
www     A   192.0.2.3
        AAAA 2001:db8::3
alias   CNAME www
outside CNAME www.other.test.
*.wild  TXT "wildcard"
a.b.c   A   192.0.2.4
sub     NS  ns.sub
ns.sub  A   192.0.2.5
"#;

    fn zone() -> Zone {
        Zone::new(
            "example.test",
            zonefile::parse(ZONE, "example.test", "t").unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn exact_answers_are_authoritative() {
        let a = zone().lookup("www.example.test", RecordType::A, false);
        assert!(a.authoritative);
        assert_eq!(a.rcode, Rcode::NOERROR);
        assert_eq!(a.answers.len(), 1);
    }

    #[test]
    fn cname_chain_is_followed_within_the_zone() {
        let a = zone().lookup("alias.example.test", RecordType::A, false);
        assert_eq!(a.answers.len(), 2);
        assert_eq!(a.answers[0].rtype(), RecordType::CNAME);
        assert_eq!(a.answers[1].name, "www.example.test");

        let out = zone().lookup("outside.example.test", RecordType::A, false);
        assert_eq!(
            out.answers.len(),
            1,
            "targets outside the zone are left to the resolver"
        );
    }

    #[test]
    fn nxdomain_and_nodata_carry_the_soa() {
        let z = zone();
        let nx = z.lookup("nope.example.test", RecordType::A, false);
        assert_eq!(nx.rcode, Rcode::NXDOMAIN);
        assert_eq!(nx.authorities[0].rtype(), RecordType::SOA);
        assert_eq!(
            nx.authorities[0].ttl, 60,
            "negative TTL is min(TTL, MINIMUM)"
        );

        let nodata = z.lookup("www.example.test", RecordType::MX, false);
        assert_eq!(nodata.rcode, Rcode::NOERROR);
        assert!(nodata.answers.is_empty());

        // b.c.example.test exists only as an empty non-terminal.
        let ent = z.lookup("b.c.example.test", RecordType::A, false);
        assert_eq!(ent.rcode, Rcode::NOERROR);
    }

    #[test]
    fn wildcards_are_synthesized() {
        let a = zone().lookup("anything.wild.example.test", RecordType::TXT, false);
        assert_eq!(a.answers.len(), 1);
        assert_eq!(a.answers[0].name, "anything.wild.example.test");
    }

    #[test]
    fn delegations_produce_referrals_with_glue() {
        let z = zone();
        let r = z.lookup("host.sub.example.test", RecordType::A, false);
        assert!(!r.authoritative);
        assert!(r.answers.is_empty());
        assert_eq!(r.authorities[0].rtype(), RecordType::NS);
        assert_eq!(r.additionals[0].name, "ns.sub.example.test");

        // Glue is never served as an authoritative answer.
        let glue = z.lookup("ns.sub.example.test", RecordType::A, false);
        assert!(!glue.authoritative);
    }

    #[test]
    fn mx_targets_get_additional_addresses() {
        let a = zone().lookup("example.test", RecordType::MX, false);
        assert!(a.additionals.iter().any(|r| r.name == "mail.example.test"));
    }

    #[test]
    fn rejects_inconsistent_zones() {
        let parse = |s: &str| zonefile::parse(s, "x.test", "t").unwrap();
        assert!(
            Zone::new("x.test", parse("$TTL 1\n@ NS ns\n")).is_err(),
            "no SOA"
        );
        assert!(
            Zone::new("x.test", parse("$TTL 1\n@ SOA a b 1 1 1 1 1\n")).is_err(),
            "no NS"
        );
        assert!(
            Zone::new(
                "x.test",
                parse("$TTL 1\n@ SOA a b 1 1 1 1 1\n@ NS ns\nfoo.y.test. A 1.2.3.4\n")
            )
            .is_err(),
            "out of zone"
        );
        assert!(
            Zone::new(
                "x.test",
                parse("$TTL 1\n@ SOA a b 1 1 1 1 1\n@ NS ns\nc CNAME d\nc A 1.2.3.4\n")
            )
            .is_err(),
            "CNAME and other data"
        );
    }

    #[test]
    fn dname_redirects_the_subtree() {
        let z = Zone::new(
            "example.test",
            zonefile::parse(
                "$TTL 300\n@ SOA ns h 1 2 3 4 60\n@ NS ns\nns A 192.0.2.1\nold DNAME new\nwww.new A 192.0.2.7\n",
                "example.test",
                "t",
            )
            .unwrap(),
        )
        .unwrap();
        let ans = z.lookup("www.old.example.test", RecordType::A, false);
        let types: Vec<RecordType> = ans.answers.iter().map(|r| r.rtype()).collect();
        assert_eq!(types, [RecordType::DNAME, RecordType::CNAME, RecordType::A]);
        assert_eq!(
            ans.answers[1].rdata,
            RData::CNAME("www.new.example.test".into())
        );
        // The DNAME owner itself is not redirected.
        let own = z.lookup("old.example.test", RecordType::DNAME, false);
        assert_eq!(own.answers.len(), 1);
    }

    #[test]
    fn zoneset_picks_most_specific_zone() {
        let parent = zone();
        let child = Zone::new(
            "sub.example.test",
            zonefile::parse(
                "$TTL 1\n@ SOA ns x 1 1 1 1 1\n@ NS ns\nns A 192.0.2.9\n",
                "sub.example.test",
                "t",
            )
            .unwrap(),
        )
        .unwrap();
        let set = ZoneSet::new(vec![parent, child]).unwrap();
        assert_eq!(
            set.find("a.sub.example.test", RecordType::A)
                .unwrap()
                .origin(),
            "sub.example.test"
        );
        assert_eq!(
            set.find("sub.example.test", RecordType::DS)
                .unwrap()
                .origin(),
            "example.test"
        );
        assert!(set.find("other.test", RecordType::A).is_none());
    }
}
