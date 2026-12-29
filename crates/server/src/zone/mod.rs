//! Authoritative zone data and the RFC 1034 section 4.3.2 lookup algorithm,
//! extended with DNSSEC (RFC 4035 section 3.1) for pre-signed zones.

mod denial_index;
mod lookup;
pub mod manager;
mod set;
pub mod signing;
#[cfg(test)]
mod tests;
pub mod transfer;

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;

use denial_index::DenialIndex;
use rootward_proto::{RData, Record, RecordType, name, zonefile};

use crate::acl::Acl;

pub use lookup::AuthAnswer;
pub use set::ZoneSet;

/// One zone loaded into memory.
#[derive(Debug)]
pub struct Zone {
    origin: String,
    nodes: HashMap<String, Vec<Record>>,
    /// Every name that exists, including empty non-terminals.
    names: HashSet<String>,
    soa: Record,
    signed: bool,
    denial: DenialIndex,
    /// Clients allowed to transfer the zone (AXFR/IXFR).
    allow_transfer: Acl,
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
            denial: DenialIndex::new(&origin, &nodes),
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
}
