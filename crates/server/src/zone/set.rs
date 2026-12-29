//! The zones a server hosts.

use std::collections::HashSet;
use std::sync::Arc;

use rootward_proto::{RecordType, name};

use super::Zone;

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
