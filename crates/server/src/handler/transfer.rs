//! Zone transfers out (AXFR and IXFR) and NOTIFY messages in.

use std::net::IpAddr;

use rootward_proto::message::MAX_MESSAGE_LEN;
use rootward_proto::time::serial_le;
use rootward_proto::{Message, RData, Rcode, Record, RecordType, name};

use super::Handler;

/// Records per zone transfer message (each message stays well under 64 KiB
/// for ordinary records; oversized batches are split further).
const TRANSFER_BATCH: usize = 64;

impl Handler {
    /// Serves AXFR, and IXFR as a full transfer (RFC 1995 section 4) unless
    /// the client is already current.
    pub(super) fn transfer(&self, req: &Message, client: IpAddr) -> Vec<Vec<u8>> {
        let q = &req.questions[0];
        let reply = |rcode: Rcode| {
            let mut resp = Message::response_to(req);
            resp.set_rcode(rcode);
            resp.to_bytes(MAX_MESSAGE_LEN).ok().into_iter().collect()
        };
        let zones = self.zones();
        let Some(zone) = zones.get(&q.name) else {
            self.metrics.transfer(false);
            return reply(Rcode::NOTAUTH);
        };
        if !zone.allows_transfer(client) {
            tracing::info!(%client, zone = %name::fqdn(&q.name), "zone transfer refused");
            self.metrics.transfer(false);
            return reply(Rcode::REFUSED);
        }
        self.metrics.transfer(true);
        if q.qtype == RecordType::IXFR {
            let client_serial = req.authorities.iter().find_map(|r| match &r.rdata {
                RData::SOA(s) if r.name == q.name => Some(s.serial),
                _ => None,
            });
            if client_serial.is_some_and(|s| serial_le(zone.serial(), s)) {
                let mut resp = Message::response_to(req);
                resp.header.authoritative = true;
                resp.answers.push(zone.soa().clone());
                return resp.to_bytes(MAX_MESSAGE_LEN).ok().into_iter().collect();
            }
        }

        let mut records = zone.records();
        records.push(zone.soa().clone());
        let mut out = Vec::new();
        let mut rest: &[Record] = &records;
        let mut batch = TRANSFER_BATCH;
        while !rest.is_empty() {
            let take = batch.min(rest.len());
            let mut msg = Message::response_to(req);
            msg.header.authoritative = true;
            if !out.is_empty() {
                msg.questions.clear();
            }
            msg.answers = rest[..take].to_vec();
            match msg.to_bytes(MAX_MESSAGE_LEN) {
                Ok(bytes) => {
                    out.push(bytes);
                    rest = &rest[take..];
                    batch = TRANSFER_BATCH;
                }
                Err(_) if take > 1 => batch = take / 2,
                Err(e) => {
                    tracing::warn!(error = %e, "record too large to transfer");
                    return reply(Rcode::SERVFAIL);
                }
            }
        }
        tracing::info!(%client, zone = %name::fqdn(&q.name), serial = zone.serial(), records = records.len() - 1, "zone transferred");
        out
    }

    /// Handles NOTIFY (RFC 1996) for secondary zones.
    pub(super) fn notify(&self, req: &Message, client: IpAddr, mut resp: Message) -> Message {
        let Some(q) = req.questions.first() else {
            resp.set_rcode(Rcode::FORMERR);
            return resp;
        };
        let secondaries = self.secondaries.read().expect("secondaries lock");
        match secondaries.get(&q.name) {
            // Peers on a dual-stack socket show up as IPv4-mapped addresses.
            Some(s) if s.primaries.contains(&client.to_canonical()) => {
                tracing::info!(%client, zone = %name::fqdn(&q.name), "NOTIFY received");
                self.metrics.notify();
                s.wake.notify_one();
                resp.header.authoritative = true;
            }
            Some(_) => {
                tracing::info!(%client, zone = %name::fqdn(&q.name), "NOTIFY from a non-primary ignored");
                resp.set_rcode(Rcode::REFUSED);
            }
            None => resp.set_rcode(Rcode::NOTAUTH),
        }
        resp
    }
}
