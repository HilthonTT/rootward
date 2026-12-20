//! Zone transfer clients: SOA serial checks, AXFR (RFC 5936) and NOTIFY
//! (RFC 1996). The serving side lives in [`crate::handler`].

use std::net::SocketAddr;
use std::time::Duration;

use kitsunedns_proto::message::MAX_MESSAGE_LEN;
use kitsunedns_proto::types::OPCODE_NOTIFY;
use kitsunedns_proto::{Error, Message, RData, Rcode, Record, RecordType, Result, name};
use kitsunedns_resolver::client::{self, QueryOptions};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout_at};

/// Refuses transfers larger than this many records.
pub const MAX_TRANSFER_RECORDS: usize = 5_000_000;

/// Asks `primary` for the zone's SOA serial.
pub async fn fetch_serial(primary: SocketAddr, origin: &str, wait: Duration) -> Result<u32> {
    let opts = QueryOptions {
        timeout: wait,
        ..QueryOptions::default()
    };
    let resp = client::query(primary, origin, RecordType::SOA, opts).await?;
    if resp.rcode() != Rcode::NOERROR || !resp.header.authoritative {
        return Err(Error::Resolve(format!(
            "{primary} is not authoritative for {} ({})",
            name::fqdn(origin),
            resp.rcode()
        )));
    }
    resp.answers
        .iter()
        .find_map(|r| match &r.rdata {
            RData::SOA(s) if r.name == origin => Some(s.serial),
            _ => None,
        })
        .ok_or_else(|| Error::Resolve(format!("{primary} returned no SOA")))
}

/// Transfers a whole zone over TCP. Returns its records (SOA first),
/// without the closing SOA.
pub async fn axfr(primary: SocketAddr, origin: &str, wait: Duration) -> Result<Vec<Record>> {
    let deadline = Instant::now() + wait;
    let io = Error::Io;
    let to = |_| Error::Timeout;
    let query = Message::query(rand::random(), origin, RecordType::AXFR, None);
    let bytes = query.to_bytes(MAX_MESSAGE_LEN)?;

    let mut stream = timeout_at(deadline, TcpStream::connect(primary))
        .await
        .map_err(to)?
        .map_err(io)?;
    let mut framed = (bytes.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(&bytes);
    timeout_at(deadline, stream.write_all(&framed))
        .await
        .map_err(to)?
        .map_err(io)?;

    let mut records: Vec<Record> = Vec::new();
    let mut first_message = true;
    loop {
        let len = timeout_at(deadline, stream.read_u16())
            .await
            .map_err(to)?
            .map_err(io)? as usize;
        let mut buf = vec![0u8; len];
        timeout_at(deadline, stream.read_exact(&mut buf))
            .await
            .map_err(to)?
            .map_err(io)?;
        let msg = Message::from_bytes(&buf)?;
        // Later messages may omit the question (RFC 5936 section 2.2).
        let matches = msg.header.response
            && msg.header.id == query.header.id
            && (msg.questions.is_empty() && !first_message || msg.questions == query.questions);
        if !matches {
            return Err(Error::Malformed(
                "transfer message does not match the query".into(),
            ));
        }
        if msg.rcode() != Rcode::NOERROR {
            return Err(Error::Resolve(format!(
                "{primary} refused the transfer ({})",
                msg.rcode()
            )));
        }
        first_message = false;
        for rec in msg.answers {
            if records.is_empty() {
                if rec.name != origin || rec.rtype() != RecordType::SOA {
                    return Err(Error::Malformed(
                        "transfer does not start with the SOA".into(),
                    ));
                }
            } else if rec.rtype() == RecordType::SOA && rec.name == origin {
                if rec != records[0] {
                    return Err(Error::Malformed("zone changed during transfer".into()));
                }
                return Ok(records);
            }
            if !name::is_subdomain(&rec.name, origin) {
                return Err(Error::Malformed(format!(
                    "transfer contains {} outside the zone",
                    name::fqdn(&rec.name)
                )));
            }
            records.push(rec);
            if records.len() > MAX_TRANSFER_RECORDS {
                return Err(Error::Malformed("transfer too large".into()));
            }
        }
    }
}

/// Tells `target` that the zone changed. Retries a few times, as UDP
/// NOTIFY must be acknowledged.
pub async fn notify(target: SocketAddr, soa: &Record, wait: Duration) -> Result<()> {
    let mut msg = Message::query(rand::random(), &soa.name, RecordType::SOA, None);
    msg.header.opcode = OPCODE_NOTIFY;
    msg.header.authoritative = true;
    msg.answers.push(soa.clone());
    let mut last = Error::Timeout;
    for _ in 0..3 {
        match client::udp_exchange(target, &msg, wait).await {
            Ok(resp) if resp.rcode() == Rcode::NOERROR => return Ok(()),
            Ok(resp) => {
                return Err(Error::Resolve(format!(
                    "{target} answered NOTIFY with {}",
                    resp.rcode()
                )));
            }
            Err(e) => last = e,
        }
    }
    Err(last)
}
