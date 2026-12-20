//! Upstream query client (UDP with TCP fallback).
//!
//! Spoofing defenses: a random 16-bit query id, a fresh randomly-chosen
//! source port per query (the socket is bound to port 0), a connected socket
//! so datagrams from other addresses are discarded by the kernel, and replies
//! are only accepted if their id *and* question match the query.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use kitsunedns_proto::message::MAX_MESSAGE_LEN;
use kitsunedns_proto::{Edns, Error, Message, Rcode, RecordType, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::{Instant, timeout, timeout_at};

/// EDNS buffer size advertised upstream (DNS flag day 2020 recommendation).
pub const EDNS_PAYLOAD: u16 = 1232;

#[derive(Clone, Copy, Debug)]
pub struct QueryOptions {
    pub recursion_desired: bool,
    pub dnssec_ok: bool,
    pub checking_disabled: bool,
    pub timeout: Duration,
}

impl Default for QueryOptions {
    fn default() -> Self {
        QueryOptions {
            recursion_desired: false,
            dnssec_ok: false,
            checking_disabled: false,
            timeout: Duration::from_millis(1500),
        }
    }
}

/// Sends one query to `server` and returns the validated reply.
pub async fn query(
    server: SocketAddr,
    qname: &str,
    qtype: RecordType,
    opts: QueryOptions,
) -> Result<Message> {
    let msg = build_query(qname, qtype, &opts, true);
    let resp = udp_exchange(server, &msg, opts.timeout).await?;
    if resp.header.truncated {
        return tcp_exchange(server, &msg, opts.timeout).await;
    }
    // Some old servers reject EDNS with FORMERR; retry once without it.
    if resp.rcode() == Rcode::FORMERR && resp.edns.is_none() {
        let plain = build_query(qname, qtype, &opts, false);
        let resp = udp_exchange(server, &plain, opts.timeout).await?;
        if resp.header.truncated {
            return tcp_exchange(server, &plain, opts.timeout).await;
        }
        return Ok(resp);
    }
    Ok(resp)
}

pub(crate) fn build_query(
    qname: &str,
    qtype: RecordType,
    opts: &QueryOptions,
    edns: bool,
) -> Message {
    let edns = edns.then(|| Edns::new(EDNS_PAYLOAD, opts.dnssec_ok));
    let mut msg = Message::query(rand::random(), qname, qtype, edns);
    msg.header.recursion_desired = opts.recursion_desired;
    msg.header.checking_disabled = opts.checking_disabled;
    msg
}

/// True when `resp` is a reply to `query`.
pub fn is_reply_to(resp: &Message, query: &Message) -> bool {
    resp.header.response
        && resp.header.id == query.header.id
        && resp.header.opcode == query.header.opcode
        && resp.questions == query.questions
}

/// Sends `msg` over UDP from a fresh random port and waits for its reply.
pub async fn udp_exchange(server: SocketAddr, msg: &Message, wait: Duration) -> Result<Message> {
    let bind: SocketAddr = if server.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let socket = UdpSocket::bind(bind).await?;
    socket.connect(server).await?;
    socket.send(&msg.to_bytes(MAX_MESSAGE_LEN)?).await?;

    let deadline = Instant::now() + wait;
    let mut buf = vec![0u8; MAX_MESSAGE_LEN];
    loop {
        let len = timeout_at(deadline, socket.recv(&mut buf))
            .await
            .map_err(|_| Error::Timeout)??;
        // Unparseable or mismatched datagrams may be spoofing attempts:
        // ignore them and keep waiting for the genuine reply.
        match Message::from_bytes(&buf[..len]) {
            Ok(resp) if is_reply_to(&resp, msg) => return Ok(resp),
            Ok(_) => tracing::debug!(%server, "discarding mismatched reply"),
            Err(e) => tracing::debug!(%server, error = %e, "discarding malformed reply"),
        }
    }
}

/// Sends `msg` over TCP and waits for its reply.
pub async fn tcp_exchange(server: SocketAddr, msg: &Message, wait: Duration) -> Result<Message> {
    let exchange = async {
        let mut stream = TcpStream::connect(server).await?;
        let bytes = msg.to_bytes(MAX_MESSAGE_LEN)?;
        let mut framed = Vec::with_capacity(bytes.len() + 2);
        framed.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
        framed.extend_from_slice(&bytes);
        stream.write_all(&framed).await?;

        let len = stream.read_u16().await? as usize;
        let mut buf = vec![0u8; len];
        stream.read_exact(&mut buf).await?;
        let resp = Message::from_bytes(&buf)?;
        if !is_reply_to(&resp, msg) {
            return Err(Error::malformed("TCP reply does not match the query"));
        }
        Ok(resp)
    };
    // TCP gets more time: connection setup costs an extra round trip.
    timeout(wait * 2, exchange)
        .await
        .map_err(|_| Error::Timeout)?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replies_must_match_id_and_question() {
        let q = Message::query(1234, "example.com", RecordType::A, None);
        let mut good = Message::response_to(&q);
        assert!(is_reply_to(&good, &q));

        good.header.id = 4321;
        assert!(!is_reply_to(&good, &q), "wrong id");

        let mut other = Message::response_to(&q);
        other.questions[0].name = "bank.com".into();
        assert!(!is_reply_to(&other, &q), "wrong question");

        let mut not_response = Message::response_to(&q);
        not_response.header.response = false;
        assert!(!is_reply_to(&not_response, &q), "QR bit not set");
    }
}
