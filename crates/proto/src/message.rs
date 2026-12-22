//! Whole DNS messages, including EDNS(0) (RFC 6891).

use crate::error::{Error, Result};
use crate::header::{HEADER_LEN, Header};
use crate::name;
use crate::rdata::RData;
use crate::record::Record;
use crate::types::{CLASS_IN, OPCODE_QUERY, Rcode, RecordType};
use crate::wire::{Reader, Writer};

/// Largest message size over UDP without EDNS.
pub const MIN_UDP_PAYLOAD: u16 = 512;
/// Largest message size over TCP.
pub const MAX_MESSAGE_LEN: usize = 65_535;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Question {
    pub name: String,
    pub qtype: RecordType,
    pub qclass: u16,
}

impl Question {
    pub fn new(name: impl Into<String>, qtype: RecordType) -> Question {
        Question {
            name: name.into(),
            qtype,
            qclass: CLASS_IN,
        }
    }

    fn read(r: &mut Reader<'_>) -> Result<Question> {
        Ok(Question {
            name: r.read_name()?,
            qtype: RecordType::from(r.read_u16()?),
            qclass: r.read_u16()?,
        })
    }

    fn write(&self, w: &mut Writer) -> Result<()> {
        w.write_name(&self.name, true)?;
        w.write_u16(self.qtype.to_u16())?;
        w.write_u16(self.qclass)
    }
}

/// EDNS option code of an Extended DNS Error (RFC 8914).
pub const OPTION_EDE: u16 = 15;

/// An Extended DNS Error (RFC 8914): why a response is what it is,
/// typically why it is SERVFAIL or REFUSED.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ExtendedError {
    pub code: u16,
    /// Optional human-readable detail ("EXTRA-TEXT").
    pub text: String,
}

impl ExtendedError {
    pub const OTHER: u16 = 0;
    pub const STALE_ANSWER: u16 = 3;
    pub const DNSSEC_BOGUS: u16 = 6;
    pub const SIGNATURE_EXPIRED: u16 = 7;
    pub const SIGNATURE_NOT_YET_VALID: u16 = 8;
    pub const DNSKEY_MISSING: u16 = 9;
    pub const RRSIGS_MISSING: u16 = 10;
    pub const NSEC_MISSING: u16 = 12;
    pub const PROHIBITED: u16 = 18;
    pub const NOT_AUTHORITATIVE: u16 = 20;
    pub const NO_REACHABLE_AUTHORITY: u16 = 22;
    pub const NETWORK_ERROR: u16 = 23;

    pub fn new(code: u16, text: impl Into<String>) -> ExtendedError {
        ExtendedError {
            code,
            text: text.into(),
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut data = self.code.to_be_bytes().to_vec();
        data.extend_from_slice(self.text.as_bytes());
        data
    }

    fn decode(data: &[u8]) -> Option<ExtendedError> {
        let (code, text) = data.split_first_chunk::<2>()?;
        Some(ExtendedError {
            code: u16::from_be_bytes(*code),
            text: String::from_utf8_lossy(text).into_owned(),
        })
    }
}

/// EDNS(0) pseudo-record contents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Edns {
    pub udp_payload: u16,
    pub ext_rcode: u8,
    pub version: u8,
    pub dnssec_ok: bool,
    /// Raw option TLVs (see [`Edns::options`]).
    pub options: Vec<u8>,
}

impl Edns {
    pub fn new(udp_payload: u16, dnssec_ok: bool) -> Edns {
        Edns {
            udp_payload,
            ext_rcode: 0,
            version: 0,
            dnssec_ok,
            options: Vec::new(),
        }
    }

    /// The options as (code, data) pairs. A truncated trailing option is
    /// ignored.
    pub fn options(&self) -> impl Iterator<Item = (u16, &[u8])> {
        let mut rest = self.options.as_slice();
        std::iter::from_fn(move || {
            let (head, tail) = rest.split_first_chunk::<4>()?;
            let code = u16::from_be_bytes([head[0], head[1]]);
            let len = u16::from_be_bytes([head[2], head[3]]) as usize;
            let data = tail.get(..len)?;
            rest = &tail[len..];
            Some((code, data))
        })
    }

    pub fn push_option(&mut self, code: u16, data: &[u8]) {
        self.options.extend_from_slice(&code.to_be_bytes());
        self.options
            .extend_from_slice(&(data.len().min(u16::MAX as usize) as u16).to_be_bytes());
        self.options
            .extend_from_slice(&data[..data.len().min(u16::MAX as usize)]);
    }

    pub fn extended_errors(&self) -> Vec<ExtendedError> {
        self.options()
            .filter(|(code, _)| *code == OPTION_EDE)
            .filter_map(|(_, data)| ExtendedError::decode(data))
            .collect()
    }

    pub fn push_extended_error(&mut self, ede: &ExtendedError) {
        self.push_option(OPTION_EDE, &ede.encode());
    }

    fn from_record(rec: Record) -> Result<Edns> {
        if !rec.name.is_empty() {
            return Err(Error::malformed("OPT record not owned by the root"));
        }
        let RData::OPT(options) = rec.rdata else {
            unreachable!("caller checked the type");
        };
        Ok(Edns {
            udp_payload: rec.class.max(MIN_UDP_PAYLOAD),
            ext_rcode: (rec.ttl >> 24) as u8,
            version: (rec.ttl >> 16) as u8,
            dnssec_ok: rec.ttl & 0x8000 != 0,
            options,
        })
    }

    fn to_record(&self) -> Record {
        Record {
            name: String::new(),
            class: self.udp_payload,
            ttl: (self.ext_rcode as u32) << 24
                | (self.version as u32) << 16
                | if self.dnssec_ok { 0x8000 } else { 0 },
            rdata: RData::OPT(self.options.clone()),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Message {
    pub header: Header,
    pub questions: Vec<Question>,
    pub answers: Vec<Record>,
    pub authorities: Vec<Record>,
    /// Additional records, excluding the OPT pseudo-record.
    pub additionals: Vec<Record>,
    pub edns: Option<Edns>,
}

impl Message {
    /// Builds a query message.
    pub fn query(id: u16, name: &str, qtype: RecordType, edns: Option<Edns>) -> Message {
        Message {
            header: Header {
                id,
                opcode: OPCODE_QUERY,
                ..Header::default()
            },
            questions: vec![Question::new(name, qtype)],
            edns,
            ..Message::default()
        }
    }

    /// An empty response mirroring the request's id, opcode, question and
    /// RD/CD flags.
    pub fn response_to(req: &Message) -> Message {
        Message {
            header: Header {
                id: req.header.id,
                response: true,
                opcode: req.header.opcode,
                recursion_desired: req.header.recursion_desired,
                checking_disabled: req.header.checking_disabled,
                ..Header::default()
            },
            questions: req.questions.clone(),
            ..Message::default()
        }
    }

    pub fn rcode(&self) -> Rcode {
        let ext = self.edns.as_ref().map_or(0, |e| e.ext_rcode as u16);
        Rcode(ext << 4 | self.header.rcode as u16)
    }

    pub fn set_rcode(&mut self, rcode: Rcode) {
        self.header.rcode = (rcode.0 & 0x0F) as u8;
        if let Some(edns) = &mut self.edns {
            edns.ext_rcode = (rcode.0 >> 4) as u8;
        }
    }

    pub fn dnssec_ok(&self) -> bool {
        self.edns.as_ref().is_some_and(|e| e.dnssec_ok)
    }

    pub fn from_bytes(data: &[u8]) -> Result<Message> {
        let mut r = Reader::new(data);
        let header = Header::read(&mut r)?;
        let mut msg = Message {
            header,
            ..Message::default()
        };

        for _ in 0..msg.header.qdcount {
            msg.questions.push(Question::read(&mut r)?);
        }
        for _ in 0..msg.header.ancount {
            msg.answers.push(Record::read(&mut r)?);
        }
        for _ in 0..msg.header.nscount {
            msg.authorities.push(Record::read(&mut r)?);
        }
        for _ in 0..msg.header.arcount {
            let rec = Record::read(&mut r)?;
            if rec.rtype() == RecordType::OPT {
                if msg.edns.is_some() {
                    return Err(Error::malformed("more than one OPT record"));
                }
                msg.edns = Some(Edns::from_record(rec)?);
            } else {
                msg.additionals.push(rec);
            }
        }
        Ok(msg)
    }

    /// Serializes the message, failing with `Error::BufferFull` when it
    /// does not fit in `limit` bytes.
    pub fn to_bytes(&self, limit: usize) -> Result<Vec<u8>> {
        let mut w = Writer::new(limit.min(MAX_MESSAGE_LEN));
        let mut header = self.header.clone();
        header.qdcount = self.questions.len() as u16;
        header.ancount = self.answers.len() as u16;
        header.nscount = self.authorities.len() as u16;
        header.arcount = (self.additionals.len() + self.edns.is_some() as usize) as u16;
        header.write(&mut w)?;

        for q in &self.questions {
            q.write(&mut w)?;
        }
        for rec in self
            .answers
            .iter()
            .chain(&self.authorities)
            .chain(&self.additionals)
        {
            rec.write(&mut w, true)?;
        }
        if let Some(edns) = &self.edns {
            edns.to_record().write(&mut w, false)?;
        }
        Ok(w.into_bytes())
    }

    /// True for a referral with addresses of name servers that lie inside
    /// the delegated zone.
    fn has_in_domain_glue(&self) -> bool {
        !self.header.authoritative
            && self.answers.is_empty()
            && self.authorities.iter().any(|ns| match &ns.rdata {
                RData::NS(host) => {
                    name::is_subdomain(host, &ns.name)
                        && self.additionals.iter().any(|r| r.name == *host)
                }
                _ => false,
            })
    }

    /// Serializes the message for a transport with a size `limit`. When the
    /// full message doesn't fit, the additional section is dropped first; if
    /// it still doesn't fit, all records are dropped and TC is set so the
    /// client retries over TCP.
    pub fn to_bytes_truncated(&self, limit: usize) -> Result<Vec<u8>> {
        match self.to_bytes(limit) {
            Err(Error::BufferFull) => {}
            other => return other,
        }
        if !self.additionals.is_empty() {
            let mut trimmed = self.clone();
            trimmed.additionals.clear();
            // Without its in-domain glue a referral is a dead end, so the
            // client must know it is missing (RFC 9471 section 3.1).
            trimmed.header.truncated |= self.has_in_domain_glue();
            match trimmed.to_bytes(limit) {
                Err(Error::BufferFull) => {}
                other => return other,
            }
        }
        let mut truncated = self.clone();
        truncated.answers.clear();
        truncated.authorities.clear();
        truncated.additionals.clear();
        truncated.header.truncated = true;
        truncated.to_bytes(limit)
    }
}

/// Peeks at a message id without parsing the rest (for FORMERR replies to
/// messages we couldn't parse).
pub fn peek_header(data: &[u8]) -> Option<Header> {
    if data.len() < HEADER_LEN {
        return None;
    }
    Header::read(&mut Reader::new(data)).ok()
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn sample() -> Message {
        let mut q = Message::query(7, "example.com", RecordType::A, Some(Edns::new(1232, true)));
        q.header.recursion_desired = true;
        let mut resp = Message::response_to(&q);
        resp.edns = Some(Edns::new(1232, true));
        for i in 0..4 {
            resp.answers.push(Record::new(
                "example.com",
                300,
                RData::A(Ipv4Addr::new(192, 0, 2, i)),
            ));
        }
        resp
    }

    #[test]
    fn round_trips_with_edns() {
        let msg = sample();
        let bytes = msg.to_bytes(MAX_MESSAGE_LEN).unwrap();
        let parsed = Message::from_bytes(&bytes).unwrap();
        assert_eq!(parsed.answers, msg.answers);
        assert_eq!(parsed.edns, msg.edns);
        assert!(parsed.dnssec_ok());
        assert!(parsed.header.recursion_desired);
    }

    #[test]
    fn extended_errors_round_trip() {
        let mut msg = sample();
        let edns = msg.edns.as_mut().unwrap();
        edns.push_option(10, &[1, 2, 3, 4, 5, 6, 7, 8]); // a cookie
        edns.push_extended_error(&ExtendedError::new(ExtendedError::DNSSEC_BOGUS, "bad sig"));
        edns.push_extended_error(&ExtendedError::new(ExtendedError::STALE_ANSWER, ""));
        let parsed = Message::from_bytes(&msg.to_bytes(MAX_MESSAGE_LEN).unwrap()).unwrap();
        let edns = parsed.edns.unwrap();
        assert_eq!(
            edns.extended_errors(),
            vec![ExtendedError::new(6, "bad sig"), ExtendedError::new(3, ""),]
        );
        assert_eq!(edns.options().count(), 3);

        // Truncated or short options are skipped, not trusted.
        let broken = Edns {
            options: vec![0, 15, 0, 1, 0, 0, 15, 0, 9, 1],
            ..Edns::new(1232, false)
        };
        assert!(broken.extended_errors().is_empty());
    }

    #[test]
    fn extended_rcode_round_trips() {
        let mut msg = sample();
        msg.set_rcode(Rcode::BADVERS);
        let parsed = Message::from_bytes(&msg.to_bytes(MAX_MESSAGE_LEN).unwrap()).unwrap();
        assert_eq!(parsed.rcode(), Rcode::BADVERS);
    }

    #[test]
    fn truncates_when_too_large() {
        let msg = sample();
        let bytes = msg.to_bytes_truncated(60).unwrap();
        let parsed = Message::from_bytes(&bytes).unwrap();
        assert!(parsed.header.truncated);
        assert!(parsed.answers.is_empty());
        assert_eq!(parsed.questions.len(), 1);
    }

    #[test]
    fn parses_captured_query_fixture() {
        let data = include_bytes!("../tests/fixtures/query_packet.bin");
        let msg = Message::from_bytes(data).unwrap();
        assert_eq!(msg.questions[0].name, "google.com");
        assert_eq!(msg.questions[0].qtype, RecordType::A);
    }

    #[test]
    fn parses_captured_response_fixture() {
        let data = include_bytes!("../tests/fixtures/response_packet.bin");
        let msg = Message::from_bytes(data).unwrap();
        assert!(msg.header.response);
        assert!(!msg.answers.is_empty());
        assert!(msg.answers.iter().all(|r| r.name == "google.com"));
    }

    #[test]
    fn record_rdata_length_is_respected() {
        // Header + one answer: root A record whose rdata is 6 bytes long.
        let mut data = vec![0, 1, 0x81, 0x80, 0, 0, 0, 1, 0, 0, 0, 0];
        data.extend_from_slice(&[0, 0, 1, 0, 1, 0, 0, 0, 60, 0, 6, 1, 2, 3, 4, 5, 6]);
        assert!(Message::from_bytes(&data).is_err());
    }
}
