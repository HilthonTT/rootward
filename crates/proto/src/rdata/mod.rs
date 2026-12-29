//! Typed record data.

mod bitmap;
#[cfg(test)]
mod tests;
mod text;
mod wire;

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::types::RecordType;

pub use bitmap::{decode_type_bitmap, encode_type_bitmap};
pub use wire::encode_rrsig_header;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Soa {
    pub mname: String,
    pub rname: String,
    pub serial: u32,
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
    pub minimum: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Ds {
    pub key_tag: u16,
    pub algorithm: u8,
    pub digest_type: u8,
    pub digest: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Dnskey {
    pub flags: u16,
    pub protocol: u8,
    pub algorithm: u8,
    pub public_key: Vec<u8>,
}

impl Dnskey {
    pub const ZONE_KEY: u16 = 0x0100;
    pub const SEP: u16 = 0x0001;
    pub const REVOKE: u16 = 0x0080;
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Rrsig {
    pub type_covered: RecordType,
    pub algorithm: u8,
    pub labels: u8,
    pub original_ttl: u32,
    pub expiration: u32,
    pub inception: u32,
    pub key_tag: u16,
    pub signer_name: String,
    pub signature: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Nsec3 {
    pub hash_algorithm: u8,
    pub flags: u8,
    pub iterations: u16,
    pub salt: Vec<u8>,
    pub next_hashed: Vec<u8>,
    pub types: Vec<RecordType>,
}

impl Nsec3 {
    pub const OPT_OUT: u8 = 0x01;
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum RData {
    A(Ipv4Addr),
    AAAA(Ipv6Addr),
    NS(String),
    CNAME(String),
    PTR(String),
    DNAME(String),
    MX {
        preference: u16,
        exchange: String,
    },
    SOA(Soa),
    TXT(Vec<Vec<u8>>),
    SRV {
        priority: u16,
        weight: u16,
        port: u16,
        target: String,
    },
    /// Raw EDNS options; see `message::Edns`.
    OPT(Vec<u8>),
    DS(Ds),
    DNSKEY(Dnskey),
    RRSIG(Rrsig),
    NSEC {
        /// Kept in its original case, unlike other names: it is signed that
        /// way (RFC 6840 section 5.1).
        next: String,
        types: Vec<RecordType>,
    },
    NSEC3(Nsec3),
    /// Any other type, kept as opaque bytes (RFC 3597).
    Unknown {
        rtype: u16,
        data: Vec<u8>,
    },
}

impl RData {
    pub fn rtype(&self) -> RecordType {
        match self {
            RData::A(_) => RecordType::A,
            RData::AAAA(_) => RecordType::AAAA,
            RData::NS(_) => RecordType::NS,
            RData::CNAME(_) => RecordType::CNAME,
            RData::PTR(_) => RecordType::PTR,
            RData::DNAME(_) => RecordType::DNAME,
            RData::MX { .. } => RecordType::MX,
            RData::SOA(_) => RecordType::SOA,
            RData::TXT(_) => RecordType::TXT,
            RData::SRV { .. } => RecordType::SRV,
            RData::OPT(_) => RecordType::OPT,
            RData::DS(_) => RecordType::DS,
            RData::DNSKEY(_) => RecordType::DNSKEY,
            RData::RRSIG(_) => RecordType::RRSIG,
            RData::NSEC { .. } => RecordType::NSEC,
            RData::NSEC3(_) => RecordType::NSEC3,
            RData::Unknown { rtype, .. } => RecordType::from(*rtype),
        }
    }

    /// The domain name this record points at, for additional-section
    /// processing and delegation following.
    pub fn target_name(&self) -> Option<&str> {
        match self {
            RData::NS(n) | RData::CNAME(n) | RData::PTR(n) | RData::DNAME(n) => Some(n),
            RData::MX { exchange, .. } => Some(exchange),
            RData::SRV { target, .. } => Some(target),
            _ => None,
        }
    }
}
