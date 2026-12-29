//! Checks on upstream responses: which records a server may speak for,
//! and what kind of response it is.

use rootward_proto::{Message, RData, Rcode, Record, RecordType, name};

/// Bailiwick rule: a server for `zone` may only tell us about names in
/// `zone`. Everything else is dropped to prevent cache poisoning.
pub(super) fn scrub(msg: &mut Message, zone: &str) {
    let in_zone = |r: &Record| name::is_subdomain(&r.name, zone);
    msg.answers.retain(in_zone);
    msg.authorities.retain(in_zone);
    msg.additionals.retain(in_zone);
}

pub(super) fn answers_question(msg: &Message, qname: &str, qtype: RecordType) -> bool {
    msg.answers.iter().any(|r| {
        r.name == qname
            && (r.rtype() == qtype || r.rtype() == RecordType::CNAME || qtype == RecordType::ANY)
    })
}

/// The delegated zone if `msg` is a referral further down towards `qname`.
pub(super) fn referral_cut(msg: &Message, qname: &str, zone: &str) -> Option<String> {
    if !msg.answers.is_empty() || msg.rcode() != Rcode::NOERROR {
        return None;
    }
    msg.authorities
        .iter()
        .filter(|r| r.rtype() == RecordType::NS)
        .map(|r| r.name.as_str())
        .filter(|cut| {
            *cut != zone && name::is_subdomain(cut, zone) && name::is_subdomain(qname, cut)
        })
        .max_by_key(|cut| name::label_count(cut))
        .map(str::to_string)
}

pub(super) fn ds_from_referral(msg: Message, qname: &str) -> Message {
    let covers = |r: &Record, types: &[RecordType]| match &r.rdata {
        RData::RRSIG(s) => types.contains(&s.type_covered),
        other => types.contains(&other.rtype()),
    };
    let answers = msg
        .authorities
        .iter()
        .filter(|r| r.name == qname && covers(r, &[RecordType::DS]))
        .cloned()
        .collect();
    let authorities = msg
        .authorities
        .iter()
        .filter(|r| covers(r, &[RecordType::NSEC, RecordType::NSEC3]))
        .cloned()
        .collect();
    Message {
        answers,
        authorities,
        additionals: Vec::new(),
        ..msg
    }
}
