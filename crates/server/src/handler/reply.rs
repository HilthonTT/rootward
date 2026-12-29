//! Finishing touches on replies: extended errors, DNSSEC records the client
//! did not ask for, and the question as it was spelled.

use rootward_proto::header::HEADER_LEN;
use rootward_proto::message::{MIN_UDP_PAYLOAD, peek_header};
use rootward_proto::{ExtendedError, Header, Message, Rcode, Record, RecordType};

/// Adds an Extended DNS Error (RFC 8914) for clients that use EDNS.
pub(super) fn add_ede(resp: &mut Message, ede: &ExtendedError) {
    if let Some(edns) = &mut resp.edns {
        edns.push_extended_error(ede);
    }
}

/// The Extended DNS Error for a failed resolution.
pub(super) fn failure_ede(error: &str) -> ExtendedError {
    let unreachable = ["timed out", "no reachable", "no name servers", "answered"];
    if unreachable.iter().any(|s| error.contains(s)) {
        ExtendedError::new(ExtendedError::NO_REACHABLE_AUTHORITY, "")
    } else if error.contains("i/o error") {
        ExtendedError::new(ExtendedError::NETWORK_ERROR, "")
    } else {
        ExtendedError::new(ExtendedError::OTHER, error)
    }
}

/// Removes DNSSEC records for clients that didn't ask for them (DO=0),
/// except when the query was for that type.
pub(super) fn strip_dnssec(
    records: Vec<Record>,
    dnssec_ok: bool,
    qtype: RecordType,
) -> Vec<Record> {
    if dnssec_ok {
        return records;
    }
    records
        .into_iter()
        .filter(|r| !r.rtype().is_dnssec() || r.rtype() == qtype)
        .collect()
}

/// Spells the response's question name the way the request did.
///
/// Names are lowercased when parsed, but clients that randomize the case of
/// their questions to detect spoofing (DNS 0x20) expect their own spelling
/// back, so the response bytes are patched with the request's.
pub(super) fn echo_question_case(req: &[u8], resp: &mut [u8]) {
    let (Some(asked), Some(answered)) = (question_name(req), question_name(resp)) else {
        return;
    };
    let asked = &req[asked];
    let answered = &mut resp[answered];
    if asked.eq_ignore_ascii_case(answered) {
        answered.copy_from_slice(asked);
    }
}

/// Where the first question's name sits in a wire-format message, if the
/// message has a question and its name is uncompressed.
pub(super) fn question_name(msg: &[u8]) -> Option<std::ops::Range<usize>> {
    let header = msg.get(..HEADER_LEN)?;
    if u16::from_be_bytes([header[4], header[5]]) == 0 {
        return None;
    }
    let mut end = HEADER_LEN;
    loop {
        let len = *msg.get(end)? as usize;
        end += 1;
        match len {
            0 => break,
            l if l & 0xC0 != 0 => return None,
            l => end += l,
        }
    }
    (end <= msg.len()).then_some(HEADER_LEN..end)
}

/// A FORMERR reply for a request we couldn't parse, if its header is
/// readable and it isn't itself a response.
pub(super) fn formerr_for(data: &[u8]) -> Option<Vec<u8>> {
    let header = peek_header(data)?;
    if header.response {
        return None;
    }
    let mut resp = Message {
        header: Header {
            id: header.id,
            response: true,
            opcode: header.opcode,
            recursion_desired: header.recursion_desired,
            ..Header::default()
        },
        ..Message::default()
    };
    resp.set_rcode(Rcode::FORMERR);
    resp.to_bytes(MIN_UDP_PAYLOAD as usize).ok()
}
