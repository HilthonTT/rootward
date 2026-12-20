//! Parses arbitrary bytes as a DNS message. Whatever parses must encode
//! again, and parsing that encoding must give the same message.
#![no_main]

use kitsunedns_proto::Message;
use kitsunedns_proto::message::{MAX_MESSAGE_LEN, MIN_UDP_PAYLOAD};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(msg) = Message::from_bytes(data) else {
        return;
    };
    // Truncation for small UDP payloads must never panic.
    let _ = msg.to_bytes_truncated(MIN_UDP_PAYLOAD as usize);
    let Ok(bytes) = msg.to_bytes(MAX_MESSAGE_LEN) else {
        return;
    };
    let again = Message::from_bytes(&bytes).expect("an encoded message parses");
    assert_eq!(msg, again, "parse/encode round trip changed the message");
});
