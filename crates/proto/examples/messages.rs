//! Parsing a zone file, and turning DNS messages into bytes and back.
//!
//! ```sh
//! cargo run -p rootward-proto --example messages
//! ```

use rootward_proto::{Message, RData, RecordType, zonefile};

const ZONE: &str = "
$TTL 1h
@     IN SOA ns1 hostmaster 1 2h 15m 2w 5m
      IN NS  ns1
ns1   IN A   192.0.2.1
www   IN A   192.0.2.10
";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let records = zonefile::parse(ZONE, "example.com", "example.zone")?;

    // A question, and an answer made from the zone. Names are lowercase and
    // have no final dot throughout the library.
    let query = Message::query(1234, "www.example.com", RecordType::A, None);
    let mut reply = Message::response_to(&query);
    reply.answers = records
        .into_iter()
        .filter(|r| r.name == "www.example.com" && r.rtype() == RecordType::A)
        .collect();

    // Over the wire and back. from_bytes takes anything a stranger may send:
    // it returns an error rather than panic.
    let bytes = reply.to_bytes(1232)?;
    let received = Message::from_bytes(&bytes)?;
    println!("{} bytes, rcode {}", bytes.len(), received.rcode());
    for record in &received.answers {
        println!("{record}");
        if let RData::A(address) = record.rdata {
            assert_eq!(address.to_string(), "192.0.2.10");
        }
    }
    assert!(Message::from_bytes(&bytes[..20]).is_err());
    Ok(())
}
