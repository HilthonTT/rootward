//! Looks up a name, either through the resolver in this process or by asking
//! a server, which makes it a small stand-in for `dig`.
//!
//! ```sh
//! cargo run -p rootward-resolver --example lookup -- example.com
//! cargo run -p rootward-resolver --example lookup -- example.com MX @127.0.0.1:2053
//! ```

use std::net::{IpAddr, SocketAddr};

use rootward_proto::{Record, RecordType};
use rootward_resolver::client::{self, QueryOptions};
use rootward_resolver::{Resolver, ResolverConfig};

type Error = Box<dyn std::error::Error>;

#[tokio::main]
async fn main() -> Result<(), Error> {
    let mut name = None;
    let mut qtype = RecordType::A;
    let mut server = None;
    for arg in std::env::args().skip(1) {
        if let Some(address) = arg.strip_prefix('@') {
            server = Some(parse_server(address)?);
        } else if name.is_none() {
            name = Some(arg);
        } else {
            qtype = arg.parse()?;
        }
    }
    let name = name.ok_or("usage: lookup NAME [TYPE] [@SERVER[:PORT]]")?;
    match server {
        Some(server) => ask(server, &name, qtype).await,
        None => resolve(&name, qtype).await,
    }
}

/// Resolves from the root servers down, checking DNSSEC on the way.
async fn resolve(name: &str, qtype: RecordType) -> Result<(), Error> {
    let resolver = Resolver::new(ResolverConfig::default());
    let answer = resolver.resolve(name, qtype).await?;
    println!("; {}, DNSSEC: {}", answer.rcode, answer.security);
    print(&answer.answers);
    Ok(())
}

/// Sends one question to a DNS server.
async fn ask(server: SocketAddr, name: &str, qtype: RecordType) -> Result<(), Error> {
    let options = QueryOptions {
        recursion_desired: true,
        dnssec_ok: true,
        ..QueryOptions::default()
    };
    let reply = client::query(server, name, qtype, options).await?;
    let mut flags = String::new();
    if reply.header.authoritative {
        flags += " aa";
    }
    if reply.header.authentic_data {
        flags += " ad";
    }
    println!("; {}, flags:{flags}", reply.rcode());
    for error in reply.edns.iter().flat_map(|e| e.extended_errors()) {
        println!("; extended error {}: {}", error.code, error.text);
    }
    print(&reply.answers);
    Ok(())
}

fn print(records: &[Record]) {
    for record in records.iter().filter(|r| r.rtype() != RecordType::RRSIG) {
        println!("{record}");
    }
}

fn parse_server(s: &str) -> Result<SocketAddr, Error> {
    match s.parse::<IpAddr>() {
        Ok(ip) => Ok(SocketAddr::new(ip, 53)),
        Err(_) => Ok(s.parse()?),
    }
}
