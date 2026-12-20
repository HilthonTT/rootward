//! Feeds arbitrary requests to the request handler, serving the example
//! zone without recursion: no request may panic, and every reply must be a
//! well-formed DNS message.
#![no_main]

use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, OnceLock};

use kitsunedns_proto::{Message, zonefile};
use kitsunedns_server::{Acl, Handler, Transport, Zone, ZoneSet};
use libfuzzer_sys::fuzz_target;

const ZONE: &str = include_str!("../../config/zones/example.internal.zone");

fn handler() -> &'static (tokio::runtime::Runtime, Arc<Handler>) {
    static HANDLER: OnceLock<(tokio::runtime::Runtime, Arc<Handler>)> = OnceLock::new();
    HANDLER.get_or_init(|| {
        let records = zonefile::parse(ZONE, "example.internal", "example.internal.zone").unwrap();
        let zone = Zone::new("example.internal", records).unwrap();
        let handler = Handler::new(
            ZoneSet::new(vec![zone]).unwrap(),
            None,
            Acl::default(),
            1232,
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        (runtime, Arc::new(handler))
    })
}

fuzz_target!(|data: &[u8]| {
    let (runtime, handler) = handler();
    let client = IpAddr::V4(Ipv4Addr::LOCALHOST);
    runtime.block_on(async {
        if let Some(reply) = handler.handle(data, client, Transport::Udp).await {
            assert!(reply.len() <= 1232, "UDP reply exceeds the advertised size");
            Message::from_bytes(&reply).expect("replies parse");
        }
        for reply in handler.handle_stream(data, client, Transport::Tcp).await {
            Message::from_bytes(&reply).expect("replies parse");
        }
    });
});
