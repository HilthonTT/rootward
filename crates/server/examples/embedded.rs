//! A DNS server inside your own program, for example to serve test names.
//!
//! ```sh
//! cargo run -p rootward-server --example embedded
//! ```

use std::sync::Arc;

use rootward_proto::{RecordType, zonefile};
use rootward_resolver::client::{self, QueryOptions};
use rootward_server::{Acl, Handler, Server, ServerConfig, Zone, ZoneSet};

const ZONE: &str = "
$TTL 60
@     IN SOA ns hostmaster 1 2h 15m 2w 5m
      IN NS  ns
ns    IN A   127.0.0.1
*.app IN A   127.0.0.1
";

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let zone = Zone::new("test", zonefile::parse(ZONE, "test", "test.zone")?)?;

    // No resolver, so this only answers for its zones. To recurse as well,
    // pass `Some(Resolver::new(config).into_shared())` and the clients that
    // may use it.
    let handler = Arc::new(Handler::new(
        ZoneSet::new(vec![zone])?,
        None,
        Acl::default(),
        1232,
    ));

    // Port 0 picks a free port.
    let config = ServerConfig {
        listen: vec!["127.0.0.1:0".parse()?],
        ..ServerConfig::default()
    };
    let server = Server::bind(config, handler).await?;
    let address = server.local_addrs()[0];

    // The server runs until the future it is given completes.
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let running = tokio::spawn(server.run(async {
        let _ = stopped.await;
    }));

    let reply = client::query(
        address,
        "shop.app.test",
        RecordType::A,
        QueryOptions::default(),
    )
    .await?;
    for record in &reply.answers {
        println!("{record}");
    }

    let _ = stop.send(());
    running.await?;
    Ok(())
}
