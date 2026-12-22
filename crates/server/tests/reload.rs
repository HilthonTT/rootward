//! Reloading the configuration adds, removes and changes zones.

use std::path::Path;

use rootward_server::{Acl, Handler, ZoneConfig, ZoneManager, ZoneSource, load_zones};

fn zone_file(dir: &Path, origin: &str) -> ZoneConfig {
    let file = dir.join(format!("{origin}.zone"));
    std::fs::write(
        &file,
        format!(
            "$ORIGIN {origin}.\n$TTL 300\n@ SOA ns host 1 60 30 600 60\n@ NS ns\nns A 192.0.2.1\n"
        ),
    )
    .unwrap();
    primary(origin, &file)
}

fn primary(origin: &str, file: &Path) -> ZoneConfig {
    ZoneConfig {
        origin: origin.into(),
        source: ZoneSource::Primary {
            file: file.to_path_buf(),
            signing: None,
        },
        allow_transfer: Acl::default(),
        notify: Vec::new(),
    }
}

#[tokio::test]
async fn reconfigure_adds_removes_and_changes_zones() {
    let dir = tempfile::tempdir().unwrap();
    let a = zone_file(dir.path(), "a.test");
    let b = zone_file(dir.path(), "b.test");
    let handler = std::sync::Arc::new(Handler::new(
        load_zones(std::slice::from_ref(&a)).unwrap(),
        None,
        Acl::default(),
        1232,
    ));
    let manager = ZoneManager::new(vec![a.clone()], handler.clone());
    manager.start();
    let served = || {
        let mut origins: Vec<String> = handler
            .zones()
            .zones()
            .iter()
            .map(|z| z.origin().to_string())
            .collect();
        origins.sort();
        origins
    };

    assert_eq!(manager.reconfigure(vec![a.clone(), b.clone()]).unwrap(), 2);
    assert_eq!(served(), ["a.test", "b.test"]);

    assert_eq!(manager.reconfigure(vec![b.clone()]).unwrap(), 1);
    assert_eq!(served(), ["b.test"]);

    // A zone that fails to load leaves everything as it was.
    let broken = primary("c.test", &dir.path().join("missing.zone"));
    assert!(manager.reconfigure(vec![b.clone(), broken]).is_err());
    assert_eq!(served(), ["b.test"]);

    // So does listing a zone twice, which startup rejects too.
    let twice = vec![b.clone(), b.clone()];
    assert!(load_zones(&twice).is_err());
    assert!(manager.reconfigure(twice).is_err());

    // Changed settings apply to the zone being served.
    let local = "127.0.0.1".parse().unwrap();
    assert!(
        !handler
            .zones()
            .get("b.test")
            .unwrap()
            .allows_transfer(local)
    );
    let open = ZoneConfig {
        allow_transfer: Acl::parse(&["127.0.0.1"]).unwrap(),
        ..b
    };
    manager.reconfigure(vec![open]).unwrap();
    assert!(
        handler
            .zones()
            .get("b.test")
            .unwrap()
            .allows_transfer(local)
    );
}
