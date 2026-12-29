//! Online signing: zones are signed as they load, reloads only re-sign
//! changed content, and signatures are refreshed before they expire.

use std::sync::Arc;
use std::time::Duration;

use rootward_proto::dnssec::sign::{Denial, sign_zone_with};
use rootward_proto::dnssec::{now, verify};
use rootward_proto::{Record, RecordType, zonefile};
use rootward_server::signing::{self, SigningConfig};
use rootward_server::{
    Acl, Handler, Zone, ZoneConfig, ZoneManager, ZoneSet, ZoneSource, check_zones, load_zones,
};

const ZONE: &str = "$ORIGIN signed.test.\n$TTL 300\n@ SOA ns host 7 60 30 600 60\n@ NS ns\nns A 192.0.2.1\nwww A 192.0.2.10\n";

fn config(dir: &std::path::Path, denial: Denial) -> ZoneConfig {
    ZoneConfig {
        origin: "signed.test".into(),
        source: ZoneSource::Primary {
            file: dir.join("z.zone"),
            signing: Some(SigningConfig {
                keys: dir.join("keys"),
                denial,
                validity: Duration::from_secs(14 * 86_400),
            }),
        },
        allow_transfer: Acl::default(),
        notify: vec![],
    }
}

fn rrset(records: &[Record], owner: &str, t: RecordType) -> Vec<Record> {
    records
        .iter()
        .filter(|r| r.name == owner && r.rtype() == t)
        .cloned()
        .collect()
}

#[tokio::test]
async fn zones_are_signed_on_load_and_reload() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("z.zone"), ZONE).unwrap();
    let nsec3 = Denial::Nsec3 {
        iterations: 0,
        salt: vec![],
        opt_out: false,
    };
    let configs = vec![config(dir.path(), nsec3)];
    let zones = load_zones(&configs).unwrap();
    let zone = zones.get("signed.test").unwrap().clone();
    assert!(zone.is_signed());
    assert_eq!(zone.serial(), 7, "first signing keeps the file's serial");
    let records = zone.records();
    assert!(records.iter().any(|r| r.rtype() == RecordType::NSEC3));

    // Keys were generated on disk and sign the data.
    let (_, zsk) = signing::zone_keys(&dir.path().join("keys"), "signed.test").unwrap();
    let www = rrset(&records, "www.signed.test", RecordType::A);
    let sig = verify::signatures_for(&records, "www.signed.test", RecordType::A)[0].clone();
    verify::verify_rrset(&www, &sig, &zsk.dnskey, now()).unwrap();
    let remaining = signing::resign_after(&records, Duration::from_secs(14 * 86_400));
    assert!(remaining > Duration::from_secs(6 * 86_400), "{remaining:?}");

    let handler = Arc::new(Handler::new(zones, None, Acl::default(), 1232));
    let manager = ZoneManager::new(configs, handler.clone());

    // Unchanged content: nothing is re-signed.
    manager.reload().unwrap();
    assert!(Arc::ptr_eq(
        &handler.zones().get("signed.test").unwrap().clone(),
        &zone
    ));

    // Changed content: re-signed with a higher serial, even though the
    // file's serial didn't move.
    std::fs::write(
        dir.path().join("z.zone"),
        format!("{ZONE}new A 192.0.2.20\n"),
    )
    .unwrap();
    manager.reload().unwrap();
    let zone2 = handler.zones().get("signed.test").unwrap().clone();
    assert_eq!(zone2.serial(), 8);
    let new = zone2.records();
    assert!(!verify::signatures_for(&new, "new.signed.test", RecordType::A).is_empty());
}

#[test]
fn checking_a_signed_zone_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("z.zone"), ZONE).unwrap();
    let zones = check_zones(&[config(dir.path(), Denial::Nsec)]).unwrap();
    assert!(zones.get("signed.test").unwrap().is_signed());
    assert!(!dir.path().join("keys").exists());

    // Settings that signing would reject are found too.
    let too_many = Denial::Nsec3 {
        iterations: 500,
        salt: vec![],
        opt_out: false,
    };
    assert!(check_zones(&[config(dir.path(), too_many)]).is_err());
}

#[tokio::test]
async fn expiring_signatures_are_refreshed() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("z.zone"), ZONE).unwrap();
    let configs = vec![config(dir.path(), Denial::Nsec)];

    // Serve a copy whose signatures expire in two minutes.
    let (ksk, zsk) = signing::zone_keys(&dir.path().join("keys"), "signed.test").unwrap();
    let records = zonefile::parse(ZONE, "signed.test", "t").unwrap();
    let soon = sign_zone_with(
        "signed.test",
        records,
        &ksk,
        &zsk,
        now() - 60,
        now() + 120,
        &Denial::Nsec,
    )
    .unwrap();
    assert!(signing::resign_after(&soon, Duration::from_secs(14 * 86_400)).is_zero());
    let handler = Arc::new(Handler::new(
        ZoneSet::new(vec![Zone::new("signed.test", soon).unwrap()]).unwrap(),
        None,
        Acl::default(),
        1232,
    ));
    ZoneManager::new(configs, handler.clone()).start();

    let mut refreshed = None;
    for _ in 0..50 {
        let zone = handler.zones().get("signed.test").unwrap().clone();
        if zone.serial() == 8 {
            refreshed = Some(zone);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let zone = refreshed.expect("zone was not re-signed");
    let earliest = signing::earliest_expiration(&zone.records()).unwrap();
    assert!(earliest > now() + 13 * 86_400);
}
