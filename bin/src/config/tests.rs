use std::time::Duration;

use rootward_proto::dnssec::sign::Denial;
use rootward_server::ZoneSource;

use super::*;

#[test]
fn example_config_parses() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../config/rootward.toml");
    let config = Config::load(&path).unwrap();
    assert!(config.recursion.enabled);
    assert!(!config.zones.is_empty());
    let zones = config.zone_configs().unwrap();
    let ZoneSource::Primary { file, .. } = &zones[0].source else {
        panic!("example zone is a primary zone");
    };
    assert!(file.exists());
}

#[test]
fn reloads_tell_what_needs_a_restart() {
    let old: Config = toml::from_str("").unwrap();
    let acl: Config =
        toml::from_str("[recursion]\nallow = [\"10.0.0.0/8\"]\n[rate_limit]\nslip = 1\n").unwrap();
    assert!(acl.needs_restart(&old).is_empty(), "applied by a reload");
    let moved: Config =
        toml::from_str("[server]\nlisten = [\"127.0.0.1:5300\"]\n[cache]\nmax_entries = 5\n")
            .unwrap();
    assert_eq!(moved.needs_restart(&old), ["server", "cache"]);
}

#[test]
fn rejects_unknown_keys_and_bad_values() {
    assert!(toml::from_str::<Config>("[server]\nlisen = []\n").is_err());
    let mut c: Config =
        toml::from_str("[recursion]\nforwarders = [\"1.1.1.1\", \"[::1]:5353\"]\n").unwrap();
    assert_eq!(c.forwarders().unwrap()[0].addr.port(), 53);
    c.recursion.forwarders = vec!["tls://9.9.9.9#dns.quad9.net".into()];
    assert_eq!(c.forwarders().unwrap()[0].addr.port(), 853);
    c.recursion.forwarders.push("nope".into());
    assert!(c.forwarders().is_err());
    let c: Config = toml::from_str("[recursion]\nenabled = false\n").unwrap();
    assert!(c.validate().is_err());

    let c: Config = toml::from_str("[[zones]]\norigin = \"a.test\"\n").unwrap();
    assert!(c.zone_configs().is_err(), "a primary zone needs a file");
    let c: Config = toml::from_str(
        "[[zones]]\norigin = \"a.test\"\nprimaries = [\"192.0.2.1\"]\nnotify = [\"[2001:db8::1]:5300\"]\n",
    )
    .unwrap();
    let z = &c.zone_configs().unwrap()[0];
    assert!(
        matches!(&z.source, ZoneSource::Secondary { primaries, file: None } if primaries[0].port() == 53)
    );
    assert_eq!(z.notify[0].port(), 5300);

    let c: Config = toml::from_str(
        "[[zones]]\norigin = \"a.test\"\nfile = \"a.zone\"\ndnssec = { keys = \"keys\", nsec3 = true, opt_out = true }\n",
    )
    .unwrap();
    let z = &c.zone_configs().unwrap()[0];
    let ZoneSource::Primary {
        signing: Some(s), ..
    } = &z.source
    else {
        panic!("signed primary expected");
    };
    assert!(matches!(
        s.denial,
        Denial::Nsec3 {
            opt_out: true,
            iterations: 0,
            ..
        }
    ));
    assert_eq!(s.validity, Duration::from_secs(14 * 86_400));

    let c: Config = toml::from_str("[server]\ndot_listen = [\"127.0.0.1:853\"]\n").unwrap();
    assert!(
        c.validate().is_err(),
        "encrypted transports need a certificate"
    );
}

#[test]
fn sample_setups_are_valid() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../config/examples");
    let mut found = 0;
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|e| e != "toml") {
            continue;
        }
        let valid = Config::load(&path).and_then(|config| {
            config.resolver_config()?;
            rootward_server::check_zones(&config.zone_configs()?)
        });
        assert!(valid.is_ok(), "{}: {:?}", path.display(), valid.err());
        found += 1;
    }
    assert_eq!(found, 4);
}
