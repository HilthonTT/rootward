//! Online DNSSEC signing: keys on disk, signing zones as they load, and
//! deciding when signatures need refreshing.

use std::path::{Path, PathBuf};
use std::time::Duration;

use data_encoding::BASE64;
use rootward_proto::dnssec::now;
use rootward_proto::dnssec::sign::{Denial, SigningKey, sign_zone_with};
use rootward_proto::time::serial_le;
use rootward_proto::{RData, Record, RecordType};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigningConfig {
    /// Directory holding `<origin>.ksk.pk8` and `<origin>.zsk.pk8`; missing
    /// keys are generated.
    pub keys: PathBuf,
    pub denial: Denial,
    /// How long each signature is valid. Zones are re-signed when half of
    /// that time has passed, so published signatures always have at least
    /// half their validity left.
    pub validity: Duration,
}

/// Paths of a zone's key-signing and zone-signing keys.
pub fn key_paths(dir: &Path, origin: &str) -> (PathBuf, PathBuf) {
    let stem = if origin.is_empty() { "root" } else { origin };
    (
        dir.join(format!("{stem}.ksk.pk8")),
        dir.join(format!("{stem}.zsk.pk8")),
    )
}

/// Path of the file remembering the last SOA serial served for a signed
/// zone. Online signing raises the serial in memory only, so without it a
/// restart would fall back to the zone file's (lower) serial and secondaries
/// would ignore every change until that serial caught up.
pub fn serial_path(dir: &Path, origin: &str) -> PathBuf {
    let stem = if origin.is_empty() { "root" } else { origin };
    dir.join(format!("{stem}.serial"))
}

/// The last serial recorded by [`save_serial`], if any.
pub fn load_serial(dir: &Path, origin: &str) -> Option<u32> {
    std::fs::read_to_string(serial_path(dir, origin))
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// Records the serial being served; failures are logged, not fatal.
pub fn save_serial(dir: &Path, origin: &str, serial: u32) {
    let path = serial_path(dir, origin);
    let tmp = path.with_file_name(format!(
        "{}.tmp",
        path.file_name().unwrap_or_default().to_string_lossy()
    ));
    let result = std::fs::create_dir_all(dir)
        .and_then(|()| std::fs::write(&tmp, format!("{serial}\n")))
        .and_then(|()| std::fs::rename(&tmp, &path));
    if let Err(e) = result {
        tracing::warn!(path = %path.display(), error = %e, "cannot record zone serial");
    }
}

/// Reads a base64 PKCS#8 key, or generates one (written with mode 0600).
pub fn load_or_create_key(path: &Path, ksk: bool) -> Result<SigningKey, String> {
    if path.exists() {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let der = BASE64
            .decode(text.trim().as_bytes())
            .map_err(|e| format!("{}: {e}", path.display()))?;
        return SigningKey::from_pkcs8(&der, ksk).map_err(|e| format!("{}: {e}", path.display()));
    }
    let key = SigningKey::generate(ksk).map_err(|e| e.to_string())?;
    write_private(path, &BASE64.encode(key.pkcs8()))?;
    tracing::info!(path = %path.display(), key_tag = key.key_tag(), ksk, "generated new key");
    Ok(key)
}

fn write_private(path: &Path, contents: &str) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    // Created with its final mode, so the key is never readable by others,
    // not even briefly; create_new refuses to replace an existing key.
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .and_then(|mut file| {
            use std::io::Write;
            file.write_all(format!("{contents}\n").as_bytes())?;
            file.sync_all()
        })
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Loads (or creates) both keys for a zone.
/// A new key-signing key logs the DS record to publish in the parent zone.
pub fn zone_keys(dir: &Path, origin: &str) -> Result<(SigningKey, SigningKey), String> {
    let (ksk_path, zsk_path) = key_paths(dir, origin);
    let new_ksk = !ksk_path.exists();
    let ksk = load_or_create_key(&ksk_path, true)?;
    if new_ksk {
        let ds = rootward_proto::Record::new(
            origin.to_string(),
            3600,
            rootward_proto::RData::DS(ksk.ds(origin)),
        );
        tracing::warn!(zone = %rootward_proto::name::fqdn(origin), ds = %ds, "new key-signing key: publish this DS record in the parent zone");
    }
    Ok((ksk, load_or_create_key(&zsk_path, false)?))
}

fn is_dnssec_meta(t: RecordType) -> bool {
    matches!(
        t,
        RecordType::RRSIG
            | RecordType::NSEC
            | RecordType::NSEC3
            | RecordType::NSEC3PARAM
            | RecordType::DNSKEY
    )
}

/// The zone content that signing doesn't generate, with the SOA serial
/// zeroed, in a canonical order: two zones with equal views differ only in
/// their signatures and serial.
pub fn content_view(records: &[Record]) -> Vec<String> {
    let mut view: Vec<String> = records
        .iter()
        .filter(|r| !is_dnssec_meta(r.rtype()))
        .map(|r| {
            let mut r = r.clone();
            if let RData::SOA(s) = &mut r.rdata {
                s.serial = 0;
            }
            r.to_string()
        })
        .collect();
    view.sort();
    // Zone::new drops duplicate records, so a file listing one twice must
    // still compare equal to the zone built from it.
    view.dedup();
    view
}

/// Signs `records`, first raising the SOA serial to at least `min_serial`
/// (in serial-number arithmetic).
pub fn sign(
    origin: &str,
    mut records: Vec<Record>,
    config: &SigningConfig,
    min_serial: Option<u32>,
) -> Result<Vec<Record>, String> {
    if let Some(min) = min_serial {
        for rec in records.iter_mut().filter(|r| r.name == origin) {
            if let RData::SOA(s) = &mut rec.rdata
                && serial_le(s.serial, min)
            {
                s.serial = min;
            }
        }
    }
    let (ksk, zsk) = zone_keys(&config.keys, origin)?;
    sign_with(origin, records, config, &ksk, &zsk)
}

/// Signs `records` without touching the disk, to check that it can be done:
/// keys that don't exist yet are generated in memory only.
pub fn sign_dry_run(
    origin: &str,
    records: Vec<Record>,
    config: &SigningConfig,
) -> Result<Vec<Record>, String> {
    let (ksk_path, zsk_path) = key_paths(&config.keys, origin);
    let key = |path: &Path, ksk| match path.exists() {
        true => load_or_create_key(path, ksk),
        false => SigningKey::generate(ksk).map_err(|e| e.to_string()),
    };
    let (ksk, zsk) = (key(&ksk_path, true)?, key(&zsk_path, false)?);
    sign_with(origin, records, config, &ksk, &zsk)
}

fn sign_with(
    origin: &str,
    records: Vec<Record>,
    config: &SigningConfig,
    ksk: &SigningKey,
    zsk: &SigningKey,
) -> Result<Vec<Record>, String> {
    let validity = config.validity.as_secs().clamp(3600, u32::MAX as u64 / 2) as u32;
    let inception = now().wrapping_sub(3600);
    let expiration = now().wrapping_add(validity);
    sign_zone_with(
        origin,
        records,
        ksk,
        zsk,
        inception,
        expiration,
        &config.denial,
    )
    .map_err(|e| e.to_string())
}

/// The earliest signature expiration in a zone (Unix seconds), if signed.
pub fn earliest_expiration(records: &[Record]) -> Option<u32> {
    records
        .iter()
        .filter_map(|r| match &r.rdata {
            RData::RRSIG(s) => Some(s.expiration),
            _ => None,
        })
        .min()
}

/// How long until the zone should be re-signed.
pub fn resign_after(records: &[Record], validity: Duration) -> Duration {
    let Some(expiration) = earliest_expiration(records) else {
        return Duration::ZERO;
    };
    let half = validity.as_secs() / 2;
    let due = (expiration as u64).saturating_sub(half);
    Duration::from_secs(due.saturating_sub(now() as u64))
}

#[cfg(test)]
mod serial_tests {
    use super::*;

    #[test]
    fn serial_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(load_serial(dir.path(), "example.test"), None);
        save_serial(dir.path(), "example.test", 10);
        assert_eq!(load_serial(dir.path(), "example.test"), Some(10));
    }

    #[test]
    fn new_keys_are_private_and_never_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys").join("k.private");
        let key = load_or_create_key(&path, true).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert!(
            write_private(&path, "other").is_err(),
            "an existing key is kept"
        );
        let again = load_or_create_key(&path, true).unwrap();
        assert_eq!(again.key_tag(), key.key_tag());
    }

    #[test]
    fn duplicate_records_do_not_change_the_content_view() {
        let rec = Record::new("www.t", 60, RData::A("192.0.2.10".parse().unwrap()));
        assert_eq!(
            content_view(&[rec.clone(), rec.clone()]),
            content_view(&[rec])
        );
    }
}
