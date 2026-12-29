//! The `sign-zone` command.

use std::path::Path;

use data_encoding::HEXLOWER_PERMISSIVE;
use rootward_proto::dnssec::now;
use rootward_proto::dnssec::sign::{Denial, sign_zone_with};
use rootward_proto::{RData, Record, name, zonefile};
use rootward_server::{Zone, signing};

pub fn denial_mode(
    nsec3: bool,
    iterations: u16,
    salt: &str,
    opt_out: bool,
) -> Result<Denial, String> {
    if !nsec3 {
        return Ok(Denial::Nsec);
    }
    let salt = HEXLOWER_PERMISSIVE
        .decode(salt.trim_start_matches('-').as_bytes())
        .map_err(|e| format!("--nsec3-salt: {e}"))?;
    Ok(Denial::Nsec3 {
        iterations,
        salt,
        opt_out,
    })
}

pub fn run(
    origin: &str,
    zone: &Path,
    keys: &Path,
    out: &Path,
    validity_days: u32,
    denial: &Denial,
) -> Result<(), String> {
    let origin = name::normalize(origin).map_err(|e| e.to_string())?;
    let text = std::fs::read_to_string(zone).map_err(|e| format!("{}: {e}", zone.display()))?;
    let records =
        zonefile::parse(&text, &origin, &zone.display().to_string()).map_err(|e| e.to_string())?;
    // Validate the unsigned zone first so mistakes are reported clearly.
    Zone::new(&origin, records.clone())?;

    let (ksk, zsk) = signing::zone_keys(keys, &origin)?;

    let inception = now().wrapping_sub(3600);
    let expiration = now().wrapping_add(validity_days.saturating_mul(86_400));
    let signed = sign_zone_with(&origin, records, &ksk, &zsk, inception, expiration, denial)
        .map_err(|e| e.to_string())?;
    Zone::new(&origin, signed.clone())?;

    let mut output = format!(
        "; Signed by rootward {} on {} (valid {} days). Do not edit; re-sign instead.\n",
        env!("CARGO_PKG_VERSION"),
        rootward_proto::time::format_timestamp(now()),
        validity_days
    );
    for rec in &signed {
        output.push_str(&rec.to_string());
        output.push('\n');
    }
    std::fs::write(out, output).map_err(|e| format!("{}: {e}", out.display()))?;

    let ds = Record::new(origin.clone(), 3600, RData::DS(ksk.ds(&origin)));
    println!("Wrote {} records to {}", signed.len(), out.display());
    println!("Publish this DS record in the parent zone (e.g. at your registrar):");
    println!("{ds}");
    Ok(())
}
