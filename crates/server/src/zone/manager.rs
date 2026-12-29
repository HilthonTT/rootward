//! Zone lifecycle: loading primary zones from files (signing them online
//! when configured), reloading them, re-signing before signatures expire,
//! sending NOTIFY to secondaries when they change, and keeping secondary
//! zones in sync with their primaries (SOA refresh/retry/expire timers,
//! NOTIFY, AXFR).

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rootward_proto::time::serial_le;
use rootward_proto::{Record, name, zonefile};
use tokio::time::Instant;

use crate::acl::Acl;
use crate::handler::Handler;
use crate::zone::signing::{self, SigningConfig};
use crate::zone::transfer;
use crate::zone::{Zone, ZoneSet};

const TRANSFER_TIMEOUT: Duration = Duration::from_secs(60);
const QUERY_TIMEOUT: Duration = Duration::from_secs(3);
const MIN_REFRESH: Duration = Duration::from_secs(30);
const MAX_REFRESH: Duration = Duration::from_secs(86_400);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZoneConfig {
    pub origin: String,
    pub source: ZoneSource,
    /// Clients allowed to transfer the zone.
    pub allow_transfer: Acl,
    /// Servers to NOTIFY when the zone changes.
    pub notify: Vec<SocketAddr>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ZoneSource {
    /// Loaded from a zone file, and signed with DNSSEC when `signing` is
    /// set.
    Primary {
        file: PathBuf,
        signing: Option<SigningConfig>,
    },
    /// Transferred from `primaries`. When `file` is set, the latest copy is
    /// saved there and used at startup until the first refresh.
    Secondary {
        primaries: Vec<SocketAddr>,
        file: Option<PathBuf>,
    },
}

pub struct ZoneManager {
    configs: Mutex<Vec<ZoneConfig>>,
    handler: Arc<Handler>,
    /// Serializes reloads.
    reload_lock: Mutex<()>,
    /// Each zone's background task (re-signing or secondary refresh).
    tasks: Mutex<HashMap<String, tokio::task::AbortHandle>>,
}

impl ZoneConfig {
    /// Loads the zone from disk. `current` is the zone being served, if
    /// any: a signed zone whose content is unchanged is kept as it is
    /// (unless `resign`), and changed content gets a serial above the
    /// current one.
    fn load_with(&self, current: Option<&Zone>, resign: bool) -> Result<Option<Zone>, String> {
        if let ZoneSource::Primary {
            file,
            signing: Some(signing),
        } = &self.source
        {
            let unsigned = read_records(&self.origin, file)?;
            if let Some(cur) = current
                && !resign
                && signing::content_view(&unsigned) == signing::content_view(&cur.records())
                && !signing::resign_after(&cur.records(), signing.validity).is_zero()
            {
                return Ok(None);
            }
            // Stay above the serial served before, including before a
            // restart: the file's own serial may be far behind it.
            let min_serial = match current {
                Some(z) => Some(z.serial().wrapping_add(1)),
                None => {
                    signing::load_serial(&signing.keys, &self.origin).map(|s| s.wrapping_add(1))
                }
            };
            let signed = signing::sign(&self.origin, unsigned, signing, min_serial)
                .map_err(|e| format!("{}: {e}", file.display()))?;
            let zone = Zone::new(&self.origin, signed)?;
            signing::save_serial(&signing.keys, &self.origin, zone.serial());
            return Ok(Some(zone.with_transfer_acl(self.allow_transfer.clone())));
        }
        self.load()
    }

    fn load(&self) -> Result<Option<Zone>, String> {
        let zone = match &self.source {
            ZoneSource::Primary {
                file,
                signing: None,
            } => Zone::load(&self.origin, file)?,
            ZoneSource::Primary { .. } => return self.load_with(None, false),
            ZoneSource::Secondary {
                file: Some(file), ..
            } if file.exists() => match Zone::load(&self.origin, file) {
                Ok(zone) if saved_age(file) >= expiry(&zone) => {
                    tracing::warn!(zone = %name::fqdn(&self.origin), "saved copy of secondary zone has expired");
                    return Ok(None);
                }
                Ok(zone) => zone,
                Err(e) => {
                    tracing::warn!("ignoring saved copy of secondary zone: {e}");
                    return Ok(None);
                }
            },
            ZoneSource::Secondary { .. } => return Ok(None),
        };
        Ok(Some(zone.with_transfer_acl(self.allow_transfer.clone())))
    }

    fn is_primary(&self) -> bool {
        matches!(self.source, ZoneSource::Primary { .. })
    }
}

/// Loads every zone that can be loaded from disk: primary zones (errors are
/// fatal) and saved copies of secondary zones.
pub fn load_zones(configs: &[ZoneConfig]) -> Result<ZoneSet, String> {
    let mut zones = Vec::new();
    for config in configs {
        if let Some(zone) = config.load()? {
            zones.push(zone);
        }
    }
    reject_duplicates(configs)?;
    ZoneSet::new(zones)
}

/// Like [`load_zones`], but only checks that the zones would load: zones to
/// be signed are signed with throw-away keys if they have none yet, and
/// nothing is written to disk.
pub fn check_zones(configs: &[ZoneConfig]) -> Result<ZoneSet, String> {
    reject_duplicates(configs)?;
    let mut zones = Vec::new();
    for config in configs {
        let zone = match &config.source {
            ZoneSource::Primary {
                file,
                signing: Some(signing),
            } => {
                let records = read_records(&config.origin, file)?;
                let signed = signing::sign_dry_run(&config.origin, records, signing)
                    .map_err(|e| format!("{}: {e}", file.display()))?;
                Some(Zone::new(&config.origin, signed)?)
            }
            _ => config.load()?,
        };
        zones.extend(zone);
    }
    ZoneSet::new(zones)
}

fn reject_duplicates(configs: &[ZoneConfig]) -> Result<(), String> {
    let mut seen = HashSet::new();
    match configs.iter().find(|c| !seen.insert(&c.origin)) {
        Some(c) => Err(format!(
            "zone {} is configured twice",
            name::fqdn(&c.origin)
        )),
        None => Ok(()),
    }
}

impl ZoneManager {
    pub fn new(configs: Vec<ZoneConfig>, handler: Arc<Handler>) -> Arc<ZoneManager> {
        Arc::new(ZoneManager {
            configs: Mutex::new(configs),
            handler,
            reload_lock: Mutex::new(()),
            tasks: Mutex::new(HashMap::new()),
        })
    }

    /// Starts the secondary refresh loops and announces primary zones to
    /// their secondaries.
    pub fn start(self: &Arc<Self>) {
        let zones = self.handler.zones();
        for config in self.configs() {
            if let Some(zone) = zones.get(&config.origin)
                && config.is_primary()
            {
                self.send_notifies(&config, zone);
            }
            self.start_tasks(&config);
        }
    }

    fn configs(&self) -> Vec<ZoneConfig> {
        self.configs.lock().expect("zone configs lock").clone()
    }

    /// Starts a zone's background task: re-signing for a signed primary,
    /// refreshing for a secondary.
    fn start_tasks(self: &Arc<Self>, config: &ZoneConfig) {
        let task = match &config.source {
            ZoneSource::Primary {
                signing: Some(signing),
                ..
            } => tokio::spawn(self.clone().run_signer(config.clone(), signing.clone())),
            ZoneSource::Primary { signing: None, .. } => return,
            ZoneSource::Secondary { primaries, .. } => {
                let wake = Arc::new(tokio::sync::Notify::new());
                self.handler.register_secondary(
                    &config.origin,
                    primaries.iter().map(|p| p.ip()).collect(),
                    wake.clone(),
                );
                tokio::spawn(self.clone().run_secondary(config.clone(), wake))
            }
        };
        self.tasks
            .lock()
            .expect("zone tasks lock")
            .insert(config.origin.clone(), task.abort_handle());
    }

    /// Stops a zone's background task, if it has one.
    fn stop_tasks(&self, origin: &str) {
        if let Some(task) = self.tasks.lock().expect("zone tasks lock").remove(origin) {
            task.abort();
        }
        self.handler.unregister_secondary(origin);
    }

    /// Switches to a new list of zones, as when the configuration file is
    /// reloaded: zones no longer listed stop being served, new ones start,
    /// zones whose settings changed restart with the new settings, and the
    /// rest are reloaded like [`ZoneManager::reload`]. Every primary zone
    /// must load, or nothing changes. Returns the number of zones.
    pub fn reconfigure(self: &Arc<Self>, configs: Vec<ZoneConfig>) -> Result<usize, String> {
        reject_duplicates(&configs)?;
        let _guard = self.reload_lock.lock().expect("reload lock");
        let old = self.configs();
        let before = self.handler.zones();
        let previous = |origin: &str| old.iter().find(|o| o.origin == origin);

        let mut loaded = HashMap::new();
        for config in configs.iter().filter(|c| c.is_primary()) {
            // A zone that was a secondary starts afresh; one whose signing
            // settings changed is re-signed. Either way its serial only
            // goes up.
            let was = previous(&config.origin);
            let current = before
                .get(&config.origin)
                .filter(|_| was.is_some_and(ZoneConfig::is_primary))
                .map(|z| z.as_ref());
            if let Some(zone) = config.load_with(current, was != Some(config))? {
                loaded.insert(config.origin.clone(), Arc::new(zone));
            }
        }

        for gone in old
            .iter()
            .filter(|o| !configs.iter().any(|c| c.origin == o.origin))
        {
            self.stop_tasks(&gone.origin);
            self.handler.remove_zone(&gone.origin);
            tracing::info!(zone = %name::fqdn(&gone.origin), "zone removed");
        }
        for config in &configs {
            let was = previous(&config.origin);
            let unchanged = was == Some(config);
            if !unchanged {
                self.stop_tasks(&config.origin);
            }
            if let Some(zone) = loaded.remove(&config.origin) {
                let changed = before
                    .get(&config.origin)
                    .is_none_or(|old| old.serial() != zone.serial());
                self.handler.put_zone(zone.clone());
                if changed {
                    self.send_notifies(config, &zone);
                }
            } else if !unchanged {
                // A new or changed secondary zone: keep serving what it had,
                // under the new transfer ACL, or its saved copy.
                let kept = before
                    .get(&config.origin)
                    .filter(|_| was.is_some_and(|w| !w.is_primary()))
                    .map(|z| Zone::new(&config.origin, z.records()))
                    .transpose()?;
                self.handler.remove_zone(&config.origin);
                let zone = match kept {
                    Some(zone) => Some(zone),
                    None => config.load()?,
                };
                if let Some(zone) = zone {
                    let zone = zone.with_transfer_acl(config.allow_transfer.clone());
                    self.handler.put_zone(Arc::new(zone));
                }
            }
            if !unchanged {
                self.start_tasks(config);
                if was.is_none() {
                    tracing::info!(zone = %name::fqdn(&config.origin), "zone added");
                }
            }
        }
        let count = configs.len();
        *self.configs.lock().expect("zone configs lock") = configs;
        Ok(count)
    }

    /// Re-reads primary zone files. All of them must load, or nothing
    /// changes. Changed zones are announced with NOTIFY.
    pub fn reload(&self) -> Result<usize, String> {
        let _guard = self.reload_lock.lock().expect("reload lock");
        let before = self.handler.zones();
        let mut loaded = Vec::new();
        let configs = self.configs();
        for config in configs.iter().filter(|c| c.is_primary()) {
            let current = before.get(&config.origin).map(|z| z.as_ref());
            if let Some(zone) = config.load_with(current, false)? {
                loaded.push((config, Arc::new(zone)));
            }
        }
        for (config, zone) in &loaded {
            let changed = before
                .get(&config.origin)
                .is_none_or(|old| old.serial() != zone.serial());
            self.handler.put_zone(zone.clone());
            if changed {
                self.send_notifies(config, zone);
            }
        }
        Ok(loaded.len())
    }

    fn send_notifies(&self, config: &ZoneConfig, zone: &Zone) {
        for target in config.notify.iter().copied() {
            let soa = zone.soa().clone();
            tokio::spawn(async move {
                match transfer::notify(target, &soa, QUERY_TIMEOUT).await {
                    Ok(()) => tracing::info!(%target, zone = %name::fqdn(&soa.name), "NOTIFY sent"),
                    Err(e) => {
                        tracing::warn!(%target, zone = %name::fqdn(&soa.name), error = %e, "NOTIFY failed")
                    }
                }
            });
        }
    }

    /// Re-signs a zone whenever half of its signatures' validity has passed.
    async fn run_signer(self: Arc<Self>, config: ZoneConfig, signing: SigningConfig) {
        loop {
            let wait = match self.handler.zones().get(&config.origin) {
                Some(zone) => signing::resign_after(&zone.records(), signing.validity),
                None => Duration::from_secs(60),
            };
            // Wake at least hourly so clock jumps and reloads are noticed.
            tokio::time::sleep(wait.min(Duration::from_secs(3600))).await;
            let _guard = self.reload_lock.lock().expect("reload lock");
            // Read the zone under the lock: a reload may have just replaced
            // it (with fresh signatures and a higher serial).
            let Some(current) = self.handler.zones().get(&config.origin).cloned() else {
                continue;
            };
            if !signing::resign_after(&current.records(), signing.validity).is_zero() {
                continue;
            }
            let ZoneSource::Primary { file, .. } = &config.source else {
                return;
            };
            let result = read_records(&config.origin, file)
                .and_then(|records| {
                    signing::sign(
                        &config.origin,
                        records,
                        &signing,
                        Some(current.serial().wrapping_add(1)),
                    )
                })
                .and_then(|signed| Zone::new(&config.origin, signed));
            match result {
                Ok(zone) => {
                    let zone = Arc::new(zone.with_transfer_acl(config.allow_transfer.clone()));
                    signing::save_serial(&signing.keys, &config.origin, zone.serial());
                    tracing::info!(zone = %name::fqdn(&config.origin), serial = zone.serial(), "zone re-signed");
                    self.handler.metrics().zone_signed();
                    self.handler.put_zone(zone.clone());
                    self.send_notifies(&config, &zone);
                }
                Err(e) => {
                    // Keep serving the old signatures; retry soon.
                    tracing::error!(zone = %name::fqdn(&config.origin), error = %e, "re-signing failed");
                    drop(_guard);
                    tokio::time::sleep(Duration::from_secs(60)).await;
                }
            }
        }
    }

    async fn run_secondary(self: Arc<Self>, config: ZoneConfig, wake: Arc<tokio::sync::Notify>) {
        let ZoneSource::Secondary { primaries, file } = &config.source else {
            return;
        };
        let mut last_success = Instant::now();
        // The zone may come from a saved copy, already this old.
        let mut age = file.as_deref().map_or(Duration::ZERO, saved_age);
        loop {
            let current = self.handler.zones().get(&config.origin).cloned();
            let wait = match self.refresh(&config, primaries, current.as_deref()).await {
                Ok(new_zone) => {
                    self.handler.metrics().zone_refresh(true);
                    last_success = Instant::now();
                    age = Duration::ZERO;
                    if new_zone.is_none()
                        && let Some(path) = file
                    {
                        mark_refreshed(path);
                    }
                    if let Some(zone) = new_zone {
                        let zone = Arc::new(zone);
                        if let Some(path) = file
                            && let Err(e) = save_zone(path, &zone.records())
                        {
                            tracing::warn!(path = %path.display(), error = %e, "cannot save secondary zone");
                        }
                        self.handler.put_zone(zone.clone());
                        self.send_notifies(&config, &zone);
                    }
                    let refresh = self
                        .handler
                        .zones()
                        .get(&config.origin)
                        .map(|z| z.timers().0);
                    Duration::from_secs(refresh.unwrap_or(300) as u64)
                }
                Err(e) => {
                    self.handler.metrics().zone_refresh(false);
                    tracing::warn!(zone = %name::fqdn(&config.origin), error = %e, "zone refresh failed");
                    if let Some(zone) = &current
                        && age + last_success.elapsed() >= expiry(zone)
                    {
                        tracing::error!(zone = %name::fqdn(&config.origin), "zone expired; no longer serving it");
                        self.handler.remove_zone(&config.origin);
                    }
                    let retry = current.as_ref().map(|z| z.timers().1);
                    Duration::from_secs(retry.unwrap_or(60) as u64)
                }
            };
            let wait = wait.clamp(MIN_REFRESH, MAX_REFRESH);
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = wake.notified() => {}
            }
        }
    }

    /// Checks the primaries' serial and transfers the zone if it is newer.
    async fn refresh(
        &self,
        config: &ZoneConfig,
        primaries: &[SocketAddr],
        current: Option<&Zone>,
    ) -> Result<Option<Zone>, String> {
        let mut errors = Vec::new();
        let mut up_to_date = false;
        for primary in primaries.iter().copied() {
            let serial = match transfer::fetch_serial(primary, &config.origin, QUERY_TIMEOUT).await
            {
                Ok(s) => s,
                Err(e) => {
                    errors.push(format!("{primary}: {e}"));
                    continue;
                }
            };
            if let Some(zone) = current
                && serial_le(serial, zone.serial())
            {
                // This primary may itself be behind: ask the others too.
                up_to_date = true;
                continue;
            }
            match transfer::axfr(primary, &config.origin, TRANSFER_TIMEOUT).await {
                Ok(records) => {
                    let zone = match Zone::new(&config.origin, records) {
                        Ok(zone) => zone.with_transfer_acl(config.allow_transfer.clone()),
                        Err(e) => {
                            // Another primary may have a usable copy.
                            errors.push(format!("{primary}: {e}"));
                            continue;
                        }
                    };
                    tracing::info!(
                        zone = %name::fqdn(&config.origin), %primary,
                        serial = zone.serial(), records = zone.record_count(), "zone transferred in"
                    );
                    return Ok(Some(zone));
                }
                Err(e) => errors.push(format!("{primary}: {e}")),
            }
        }
        if up_to_date {
            return Ok(None);
        }
        Err(errors.join("; "))
    }
}

fn read_records(origin: &str, file: &std::path::Path) -> Result<Vec<Record>, String> {
    let text = std::fs::read_to_string(file)
        .map_err(|e| format!("cannot read {}: {e}", file.display()))?;
    zonefile::parse(&text, origin, &file.display().to_string()).map_err(|e| e.to_string())
}

/// How long a secondary may serve `zone` without hearing from a primary.
fn expiry(zone: &Zone) -> Duration {
    Duration::from_secs(zone.timers().2 as u64)
}

/// How long ago a secondary zone's saved copy was last known to be current:
/// its modification time (see [`mark_refreshed`]).
fn saved_age(file: &std::path::Path) -> Duration {
    std::fs::metadata(file)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok())
        .unwrap_or_default()
}

/// Notes that a primary confirmed the saved copy, if there is one.
fn mark_refreshed(file: &std::path::Path) {
    let touched = std::fs::File::options()
        .write(true)
        .open(file)
        .and_then(|f| f.set_modified(std::time::SystemTime::now()));
    if let Err(e) = touched
        && e.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(path = %file.display(), error = %e, "cannot update saved secondary zone");
    }
}

/// Writes records as a zone file, atomically.
pub fn save_zone(path: &std::path::Path, records: &[Record]) -> std::io::Result<()> {
    let mut text = String::new();
    for rec in records {
        text.push_str(&rec.to_string());
        text.push('\n');
    }
    // Make sure what we write can be read back.
    if let Some(first) = records.first() {
        zonefile::parse(&text, &first.name, "saved zone")
            .map_err(|e| std::io::Error::other(e.to_string()))?;
    }
    // Append to the whole file name: with_extension would map both
    // "example.com" and "example.net" to "example.tmp".
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = std::path::PathBuf::from(tmp);
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, path)
}
