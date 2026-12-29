//! Running the server: startup, reloading on SIGHUP, and shutdown.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rootward_proto::name;
use rootward_resolver::Resolver;
use rootward_server::{
    Acl, CertStore, Handler, RateLimiter, Server, ZoneManager, check_zones, load_zones,
};

use crate::config::Config;

pub fn run(config_path: Option<&Path>, check: bool) -> Result<(), String> {
    let config = match config_path {
        Some(path) => Config::load(path)?,
        None => Config::default(),
    };
    let zone_configs = config.zone_configs()?;
    let zones = if check {
        check_zones(&zone_configs)?
    } else {
        load_zones(&zone_configs)?
    };
    for zone in zones.zones() {
        tracing::info!(
            zone = %name::fqdn(zone.origin()),
            serial = zone.serial(),
            records = zone.record_count(),
            signed = zone.is_signed(),
            "loaded zone"
        );
    }
    let acl = Acl::parse(&config.recursion.allow)?;
    if config.recursion.enabled && config.recursion.allow.iter().any(|a| a.ends_with("/0")) {
        tracing::warn!(
            "recursion is open to the whole internet; open resolvers are abused for \
             DDoS amplification. Restrict recursion.allow to your own networks."
        );
    }
    let resolver_config = config.resolver_config()?;
    let certs = match config.tls_files() {
        Some((cert, key)) => Some(CertStore::load(&cert, &key)?),
        None => None,
    };
    if check {
        println!("configuration OK ({} zone(s))", zones.zones().len());
        return Ok(());
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start runtime: {e}"))?;
    runtime.block_on(async move {
        let resolver = config
            .recursion
            .enabled
            .then(|| Resolver::new(resolver_config).into_shared());
        let handler = Arc::new(
            Handler::new(zones, resolver, acl, config.server.max_udp_payload)
                .with_rate_limiter(RateLimiter::new(config.rate_limit_config())),
        );
        let server = Server::bind_with_tls(config.server_config(), handler.clone(), certs.clone())
            .await
            .map_err(|e| format!("cannot bind listeners: {e}"))?;

        let manager = ZoneManager::new(zone_configs, handler.clone());
        manager.start();

        #[cfg(unix)]
        tokio::spawn(reload_on_sighup(
            config_path.map(Path::to_path_buf),
            config,
            manager,
            handler,
            certs,
        ));

        server.run(shutdown_signal()).await;
        Ok(())
    })
}

/// On SIGHUP: re-reads the configuration file, if there is one, then the
/// zone files and the TLS certificate.
#[cfg(unix)]
async fn reload_on_sighup(
    config_path: Option<PathBuf>,
    mut config: Config,
    manager: Arc<ZoneManager>,
    handler: Arc<Handler>,
    certs: Option<Arc<CertStore>>,
) {
    use tokio::signal::unix::{SignalKind, signal};
    let Ok(mut hup) = signal(SignalKind::hangup()) else {
        tracing::warn!("cannot install SIGHUP handler; zone reloads disabled");
        return;
    };
    while hup.recv().await.is_some() {
        if let Some(certs) = &certs {
            match certs.reload() {
                Ok(()) => tracing::info!("reloaded TLS certificate"),
                Err(e) => {
                    tracing::error!("TLS certificate reload failed, keeping the old one: {e}")
                }
            }
        }
        let reloaded = match &config_path {
            Some(path) => match apply_config(path, &config, &manager, &handler) {
                Ok((new, count)) => {
                    config = new;
                    Ok(count)
                }
                Err(e) => Err(e),
            },
            None => manager.reload(),
        };
        match reloaded {
            Ok(count) => {
                if let Some(resolver) = handler.resolver() {
                    resolver.clear_cache();
                }
                tracing::info!(zones = count, "reloaded zones");
            }
            Err(e) => tracing::error!("reload failed, keeping the previous configuration: {e}"),
        }
    }
}

/// Loads the configuration file again and applies what can change while
/// running: the zones, the recursion ACL and the rate limits. Everything
/// must load, or nothing changes. Returns the new configuration and the
/// number of zones.
#[cfg(unix)]
fn apply_config(
    path: &Path,
    old: &Config,
    manager: &Arc<ZoneManager>,
    handler: &Handler,
) -> Result<(Config, usize), String> {
    let new = Config::load(path)?;
    let zones = new.zone_configs()?;
    let acl = Acl::parse(&new.recursion.allow)?;
    for section in new.needs_restart(old) {
        tracing::warn!("changes to [{section}] apply after a restart");
    }
    let count = manager.reconfigure(zones)?;
    handler.set_recursion_acl(acl);
    if new.rate_limit != old.rate_limit {
        handler.set_rate_limiter(Some(RateLimiter::new(new.rate_limit_config())));
    }
    Ok((new, count))
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
