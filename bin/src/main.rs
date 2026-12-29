//! rootward: a concurrent, caching, DNSSEC-validating recursive resolver and
//! authoritative DNS server.

mod config;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use data_encoding::HEXLOWER_PERMISSIVE;
use rootward_proto::dnssec::now;
use rootward_proto::dnssec::sign::{Denial, sign_zone_with};
use rootward_proto::{RData, Record, name, zonefile};
use rootward_resolver::Resolver;
use rootward_server::{
    Acl, CertStore, Handler, RateLimiter, Server, Zone, ZoneManager, check_zones, load_zones,
    signing,
};

use crate::config::Config;

#[derive(Parser)]
#[command(version, about, long_about = None)]
struct Cli {
    /// Configuration file (defaults are used when omitted).
    #[arg(short, long, global = true, env = "ROOTWARD_CONFIG")]
    config: Option<PathBuf>,

    /// Validate the configuration and zone files, then exit.
    #[arg(long)]
    check: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Sign a zone file with DNSSEC (ECDSA P-256), creating keys if needed.
    SignZone {
        /// Zone origin, e.g. example.com
        #[arg(long)]
        origin: String,
        /// Unsigned input zone file.
        #[arg(long)]
        zone: PathBuf,
        /// Directory holding the key-signing and zone-signing keys.
        #[arg(long)]
        keys: PathBuf,
        /// Where to write the signed zone.
        #[arg(long)]
        out: PathBuf,
        /// Signature validity in days (2 to 24855: longer would put the
        /// expiration out of range of RFC 4034 serial-number arithmetic).
        #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u32).range(2..=24_855))]
        validity_days: u32,
        /// Use NSEC3 (hashed names) instead of NSEC for denial of existence.
        #[arg(long)]
        nsec3: bool,
        /// Extra NSEC3 hash iterations (RFC 9276 recommends 0).
        #[arg(long, default_value_t = 0, requires = "nsec3")]
        nsec3_iterations: u16,
        /// NSEC3 salt in hex (RFC 9276 recommends none).
        #[arg(long, default_value = "", requires = "nsec3")]
        nsec3_salt: String,
        /// NSEC3 opt-out: leave unsigned delegations out of the chain.
        #[arg(long, requires = "nsec3")]
        opt_out: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .with_writer(std::io::stderr)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .init();

    let result = match cli.command {
        Some(Command::SignZone {
            origin,
            zone,
            keys,
            out,
            validity_days,
            nsec3,
            nsec3_iterations,
            nsec3_salt,
            opt_out,
        }) => denial_mode(nsec3, nsec3_iterations, &nsec3_salt, opt_out).and_then(|denial| {
            sign_zone_command(&origin, &zone, &keys, &out, validity_days, &denial)
        }),
        None => run_server(cli.config.as_deref(), cli.check),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn run_server(config_path: Option<&Path>, check: bool) -> Result<(), String> {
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

fn denial_mode(nsec3: bool, iterations: u16, salt: &str, opt_out: bool) -> Result<Denial, String> {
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

fn sign_zone_command(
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
