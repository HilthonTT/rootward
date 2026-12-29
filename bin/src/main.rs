//! rootward: a concurrent, caching, DNSSEC-validating recursive resolver and
//! authoritative DNS server.

mod config;
mod server;
mod sign_zone;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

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
        }) => sign_zone::denial_mode(nsec3, nsec3_iterations, &nsec3_salt, opt_out)
            .and_then(|denial| sign_zone::run(&origin, &zone, &keys, &out, validity_days, &denial)),
        None => server::run(cli.config.as_deref(), cli.check),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("{e}");
            ExitCode::FAILURE
        }
    }
}
