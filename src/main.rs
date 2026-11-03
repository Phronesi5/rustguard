//! rustguard – schlanker DNS-Filter.
//!
//! Nimmt DNS-Anfragen über UDP und TCP an, beantwortet Anfragen nach gesperrten Domains selbst
//! (NXDOMAIN oder 0.0.0.0) und reicht alle anderen unverändert an einen Upstream weiter.
//!
//! Aufruf:
//!   rustguard --config /etc/rustguard/rustguard.conf          Dienst starten
//!   rustguard --config … --check                              Konfiguration und Listen prüfen
//!   rustguard --config … --test <domain>                      Entscheidung für eine Domain zeigen

mod config;
mod dns;
mod error;
mod filter;
mod server;

use std::path::PathBuf;
use std::process::ExitCode;

use config::Config;
use error::Error;
use filter::Verdict;

enum Mode {
    Run,
    Check,
    Test(String),
}

fn parse_args() -> Result<(PathBuf, Mode), Error> {
    let mut config = None;
    let mut mode = Mode::Run;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" | "-c" => {
                config = Some(PathBuf::from(
                    args.next()
                        .ok_or_else(|| Error::Usage("--config braucht einen Pfad".into()))?,
                ));
            }
            "--check" => mode = Mode::Check,
            "--test" => {
                mode = Mode::Test(
                    args.next()
                        .ok_or_else(|| Error::Usage("--test braucht eine Domain".into()))?,
                );
            }
            "--version" | "-V" => {
                println!("rustguard {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            "--help" | "-h" => {
                println!(
                    "rustguard {} – DNS-Filter\n\n  --config PFAD   Konfigurationsdatei (Pflicht)\n  \
                     --check         Konfiguration und Listen prüfen, dann beenden\n  \
                     --test DOMAIN   Entscheidung für DOMAIN anzeigen, dann beenden",
                    env!("CARGO_PKG_VERSION")
                );
                std::process::exit(0);
            }
            other => return Err(Error::Usage(format!("unbekanntes Argument `{other}` (--help)"))),
        }
    }
    let config = config.ok_or_else(|| Error::Usage("--config PFAD fehlt (--help)".into()))?;
    Ok((config, mode))
}

fn run() -> Result<(), Error> {
    let (path, mode) = parse_args()?;
    let cfg = Config::load(&path)?;
    let rules = server::load_rules(&cfg)?;
    let skipped = rules.skipped;
    let filter = rules.into_filter();
    eprintln!(
        "rustguard: {} gesperrte und {} erlaubte Domains geladen, {skipped} Regeln übersprungen",
        filter.block_len(),
        filter.allow_len()
    );
    match mode {
        Mode::Check => Ok(()),
        Mode::Test(domain) => {
            let name = domain.trim_end_matches('.').to_ascii_lowercase();
            let verdict = match filter.check(name.as_bytes()) {
                Verdict::Block => "gesperrt",
                Verdict::Allow => "erlaubt",
            };
            println!("{name}: {verdict}");
            Ok(())
        }
        Mode::Run => {
            let shared = server::Shared::new(cfg, filter);
            let handles = server::start(&shared)?;
            for addr in &shared.cfg.listen {
                eprintln!(
                    "rustguard: lauscht auf {addr} (UDP+TCP), Upstream {}",
                    shared.cfg.upstream
                );
            }
            for h in handles {
                if h.join().is_err() {
                    return Err(Error::Usage("ein Listener-Thread ist abgestürzt".into()));
                }
            }
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rustguard: {e}");
            ExitCode::FAILURE
        }
    }
}
