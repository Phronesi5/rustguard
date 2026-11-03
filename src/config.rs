//! Konfiguration: einfache `schlüssel = wert`-Datei, `#` leitet Kommentare ein.
//!
//! Pflicht sind `listen` und `upstream`. Alle anderen Werte haben neutrale Voreinstellungen;
//! die konkreten Werte für einen Router gehören in dessen Konfigurationsdatei.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::error::Error;

/// Was auf eine gesperrte Anfrage geantwortet wird.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockMode {
    /// Antwort NXDOMAIN (Domain existiert nicht).
    NxDomain,
    /// A-Anfragen bekommen 0.0.0.0, AAAA-Anfragen `::`, alle anderen NXDOMAIN.
    NullIp,
}

#[derive(Debug, Clone)]
pub struct Config {
    /// Adressen, auf denen rustguard DNS über UDP und TCP annimmt.
    pub listen: Vec<SocketAddr>,
    /// Upstream-Resolver, an den erlaubte Anfragen gehen (z. B. dnsmasq).
    pub upstream: SocketAddr,
    /// Sperrlisten (Domain-, Hosts- oder Adblock-Format).
    pub blocklists: Vec<PathBuf>,
    /// Erlaubnislisten; ein Treffer hebt eine Sperre auf.
    pub allowlists: Vec<PathBuf>,
    pub block_mode: BlockMode,
    /// TTL der Antworten auf gesperrte Anfragen.
    pub block_ttl: u32,
    pub upstream_timeout: Duration,
    /// Anzahl Worker-Threads für UDP-Anfragen.
    pub workers: usize,
    /// Länge der Warteschlange vor den Workern; ist sie voll, wird verworfen.
    pub queue_size: usize,
    /// Wie oft die Listen auf Änderungen geprüft werden.
    pub reload_interval: Duration,
    /// Eine neu geladene Sperrliste wird nur übernommen, wenn sie mindestens so viele Prozent
    /// der bisherigen Einträge hat (Schutz vor kaputten oder leeren Downloads).
    pub min_keep_percent: u8,
    /// Höchstzahl gleichzeitiger TCP-Verbindungen.
    pub max_tcp_clients: usize,
    /// Höchstdauer einer TCP-Verbindung, egal wie langsam der Client sendet.
    pub tcp_lifetime: Duration,
    /// Höchstzahl Anfragen pro TCP-Verbindung.
    pub tcp_max_queries: u32,
    /// Optional: Datei, in die Zähler regelmäßig geschrieben werden.
    pub stats_file: Option<PathBuf>,
    pub stats_interval: Duration,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, Error> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| Error::io(format!("Konfiguration {} lesen", path.display()), e))?;
        Self::parse(path, &text)
    }

    pub fn parse(path: &Path, text: &str) -> Result<Self, Error> {
        let mut listen = Vec::new();
        let mut upstream = None;
        let mut cfg = Self {
            listen: Vec::new(),
            upstream: SocketAddr::from(([127, 0, 0, 1], 53)),
            blocklists: Vec::new(),
            allowlists: Vec::new(),
            block_mode: BlockMode::NxDomain,
            block_ttl: 300,
            upstream_timeout: Duration::from_secs(2),
            workers: 4,
            queue_size: 1024,
            reload_interval: Duration::from_mins(5),
            min_keep_percent: 50,
            max_tcp_clients: 64,
            tcp_lifetime: Duration::from_secs(30),
            tcp_max_queries: 100,
            stats_file: None,
            stats_interval: Duration::from_mins(1),
        };
        for (idx, raw) in text.lines().enumerate() {
            let line_no = idx.saturating_add(1);
            let err = |reason: String| Error::Config {
                path: path.to_path_buf(),
                line: line_no,
                reason,
            };
            let line = raw.split('#').next().unwrap_or_default().trim();
            if line.is_empty() {
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .map(|(k, v)| (k.trim(), v.trim()))
                .ok_or_else(|| err("erwartet `schlüssel = wert`".into()))?;
            if value.is_empty() {
                return Err(err(format!("`{key}` ohne Wert")));
            }
            match key {
                "listen" => listen.push(parse_addr(value).map_err(err)?),
                "upstream" => upstream = Some(parse_addr(value).map_err(err)?),
                "blocklist" => cfg.blocklists.push(PathBuf::from(value)),
                "allowlist" => cfg.allowlists.push(PathBuf::from(value)),
                "block_mode" => {
                    cfg.block_mode = match value {
                        "nxdomain" => BlockMode::NxDomain,
                        "null" => BlockMode::NullIp,
                        other => return Err(err(format!("block_mode `{other}`: erlaubt sind nxdomain, null"))),
                    }
                }
                "block_ttl" => cfg.block_ttl = parse_num(value, 0, 86_400).map_err(err)?,
                "upstream_timeout_ms" => {
                    cfg.upstream_timeout = Duration::from_millis(parse_num(value, 50, 30_000).map_err(err)?);
                }
                "workers" => cfg.workers = parse_num(value, 1, 256).map_err(err)?,
                "queue_size" => cfg.queue_size = parse_num(value, 1, 1_000_000).map_err(err)?,
                "reload_interval_secs" => {
                    cfg.reload_interval = Duration::from_secs(parse_num(value, 5, 604_800).map_err(err)?);
                }
                "min_keep_percent" => cfg.min_keep_percent = parse_num(value, 0, 100).map_err(err)?,
                "max_tcp_clients" => cfg.max_tcp_clients = parse_num(value, 1, 10_000).map_err(err)?,
                "tcp_lifetime_secs" => {
                    cfg.tcp_lifetime = Duration::from_secs(parse_num(value, 1, 3600).map_err(err)?);
                }
                "tcp_max_queries" => cfg.tcp_max_queries = parse_num(value, 1, 100_000).map_err(err)?,
                "stats_file" => cfg.stats_file = Some(PathBuf::from(value)),
                "stats_interval_secs" => {
                    cfg.stats_interval = Duration::from_secs(parse_num(value, 1, 86_400).map_err(err)?);
                }
                other => return Err(err(format!("unbekannter Schlüssel `{other}`"))),
            }
        }
        if listen.is_empty() {
            return Err(Error::Missing {
                path: path.to_path_buf(),
                key: "listen",
            });
        }
        cfg.listen = listen;
        cfg.upstream = upstream.ok_or_else(|| Error::Missing {
            path: path.to_path_buf(),
            key: "upstream",
        })?;
        Ok(cfg)
    }
}

fn parse_addr(value: &str) -> Result<SocketAddr, String> {
    value
        .parse()
        .map_err(|e| format!("Adresse `{value}`: {e} (Form: IP:Port)"))
}

fn parse_num<T>(value: &str, min: T, max: T) -> Result<T, String>
where
    T: std::str::FromStr + PartialOrd + std::fmt::Display + Copy,
{
    let n: T = value.parse().map_err(|_| format!("`{value}` ist keine gültige Zahl"))?;
    if n < min || n > max {
        return Err(format!("{n} liegt außerhalb {min}..={max}"));
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(text: &str) -> Result<Config, Error> {
        Config::parse(Path::new("test.conf"), text)
    }

    #[test]
    fn minimal_and_defaults() {
        let c = p("listen = 127.0.0.1:5354\nupstream = 127.0.0.1:53\n").unwrap();
        assert_eq!(c.listen.len(), 1);
        assert_eq!(c.block_mode, BlockMode::NxDomain);
        assert_eq!(c.workers, 4);
        assert!(c.blocklists.is_empty());
    }

    #[test]
    fn full_file_with_comments() {
        let c = p(
            "# Kommentar\nlisten = 192.168.8.1:53 # LAN\nlisten = [::1]:53\nupstream = 127.0.0.1:5353\n\
                   blocklist = /a.txt\nblocklist = /b.txt\nallowlist = /c.txt\nblock_mode = null\n\
                   workers = 8\nmin_keep_percent = 30\nstats_file = /tmp/s\n",
        )
        .unwrap();
        assert_eq!(c.listen.len(), 2);
        assert_eq!(c.blocklists.len(), 2);
        assert_eq!(c.block_mode, BlockMode::NullIp);
        assert_eq!(c.workers, 8);
        assert_eq!(c.min_keep_percent, 30);
        assert!(c.stats_file.is_some());
    }

    #[test]
    fn rejects_bad_input() {
        assert!(matches!(
            p("upstream = 127.0.0.1:53\n"),
            Err(Error::Missing { key: "listen", .. })
        ));
        assert!(matches!(
            p("listen = 127.0.0.1:53\n"),
            Err(Error::Missing { key: "upstream", .. })
        ));
        assert!(matches!(
            p("listen = kaputt\nupstream = 127.0.0.1:53\n"),
            Err(Error::Config { line: 1, .. })
        ));
        assert!(matches!(
            p("listen = 127.0.0.1:1\nupstream = 127.0.0.1:53\nworkers = 0\n"),
            Err(Error::Config { line: 3, .. })
        ));
        assert!(matches!(
            p("listen = 127.0.0.1:1\nupstream = 127.0.0.1:53\nfoo = 1\n"),
            Err(Error::Config { .. })
        ));
        assert!(matches!(p("listen\n"), Err(Error::Config { .. })));
    }
}
