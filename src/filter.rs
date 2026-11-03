//! Sperr- und Erlaubnislisten.
//!
//! Gespeichert werden nicht die Domains selbst, sondern 64-Bit-Hashes, sortiert in einem `Vec<u64>`:
//! 584.000 Einträge brauchen so ~4,7 MB. Gehasht wird mit SipHash und einem beim Laden zufällig
//! gewählten Schlüssel (`RandomState`), damit sich keine gezielten Kollisionen konstruieren lassen. Eine Anfrage wird mit ihrem vollen Namen und
//! allen übergeordneten Domains geprüft (`a.b.example.com`, `b.example.com`, `example.com`, `com`).
//! Ein Treffer in einer Erlaubnisliste hebt jede Sperre auf.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::path::Path;

use crate::error::Error;

/// Gelesene Regeln einer oder mehrerer Listen.
#[derive(Debug, Default, Clone)]
pub struct Rules {
    /// Zufälliger Schlüssel für den Hash; der fertige Filter übernimmt ihn.
    keys: RandomState,
    pub block: Vec<u64>,
    pub allow: Vec<u64>,
    /// Zeilen mit Regeln, die rustguard nicht versteht (Regex, Optionen …) und überspringt.
    pub skipped: usize,
}

/// Fertiger, durchsuchbarer Filter.
#[derive(Debug, Default)]
pub struct Filter {
    keys: RandomState,
    block: Vec<u64>,
    allow: Vec<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Block,
}

/// SipHash des Namens mit dem zufälligen Schlüssel der Liste.
fn hash(keys: &RandomState, name: &[u8]) -> u64 {
    let mut h = keys.build_hasher();
    h.write(name);
    h.finish()
}

/// Prüft und normalisiert einen Domainnamen aus einer Liste: Kleinbuchstaben, ohne Punkt am Ende.
fn normalize(raw: &str) -> Option<Vec<u8>> {
    let name = raw.trim_end_matches('.');
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    let ok = name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    });
    ok.then(|| name.bytes().map(|b| b.to_ascii_lowercase()).collect())
}

/// Eine Zeile einer Liste: Domain-, Hosts- oder Adblock-Format.
#[derive(Debug, PartialEq, Eq)]
enum Line {
    Block(Vec<u8>),
    Allow(Vec<u8>),
    Ignore,
    Skipped,
}

fn parse_line(raw: &str) -> Line {
    let line = raw.trim();
    if line.is_empty() || line.starts_with('#') || line.starts_with('!') || line.starts_with('[') {
        return Line::Ignore;
    }
    // Adblock: ||domain^  bzw. Ausnahme @@||domain^ ; Regeln mit Optionen ($…) werden übersprungen.
    if let Some(rest) = line.strip_prefix("@@||") {
        return rest
            .strip_suffix('^')
            .and_then(normalize)
            .map_or(Line::Skipped, Line::Allow);
    }
    if let Some(rest) = line.strip_prefix("||") {
        return rest
            .strip_suffix('^')
            .and_then(normalize)
            .map_or(Line::Skipped, Line::Block);
    }
    let mut parts = line.split_whitespace();
    let first = parts.next().unwrap_or_default();
    // Hosts-Format: 0.0.0.0 domain  oder  127.0.0.1 domain
    if matches!(first, "0.0.0.0" | "127.0.0.1" | "::" | "::1") {
        return match parts.next() {
            Some("localhost" | "localhost.localdomain" | "local" | "broadcasthost") | None => Line::Ignore,
            Some(domain) => normalize(domain).map_or(Line::Skipped, Line::Block),
        };
    }
    // Reines Domain-Format: eine Domain pro Zeile, optional mit Kommentar dahinter.
    if parts.next().is_none() {
        return normalize(first).map_or(Line::Skipped, Line::Block);
    }
    Line::Skipped
}

impl Rules {
    pub fn parse_text(&mut self, text: &str) {
        for line in text.lines() {
            match parse_line(line) {
                Line::Block(name) => self.block.push(hash(&self.keys, &name)),
                Line::Allow(name) => self.allow.push(hash(&self.keys, &name)),
                Line::Ignore => {}
                Line::Skipped => self.skipped = self.skipped.saturating_add(1),
            }
        }
    }

    pub fn parse_file(&mut self, path: &Path) -> Result<(), Error> {
        let text =
            std::fs::read_to_string(path).map_err(|e| Error::io(format!("Liste {} lesen", path.display()), e))?;
        self.parse_text(&text);
        Ok(())
    }

    /// Erlaubnisliste: jede Zeile ist eine Ausnahme, egal in welchem Format.
    pub fn parse_allow_file(&mut self, path: &Path) -> Result<(), Error> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| Error::io(format!("Erlaubnisliste {} lesen", path.display()), e))?;
        let mut tmp = Self {
            keys: self.keys.clone(),
            ..Self::default()
        };
        tmp.parse_text(&text);
        self.allow.extend(tmp.block);
        self.allow.extend(tmp.allow);
        self.skipped = self.skipped.saturating_add(tmp.skipped);
        Ok(())
    }

    pub fn into_filter(mut self) -> Filter {
        self.block.sort_unstable();
        self.block.dedup();
        self.allow.sort_unstable();
        self.allow.dedup();
        self.block.shrink_to_fit();
        self.allow.shrink_to_fit();
        Filter {
            keys: self.keys,
            block: self.block,
            allow: self.allow,
        }
    }
}

impl Filter {
    pub fn block_len(&self) -> usize {
        self.block.len()
    }

    pub fn allow_len(&self) -> usize {
        self.allow.len()
    }

    /// Entscheidung für einen Namen (Kleinbuchstaben, ohne Punkt am Ende).
    pub fn check(&self, name: &[u8]) -> Verdict {
        let mut blocked = false;
        for suffix in suffixes(name) {
            let h = hash(&self.keys, suffix);
            if self.allow.binary_search(&h).is_ok() {
                return Verdict::Allow;
            }
            if !blocked && self.block.binary_search(&h).is_ok() {
                blocked = true;
            }
        }
        if blocked { Verdict::Block } else { Verdict::Allow }
    }
}

/// `a.b.c` → `a.b.c`, `b.c`, `c`.
fn suffixes(name: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut rest = Some(name).filter(|n| !n.is_empty());
    std::iter::from_fn(move || {
        let current = rest?;
        rest = current
            .iter()
            .position(|&b| b == b'.')
            .and_then(|i| i.checked_add(1))
            .and_then(|i| current.get(i..))
            .filter(|r| !r.is_empty());
        Some(current)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filter(text: &str) -> (Filter, usize) {
        let mut r = Rules::default();
        r.parse_text(text);
        let skipped = r.skipped;
        (r.into_filter(), skipped)
    }

    #[test]
    fn formats() {
        let (f, skipped) = filter(
            "# Kommentar\n! Adblock-Kommentar\n[Adblock Plus]\n||ads.example.com^\nplain.example.org\n\
             0.0.0.0 hosts.example.net\n127.0.0.1 localhost\n@@||good.ads.example.com^\n\
             ||regex.example.com^$important\n/ads[0-9]+/\nzwei wörter hier\n",
        );
        assert_eq!(f.block_len(), 3);
        assert_eq!(f.allow_len(), 1);
        assert_eq!(skipped, 3);
    }

    #[test]
    fn matching_with_subdomains_and_exceptions() {
        let (f, _) = filter("||ads.example.com^\n@@||good.ads.example.com^\ntracker.de\n");
        assert_eq!(f.check(b"ads.example.com"), Verdict::Block);
        assert_eq!(f.check(b"x.y.ads.example.com"), Verdict::Block);
        assert_eq!(f.check(b"example.com"), Verdict::Allow);
        assert_eq!(f.check(b"good.ads.example.com"), Verdict::Allow);
        assert_eq!(f.check(b"deep.good.ads.example.com"), Verdict::Allow);
        assert_eq!(f.check(b"tracker.de"), Verdict::Block);
        assert_eq!(f.check(b"nottracker.de"), Verdict::Allow);
        assert_eq!(f.check(b""), Verdict::Allow);
    }

    #[test]
    fn normalizes_case_and_trailing_dot() {
        let (f, _) = filter("Ads.Example.COM.\n");
        assert_eq!(f.check(b"ads.example.com"), Verdict::Block);
    }

    #[test]
    fn suffix_iteration() {
        let s: Vec<&[u8]> = suffixes(b"a.b.c").collect();
        assert_eq!(s, vec![&b"a.b.c"[..], &b"b.c"[..], &b"c"[..]]);
        assert_eq!(suffixes(b"").count(), 0);
        assert_eq!(suffixes(b"a.").count(), 1);
    }

    #[test]
    fn rejects_invalid_domains() {
        assert_eq!(normalize("bad domain"), None);
        assert_eq!(normalize("a..b"), None);
        assert_eq!(normalize(&"a".repeat(64)), None);
        assert_eq!(normalize("ok-1.example_x.de"), Some(b"ok-1.example_x.de".to_vec()));
    }
}
