# rustguard

Schlanker DNS-Filter in Rust. Er nimmt DNS-Anfragen über UDP und TCP an und beantwortet Anfragen nach gesperrten
Domains selbst, mit NXDOMAIN oder wahlweise 0.0.0.0 bzw. `::`. Alle anderen Anfragen reicht er unverändert an einen
Upstream weiter, zum Beispiel dnsmasq. Gedacht ist er als Ersatz für AdGuard Home auf Routern mit wenig RAM und
arbeitet mit denselben Sperrlisten (HaGeZi, AdGuard-Format).

## Eigenschaften

- **Keine externen Abhängigkeiten**, nur die Rust-Standardbibliothek, kein `unsafe`
  (`unsafe_code = "forbid"`, strenge Clippy-Lints).
- **Listenformate:**
  - Domain pro Zeile
  - Hosts (`0.0.0.0 domain`)
  - Adblock (`||domain^`, Ausnahmen `@@||domain^`)

  Regeln mit Optionen (`$…`) oder Regex werden übersprungen und gezählt.
- **Subdomains:** `||example.com^` sperrt auch `a.b.example.com`. Ein Treffer in einer Erlaubnisliste hebt jede
  Sperre auf.
- **Speicher:** Pro Domain wird nur ein 64-Bit-Hash gespeichert (SipHash mit beim Laden zufällig gewähltem
  Schlüssel, damit sich keine gezielten Kollisionen konstruieren lassen), sortiert. Mit den HaGeZi-Listen Pro,
  TIF medium, Bypass und Badware (517.621 Domains) braucht der Prozess ~7 MB RSS, beim Laden kurz ~15 MB.
- **Nachladen:**
  - Geänderte Listen werden automatisch nachgeladen.
  - Hat eine neue Sperrliste weniger als `min_keep_percent` der bisherigen Einträge, bleibt die alte aktiv.
- **Absicherung:**
  - Antwortpakete werden verworfen, nie beantwortet. Das verhindert Reflexion und Schleifen.
  - Anfragen ohne genau eine lesbare Frage bekommen FORMERR, ebenso Labels mit Punkt. Andere Opcodes
    bekommen NOTIMP. Nichts wird ungeprüft weitergereicht.
  - Jede Weiterleitung bekommt eine zufällige ID und einen eigenen Socket (zufälliger Quellport).
  - Angenommen wird nur eine Upstream-Antwort mit passender ID und Frage.
  - TCP: Gesamtfrist und Höchstzahl Anfragen pro Verbindung. Tröpfchenweises Senden verlängert die Frist
    nicht.
  - Die Statusdatei wird exklusiv neu angelegt (folgt keinem Symlink) und atomar umbenannt.
- **Zähler** (optional) in einer Statusdatei: `queries`, `blocked`, `forwarded`, `upstream_errors`, `dropped`,
  `malformed`.

## Aufruf

```
rustguard --config /etc/rustguard/rustguard.conf            # Dienst
rustguard --config /etc/rustguard/rustguard.conf --check    # Konfiguration und Listen prüfen
rustguard --config /etc/rustguard/rustguard.conf --test ads.example.com
```

## Konfiguration

Siehe `rustguard.conf.example`. Pflicht sind `listen` und `upstream`, alle anderen Werte haben neutrale
Voreinstellungen.

## Prüfen

```
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
```

## Stand

Version 0.1: Kern mit Tests.

Noch offen:
- Cross-Build für aarch64-musl (Router)
- Update-Skript für die Listen
- OpenWrt-Dienst mit Rückfall auf dnsmasq
- Parallelbetrieb gegen AdGuard

## Lizenz

AGPL-3.0-only, siehe [LICENSE](LICENSE).
