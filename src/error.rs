//! Fehlertyp für rustguard.

use std::fmt;
use std::io;
use std::path::PathBuf;

/// Alle Fehler, die rustguard nach außen meldet.
#[derive(Debug)]
pub enum Error {
    /// Ein-/Ausgabefehler mit Kontext (was gerade passiert ist).
    Io { context: String, source: io::Error },
    /// Ungültige Konfiguration (Datei, Zeile, Grund).
    Config { path: PathBuf, line: usize, reason: String },
    /// Fehlende Pflichtangabe in der Konfiguration.
    Missing { path: PathBuf, key: &'static str },
    /// Fehler beim Aufruf (Kommandozeile).
    Usage(String),
}

impl Error {
    pub fn io(context: impl Into<String>, source: io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { context, source } => write!(f, "{context}: {source}"),
            Self::Config { path, line, reason } => {
                write!(f, "{}:{line}: {reason}", path.display())
            }
            Self::Missing { path, key } => {
                write!(f, "{}: Pflichtangabe `{key}` fehlt", path.display())
            }
            Self::Usage(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}
