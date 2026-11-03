//! Netzwerkteil: UDP- und TCP-Listener, Worker für die Weiterleitung, Nachladen der Listen,
//! Zähler.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::thread;
use std::time::{Instant, SystemTime};

use crate::config::{BlockMode, Config};
use crate::dns::{self, Parsed, Question};
use crate::error::Error;
use crate::filter::{Filter, Rules, Verdict};

const MAX_UDP: usize = 65_535;

/// Zähler; werden in die Statusdatei geschrieben.
#[derive(Debug, Default)]
pub struct Stats {
    pub queries: AtomicU64,
    pub blocked: AtomicU64,
    pub forwarded: AtomicU64,
    pub upstream_errors: AtomicU64,
    pub dropped: AtomicU64,
    pub malformed: AtomicU64,
}

impl Stats {
    fn inc(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    fn render(&self, filter: &Filter) -> String {
        let g = |c: &AtomicU64| c.load(Ordering::Relaxed);
        format!(
            "queries={}\nblocked={}\nforwarded={}\nupstream_errors={}\ndropped={}\nmalformed={}\n\
             block_rules={}\nallow_rules={}\n",
            g(&self.queries),
            g(&self.blocked),
            g(&self.forwarded),
            g(&self.upstream_errors),
            g(&self.dropped),
            g(&self.malformed),
            filter.block_len(),
            filter.allow_len(),
        )
    }
}

/// Gemeinsamer Zustand aller Threads.
pub struct Shared {
    pub cfg: Config,
    filter: RwLock<Arc<Filter>>,
    pub stats: Stats,
}

impl Shared {
    pub fn new(cfg: Config, filter: Filter) -> Arc<Self> {
        Arc::new(Self {
            cfg,
            filter: RwLock::new(Arc::new(filter)),
            stats: Stats::default(),
        })
    }

    pub fn filter(&self) -> Arc<Filter> {
        Arc::clone(&self.filter.read().unwrap_or_else(PoisonError::into_inner))
    }

    fn set_filter(&self, f: Filter) {
        *self.filter.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(f);
    }

    /// Entscheidet über eine eingehende Nachricht.
    pub fn decide(&self, query: &[u8]) -> Decision {
        Stats::inc(&self.stats.queries);
        let reply = |a: Option<Vec<u8>>| a.map_or(Decision::Drop, Decision::Reply);
        match dns::parse(query) {
            Parsed::Drop => {
                Stats::inc(&self.stats.malformed);
                Decision::Drop
            }
            Parsed::FormErr => {
                Stats::inc(&self.stats.malformed);
                reply(dns::answer_header_only(query, dns::RCODE_FORMERR))
            }
            Parsed::NotImp => {
                Stats::inc(&self.stats.malformed);
                reply(dns::answer_header_only(query, dns::RCODE_NOTIMP))
            }
            Parsed::Query(q) => match self.filter().check(&q.name) {
                Verdict::Allow => Decision::Forward(q),
                Verdict::Block => {
                    Stats::inc(&self.stats.blocked);
                    reply(match self.cfg.block_mode {
                        BlockMode::NxDomain => dns::answer_rcode(query, &q, dns::RCODE_NXDOMAIN),
                        BlockMode::NullIp => dns::answer_null(query, &q, self.cfg.block_ttl),
                    })
                }
            },
        }
    }

    /// Ergebnis einer Weiterleitung zählen; ohne Upstream-Antwort SERVFAIL.
    fn finish(&self, query: &[u8], q: &Question, upstream: Option<Vec<u8>>) -> Option<Vec<u8>> {
        if upstream.is_some() {
            Stats::inc(&self.stats.forwarded);
            upstream
        } else {
            Stats::inc(&self.stats.upstream_errors);
            dns::answer_rcode(query, q, dns::RCODE_SERVFAIL)
        }
    }
}

/// Was mit einer eingehenden Nachricht geschieht.
#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    /// Selbst beantworten (gesperrt, FORMERR, NOTIMP).
    Reply(Vec<u8>),
    /// Weiterleiten; die Frage dient zum Prüfen der Upstream-Antwort.
    Forward(Question),
    /// Still verwerfen (Antwortpakete, unlesbare Header).
    Drop,
}

/// Lädt alle konfigurierten Listen.
pub fn load_rules(cfg: &Config) -> Result<Rules, Error> {
    let mut rules = Rules::default();
    for p in &cfg.blocklists {
        rules.parse_file(p)?;
    }
    for p in &cfg.allowlists {
        rules.parse_allow_file(p)?;
    }
    Ok(rules)
}

/// Zufällige 16-Bit-ID für weitergeleitete Anfragen. `RandomState` ist mit Zufall vom
/// Betriebssystem geschlüsselt; ein Zähler sorgt für neue Werte bei jedem Aufruf.
fn random_id() -> u16 {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut h = RandomState::new().build_hasher();
    h.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
    let [a, b, ..] = h.finish().to_le_bytes();
    u16::from_le_bytes([a, b])
}

/// Prüft eine Upstream-Antwort und setzt die ID des Clients wieder ein.
fn accept(resp: &[u8], upstream_id: u16, client_id: u16, q: &Question) -> Option<Vec<u8>> {
    if dns::id(resp) == Some(upstream_id) && dns::answers(resp, q) {
        dns::with_id(resp, client_id)
    } else {
        None
    }
}

// ---------------------------------------------------------------- UDP

struct Job {
    query: Vec<u8>,
    question: Question,
    client: SocketAddr,
    reply: Arc<UdpSocket>,
}

fn unspecified_for(addr: SocketAddr) -> SocketAddr {
    if addr.is_ipv4() {
        SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([0u16; 8], 0))
    }
}

/// Weiterleitung über UDP: zufällige ID, neuer Socket (zufälliger Quellport) pro Anfrage, und
/// nur eine Antwort mit passender ID und passender Frage wird angenommen.
fn forward_udp(cfg: &Config, query: &[u8], q: &Question, buf: &mut [u8]) -> Option<Vec<u8>> {
    let client_id = dns::id(query)?;
    let upstream_id = random_id();
    let out = dns::with_id(query, upstream_id)?;
    let sock = UdpSocket::bind(unspecified_for(cfg.upstream)).ok()?;
    sock.connect(cfg.upstream).ok()?;
    sock.set_read_timeout(Some(cfg.upstream_timeout)).ok()?;
    let deadline = Instant::now().checked_add(cfg.upstream_timeout)?;
    sock.send(&out).ok()?;
    loop {
        // Timeout beendet die Schleife über `ok()?`; unpassende Pakete werden verworfen.
        let n = sock.recv(buf).ok()?;
        if let Some(answer) = accept(buf.get(..n)?, upstream_id, client_id, q) {
            return Some(answer);
        }
        let left = deadline.checked_duration_since(Instant::now())?;
        sock.set_read_timeout(Some(left)).ok()?;
    }
}

fn udp_worker(shared: &Shared, jobs: &Mutex<Receiver<Job>>) {
    let mut buf = vec![0u8; MAX_UDP];
    loop {
        let job = {
            let rx = jobs.lock().unwrap_or_else(PoisonError::into_inner);
            match rx.recv() {
                Ok(job) => job,
                Err(_) => return,
            }
        };
        let upstream = forward_udp(&shared.cfg, &job.query, &job.question, &mut buf);
        if let Some(a) = shared.finish(&job.query, &job.question, upstream) {
            // Ein Sendefehler an einen einzelnen Client darf den Worker nicht beenden.
            let _ = job.reply.send_to(&a, job.client);
        }
    }
}

fn udp_listener(shared: &Shared, sock: &Arc<UdpSocket>, jobs: &SyncSender<Job>) {
    let mut buf = vec![0u8; MAX_UDP];
    loop {
        let Ok((n, client)) = sock.recv_from(&mut buf) else {
            continue;
        };
        let Some(query) = buf.get(..n) else { continue };
        let question = match shared.decide(query) {
            Decision::Reply(answer) => {
                let _ = sock.send_to(&answer, client);
                continue;
            }
            Decision::Drop => continue,
            Decision::Forward(q) => q,
        };
        let job = Job {
            query: query.to_vec(),
            question,
            client,
            reply: Arc::clone(sock),
        };
        match jobs.try_send(job) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => Stats::inc(&shared.stats.dropped),
            Err(TrySendError::Disconnected(_)) => return,
        }
    }
}

// ---------------------------------------------------------------- TCP

/// Liest genau `buf.len()` Bytes bis spätestens `deadline`. Die Frist gilt für alle Teil-Lesungen
/// zusammen, ein tröpfchenweise sendender Client kann sie also nicht verlängern.
fn read_exact_until(stream: &mut TcpStream, buf: &mut [u8], deadline: Instant) -> Option<()> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let left = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())?;
        stream.set_read_timeout(Some(left)).ok()?;
        let n = stream.read(buf.get_mut(filled..)?).ok()?;
        if n == 0 {
            return None;
        }
        filled = filled.checked_add(n)?;
    }
    Some(())
}

fn read_msg(stream: &mut TcpStream, deadline: Instant) -> Option<Vec<u8>> {
    let mut len = [0u8; 2];
    read_exact_until(stream, &mut len, deadline)?;
    let mut msg = vec![0u8; usize::from(u16::from_be_bytes(len))];
    read_exact_until(stream, &mut msg, deadline)?;
    Some(msg)
}

fn write_msg(stream: &mut TcpStream, msg: &[u8]) -> Option<()> {
    let len = u16::try_from(msg.len()).ok()?;
    stream.write_all(&len.to_be_bytes()).ok()?;
    stream.write_all(msg).ok()
}

/// Weiterleitung über TCP, ebenfalls mit zufälliger ID und Prüfung der Frage.
fn tcp_forward(cfg: &Config, query: &[u8], q: &Question) -> Option<Vec<u8>> {
    let client_id = dns::id(query)?;
    let upstream_id = random_id();
    let mut up = TcpStream::connect_timeout(&cfg.upstream, cfg.upstream_timeout).ok()?;
    up.set_read_timeout(Some(cfg.upstream_timeout)).ok()?;
    up.set_write_timeout(Some(cfg.upstream_timeout)).ok()?;
    write_msg(&mut up, &dns::with_id(query, upstream_id)?)?;
    let deadline = Instant::now().checked_add(cfg.upstream_timeout)?;
    accept(&read_msg(&mut up, deadline)?, upstream_id, client_id, q)
}

fn tcp_client(shared: &Shared, mut stream: TcpStream) {
    let cfg = &shared.cfg;
    let now = Instant::now();
    let Some(end) = now.checked_add(cfg.tcp_lifetime) else {
        return;
    };
    if stream.set_write_timeout(Some(cfg.upstream_timeout)).is_err() {
        return;
    }
    // Mehrere Anfragen pro Verbindung sind erlaubt (RFC 7766), aber begrenzt nach Anzahl und
    // Gesamtdauer; jede einzelne Nachricht muss innerhalb von 5 × upstream_timeout ankommen.
    let per_msg = cfg.upstream_timeout.saturating_mul(5);
    for _ in 0..cfg.tcp_max_queries {
        let Some(deadline) = Instant::now().checked_add(per_msg).map(|d| d.min(end)) else {
            return;
        };
        let Some(query) = read_msg(&mut stream, deadline) else {
            return;
        };
        let answer = match shared.decide(&query) {
            Decision::Reply(a) => Some(a),
            Decision::Drop => continue,
            Decision::Forward(q) => {
                let upstream = tcp_forward(cfg, &query, &q);
                shared.finish(&query, &q, upstream)
            }
        };
        match answer {
            Some(a) if write_msg(&mut stream, &a).is_some() => {}
            _ => return,
        }
    }
}

struct Slot<'a>(&'a AtomicUsize);

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

fn tcp_listener(shared: &Arc<Shared>, listener: &TcpListener, active: &Arc<AtomicUsize>) {
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        if active.fetch_add(1, Ordering::Relaxed) >= shared.cfg.max_tcp_clients {
            active.fetch_sub(1, Ordering::Relaxed);
            Stats::inc(&shared.stats.dropped);
            continue;
        }
        let (s, a) = (Arc::clone(shared), Arc::clone(active));
        let spawned = thread::Builder::new().name("rg-tcp".into()).spawn(move || {
            let _slot = Slot(&a);
            tcp_client(&s, stream);
        });
        if spawned.is_err() {
            // Der Thread lief nie an, also gibt auch kein `Slot` den Platz frei.
            active.fetch_sub(1, Ordering::Relaxed);
            Stats::inc(&shared.stats.dropped);
        }
    }
}

// ---------------------------------------------------------------- Nachladen und Zähler

fn mtimes(paths: &[PathBuf]) -> Vec<Option<SystemTime>> {
    paths
        .iter()
        .map(|p| std::fs::metadata(p).and_then(|m| m.modified()).ok())
        .collect()
}

fn reloader(shared: &Shared) {
    let all: Vec<PathBuf> = shared
        .cfg
        .blocklists
        .iter()
        .chain(&shared.cfg.allowlists)
        .cloned()
        .collect();
    let mut seen = mtimes(&all);
    loop {
        thread::sleep(shared.cfg.reload_interval);
        let now = mtimes(&all);
        if now == seen {
            continue;
        }
        seen = now;
        match load_rules(&shared.cfg) {
            Ok(rules) => {
                let new = rules.into_filter();
                let old = shared.filter().block_len();
                let min = old.saturating_mul(usize::from(shared.cfg.min_keep_percent)) / 100;
                if new.block_len() < min {
                    eprintln!(
                        "rustguard: neue Listen verworfen: {} Sperreinträge statt bisher {old} (Mindestanteil {}%)",
                        new.block_len(),
                        shared.cfg.min_keep_percent
                    );
                } else {
                    eprintln!(
                        "rustguard: Listen neu geladen: {} gesperrt, {} erlaubt",
                        new.block_len(),
                        new.allow_len()
                    );
                    shared.set_filter(new);
                }
            }
            Err(e) => eprintln!("rustguard: Nachladen fehlgeschlagen, alte Listen bleiben: {e}"),
        }
    }
}

/// Schreibt die Zähler atomar: eigene temporäre Datei im selben Verzeichnis, exklusiv angelegt
/// (`create_new`, folgt keinem vorhandenen Symlink), dann `rename`.
fn write_stats(path: &Path, text: &str) -> std::io::Result<()> {
    let name = path
        .file_name()
        .map_or_else(|| "stats".into(), |n| n.to_string_lossy().into_owned());
    let tmp = path.with_file_name(format!(".{name}.{}.tmp", std::process::id()));
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
    f.write_all(text.as_bytes())?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

fn stats_writer(shared: &Shared, path: &Path) {
    loop {
        if let Err(e) = write_stats(path, &shared.stats.render(&shared.filter())) {
            eprintln!("rustguard: Statusdatei {}: {e}", path.display());
        }
        thread::sleep(shared.cfg.stats_interval);
    }
}

// ---------------------------------------------------------------- Start

fn spawn<F: FnOnce() + Send + 'static>(name: &str, f: F) -> Result<thread::JoinHandle<()>, Error> {
    thread::Builder::new()
        .name(name.into())
        .spawn(f)
        .map_err(|e| Error::io(format!("Thread {name}"), e))
}

/// Bindet alle Sockets und startet alle Threads. Gibt die Listener-Threads zurück.
pub fn start(shared: &Arc<Shared>) -> Result<Vec<thread::JoinHandle<()>>, Error> {
    let (tx, rx) = sync_channel::<Job>(shared.cfg.queue_size);
    let rx = Arc::new(Mutex::new(rx));
    let mut handles = Vec::new();
    for _ in 0..shared.cfg.workers {
        let (s, r) = (Arc::clone(shared), Arc::clone(&rx));
        spawn("rg-worker", move || udp_worker(&s, &r))?;
    }
    let active = Arc::new(AtomicUsize::new(0));
    for addr in &shared.cfg.listen {
        let udp = Arc::new(UdpSocket::bind(addr).map_err(|e| Error::io(format!("UDP {addr} binden"), e))?);
        let tcp = TcpListener::bind(addr).map_err(|e| Error::io(format!("TCP {addr} binden"), e))?;
        let (s, t) = (Arc::clone(shared), tx.clone());
        handles.push(spawn("rg-udp", move || udp_listener(&s, &udp, &t))?);
        let (s, a) = (Arc::clone(shared), Arc::clone(&active));
        handles.push(spawn("rg-tcp-accept", move || tcp_listener(&s, &tcp, &a))?);
    }
    let s = Arc::clone(shared);
    spawn("rg-reload", move || reloader(&s))?;
    if let Some(path) = shared.cfg.stats_file.clone() {
        let s = Arc::clone(shared);
        spawn("rg-stats", move || stats_writer(&s, &path))?;
    }
    Ok(handles)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::tests::{at, or_bits, query, question, set};
    use std::path::Path;
    use std::time::Duration;

    /// Upstream-Attrappe: beantwortet jede UDP-Anfrage mit einer A-Antwort (1.2.3.4). Mit
    /// `wrong_name` antwortet sie mit gleicher ID, aber einer anderen Frage (Fälschungsversuch).
    fn fake_upstream(wrong_name: bool) -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        thread::spawn(move || {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = sock.recv_from(&mut buf) {
                let q = buf.get(..n).unwrap();
                let mut a = if wrong_name {
                    let mut f = query(0, "evil.example.net", dns::TYPE_A);
                    set(&mut f, 0, at(q, 0));
                    set(&mut f, 1, at(q, 1));
                    f
                } else {
                    q.to_vec()
                };
                or_bits(&mut a, 2, 0x80);
                set(&mut a, 3, 0x80);
                set(&mut a, 7, 1); // ancount = 1
                a.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
                sock.send_to(&a, from).unwrap();
            }
        });
        addr
    }

    fn shared_with(upstream: SocketAddr, list: &str) -> Arc<Shared> {
        let text = format!("listen = 127.0.0.1:0\nupstream = {upstream}\nupstream_timeout_ms = 500\n");
        let cfg = Config::parse(Path::new("t.conf"), &text).unwrap();
        let mut r = Rules::default();
        r.parse_text(list);
        Shared::new(cfg, r.into_filter())
    }

    /// Startet Listener und Worker, gibt die Adresse des Listeners zurück.
    fn serve_udp(shared: &Arc<Shared>) -> SocketAddr {
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
        let addr = sock.local_addr().unwrap();
        let (tx, rx) = sync_channel::<Job>(16);
        let rx = Arc::new(Mutex::new(rx));
        let (s, r) = (Arc::clone(shared), Arc::clone(&rx));
        thread::spawn(move || udp_worker(&s, &r));
        let s = Arc::clone(shared);
        thread::spawn(move || udp_listener(&s, &sock, &tx));
        addr
    }

    fn ask(addr: SocketAddr, msg: &[u8]) -> Vec<u8> {
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        client.send_to(msg, addr).unwrap();
        let mut buf = [0u8; 512];
        let n = client.recv(&mut buf).unwrap();
        buf.get(..n).unwrap().to_vec()
    }

    #[test]
    fn blocks_and_forwards_over_udp() {
        let shared = shared_with(fake_upstream(false), "||ads.example.com^\n");
        let addr = serve_udp(&shared);

        let blocked = ask(addr, &query(1, "sub.ads.example.com", dns::TYPE_A));
        assert_eq!(at(&blocked, 3) & 0x0f, dns::RCODE_NXDOMAIN, "gesperrt");
        assert_eq!(dns::id(&blocked), Some(1));

        let fwd = ask(addr, &query(0x1234, "www.example.com", dns::TYPE_A));
        assert_eq!(dns::id(&fwd), Some(0x1234), "Client-ID wieder eingesetzt");
        assert_eq!(at(&fwd, 3) & 0x0f, 0, "weitergeleitet");
        assert!(fwd.ends_with(&[1, 2, 3, 4]));

        assert_eq!(shared.stats.blocked.load(Ordering::Relaxed), 1);
        assert_eq!(shared.stats.forwarded.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn rejects_answer_with_wrong_question() {
        let shared = shared_with(fake_upstream(true), "");
        let addr = serve_udp(&shared);
        let a = ask(addr, &query(7, "www.example.com", dns::TYPE_A));
        assert_eq!(at(&a, 3) & 0x0f, dns::RCODE_SERVFAIL, "gefälschte Antwort verworfen");
        assert_eq!(shared.stats.upstream_errors.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn servfail_when_upstream_silent() {
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap(); // antwortet nie
        let shared = shared_with(silent.local_addr().unwrap(), "");
        let addr = serve_udp(&shared);
        let a = ask(addr, &query(5, "x.de", dns::TYPE_A));
        assert_eq!(at(&a, 3) & 0x0f, dns::RCODE_SERVFAIL);
        assert_eq!(shared.stats.upstream_errors.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn tcp_blocks_and_forwards() {
        // Upstream-Attrappe über TCP: antwortet mit der Anfrage plus gesetztem QR-Bit.
        let up = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_addr = up.local_addr().unwrap();
        thread::spawn(move || {
            for s in up.incoming() {
                let mut s = s.unwrap();
                if let Some(mut q) = read_msg(&mut s, Instant::now() + Duration::from_secs(3)) {
                    or_bits(&mut q, 2, 0x80);
                    write_msg(&mut s, &q).unwrap();
                }
            }
        });
        let shared = shared_with(up_addr, "tracker.de\n");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let s = Arc::clone(&shared);
        thread::spawn(move || tcp_listener(&s, &listener, &Arc::new(AtomicUsize::new(0))));

        let mut c = TcpStream::connect(addr).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        write_msg(&mut c, &query(11, "x.tracker.de", dns::TYPE_A)).unwrap();
        let a = read_msg(&mut c, Instant::now() + Duration::from_secs(3)).unwrap();
        assert_eq!(at(&a, 3) & 0x0f, dns::RCODE_NXDOMAIN);
        write_msg(&mut c, &query(12, "ok.de", dns::TYPE_A)).unwrap();
        let b = read_msg(&mut c, Instant::now() + Duration::from_secs(3)).unwrap();
        assert_eq!(dns::id(&b), Some(12));
        assert_eq!(at(&b, 2) & 0x80, 0x80);
        assert_eq!(at(&b, 3) & 0x0f, 0);
    }

    #[test]
    fn decide_rejects_unfilterable() {
        let shared = shared_with("127.0.0.1:9".parse().unwrap(), "");
        let mut ptr = query(3, "a.de", dns::TYPE_A);
        set(&mut ptr, 12, 0xC0);
        let Decision::Reply(a) = shared.decide(&ptr) else {
            unreachable!()
        };
        assert_eq!(at(&a, 3) & 0x0f, dns::RCODE_FORMERR);
        let mut upd = query(3, "a.de", dns::TYPE_A);
        set(&mut upd, 2, 0x28);
        let Decision::Reply(n) = shared.decide(&upd) else {
            unreachable!()
        };
        assert_eq!(at(&n, 3) & 0x0f, dns::RCODE_NOTIMP);
        let mut resp = query(3, "a.de", dns::TYPE_A);
        or_bits(&mut resp, 2, 0x80);
        assert_eq!(shared.decide(&resp), Decision::Drop, "Antworten nie beantworten");
        assert_eq!(shared.decide(&[1, 2, 3]), Decision::Drop);
        let ok = query(3, "a.de", dns::TYPE_A);
        assert_eq!(shared.decide(&ok), Decision::Forward(question(&ok)));
    }

    #[test]
    fn tcp_slow_client_is_cut_off() {
        let text = "listen = 127.0.0.1:0\nupstream = 127.0.0.1:9\nupstream_timeout_ms = 200\ntcp_lifetime_secs = 1\n";
        let cfg = Config::parse(Path::new("t.conf"), text).unwrap();
        let shared = Shared::new(cfg, Rules::default().into_filter());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let s = Arc::clone(&shared);
        thread::spawn(move || tcp_listener(&s, &listener, &Arc::new(AtomicUsize::new(0))));
        let mut c = TcpStream::connect(addr).unwrap();
        let started = Instant::now();
        // Ein Byte alle 150 ms: jede einzelne Lesung wäre innerhalb der Frist, die Summe nicht.
        let mut closed = false;
        for _ in 0..40 {
            if c.write_all(&[0]).is_err() {
                closed = true;
                break;
            }
            thread::sleep(Duration::from_millis(150));
        }
        assert!(closed, "Verbindung hätte geschlossen werden müssen");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn stats_file_written_atomically() {
        let dir = std::env::temp_dir().join(format!("rg-stats-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("stats");
        write_stats(&path, "queries=1\n").unwrap();
        write_stats(&path, "queries=2\n").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "queries=2\n");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "keine temporären Reste");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn random_ids_vary() {
        let ids: std::collections::HashSet<u16> = (0..64).map(|_| random_id()).collect();
        assert!(ids.len() > 50);
    }
}
