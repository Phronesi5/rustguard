//! Minimaler DNS-Teil: Frage aus einer Anfrage lesen, Antworten für gesperrte oder fehlerhafte
//! Anfragen bauen und Upstream-Antworten der weitergeleiteten Anfrage zuordnen.

/// Typ A (IPv4-Adresse).
pub const TYPE_A: u16 = 1;
/// Typ AAAA (IPv6-Adresse).
pub const TYPE_AAAA: u16 = 28;
const CLASS_IN: u16 = 1;
const HEADER_LEN: usize = 12;
const MAX_NAME_LEN: usize = 255;
const MAX_LABEL_LEN: usize = 63;

pub const RCODE_FORMERR: u8 = 1;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NXDOMAIN: u8 = 3;
pub const RCODE_NOTIMP: u8 = 4;

/// Die erste (und bei normalen Anfragen einzige) Frage einer Nachricht.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    /// Name in Kleinbuchstaben, ohne abschließenden Punkt, Labels mit `.` getrennt.
    pub name: Vec<u8>,
    pub qtype: u16,
    pub qclass: u16,
    /// Ende des Frageabschnitts im Paket (Byte-Offset).
    end: usize,
}

/// Ergebnis der Analyse einer eingehenden Nachricht. Es gibt bewusst keinen Weg, eine Anfrage
/// ungeprüft weiterzureichen: alles, was nicht genau eine lesbare Frage hat, wird abgewiesen.
#[derive(Debug, PartialEq, Eq)]
pub enum Parsed {
    /// Normale Anfrage (Opcode QUERY) mit genau einer Frage: wird gefiltert.
    Query(Question),
    /// Anderer Opcode als QUERY: mit NOTIMP beantworten.
    NotImp,
    /// Kaputte Frage oder nicht genau eine Frage: mit FORMERR beantworten.
    FormErr,
    /// Antwortpaket (QR=1) oder unlesbarer Header: still verwerfen (keine Reflexion, keine Schleifen).
    Drop,
}

fn u16_at(buf: &[u8], at: usize) -> Option<u16> {
    let end = at.checked_add(2)?;
    let bytes = buf.get(at..end)?;
    let pair: [u8; 2] = bytes.try_into().ok()?;
    Some(u16::from_be_bytes(pair))
}

/// Liest Header und erste Frage einer eingehenden Nachricht.
pub fn parse(buf: &[u8]) -> Parsed {
    let (Some(_), Some(flags), Some(qdcount)) = (u16_at(buf, 0), u16_at(buf, 2), u16_at(buf, 4)) else {
        return Parsed::Drop;
    };
    if flags & 0x8000 != 0 {
        return Parsed::Drop;
    }
    if (flags >> 11) & 0x0f != 0 {
        return Parsed::NotImp;
    }
    if qdcount != 1 {
        return Parsed::FormErr;
    }
    match parse_question(buf) {
        Some(q) => Parsed::Query(q),
        None => Parsed::FormErr,
    }
}

/// Prüft, ob eine Upstream-Antwort zur weitergeleiteten Frage gehört: Antwort-Bit gesetzt,
/// genau eine Frage, gleicher Name (ohne Groß/Klein), gleicher Typ, gleiche Klasse.
pub fn answers(resp: &[u8], q: &Question) -> bool {
    let (Some(flags), Some(qdcount)) = (u16_at(resp, 2), u16_at(resp, 4)) else {
        return false;
    };
    if flags & 0x8000 == 0 || qdcount != 1 {
        return false;
    }
    parse_question(resp).is_some_and(|r| r.name == q.name && r.qtype == q.qtype && r.qclass == q.qclass)
}

/// Kopie der Nachricht mit anderer ID.
pub fn with_id(buf: &[u8], id: u16) -> Option<Vec<u8>> {
    let rest = buf.get(2..)?;
    let mut out = Vec::with_capacity(buf.len());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(rest);
    Some(out)
}

fn parse_question(buf: &[u8]) -> Option<Question> {
    let mut pos = HEADER_LEN;
    let mut name: Vec<u8> = Vec::new();
    loop {
        let len_byte = *buf.get(pos)?;
        pos = pos.checked_add(1)?;
        if len_byte == 0 {
            break;
        }
        // Komprimierungszeiger (0xC0) oder reservierte Bits: in einer Frage nicht erlaubt.
        if len_byte & 0xC0 != 0 {
            return None;
        }
        let len = usize::from(len_byte);
        if len > MAX_LABEL_LEN {
            return None;
        }
        let end = pos.checked_add(len)?;
        let label = buf.get(pos..end)?;
        // Ein Punkt innerhalb eines Labels würde beim Zusammensetzen eine falsche Labelgrenze
        // erzeugen und den Abgleich mit übergeordneten Domains verfälschen.
        if label.contains(&b'.') {
            return None;
        }
        if !name.is_empty() {
            name.push(b'.');
        }
        name.extend(label.iter().map(u8::to_ascii_lowercase));
        if name.len() > MAX_NAME_LEN {
            return None;
        }
        pos = end;
    }
    let qtype = u16_at(buf, pos)?;
    let qclass = u16_at(buf, pos.checked_add(2)?)?;
    let end = pos.checked_add(4)?;
    Some(Question {
        name,
        qtype,
        qclass,
        end,
    })
}

/// Liest die ID einer Nachricht (für Antworten auf kaputte Anfragen und zum Zuordnen).
pub fn id(buf: &[u8]) -> Option<u16> {
    u16_at(buf, 0)
}

/// Header einer Antwort: ID und RD aus der Anfrage, QR und RA gesetzt, Opcode übernommen.
fn response_header(query: &[u8], rcode: u8, qdcount: u16, ancount: u16) -> Option<Vec<u8>> {
    let id = u16_at(query, 0)?;
    let qflags = u16_at(query, 2)?;
    let opcode_rd = qflags & 0x7900; // Opcode (Bits 11-14) und RD (Bit 8)
    let flags = 0x8000 | opcode_rd | 0x0080 | u16::from(rcode & 0x0f);
    let mut out = Vec::with_capacity(HEADER_LEN);
    for v in [id, flags, qdcount, ancount, 0, 0] {
        out.extend_from_slice(&v.to_be_bytes());
    }
    Some(out)
}

/// Antwort nur mit Header und Frage, z. B. NXDOMAIN oder SERVFAIL.
pub fn answer_rcode(query: &[u8], q: &Question, rcode: u8) -> Option<Vec<u8>> {
    let mut out = response_header(query, rcode, 1, 0)?;
    out.extend_from_slice(query.get(HEADER_LEN..q.end)?);
    Some(out)
}

/// Antwort nur mit Header, ohne Frageabschnitt (FORMERR, NOTIMP).
pub fn answer_header_only(query: &[u8], rcode: u8) -> Option<Vec<u8>> {
    response_header(query, rcode, 0, 0)
}

/// Antwort auf eine gesperrte Anfrage mit 0.0.0.0 bzw. `::`; andere Typen bekommen NXDOMAIN.
pub fn answer_null(query: &[u8], q: &Question, ttl: u32) -> Option<Vec<u8>> {
    let rdata: &[u8] = match (q.qtype, q.qclass) {
        (TYPE_A, CLASS_IN) => &[0; 4],
        (TYPE_AAAA, CLASS_IN) => &[0; 16],
        _ => return answer_rcode(query, q, RCODE_NXDOMAIN),
    };
    let mut out = response_header(query, 0, 1, 1)?;
    out.extend_from_slice(query.get(HEADER_LEN..q.end)?);
    out.extend_from_slice(&0xC00C_u16.to_be_bytes()); // Zeiger auf den Namen in der Frage
    out.extend_from_slice(&q.qtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    let rdlen = u16::try_from(rdata.len()).ok()?;
    out.extend_from_slice(&rdlen.to_be_bytes());
    out.extend_from_slice(rdata);
    Some(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Baut eine Standardanfrage (RD gesetzt) für Tests.
    pub fn query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
        let mut b = Vec::new();
        for v in [id, 0x0100, 1, 0, 0, 0] {
            b.extend_from_slice(&v.to_be_bytes());
        }
        for label in name.split('.').filter(|l| !l.is_empty()) {
            b.push(u8::try_from(label.len()).unwrap());
            b.extend_from_slice(label.as_bytes());
        }
        b.push(0);
        b.extend_from_slice(&qtype.to_be_bytes());
        b.extend_from_slice(&1u16.to_be_bytes());
        b
    }

    /// Byte an Position `i` (Test-Hilfe statt Indexierung).
    pub fn at(b: &[u8], i: usize) -> u8 {
        *b.get(i).unwrap()
    }

    /// Setzt Byte `i` auf `v`.
    pub fn set(b: &mut [u8], i: usize, v: u8) {
        *b.get_mut(i).unwrap() = v;
    }

    /// Setzt in Byte `i` zusätzlich die Bits `mask`.
    pub fn or_bits(b: &mut [u8], i: usize, mask: u8) {
        *b.get_mut(i).unwrap() |= mask;
    }

    pub fn question(b: &[u8]) -> Question {
        match parse(b) {
            Parsed::Query(q) => Some(q),
            Parsed::NotImp | Parsed::FormErr | Parsed::Drop => None,
        }
        .unwrap()
    }

    #[test]
    fn parses_question_lowercase() {
        let q = query(7, "Ads.Example.COM", TYPE_A);
        let question = question(&q);
        assert_eq!(question.name, b"ads.example.com");
        assert_eq!(question.qtype, TYPE_A);
        assert_eq!(id(&q), Some(7));
    }

    #[test]
    fn root_and_passthrough() {
        assert!(question(&query(1, ".", TYPE_A)).name.is_empty());
        let mut b = query(1, "x.de", TYPE_A);
        set(&mut b, 2, 0x28); // Opcode 5 (UPDATE)
        assert_eq!(parse(&b), Parsed::NotImp);
        let mut two = query(1, "x.de", TYPE_A);
        set(&mut two, 5, 2); // QDCOUNT = 2: nicht ungeprüft weiterreichen
        assert_eq!(parse(&two), Parsed::FormErr);
    }

    #[test]
    fn rejects_malformed() {
        assert_eq!(parse(&[0, 1, 2]), Parsed::Drop);
        let mut b = query(1, "a.de", TYPE_A);
        b.truncate(b.len().saturating_sub(3));
        assert_eq!(parse(&b), Parsed::FormErr);
        let mut p = query(1, "a.de", TYPE_A);
        set(&mut p, 12, 0xC0); // Zeiger in der Frage
        assert_eq!(parse(&p), Parsed::FormErr);
        let mut r = query(1, "a.de", TYPE_A);
        or_bits(&mut r, 2, 0x80); // QR: ist eine Antwort
        assert_eq!(parse(&r), Parsed::Drop, "Antworten werden verworfen, nicht beantwortet");
        let mut dotted = query(1, "ab.de", TYPE_A);
        set(&mut dotted, 14, b'.'); // Label "a.b" statt "ab"
        assert_eq!(parse(&dotted), Parsed::FormErr);
        let long = format!("{}.de", "a".repeat(64));
        assert_eq!(parse(&query(1, &long, TYPE_A)), Parsed::FormErr);
    }

    #[test]
    fn matches_upstream_answers() {
        let q = query(4, "Www.Example.com", TYPE_A);
        let question = question(&q);
        let mut resp = q.clone();
        or_bits(&mut resp, 2, 0x80);
        assert!(answers(&resp, &question));
        assert!(!answers(&q, &question), "keine Antwort (QR=0)");
        let mut other = query(4, "evil.example.com", TYPE_A);
        or_bits(&mut other, 2, 0x80);
        assert!(!answers(&other, &question), "andere Frage");
        let mut aaaa = query(4, "www.example.com", TYPE_AAAA);
        or_bits(&mut aaaa, 2, 0x80);
        assert!(!answers(&aaaa, &question), "anderer Typ");
        let swapped = with_id(&q, 0xABCD).unwrap();
        assert_eq!(id(&swapped), Some(0xABCD));
        assert_eq!(swapped.get(2..), q.get(2..));
    }

    #[test]
    fn nxdomain_answer() {
        let q = query(0xBEEF, "ads.example.com", TYPE_A);
        let a = answer_rcode(&q, &question(&q), RCODE_NXDOMAIN).unwrap();
        assert_eq!(id(&a), Some(0xBEEF));
        assert_eq!(at(&a, 2) & 0x80, 0x80, "QR");
        assert_eq!(at(&a, 2) & 0x01, 0x01, "RD übernommen");
        assert_eq!(at(&a, 3) & 0x0f, RCODE_NXDOMAIN);
        assert_eq!(at(&a, 3) & 0x80, 0x80, "RA");
        assert_eq!(a.get(12..), q.get(12..));
    }

    #[test]
    fn null_answers() {
        let q = query(9, "t.example.com", TYPE_AAAA);
        let a = answer_null(&q, &question(&q), 60).unwrap();
        assert_eq!(a.get(6..8), Some(&[0u8, 1][..]), "ein Antwort-Eintrag");
        assert_eq!(a.len(), q.len().saturating_add(2 + 2 + 2 + 4 + 2 + 16));
        assert!(a.ends_with(&[0u8; 16]));
        let mx = query(9, "t.example.com", 15);
        let n = answer_null(&mx, &question(&mx), 60).unwrap();
        assert_eq!(at(&n, 3) & 0x0f, RCODE_NXDOMAIN);
    }
}
