//! The feed write bodies (api.md §7, docs/decisions/0010), read as they stream; neither the body
//! nor the file is held in RAM.
//!
//! - **A file** (`PUT feeds/{id}/file`, an import sent as `text/plain` or
//!   `application/octet-stream`) is its bytes as they are: [`copy_text`] drops a leading UTF-8
//!   BOM and checks that the rest is UTF-8 (else `422` naming the first line that isn't) as it
//!   hands them on. No JSON is involved.
//! - **JSON**: `POST feeds/{id}/file/lines` with `{lines}`, and an import of a feed export
//!   (`application/json`, first key `picket_feed_export`). A small pull parser walks the JSON
//!   byte by byte and hands each decoded line or entry to a sink as it goes.
//!
//! The body is untrusted input: it is bounded (by the caller's counting reader and the sinks'
//! caps), strict JSON where JSON (one object, known value types, escapes per RFC 8259 with
//! surrogate pairs, unknown members skipped up to a nesting bound), and never panics. A `lines`
//! item holding a line break is refused (`422`).

use std::io::{self, Read};

use picket_rules::formats::Gives;

/// The deepest nesting skipped inside an unknown member.
const MAX_DEPTH: usize = 32;
/// Decoded bytes buffered before a sink call.
const FLUSH: usize = 16 * 1024;

fn check_utf8(buf: &[u8], checked: &mut usize) -> Result<(), BodyError> {
    if *checked < buf.len() {
        std::str::from_utf8(&buf[*checked..])
            .map_err(|_| BodyError::Syntax("a string in the JSON body isn't UTF-8".into()))?;
        *checked = buf.len();
    }
    Ok(())
}

/// Why a body can't be used.
#[derive(Debug, thiserror::Error)]
pub enum BodyError {
    /// Not the JSON this endpoint takes (400).
    #[error("{0}")]
    Syntax(String),
    /// Well-formed but unusable: a missing member, a line break in a line (422).
    #[error("{0}")]
    Invalid(String),
    /// An export's entry whose `raw` line is over this many bytes (413).
    #[error("an entry's raw line is longer than {0} bytes")]
    LineTooLong(usize),
    /// Past a size cap (413).
    #[error("the body is too large")]
    TooLarge,
    #[error("cannot read the body: {0}")]
    Io(io::Error),
}

impl From<io::Error> for BodyError {
    fn from(e: io::Error) -> Self {
        if e.kind() == io::ErrorKind::FileTooLarge {
            BodyError::TooLarge
        } else {
            BodyError::Io(e)
        }
    }
}

/// A byte reader with one byte of lookahead.
struct Bytes<R: Read> {
    r: io::BufReader<R>,
    peeked: Option<u8>,
}

impl<R: Read> Bytes<R> {
    fn new(r: R) -> Self {
        Self {
            r: io::BufReader::with_capacity(64 * 1024, r),
            peeked: None,
        }
    }

    fn next(&mut self) -> Result<Option<u8>, BodyError> {
        if let Some(b) = self.peeked.take() {
            return Ok(Some(b));
        }
        let mut b = [0u8; 1];
        loop {
            match self.r.read(&mut b) {
                Ok(0) => return Ok(None),
                Ok(_) => return Ok(Some(b[0])),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }

    fn peek(&mut self) -> Result<Option<u8>, BodyError> {
        if self.peeked.is_none() {
            self.peeked = self.next()?;
        }
        Ok(self.peeked)
    }

    fn must(&mut self) -> Result<u8, BodyError> {
        self.next()?
            .ok_or_else(|| BodyError::Syntax("the JSON body ends too soon".into()))
    }

    fn skip_ws(&mut self) -> Result<(), BodyError> {
        while let Some(b) = self.peek()? {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.peeked = None;
            } else {
                break;
            }
        }
        Ok(())
    }

    fn expect(&mut self, want: u8) -> Result<(), BodyError> {
        self.skip_ws()?;
        match self.must()? {
            b if b == want => Ok(()),
            b => Err(BodyError::Syntax(format!(
                "expected {:?} in the JSON body, found {:?}",
                want as char,
                char::from(b).escape_default().to_string()
            ))),
        }
    }

    fn hex4(&mut self) -> Result<u32, BodyError> {
        let mut v = 0u32;
        for _ in 0..4 {
            let b = self.must()?;
            let d = (b as char)
                .to_digit(16)
                .ok_or_else(|| BodyError::Syntax("a bad \\u escape in the JSON body".into()))?;
            v = v * 16 + d;
        }
        Ok(v)
    }

    /// Reads a string (after its opening quote), giving decoded UTF-8 bytes to `out` in chunks.
    fn string(&mut self, out: &mut dyn FnMut(&[u8]) -> Result<(), BodyError>) -> Result<(), BodyError> {
        let mut buf: Vec<u8> = Vec::with_capacity(256);
        let mut checked = 0usize;
        loop {
            let b = self.must()?;
            match b {
                b'"' => {
                    check_utf8(&buf, &mut checked)?;
                    break;
                }
                b'\\' => {
                    check_utf8(&buf, &mut checked)?;
                    let e = self.must()?;
                    let c: u32 = match e {
                        b'"' => '"' as u32,
                        b'\\' => '\\' as u32,
                        b'/' => '/' as u32,
                        b'b' => 8,
                        b'f' => 12,
                        b'n' => '\n' as u32,
                        b'r' => '\r' as u32,
                        b't' => '\t' as u32,
                        b'u' => {
                            let hi = self.hex4()?;
                            if (0xD800..0xDC00).contains(&hi) {
                                if self.must()? != b'\\' || self.must()? != b'u' {
                                    return Err(BodyError::Syntax(
                                        "a lone surrogate in the JSON body".into(),
                                    ));
                                }
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return Err(BodyError::Syntax(
                                        "a lone surrogate in the JSON body".into(),
                                    ));
                                }
                                0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                            } else if (0xDC00..0xE000).contains(&hi) {
                                return Err(BodyError::Syntax("a lone surrogate in the JSON body".into()));
                            } else {
                                hi
                            }
                        }
                        _ => return Err(BodyError::Syntax("a bad escape in the JSON body".into())),
                    };
                    let ch = char::from_u32(c)
                        .ok_or_else(|| BodyError::Syntax("a bad \\u escape in the JSON body".into()))?;
                    let mut tmp = [0u8; 4];
                    buf.extend_from_slice(ch.encode_utf8(&mut tmp).as_bytes());
                    checked = buf.len();
                }
                0x00..=0x1f => {
                    return Err(BodyError::Syntax(
                        "a control character inside a JSON string".into(),
                    ));
                }
                _ => {
                    if b < 0x80 && checked == buf.len() {
                        buf.push(b);
                        checked = buf.len();
                    } else {
                        buf.push(b);
                    }
                }
            }
            if buf.len() >= FLUSH {
                let valid = if checked == buf.len() {
                    buf.len()
                } else {
                    match std::str::from_utf8(&buf[checked..]) {
                        Ok(_) => buf.len(),
                        // A character the next bytes may complete.
                        Err(e) if e.error_len().is_none() => checked + e.valid_up_to(),
                        Err(_) => {
                            return Err(BodyError::Syntax("a string in the JSON body isn't UTF-8".into()));
                        }
                    }
                };
                if valid > 0 {
                    out(&buf[..valid])?;
                }
                buf.copy_within(valid.., 0);
                buf.truncate(buf.len() - valid);
                checked = 0;
            }
        }
        if !buf.is_empty() {
            out(&buf)?;
        }
        Ok(())
    }

    /// Skips any JSON value.
    fn skip_value(&mut self, depth: usize) -> Result<(), BodyError> {
        if depth > MAX_DEPTH {
            return Err(BodyError::Syntax("the JSON body nests too deeply".into()));
        }
        self.skip_ws()?;
        match self.must()? {
            b'"' => self.string(&mut |_| Ok(())),
            b'{' => {
                self.skip_ws()?;
                if self.peek()? == Some(b'}') {
                    self.peeked = None;
                    return Ok(());
                }
                loop {
                    self.expect(b'"')?;
                    self.string(&mut |_| Ok(()))?;
                    self.expect(b':')?;
                    self.skip_value(depth + 1)?;
                    self.skip_ws()?;
                    match self.must()? {
                        b',' => continue,
                        b'}' => return Ok(()),
                        _ => return Err(BodyError::Syntax("expected , or } in the JSON body".into())),
                    }
                }
            }
            b'[' => {
                self.skip_ws()?;
                if self.peek()? == Some(b']') {
                    self.peeked = None;
                    return Ok(());
                }
                loop {
                    self.skip_value(depth + 1)?;
                    self.skip_ws()?;
                    match self.must()? {
                        b',' => continue,
                        b']' => return Ok(()),
                        _ => return Err(BodyError::Syntax("expected , or ] in the JSON body".into())),
                    }
                }
            }
            b't' => self.literal(b"rue"),
            b'f' => self.literal(b"alse"),
            b'n' => self.literal(b"ull"),
            b'-' | b'0'..=b'9' => {
                while let Some(b) = self.peek()? {
                    if b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-') {
                        self.peeked = None;
                    } else {
                        break;
                    }
                }
                Ok(())
            }
            _ => Err(BodyError::Syntax(
                "an unexpected character in the JSON body".into(),
            )),
        }
    }

    fn literal(&mut self, rest: &[u8]) -> Result<(), BodyError> {
        for want in rest {
            if self.must()? != *want {
                return Err(BodyError::Syntax("a bad literal in the JSON body".into()));
            }
        }
        Ok(())
    }

    /// Reads a member name.
    fn key(&mut self) -> Result<String, BodyError> {
        self.expect(b'"')?;
        let mut k = Vec::new();
        self.string(&mut |b| {
            if k.len().saturating_add(b.len()) > 256 {
                return Err(BodyError::Syntax("a member name is too long".into()));
            }
            k.extend_from_slice(b);
            Ok(())
        })?;
        String::from_utf8(k).map_err(|_| BodyError::Syntax("a string in the JSON body isn't UTF-8".into()))
    }

    fn end(&mut self) -> Result<(), BodyError> {
        self.skip_ws()?;
        match self.next()? {
            None => Ok(()),
            Some(_) => Err(BodyError::Syntax("data after the JSON object".into())),
        }
    }

    /// Walks the top-level object, calling `member` for each name (which must consume its
    /// value).
    fn object(
        &mut self,
        mut member: impl FnMut(&mut Self, &str) -> Result<(), BodyError>,
    ) -> Result<(), BodyError> {
        self.expect(b'{')?;
        self.skip_ws()?;
        if self.peek()? == Some(b'}') {
            self.peeked = None;
            return self.end();
        }
        loop {
            let k = self.key()?;
            self.expect(b':')?;
            member(self, &k)?;
            self.skip_ws()?;
            match self.must()? {
                b',' => continue,
                b'}' => break,
                _ => return Err(BodyError::Syntax("expected , or } in the JSON body".into())),
            }
        }
        self.end()
    }
}

/// A UTF-8 byte order mark: dropped from the start of a file body.
pub const BOM: &[u8] = b"\xEF\xBB\xBF";

/// Hands a file body to `sink` as it streams: without a leading UTF-8 BOM, and only as long as
/// it is UTF-8. A body that isn't is refused (`422`) naming the first line that isn't, counted
/// from 1 after the BOM; what reached `sink` before is the caller's to discard.
pub fn copy_text<R: Read>(
    mut r: R,
    sink: &mut dyn FnMut(&[u8]) -> Result<(), BodyError>,
) -> Result<(), BodyError> {
    let mut buf = vec![0u8; 64 * 1024];
    // Bytes read but not handed on yet: the start (until a BOM can be told) or the first bytes
    // of a character the next read completes (at most 3).
    let mut have = 0usize;
    let mut line = 1u64;
    let mut start = true;
    loop {
        let n = loop {
            match r.read(&mut buf[have..]) {
                Ok(n) => break n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        };
        let eof = n == 0;
        have += n;
        if start {
            if have < BOM.len() && !eof {
                continue;
            }
            start = false;
            if buf[..have].starts_with(BOM) {
                buf.copy_within(BOM.len()..have, 0);
                have -= BOM.len();
            }
        }
        let valid = match std::str::from_utf8(&buf[..have]) {
            Ok(_) => have,
            // A character the next read may complete.
            Err(e) if e.error_len().is_none() && !eof => e.valid_up_to(),
            Err(e) => {
                let at = line + newlines(&buf[..e.valid_up_to()]);
                return Err(BodyError::Invalid(format!(
                    "line {at} isn't UTF-8: core reads a feed's file as UTF-8 text"
                )));
            }
        };
        line += newlines(&buf[..valid]);
        if valid > 0 {
            sink(&buf[..valid])?;
        }
        buf.copy_within(valid..have, 0);
        have -= valid;
        if eof {
            return Ok(());
        }
    }
}

fn newlines(b: &[u8]) -> u64 {
    b.iter().filter(|c| **c == b'\n').count() as u64
}

/// True when a file starts as a feed export does (`{` and the key `picket_feed_export`, after
/// whitespace): an export sent as a file, which [`parse_export`] reads only as JSON.
pub fn looks_like_export(head: &[u8]) -> bool {
    let head = head.strip_prefix(BOM).unwrap_or(head);
    let ws = |b: &&u8| matches!(**b, b' ' | b'\t' | b'\n' | b'\r');
    let mut rest = head.iter().skip_while(ws);
    if rest.next() != Some(&b'{') {
        return false;
    }
    rest.skip_while(ws)
        .take(20)
        .copied()
        .eq(b"\"picket_feed_export\"".iter().copied())
}

/// Reads `{lines}`: each line, decoded, goes to `line` whole (at most `max_line` bytes); a line
/// with CR or LF in it is refused. Returns how many lines there were.
pub fn parse_lines<R: Read>(
    r: R,
    max_line: usize,
    line: &mut dyn FnMut(&[u8]) -> Result<(), BodyError>,
) -> Result<u64, BodyError> {
    let mut p = Bytes::new(r);
    let mut seen = false;
    let mut n = 0u64;
    p.object(|p, k| match k {
        "lines" => {
            if seen {
                return Err(BodyError::Syntax("lines appears twice".into()));
            }
            seen = true;
            p.expect(b'[')?;
            p.skip_ws()?;
            if p.peek()? == Some(b']') {
                p.peeked = None;
                return Ok(());
            }
            loop {
                p.expect(b'"')?;
                let mut buf = Vec::new();
                p.string(&mut |b| {
                    if b.contains(&b'\n') || b.contains(&b'\r') {
                        return Err(BodyError::Invalid("a line holds a line break".into()));
                    }
                    if buf.len().saturating_add(b.len()) > max_line {
                        return Err(BodyError::TooLarge);
                    }
                    buf.extend_from_slice(b);
                    Ok(())
                })?;
                line(&buf)?;
                n += 1;
                p.skip_ws()?;
                match p.must()? {
                    b',' => continue,
                    b']' => return Ok(()),
                    _ => return Err(BodyError::Syntax("expected , or ] in lines".into())),
                }
            }
        }
        _ => p.skip_value(0),
    })?;
    if !seen {
        return Err(BodyError::Invalid("the body has no lines".into()));
    }
    Ok(n)
}

/// A small JSON value read whole (an import's `feed` settings): at most `budget` strings,
/// numbers and containers in all, each string at most 4 KiB.
fn small_value<R: Read>(
    p: &mut Bytes<R>,
    depth: usize,
    budget: &mut u32,
) -> Result<serde_json::Value, BodyError> {
    use serde_json::Value;
    if depth > MAX_DEPTH {
        return Err(BodyError::Syntax("the JSON body nests too deeply".into()));
    }
    *budget = budget
        .checked_sub(1)
        .ok_or_else(|| BodyError::Invalid("the feed settings are too large".into()))?;
    p.skip_ws()?;
    match p.must()? {
        b'"' => {
            let mut v = Vec::new();
            p.string(&mut |b| {
                if v.len().saturating_add(b.len()) > 4096 {
                    return Err(BodyError::Invalid("a feed setting is too long".into()));
                }
                v.extend_from_slice(b);
                Ok(())
            })?;
            Ok(Value::String(String::from_utf8(v).map_err(|_| {
                BodyError::Syntax("a string in the JSON body isn't UTF-8".into())
            })?))
        }
        b'{' => {
            let mut m = serde_json::Map::new();
            p.skip_ws()?;
            if p.peek()? == Some(b'}') {
                p.peeked = None;
                return Ok(Value::Object(m));
            }
            loop {
                let k = p.key()?;
                p.expect(b':')?;
                let v = small_value(p, depth + 1, budget)?;
                m.insert(k, v);
                p.skip_ws()?;
                match p.must()? {
                    b',' => continue,
                    b'}' => return Ok(Value::Object(m)),
                    _ => return Err(BodyError::Syntax("expected , or } in the JSON body".into())),
                }
            }
        }
        b'[' => {
            let mut a = Vec::new();
            p.skip_ws()?;
            if p.peek()? == Some(b']') {
                p.peeked = None;
                return Ok(Value::Array(a));
            }
            loop {
                a.push(small_value(p, depth + 1, budget)?);
                p.skip_ws()?;
                match p.must()? {
                    b',' => continue,
                    b']' => return Ok(Value::Array(a)),
                    _ => return Err(BodyError::Syntax("expected , or ] in the JSON body".into())),
                }
            }
        }
        b't' => p.literal(b"rue").map(|_| Value::Bool(true)),
        b'f' => p.literal(b"alse").map(|_| Value::Bool(false)),
        b'n' => p.literal(b"ull").map(|_| Value::Null),
        b @ (b'-' | b'0'..=b'9') => {
            let mut t = vec![b];
            while let Some(c) = p.peek()? {
                if c.is_ascii_digit() || matches!(c, b'.' | b'e' | b'E' | b'+' | b'-') {
                    p.peeked = None;
                    t.push(c);
                    if t.len() > 64 {
                        return Err(BodyError::Syntax("a number is too long".into()));
                    }
                } else {
                    break;
                }
            }
            serde_json::from_slice::<Value>(&t)
                .map_err(|_| BodyError::Syntax("a bad number in the JSON body".into()))
        }
        _ => Err(BodyError::Syntax(
            "an unexpected character in the JSON body".into(),
        )),
    }
}

/// A JSON export as read: its `feed` settings and how many entries it had.
#[derive(Clone, Debug, PartialEq)]
pub struct ExportBody {
    pub feed: serde_json::Value,
    pub entries: u64,
}

/// One entry of a JSON export as import reads it: its `raw` line and `first_seen_at`, and whether
/// the line is read as one between `!#if` and `!#endif`, or gives rules or a signature only. Everything
/// else is derived again from the line.
pub struct ExportEntry<'a> {
    pub raw: &'a str,
    pub first_seen_at: Option<&'a str>,
    pub conditional: bool,
    /// What the line gives in a `suricata` file.
    pub gives: Gives,
}

/// Reads a JSON import body as it streams: a feed export (first key `picket_feed_export`, else
/// `422`; `feed` before `entries`, else `422`) hands its settings to `on_feed` and each entry to
/// `on_entry`. An entry's `raw` is at most `max_line` bytes and holds no line feed. Any other
/// file, a MISP list included, is imported as a file ([`copy_text`]), never as JSON.
pub fn parse_export<R: Read>(
    r: R,
    max_line: usize,
    on_feed: &mut dyn FnMut(&serde_json::Value) -> Result<(), BodyError>,
    on_entry: &mut dyn FnMut(ExportEntry<'_>) -> Result<(), BodyError>,
) -> Result<ExportBody, BodyError> {
    #[derive(PartialEq)]
    enum Kind {
        Unknown,
        Export,
    }
    let mut p = Bytes::new(r);
    let mut kind = Kind::Unknown;
    let mut first = true;
    let mut feed: Option<serde_json::Value> = None;
    let mut entries_seen = false;
    let mut n = 0u64;
    p.object(|p, k| {
        let was_first = std::mem::replace(&mut first, false);
        match (k, &kind) {
            ("picket_feed_export", Kind::Unknown) if was_first => {
                kind = Kind::Export;
                p.skip_ws()?;
                p.skip_value(0)
            }
            ("feed", Kind::Export) => {
                if feed.is_some() {
                    return Err(BodyError::Syntax("feed appears twice".into()));
                }
                let mut budget = 4096u32;
                let v = small_value(p, 0, &mut budget)?;
                if !v.is_object() {
                    return Err(BodyError::Invalid("an export's feed is an object".into()));
                }
                on_feed(&v)?;
                feed = Some(v);
                Ok(())
            }
            ("entries", Kind::Export) => {
                if feed.is_none() {
                    return Err(BodyError::Invalid(
                        "an export's entries come after its feed".into(),
                    ));
                }
                if entries_seen {
                    return Err(BodyError::Syntax("entries appears twice".into()));
                }
                entries_seen = true;
                p.expect(b'[')?;
                p.skip_ws()?;
                if p.peek()? == Some(b']') {
                    p.peeked = None;
                    return Ok(());
                }
                loop {
                    p.expect(b'{')?;
                    let mut raw: Option<Vec<u8>> = None;
                    let mut fs: Option<Vec<u8>> = None;
                    let mut conditional = false;
                    // `Some(true)`: a row of an original signature. `Some(false)`: of an entry.
                    let mut signature_row = None;
                    let mut signature = false;
                    p.skip_ws()?;
                    if p.peek()? == Some(b'}') {
                        p.peeked = None;
                    } else {
                        loop {
                            let key = p.key()?;
                            p.expect(b':')?;
                            match key.as_str() {
                                "raw" => {
                                    p.expect(b'"')?;
                                    let mut v = Vec::new();
                                    p.string(&mut |b| {
                                        // A carriage return inside a line doesn't end it.
                                        if b.contains(&b'\n') {
                                            return Err(BodyError::Invalid(
                                                "an entry's raw line holds a line feed".into(),
                                            ));
                                        }
                                        if v.len().saturating_add(b.len()) > max_line {
                                            return Err(BodyError::LineTooLong(max_line));
                                        }
                                        v.extend_from_slice(b);
                                        Ok(())
                                    })?;
                                    raw = Some(v);
                                }
                                "first_seen_at" => {
                                    p.skip_ws()?;
                                    if p.peek()? == Some(b'"') {
                                        p.peeked = None;
                                        let mut v = Vec::new();
                                        p.string(&mut |b| {
                                            if v.len().saturating_add(b.len()) > 64 {
                                                return Err(BodyError::Invalid(
                                                    "an entry's first_seen_at is too long".into(),
                                                ));
                                            }
                                            v.extend_from_slice(b);
                                            Ok(())
                                        })?;
                                        fs = Some(v);
                                    } else {
                                        p.skip_value(0)?;
                                    }
                                }
                                "rule_type" => {
                                    p.skip_ws()?;
                                    if p.peek()? == Some(b'"') {
                                        p.peeked = None;
                                        let mut v = Vec::new();
                                        p.string(&mut |b| {
                                            // Enough to tell it from the others.
                                            if v.len() < 16 {
                                                v.extend_from_slice(b);
                                            }
                                            Ok(())
                                        })?;
                                        signature_row = Some(v == b"suricata");
                                    } else {
                                        p.skip_value(0)?;
                                    }
                                }
                                "signature" => {
                                    p.skip_ws()?;
                                    signature = p.peek()? == Some(b't');
                                    p.skip_value(0)?;
                                }
                                "conditional" => {
                                    p.skip_ws()?;
                                    conditional = p.peek()? == Some(b't');
                                    p.skip_value(0)?;
                                }
                                _ => p.skip_value(0)?,
                            }
                            p.skip_ws()?;
                            match p.must()? {
                                b',' => continue,
                                b'}' => break,
                                _ => return Err(BodyError::Syntax("expected , or } in an entry".into())),
                            }
                        }
                    }
                    let Some(raw) = raw else {
                        return Err(BodyError::Invalid("an export entry has no raw line".into()));
                    };
                    let raw = String::from_utf8(raw)
                        .map_err(|_| BodyError::Syntax("a string in the JSON body isn't UTF-8".into()))?;
                    let fs = fs
                        .map(|f| {
                            String::from_utf8(f).map_err(|_| {
                                BodyError::Syntax("a string in the JSON body isn't UTF-8".into())
                            })
                        })
                        .transpose()?;
                    if let Some(f) = &fs
                        && !first_seen_ok(f)
                    {
                        // It goes into a `picket-first-seen` directive line (README §2 untrusted
                        // input: a line break would add a rule).
                        return Err(BodyError::Invalid(
                            "an entry's first_seen_at isn't an RFC 3339 date or date-time (or none)".into(),
                        ));
                    }
                    on_entry(ExportEntry {
                        raw: &raw,
                        first_seen_at: fs.as_deref(),
                        conditional,
                        gives: match signature_row {
                            Some(true) => Gives::Signature,
                            Some(false) if !signature => Gives::Rules,
                            _ => Gives::Both,
                        },
                    })?;
                    n += 1;
                    p.skip_ws()?;
                    match p.must()? {
                        b',' => continue,
                        b']' => return Ok(()),
                        _ => return Err(BodyError::Syntax("expected , or ] in entries".into())),
                    }
                }
            }
            (_, Kind::Unknown) if was_first => Err(BodyError::Invalid(NOT_AN_EXPORT.into())),
            _ => p.skip_value(0),
        }
    })?;
    match kind {
        Kind::Export => Ok(ExportBody {
            feed: feed.ok_or_else(|| BodyError::Invalid("the export has no feed".into()))?,
            entries: n,
        }),
        Kind::Unknown => Err(BodyError::Invalid(NOT_AN_EXPORT.into())),
    }
}

/// Why a JSON import body that isn't a feed export is refused.
const NOT_AN_EXPORT: &str = "a JSON import body is a feed export (first key picket_feed_export); \
     send any other file, a MISP list included, as text/plain or application/octet-stream";

/// True when an imported `first_seen_at` is what a `picket-first-seen` directive takes
/// (feeds.md §4): an RFC 3339 date or date-time, or `none`, with nothing around it.
pub fn first_seen_ok(v: &str) -> bool {
    v.eq_ignore_ascii_case("none")
        || (v.trim() == v
            && !v.chars().any(char::is_control)
            && picket_rules::formats::parse_rfc3339(v).is_some())
}

/// A reader that fails with `FileTooLarge` past `max` bytes (the decompressed body cap).
pub struct Capped<R> {
    inner: R,
    left: u64,
}

impl<R> Capped<R> {
    pub fn new(inner: R, max: u64) -> Self {
        Self { inner, left: max }
    }
}

impl<R: Read> Read for Capped<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 {
            // One more byte would pass the cap: probe for it.
            let mut b = [0u8; 1];
            return match self.inner.read(&mut b)? {
                0 => Ok(0),
                _ => Err(io::Error::new(
                    io::ErrorKind::FileTooLarge,
                    "the body is too large",
                )),
            };
        }
        let want = buf.len().min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let n = self.inner.read(&mut buf[..want])?;
        self.left -= n as u64;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(body: &[u8]) -> Result<Vec<u8>, BodyError> {
        let mut out = Vec::new();
        copy_text(body, &mut |b| {
            out.extend_from_slice(b);
            Ok(())
        })?;
        Ok(out)
    }

    /// Reads one byte at a time: every character split across reads.
    struct Trickle<'a>(&'a [u8]);

    impl Read for Trickle<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match (self.0.split_first(), buf.first_mut()) {
                (Some((b, rest)), Some(out)) => {
                    *out = *b;
                    self.0 = rest;
                    Ok(1)
                }
                _ => Ok(0),
            }
        }
    }

    #[test]
    fn file_bodies_are_their_bytes_without_a_bom() {
        let body = "||a.example^\né😀\"x\"\\\r\n{\"json\": true}\n".as_bytes();
        assert_eq!(text(body).unwrap(), body);
        let mut with_bom = BOM.to_vec();
        with_bom.extend_from_slice(body);
        assert_eq!(text(&with_bom).unwrap(), body);
        // Only a leading BOM goes; a lone BOM is an empty file.
        assert_eq!(text(BOM).unwrap(), b"");
        assert_eq!(text(b"").unwrap(), b"");
        assert_eq!(text(b"a\xEF\xBB\xBF").unwrap(), b"a\xEF\xBB\xBF");
        let mut out = Vec::new();
        copy_text(Trickle(&with_bom), &mut |b| {
            out.extend_from_slice(b);
            Ok(())
        })
        .unwrap();
        assert_eq!(out, body);
    }

    #[test]
    fn a_file_body_that_isnt_utf8_names_its_first_bad_line() {
        for (body, line) in [
            (&b"\xff"[..], 1),
            (&b"a\nb\nc\xe9t\xe9\n"[..], 3),
            (&b"\xEF\xBB\xBFa\n\xc3"[..], 2),
            // A surrogate encoded as UTF-8 isn't UTF-8.
            (&b"a\n\n\xed\xa0\x80"[..], 3),
        ] {
            let e = text(body).unwrap_err();
            assert!(
                matches!(&e, BodyError::Invalid(m) if m.starts_with(&format!("line {line} isn't UTF-8"))),
                "{body:?}: {e}"
            );
            let e = copy_text(Trickle(body), &mut |_| Ok(())).unwrap_err();
            assert!(
                matches!(&e, BodyError::Invalid(m) if m.starts_with(&format!("line {line} "))),
                "{e}"
            );
        }
        // Past the cap of the reader beneath: 413, not a UTF-8 complaint.
        assert!(matches!(
            copy_text(Capped::new(&b"12345"[..], 4), &mut |_| Ok(())),
            Err(BodyError::TooLarge)
        ));
    }

    #[test]
    fn exports_sent_as_files_are_told_apart() {
        for yes in [
            &br#"{"picket_feed_export": 1}"#[..],
            b"\xEF\xBB\xBF \n{\r\n\t\"picket_feed_export\":1",
        ] {
            assert!(looks_like_export(yes), "{yes:?}");
        }
        for no in [
            &br#"{"type": "hostname", "list": []}"#[..],
            br#"{"picket_feed": {}, "picket_feed_export": 1}"#,
            br#"["picket_feed_export"]"#,
            b"! picket_feed_export",
            b"{",
            b"",
        ] {
            assert!(!looks_like_export(no), "{no:?}");
        }
    }

    #[test]
    fn line_bodies() {
        let mut got = Vec::new();
        let n = parse_lines(
            br#"{"lines": ["||a.example^", "@@||b.example^", "! picket-first-seen: 2024-01-01"]}"#.as_slice(),
            1024,
            &mut |l| {
                got.push(String::from_utf8(l.to_vec()).unwrap());
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(n, 3);
        assert_eq!(got[1], "@@||b.example^");
        assert!(matches!(
            parse_lines(br#"{"lines": ["a\nb"]}"#.as_slice(), 1024, &mut |_| Ok(())),
            Err(BodyError::Invalid(_))
        ));
        assert!(matches!(
            parse_lines(br#"{"lines": ["a\rb"]}"#.as_slice(), 1024, &mut |_| Ok(())),
            Err(BodyError::Invalid(_))
        ));
        assert!(matches!(
            parse_lines(br#"{"lines": ["aaaa"]}"#.as_slice(), 2, &mut |_| Ok(())),
            Err(BodyError::TooLarge)
        ));
        assert!(parse_lines(br#"{"lines": []}"#.as_slice(), 2, &mut |_| Ok(())).unwrap() == 0);
        assert!(parse_lines(br#"{}"#.as_slice(), 2, &mut |_| Ok(())).is_err());
    }

    #[test]
    fn import_bodies() {
        let mut feed = None;
        let mut entries: Vec<(String, Option<String>)> = Vec::new();
        let body = br#"{"picket_feed_export": 1, "exported_at": "x", "feed": {"id": "f", "format": "adblock", "safety_check_against": ["a"]},
            "entries": [{"raw": "||a.example^", "rule_type": "dns", "first_seen_at": "2021-06-01T00:00:00Z"}, {"raw": "||b.example^", "first_seen_at": null}]}"#;
        let k = parse_export(
            &body[..],
            4096,
            &mut |f| {
                feed = Some(f.clone());
                Ok(())
            },
            &mut |e| {
                entries.push((e.raw.to_string(), e.first_seen_at.map(str::to_string)));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(k.entries, 2);
        assert_eq!(feed.unwrap()["format"], "adblock");
        assert_eq!(
            entries[0],
            ("||a.example^".into(), Some("2021-06-01T00:00:00Z".into()))
        );
        assert_eq!(entries[1].1, None);
        // entries before feed, another first key (the old {"file": …} wrapper, a MISP list), a
        // line feed in raw: refused.
        for bad in [
            &br#"{"file": "a\nb\n"}"#[..],
            &br#"{"type": "hostname", "list": ["a.example"]}"#[..],
            &b"{}"[..],
            &br#"{"picket_feed_export": 1, "entries": [], "feed": {}}"#[..],
            &br#"{"x": 1, "picket_feed_export": 1}"#[..],
            &br#"{"picket_feed_export": 1, "feed": {}, "entries": [{"raw": "a\nb"}]}"#[..],
            &br#"{"picket_feed_export": 1, "feed": {}, "entries": [{"first_seen_at": "x"}]}"#[..],
            // A first_seen_at that isn't a date: it would add a line to the file it makes.
            &br#"{"picket_feed_export": 1, "feed": {}, "entries": [{"raw": "||a.example^", "first_seen_at": "2021-01-01\n||x.example^"}]}"#[..],
            &br#"{"picket_feed_export": 1, "feed": {}, "entries": [{"raw": "||a.example^", "first_seen_at": "2021-01-01\r"}]}"#[..],
            &br#"{"picket_feed_export": 1, "feed": {}, "entries": [{"raw": "||a.example^", "first_seen_at": "yesterday"}]}"#[..],
            &br#"{"picket_feed_export": 1, "feed": {}, "entries": [{"raw": "||a.example^", "first_seen_at": " 2021-01-01"}]}"#[..],
        ] {
            let mut ok = |_: &serde_json::Value| Ok(());
            let mut ent = |_: ExportEntry<'_>| Ok(());
            assert!(
                matches!(
                    parse_export(bad, 4096, &mut ok, &mut ent),
                    Err(BodyError::Invalid(_))
                ),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    /// The line's own limit isn't the download limit, so its error doesn't ask for a higher one.
    #[test]
    fn an_exports_long_line_is_not_a_large_body() {
        let body = &br#"{"picket_feed_export": 1, "feed": {}, "entries": [{"raw": "abcde"}]}"#[..];
        let e = parse_export(body, 4, &mut |_| Ok(()), &mut |_| Ok(())).unwrap_err();
        assert_eq!(e.to_string(), "an entry's raw line is longer than 4 bytes");
    }

    /// feeds.md §4: a directive's value is an RFC 3339 date or date-time, or `none`.
    #[test]
    fn first_seen_values() {
        for ok in [
            "2021-06-01",
            "2023-02-14T09:30:00Z",
            "2023-02-14T09:30:00+02:00",
            "none",
            "NONE",
        ] {
            assert!(first_seen_ok(ok), "{ok}");
        }
        for bad in [
            "",
            "x",
            "2021-01-01\n||x.example^",
            "2021-01-01 ",
            "2021-13-01",
            "2021-01-01\u{2028}",
        ] {
            assert!(!first_seen_ok(bad), "{bad:?}");
        }
    }

    #[test]
    fn json_strings_reject_invalid_utf8_and_preserve_chunk_boundaries() {
        // Regression from feed_export fuzzing: invalid UTF-8 bytes inside `raw` previously passed
        // the byte cap and then expanded 3x through `String::from_utf8_lossy` past `max_line`.
        let mut bad_raw = br#"{"picket_feed_export":1,"feed":{},"entries":[{"raw":""#.to_vec();
        bad_raw.extend(std::iter::repeat_n(0xff, 171));
        bad_raw.extend_from_slice(br#""}]}"#);
        let mut ok_feed = |_: &serde_json::Value| Ok(());
        let mut never_called = |_: ExportEntry<'_>| panic!("non-UTF-8 raw must not reach sink");
        assert!(matches!(
            parse_export(&bad_raw[..], 512, &mut ok_feed, &mut never_called),
            Err(BodyError::Syntax(_))
        ));

        // Invalid UTF-8 in keys, feed settings, skipped strings, incomplete sequence before escape,
        // and `{lines}` are all refused as syntax errors rather than replaced with U+FFFD.
        for bad in [
            &b"{\"picket_feed_export\":1,\"feed\":{\"id\":\"a\xffb\"},\"entries\":[]}"[..],
            &b"{\"picket_feed_export\":1,\"feed\":{},\"ex\xfftra\":\"ok\",\"entries\":[]}"[..],
            &b"{\"picket_feed_export\":1,\"feed\":{},\"extra\":\"\xff\",\"entries\":[]}"[..],
            &b"{\"picket_feed_export\":1,\"feed\":{},\"entries\":[{\"raw\":\"\xc3\\n\"}]}"[..],
            &b"{\"picket_feed_export\":1,\"feed\":{},\"entries\":[{\"raw\":\"ok\",\"first_seen_at\":\"2025-01-01\xff\"}]}"[..],
        ] {
            let mut ok_feed = |_: &serde_json::Value| Ok(());
            let mut ok_entry = |_: ExportEntry<'_>| Ok(());
            assert!(
                matches!(
                    parse_export(bad, 512, &mut ok_feed, &mut ok_entry),
                    Err(BodyError::Syntax(_))
                ),
                "{bad:?}"
            );
        }

        assert!(matches!(
            parse_lines(&b"{\"lines\":[\"\xff\"]}"[..], 512, &mut |_| Ok(())),
            Err(BodyError::Syntax(_))
        ));
        assert!(matches!(
            parse_lines(&b"{\"lines\":[\"\xc3\\u0041\"]}"[..], 512, &mut |_| Ok(())),
            Err(BodyError::Syntax(_))
        ));

        // Valid multi-byte UTF-8 straddling the internal FLUSH boundary streams intact.
        let mut across_flush = String::from("{\"lines\":[\"");
        across_flush.push_str(&"a".repeat(FLUSH - 2));
        across_flush.push('😀');
        across_flush.push_str("tail\"]}");
        let mut lines = Vec::new();
        let n = parse_lines(across_flush.as_bytes(), FLUSH + 64, &mut |l| {
            lines.push(std::str::from_utf8(l).unwrap().to_string());
            Ok(())
        })
        .unwrap();
        assert_eq!(n, 1);
        assert_eq!(lines[0].len(), FLUSH - 2 + 4 + 4);
        assert!(lines[0].ends_with("😀tail"));

        // Invalid UTF-8 straddling past FLUSH is still caught.
        let mut bad_across_flush = b"{\"lines\":[\"".to_vec();
        bad_across_flush.extend(std::iter::repeat_n(b'a', FLUSH - 1));
        bad_across_flush.extend_from_slice(b"\xc3\x28\"]}");
        assert!(matches!(
            parse_lines(&bad_across_flush[..], FLUSH + 64, &mut |_| Ok(())),
            Err(BodyError::Syntax(_))
        ));
    }

    #[test]
    fn capped_reader() {
        let mut out = Vec::new();
        assert!(Capped::new(&b"12345"[..], 5).read_to_end(&mut out).is_ok());
        let mut out = Vec::new();
        let e = Capped::new(&b"123456"[..], 5).read_to_end(&mut out).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::FileTooLarge);
    }
}
