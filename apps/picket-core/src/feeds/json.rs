//! A pull parser for JSON that is too large to hold in memory: the feed write bodies
//! ([`super::body`]) and MISP warninglists ([`super::misp`]).
//!
//! The input is untrusted. It is read byte by byte, strings are UTF-8 with escapes per RFC 8259
//! (surrogate pairs included), the only literals are `true`, `false` and `null`, and nesting and
//! what is kept in memory are bounded by the caller's [`Limits`].

use std::io::{self, Read};

use serde_json::Value;

/// Decoded bytes buffered before a string's sink is called.
pub(super) const FLUSH: usize = 16 * 1024;

/// What a [`Reader`] accepts. Lengths are of the decoded text, in bytes.
#[derive(Clone, Copy)]
pub(super) struct Limits {
    /// The deepest nesting.
    pub depth: usize,
    /// The longest member name read.
    pub key: usize,
    /// The longest string in a value read whole ([`Reader::value`]).
    pub value_string: usize,
    /// The longest name or string skipped.
    pub skipped_string: usize,
    /// The longest number skipped.
    pub skipped_number: usize,
}

/// The longest number in a value read whole.
const MAX_NUMBER: usize = 64;

/// Why the JSON can't be read.
#[derive(Debug, thiserror::Error)]
pub(super) enum JsonError {
    #[error("{0}")]
    Syntax(String),
    /// A value read whole is over its budget of items, or a string in it is too long.
    #[error("{0}")]
    ValueTooLarge(&'static str),
    #[error(transparent)]
    Io(#[from] io::Error),
}

impl JsonError {
    fn syntax(msg: &str) -> Self {
        Self::Syntax(msg.to_string())
    }
}

/// `InvalidData`, or the I/O error as it was.
impl From<JsonError> for io::Error {
    fn from(e: JsonError) -> Self {
        match e {
            JsonError::Io(e) => e,
            e => io::Error::new(io::ErrorKind::InvalidData, e.to_string()),
        }
    }
}

fn check_utf8(buf: &[u8]) -> Result<(), JsonError> {
    match std::str::from_utf8(buf) {
        Ok(_) => Ok(()),
        Err(_) => Err(JsonError::syntax("a string in the JSON isn't UTF-8")),
    }
}

/// The parser, with one byte of lookahead. A method that takes a callback fails with the
/// callback's error type.
pub(super) struct Reader<R: Read> {
    r: io::BufReader<R>,
    peeked: Option<u8>,
    limits: Limits,
}

impl<R: Read> Reader<R> {
    pub fn new(r: R, limits: Limits) -> Self {
        Self {
            r: io::BufReader::with_capacity(64 * 1024, r),
            peeked: None,
            limits,
        }
    }

    fn next(&mut self) -> Result<Option<u8>, JsonError> {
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

    fn peek(&mut self) -> Result<Option<u8>, JsonError> {
        if self.peeked.is_none() {
            self.peeked = self.next()?;
        }
        Ok(self.peeked)
    }

    fn must(&mut self) -> Result<u8, JsonError> {
        self.next()?
            .ok_or_else(|| JsonError::syntax("the JSON ends too soon"))
    }

    fn skip_ws(&mut self) -> Result<(), JsonError> {
        while matches!(self.peek()?, Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.peeked = None;
        }
        Ok(())
    }

    /// True when the next value starts with `b`; nothing is read of it.
    pub fn at(&mut self, b: u8) -> Result<bool, JsonError> {
        self.skip_ws()?;
        Ok(self.peek()? == Some(b))
    }

    /// Reads `b` if it comes next.
    fn take(&mut self, b: u8) -> Result<bool, JsonError> {
        let at = self.at(b)?;
        if at {
            self.peeked = None;
        }
        Ok(at)
    }

    fn expect(&mut self, want: u8) -> Result<(), JsonError> {
        self.skip_ws()?;
        match self.must()? {
            b if b == want => Ok(()),
            b => Err(JsonError::Syntax(format!(
                "expected {:?} in the JSON, found {:?}",
                want as char,
                char::from(b).escape_default().to_string()
            ))),
        }
    }

    fn hex4(&mut self) -> Result<u32, JsonError> {
        let mut v = 0u32;
        for _ in 0..4 {
            let d = (self.must()? as char)
                .to_digit(16)
                .ok_or_else(|| JsonError::syntax("a bad \\u escape in the JSON"))?;
            v = v * 16 + d;
        }
        Ok(v)
    }

    /// The character of an escape, after its backslash.
    fn escape(&mut self) -> Result<char, JsonError> {
        Ok(match self.must()? {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                let lone = || JsonError::syntax("a lone surrogate in the JSON");
                let hi = self.hex4()?;
                let c = if (0xD800..0xDC00).contains(&hi) {
                    if self.must()? != b'\\' || self.must()? != b'u' {
                        return Err(lone());
                    }
                    let lo = self.hex4()?;
                    if !(0xDC00..0xE000).contains(&lo) {
                        return Err(lone());
                    }
                    0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                } else {
                    hi
                };
                char::from_u32(c).ok_or_else(lone)?
            }
            _ => return Err(JsonError::syntax("a bad escape in the JSON")),
        })
    }

    /// Reads a string, giving its decoded text to `out` in chunks of whole characters.
    pub fn string<E: From<JsonError>>(
        &mut self,
        out: &mut dyn FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        self.expect(b'"')?;
        let mut buf: Vec<u8> = Vec::with_capacity(256);
        // How much of `buf` is known to be UTF-8.
        let mut checked = 0usize;
        loop {
            match self.must()? {
                b'"' => {
                    check_utf8(&buf[checked..])?;
                    break;
                }
                b'\\' => {
                    check_utf8(&buf[checked..])?;
                    let c = self.escape()?;
                    buf.extend_from_slice(c.encode_utf8(&mut [0u8; 4]).as_bytes());
                    checked = buf.len();
                }
                0x00..=0x1f => {
                    return Err(JsonError::syntax("a control character inside a JSON string").into());
                }
                b => {
                    if b < 0x80 && checked == buf.len() {
                        checked += 1;
                    }
                    buf.push(b);
                }
            }
            if buf.len() >= FLUSH {
                let valid = match std::str::from_utf8(&buf[checked..]) {
                    Ok(_) => buf.len(),
                    // A character the next bytes may complete.
                    Err(e) if e.error_len().is_none() => checked + e.valid_up_to(),
                    Err(_) => return Err(JsonError::syntax("a string in the JSON isn't UTF-8").into()),
                };
                if valid > 0 {
                    out(&buf[..valid])?;
                }
                buf.drain(..valid);
                checked = 0;
            }
        }
        if !buf.is_empty() {
            out(&buf)?;
        }
        Ok(())
    }

    /// Reads a string whole; `too_long` when its text is over `max` bytes.
    pub fn text<E: From<JsonError>>(&mut self, max: usize, too_long: impl Fn() -> E) -> Result<String, E> {
        let mut v = Vec::new();
        self.string(&mut |b| {
            if v.len().saturating_add(b.len()) > max {
                return Err(too_long());
            }
            v.extend_from_slice(b);
            Ok(())
        })?;
        String::from_utf8(v).map_err(|_| JsonError::syntax("a string in the JSON isn't UTF-8").into())
    }

    /// Reads a member name and its colon.
    fn key(&mut self) -> Result<String, JsonError> {
        let k = self.text(self.limits.key, || JsonError::syntax("a member name is too long"))?;
        self.expect(b':')?;
        Ok(k)
    }

    fn skip_string(&mut self) -> Result<(), JsonError> {
        let (max, mut n) = (self.limits.skipped_string, 0usize);
        self.string(&mut |b| {
            n = n.saturating_add(b.len());
            if n > max {
                return Err(JsonError::syntax("a string in the JSON is too long"));
            }
            Ok(())
        })
    }

    /// Reads a number's characters, at most `max`, giving each to `f`.
    fn number(&mut self, max: usize, mut f: impl FnMut(u8)) -> Result<(), JsonError> {
        let mut n = 0usize;
        while let Some(b @ (b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-')) = self.peek()? {
            self.peeked = None;
            n += 1;
            if n > max {
                return Err(JsonError::syntax("a number is too long"));
            }
            f(b);
        }
        Ok(())
    }

    fn literal(&mut self, word: &[u8]) -> Result<(), JsonError> {
        for want in word {
            if self.must()? != *want {
                return Err(JsonError::syntax("a bad literal in the JSON"));
            }
        }
        Ok(())
    }

    /// Walks an array: `item` reads or skips each element.
    pub fn array<E: From<JsonError>>(
        &mut self,
        mut item: impl FnMut(&mut Self) -> Result<(), E>,
    ) -> Result<(), E> {
        self.expect(b'[')?;
        if self.take(b']')? {
            return Ok(());
        }
        loop {
            item(self)?;
            self.skip_ws()?;
            match self.must()? {
                b',' => continue,
                b']' => return Ok(()),
                _ => return Err(JsonError::syntax("expected , or ] in the JSON").into()),
            }
        }
    }

    /// Walks an object: `member` reads or skips the value of each name.
    pub fn members<E: From<JsonError>>(
        &mut self,
        mut member: impl FnMut(&mut Self, String) -> Result<(), E>,
    ) -> Result<(), E> {
        self.expect(b'{')?;
        if self.take(b'}')? {
            return Ok(());
        }
        loop {
            let k = self.key()?;
            member(self, k)?;
            self.skip_ws()?;
            match self.must()? {
                b',' => continue,
                b'}' => return Ok(()),
                _ => return Err(JsonError::syntax("expected , or } in the JSON").into()),
            }
        }
    }

    /// Walks the object that is the whole document.
    pub fn document<E: From<JsonError>>(
        &mut self,
        member: impl FnMut(&mut Self, String) -> Result<(), E>,
    ) -> Result<(), E> {
        self.members(member)?;
        self.skip_ws()?;
        match self.next()? {
            None => Ok(()),
            Some(_) => Err(JsonError::syntax("data after the JSON object").into()),
        }
    }

    fn check_depth(&self, depth: usize) -> Result<(), JsonError> {
        if depth > self.limits.depth {
            return Err(JsonError::syntax("the JSON nests too deeply"));
        }
        Ok(())
    }

    /// Skips a value nested `depth` deep.
    pub fn skip(&mut self, depth: usize) -> Result<(), JsonError> {
        self.check_depth(depth)?;
        self.skip_ws()?;
        match self.peek()? {
            Some(b'"') => self.skip_string(),
            Some(b'{') => {
                self.peeked = None;
                if self.take(b'}')? {
                    return Ok(());
                }
                loop {
                    self.skip_string()?;
                    self.expect(b':')?;
                    self.skip(depth + 1)?;
                    self.skip_ws()?;
                    match self.must()? {
                        b',' => continue,
                        b'}' => return Ok(()),
                        _ => return Err(JsonError::syntax("expected , or } in the JSON")),
                    }
                }
            }
            Some(b'[') => self.array(|r| r.skip(depth + 1)),
            Some(b't') => self.literal(b"true"),
            Some(b'f') => self.literal(b"false"),
            Some(b'n') => self.literal(b"null"),
            Some(b'-' | b'0'..=b'9') => self.number(self.limits.skipped_number, |_| ()),
            Some(_) => Err(JsonError::syntax("an unexpected character in the JSON")),
            None => Err(JsonError::syntax("the JSON ends too soon")),
        }
    }

    /// Reads a small value nested `depth` deep whole: at most `budget` items in all.
    pub fn value(&mut self, depth: usize, budget: &mut u32) -> Result<Value, JsonError> {
        self.check_depth(depth)?;
        *budget = budget
            .checked_sub(1)
            .ok_or(JsonError::ValueTooLarge("the feed settings are too large"))?;
        self.skip_ws()?;
        match self.peek()? {
            Some(b'"') => {
                let too_long = || JsonError::ValueTooLarge("a feed setting is too long");
                Ok(Value::String(self.text(self.limits.value_string, too_long)?))
            }
            Some(b'{') => {
                let mut m = serde_json::Map::new();
                self.members(|r, k| {
                    m.insert(k, r.value(depth + 1, budget)?);
                    Ok::<_, JsonError>(())
                })?;
                Ok(Value::Object(m))
            }
            Some(b'[') => {
                let mut a = Vec::new();
                self.array(|r| {
                    a.push(r.value(depth + 1, budget)?);
                    Ok::<_, JsonError>(())
                })?;
                Ok(Value::Array(a))
            }
            Some(b'-' | b'0'..=b'9') => {
                let mut t = Vec::new();
                self.number(MAX_NUMBER, |b| t.push(b))?;
                serde_json::from_slice(&t).map_err(|_| JsonError::syntax("a bad number in the JSON"))
            }
            Some(b't') => self.literal(b"true").map(|()| Value::Bool(true)),
            Some(b'f') => self.literal(b"false").map(|()| Value::Bool(false)),
            Some(b'n') => self.literal(b"null").map(|()| Value::Null),
            Some(_) => Err(JsonError::syntax("an unexpected character in the JSON")),
            None => Err(JsonError::syntax("the JSON ends too soon")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits {
        depth: 3,
        key: 8,
        value_string: 8,
        skipped_string: 8,
        skipped_number: 8,
    };

    fn skip(doc: &[u8]) -> Result<(), JsonError> {
        Reader::new(doc, LIMITS).document(|r, _| r.skip(1))
    }

    fn value(doc: &[u8]) -> Result<Value, JsonError> {
        let mut out = Value::Null;
        Reader::new(doc, LIMITS).document(|r, _| {
            out = r.value(1, &mut 16)?;
            Ok::<_, JsonError>(())
        })?;
        Ok(out)
    }

    #[test]
    fn reads_and_skips_what_serde_reads() {
        for doc in [
            r#"{}"#,
            " {\r\n\t} ",
            r#"{"a": "x"}"#,
            r#"{"a" : [ ] , "b" : { } }"#,
            r#"{"a": [1, -2.5e+3, true, false, null, "\u00e9"]}"#,
            r#"{"a": {"b": ["é", "\ud83d\ude00", "\"\\\/\b\f\n\r\t"]}}"#,
        ] {
            skip(doc.as_bytes()).unwrap_or_else(|e| panic!("{doc}: {e}"));
            let want: Value = serde_json::from_str(doc).unwrap();
            let last = want.as_object().unwrap().values().next_back();
            assert_eq!(
                value(doc.as_bytes()).unwrap(),
                last.cloned().unwrap_or(Value::Null),
                "{doc}"
            );
        }
    }

    #[test]
    fn refuses_malformed_and_truncated_json() {
        for doc in [
            &b""[..],
            b"[]",
            b"{",
            b"{\"a\"}",
            b"{\"a\":}",
            b"{\"a\":1,}",
            b"{\"a\":[1,]}",
            b"{\"a\":[1 2]}",
            b"{\"a\":{\"b\" 1}}",
            b"{\"a\":1} x",
            b"{a:1}",
            // Only the three literals.
            b"{\"a\":True}",
            b"{\"a\":nul}",
            b"{\"a\":truex}",
            b"{\"a\":NaN}",
            b"{\"a\":yes}",
            // Strings.
            b"{\"a\":\"\\x\"}",
            b"{\"a\":\"\\u12g4\"}",
            b"{\"a\":\"\\ud800\"}",
            b"{\"a\":\"\\udc00\"}",
            b"{\"a\":\"\\ud800\\u0041\"}",
            b"{\"a\":\"\n\"}",
            b"{\"a\":\"\xff\"}",
            b"{\"a\":\"\xc3\\n\"}",
        ] {
            let text = String::from_utf8_lossy(doc);
            assert!(matches!(skip(doc), Err(JsonError::Syntax(_))), "{text}");
            assert!(matches!(value(doc), Err(JsonError::Syntax(_))), "{text}");
        }
        let doc = r#"{"a": {"b": [true, "\u00e9", -1.5]}}"#.as_bytes();
        skip(doc).unwrap();
        for n in 0..doc.len() {
            assert!(skip(&doc[..n]).is_err(), "cut at {n}");
            assert!(value(&doc[..n]).is_err(), "cut at {n}");
        }
    }

    #[test]
    fn keeps_the_callers_limits() {
        let ok = |doc: &str| (skip(doc.as_bytes()).is_ok(), value(doc.as_bytes()).is_ok());
        assert_eq!(ok(r#"{"a": [[1]]}"#), (true, true));
        assert_eq!(ok(r#"{"a": [[[1]]]}"#), (false, false));
        assert_eq!(ok(r#"{"a": {"b": {"c": {}}}}"#), (true, true));
        assert_eq!(ok(r#"{"a": {"b": {"c": {"d": 1}}}}"#), (false, false));
        assert_eq!(ok(r#"{"12345678": "12345678"}"#), (true, true));
        assert_eq!(ok(r#"{"123456789": 1}"#), (false, false));
        assert_eq!(ok(r#"{"a": "123456789"}"#), (false, false));
        assert_eq!(ok(r#"{"a": {"123456789": 1}}"#), (false, false));
        assert_eq!(ok(r#"{"a": 12345678}"#), (true, true));
        assert_eq!(ok(r#"{"a": 123456789}"#), (false, true));
        assert_eq!(
            ok(&format!(r#"{{"a": {}}}"#, "1".repeat(MAX_NUMBER + 1))),
            (false, false)
        );
        let items = format!(r#"{{"a": [{}]}}"#, ["1"; 16].join(","));
        assert_eq!(ok(&items), (true, false), "16 items and their array");
        // Far deeper than the limit: refused, not a stack overflow.
        let deep = format!(r#"{{"a": {}"#, "[".repeat(1 << 20));
        assert_eq!(ok(&deep), (false, false));
    }

    #[test]
    fn continues_after_an_interrupted_read_and_keeps_io_errors() {
        struct Failing<'a>(&'a [u8], Vec<io::ErrorKind>);
        impl Read for Failing<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                match self.1.pop() {
                    Some(kind) => Err(kind.into()),
                    None => self.0.read(buf),
                }
            }
        }
        let read = |kind| Reader::new(Failing(br#"{"a": 1}"#, vec![kind]), LIMITS).document(|r, _| r.skip(1));
        read(io::ErrorKind::Interrupted).unwrap();
        let e = io::Error::from(read(io::ErrorKind::FileTooLarge).unwrap_err());
        assert_eq!(e.kind(), io::ErrorKind::FileTooLarge);
        let e = io::Error::from(skip(b"{").unwrap_err());
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
    }
}
