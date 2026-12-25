//! Names: the query name in a fixed stack buffer with its wire label boundaries, owned names for
//! extracted facts, and log text (via `picket_api::names`).
//!
//! Every name here is held in lowercase uncompressed wire form (length-prefixed labels ending with
//! the root byte). Names come only from hickory's decoder, from labels, or from presentation text,
//! and are validated when built, so the accessors walk trusted bytes. Matching is on raw labels:
//! a `.` byte inside a label is part of that label, never a boundary (rules.md §3).

use std::fmt;

use hickory_proto::rr::Name;
use smallvec::SmallVec;
use thiserror::Error;

/// The longest name in wire form (RFC 1035 §3.1).
pub const MAX_WIRE: usize = 255;
/// The longest label (RFC 1035 §3.1).
pub const MAX_LABEL: usize = 63;
/// The most labels a name can have: 127 one-byte labels plus the root fill 255 bytes.
pub const MAX_LABELS: usize = 127;

/// Why a name couldn't be built.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum NameError {
    #[error("empty label")]
    EmptyLabel,
    #[error("label over 63 bytes")]
    LabelTooLong,
    #[error("name over 255 bytes")]
    NameTooLong,
    #[error("malformed escape")]
    BadEscape,
}

/// Builds a lowercase wire name into a fixed buffer.
struct Builder {
    buf: [u8; MAX_WIRE],
    len: usize,
    starts: [u8; MAX_LABELS + 1],
    n: usize,
}

impl Builder {
    fn new() -> Self {
        Self {
            buf: [0; MAX_WIRE],
            len: 0,
            starts: [0; MAX_LABELS + 1],
            n: 0,
        }
    }

    fn push_label(&mut self, label: &[u8]) -> Result<(), NameError> {
        if label.is_empty() {
            return Err(NameError::EmptyLabel);
        }
        let ll = u8::try_from(label.len())
            .ok()
            .filter(|&l| usize::from(l) <= MAX_LABEL)
            .ok_or(NameError::LabelTooLong)?;
        // Room for the length byte, the label and the final root byte.
        let end = self
            .len
            .checked_add(1)
            .and_then(|v| v.checked_add(label.len()))
            .filter(|&e| e < MAX_WIRE)
            .ok_or(NameError::NameTooLong)?;
        let start = u8::try_from(self.len).map_err(|_| NameError::NameTooLong)?;
        *self.starts.get_mut(self.n).ok_or(NameError::NameTooLong)? = start;
        *self.buf.get_mut(self.len).ok_or(NameError::NameTooLong)? = ll;
        let dst = self
            .buf
            .get_mut(self.len.saturating_add(1)..end)
            .ok_or(NameError::NameTooLong)?;
        for (d, s) in dst.iter_mut().zip(label) {
            *d = s.to_ascii_lowercase();
        }
        self.len = end;
        self.n = self.n.saturating_add(1);
        Ok(())
    }

    fn finish(mut self) -> Result<QName, NameError> {
        *self.buf.get_mut(self.len).ok_or(NameError::NameTooLong)? = 0;
        let len = self.len.checked_add(1).ok_or(NameError::NameTooLong)?;
        Ok(QName {
            buf: self.buf,
            len: u8::try_from(len).map_err(|_| NameError::NameTooLong)?,
            starts: self.starts,
            n: u8::try_from(self.n).map_err(|_| NameError::NameTooLong)?,
        })
    }
}

/// Splits presentation text into labels, decoding `\DDD` and `\X` escapes (RFC 1035 §5.1; the
/// log text of api.md §5 and AdGuard's text form both read back). A trailing dot is optional;
/// `""` and `"."` are the root.
fn parse_text(text: &str, mut each: impl FnMut(&[u8]) -> Result<(), NameError>) -> Result<(), NameError> {
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes == b"." {
        return Ok(());
    }
    let mut label: SmallVec<[u8; 64]> = SmallVec::new();
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        i = i.saturating_add(1);
        match b {
            b'.' => {
                each(&label)?;
                label.clear();
                if i == bytes.len() {
                    return Ok(()); // trailing dot
                }
            }
            b'\\' => {
                let next = *bytes.get(i).ok_or(NameError::BadEscape)?;
                if next.is_ascii_digit() {
                    let d = bytes.get(i..i.saturating_add(3)).ok_or(NameError::BadEscape)?;
                    let mut v: u16 = 0;
                    for &c in d {
                        if !c.is_ascii_digit() {
                            return Err(NameError::BadEscape);
                        }
                        v = v
                            .saturating_mul(10)
                            .saturating_add(u16::from(c.saturating_sub(b'0')));
                    }
                    label.push(u8::try_from(v).map_err(|_| NameError::BadEscape)?);
                    i = i.saturating_add(3);
                } else {
                    label.push(next);
                    i = i.saturating_add(1);
                }
            }
            _ => label.push(b),
        }
        if label.len() > MAX_LABEL {
            return Err(NameError::LabelTooLong);
        }
    }
    each(&label)
}

/// A query name: ASCII-lowercased wire form in a fixed stack buffer, so building one doesn't
/// allocate. The offset of every label is kept too: a bundle lookup reads all labels, and walking
/// the wire form for them made it 4 to 6% slower on some processors.
#[derive(Clone)]
pub struct QName {
    buf: [u8; MAX_WIRE],
    len: u8,
    starts: [u8; MAX_LABELS + 1],
    n: u8,
}

impl QName {
    /// The root name.
    pub fn root() -> Self {
        Self {
            buf: [0u8; MAX_WIRE],
            len: 1,
            starts: [0; MAX_LABELS + 1],
            n: 0,
        }
    }

    /// Builds a name from labels (without length bytes), lowercasing them.
    pub fn from_labels<'l, I>(labels: I) -> Result<Self, NameError>
    where
        I: IntoIterator<Item = &'l [u8]>,
    {
        let mut b = Builder::new();
        for l in labels {
            b.push_label(l)?;
        }
        b.finish()
    }

    /// Builds a name from presentation or log text (`\DDD` and `\X` escapes decoded).
    pub fn from_text(text: &str) -> Result<Self, NameError> {
        let mut b = Builder::new();
        parse_text(text, |l| b.push_label(l))?;
        b.finish()
    }

    /// Builds a name from a name hickory decoded, lowercasing it.
    pub fn from_hickory(name: &Name) -> Result<Self, NameError> {
        Self::from_labels(name.iter())
    }

    /// The borrowed form, which carries the label and text helpers.
    pub fn as_name(&self) -> NameRef<'_> {
        NameRef(self.buf.get(..usize::from(self.len)).unwrap_or(&[0]))
    }

    /// The lowercase wire form.
    pub fn wire(&self) -> &[u8] {
        self.as_name().0
    }

    pub fn num_labels(&self) -> usize {
        usize::from(self.n)
    }

    /// Label `i`, counting from the left (0 is the leftmost label).
    pub fn label(&self, i: usize) -> Option<&[u8]> {
        if i >= self.num_labels() {
            return None;
        }
        let start = usize::from(*self.starts.get(i)?);
        let len = usize::from(*self.buf.get(start)?);
        let from = start.checked_add(1)?;
        self.buf.get(from..from.checked_add(len)?)
    }

    /// The labels, left to right, with their number known.
    pub fn labels(&self) -> QLabels<'_> {
        QLabels {
            name: self,
            front: 0,
            back: self.num_labels(),
        }
    }

    pub fn log_text(&self) -> String {
        self.as_name().log_text()
    }

    pub fn to_wire_name(&self) -> WireName {
        self.as_name().to_wire_name()
    }
}

impl PartialEq for QName {
    fn eq(&self, other: &Self) -> bool {
        self.wire() == other.wire()
    }
}

impl Eq for QName {}

impl fmt::Debug for QName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.as_name(), f)
    }
}

impl<'a> From<&'a QName> for NameRef<'a> {
    fn from(q: &'a QName) -> Self {
        q.as_name()
    }
}

/// The labels of a [`QName`].
pub struct QLabels<'a> {
    name: &'a QName,
    front: usize,
    back: usize,
}

impl<'a> Iterator for QLabels<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        if self.front >= self.back {
            return None;
        }
        let l = self.name.label(self.front);
        self.front = self.front.saturating_add(1);
        l
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = self.back.saturating_sub(self.front);
        (n, Some(n))
    }
}

impl ExactSizeIterator for QLabels<'_> {}

/// A borrowed name in lowercase uncompressed wire form, validated when its owner was built.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct NameRef<'a>(&'a [u8]);

impl<'a> NameRef<'a> {
    /// The root name.
    pub const ROOT: NameRef<'static> = NameRef(&[0]);

    /// A name from a constant this crate wrote in valid lowercase wire form.
    pub(crate) const fn from_static(wire: &'static [u8]) -> NameRef<'static> {
        NameRef(wire)
    }

    /// Wire bytes this crate built from validated labels (a label sequence, with or without the
    /// root byte).
    pub(crate) fn from_trusted(wire: &'a [u8]) -> NameRef<'a> {
        NameRef(wire)
    }

    pub fn wire(self) -> &'a [u8] {
        self.0
    }

    pub fn wire_len(self) -> usize {
        self.0.len()
    }

    pub fn is_root(self) -> bool {
        self.0.first() == Some(&0)
    }

    /// The labels, left to right.
    pub fn labels(self) -> Labels<'a> {
        Labels { rest: self.0 }
    }

    /// The name without its leftmost label; `None` at the root.
    pub fn parent(self) -> Option<NameRef<'a>> {
        let len = usize::from(*self.0.first()?);
        if len == 0 {
            return None;
        }
        Some(NameRef(self.0.get(len.checked_add(1)?..)?))
    }

    /// True when `self` is `zone` or a name below it, comparing whole labels.
    pub fn is_at_or_below(self, zone: NameRef<'_>) -> bool {
        // Drop labels while the name is longer than the zone.
        let mut cur = self;
        while cur.0.len() > zone.0.len() {
            match cur.parent() {
                Some(p) => cur = p,
                None => return false,
            }
        }
        cur == zone
    }

    /// Log text (api.md §5): lowercase, bytes outside `a-z0-9-_` as `\DDD`; the root is `""`.
    pub fn log_text(self) -> String {
        picket_api::names::encode_labels(self.labels())
    }

    pub fn to_wire_name(self) -> WireName {
        WireName(SmallVec::from_slice(self.0))
    }

    /// The name as hickory's type, for records this crate has hickory encode.
    pub(crate) fn to_hickory(self) -> Option<Name> {
        use hickory_proto::serialize::binary::{BinDecodable, BinDecoder};
        let mut d = BinDecoder::new(self.0);
        Name::read(&mut d).ok()
    }
}

impl fmt::Debug for NameRef<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_root() {
            f.write_str(".")
        } else {
            f.write_str(&self.log_text())
        }
    }
}

/// The labels of a [`NameRef`], left to right.
#[derive(Clone)]
pub struct Labels<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for Labels<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        let len = usize::from(*self.rest.first()?);
        if len == 0 {
            return None;
        }
        let end = len.checked_add(1)?;
        let label = self.rest.get(1..end)?;
        self.rest = self.rest.get(end..)?;
        Some(label)
    }
}

/// An owned name in lowercase wire form; names of 32 wire bytes or fewer stay inline. Used for
/// the names extracted from answers (CNAME chain, HTTPS/SVCB targets).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct WireName(SmallVec<[u8; 32]>);

impl WireName {
    pub fn root() -> Self {
        Self(SmallVec::from_slice(&[0]))
    }

    pub fn from_labels<'l, I>(labels: I) -> Result<Self, NameError>
    where
        I: IntoIterator<Item = &'l [u8]>,
    {
        Ok(QName::from_labels(labels)?.to_wire_name())
    }

    pub fn from_text(text: &str) -> Result<Self, NameError> {
        Ok(QName::from_text(text)?.to_wire_name())
    }

    /// From a name hickory decoded, lowercased.
    pub fn from_hickory(name: &Name) -> Result<Self, NameError> {
        let mut v: SmallVec<[u8; 32]> = SmallVec::new();
        let mut total = 1usize;
        for l in name.iter() {
            if l.is_empty() {
                return Err(NameError::EmptyLabel);
            }
            let ll = u8::try_from(l.len())
                .ok()
                .filter(|&x| usize::from(x) <= MAX_LABEL)
                .ok_or(NameError::LabelTooLong)?;
            total = total.saturating_add(1).saturating_add(l.len());
            if total > MAX_WIRE {
                return Err(NameError::NameTooLong);
            }
            v.push(ll);
            v.extend(l.iter().map(u8::to_ascii_lowercase));
        }
        v.push(0);
        Ok(Self(v))
    }

    pub fn as_name(&self) -> NameRef<'_> {
        NameRef(&self.0)
    }

    pub fn wire(&self) -> &[u8] {
        &self.0
    }

    pub fn log_text(&self) -> String {
        self.as_name().log_text()
    }

    /// Heap bytes this name holds beyond its inline size (for cache weighers).
    pub fn heap_size(&self) -> usize {
        if self.0.spilled() { self.0.capacity() } else { 0 }
    }
}

impl fmt::Debug for WireName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.as_name(), f)
    }
}

impl<'a> From<&'a WireName> for NameRef<'a> {
    fn from(w: &'a WireName) -> Self {
        w.as_name()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qname_labels_and_text() {
        let q = QName::from_text("Ads.WWW.Example.org.").unwrap();
        assert_eq!(q.wire(), b"\x03ads\x03www\x07example\x03org\x00");
        assert_eq!(q.num_labels(), 4);
        assert_eq!(q.label(1), Some(&b"www"[..]));
        assert_eq!(q.labels().last(), Some(&b"org"[..]));
        assert_eq!(q.log_text(), "ads.www.example.org");
        assert!(QName::root().as_name().is_root());
        assert_eq!(QName::from_text(".").unwrap().wire(), &[0]);
        assert_eq!(QName::from_text("").unwrap().wire(), &[0]);
    }

    #[test]
    fn unusual_bytes() {
        // A `.` byte inside a label is part of the label (rules.md §3).
        let q = QName::from_labels([&b"a.b"[..], b"Evil", b"example"]).unwrap();
        assert_eq!(q.num_labels(), 3);
        assert_eq!(q.log_text(), "a\\046b.evil.example");
        let back = QName::from_text(&q.log_text()).unwrap();
        assert_eq!(back, q);
        let back2 = QName::from_text("a\\.b.evil.example").unwrap();
        assert_eq!(back2, q);
        assert_eq!(QName::from_text("a\\033b.x").unwrap().label(0), Some(&b"a!b"[..]));
        assert_eq!(QName::from_text("a\\25"), Err(NameError::BadEscape));
        assert_eq!(QName::from_text("a\\256.x"), Err(NameError::BadEscape));
        assert_eq!(QName::from_text("a..b"), Err(NameError::EmptyLabel));
    }

    #[test]
    fn limits() {
        let long = "a".repeat(64);
        assert_eq!(QName::from_text(&long), Err(NameError::LabelTooLong));
        let ok63 = "a".repeat(63);
        let name = format!("{ok63}.{ok63}.{ok63}.{}", "a".repeat(61));
        assert_eq!(QName::from_text(&name).unwrap().wire().len(), 255);
        let too = format!("{ok63}.{ok63}.{ok63}.{}", "a".repeat(62));
        assert_eq!(QName::from_text(&too), Err(NameError::NameTooLong));
        let many = vec!["a"; 127].join(".");
        assert_eq!(QName::from_text(&many).unwrap().num_labels(), 127);
        let more = vec!["a"; 128].join(".");
        assert_eq!(QName::from_text(&more), Err(NameError::NameTooLong));
    }

    #[test]
    fn at_or_below() {
        let a = WireName::from_text("a.b.example.com").unwrap();
        let z = WireName::from_text("example.com").unwrap();
        let other = WireName::from_text("ample.com").unwrap();
        assert!(a.as_name().is_at_or_below(z.as_name()));
        assert!(z.as_name().is_at_or_below(z.as_name()));
        assert!(!a.as_name().is_at_or_below(other.as_name()));
        assert!(!z.as_name().is_at_or_below(a.as_name()));
        assert!(a.as_name().is_at_or_below(NameRef::ROOT));
        // Whole labels only: "xexample.com" is not below "example.com".
        let x = WireName::from_text("xexample.com").unwrap();
        assert!(!x.as_name().is_at_or_below(z.as_name()));
    }

    #[test]
    fn from_hickory_lowercases() {
        let n = Name::from_ascii("WwW.ExAmple.COM.").unwrap();
        let q = QName::from_hickory(&n).unwrap();
        assert_eq!(q.log_text(), "www.example.com");
        assert_eq!(WireName::from_hickory(&n).unwrap().wire(), q.wire());
        assert_eq!(q.as_name().to_hickory().unwrap(), n);
    }
}
