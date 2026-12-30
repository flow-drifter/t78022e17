//! `domains.names`: a hot shard's reversed names (`org.example.ads`) and each one's [`Value`], packed
//! into a table that the edge searches as it is on disk. No feed data.
//!
//! **Rows.** The names are sorted, in blocks of [`BLOCK`]. A row holds how many bytes its name shares
//! with the name before it (none for the first row of a block) and the rest of the name as one-byte
//! codes. A code stands for 1 to 8 bytes in the file's own table of symbols. A row starts with one
//! byte: the number of a combination of shared length, count of codes and value in the file's table of
//! headers, or [`WRITTEN_OUT`] with the three following it. A value is a number in the file's table of
//! values, or [`IN_SIDE_LIST`] for one that the side list holds.
//!
//! **File**, little-endian:
//!
//! | Bytes | |
//! | --- | --- |
//! | 4 | `PKDN` |
//! | 4 | rows |
//! | 2, 2, 2 | symbols (at most 256), headers (255), values (255) |
//! | 4 | rows in the side list |
//! | symbols | the length of each symbol |
//! | their sum | the symbols |
//! | 3 × headers | shared length, count of codes, value |
//! | 8 × values | the values |
//! | 4 × blocks | where each block starts in the rows |
//! | 12 × side list | row number and value, in row order |
//! | the rest | the rows |
//!
//! **Lookup.** A binary search over the first rows of the blocks, then a scan of one block. Codes are
//! compared with the name through the symbols, so nothing is unpacked or allocated.
//!
//! **Untrusted input.** [`DomainTable::from_bytes`] decodes every row before it accepts the file, in
//! time linear in the file. The scan passes over a row on its shared length alone, so a shared length
//! has to be the exact one: with a shorter one, a listed name would not be found. The check on the
//! first differing byte covers that and the order of the names at once.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};

use crate::bytes::{ByteReader, Truncated};
use crate::value::Value;

/// Why a table is refused or can't be built.
#[derive(Debug, thiserror::Error)]
pub enum DomainsError {
    #[error("keys out of order or repeated at {0:?}")]
    Order(String),
    #[error("key count {got} doesn't match the manifest's {want}")]
    Count { got: u64, want: u64 },
    #[error("a key is empty or longer than 253 bytes")]
    Key,
    #[error("a value has reserved bits set")]
    Value,
    #[error("domains.names refused: {0}")]
    Structure(&'static str),
    #[error("a shard holds at most {MAX_SHARD_KEYS} keys")]
    TooManyKeys,
}

impl From<Truncated> for DomainsError {
    fn from(_: Truncated) -> Self {
        DomainsError::Structure("truncated")
    }
}

/// The longest key: a name has at most 253 bytes.
pub const MAX_KEY_LEN: usize = 253;

/// Most keys one shard may hold on the edge: four times the default `max_shard_keys`, room for a
/// shard that can't split again and grows. Policy bound (owner to confirm).
pub const MAX_SHARD_KEYS: u64 = 4 * 1024 * 1024;

const MAGIC: [u8; 4] = *b"PKDN";
/// Rows in a block. Blocks of 32 take 4% more memory and are not clearly faster.
const BLOCK: usize = 64;
/// The longest symbol: what a `u64` holds.
const MAX_SYMBOL: usize = 8;
/// A row's first byte when its header is not in the table.
const WRITTEN_OUT: u8 = 255;
/// The value number of a row whose value is in the side list.
const IN_SIDE_LIST: u8 = 255;
/// Most headers and most values in their tables: the numbers below the two above.
const MAX_NUMBERED: usize = 255;
const SIDE_ROW: usize = 12;

/// A row's first part.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Header {
    /// Bytes shared with the name before.
    shared: u8,
    /// Codes that follow.
    codes: u8,
    /// Its value's number, or [`IN_SIDE_LIST`].
    value: u8,
}

/// The low `len` bytes of a word.
fn mask(len: usize) -> u64 {
    let spare = MAX_SYMBOL.saturating_sub(len).saturating_mul(8);
    u32::try_from(spare).map_or(0, |spare| u64::MAX.checked_shr(spare).unwrap_or(0))
}

/// Up to eight bytes at the start of `b` as a word, the missing ones zero.
fn word(b: &[u8]) -> u64 {
    if let Some(w) = b.first_chunk() {
        return u64::from_le_bytes(*w);
    }
    let mut w = [0; MAX_SYMBOL];
    w.iter_mut().zip(b).for_each(|(w, b)| *w = *b);
    u64::from_le_bytes(w)
}

/// How many bytes `a` and `b` share at their start.
fn shared_len(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b).take_while(|(x, y)| x == y).count()
}

/// One to eight bytes: their count, and the bytes as the low ones of a word.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Symbol {
    len: u8,
    word: u64,
}

impl Symbol {
    /// One for every byte in `present`.
    fn single(present: &[bool; 256]) -> Vec<Symbol> {
        (0..=u8::MAX)
            .zip(present)
            .filter(|(_, present)| **present)
            .map(|(b, _)| Symbol {
                len: 1,
                word: u64::from(b),
            })
            .collect()
    }

    fn len(self) -> usize {
        usize::from(self.len)
    }

    fn bytes(self) -> impl Iterator<Item = u8> {
        self.word.to_le_bytes().into_iter().take(self.len())
    }

    /// Both, one after the other, if that is still a symbol.
    fn join(self, next: Symbol) -> Option<Symbol> {
        let len = self.len.saturating_add(next.len);
        let high = next.word.checked_shl(u32::from(self.len).saturating_mul(8))?;
        (usize::from(len) <= MAX_SYMBOL).then_some(Symbol {
            len,
            word: self.word | high,
        })
    }
}

// ---------- writing ----------

/// A set of symbols that codes any text made of the bytes it was trained for.
struct Coder {
    /// The symbol of each code.
    symbols: Vec<Symbol>,
    /// The symbols with their codes, by first byte, the longest first.
    by_first: Vec<Vec<(u8, Symbol)>>,
}

impl Coder {
    /// `symbols` are different from each other and at most 256.
    fn new(symbols: Vec<Symbol>) -> Coder {
        let mut by_first = vec![Vec::new(); 256];
        for (code, symbol) in (0..=u8::MAX).zip(&symbols) {
            let [first, ..] = symbol.word.to_le_bytes();
            if let Some(v) = by_first.get_mut(usize::from(first)) {
                v.push((code, *symbol));
            }
        }
        for v in &mut by_first {
            // Two symbols of one length never both match, so their order can't matter.
            v.sort_by_key(|(_, s)| std::cmp::Reverse(s.len));
        }
        Coder { symbols, by_first }
    }

    /// The code of the longest symbol that `text` starts with, and what follows it.
    fn next<'t>(&self, text: &'t [u8]) -> Option<(u8, &'t [u8])> {
        let w = word(text);
        let symbols = self.by_first.get(usize::from(*text.first()?))?;
        symbols.iter().find_map(|(code, s)| {
            let rest = text.get(s.len()..)?;
            ((w ^ s.word) & mask(s.len()) == 0).then_some((*code, rest))
        })
    }

    /// Symbols that make `texts` short, with one for every byte in `present`. Each round codes the
    /// texts with the symbols so far, then keeps those symbols and joined neighbours that cover the most
    /// bytes. Ties go by the symbols themselves, so equal input gives equal symbols.
    fn train(texts: &[&[u8]], present: &[bool; 256]) -> Coder {
        const ROUNDS: usize = 6;
        let single = Symbol::single(present);
        let mut coder = Coder::new(single.clone());
        for _ in 0..ROUNDS {
            // How often each code occurs, and each code after another.
            let mut alone = vec![0u64; 256];
            let mut pairs = vec![0u64; 256 * 256];
            for text in texts {
                let mut rest = *text;
                let mut before: Option<u8> = None;
                while let Some((code, after)) = coder.next(rest) {
                    let pair = before.map(|b| usize::from(u16::from_be_bytes([b, code])));
                    let counts = [
                        alone.get_mut(usize::from(code)),
                        pair.and_then(|p| pairs.get_mut(p)),
                    ];
                    counts
                        .into_iter()
                        .flatten()
                        .for_each(|n| *n = n.saturating_add(1));
                    before = Some(code);
                    rest = after;
                }
            }
            let mut covered: BTreeMap<Symbol, u64> = BTreeMap::new();
            let mut cover = |s: Symbol, times: u64| {
                // A symbol used once saves less than it takes.
                if s.len > 1 && times > 1 {
                    let n = covered.entry(s).or_default();
                    *n = n.saturating_add(times.saturating_mul(u64::from(s.len)));
                }
            };
            for ((first, times), after) in coder.symbols.iter().zip(alone).zip(pairs.as_chunks::<256>().0) {
                cover(*first, times);
                for (next, times) in coder.symbols.iter().zip(after) {
                    if let Some(joined) = first.join(*next) {
                        cover(joined, *times);
                    }
                }
            }
            let mut best: Vec<(u64, Symbol)> = covered.into_iter().map(|(s, n)| (n, s)).collect();
            best.sort_unstable_by(|a, b| b.cmp(a));
            let symbols = single.iter().copied().chain(best.into_iter().map(|(_, s)| s));
            coder = Coder::new(symbols.take(256).collect());
        }
        coder
    }
}

/// Counts one more `t`.
fn count<T: Eq + std::hash::Hash>(counts: &mut HashMap<T, u32>, t: T) {
    let n = counts.entry(t).or_default();
    *n = n.saturating_add(1);
}

/// The most frequent of `counts` that numbers below 255 reach, ties by their own order, so equal
/// input gives equal output.
fn most_frequent<T: Copy + Ord>(counts: HashMap<T, u32>) -> Vec<T> {
    let mut v: Vec<(u32, T)> = counts.into_iter().map(|(t, n)| (n, t)).collect();
    v.sort_unstable_by(|(n, t), (m, u)| m.cmp(n).then(t.cmp(u)));
    v.into_iter().take(MAX_NUMBERED).map(|(_, t)| t).collect()
}

/// Collects sorted keys into a table. It holds each name without what it shares with the one before.
#[derive(Default)]
pub struct DomainTableWriter {
    /// Each row's shared length and the length of the rest.
    rows: Vec<(u8, u8)>,
    /// The rests, one after the other.
    text: Vec<u8>,
    values: Vec<u64>,
    /// The values that name rich rules, which can all differ.
    rich: usize,
    last: Vec<u8>,
}

impl DomainTableWriter {
    pub fn new() -> DomainTableWriter {
        Self::default()
    }

    /// Adds the next key; keys must be strictly increasing (bytewise). Refused past
    /// [`MAX_SHARD_KEYS`], which the reader refuses, so the writer never builds a base no edge
    /// would load (the shard planner splits before that, [`crate::shard_dir::plan`]).
    pub fn insert(&mut self, key: &[u8], value: Value) -> Result<(), DomainsError> {
        if key.is_empty() || key.len() > MAX_KEY_LEN {
            return Err(DomainsError::Key);
        }
        if value.0 > Value::DEFINED {
            return Err(DomainsError::Value);
        }
        if self.count() >= MAX_SHARD_KEYS {
            return Err(DomainsError::TooManyKeys);
        }
        if !self.rows.is_empty() && key <= self.last.as_slice() {
            return Err(DomainsError::Order(String::from_utf8_lossy(key).into_owned()));
        }
        let shared = if self.rows.len().is_multiple_of(BLOCK) {
            0
        } else {
            shared_len(key, &self.last)
        };
        let rest = key.get(shared..).ok_or(DomainsError::Key)?;
        let len = |n: usize| u8::try_from(n).map_err(|_| DomainsError::Key);
        self.rows.push((len(shared)?, len(rest.len())?));
        self.text.extend_from_slice(rest);
        self.values.push(value.0);
        self.rich = self.rich.saturating_add(usize::from(value.rich_idx().is_some()));
        self.last.clear();
        self.last.extend_from_slice(key);
        Ok(())
    }

    /// Keys added.
    pub fn count(&self) -> u64 {
        self.rows.len() as u64
    }

    /// The most it holds at once while it takes one more key of `key` bytes, and then in
    /// [`DomainTableWriter::finish_plain`]: the file beside the rows, the coder's tables, and what counting
    /// and listing each different value takes.
    pub(crate) fn build_bytes(&self, key: usize) -> u64 {
        const TABLES: usize = 32 << 10;
        const RICH: usize = 64;
        // A list that is full moves to one twice as long.
        let grown = |len: usize, capacity: usize, add: usize| {
            if len.saturating_add(add) > capacity {
                capacity.saturating_mul(3).max(len.saturating_add(add))
            } else {
                capacity
            }
        };
        const ROW: usize = size_of::<(u8, u8)>() + size_of::<Header>();
        let rows = grown(self.rows.len(), self.rows.capacity(), 1).saturating_mul(ROW);
        let values = grown(self.values.len(), self.values.capacity(), 1).saturating_mul(size_of::<u64>());
        let text = grown(self.text.len(), self.text.capacity(), key).saturating_mul(2);
        let rich = self.rich.saturating_add(1).saturating_mul(RICH);
        [TABLES, rows, values, text, rich]
            .into_iter()
            .fold(0, usize::saturating_add) as u64
    }

    /// The bytes in the rests.
    fn present(&self) -> [bool; 256] {
        let mut present = [false; 256];
        for b in &self.text {
            if let Some(p) = present.get_mut(usize::from(*b)) {
                *p = true;
            }
        }
        present
    }

    /// Symbols for the rests, from a sample of them.
    fn coder(&self) -> Coder {
        let present = self.present();
        // Not a divisor of the block size: the first rows of blocks are whole names, unlike the others.
        let every = if self.rows.len() > 16 * 1024 { 17 } else { 1 };
        let mut sample = Vec::new();
        let mut text = self.text.as_slice();
        for (i, (_, len)) in self.rows.iter().enumerate() {
            let Some((rest, after)) = text.split_at_checked(usize::from(*len)) else {
                break;
            };
            if i.is_multiple_of(every) {
                sample.push(rest);
            }
            text = after;
        }
        Coder::train(&sample, &present)
    }

    /// Replaces the rests by their codes, in place since a code is never longer than what it stands
    /// for. Returns each row's header.
    fn encode(&mut self, coder: &Coder, values: &HashMap<u64, u8>) -> Option<Vec<Header>> {
        let mut headers = Vec::with_capacity(self.rows.len());
        let (mut read, mut written) = (0usize, 0usize);
        for ((shared, len), value) in self.rows.iter().zip(&self.values) {
            let end = read.checked_add(usize::from(*len))?;
            let mut codes = 0u8;
            while read < end {
                let (code, after) = coder.next(self.text.get(read..end)?)?;
                read = end.checked_sub(after.len())?;
                *self.text.get_mut(written)? = code;
                written = written.checked_add(1)?;
                codes = codes.checked_add(1)?;
            }
            headers.push(Header {
                shared: *shared,
                codes,
                value: values.get(value).copied().unwrap_or(IN_SIDE_LIST),
            });
        }
        self.text.truncate(written);
        Some(headers)
    }

    /// The file.
    pub fn finish(self) -> Result<Vec<u8>, DomainsError> {
        let coder = self.coder();
        self.write(coder)
    }

    /// The file for a table that is only read in memory: larger, as every byte is a symbol of its own, and
    /// written without the memory that finding better ones takes.
    pub(crate) fn finish_plain(self) -> Result<Vec<u8>, DomainsError> {
        let coder = Coder::new(Symbol::single(&self.present()));
        self.write(coder)
    }

    fn write(mut self, coder: Coder) -> Result<Vec<u8>, DomainsError> {
        let mut counts = HashMap::new();
        self.values.iter().for_each(|v| count(&mut counts, *v));
        let values = most_frequent(counts);
        let headers = self
            .encode(&coder, &values.iter().copied().zip(0..IN_SIDE_LIST).collect())
            .ok_or(DomainsError::Structure("a byte without a symbol"))?;
        self.rows = Vec::new();
        let mut counts = HashMap::new();
        headers.iter().for_each(|h| count(&mut counts, *h));
        let table = most_frequent(counts);
        let numbers: HashMap<Header, u8> = table.iter().copied().zip(0..WRITTEN_OUT).collect();

        let mut side = Vec::new();
        for (i, (header, value)) in headers.iter().zip(&self.values).enumerate() {
            if header.value == IN_SIDE_LIST {
                side.push((size(i)?, *value));
            }
        }
        let mut out = Vec::new();
        out.extend(MAGIC);
        out.extend(size(headers.len())?);
        for n in [coder.symbols.len(), table.len(), values.len()] {
            out.extend(u16::try_from(n).map_err(|_| TOO_LARGE)?.to_le_bytes());
        }
        out.extend(size(side.len())?);
        out.extend(coder.symbols.iter().map(|s| s.len));
        out.extend(coder.symbols.iter().flat_map(|s| s.bytes()));
        out.extend(table.iter().flat_map(|h| [h.shared, h.codes, h.value]));
        out.extend(values.iter().flat_map(|v| v.to_le_bytes()));

        let first = |h: &Header| match numbers.get(h) {
            Some(n) => ([*n, 0, 0, 0], 1),
            None => ([WRITTEN_OUT, h.shared, h.codes, h.value], 4),
        };
        let mut rows = 0usize;
        for block in headers.chunks(BLOCK) {
            out.extend(size(rows)?);
            for h in block {
                rows = rows
                    .saturating_add(first(h).1)
                    .saturating_add(usize::from(h.codes));
            }
        }
        for (row, value) in side {
            out.extend(row);
            out.extend(value.to_le_bytes());
        }

        // The codes become the file in place, from the last row back, so there is no second copy of
        // them. A row only moves towards the end: every row before it gets a first byte too.
        let mut file = std::mem::take(&mut self.text);
        let mut from = file.len();
        let mut to = out.len().saturating_add(rows);
        file.resize(to, 0);
        for header in headers.iter().rev() {
            let codes = usize::from(header.codes);
            from = from.saturating_sub(codes);
            to = to.saturating_sub(codes);
            file.copy_within(from..from.saturating_add(codes), to);
            let (start, len) = first(header);
            to = to.saturating_sub(len);
            let place = file.iter_mut().skip(to);
            place.zip(start.iter().take(len)).for_each(|(b, s)| *b = *s);
        }
        file.iter_mut().zip(&out).for_each(|(b, s)| *b = *s);
        file.shrink_to_fit();
        Ok(file)
    }
}

const TOO_LARGE: DomainsError = DomainsError::Structure("too large");

/// A size, count or row number as the file holds it.
fn size(n: usize) -> Result<[u8; 4], DomainsError> {
    u32::try_from(n).map(u32::to_le_bytes).map_err(|_| TOO_LARGE)
}

// ---------- reading ----------

/// A name with room to read or write eight bytes anywhere in it. What follows the name means nothing.
struct Name {
    bytes: [u8; MAX_KEY_LEN + MAX_SYMBOL],
    len: usize,
}

impl Name {
    const EMPTY: Name = Name {
        bytes: [0; MAX_KEY_LEN + MAX_SYMBOL],
        len: 0,
    };

    fn of(name: &[u8]) -> Option<Name> {
        let mut n = Name::EMPTY;
        n.len = name.len();
        n.bytes
            .get_mut(..MAX_KEY_LEN)?
            .get_mut(..name.len())?
            .copy_from_slice(name);
        Some(n)
    }

    fn as_slice(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }

    /// The eight bytes from `at` on.
    #[inline]
    fn word(&self, at: usize) -> u64 {
        self.bytes.get(at..).map_or(0, word)
    }

    /// Adds `symbol` at the end, unless the name becomes too long.
    fn push(&mut self, symbol: Symbol) -> Option<()> {
        let end = self.len.checked_add(symbol.len()).filter(|n| *n <= MAX_KEY_LEN)?;
        *self.bytes.get_mut(self.len..)?.first_chunk_mut()? = symbol.word.to_le_bytes();
        self.len = end;
        Some(())
    }
}

/// A loaded and checked `domains.names`.
pub struct DomainTable {
    file: Vec<u8>,
    rows: usize,
    /// Where the block offsets, the side list and the rows start in `file`.
    offsets_at: usize,
    side_at: usize,
    rows_at: usize,
    /// The symbol of each code (length 0: no such code).
    symbols: [Symbol; 256],
    headers: [Header; MAX_NUMBERED],
    values: [Value; MAX_NUMBERED],
    /// The largest `rich_idx` among its rows' values (`None` without rich values).
    max_rich: Option<u32>,
}

impl std::fmt::Debug for DomainTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DomainTable").field("keys", &self.rows).finish()
    }
}

/// A stored value, refused with reserved bits.
fn defined(v: u64) -> Result<Value, DomainsError> {
    if v > Value::DEFINED {
        return Err(DomainsError::Value);
    }
    Ok(Value(v))
}

impl DomainTable {
    /// Takes a file of `keys` keys and checks all of it.
    pub fn from_bytes(file: Vec<u8>, keys: u64) -> Result<DomainTable, DomainsError> {
        let (mut table, valued) = Self::parse(file, keys)?;
        table.max_rich = table.check(valued)?;
        Ok(table)
    }

    /// Reads what stands before the rows, with every length checked against the file's. Also returns
    /// how many values the table of values holds.
    fn parse(file: Vec<u8>, keys: u64) -> Result<(DomainTable, usize), DomainsError> {
        let refuse = |what| Err(DomainsError::Structure(what));
        let mut r = ByteReader::new(&file);
        if r.array()? != MAGIC {
            return refuse("not a table of names");
        }
        let got = u64::from(r.u32()?);
        if got != keys || keys > MAX_SHARD_KEYS {
            return Err(DomainsError::Count { got, want: keys });
        }
        let rows = usize::try_from(got).map_err(|_| DomainsError::TooManyKeys)?;
        let coded = usize::from(r.u16()?);
        let numbered = usize::from(r.u16()?);
        let valued = usize::from(r.u16()?);
        let side = usize::try_from(r.u32()?).map_err(|_| Truncated)?;
        if coded > 256 || numbered > MAX_NUMBERED || valued > MAX_NUMBERED {
            return refuse("a table of symbols, headers or values is too long");
        }
        let mut symbols = [Symbol::default(); 256];
        for (s, len) in symbols.iter_mut().zip(r.bytes(coded)?) {
            if *len == 0 || usize::from(*len) > MAX_SYMBOL {
                return refuse("a symbol is not 1 to 8 bytes long");
            }
            s.len = *len;
        }
        for s in symbols.iter_mut().take(coded) {
            s.word = word(r.bytes(s.len())?);
        }
        // A header past the table keeps no codes, which no row may have.
        let mut headers = [Header::default(); MAX_NUMBERED];
        for h in headers.iter_mut().take(numbered) {
            let [shared, codes, value] = r.array()?;
            *h = Header { shared, codes, value };
        }
        let mut values = [Value::default(); MAX_NUMBERED];
        for v in values.iter_mut().take(valued) {
            *v = defined(r.u64()?)?;
        }
        for h in headers.iter().take(numbered) {
            if h.codes == 0 || (h.value != IN_SIDE_LIST && usize::from(h.value) >= valued) {
                return refuse("a header without codes, or with a value that is not there");
            }
        }
        let offsets_at = r.position();
        r.bytes(rows.div_ceil(BLOCK).saturating_mul(4))?;
        let side_at = r.position();
        r.bytes(side.saturating_mul(SIDE_ROW))?;
        let rows_at = r.position();
        let table = DomainTable {
            file,
            rows,
            offsets_at,
            side_at,
            rows_at,
            symbols,
            headers,
            values,
            max_rich: None,
        };
        Ok((table, valued))
    }

    /// Decodes every row and returns the largest rich index. See the module docs.
    fn check(&self, valued: usize) -> Result<Option<u32>, DomainsError> {
        let refuse = |what| Err(DomainsError::Structure(what));
        let mut max_rich = None;
        let mut name = Name::EMPTY;
        let all = self.rows_from(0).unwrap_or_default();
        let mut rows = all;
        let mut side = 0usize;
        for row in 0..self.rows {
            // The last name of the block before, where a new one starts.
            let mut last = None;
            if row.is_multiple_of(BLOCK) {
                if self.offset(row / BLOCK) != all.len().checked_sub(rows.len()) {
                    return refuse("a block does not start where the one before ends");
                }
                last = Some(std::mem::replace(&mut name, Name::EMPTY));
            }
            let (header, codes) = self.row(&mut rows).ok_or(Truncated)?;
            self.check_name(&mut name, header, codes)?;
            if last.is_some_and(|last| name.as_slice() <= last.as_slice()) {
                return refuse("blocks out of order");
            }
            max_rich = max_rich.max(self.check_value(row, header, valued, &mut side)?);
        }
        if side != self.side_rows() {
            return refuse("the side list is too long");
        }
        if !rows.is_empty() {
            return refuse("something follows the last row");
        }
        Ok(max_rich)
    }

    /// Turns `name`, the name of the row before in the same block (or none), into this row's.
    fn check_name(&self, name: &mut Name, header: Header, codes: &[u8]) -> Result<(), DomainsError> {
        let refuse = |what| Err(DomainsError::Structure(what));
        let shared = usize::from(header.shared);
        if shared > name.len {
            return refuse("a row shares more bytes than there are");
        }
        let Some(first) = codes.first() else {
            return refuse("a row adds nothing to the one before");
        };
        // What the scan of a block relies on: the first byte that is not shared is larger than the
        // one there before, if there was one.
        let [first, ..] = self.symbol(*first).word.to_le_bytes();
        if name.as_slice().get(shared).is_some_and(|before| first <= *before) {
            return refuse("names out of order, or a shared length that is not the longest");
        }
        name.len = shared;
        for code in codes {
            let symbol = self.symbol(*code);
            if symbol.len == 0 {
                return refuse("a code without a symbol");
            }
            name.push(symbol).ok_or(DomainsError::Key)?;
        }
        Ok(())
    }

    /// Checks that `row` has a value, and returns that value's rich index. `side` counts the rows so
    /// far whose value is in the side list.
    fn check_value(
        &self,
        row: usize,
        header: Header,
        valued: usize,
        side: &mut usize,
    ) -> Result<Option<u32>, DomainsError> {
        let value = if header.value == IN_SIDE_LIST {
            let (_, value) = self
                .side(*side)
                .filter(|(of, _)| *of == row)
                .ok_or(DomainsError::Structure("the side list and the rows disagree"))?;
            *side = side.saturating_add(1);
            defined(value)?
        } else {
            let n = usize::from(header.value);
            let value = self.values.get(n).filter(|_| n < valued);
            *value.ok_or(DomainsError::Structure("no such value"))?
        };
        Ok(value.rich_idx())
    }

    /// Where block `n` starts in the rows.
    #[inline]
    fn offset(&self, n: usize) -> Option<usize> {
        let at = self.offsets_at.checked_add(n.checked_mul(4)?)?;
        let b = self.file.get(at..self.side_at)?.first_chunk()?;
        usize::try_from(u32::from_le_bytes(*b)).ok()
    }

    /// Entries of the side list.
    fn side_rows(&self) -> usize {
        self.rows_at.saturating_sub(self.side_at) / SIDE_ROW
    }

    /// Entry `n` of the side list: row number and value.
    fn side(&self, n: usize) -> Option<(usize, u64)> {
        let at = self.side_at.checked_add(n.checked_mul(SIDE_ROW)?)?;
        let (row, value) = self.file.get(at..self.rows_at)?.split_first_chunk()?;
        let row = usize::try_from(u32::from_le_bytes(*row)).ok()?;
        Some((row, u64::from_le_bytes(*value.first_chunk()?)))
    }

    #[inline]
    fn symbol(&self, code: u8) -> Symbol {
        self.symbols.get(usize::from(code)).copied().unwrap_or_default()
    }

    /// The rows from byte `at` of them on.
    #[inline]
    fn rows_from(&self, at: usize) -> Option<&[u8]> {
        self.file.get(self.rows_at.checked_add(at)?..)
    }

    /// The header and codes of the row that `rows` starts with, which moves to the next row.
    #[inline]
    fn row<'t>(&self, rows: &mut &'t [u8]) -> Option<(Header, &'t [u8])> {
        let (number, rest) = rows.split_first()?;
        let (header, rest) = match self.headers.get(usize::from(*number)) {
            Some(h) => (*h, rest),
            None => {
                let ([shared, codes, value], rest) = rest.split_first_chunk()?;
                let (shared, codes, value) = (*shared, *codes, *value);
                (Header { shared, codes, value }, rest)
            }
        };
        let (codes, after) = rest.split_at_checked(usize::from(header.codes))?;
        *rows = after;
        Some((header, codes))
    }

    /// Compares the text of `codes` with `name` from byte `at` on: how many bytes of `name` match
    /// (those before `at` included), and the text's order against it.
    #[inline]
    fn compare(&self, codes: &[u8], name: &Name, mut at: usize) -> (usize, Ordering) {
        for code in codes {
            let symbol = self.symbol(*code);
            let there = name.word(at);
            // The first byte that differs, or the symbol's end. What follows the name is no part of it,
            // though a symbol may hold the same bytes.
            let differ = (symbol.word ^ there).trailing_zeros() / 8;
            let same = usize::try_from(differ).unwrap_or(MAX_SYMBOL);
            let same = same.min(symbol.len()).min(name.len.saturating_sub(at));
            at = at.saturating_add(same);
            if same < symbol.len() {
                let order = if at >= name.len {
                    Ordering::Greater
                } else {
                    let byte = |w: u64| w.to_le_bytes().get(same).copied();
                    byte(symbol.word).cmp(&byte(there))
                };
                return (at, order);
            }
        }
        (at, at.cmp(&name.len))
    }

    /// The value of `key`.
    pub fn get(&self, key: &[u8]) -> Option<Value> {
        let key = Name::of(key)?;
        // The last block whose first name is below the key, where its second row starts, and what the
        // first name shares with the key.
        let mut found = None;
        let (mut low, mut high) = (0usize, self.rows.div_ceil(BLOCK));
        while low < high {
            let block = low.midpoint(high);
            let mut rows = self.rows_from(self.offset(block)?)?;
            let (header, codes) = self.row(&mut rows)?;
            match self.compare(codes, &key, 0) {
                (matched, Ordering::Less) => {
                    found = Some((block, rows, matched));
                    low = block.saturating_add(1);
                }
                (_, Ordering::Equal) => return self.value(block.saturating_mul(BLOCK), header.value),
                (_, Ordering::Greater) => high = block,
            }
        }
        // `matched` is what the key shares with the name before, which is below the key.
        let (block, mut rows, mut matched) = found?;
        let start = block.saturating_mul(BLOCK);
        let end = start.saturating_add(BLOCK).min(self.rows);
        for row in start.saturating_add(1)..end {
            let (header, codes) = self.row(&mut rows)?;
            match usize::from(header.shared).cmp(&matched) {
                // This name is like the one before past where that differs from the key.
                Ordering::Greater => {}
                // It is above the one before at a byte where that one is like the key.
                Ordering::Less => return None,
                Ordering::Equal => match self.compare(codes, &key, matched) {
                    (more, Ordering::Less) => matched = more,
                    (_, Ordering::Equal) => return self.value(row, header.value),
                    (_, Ordering::Greater) => return None,
                },
            }
        }
        None
    }

    /// The value of `row`, whose header names value `number`.
    fn value(&self, row: usize, number: u8) -> Option<Value> {
        if number != IN_SIDE_LIST {
            return self.values.get(usize::from(number)).copied();
        }
        let (mut low, mut high) = (0usize, self.side_rows());
        while low < high {
            let mid = low.midpoint(high);
            let (of, value) = self.side(mid)?;
            match of.cmp(&row) {
                Ordering::Less => low = mid.saturating_add(1),
                Ordering::Equal => return Some(Value(value)),
                Ordering::Greater => high = mid,
            }
        }
        None
    }

    /// The largest `rich_idx` among the values (checked against the part's `rich.json`).
    pub fn max_rich_idx(&self) -> Option<u32> {
        self.max_rich
    }

    /// Key count.
    pub fn len(&self) -> usize {
        self.rows
    }

    /// Bytes held.
    pub fn memory_usage(&self) -> usize {
        self.file.len().saturating_add(std::mem::size_of::<Self>())
    }

    /// Every key and value, in order (tests and diagnostics).
    pub fn entries(&self) -> Vec<(Vec<u8>, Value)> {
        let mut out = Vec::with_capacity(self.rows);
        let all: Result<(), ()> = self.visit(|key, value| {
            out.push((key.to_vec(), value));
            Ok(())
        });
        debug_assert!(all.is_ok());
        out
    }

    /// Calls `f` with every key and value, in order, until it fails.
    pub(crate) fn visit<E>(&self, mut f: impl FnMut(&[u8], Value) -> Result<(), E>) -> Result<(), E> {
        let mut name = Vec::with_capacity(MAX_KEY_LEN);
        let mut rows = self.rows_from(0).unwrap_or_default();
        for i in 0..self.rows {
            let Some((header, codes)) = self.row(&mut rows) else {
                break;
            };
            name.truncate(usize::from(header.shared));
            name.extend(codes.iter().flat_map(|c| self.symbol(*c).bytes()));
            if let Some(value) = self.value(i, header.value) {
                f(&name, value)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use picket_rules::Flags;

    type Reference = BTreeMap<Vec<u8>, Value>;

    fn build(names: &Reference) -> Vec<u8> {
        let mut w = DomainTableWriter::new();
        names.iter().for_each(|(k, v)| w.insert(k, *v).unwrap());
        w.finish().unwrap()
    }

    fn load(file: &[u8], keys: usize) -> Result<DomainTable, DomainsError> {
        DomainTable::from_bytes(file.to_vec(), keys as u64)
    }

    /// Numbers below `n`, the same in every run.
    struct Random(u64);
    impl Random {
        fn below(&mut self, n: usize) -> usize {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (self.0 >> 33) as usize % n
        }
        fn name(&mut self, alphabet: &[u8], longest: usize) -> Vec<u8> {
            let len = 1 + self.below(longest);
            (0..len).map(|_| alphabet[self.below(alphabet.len())]).collect()
        }
    }

    /// Every name and the names next to it: one byte more, less or different, at every place.
    fn agree(names: &Reference, table: &DomainTable) {
        let same = |k: &[u8]| assert_eq!(table.get(k), names.get(k).copied(), "{k:?}");
        same(b"");
        for k in names.keys() {
            same(k);
            for more in [0, 1, b'.', b'a', 255] {
                same(&[k, &[more][..]].concat());
            }
            let near = [0, 1, k.len() / 2, k.len() - 1];
            for at in near.into_iter().filter(|at| *at < k.len()) {
                same(&k[..at]);
                same(&k[at..]);
                for by in [1, 0x20, 0x80, 255] {
                    let mut k = k.clone();
                    k[at] = k[at].wrapping_add(by);
                    same(&k);
                }
            }
        }
    }

    fn check(names: &Reference) -> DomainTable {
        let file = build(names);
        assert_eq!(file, build(names), "same input, same bytes");
        let table = load(&file, names.len()).unwrap();
        assert_eq!(table.len(), names.len());
        assert_eq!(
            table.entries(),
            names.iter().map(|(k, v)| (k.clone(), *v)).collect::<Vec<_>>()
        );
        assert_eq!(
            table.max_rich_idx(),
            names.values().filter_map(|v| v.rich_idx()).max()
        );
        assert_eq!(
            table.memory_usage() as u64,
            crate::alloc::names_bytes(file.len() as u64)
        );
        agree(names, &table);
        table
    }

    const BLOCKED: Value = Value(1);

    fn rich(n: u32) -> Value {
        Value::new(Flags::B_EXACT | Flags::HAS_RICH, n)
    }

    #[test]
    fn build_and_read() {
        let mut w = DomainTableWriter::new();
        w.insert(b"com.example", BLOCKED).unwrap();
        w.insert(b"com.example.ads", Value(2)).unwrap();
        for again in [&b"com.example"[..], b"com.example.ads"] {
            assert!(matches!(w.insert(again, BLOCKED), Err(DomainsError::Order(_))));
        }
        assert!(matches!(w.insert(b"", BLOCKED), Err(DomainsError::Key)));
        assert!(matches!(w.insert(&[b'z'; 254], BLOCKED), Err(DomainsError::Key)));
        assert!(matches!(
            w.insert(b"z", Value(Value::DEFINED + 1)),
            Err(DomainsError::Value)
        ));
        assert_eq!(w.count(), 2);
        let file = w.finish().unwrap();
        let t = load(&file, 2).unwrap();
        assert_eq!(t.get(b"com.example"), Some(BLOCKED));
        assert_eq!(t.get(b"com.example.ads"), Some(Value(2)));
        assert_eq!(t.get(b"com.examplex"), None);
        assert_eq!(t.get(&[b'c'; 254]), None);
        for n in [0, 1, 3] {
            assert!(matches!(load(&file, n), Err(DomainsError::Count { .. })), "{n}");
        }
    }

    #[test]
    fn every_kind_of_input_builds() {
        check(&Reference::new());
        for len in [1, 7, 8, 9, 252, 253] {
            for byte in [0, b'a', 255] {
                check(&[(vec![byte; len], rich(u32::MAX))].into());
            }
        }
        // Every length of one name, each the start of the next: 253 shared lengths.
        check(&(1..=253).map(|n| (vec![b'a'; n], BLOCKED)).collect());
        // Every byte value, alone and after each other.
        let mut all: Reference = (0..=255).map(|b| (vec![b], BLOCKED)).collect();
        all.extend((0..=255).map(|b| (vec![255 - b, b, b], Value(2))));
        check(&all);
        // Every byte value in a name that nothing shortens.
        check(
            &(0..=255u8)
                .map(|b| ((0..253).map(|i| b.wrapping_add(i)).collect(), BLOCKED))
                .collect(),
        );
        // Around the ends of blocks.
        for n in [63, 64, 65, 127, 128, 129] {
            check(
                &(0..n)
                    .map(|i| (format!("com.n{i:03}").into_bytes(), BLOCKED))
                    .collect(),
            );
        }
    }

    #[test]
    fn rare_values_are_in_the_side_list() {
        for n in [254, 255, 256, 257, 2000u32] {
            // A frequent value, and `n` that occur once each.
            let names: Reference = (0..3 * n)
                .map(|i| {
                    let v = if i % 3 == 0 { rich(i / 3) } else { BLOCKED };
                    (format!("com.n{i:05}").into_bytes(), v)
                })
                .collect();
            let t = check(&names);
            assert_eq!(t.side_rows() as u32, (n + 1).saturating_sub(255), "{n}");
            assert_eq!(t.max_rich_idx(), Some(n - 1));
        }
    }

    #[test]
    fn agrees_with_a_reference_on_random_tables() {
        let mut r = Random(2046);
        let alphabets: [&[u8]; 5] = [
            b"ab",
            b"a.",
            &[0, 1, 255],
            b"abcdefghijklmnopqrstuvwxyz0123456789-.",
            {
                const ALL: [u8; 256] = {
                    let mut all = [0; 256];
                    let mut i = 0;
                    while i < 256 {
                        all[i] = i as u8;
                        i += 1;
                    }
                    all
                };
                &ALL
            },
        ];
        for alphabet in alphabets {
            for (rows, longest, values) in [
                (5, 3, 1),
                (200, 8, 3),
                (300, 20, 400),
                (700, 12, 2),
                (150, 253, 9),
            ] {
                let mut names = Reference::new();
                let mut stem = Vec::new();
                for _ in 0..rows {
                    // Half of the names continue a part of the name before, as names below one domain do.
                    let mut k = r.name(alphabet, longest);
                    if r.below(2) == 0 {
                        stem.truncate(r.below(longest));
                        stem.extend(&k);
                        stem.truncate(longest);
                        k.clone_from(&stem);
                    }
                    stem.clone_from(&k);
                    names.insert(k, Value(r.below(values) as u64 * 977));
                }
                check(&names);
            }
        }
    }

    /// Names as lists have them, enough for the symbols to be trained on a sample.
    fn listed(n: usize) -> Reference {
        let mut r = Random(7);
        let words = [
            "ads", "track", "cdn", "metrics", "static", "pixel", "x", "shop", "news", "img",
        ];
        let tops = ["com", "net", "org", "co.uk", "io"];
        let mut names = Reference::new();
        while names.len() < n {
            let top = tops[r.below(tops.len())];
            let (a, b) = (words[r.below(words.len())], words[r.below(words.len())]);
            let number = r.below(5000);
            let mut k = format!("{top}.{a}{number}{b}");
            if r.below(3) == 0 {
                k = format!("{k}.{}", words[r.below(words.len())]);
            }
            names.insert(k.into_bytes(), Value(1 + r.below(3) as u64));
        }
        names
    }

    /// File ids are hashes of the bytes, so they must be the same on every machine.
    #[test]
    fn the_same_names_give_the_same_bytes_everywhere() {
        let names = listed(20_000);
        let file = build(&names);
        assert_eq!(
            crate::bytes::object_id(&file),
            "cb32aa904cd67e1214cf9886d4ca473ab5ad8bc5ee831fca0bbe55b642628517"
        );
        assert!(file.len() < 6 * names.len(), "{} bytes", file.len());
        agree(&names, &load(&file, names.len()).unwrap());
    }

    /// A file put together by hand, so that single parts of it can be wrong.
    #[derive(Clone)]
    struct Parts {
        symbols: Vec<&'static [u8]>,
        headers: Vec<[u8; 3]>,
        values: Vec<u64>,
        offsets: Vec<u32>,
        side: Vec<(u32, u64)>,
        rows: Vec<u8>,
    }

    impl Parts {
        /// `a`, `ab` and `b`: the first two rows written out, the last with a header of the table.
        fn good() -> Parts {
            Parts {
                symbols: vec![b"a", b"b"],
                headers: vec![[0, 1, 0]],
                values: vec![1],
                offsets: vec![0],
                side: vec![(1, 5)],
                rows: vec![255, 0, 1, 0, 0, 255, 1, 1, 255, 1, 0, 1],
            }
        }
        fn load(&self, keys: u32) -> Result<DomainTable, DomainsError> {
            let mut f = b"PKDN".to_vec();
            f.extend(keys.to_le_bytes());
            for n in [self.symbols.len(), self.headers.len(), self.values.len()] {
                f.extend((n as u16).to_le_bytes());
            }
            f.extend((self.side.len() as u32).to_le_bytes());
            f.extend(self.symbols.iter().map(|s| s.len() as u8));
            f.extend(self.symbols.concat());
            f.extend(self.headers.concat());
            f.extend(self.values.iter().flat_map(|v| v.to_le_bytes()));
            f.extend(self.offsets.iter().flat_map(|v| v.to_le_bytes()));
            for (row, v) in &self.side {
                f.extend(row.to_le_bytes());
                f.extend(v.to_le_bytes());
            }
            f.extend(&self.rows);
            DomainTable::from_bytes(f, keys.into())
        }
    }

    #[test]
    fn wrong_files_are_refused() {
        let t = Parts::good().load(3).unwrap();
        for (k, v) in [
            ("a", Some(1)),
            ("ab", Some(5)),
            ("b", Some(1)),
            ("abb", None),
            ("c", None),
        ] {
            assert_eq!(t.get(k.as_bytes()), v.map(Value), "{k}");
        }
        type Edit = fn(&mut Parts);
        let wrong: [(&str, Edit); 27] = [
            ("symbol of no bytes", |p| p.symbols.push(b"")),
            ("symbol of nine bytes", |p| p.symbols.push(b"123456789")),
            ("257 symbols", |p| p.symbols = vec![b"a"; 257]),
            ("256 headers", |p| p.headers = vec![[0, 1, 0]; 256]),
            ("256 values", |p| p.values = vec![1; 256]),
            ("reserved bits in a value", |p| p.values[0] = Value::DEFINED + 1),
            ("reserved bits in the side list", |p| {
                p.side[0].1 = Value::DEFINED + 1
            }),
            ("block that starts elsewhere", |p| p.offsets[0] = 1),
            ("block too many", |p| p.offsets.push(0)),
            ("no blocks", |p| p.offsets.clear()),
            ("code without a symbol", |p| p.rows[11] = 2),
            ("header that is not there", |p| p.rows[10] = 1),
            ("value that is not there", |p| p.rows[3] = 1),
            ("value that is not there, in the table", |p| p.headers[0][2] = 1),
            ("row of no codes", |p| p.headers[0][1] = 0),
            ("unused header of no codes", |p| p.headers.push([0, 0, 0])),
            ("unused header with a value that is not there", |p| {
                p.headers.push([0, 1, 1])
            }),
            ("codes past the end", |p| p.headers[0][1] = 2),
            ("first row that shares", |p| p.rows[1] = 1),
            ("more shared than there is", |p| p.rows[6] = 2),
            ("the same name again", |p| p.rows[11] = 0),
            ("side list too long", |p| p.side.push((2, 5))),
            ("side list too short", |p| p.side.clear()),
            ("side list for another row", |p| p.side[0].0 = 2),
            ("a byte after the last row", |p| p.rows.push(0)),
            ("a byte less", |p| p.rows.truncate(11)),
            // `a`, `ab`, `b` is the table: here `ab` says it shares nothing with `a`.
            ("shared length that is not the longest", |p| {
                p.rows.splice(5..10, [255, 0, 2, 255, 0, 1]);
            }),
        ];
        for (what, edit) in wrong {
            let mut p = Parts::good();
            edit(&mut p);
            assert!(p.load(3).is_err(), "{what}");
        }
        for keys in [0, 1, 2, 4, 65] {
            assert!(Parts::good().load(keys).is_err(), "{keys} keys");
        }
        // More keys than a shard holds: refused before anything else is read.
        let keys = u32::try_from(MAX_SHARD_KEYS).unwrap() + 1;
        assert!(matches!(
            Parts::good().load(keys),
            Err(DomainsError::Count { .. })
        ));
    }

    #[test]
    fn names_past_the_longest_and_blocks_out_of_order_are_refused() {
        let long = |codes: u8| Parts {
            symbols: vec![b"aaaaaaaa", b"a"],
            headers: vec![],
            values: vec![1],
            offsets: vec![0],
            side: vec![],
            rows: [
                vec![255, 0, codes, 0],
                vec![0; 31],
                vec![1; usize::from(codes) - 31],
            ]
            .concat(),
        };
        assert_eq!(long(36).load(1).unwrap().get(&[b'a'; 253]), Some(BLOCKED));
        assert!(matches!(long(37).load(1), Err(DomainsError::Key)));
        let mut p = long(36);
        p.rows[4 + 35] = 0;
        assert!(matches!(p.load(1), Err(DomainsError::Key)));

        // 64 names `a`, `aa`, ..., and a second block with one name.
        let blocks = |second: &[u8]| {
            let mut p = Parts {
                symbols: vec![b"a", b"b"],
                headers: vec![],
                values: vec![1],
                offsets: vec![0, 64 * 5],
                side: vec![],
                rows: (0..64).flat_map(|i| [255, i, 1, 0, 0]).collect(),
            };
            p.rows.extend([255, 0, second.len() as u8, 0]);
            p.rows.extend(second);
            p.load(65)
        };
        assert!(blocks(&[1]).is_ok());
        assert!(blocks(&[0; 65]).is_ok());
        assert!(blocks(&[0; 64]).is_err(), "the last name again");
        assert!(blocks(&[0; 3]).is_err());
    }

    /// Whatever a changed file holds, it is refused, or every name in it is found with its value and
    /// nothing else is.
    #[test]
    fn a_changed_file_is_refused_or_consistent() {
        let mut names = listed(20);
        names.extend((0..258).map(|i| (format!("com.r{i:03}").into_bytes(), rich(i))));
        let good = build(&names);
        let mut accepted = 0;
        for at in 0..good.len() {
            for by in [0x01u8, 0x80, 0xff] {
                let mut file = good.clone();
                file[at] ^= by;
                if let Ok(t) = load(&file, names.len()) {
                    accepted += 1;
                    let held: Reference = t.entries().into_iter().collect();
                    assert_eq!(held.len(), names.len(), "at {at} ^ {by}");
                    for (k, v) in &held {
                        assert_eq!(t.get(k), Some(*v), "at {at} ^ {by}");
                    }
                    for k in names.keys() {
                        assert_eq!(t.get(k), held.get(k).copied(), "at {at} ^ {by}");
                    }
                }
            }
        }
        assert!(accepted > 0);
        for n in 0..good.len() {
            assert!(load(&good[..n], names.len()).is_err(), "cut at {n}");
        }
    }
}
