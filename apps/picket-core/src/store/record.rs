//! A stored entry: its fields, the section it belongs to, the order of a section, and its
//! encoding inside a block (decision 0003, Segment file).
//!
//! **Sections.** A segment keeps four runs of records. Which one a record is in follows from its
//! identity alone, so a parsed line and the stored record it matches are always in the same one:
//!
//! * [`Sect::Browser`]: browser rules;
//! * [`Sect::Addr`]: rules with an address range, in address order;
//! * [`Sect::Other`]: every other `dns` or `ip` rule that is not a plain blocking name: a kind
//!   other than `name`, an allow flag, or a value with a condition or an answer
//!   ([`has_conditions`]), so a scan for those reads no plain name;
//! * [`Sect::Plain`]: the rest, which is nearly all of a blocklist.
//!
//! **Order.** Within a section records are ordered by key bytes, then the rest of the identity
//! (rule type, kind, flags, value), then entry id; the address section orders by first and last
//! address before that. Equal identities are one entry's successive lives (closed, added again
//! under a new id).
//!
//! **Runs.** A record names runs (the one that added it, closed it, last listed it, dropped it).
//! In memory each is a [`RunRef`] with its time; in a block it is an index into the file's run
//! table, so a segment answers "when" without `feed_runs`, whose rows are kept for less long.

use std::cmp::Ordering;
use std::collections::HashMap;

use picket_rules::name::reverse_dotted;
use picket_rules::{Kind, RuleType};

use super::codec::{Reader, put_bytes, put_var, unzigzag, zigzag};
use super::{Result, corrupt};

/// The flag bits of the allow levels (`picket_rules::Flags::ALL_ALLOW`).
const ALLOW_FLAGS: u16 = 204;

/// A segment's sections, in file order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Sect {
    Plain,
    Other,
    Addr,
    Browser,
}

/// True when a stored record's `value_json` carries a `$dnsrewrite` payload.
pub fn has_dnsrewrite(value_json: &str) -> bool {
    value_json.contains("\"dnsrewrite\":")
}

/// True when a stored record's `value_json` carries a condition or an answer
/// ([`picket_rules::rule::RuleSpec::is_rich`]).
pub fn has_conditions(value_json: &str) -> bool {
    conditions(value_json).is_some() || has_dnsrewrite(value_json) || value_json.contains("\"hosts_ip\":")
}

/// The part of a stored record's `value_json` with its conditions: `$dnstype`, `$client`, `$ctag` and
/// `$denyallow`, which stand together ([`picket_rules::rule::RuleSpec`]), before an answer.
fn conditions(value_json: &str) -> Option<&str> {
    // Nearly every record has an empty value or only its text.
    if value_json.len() <= 2 {
        return None;
    }
    let at = [
        "\"dnstype\":",
        "\"client\":",
        "\"ctag\":",
        "\"denyallow\":",
        "\"denyallow_entities\":",
    ]
    .iter()
    // Nearly no rule has one, and `contains` is much faster than `find` at telling so.
    .find(|field| value_json.contains(**field))
    .and_then(|field| value_json.find(field))?;
    let rest = value_json.get(at..)?;
    rest.get(..rest.find("\"dnsrewrite\":").unwrap_or(rest.len()))
}

/// The bytes of what a stored record's conditions list: names, clients, tags and types, from the second
/// one on with its quotes and comma. A single short condition so counts by its value alone, and a long
/// list by about what it takes. `None` without conditions; `$denyallow=.*` is one that lists nothing.
pub fn condition_bytes(value_json: &str) -> Option<usize> {
    let text = conditions(value_json)?;
    let (mut bytes, mut listed, mut len, mut quoted) = (0usize, 0usize, 0usize, false);
    let mut rest = text.bytes().peekable();
    while let Some(b) = rest.next() {
        match b {
            b'"' => {
                // A text before a colon is a field's name.
                if quoted && rest.peek() != Some(&b':') {
                    bytes += len;
                    listed += 1;
                }
                (quoted, len) = (!quoted, 0);
            }
            b'\\' => {
                rest.next();
                len += 1;
            }
            _ if quoted => len += 1,
            // The number of a type.
            _ => bytes += usize::from(b.is_ascii_digit()),
        }
    }
    Some(bytes + 3 * listed.saturating_sub(1))
}

/// True when a stored record is a DNS rewrite (`HostMapping` or `$dnsrewrite`).
pub fn is_rewrite(kind: Kind, value_json: &str) -> bool {
    kind == Kind::HostMapping || has_dnsrewrite(value_json)
}

impl Sect {
    pub const ALL: [Sect; 4] = [Sect::Plain, Sect::Other, Sect::Addr, Sect::Browser];

    pub fn index(self) -> usize {
        match self {
            Sect::Plain => 0,
            Sect::Other => 1,
            Sect::Addr => 2,
            Sect::Browser => 3,
        }
    }

    pub fn from_index(i: u64) -> Option<Sect> {
        Sect::ALL.get(usize::try_from(i).ok()?).copied()
    }

    /// The section of a rule with this identity.
    pub fn of(rule_type: RuleType, kind: Kind, flags: u16, value_json: &str, has_addr: bool) -> Sect {
        if rule_type == RuleType::Browser {
            Sect::Browser
        } else if has_addr {
            Sect::Addr
        } else if kind != Kind::Name || flags & ALLOW_FLAGS != 0 || has_conditions(value_json) {
            Sect::Other
        } else {
            Sect::Plain
        }
    }
}

/// The stable code of a rule type in a store file.
pub fn type_code(t: RuleType) -> u8 {
    match t {
        RuleType::Dns => 0,
        RuleType::Ip => 1,
        RuleType::Browser => 2,
    }
}

pub fn type_of(code: u8) -> Option<RuleType> {
    Some(match code {
        0 => RuleType::Dns,
        1 => RuleType::Ip,
        2 => RuleType::Browser,
        _ => return None,
    })
}

/// The stable code of a kind in a store file.
pub fn kind_code(k: Kind) -> u8 {
    match k {
        Kind::Name => 0,
        Kind::HostMapping => 1,
        Kind::Pattern => 2,
        Kind::Regex => 3,
        Kind::IpLiteral => 4,
        Kind::IpRange => 5,
        Kind::Badfilter => 6,
        Kind::Network => 7,
        Kind::Cosmetic => 8,
        Kind::Procedural => 9,
        Kind::Scriptlet => 10,
        Kind::HtmlFilter => 11,
        Kind::CssInject => 12,
    }
}

pub fn kind_of(code: u8) -> Option<Kind> {
    Some(match code {
        0 => Kind::Name,
        1 => Kind::HostMapping,
        2 => Kind::Pattern,
        3 => Kind::Regex,
        4 => Kind::IpLiteral,
        5 => Kind::IpRange,
        6 => Kind::Badfilter,
        7 => Kind::Network,
        8 => Kind::Cosmetic,
        9 => Kind::Procedural,
        10 => Kind::Scriptlet,
        11 => Kind::HtmlFilter,
        12 => Kind::CssInject,
        _ => return None,
    })
}

/// A run a record names: its id and its time in microseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RunRef {
    pub id: u64,
    pub at: i64,
}

/// The last run that listed an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seen {
    /// The run that added it (a replace-mode entry, as `feed_entries.last_seen_run` held).
    First,
    /// Every listing run so far: the feed's newest one, whichever that is when it is asked.
    Every,
    /// This run.
    Run(RunRef),
}

/// An address range as stored: first and last address, 16 bytes each (IPv4 as IPv4-mapped).
pub type Addr = ([u8; 16], [u8; 16]);

/// What makes two lines the same entry, borrowed: the order of a section compares these.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ident<'a> {
    pub addr: Option<&'a Addr>,
    pub key: &'a [u8],
    pub rule_type: u8,
    pub kind: u8,
    pub flags: u16,
    pub value: &'a [u8],
}

impl Ident<'_> {
    /// The order of a section, without the id.
    pub fn order(&self, o: &Ident<'_>) -> Ordering {
        self.addr
            .cmp(&o.addr)
            .then_with(|| self.key.cmp(o.key))
            .then(self.rule_type.cmp(&o.rule_type))
            .then(self.kind.cmp(&o.kind))
            .then(self.flags.cmp(&o.flags))
            .then_with(|| self.value.cmp(o.value))
    }
}

/// One stored entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rec {
    pub id: u64,
    pub rule_type: RuleType,
    pub kind: Kind,
    pub key: String,
    pub flags: u16,
    pub value_json: String,
    /// The line as written.
    pub raw: String,
    pub line_no: Option<u64>,
    /// Its place among the feed's rules when that isn't its line's ([`super::place`]).
    pub place: Option<i64>,
    pub first_run: RunRef,
    /// The first-seen time when it is not the adding run's (a feed that dates its entries).
    pub first_seen: Option<i64>,
    /// The run that closed it.
    pub removed: Option<RunRef>,
    pub seen: Seen,
    /// The run that first no longer listed an aggregate-mode entry that is still open.
    pub dropped: Option<RunRef>,
    pub addr: Option<Addr>,
}

/// The place of line `line_no`. Places between two lines are for entries moved there.
pub const fn line_place(line_no: Option<u64>) -> i64 {
    const LAST: u64 = 1 << 30;
    match line_no {
        Some(n) if n < LAST => n.cast_signed() << 32,
        Some(_) => LAST.cast_signed() << 32,
        None => 0,
    }
}

impl Rec {
    /// Where it stands among the feed's rules.
    pub fn place(&self) -> i64 {
        self.place.unwrap_or_else(|| line_place(self.line_no))
    }

    pub fn sect(&self) -> Sect {
        Sect::of(
            self.rule_type,
            self.kind,
            self.flags,
            &self.value_json,
            self.addr.is_some(),
        )
    }

    pub fn ident(&self) -> Ident<'_> {
        Ident {
            addr: self.addr.as_ref(),
            key: self.key.as_bytes(),
            rule_type: type_code(self.rule_type),
            kind: kind_code(self.kind),
            flags: self.flags,
            value: self.value_json.as_bytes(),
        }
    }

    /// The order of a section: identity, then id.
    pub fn cmp_order(&self, o: &Rec) -> Ordering {
        self.ident().order(&o.ident()).then(self.id.cmp(&o.id))
    }

    pub fn is_open(&self) -> bool {
        self.removed.is_none()
    }

    /// The replay predicate: added at or before `run` and not closed at or before it.
    pub fn live_at(&self, run: u64) -> bool {
        self.first_run.id <= run && self.removed.is_none_or(|r| r.id > run)
    }

    /// The first-seen time in microseconds.
    pub fn first_seen_us(&self) -> i64 {
        self.first_seen.unwrap_or(self.first_run.at)
    }
}

/// What a block holds, one bit per property that at least one of its records has: a scan that
/// wants only such records skips the blocks without the bit.
pub mod feature {
    /// An allow flag.
    pub const ALLOW: u8 = 0x01;
    /// Kind `badfilter`.
    pub const BADFILTER: u8 = 0x02;
    /// A value with a condition or an answer.
    pub const CONDITION: u8 = 0x04;
    /// A value naming `denyallow_entities`.
    pub const ENTITY: u8 = 0x08;
    /// Kind `pattern` or `regex`.
    pub const PATTERN: u8 = 0x10;
    /// Kind `host_mapping`.
    pub const MAPPING: u8 = 0x20;
    /// Rule type `ip`.
    pub const IP: u8 = 0x40;
    /// Rule type `dns`.
    pub const DNS: u8 = 0x80;
}

impl Rec {
    /// True for an exception, or a `$badfilter` rule for one.
    pub fn allows(&self) -> bool {
        self.flags & ALLOW_FLAGS != 0
    }

    /// True for a rule for a pattern, or a `$badfilter` rule for one.
    pub fn for_pattern(&self) -> bool {
        let targets = |kind: &str| self.value_json.contains(kind);
        self.kind.is_pattern()
            || self.kind == Kind::Badfilter
                && (targets("\"target\":\"pattern\"") || targets("\"target\":\"regex\""))
    }

    /// The [`feature`] bits of this record.
    pub fn features(&self) -> u8 {
        let mut f = 0;
        if self.allows() {
            f |= feature::ALLOW;
        }
        match self.kind {
            Kind::Badfilter => f |= feature::BADFILTER,
            Kind::Pattern | Kind::Regex => f |= feature::PATTERN,
            Kind::HostMapping => f |= feature::MAPPING,
            _ => {}
        }
        if has_conditions(&self.value_json) {
            f |= feature::CONDITION;
        }
        if self.value_json.contains("\"denyallow_entities\"") {
            f |= feature::ENTITY;
        }
        match self.rule_type {
            RuleType::Ip => f |= feature::IP,
            RuleType::Dns => f |= feature::DNS,
            RuleType::Browser => {}
        }
        f
    }
}

// --- templates -----------------------------------------------------------------------------------
//
// Most lines of a list are the canonical spelling of their rule (`||name^`, a bare name, a hosts
// line), so a record stores a template number instead of the text. A number is chosen only when
// rendering it from the stored key gives back the exact bytes; anything else is stored verbatim.
// Reading renders the template or returns the text, so the round trip is exact by construction.

const VERBATIM: u8 = 0;

/// The text a name template spells the key as: the address itself for address kinds, else the
/// name the reversed key stands for.
fn template_name(kind: Kind, key: &str) -> String {
    if matches!(kind, Kind::IpLiteral | Kind::IpRange) {
        key.to_string()
    } else {
        reverse_dotted(key)
    }
}

/// The prefix and suffix template `t` puts around the name; `None` for [`VERBATIM`], the key
/// template and unknown numbers.
fn template_frame(t: u8) -> Option<(&'static str, &'static str)> {
    Some(match t {
        1 => ("||", "^"),
        2 => ("", ""),
        3 => ("0.0.0.0 ", ""),
        4 => ("127.0.0.1 ", ""),
        6 => ("@@||", "^"),
        7 => ("||", "^$important"),
        8 => (":: ", ""),
        _ => return None,
    })
}

/// The key itself as the line (a pattern, a browser rule, an address).
const TEMPLATE_KEY: u8 = 5;

fn render_raw(t: u8, kind: Kind, key: &str) -> Option<String> {
    if t == TEMPLATE_KEY {
        return Some(key.to_string());
    }
    let (pre, post) = template_frame(t)?;
    Some(format!("{pre}{}{post}", template_name(kind, key)))
}

/// The template that reproduces `raw` exactly, or [`VERBATIM`].
fn raw_template(kind: Kind, key: &str, raw: &str) -> u8 {
    if raw == key {
        return TEMPLATE_KEY;
    }
    // The first bytes of the line narrow the candidates before the name is spelled out.
    let candidates: &[u8] = match raw.as_bytes() {
        [b'|', b'|', ..] => &[1, 7],
        [b'@', b'@', ..] => &[6],
        [b'0', b'.', b'0', b'.', b'0', b'.', b'0', b' ', ..] => &[3, 2],
        [b'1', b'2', b'7', b'.', b'0', b'.', b'0', b'.', b'1', b' ', ..] => &[4, 2],
        [b':', b':', b' ', ..] => &[8],
        _ => &[2],
    };
    let mut name: Option<String> = None;
    for &t in candidates {
        let Some((pre, post)) = template_frame(t) else {
            continue;
        };
        let Some(mid) = raw.strip_prefix(pre).and_then(|r| r.strip_suffix(post)) else {
            continue;
        };
        if mid == name.get_or_insert_with(|| template_name(kind, key)).as_str() {
            return t;
        }
    }
    VERBATIM
}

const VALUE_EMPTY: u8 = 1;
const VALUE_PATTERN: u8 = 2;

/// The value template that reproduces `value_json` exactly from `raw`: the empty spec (`{}`), a
/// spec holding only the line itself as its AdGuard pattern (`{"pattern":"<raw>"}`, every plain
/// `||name^` line), or [`VERBATIM`].
fn value_template(raw: &str, value_json: &str) -> u8 {
    if value_json == "{}" {
        return VALUE_EMPTY;
    }
    let inner = value_json
        .strip_prefix("{\"pattern\":\"")
        .and_then(|v| v.strip_suffix("\"}"));
    if inner == Some(raw) && !raw.bytes().any(|b| b == b'"' || b == b'\\' || b < 0x20) {
        return VALUE_PATTERN;
    }
    VERBATIM
}

fn render_value(t: u8, raw: &str) -> Option<String> {
    match t {
        VALUE_EMPTY => Some("{}".to_string()),
        VALUE_PATTERN => Some(format!("{{\"pattern\":\"{raw}\"}}")),
        _ => None,
    }
}

// --- the run table -------------------------------------------------------------------------------

/// The runs a file's records name, in the order a writer met them.
#[derive(Default)]
pub struct RunTable {
    runs: Vec<RunRef>,
    index: HashMap<u64, u64>,
}

impl RunTable {
    /// The index of `run` in the table, added when new.
    pub fn index(&mut self, run: RunRef) -> u64 {
        if let Some(i) = self.index.get(&run.id) {
            return *i;
        }
        let i = self.runs.len() as u64;
        self.runs.push(run);
        self.index.insert(run.id, i);
        i
    }

    pub fn runs(&self) -> &[RunRef] {
        &self.runs
    }

    /// The table as a file part.
    pub fn encode(&self, out: &mut Vec<u8>) {
        put_var(out, self.runs.len() as u64);
        for r in &self.runs {
            put_var(out, r.id);
            out.extend_from_slice(&r.at.to_le_bytes());
        }
    }

    /// The runs of a table part.
    pub fn decode(part: &[u8]) -> Result<Vec<RunRef>> {
        let mut r = Reader::new(part);
        let n = r.var_usize()?;
        // Nine bytes at least per run: a count the part cannot hold is damage, not a size.
        if n > part.len() / 9 {
            return corrupt("run table count past its bytes");
        }
        let mut runs = Vec::with_capacity(n);
        for _ in 0..n {
            runs.push(RunRef {
                id: r.var()?,
                at: r.i64_le()?,
            });
        }
        if !r.is_empty() {
            return corrupt("run table has trailing bytes");
        }
        Ok(runs)
    }
}

// --- block encoding ------------------------------------------------------------------------------

const M_REMOVED: u8 = 0x01;
const M_FIRST_SEEN: u8 = 0x02;
const M_DROPPED: u8 = 0x04;
const M_SEEN_SHIFT: u8 = 3;
const M_SEEN_MASK: u8 = 0x18;
const M_PLACE: u8 = 0x40;
const M_KNOWN: u8 = M_REMOVED | M_FIRST_SEEN | M_DROPPED | M_SEEN_MASK | M_PLACE;
/// In the spool encoding only: the record has an address range.
const M_ADDR: u8 = 0x20;

const LAST_SAME: u8 = 0;
const LAST_EXPLICIT: u8 = 255;

/// What front-coding carries from one record of a block to the next. A block starts with an
/// empty one.
#[derive(Default)]
pub struct Prev {
    key: Vec<u8>,
    first: [u8; 16],
}

impl Prev {
    pub fn clear(&mut self) {
        self.key.clear();
        self.first = [0; 16];
    }

    pub(crate) fn shrink(&mut self) {
        self.key = Vec::new();
        self.first = [0; 16];
    }

    pub(crate) fn capacity_bytes(&self) -> usize {
        self.key.capacity()
    }
}

fn shared_len(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b).take_while(|(x, y)| x == y).count()
}

/// The low `bits` bits set.
fn low_mask(bits: u32) -> u128 {
    if bits >= 128 {
        u128::MAX
    } else {
        (1u128 << bits) - 1
    }
}

/// Appends `rec` to a block of section `sect`.
pub fn encode(rec: &Rec, sect: Sect, prev: &mut Prev, runs: &mut RunTable, out: &mut Vec<u8>) {
    if sect == Sect::Addr {
        let (first, last) = rec.addr.unwrap_or(([0; 16], [0; 16]));
        let shared = shared_len(&prev.first, &first);
        out.push(u8::try_from(shared).unwrap_or(0));
        out.extend_from_slice(&first[shared.min(16)..]);
        let (f, l) = (u128::from_be_bytes(first), u128::from_be_bytes(last));
        // A CIDR's last address is its first with the host bits set: one byte says how many.
        let host = (1..=128u32).find(|h| f & low_mask(*h) == 0 && l == f | low_mask(*h));
        match (l == f, host.and_then(|h| u8::try_from(h).ok())) {
            (true, _) => out.push(LAST_SAME),
            (false, Some(h)) => out.push(h),
            (false, None) => {
                out.push(LAST_EXPLICIT);
                out.extend_from_slice(&last);
            }
        }
        prev.first = first;
    }
    let key = rec.key.as_bytes();
    let shared = shared_len(&prev.key, key);
    put_var(out, shared as u64);
    put_bytes(out, &key[shared..]);
    prev.key.clear();
    prev.key.extend_from_slice(key);

    out.push((type_code(rec.rule_type) << 6) | kind_code(rec.kind));
    put_var(out, u64::from(rec.flags));
    put_var(out, rec.id);
    put_var(out, rec.line_no.map_or(0, |n| n.saturating_add(1)));
    put_var(out, runs.index(rec.first_run));

    let seen_mode = match rec.seen {
        Seen::First => 0u8,
        Seen::Every => 1,
        Seen::Run(_) => 2,
    };
    let mut mask = seen_mode << M_SEEN_SHIFT;
    if rec.removed.is_some() {
        mask |= M_REMOVED;
    }
    if rec.first_seen.is_some() {
        mask |= M_FIRST_SEEN;
    }
    if rec.dropped.is_some() {
        mask |= M_DROPPED;
    }
    if rec.place.is_some() {
        mask |= M_PLACE;
    }
    out.push(mask);
    if let Some(r) = rec.removed {
        put_var(out, runs.index(r));
    }
    if let Some(t) = rec.first_seen {
        put_var(out, zigzag(t.wrapping_sub(rec.first_run.at)));
    }
    if let Some(r) = rec.dropped {
        put_var(out, runs.index(r));
    }
    if let Seen::Run(r) = rec.seen {
        put_var(out, runs.index(r));
    }
    if let Some(p) = rec.place {
        put_var(out, zigzag(p));
    }

    let raw_t = raw_template(rec.kind, &rec.key, &rec.raw);
    out.push(raw_t);
    if raw_t == VERBATIM {
        put_bytes(out, rec.raw.as_bytes());
    }
    let value_t = value_template(&rec.raw, &rec.value_json);
    out.push(value_t);
    if value_t == VERBATIM {
        put_bytes(out, rec.value_json.as_bytes());
    }
}

fn text(b: &[u8]) -> Result<String> {
    String::from_utf8(b.to_vec()).or_else(|_| corrupt("record text is not UTF-8"))
}

fn run_at(runs: &[RunRef], r: &mut Reader<'_>) -> Result<RunRef> {
    let i = r.var_usize()?;
    runs.get(i)
        .copied()
        .map_or_else(|| corrupt("record names a run its file does not list"), Ok)
}

fn place_of(mask: u8, r: &mut Reader<'_>) -> Result<Option<i64>> {
    Ok(match mask & M_PLACE {
        0 => None,
        _ => Some(unzigzag(r.var()?)),
    })
}

/// Reads the next record of a block of section `sect`.
pub fn decode(r: &mut Reader<'_>, sect: Sect, prev: &mut Prev, runs: &[RunRef]) -> Result<Rec> {
    decode_if_ge(r, sect, prev, runs, &[])?
        .ok_or_else(|| super::StoreError::Corrupt("record lead compared below empty target".into()))
}

#[inline]
fn decode_addr_prefix(r: &mut Reader<'_>, prev: &mut Prev) -> Result<([u8; 16], [u8; 16])> {
    let shared = usize::from(r.u8()?);
    if shared > 16 {
        return corrupt("address shares more than it has");
    }
    let rest = r.bytes(16 - shared)?;
    let mut first = prev.first;
    first[shared..].copy_from_slice(rest);
    let f = u128::from_be_bytes(first);
    let last = match r.u8()? {
        LAST_SAME => first,
        LAST_EXPLICIT => r.array::<16>()?,
        h if h <= 128 => (f | low_mask(u32::from(h))).to_be_bytes(),
        _ => return corrupt("unknown address range code"),
    };
    prev.first = first;
    Ok((first, last))
}

#[inline]
fn skip_raw_and_value(r: &mut Reader<'_>, raw_t: u8) -> Result<()> {
    if raw_t == VERBATIM {
        if std::str::from_utf8(r.len_bytes()?).is_err() {
            return corrupt("record text is not UTF-8");
        }
    } else if raw_t != TEMPLATE_KEY && template_frame(raw_t).is_none() {
        return corrupt("unknown raw template");
    }
    let val_t = r.u8()?;
    if val_t == VERBATIM {
        if std::str::from_utf8(r.len_bytes()?).is_err() {
            return corrupt("record text is not UTF-8");
        }
    } else if !matches!(val_t, VALUE_EMPTY | VALUE_PATTERN) {
        return corrupt("unknown value template");
    }
    Ok(())
}

/// Reads the next record of a block of section `sect`, returning `Ok(None)` without heap
/// allocations when its lead (first address for `Sect::Addr`, else key) is strictly below
/// `target`. Full framing, run-index, template-code, and UTF-8 validation still run on skipped
/// records.
pub fn decode_if_ge(
    r: &mut Reader<'_>,
    sect: Sect,
    prev: &mut Prev,
    runs: &[RunRef],
    target: &[u8],
) -> Result<Option<Rec>> {
    let addr = if sect == Sect::Addr {
        Some(decode_addr_prefix(r, prev)?)
    } else {
        None
    };
    let shared = r.var_usize()?;
    if shared > prev.key.len() {
        return corrupt("key shares more than the previous key has");
    }
    let suffix = r.len_bytes()?;
    prev.key.truncate(shared);
    prev.key.extend_from_slice(suffix);
    let key_str = std::str::from_utf8(&prev.key).or_else(|_| corrupt("record text is not UTF-8"))?;
    let keep = match (&addr, sect) {
        (Some((first, _)), Sect::Addr) => first.as_slice() >= target,
        _ => prev.key.as_slice() >= target,
    };

    let tk = r.u8()?;
    let (Some(rule_type), Some(kind)) = (type_of(tk >> 6), kind_of(tk & 0x3f)) else {
        return corrupt("unknown rule type or kind");
    };
    let flags = u16::try_from(r.var()?).or_else(|_| corrupt("flags out of range"))?;
    let id = r.var()?;
    let line_no = r.var()?.checked_sub(1);
    let first_run = run_at(runs, r)?;
    let mask = r.u8()?;
    if mask & !M_KNOWN != 0 {
        return corrupt("unknown record field");
    }
    let removed = if mask & M_REMOVED != 0 {
        Some(run_at(runs, r)?)
    } else {
        None
    };
    let first_seen = if mask & M_FIRST_SEEN != 0 {
        Some(first_run.at.wrapping_add(unzigzag(r.var()?)))
    } else {
        None
    };
    let dropped = if mask & M_DROPPED != 0 {
        Some(run_at(runs, r)?)
    } else {
        None
    };
    let seen = match (mask & M_SEEN_MASK) >> M_SEEN_SHIFT {
        0 => Seen::First,
        1 => Seen::Every,
        2 => Seen::Run(run_at(runs, r)?),
        _ => return corrupt("unknown last-seen mode"),
    };
    let place = place_of(mask, r)?;
    let raw_t = r.u8()?;
    if !keep {
        skip_raw_and_value(r, raw_t)?;
        return Ok(None);
    }
    let key = key_str.to_owned();
    let raw = match raw_t {
        VERBATIM => text(r.len_bytes()?)?,
        t => render_raw(t, kind, &key).map_or_else(|| corrupt("unknown raw template"), Ok)?,
    };
    let value_json = match r.u8()? {
        VERBATIM => text(r.len_bytes()?)?,
        t => render_value(t, &raw).map_or_else(|| corrupt("unknown value template"), Ok)?,
    };
    Ok(Some(Rec {
        id,
        rule_type,
        kind,
        key,
        flags,
        value_json,
        raw,
        line_no,
        place,
        first_run,
        first_seen,
        removed,
        seen,
        dropped,
        addr,
    }))
}

// --- spool encoding ------------------------------------------------------------------------------
//
// A record on its own, for the temporary files of a run, a merge or a rebuild: every field in
// full, runs with their times, no table and no previous record to read it against.

fn put_run(out: &mut Vec<u8>, r: RunRef) {
    put_var(out, r.id);
    out.extend_from_slice(&r.at.to_le_bytes());
}

fn get_run(r: &mut Reader<'_>) -> Result<RunRef> {
    Ok(RunRef {
        id: r.var()?,
        at: r.i64_le()?,
    })
}

/// Appends `raw` using a template byte when exact, else [`VERBATIM`] and the raw bytes.
pub(super) fn encode_raw(kind: Kind, key: &str, raw: &str, out: &mut Vec<u8>) {
    let t = raw_template(kind, key, raw);
    out.push(t);
    if t == VERBATIM {
        put_bytes(out, raw.as_bytes());
    }
}

/// Reads a line encoded by [`encode_raw`].
pub(super) fn decode_raw(r: &mut Reader<'_>, kind: Kind, key: &str) -> Result<String> {
    let t = r.u8()?;
    if t == VERBATIM {
        text(r.len_bytes()?)
    } else {
        match render_raw(t, kind, key) {
            Some(s) => Ok(s),
            None => corrupt(format!("unknown raw template {t}")),
        }
    }
}

/// Appends `rec` in full to `out`, eliding canonical `raw` and `value_json` via exact templates.
pub fn encode_plain(rec: &Rec, out: &mut Vec<u8>) {
    out.push((type_code(rec.rule_type) << 6) | kind_code(rec.kind));
    put_bytes(out, rec.key.as_bytes());
    put_var(out, u64::from(rec.flags));
    encode_raw(rec.kind, &rec.key, &rec.raw, out);
    let vt = value_template(&rec.raw, &rec.value_json);
    out.push(vt);
    if vt == VERBATIM {
        put_bytes(out, rec.value_json.as_bytes());
    }
    put_var(out, rec.id);
    put_var(out, rec.line_no.map_or(0, |n| n.saturating_add(1)));
    put_run(out, rec.first_run);
    let seen_mode = match rec.seen {
        Seen::First => 0u8,
        Seen::Every => 1,
        Seen::Run(_) => 2,
    };
    let mut mask = seen_mode << M_SEEN_SHIFT;
    if rec.removed.is_some() {
        mask |= M_REMOVED;
    }
    if rec.first_seen.is_some() {
        mask |= M_FIRST_SEEN;
    }
    if rec.dropped.is_some() {
        mask |= M_DROPPED;
    }
    if rec.place.is_some() {
        mask |= M_PLACE;
    }
    if rec.addr.is_some() {
        mask |= M_ADDR;
    }
    out.push(mask);
    if let Some(r) = rec.removed {
        put_run(out, r);
    }
    if let Some(t) = rec.first_seen {
        out.extend_from_slice(&t.to_le_bytes());
    }
    if let Some(r) = rec.dropped {
        put_run(out, r);
    }
    if let Seen::Run(r) = rec.seen {
        put_run(out, r);
    }
    if let Some(p) = rec.place {
        put_var(out, zigzag(p));
    }
    if let Some((first, last)) = rec.addr {
        out.extend_from_slice(&first);
        out.extend_from_slice(&last);
    }
}

/// Reads a record [`encode_plain`] wrote.
pub fn decode_plain(r: &mut Reader<'_>) -> Result<Rec> {
    let tk = r.u8()?;
    let (Some(rule_type), Some(kind)) = (type_of(tk >> 6), kind_of(tk & 0x3f)) else {
        return corrupt("unknown rule type or kind");
    };
    let key = text(r.len_bytes()?)?;
    let flags = u16::try_from(r.var()?).or_else(|_| corrupt("flags out of range"))?;
    let raw = decode_raw(r, kind, &key)?;
    let vt = r.u8()?;
    let value_json = if vt == VERBATIM {
        text(r.len_bytes()?)?
    } else {
        match render_value(vt, &raw) {
            Some(s) => s,
            None => return corrupt(format!("unknown value template {vt}")),
        }
    };
    let id = r.var()?;
    let line_no = r.var()?.checked_sub(1);
    let first_run = get_run(r)?;
    let mask = r.u8()?;
    if mask & !(M_KNOWN | M_ADDR) != 0 {
        return corrupt("unknown record field");
    }
    let removed = if mask & M_REMOVED != 0 {
        Some(get_run(r)?)
    } else {
        None
    };
    let first_seen = if mask & M_FIRST_SEEN != 0 {
        Some(r.i64_le()?)
    } else {
        None
    };
    let dropped = if mask & M_DROPPED != 0 {
        Some(get_run(r)?)
    } else {
        None
    };
    let seen = match (mask & M_SEEN_MASK) >> M_SEEN_SHIFT {
        0 => Seen::First,
        1 => Seen::Every,
        2 => Seen::Run(get_run(r)?),
        _ => return corrupt("unknown last-seen mode"),
    };
    let place = place_of(mask, r)?;
    let addr = if mask & M_ADDR != 0 {
        Some((r.array::<16>()?, r.array::<16>()?))
    } else {
        None
    };
    Ok(Rec {
        id,
        rule_type,
        kind,
        key,
        flags,
        value_json,
        raw,
        line_no,
        place,
        first_run,
        first_seen,
        removed,
        seen,
        dropped,
        addr,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn run(id: u64) -> RunRef {
        RunRef {
            id,
            at: 1_795_000_000_000_000 + i64::try_from(id).unwrap() * 3_600_000_000,
        }
    }

    /// A plain blocking name as an adblock list writes it.
    pub(crate) fn name(id: u64, name: &str, first: u64) -> Rec {
        let raw = format!("||{name}^");
        Rec {
            id,
            rule_type: RuleType::Dns,
            kind: Kind::Name,
            key: reverse_dotted(name),
            flags: 3,
            value_json: format!("{{\"pattern\":\"{raw}\"}}"),
            raw,
            line_no: Some(id),
            place: None,
            first_run: run(first),
            first_seen: None,
            removed: None,
            seen: Seen::First,
            dropped: None,
            addr: None,
        }
    }

    pub(crate) fn cidr(id: u64, text: &str, first: u64) -> Rec {
        let r = picket_rules::ip::IpRange::parse(text).unwrap();
        Rec {
            id,
            rule_type: RuleType::Ip,
            kind: Kind::IpRange,
            key: text.to_string(),
            flags: 1,
            value_json: "{}".to_string(),
            raw: text.to_string(),
            line_no: Some(id),
            place: None,
            first_run: run(first),
            first_seen: None,
            removed: None,
            seen: Seen::First,
            dropped: None,
            addr: Some((r.first_bytes(), r.last_bytes())),
        }
    }

    fn round_trip(recs: &[Rec], sect: Sect) -> usize {
        let mut table = RunTable::default();
        let mut out = Vec::new();
        let mut prev = Prev::default();
        for r in recs {
            assert_eq!(r.sect(), sect, "{r:?}");
            encode(r, sect, &mut prev, &mut table, &mut out);
        }
        let mut part = Vec::new();
        table.encode(&mut part);
        let runs = RunTable::decode(&part).unwrap();
        let mut rd = Reader::new(&out);
        let mut prev = Prev::default();
        for want in recs {
            assert_eq!(&decode(&mut rd, sect, &mut prev, &runs).unwrap(), want);
        }
        assert!(rd.is_empty());
        out.len()
    }

    #[test]
    fn plain_names_round_trip_in_a_few_bytes() {
        let mut recs: Vec<Rec> = (0..200)
            .map(|i| name(1000 + i, &format!("ads{i:03}.example.com"), 7))
            .collect();
        recs.sort_by(Rec::cmp_order);
        let bytes = round_trip(&recs, Sect::Plain);
        // Front-coded key, templates for the line and the value: about ten bytes each.
        assert!(bytes < 200 * 14, "{bytes} bytes for 200 names");
    }

    #[test]
    fn every_optional_field_round_trips() {
        let mut a = name(5, "a.example", 3);
        a.removed = Some(run(9));
        a.first_seen = Some(run(3).at - 86_400_000_000 * 400);
        a.seen = Seen::Run(run(8));
        a.dropped = Some(run(8));
        a.line_no = None;
        let mut b = name(6, "a.example", 10);
        b.seen = Seen::Every;
        b.first_seen = Some(run(10).at + 1);
        b.raw = "a.example".to_string();
        b.value_json = "{}".to_string();
        let mut c = name(7, "b.example", 10);
        c.raw = "0.0.0.0 b.example".to_string();
        c.value_json = "{}".to_string();
        c.line_no = Some(u64::from(u32::MAX));
        let mut d = name(8, "c.example", 10);
        d.raw = "||C.Example^".to_string();
        d.value_json = "{\"pattern\":\"||C.Example^\"}".to_string();
        round_trip(&[a, b, c, d], Sect::Plain);
    }

    #[test]
    fn other_and_browser_rules_round_trip() {
        let mut allow = name(1, "ok.example", 2);
        allow.flags = 4;
        allow.raw = "@@||ok.example^".to_string();
        allow.value_json = "{\"pattern\":\"@@||ok.example^\"}".to_string();
        let mut imp = name(2, "bad.example", 2);
        imp.raw = "||bad.example^$important".to_string();
        imp.value_json = "{\"pattern\":\"||bad.example^$important\",\"dnsrewrite\":{\"x\":1}}".to_string();
        let pattern = Rec {
            kind: Kind::Pattern,
            key: "ads*.example.".to_string(),
            raw: "ads*.example.".to_string(),
            value_json: "{}".to_string(),
            ..name(3, "x", 2)
        };
        let regex = Rec {
            kind: Kind::Regex,
            key: "/^ad[0-9]+\\./".to_string(),
            raw: "/^ad[0-9]+\\./$dnstype=A".to_string(),
            value_json: "{\"dnstype\":{\"types\":[1]}}".to_string(),
            ..name(4, "x", 2)
        };
        round_trip(&[allow, imp, pattern, regex], Sect::Other);

        let cosmetic = Rec {
            rule_type: RuleType::Browser,
            kind: Kind::Cosmetic,
            key: "example.com##.ad".to_string(),
            raw: "example.com##.ad".to_string(),
            flags: 0,
            value_json: "{}".to_string(),
            ..name(9, "x", 2)
        };
        round_trip(&[cosmetic], Sect::Browser);
    }

    #[test]
    fn address_rules_round_trip_with_their_ranges() {
        let mut recs = vec![
            cidr(1, "10.0.0.0/8", 2),
            cidr(2, "10.1.2.3", 2),
            cidr(3, "192.0.2.0/24", 2),
            cidr(4, "2001:db8::/32", 2),
            cidr(5, "2001:db8::1", 2),
            cidr(6, "0.0.0.0/0", 2),
            cidr(7, "::/0", 2),
        ];
        // A range that is no CIDR keeps its last address in full.
        let mut odd = cidr(8, "10.0.0.5", 2);
        odd.addr = odd.addr.map(|(f, mut l)| {
            l[15] = 9;
            (f, l)
        });
        recs.push(odd);
        let mut literal = cidr(9, "1.2.3.4", 2);
        literal.kind = Kind::IpLiteral;
        literal.raw = "||1.2.3.4^".to_string();
        literal.value_json = "{\"pattern\":\"||1.2.3.4^\"}".to_string();
        recs.push(literal);
        recs.sort_by(Rec::cmp_order);
        round_trip(&recs, Sect::Addr);
    }

    /// The bytes the range of an address rule takes at the start of a block.
    fn range_bytes(rec: &Rec) -> Vec<u8> {
        let mut out = Vec::new();
        encode(
            rec,
            Sect::Addr,
            &mut Prev::default(),
            &mut RunTable::default(),
            &mut out,
        );
        let first = 1 + 16 - usize::from(out[0]);
        let last = if out[first] == LAST_EXPLICIT { 17 } else { 1 };
        out[..first + last].to_vec()
    }

    #[test]
    fn the_range_of_an_address_rule_is_these_bytes() {
        // The first address without the bytes it shares with the previous one (all zeros at the
        // start of a block), then one byte for the last: 0 the same address, 1 to 128 the
        // first with that many host bits set, 255 the address in full.
        let v4 = |text: &str| range_bytes(&cidr(1, text, 2));
        assert_eq!(v4("10.1.2.3"), [10, 0xff, 0xff, 10, 1, 2, 3, 0]);
        assert_eq!(v4("10.0.0.0/8"), [10, 0xff, 0xff, 10, 0, 0, 0, 24]);
        assert_eq!(v4("10.1.2.3/32"), [10, 0xff, 0xff, 10, 1, 2, 3, 0]);
        assert_eq!(v4("10.1.2.2/31"), [10, 0xff, 0xff, 10, 1, 2, 2, 1]);
        assert_eq!(v4("0.0.0.0/0"), [10, 0xff, 0xff, 0, 0, 0, 0, 32]);
        assert_eq!(v4("::1"), [15, 1, 0]);
        assert_eq!(v4("::/0"), [16, 128]);
        let mut six = vec![0, 0x20, 0x01, 0x0d, 0xb8];
        six.extend_from_slice(&[0; 12]);
        six.push(96);
        assert_eq!(v4("2001:db8::/32"), six);
        let mut odd = cidr(1, "10.0.0.5", 2);
        odd.addr = odd.addr.map(|(f, mut l)| {
            l[15] = 9;
            (f, l)
        });
        let mut explicit = vec![10, 0xff, 0xff, 10, 0, 0, 5, 255];
        explicit.extend_from_slice(&[0; 10]);
        explicit.extend_from_slice(&[0xff, 0xff, 10, 0, 0, 9]);
        assert_eq!(range_bytes(&odd), explicit);

        // No other code is a range.
        for code in 129..=254u8 {
            let mut prev = Prev::default();
            let err = decode(&mut Reader::new(&[16, code, 0, 0]), Sect::Addr, &mut prev, &[]).unwrap_err();
            assert!(err.is_corrupt());
        }
    }

    #[test]
    fn the_spool_encoding_round_trips_every_field() {
        let mut a = name(5, "a.example", 3);
        a.removed = Some(run(9));
        a.first_seen = Some(run(3).at - 86_400_000_000 * 400);
        a.seen = Seen::Run(run(8));
        a.dropped = Some(run(8));
        a.line_no = None;
        let mut b = cidr(6, "2001:db8::/32", 10);
        b.seen = Seen::Every;
        let mut c = name(u64::MAX, "c.example", 10);
        c.line_no = Some(u64::MAX - 1);
        let mut out = Vec::new();
        for r in [&a, &b, &c] {
            encode_plain(r, &mut out);
        }
        let mut rd = Reader::new(&out);
        for want in [&a, &b, &c] {
            assert_eq!(&decode_plain(&mut rd).unwrap(), want);
        }
        assert!(rd.is_empty());
        for n in 0..out.len() {
            let mut rd = Reader::new(&out[..n]);
            let whole = (0..3).all(|_| decode_plain(&mut rd).is_ok());
            assert!(!whole, "cut at {n}");
        }
    }

    #[test]
    fn spool_encoding_handles_every_raw_and_value_template_and_verbatim() {
        let recs = vec![
            // Template 1 (||name^) + VALUE_PATTERN
            name(1, "adblock.example.com", 1),
            // Template 2 (bare name) + VALUE_EMPTY
            {
                let mut r = name(2, "bare.example.com", 1);
                r.raw = "bare.example.com".to_string();
                r.value_json = "{}".to_string();
                r
            },
            // Template 3 (0.0.0.0 name) + VALUE_EMPTY
            {
                let mut r = name(3, "hosts0.example.com", 1);
                r.raw = "0.0.0.0 hosts0.example.com".to_string();
                r.value_json = "{}".to_string();
                r
            },
            // Template 4 (127.0.0.1 name) + VALUE_EMPTY
            {
                let mut r = name(4, "hosts127.example.com", 1);
                r.raw = "127.0.0.1 hosts127.example.com".to_string();
                r.value_json = "{}".to_string();
                r
            },
            // Template 5 (TEMPLATE_KEY) for CIDR / browser / pattern
            cidr(5, "198.51.100.0/24", 1),
            // Template 6 (@@||name^) + VALUE_PATTERN
            {
                let mut r = name(6, "allow.example.com", 1);
                r.flags = 4;
                r.raw = "@@||allow.example.com^".to_string();
                r.value_json = "{\"pattern\":\"@@||allow.example.com^\"}".to_string();
                r
            },
            // Template 7 (||name^$important) + VALUE_PATTERN
            {
                let mut r = name(7, "imp.example.com", 1);
                r.raw = "||imp.example.com^$important".to_string();
                r.value_json = "{\"pattern\":\"||imp.example.com^$important\"}".to_string();
                r
            },
            // Template 8 (:: name) + VALUE_EMPTY
            {
                let mut r = name(8, "v6hosts.example.com", 1);
                r.raw = ":: v6hosts.example.com".to_string();
                r.value_json = "{}".to_string();
                r
            },
            // VERBATIM raw (mixed case / comment / extra modifiers) + VERBATIM value_json
            {
                let mut r = name(9, "verb.example.com", 1);
                r.raw = "||VERB.Example.com^$dnsrewrite=1.2.3.4 # note".to_string();
                r.value_json = "{\"pattern\":\"||VERB.Example.com^$dnsrewrite=1.2.3.4\",\"dnsrewrite\":{\"a\":\"1.2.3.4\"}}".to_string();
                r
            },
            // IpLiteral with ||ip^ template
            {
                let mut r = cidr(10, "192.0.2.42", 1);
                r.kind = Kind::IpLiteral;
                r.raw = "||192.0.2.42^".to_string();
                r.value_json = "{\"pattern\":\"||192.0.2.42^\"}".to_string();
                r
            },
        ];
        let mut out = Vec::new();
        for r in &recs {
            encode_plain(r, &mut out);
        }
        let mut rd = Reader::new(&out);
        for want in &recs {
            assert_eq!(&decode_plain(&mut rd).unwrap(), want);
        }
        assert!(rd.is_empty());

        // For 50 canonical adblock names, template-encoded plain bytes stay compact.
        let canonical: Vec<Rec> = (0..50)
            .map(|i| name(100 + i, &format!("tracker-{i:04}.ads.example.com"), 2))
            .collect();
        let mut canon_out = Vec::new();
        let mut canon_text = 0usize;
        for r in &canonical {
            canon_text += r.key.len() + r.raw.len() + r.value_json.len();
            encode_plain(r, &mut canon_out);
        }
        assert!(
            canon_out.len() * 2 < canon_text,
            "expected template spool encoding ({}) to be < half of key+raw+value_json ({})",
            canon_out.len(),
            canon_text
        );
        // Reject unknown template tags cleanly.
        let bad = [99u8];
        assert!(decode_raw(&mut Reader::new(&bad), Kind::Name, "com.example").is_err());
    }

    /// A rule's conditions count by what they list, without its own text and what it answers.
    #[test]
    fn conditions_count_by_what_they_list() {
        for (line, bytes) in [
            ("||a.example^", None),
            ("||a.example^$dnsrewrite=192.0.2.1", None),
            ("||a.example^$client=kids", Some(4)),
            ("||a.much.longer.example^$client=kids", Some(4)),
            ("||a.example^$client=kids,dnsrewrite=192.0.2.1", Some(4)),
            ("||a.example^$dnstype=A", Some(1)),
            ("||a.example^$denyallow=b.example", Some(9)),
            // `b.example","c.example`
            ("||a.example^$denyallow=b.example|c.example", Some(21)),
            ("||a.example^$denyallow=b.example,client=kids", Some(16)),
            ("||a.example^$denyallow=.*", Some(0)),
            // Quotes within a client's name end nothing.
            (r#"||a.example^$client='a"b":c'|kids"#, Some(13)),
        ] {
            let items = picket_rules::classify::classify_adblock_line(line, false);
            let picket_rules::classify::Line::Items(items) = items else {
                panic!("{line}");
            };
            let value = items.iter().find_map(|i| match i {
                picket_rules::classify::Item::Rule(r) => Some(r.value_json()),
                _ => None,
            });
            let value = value.unwrap_or_else(|| panic!("{line} is no rule"));
            assert_eq!(condition_bytes(&value), bytes, "{line}: {value}");
            assert_eq!(
                has_conditions(&value),
                bytes.is_some() || value.contains("dnsrewrite"),
                "{value}"
            );
        }
    }

    #[test]
    fn sections_follow_the_identity() {
        let plain = name(1, "a.example", 1);
        assert_eq!(plain.sect(), Sect::Plain);
        let mut allow = plain.clone();
        allow.flags = 8;
        assert_eq!(allow.sect(), Sect::Other);
        let mut rewrite = plain.clone();
        rewrite.value_json = "{\"dnsrewrite\":{}}".to_string();
        assert_eq!(rewrite.sect(), Sect::Other);
        let mut entity = plain.clone();
        entity.value_json = "{\"denyallow_entities\":[\"x\"]}".to_string();
        assert_eq!(entity.sect(), Sect::Other);
        let mut mapping = plain.clone();
        mapping.kind = Kind::HostMapping;
        assert_eq!(mapping.sect(), Sect::Other);
        let mut client = plain.clone();
        client.value_json = "{\"client\":{\"names\":[\"x\"]}}".to_string();
        assert_eq!(client.sect(), Sect::Other);
        let mut text = plain.clone();
        text.value_json = "{\"pattern\":\"||a.example^\"}".to_string();
        assert_eq!(text.sect(), Sect::Plain);
        assert_eq!(cidr(2, "10.0.0.0/8", 1).sect(), Sect::Addr);
    }

    #[test]
    fn damaged_records_are_errors() {
        let mut table = RunTable::default();
        let mut out = Vec::new();
        let mut prev = Prev::default();
        let mut rec = name(77, "ads.example.com", 4);
        rec.removed = Some(run(6));
        encode(&rec, Sect::Plain, &mut prev, &mut table, &mut out);
        let runs = table.runs().to_vec();
        // Every truncation fails; no flip of a byte panics, whatever it decodes to.
        for n in 0..out.len() {
            let mut prev = Prev::default();
            assert!(decode(&mut Reader::new(&out[..n]), Sect::Plain, &mut prev, &runs).is_err());
        }
        for i in 0..out.len() {
            for bit in 0..8 {
                let mut bad = out.clone();
                bad[i] ^= 1 << bit;
                let mut prev = Prev::default();
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "fuzz/robustness test checks no-panic behavior; decode outcome is irrelevant"
                )]
                let _ = decode(&mut Reader::new(&bad), Sect::Plain, &mut prev, &runs);
            }
        }
        // A run index past the table.
        let mut prev = Prev::default();
        assert!(decode(&mut Reader::new(&out), Sect::Plain, &mut prev, &runs[..1]).is_err());
        assert!(RunTable::decode(&[200, 1, 2]).is_err());
    }

    #[test]
    fn decode_if_ge_rejects_corrupt_framing_and_utf8_in_skipped_records() {
        let mut table = RunTable::default();
        let mut raw_rec = name(1, "a.example", 4);
        // Verbatim raw & verbatim value_json so we can corrupt UTF-8 and template codes directly.
        raw_rec.raw = "||A.EXAMPLE^ # comment".to_string();
        raw_rec.value_json = "{\"note\":\"ok\"}".to_string();
        let target_rec = name(2, "z.example", 4);

        let mut encoded = Vec::new();
        let mut prev = Prev::default();
        encode(&raw_rec, Sect::Plain, &mut prev, &mut table, &mut encoded);
        let first_len = encoded.len();
        encode(&target_rec, Sect::Plain, &mut prev, &mut table, &mut encoded);
        let runs = table.runs().to_vec();

        // Sanity: valid buffer skips first record and decodes second.
        {
            let mut r = Reader::new(&encoded);
            let mut p = Prev::default();
            assert!(
                decode_if_ge(&mut r, Sect::Plain, &mut p, &runs, b"example.z")
                    .unwrap()
                    .is_none()
            );
            assert_eq!(r.pos(), first_len);
            let second = decode_if_ge(&mut r, Sect::Plain, &mut p, &runs, b"example.z")
                .unwrap()
                .unwrap();
            assert_eq!(second, target_rec);
        }

        // 1. Corrupt UTF-8 inside the skipped record's verbatim raw text.
        {
            let mut bad = encoded.clone();
            let pos = bad[..first_len].windows(7).position(|w| w == b"comment").unwrap();
            bad[pos] = 0xFF;
            let mut r = Reader::new(&bad);
            let mut p = Prev::default();
            let err = decode_if_ge(&mut r, Sect::Plain, &mut p, &runs, b"example.z").unwrap_err();
            assert!(err.is_corrupt(), "{err}");
        }

        // 2. Corrupt UTF-8 inside the skipped record's verbatim value_json.
        {
            let mut bad = encoded.clone();
            let pos = bad[..first_len].windows(4).position(|w| w == b"note").unwrap();
            bad[pos] = 0xFF;
            let mut r = Reader::new(&bad);
            let mut p = Prev::default();
            let err = decode_if_ge(&mut r, Sect::Plain, &mut p, &runs, b"example.z").unwrap_err();
            assert!(err.is_corrupt(), "{err}");
        }

        // 3. Unknown value template code on the skipped record (last byte of a template-encoded value).
        {
            let mut t2 = RunTable::default();
            let mut enc2 = Vec::new();
            let mut p2 = Prev::default();
            encode(&name(1, "a.example", 4), Sect::Plain, &mut p2, &mut t2, &mut enc2);
            let r2 = t2.runs().to_vec();
            let last = enc2.len() - 1;
            enc2[last] = 250; // unknown value template
            let mut r = Reader::new(&enc2);
            let mut p = Prev::default();
            let err = decode_if_ge(&mut r, Sect::Plain, &mut p, &r2, b"example.z").unwrap_err();
            assert!(err.is_corrupt(), "{err}");

            // Unknown raw template code (one byte before value template for templated plain record).
            let mut enc3 = Vec::new();
            let mut p3 = Prev::default();
            encode(&name(1, "a.example", 4), Sect::Plain, &mut p3, &mut t2, &mut enc3);
            let raw_t_pos = enc3.len() - 2;
            enc3[raw_t_pos] = 250;
            let mut r = Reader::new(&enc3);
            let mut p = Prev::default();
            let err = decode_if_ge(&mut r, Sect::Plain, &mut p, &r2, b"example.z").unwrap_err();
            assert!(err.is_corrupt(), "{err}");
        }

        // 4. Truncated framing in skipped record.
        for cut in 0..first_len {
            let mut r = Reader::new(&encoded[..cut]);
            let mut p = Prev::default();
            assert!(
                decode_if_ge(&mut r, Sect::Plain, &mut p, &runs, b"example.z").is_err(),
                "cut at {cut}"
            );
        }
    }
}
