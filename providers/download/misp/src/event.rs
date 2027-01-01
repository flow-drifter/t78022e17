//! MISP's JSON: the event index ([`parse_index`]), the file names of its events ([`names`]) and
//! one event's attributes as a `plain` list ([`convert`]). A list in an answer is read an item at
//! a time ([`each`]), so memory holds what the module uses, up to a limit, not what a server sends.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{self, BufReader, Read};
use std::marker::PhantomData;

use jiff::Timestamp;
use serde::de::{Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};

/// The attribute types the module reads. A `domain` is the name and its subdomains, as MISP's
/// RPZ export reads it; a `hostname` the name alone; the `ip-*` types an address or CIDR. Of a
/// composite type the module reads the name or address, never the port.
pub const TYPES: &[&str] = &[
    "domain",
    "domain|ip",
    "hostname",
    "hostname|port",
    "ip-dst",
    "ip-dst|port",
    "ip-src",
    "ip-src|port",
];

/// The longest file name: a feed takes its file's name, and a feed name is at most 128
/// characters.
pub const MAX_NAME: usize = 128;

/// The most events an index may list. Every one is named, whichever become feeds.
pub const MAX_EVENTS: usize = 200_000;

/// The most attributes one event may have, its objects' included.
pub const MAX_ATTRIBUTES: usize = 1_000_000;

/// The longest line written, in bytes.
const MAX_LINE: usize = 1024;

/// ` [` + a UUID + `]`: what a name shared by several events gets after the first.
const SUFFIX_CHARS: usize = 39;

/// A value MISP writes as a string, a number or a boolean, depending on its version. Anything
/// else is read past, not kept.
#[derive(Clone, Debug, Default)]
enum Loose {
    Bool(bool),
    Int(i64),
    Str(String),
    #[default]
    Other,
}

impl<'de> Deserialize<'de> for Loose {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Loose;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a value")
            }
            fn visit_bool<E>(self, b: bool) -> Result<Loose, E> {
                Ok(Loose::Bool(b))
            }
            fn visit_i64<E>(self, n: i64) -> Result<Loose, E> {
                Ok(Loose::Int(n))
            }
            fn visit_u64<E>(self, n: u64) -> Result<Loose, E> {
                Ok(i64::try_from(n).map_or(Loose::Other, Loose::Int))
            }
            fn visit_f64<E>(self, _: f64) -> Result<Loose, E> {
                Ok(Loose::Other)
            }
            fn visit_str<E>(self, s: &str) -> Result<Loose, E> {
                Ok(Loose::Str(s.to_owned()))
            }
            fn visit_unit<E>(self) -> Result<Loose, E> {
                Ok(Loose::Other)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Loose, A::Error> {
                while a.next_element::<IgnoredAny>()?.is_some() {}
                Ok(Loose::Other)
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Loose, A::Error> {
                while a.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(Loose::Other)
            }
        }
        d.deserialize_any(V)
    }
}

impl Loose {
    fn int(&self) -> Option<i64> {
        match self {
            Loose::Int(n) => Some(*n),
            Loose::Str(s) => s.trim().parse().ok(),
            Loose::Bool(_) | Loose::Other => None,
        }
    }

    fn truthy(&self) -> bool {
        match self {
            Loose::Bool(b) => *b,
            Loose::Int(n) => *n != 0,
            Loose::Str(s) => matches!(s.trim(), "1" | "true"),
            Loose::Other => false,
        }
    }
}

/// Reads a list, giving `add` its first `max` items one at a time; past them they are only
/// counted. Returns how many there are.
fn each<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
    max: usize,
    add: impl FnMut(T),
) -> Result<usize, D::Error> {
    struct V<T, F>(usize, F, PhantomData<T>);
    impl<'de, T: Deserialize<'de>, F: FnMut(T)> Visitor<'de> for V<T, F> {
        type Value = usize;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a list")
        }
        fn visit_seq<A: SeqAccess<'de>>(mut self, mut a: A) -> Result<usize, A::Error> {
            let mut n = 0;
            while n < self.0 {
                let Some(item) = a.next_element()? else {
                    return Ok(n);
                };
                (self.1)(item);
                n += 1;
            }
            while a.next_element::<IgnoredAny>()?.is_some() {
                n += 1;
            }
            Ok(n)
        }
    }
    d.deserialize_seq(V(max, add, PhantomData))
}

fn invalid(why: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why)
}

/// `what` isn't MISP's JSON: what is wrong and where, without quoting it. serde's own messages
/// carry the value, which can be as long as the answer.
fn json_error(what: &str, e: serde_json::Error) -> io::Error {
    let kind = match e.classify() {
        serde_json::error::Category::Io => return e.into(),
        serde_json::error::Category::Data => "a value is missing or of the wrong type",
        serde_json::error::Category::Eof => "it ends too early",
        serde_json::error::Category::Syntax => "malformed JSON",
    };
    invalid(format!(
        "the {what} isn't MISP JSON: {kind} at line {}, column {}",
        e.line(),
        e.column()
    ))
}

/// One event of the index, as `/events/index` lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    /// The server's numeric id, when it gave one: orders events that share a title.
    pub id: Option<u64>,
    /// Lowercase.
    pub uuid: String,
    /// The event's title as a file name ([`title_name`]).
    pub info: String,
    /// When the event or any of its attributes last changed, in seconds since the epoch.
    pub timestamp: i64,
    pub published: bool,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Meta {
    id: Loose,
    uuid: Option<String>,
    info: Option<String>,
    timestamp: Loose,
    published: Loose,
}

/// MISP lists an event bare or wrapped in `{"Event": …}`, depending on its version. The wrapped
/// one counts where an item has both.
#[derive(Default, Deserialize)]
#[serde(default)]
struct IndexItem {
    #[serde(rename = "Event")]
    event: Option<Meta>,
    id: Loose,
    uuid: Option<String>,
    info: Option<String>,
    timestamp: Loose,
    published: Loose,
}

/// True for a UUID in its usual text form: the module puts it in a URL path.
pub fn is_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

/// The events of an `/events/index` answer, and how many it listed without a UUID or a
/// timestamp (skipped: they can't be fetched or compared). An answer that isn't such JSON, or
/// lists more than [`MAX_EVENTS`], is `InvalidData`.
pub fn parse_index<R: Read>(r: R) -> io::Result<(Vec<Event>, u64)> {
    let mut seen = BTreeSet::new();
    let mut events = Vec::new();
    let mut skipped = 0u64;
    let add = |item: IndexItem| {
        let m = item.event.unwrap_or(Meta {
            id: item.id,
            uuid: item.uuid,
            info: item.info,
            timestamp: item.timestamp,
            published: item.published,
        });
        let uuid = m.uuid.filter(|u| is_uuid(u));
        let (Some(mut uuid), Some(timestamp)) = (uuid, m.timestamp.int()) else {
            skipped = skipped.saturating_add(1);
            return;
        };
        uuid.make_ascii_lowercase();
        if !seen.insert(uuid.clone()) {
            skipped = skipped.saturating_add(1);
            return;
        }
        events.push(Event {
            id: m.id.int().and_then(|n| u64::try_from(n).ok()),
            uuid,
            info: title_name(&m.info.unwrap_or_default(), MAX_NAME),
            timestamp,
            published: m.published.truthy(),
        });
    };
    let mut de = serde_json::Deserializer::from_reader(BufReader::with_capacity(64 * 1024, r));
    let listed = each(&mut de, MAX_EVENTS, add)
        .and_then(|n| de.end().map(|()| n))
        .map_err(|e| json_error("event index", e))?;
    if listed > MAX_EVENTS {
        return Err(invalid(format!(
            "it lists {listed} events, and Picket reads at most {MAX_EVENTS} from one server; selecting fewer files doesn't change that, only an API key whose user sees fewer events does"
        )));
    }
    Ok((events, skipped))
}

/// An event title as a file name: control characters and runs of white space as one space,
/// `/` as `-` (a file name has no folders), cut to `max` characters.
pub fn title_name(info: &str, max: usize) -> String {
    let mut out = String::new();
    for word in info
        .split(|c: char| c.is_whitespace() || c.is_control())
        .filter(|w| !w.is_empty())
    {
        if !out.is_empty() {
            out.push(' ');
        }
        let word = word.chars().take(max.saturating_add(1));
        out.extend(word.map(|c| if c == '/' { '-' } else { c }));
        if out.chars().count() > max {
            break;
        }
    }
    match out.char_indices().nth(max) {
        Some((at, _)) => out.get(..at).unwrap_or_default().trim_end().to_string(),
        None => out,
    }
}

/// True when `name`, or what it has before a last `]`, ends in the UUID of another event than `own`.
/// Only that event gets such a name.
pub fn names_another(name: &str, own: &str) -> bool {
    let ends_in_other = |s: &str| {
        let end = s.len().checked_sub(own.len()).and_then(|at| s.get(at..));
        end.is_some_and(|end| is_uuid(end) && end != own)
    };
    ends_in_other(name) || name.strip_suffix(']').is_some_and(ends_in_other)
}

/// Each event's file name. An event that feeds follow keeps the name they know: `followed` holds the
/// UUID behind each of these names, none of which [`names_another`]. No other event gets such a name,
/// also when its own event is gone.
///
/// Any other event is named by its title ([`title_name`]), or by its UUID without one. Events that
/// share a title are ordered by id, then UUID: the first gets the title unless it is a followed name,
/// each other ` [<uuid>]` after it, so a new event with an old event's title leaves the old event's
/// file alone. A title that [`names_another`] gets the suffix too, so no title takes a name made here.
pub fn names(events: Vec<Event>, followed: &BTreeMap<String, String>) -> BTreeMap<String, Event> {
    let mut known: BTreeMap<&str, Vec<&String>> = BTreeMap::new();
    for (name, uuid) in followed {
        known.entry(uuid).or_default().push(name);
    }
    let mut out = BTreeMap::new();
    let mut groups: BTreeMap<String, Vec<Event>> = BTreeMap::new();
    let mut later = Vec::new();
    for e in events {
        let mut title = title_name(&e.info, MAX_NAME);
        if title.is_empty() {
            title.clone_from(&e.uuid);
        }
        if let Some(names) = known.get(e.uuid.as_str()) {
            // Several feeds can follow one event: each has its own name for it, and one is listed.
            if let Some(name) = names.iter().find(|n| ***n == title).or(names.first()) {
                out.insert((*name).clone(), e);
            }
        } else if followed.contains_key(&title) || names_another(&title, &e.uuid) {
            later.push((title, e));
        } else {
            groups.entry(title).or_default().push(e);
        }
    }
    for (title, mut group) in groups {
        group.sort_by(|a, b| (a.id.unwrap_or(u64::MAX), &a.uuid).cmp(&(b.id.unwrap_or(u64::MAX), &b.uuid)));
        let mut group = group.into_iter();
        if let Some(first) = group.next() {
            out.insert(title.clone(), first);
        }
        later.extend(group.map(|e| (title.clone(), e)));
    }
    for (title, e) in later {
        let base = title_name(&title, MAX_NAME - SUFFIX_CHARS);
        let name = if base.is_empty() {
            e.uuid.clone()
        } else {
            format!("{base} [{}]", e.uuid)
        };
        out.insert(name, e);
    }
    out
}

/// Which attributes a provider keeps; a change converts every event again.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Filter {
    /// Sorted, without duplicates.
    pub types: Vec<String>,
    pub to_ids_only: bool,
}

/// What one conversion read and wrote.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counts {
    /// Attributes in the event and its objects.
    pub attributes: u64,
    /// Attributes written as at least one line.
    pub kept: u64,
    /// Lines written, after removing duplicates (a `domain` writes two).
    pub lines: u64,
    pub deleted: u64,
    /// Of a type the provider doesn't keep.
    pub other_type: u64,
    /// Without the IDS flag, when only flagged attributes are kept.
    pub not_ids: u64,
    /// Empty, holding white space or control characters, or a composite without its `|`.
    pub unreadable: u64,
}

/// What [`convert`] found besides the lines.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Converted {
    /// The event's own UUID (lowercase) and timestamp, when it has them.
    pub uuid: Option<String>,
    pub timestamp: Option<i64>,
    pub counts: Counts,
}

#[derive(Deserialize)]
struct Doc {
    #[serde(rename = "Event")]
    event: Body,
}

#[derive(Deserialize)]
struct Body {
    #[serde(default)]
    uuid: Option<String>,
    #[serde(default)]
    timestamp: Loose,
    #[serde(default, rename = "Attribute", deserialize_with = "attributes")]
    attributes: Attrs,
    #[serde(default, rename = "Object", deserialize_with = "objects")]
    objects: Attrs,
}

#[derive(Deserialize)]
struct Obj {
    #[serde(default)]
    deleted: Loose,
    #[serde(default, rename = "Attribute", deserialize_with = "attributes")]
    attributes: Attrs,
}

/// One of [`TYPES`]. A name of its own, since serde's derive takes a `&str` field for one borrowed
/// from the answer.
type KnownType = &'static str;

#[derive(Default, Deserialize)]
#[serde(default)]
struct Attr {
    /// `None` for a type the module doesn't read.
    #[serde(rename = "type", deserialize_with = "known_type")]
    kind: Option<KnownType>,
    value: String,
    #[serde(deserialize_with = "flag")]
    to_ids: bool,
    #[serde(deserialize_with = "flag")]
    deleted: bool,
    #[serde(deserialize_with = "int")]
    timestamp: Option<i64>,
    #[serde(deserialize_with = "date")]
    first_seen: Option<Timestamp>,
}

fn known_type<'de, D: Deserializer<'de>>(d: D) -> Result<Option<KnownType>, D::Error> {
    let kind = String::deserialize(d)?;
    Ok(TYPES.iter().copied().find(|t| *t == kind))
}

fn flag<'de, D: Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    Ok(Loose::deserialize(d)?.truthy())
}

fn int<'de, D: Deserializer<'de>>(d: D) -> Result<Option<i64>, D::Error> {
    Ok(Loose::deserialize(d)?.int())
}

fn date<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Timestamp>, D::Error> {
    Ok(match Loose::deserialize(d)? {
        Loose::Str(s) => picket_provider_sdk::time::parse_rfc3339(s.trim()),
        _ => None,
    })
}

/// The attributes of an event, or of its objects, that any provider could keep; the others are
/// only counted. Past [`MAX_ATTRIBUTES`] none is kept: the event is refused.
#[derive(Default)]
struct Attrs {
    kept: Vec<Attr>,
    read: usize,
    deleted: u64,
    other_type: u64,
}

fn attributes<'de, D: Deserializer<'de>>(d: D) -> Result<Attrs, D::Error> {
    let mut all = Attrs::default();
    all.read = each(d, MAX_ATTRIBUTES, |a: Attr| {
        if a.deleted {
            all.deleted += 1;
        } else if a.kind.is_none() {
            all.other_type += 1;
        } else {
            all.kept.push(a);
        }
    })?;
    if all.read > MAX_ATTRIBUTES {
        all.kept = Vec::new();
    }
    Ok(all)
}

fn objects<'de, D: Deserializer<'de>>(d: D) -> Result<Attrs, D::Error> {
    let mut all = Attrs::default();
    each(d, usize::MAX, |o: Obj| {
        let mut of = o.attributes;
        all.read += of.read;
        if all.read > MAX_ATTRIBUTES {
            all.kept = Vec::new();
            return;
        }
        if o.deleted.truthy() {
            all.deleted += of.read as u64;
            return;
        }
        all.deleted += of.deleted;
        all.other_type += of.other_type;
        all.kept.append(&mut of.kept);
    })?;
    Ok(all)
}

/// The values an attribute gives: `(value, is a domain)`; `None` for a composite without its
/// `|`.
pub(crate) fn values<'a>(kind: &str, value: &'a str) -> Option<Vec<(&'a str, bool)>> {
    Some(match kind {
        "domain" => vec![(value, true)],
        "hostname" | "ip-dst" | "ip-src" => vec![(value, false)],
        "domain|ip" => {
            let (d, ip) = value.split_once('|')?;
            vec![(d, true), (ip, false)]
        }
        "hostname|port" | "ip-dst|port" | "ip-src|port" => vec![(value.rsplit_once('|')?.0, false)],
        _ => vec![],
    })
}

/// A value as a `plain` line, lowercase, without a trailing dot (a domain also without a
/// leading `*.` or `.`); `None` when the line format can't hold it. The feed's parser checks
/// that what's left is a name, address or CIDR.
pub(crate) fn clean(v: &str, domain: bool) -> Option<String> {
    let v = v.trim().trim_end_matches('.');
    // A value can be as long as the answer: not one is copied that is too long for a line.
    if v.len() > MAX_LINE {
        return None;
    }
    let mut v = v.to_lowercase();
    // A letter that is longer in lowercase leaves up to as much room unused.
    v.shrink_to_fit();
    if domain {
        let bare = v
            .strip_prefix("*.")
            .or_else(|| v.strip_prefix('.'))
            .map(str::to_string);
        if let Some(bare) = bare {
            v = bare;
        }
    }
    let unfit = v.is_empty()
        || v.len() > MAX_LINE
        // A leading U+FEFF is dropped by the line readers, so it could turn a value into a
        // comment or directive.
        || v.chars().any(|c| c.is_whitespace() || c.is_control() || c == '\u{feff}')
        || v.starts_with(['#', '!', ';']);
    (!unfit).then_some(v)
}

/// A time in seconds since the epoch, as MISP stamps events and attributes. None is before 1970.
pub fn stamp(seconds: i64) -> Option<Timestamp> {
    let t = Timestamp::from_second(seconds).ok()?;
    (t >= Timestamp::UNIX_EPOCH).then_some(t)
}

/// Reads an event (`{"Event": …}`, as `/events/view/<uuid>` answers) and writes the values of
/// the attributes `filter` keeps as a `plain` list, each under a `picket-first-seen` line with
/// its date (the attribute's `first_seen`, else its `timestamp`, which MISP shows beside it, else
/// the event's; the earliest of a value's attributes). `uuid` names the event in the list's first
/// comment. Nothing else goes in the list, so only a change of the values or their
/// dates changes it (the counts are in the provider's state). A document that isn't such JSON, or
/// has more than [`MAX_ATTRIBUTES`], is `InvalidData`.
pub fn convert<R: Read>(
    r: R,
    uuid: &str,
    filter: &Filter,
    mut write: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<Converted> {
    let doc: Doc = serde_json::from_reader(BufReader::with_capacity(64 * 1024, r))
        .map_err(|e| json_error("event", e))?;
    let ev = doc.event;
    let read = ev.attributes.read.saturating_add(ev.objects.read);
    if read > MAX_ATTRIBUTES {
        return Err(invalid(format!(
            "event {uuid} has {read} attributes, and Picket reads at most {MAX_ATTRIBUTES} from one event; split it on the MISP server"
        )));
    }
    let ev_ts = ev.timestamp.int();
    let ev_seen = ev_ts.and_then(stamp);
    let mut counts = Counts {
        attributes: read as u64,
        deleted: ev.attributes.deleted + ev.objects.deleted,
        other_type: ev.attributes.other_type + ev.objects.other_type,
        ..Counts::default()
    };
    let mut lines: BTreeMap<String, Option<Timestamp>> = BTreeMap::new();
    for a in ev.attributes.kept.into_iter().chain(ev.objects.kept) {
        let kind = a.kind.unwrap_or_default();
        if !filter.types.iter().any(|t| t == kind) {
            counts.other_type = counts.other_type.saturating_add(1);
            continue;
        }
        if filter.to_ids_only && !a.to_ids {
            counts.not_ids = counts.not_ids.saturating_add(1);
            continue;
        }
        let cleaned: Option<Vec<(String, bool)>> = values(kind, &a.value).and_then(|vs| {
            vs.into_iter()
                .map(|(v, domain)| clean(v, domain).map(|v| (v, domain)))
                .collect()
        });
        let Some(cleaned) = cleaned.filter(|vs| !vs.is_empty()) else {
            counts.unreadable = counts.unreadable.saturating_add(1);
            continue;
        };
        counts.kept = counts.kept.saturating_add(1);
        let own = a
            .first_seen
            .filter(|t| *t >= Timestamp::UNIX_EPOCH)
            .or_else(|| a.timestamp.and_then(stamp));
        let seen = own.or(ev_seen);
        for (v, domain) in cleaned {
            let subdomains = domain.then(|| format!("*.{v}"));
            for line in std::iter::once(v).chain(subdomains) {
                let at = lines.entry(line).or_insert(seen);
                *at = match (*at, seen) {
                    (Some(x), Some(y)) => Some(x.min(y)),
                    (x, y) => x.or(y),
                };
            }
        }
    }
    counts.lines = u64::try_from(lines.len()).unwrap_or(u64::MAX);
    // Oldest first, undated last, so each date is written once.
    let mut ordered: Vec<(Option<Timestamp>, String)> = lines.into_iter().map(|(l, t)| (t, l)).collect();
    ordered.sort_unstable_by(|(ta, la), (tb, lb)| (ta.is_none(), ta, la).cmp(&(tb.is_none(), tb, lb)));
    write(format!("# MISP event {uuid}, converted by picket\n").as_bytes())?;
    let mut current: Option<Option<Timestamp>> = None;
    for (t, line) in ordered {
        if current != Some(t) {
            match t {
                Some(t) => write(format!("# picket-first-seen: {t}\n").as_bytes())?,
                None => write(b"# picket-first-seen: none\n")?,
            }
            current = Some(t);
        }
        write(line.as_bytes())?;
        write(b"\n")?;
    }
    Ok(Converted {
        uuid: ev.uuid.map(|mut u| {
            u.make_ascii_lowercase();
            u
        }),
        timestamp: ev_ts,
        counts,
    })
}
