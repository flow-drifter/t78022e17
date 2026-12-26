//! MISP's JSON: the event index ([`parse_index`]), the file names of its events ([`names`]) and
//! one event's attributes as a `plain` list ([`convert`]).

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufReader, Read};

use jiff::Timestamp;
use serde::de::IgnoredAny;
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

/// ` [` + a UUID + `]`: what a name shared by several events gets after the first.
const SUFFIX_CHARS: usize = 39;

/// A value MISP writes as a string, a number or a boolean, depending on its version.
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
enum Loose {
    Bool(bool),
    Int(i64),
    Str(String),
    Other(IgnoredAny),
}

impl Loose {
    fn int(&self) -> Option<i64> {
        match self {
            Loose::Int(n) => Some(*n),
            Loose::Str(s) => s.trim().parse().ok(),
            Loose::Bool(_) | Loose::Other(_) => None,
        }
    }

    fn truthy(&self) -> bool {
        match self {
            Loose::Bool(b) => *b,
            Loose::Int(n) => *n != 0,
            Loose::Str(s) => matches!(s.trim(), "1" | "true"),
            Loose::Other(_) => false,
        }
    }
}

fn truthy(v: Option<&Loose>) -> bool {
    v.is_some_and(Loose::truthy)
}

/// One event of the index, as `/events/index` lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    /// The server's numeric id, when it gave one: orders events that share a title.
    pub id: Option<u64>,
    /// Lowercase.
    pub uuid: String,
    /// The event's title.
    pub info: String,
    /// When the event or any of its attributes last changed, in seconds since the epoch.
    pub timestamp: i64,
    pub published: bool,
}

#[derive(Deserialize)]
struct Meta {
    #[serde(default)]
    id: Option<Loose>,
    #[serde(default)]
    uuid: Option<String>,
    #[serde(default)]
    info: Option<String>,
    #[serde(default)]
    timestamp: Option<Loose>,
    #[serde(default)]
    published: Option<Loose>,
}

/// MISP lists an event bare or wrapped in `{"Event": …}`, depending on its version.
#[derive(Deserialize)]
#[serde(untagged)]
enum IndexItem {
    Wrapped {
        #[serde(rename = "Event")]
        event: Meta,
    },
    Flat(Meta),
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
/// timestamp (skipped: they can't be fetched or compared). An answer that isn't such JSON is
/// `InvalidData`.
pub fn parse_index<R: Read>(r: R) -> io::Result<(Vec<Event>, u64)> {
    let items: Vec<IndexItem> =
        serde_json::from_reader(BufReader::with_capacity(64 * 1024, r)).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("the event index isn't MISP JSON: {e}"),
            )
        })?;
    let mut seen = BTreeSet::new();
    let mut events = Vec::with_capacity(items.len());
    let mut skipped = 0u64;
    for item in items {
        let m = match item {
            IndexItem::Wrapped { event } | IndexItem::Flat(event) => event,
        };
        let uuid = m.uuid.as_deref().map(str::to_ascii_lowercase);
        let timestamp = m.timestamp.as_ref().and_then(Loose::int);
        let (Some(uuid), Some(timestamp)) = (uuid, timestamp) else {
            skipped = skipped.saturating_add(1);
            continue;
        };
        if !is_uuid(&uuid) || !seen.insert(uuid.clone()) {
            skipped = skipped.saturating_add(1);
            continue;
        }
        events.push(Event {
            id: m
                .id
                .as_ref()
                .and_then(Loose::int)
                .and_then(|n| u64::try_from(n).ok()),
            uuid,
            info: m.info.unwrap_or_default(),
            timestamp,
            published: truthy(m.published.as_ref()),
        });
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
        out.push_str(&word.replace('/', "-"));
    }
    match out.char_indices().nth(max) {
        Some((at, _)) => out.get(..at).unwrap_or_default().trim_end().to_string(),
        None => out,
    }
}

/// Each event's file name: its title ([`title_name`]). Events that share one are ordered by id,
/// then UUID: the first keeps the title, each other gets ` [<uuid>]` after it, so a new event
/// with an old event's title leaves the old event's file alone. An event without a title is
/// named by its UUID. A title that is another event's UUID or ends in one like that gets the suffix
/// too, so no title takes a name made here.
pub fn names(events: Vec<Event>) -> BTreeMap<String, Event> {
    // True when `title` ends in the UUID of another event than `own`.
    let ends_in_other = |title: &str, own: &str| {
        let at = title.len().saturating_sub(own.len());
        title.get(at..).is_some_and(|end| is_uuid(end) && end != own)
    };
    let mut groups: BTreeMap<String, Vec<Event>> = BTreeMap::new();
    let mut later = Vec::new();
    for e in events {
        let mut title = title_name(&e.info, MAX_NAME);
        if title.is_empty() {
            title.clone_from(&e.uuid);
        }
        if title.strip_suffix(']').is_some_and(|t| ends_in_other(t, &e.uuid))
            || ends_in_other(&title, &e.uuid)
        {
            later.push((title, e));
        } else {
            groups.entry(title).or_default().push(e);
        }
    }
    let mut out = BTreeMap::new();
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
    timestamp: Option<Loose>,
    #[serde(default, rename = "Attribute")]
    attributes: Vec<Attr>,
    #[serde(default, rename = "Object")]
    objects: Vec<Obj>,
}

#[derive(Deserialize)]
struct Obj {
    #[serde(default)]
    deleted: Option<Loose>,
    #[serde(default, rename = "Attribute")]
    attributes: Vec<Attr>,
}

#[derive(Deserialize)]
struct Attr {
    #[serde(default, rename = "type")]
    kind: String,
    #[serde(default)]
    value: String,
    #[serde(default)]
    to_ids: Option<Loose>,
    #[serde(default)]
    deleted: Option<Loose>,
    #[serde(default)]
    timestamp: Option<Loose>,
    #[serde(default)]
    first_seen: Option<Loose>,
}

/// The values an attribute gives: `(value, is a domain)`; `None` for a composite without its
/// `|`.
fn values<'a>(kind: &str, value: &'a str) -> Option<Vec<(&'a str, bool)>> {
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
fn clean(v: &str, domain: bool) -> Option<String> {
    let mut v = v.trim().trim_end_matches('.').to_lowercase();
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
        || v.len() > 1024
        // A leading U+FEFF is dropped by the line readers, so it could turn a value into a
        // comment or directive.
        || v.chars().any(|c| c.is_whitespace() || c.is_control() || c == '\u{feff}')
        || v.starts_with(['#', '!', ';']);
    (!unfit).then_some(v)
}

/// When an attribute was first seen: its `first_seen`, else its `timestamp` (the date MISP
/// shows beside it), else the event's.
fn seen_at(a: &Attr, event: Option<Timestamp>) -> Option<Timestamp> {
    let first_seen = match &a.first_seen {
        Some(Loose::Str(s)) => picket_provider_sdk::time::parse_rfc3339(s.trim()),
        _ => None,
    };
    first_seen
        .or_else(|| {
            a.timestamp
                .as_ref()
                .and_then(Loose::int)
                .and_then(|s| Timestamp::from_second(s).ok())
        })
        .or(event)
}

/// Reads an event (`{"Event": …}`, as `/events/view/<uuid>` answers) and writes the values of
/// the attributes `filter` keeps as a `plain` list, each under a `picket-first-seen` line with
/// its date ([`seen_at`]; the earliest of a value's attributes). `uuid` names the event in the
/// list's first comment. Nothing else goes in the list, so only a change of the values or their
/// dates changes it (the counts are in the provider's state). A document that isn't such JSON is
/// `InvalidData`.
pub fn convert<R: Read>(
    r: R,
    uuid: &str,
    filter: &Filter,
    mut write: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<Converted> {
    let doc: Doc = serde_json::from_reader(BufReader::with_capacity(64 * 1024, r)).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("the event isn't MISP JSON: {e}"),
        )
    })?;
    let ev = doc.event;
    let ev_ts = ev.timestamp.as_ref().and_then(Loose::int);
    let ev_seen = ev_ts.and_then(|s| Timestamp::from_second(s).ok());
    let mut counts = Counts::default();
    let mut lines: BTreeMap<String, Option<Timestamp>> = BTreeMap::new();
    let objects = ev
        .objects
        .iter()
        .flat_map(|o| o.attributes.iter().map(move |a| (a, truthy(o.deleted.as_ref()))));
    for (a, object_deleted) in ev.attributes.iter().map(|a| (a, false)).chain(objects) {
        counts.attributes = counts.attributes.saturating_add(1);
        if object_deleted || truthy(a.deleted.as_ref()) {
            counts.deleted = counts.deleted.saturating_add(1);
            continue;
        }
        if !filter.types.contains(&a.kind) {
            counts.other_type = counts.other_type.saturating_add(1);
            continue;
        }
        if filter.to_ids_only && !truthy(a.to_ids.as_ref()) {
            counts.not_ids = counts.not_ids.saturating_add(1);
            continue;
        }
        let cleaned: Option<Vec<(String, bool)>> = values(&a.kind, &a.value).and_then(|vs| {
            vs.into_iter()
                .map(|(v, domain)| clean(v, domain).map(|v| (v, domain)))
                .collect()
        });
        let Some(cleaned) = cleaned.filter(|vs| !vs.is_empty()) else {
            counts.unreadable = counts.unreadable.saturating_add(1);
            continue;
        };
        counts.kept = counts.kept.saturating_add(1);
        let seen = seen_at(a, ev_seen);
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
    ordered.sort_by(|(ta, la), (tb, lb)| (ta.is_none(), ta, la).cmp(&(tb.is_none(), tb, lb)));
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
        uuid: ev.uuid.map(|u| u.to_ascii_lowercase()),
        timestamp: ev_ts,
        counts,
    })
}
