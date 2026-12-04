//! What every layout shares: a parsed entry as picket-rules produces it, the identity of a stored
//! entry (storage.md §3: rule type, key, kind, flags, value), the workload's feeds and bundles,
//! timestamps, and the lossless raw-text templates.

use std::io::BufReader;
use std::path::Path;

use anyhow::Result;
use jiff::Timestamp;
use picket_rules::formats::{DomainsAs, Format, ParseConfig, ParseStats, parse_feed};
use picket_rules::name::reverse_dotted;
use picket_rules::{Kind, Rule, RuleType};
use serde::{Deserialize, Serialize};

pub const RT_NAMES: [&str; 3] = ["dns", "ip", "browser"];
pub const KIND_NAMES: [&str; 13] = [
    "name",
    "host_mapping",
    "pattern",
    "regex",
    "ip_literal",
    "ip_range",
    "badfilter",
    "network",
    "cosmetic",
    "procedural",
    "scriptlet",
    "html_filter",
    "css_inject",
];
pub const KIND_NAME: u8 = 0;

pub fn rt_idx(t: RuleType) -> u8 {
    match t {
        RuleType::Dns => 0,
        RuleType::Ip => 1,
        RuleType::Browser => 2,
    }
}

pub fn kind_idx(k: Kind) -> u8 {
    KIND_NAMES.iter().position(|n| *n == k.as_str()).unwrap_or(0) as u8
}

/// One parsed rule with the attributes of its line, as the ingest stages it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Staged {
    pub rule_type: u8,
    pub kind: u8,
    pub flags: u16,
    pub key: String,
    /// `Rule::value_json()`: `{}` for an empty spec.
    pub value_json: String,
    pub raw: String,
    pub line_no: u32,
    /// Unix microseconds.
    pub first_seen: i64,
    /// First-occurrence order within the file (the staging table's rowid).
    pub seq: u32,
}

impl Staged {
    /// The identity order every sorted layout uses: key, then type, kind, flags, value.
    pub fn ident_cmp(&self, o: &Staged) -> std::cmp::Ordering {
        ident_cmp(
            (&self.key, self.rule_type, self.kind, self.flags, &self.value_json),
            (&o.key, o.rule_type, o.kind, o.flags, &o.value_json),
        )
    }

    /// The address range of an IP rule as the 16-byte big-endian bounds storage holds.
    pub fn ip_bounds(&self) -> Option<([u8; 16], [u8; 16])> {
        ip_bounds(self.rule_type, self.kind, &self.key, self.flags, &self.value_json)
    }
}

pub type IdentRef<'a> = (&'a str, u8, u8, u16, &'a str);

pub fn ident_cmp(a: IdentRef<'_>, b: IdentRef<'_>) -> std::cmp::Ordering {
    a.0.as_bytes()
        .cmp(b.0.as_bytes())
        .then(a.1.cmp(&b.1))
        .then(a.2.cmp(&b.2))
        .then(a.3.cmp(&b.3))
        .then(a.4.as_bytes().cmp(b.4.as_bytes()))
}

/// Rebuilds the rule of a stored identity (`Rule::from_stored`, as core's compiler does).
pub fn stored_rule(rule_type: u8, kind: u8, key: &str, flags: u16, value_json: &str) -> Option<Rule> {
    let v = if value_json.is_empty() { "{}" } else { value_json };
    Rule::from_stored(
        RT_NAMES.get(rule_type as usize)?,
        KIND_NAMES.get(kind as usize)?,
        key,
        flags,
        v,
    )
    .ok()
}

pub fn ip_bounds(
    rule_type: u8,
    kind: u8,
    key: &str,
    flags: u16,
    value_json: &str,
) -> Option<([u8; 16], [u8; 16])> {
    if rule_type != 1 {
        return None;
    }
    let r = stored_rule(rule_type, kind, key, flags, value_json)?;
    r.ip_range().map(|x| (x.first_bytes(), x.last_bytes()))
}

/// The domain key a keyed rule folds into (`compiler::source::domain_key`).
pub fn domain_key(r: &Rule) -> Option<String> {
    if r.kind.is_browser() {
        return None;
    }
    match r.key_kind() {
        Kind::Name | Kind::HostMapping => Some(r.key.clone()),
        Kind::IpLiteral => Some(reverse_dotted(&r.key)),
        _ => None,
    }
}

/// Parses `path` with picket-rules' streaming parser and hands each kept entry to `sink`, in file
/// order. Duplicate identities are not collapsed here (each layout stages as it would).
pub fn parse_source(
    path: &Path,
    format: Format,
    domains_as: DomainsAs,
    run_time_us: i64,
    mut sink: impl FnMut(Staged),
) -> Result<ParseStats> {
    let run_time = Timestamp::from_microsecond(run_time_us)?;
    let cfg = ParseConfig::new(format, domains_as, run_time);
    let open = || -> std::io::Result<BufReader<std::fs::File>> {
        Ok(BufReader::with_capacity(64 * 1024, std::fs::File::open(path)?))
    };
    let mut seq = 0u32;
    let stats = parse_feed(open, &cfg, |e: picket_rules::Entry| {
        let rule = &e.rule;
        let first_seen = e
            .first_seen
            .map(|t| t.min(run_time).as_microsecond())
            .unwrap_or(run_time_us);
        sink(Staged {
            rule_type: rt_idx(rule.rule_type),
            kind: kind_idx(rule.kind),
            flags: rule.flags.0,
            key: rule.key.clone(),
            value_json: rule.value_json(),
            raw: e.raw,
            line_no: u32::try_from(e.line_no).unwrap_or(u32::MAX),
            first_seen,
            seq,
        });
        seq += 1;
    })?;
    Ok(stats)
}

/// RFC 3339 with microseconds and `Z`, as core stores timestamps as text (`util::ts`).
pub fn ts_text(us: i64) -> String {
    let t = Timestamp::from_microsecond(us).unwrap_or(Timestamp::UNIX_EPOCH);
    let dt = jiff::tz::Offset::UTC.to_datetime(t);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:06}Z",
        dt.year(),
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
        us.rem_euclid(1_000_000)
    )
}

/// Microseconds of a timestamp written by [`ts_text`] (0 when it does not parse).
pub fn ts_parse(s: &str) -> i64 {
    s.parse::<Timestamp>().map(|t| t.as_microsecond()).unwrap_or(0)
}

/// The first run's time; run `n` is `n` hours later (deterministic across layouts).
pub const EPOCH_US: i64 = 1_795_000_000_000_000;
pub fn run_time_us(run: i64) -> i64 {
    EPOCH_US + run * 3_600_000_000
}

// --- Lossless raw-text templates ---------------------------------------------------------------
//
// A stored entry keeps the line as written. Most lines of a list are the canonical spelling of
// their rule (`||name^`, a bare name, a hosts line), so a compact layout stores a template number
// instead of the text. The number is chosen only when rendering it from the stored identity gives
// back the exact bytes; anything else is stored verbatim. Reading renders or returns the text, so
// the round trip is exact by construction.

pub const TPL_VERBATIM: u8 = 0;
const TEMPLATES: u8 = 8;

/// Renders template `t` from a stored identity.
pub fn render_template(t: u8, kind: u8, key: &str) -> Option<String> {
    let name = || -> String {
        if kind == 4 || kind == 5 {
            key.to_string()
        } else {
            reverse_dotted(key)
        }
    };
    Some(match t {
        1 => format!("||{}^", name()),
        2 => name(),
        3 => format!("0.0.0.0 {}", name()),
        4 => format!("127.0.0.1 {}", name()),
        5 => key.to_string(),
        6 => format!("@@||{}^", name()),
        7 => format!("||{}^$important", name()),
        8 => format!(":: {}", name()),
        _ => return None,
    })
}

/// The template that reproduces `raw` exactly, or [`TPL_VERBATIM`].
pub fn raw_template(kind: u8, key: &str, raw: &str) -> u8 {
    // The first bytes of the line narrow the candidates before anything is rendered.
    let candidates: &[u8] = match raw.as_bytes() {
        [b'|', b'|', ..] => &[1, 7],
        [b'@', b'@', ..] => &[6],
        [b'0', b'.', b'0', b'.', b'0', b'.', b'0', b' ', ..] => &[3, 2, 5],
        [b'1', b'2', b'7', b'.', b'0', b'.', b'0', b'.', b'1', b' ', ..] => &[4, 2, 5],
        [b':', b':', b' ', ..] => &[8],
        _ => &[2, 5],
    };
    for &t in candidates {
        debug_assert!(t <= TEMPLATES);
        if render_template(t, kind, key).as_deref() == Some(raw) {
            return t;
        }
    }
    TPL_VERBATIM
}

/// The value template that reproduces `value_json` exactly from `raw`: 1 for the empty spec
/// (`{}`), 2 for a spec holding only the line itself as its AdGuard pattern
/// (`{"pattern":"<raw>"}`, every plain `||name^` line), else [`TPL_VERBATIM`].
pub fn value_template(raw: &str, value_json: &str) -> u8 {
    if value_json == "{}" || value_json.is_empty() {
        return 1;
    }
    if value_json.len() == raw.len() + 14
        && value_json.starts_with(r#"{"pattern":""#)
        && value_json.ends_with(r#""}"#)
        && &value_json[12..value_json.len() - 2] == raw
        && !raw.bytes().any(|b| b == b'"' || b == b'\\' || b < 0x20)
    {
        return 2;
    }
    TPL_VERBATIM
}

/// Renders value template `t` (1 or 2) from the entry's raw text.
pub fn render_value(t: u8, raw: &str) -> Option<String> {
    match t {
        1 => Some("{}".to_string()),
        2 => Some(format!(r#"{{"pattern":"{raw}"}}"#)),
        _ => None,
    }
}

// --- The workload's configuration ----------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum FeedFormat {
    Adblock,
    Hosts,
    Plain,
}

impl FeedFormat {
    pub fn rules(&self) -> Format {
        match self {
            FeedFormat::Adblock => Format::Adblock,
            FeedFormat::Hosts => Format::Hosts,
            FeedFormat::Plain => Format::Plain,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FeedSpec {
    pub id: String,
    pub format: FeedFormat,
    /// `aggregate` mode for every rule type (feeds.md §2): entries missing from a run stay and are
    /// marked dropped. Otherwise `replace`.
    pub aggregate: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BundleSpec {
    pub id: String,
    /// Member feeds in definition order (bundle order).
    pub feeds: Vec<String>,
    pub max_shard_keys: u64,
}

/// How a build reads its keys (compiler::build::Mode).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum BuildMode {
    /// No published head: every key, every shard a new base.
    Fresh,
    /// Every key recomputed and every shard rebuilt as a base (a definition change or a
    /// compaction of every part).
    Full,
    /// The keys the member feeds' runs since the last build changed.
    Incremental,
}

/// The stored keys a name's rules can sit at: the reversed name and each of its parents
/// (`www.example.com` → `com`, `com.example`, `com.example.www`).
pub fn name_keys(name: &str) -> Vec<String> {
    let rk = reverse_dotted(name.trim_end_matches('.').to_ascii_lowercase().as_str());
    let mut out = Vec::new();
    for (i, b) in rk.bytes().enumerate() {
        if b == b'.' {
            out.push(rk[..i].to_string());
        }
    }
    out.push(rk);
    out
}

/// An address as storage holds it (16 bytes, IPv4 as IPv4-mapped) and the distinct first
/// addresses of the networks that contain it, one per prefix length: what an IP explanation
/// probes the `ip_first` index with.
pub fn ip_probe_firsts(ip: std::net::IpAddr) -> Option<([u8; 16], Vec<[u8; 16]>)> {
    let addr = picket_rules::ip::IpRange::parse(&ip.to_string())?.first_bytes();
    let n = u128::from_be_bytes(addr);
    let mut out: Vec<[u8; 16]> = Vec::new();
    for len in (0..=128u32).rev() {
        let mask = if len == 0 { 0 } else { u128::MAX << (128 - len) };
        let first = (n & mask).to_be_bytes();
        if out.last() != Some(&first) {
            out.push(first);
        }
    }
    Some((addr, out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn templates_round_trip_or_stay_verbatim() {
        for (kind, key, raw, want) in [
            (0u8, "com.example", "||example.com^", 1u8),
            (0, "com.example", "example.com", 2),
            (0, "com.example", "0.0.0.0 example.com", 3),
            (0, "com.example", "||EXAMPLE.com^", 0),
            (0, "com.example", "||example.com^$important", 7),
            (5, "10.0.0.0/8", "10.0.0.0/8", 2),
            (0, "com.example", "@@||example.com^", 6),
            (0, "com.example", "||example.com^ ", 0),
        ] {
            let t = raw_template(kind, key, raw);
            assert_eq!(t, want, "{raw}");
            if t != TPL_VERBATIM {
                assert_eq!(render_template(t, kind, key).as_deref(), Some(raw));
            }
        }
    }

    #[test]
    fn value_templates_round_trip() {
        for (raw, value, want) in [
            ("||example.com^", "{}", 1u8),
            ("||example.com^", r#"{"pattern":"||example.com^"}"#, 2),
            ("||example.com^", r#"{"pattern":"||example.org^"}"#, 0),
            (r#"||a"b^"#, r#"{"pattern":"||a\"b^"}"#, 0),
            ("x", r#"{"dnstype":1}"#, 0),
        ] {
            let t = value_template(raw, value);
            assert_eq!(t, want, "{raw} {value}");
            if t != TPL_VERBATIM {
                assert_eq!(render_value(t, raw).as_deref(), Some(value));
            }
        }
    }

    #[test]
    fn timestamps_are_text_as_core_writes_them() {
        assert_eq!(ts_text(0), "1970-01-01T00:00:00.000000Z");
        assert_eq!(ts_text(1_795_000_000_123_456).len(), 27);
    }
}
