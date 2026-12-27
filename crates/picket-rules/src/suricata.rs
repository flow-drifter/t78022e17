//! The `suricata` format (feeds.md §4): Suricata rule files, such as Emerging Threats Open.
//!
//! Core keeps the rules as written and serves them per bundle (`/lists/<bundle>.rules`). This
//! module copies the rules Picket can express as ordinary entries, each with the rule as its raw
//! text (a rule with several addresses gives each address a short rule of its own,
//! [`address_lines`]):
//!
//! - **Names.** A rule whose only condition is one `content` (or one `pcre`) on a name buffer
//!   (`dns.query`, `tls.sni`, `http.host`, or a content with the legacy `http_host` modifier),
//!   or one content on `tls.cert_subject`, becomes a `dns` rule. A content anchored at both
//!   ends (`bsize` equal to its length, `startswith` with `endswith`, `depth` equal to its length,
//!   `isdataat:!1,relative`) is the exact name (an address there is an `ip` indicator);
//!   `dotprefix` with `.name` and an end anchor is the name and its subdomains; `.name` with an
//!   end anchor is its subdomains only; a whole domain with an end anchor, or under a larger
//!   `bsize` (the rule matches names around it), is the domain and its subdomains; any other
//!   content is an escaped `/regex/` rule, and a `pcre` its own regex (when Go's syntax takes
//!   it). A `CN=` content is the name after it; a certificate subject content that is just a
//!   domain is the domain and its subdomains.
//! - **Several name conditions.** Contents and a `pcre` anchored at the end (`…$/`) on the name
//!   are the `pcre`'s regex: the contents are its prefilters. A `.domain` content with an end
//!   anchor and only negated contents beside it (`content:!"www"`) is the domain as above: the
//!   negations exempt names under a malicious domain.
//! - **Addresses.** A rule without payload conditions whose header names literal addresses
//!   (`alert ip $HOME_NET any -> [192.0.2.1,198.51.100.0/24] any`) gives an `ip` indicator per
//!   address, whichever side names them. Its protocol and ports aren't kept: a listed address is
//!   blocked whole.
//!
//! Anything else (another buffer, other combinations of contents, `flowbits:isset`,
//! `flowbits:isnotset` without a `flowbits:set` of the same bit, a keyword this module doesn't
//! know, header addresses together with a payload match, `pass` rules) isn't copied: blocking the
//! whole name or address would block more than the rule does. Such a rule
//! is a warning ([`WarnReason::Unconverted`]), never a parse error. So is a rule for a name with an
//! empty label (`dotprefix; content:"..name"`), which no query has: it never matches as written
//! ([`WarnReason::NeverMatches`]). Commented-out rules are comments here; core keeps them as disabled
//! signatures ([`parse_disabled_signature`]).

use std::collections::BTreeSet;
use std::net::IpAddr;

use crate::classify::{self, ErrorReason, Item, Line, WarnReason};
use crate::formats::{DomainsAs, ReadOptions, ip_indicator, plain_token};
use crate::ip::IpRange;
use crate::wildcard::MAX_PATTERN_LEN;

/// The actions that make a rule a block.
const BLOCK_ACTIONS: &[&str] = &["alert", "drop", "reject", "rejectsrc", "rejectdst", "rejectboth"];

/// Keywords that don't narrow what a rule matches by name or address.
const NEUTRAL: &[&str] = &[
    "msg",
    "reference",
    "classtype",
    "sid",
    "rev",
    "gid",
    "priority",
    "metadata",
    "target",
    "flow",
    "threshold",
    "detection_filter",
    "tag",
    "nocase",
    "fast_pattern",
    "rawbytes",
    "to_lowercase",
];

/// The buffer a content or pcre inspects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Buffer {
    /// The packet or stream payload (no sticky buffer yet).
    Payload,
    /// A host name: `dns.query`, `tls.sni`, `http.host`.
    Name,
    /// `tls.cert_subject`.
    Subject,
}

/// One `content` or `pcre` and its modifiers.
#[derive(Debug)]
enum Matcher {
    Content {
        buf: Buffer,
        bytes: Vec<u8>,
        negated: bool,
        start: bool,
        end: bool,
        depth: Option<usize>,
        offset: Option<usize>,
        /// A modifier that places it against another content (`distance`, `within`, another
        /// `isdataat`): fine beside a `pcre` that decides, not on its own.
        relative: bool,
    },
    Pcre {
        buf: Buffer,
        body: String,
    },
}

impl Matcher {
    fn buf_mut(&mut self) -> &mut Buffer {
        match self {
            Matcher::Content { buf, .. } | Matcher::Pcre { buf, .. } => buf,
        }
    }
}

fn unconverted() -> Line {
    warning(WarnReason::Unconverted)
}

fn warning(reason: WarnReason) -> Line {
    Line::Items(vec![Item::Warning {
        rule_type: None,
        reason,
    }])
}

fn syntax() -> Line {
    Line::Items(vec![Item::Error(ErrorReason::Syntax)])
}

/// A rule's header fields: `action proto src sport dir dst dport`.
type Header = [String; 7];

/// A rule split into its header fields and options; `None` when it isn't a rule.
fn split_rule(text: &str) -> Option<(Header, Vec<(String, String)>)> {
    let open = text.find('(')?;
    let header = text.get(..open)?;
    let body = text.get(open.saturating_add(1)..)?.trim_end().strip_suffix(')')?;
    let head: [String; 7] = header_fields(header).try_into().ok()?;
    let [action, _, _, _, dir, _, _] = &head;
    let action = action.to_ascii_lowercase();
    if !matches!(dir.as_str(), "->" | "<>" | "=>")
        || (action != "pass" && !BLOCK_ACTIONS.contains(&action.as_str()))
    {
        return None;
    }
    Some((head, split_options(body)))
}

/// One parsed original Suricata signature (kept distinct from extracted DNS/IP entries).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OriginalSignature {
    /// Generator ID (`gid`, defaults to 1 when omitted).
    pub gid: u32,
    /// Signature ID (`sid`, required and non-zero).
    pub sid: u32,
    /// Revision (`rev`, defaults to 0 when omitted).
    pub rev: u32,
    /// Lowercased Suricata action (`alert`, `drop`, `pass`, etc.).
    pub action: String,
    /// Unescaped `msg` option value when present.
    pub msg: Option<String>,
    /// Original trimmed rule line as written.
    pub raw: String,
}

/// Parses one non-comment line as an original Suricata signature for IDS output.
///
/// Returns `None` when the line is not a valid Suricata rule or lacks a valid positive `sid`,
/// or has an invalid `gid`/`rev`. Preserves all valid Suricata rules regardless of whether
/// Picket can extract DNS or IP entries from them (including `pass`, `flowbits:isset`,
/// `flowbits:noalert`, MISP outgoing IP rules, and payload signatures).
pub fn parse_original_signature(text: &str) -> Option<OriginalSignature> {
    let trimmed = text.trim();
    let ([action, _, _, _, _, _, _], options) = split_rule(trimmed)?;
    let mut gid: Option<u32> = None;
    let mut sid: Option<u32> = None;
    let mut rev: Option<u32> = None;
    let mut msg: Option<String> = None;
    for (k, v) in &options {
        if k.eq_ignore_ascii_case("gid") {
            gid = Some(v.trim().parse::<u32>().ok()?);
        } else if k.eq_ignore_ascii_case("sid") {
            let s = v.trim().parse::<u32>().ok()?;
            if s == 0 {
                return None;
            }
            sid = Some(s);
        } else if k.eq_ignore_ascii_case("rev") {
            rev = Some(v.trim().parse::<u32>().ok()?);
        } else if k.eq_ignore_ascii_case("msg") && msg.is_none() {
            let v = v.trim();
            let unquoted = v.strip_prefix('"').and_then(|s| s.strip_suffix('"')).unwrap_or(v);
            msg = Some(unquoted.replace("\\;", ";").replace("\\\"", "\""));
        }
    }
    Some(OriginalSignature {
        gid: gid.unwrap_or(1),
        sid: sid?,
        rev: rev.unwrap_or(0),
        action: action.to_ascii_lowercase(),
        msg,
        raw: trimmed.to_string(),
    })
}

/// Parses a comment (its text after the first `#`) as a signature its publisher disabled, as
/// `suricata-update` reads one: any more `#` and spaces before the rule go. The rule is `raw`
/// without them. Such a signature gives no names or addresses.
pub fn parse_disabled_signature(comment: &str) -> Option<OriginalSignature> {
    parse_original_signature(comment.trim_start_matches(|c: char| c == '#' || c.is_whitespace()))
}

/// Reads one non-comment line of a `suricata` file (module docs).
pub(crate) fn suricata_line(text: &str, strict: bool) -> Line {
    let Some(([action, _, src, _, _, dst, _], options)) = split_rule(text) else {
        return syntax();
    };
    if action.eq_ignore_ascii_case("pass") {
        return unconverted();
    }
    let Some(rule) = read_options(&options) else {
        return unconverted();
    };
    match rule.matchers.as_slice() {
        [] => match addresses(&src, &dst) {
            addrs if addrs.is_empty() => unconverted(),
            addrs => Line::Items(
                addrs
                    .into_iter()
                    .map(|(_, range)| Item::Rule(ip_indicator(range)))
                    .collect(),
            ),
        },
        [_, ..] if !has_literal(&src) && !has_literal(&dst) => name_rules(&rule, strict),
        _ => unconverted(),
    }
}

/// The literal addresses of a rule's source and destination groups, each range once, where it
/// first appears, and whether that is the destination.
fn addresses(src: &str, dst: &str) -> Vec<(bool, IpRange)> {
    let mut seen = BTreeSet::new();
    [(false, src), (true, dst)]
        .into_iter()
        .filter_map(|(dst, group)| Some((dst, literal_addresses(group)?)))
        .flat_map(|(dst, addrs)| addrs.into_iter().map(move |range| (dst, range)))
        .filter(|(_, range)| seen.insert(range.to_text()))
        .collect()
}

/// The text each rule of a rule with several addresses keeps, for each of its header's addresses
/// in the order [`suricata_line`] gives their rules (read only for a line that gives several): the
/// rule for that address alone (written as its entry's key, so it reads back whatever the feed
/// wrote, such as a zone), with its action, direction,
/// `gid`, `sid` and `rev` and nothing else (`alert ip any any -> 192.0.2.1 any (sid:1; rev:2;)`).
/// The whole rule in every one would take space growing with the square of the line; the other
/// options don't change what Picket reads. The rules share the rule's `sid`, so each still names
/// the rule it came from.
pub(crate) fn address_lines(text: &str) -> Option<Vec<String>> {
    let ([action, _, src, _, dir, dst, _], options) = split_rule(text)?;
    let ids: String = ["gid", "sid", "rev"]
        .iter()
        .filter_map(|k| {
            let (_, v) = options.iter().find(|(n, _)| n.eq_ignore_ascii_case(k))?;
            let n: u32 = v.trim().parse().ok()?;
            Some(format!("{k}:{n}; "))
        })
        .collect();
    let lines = addresses(&src, &dst)
        .into_iter()
        .map(|(on_dst, range)| {
            let address = range.to_text();
            let (s, d) = if on_dst {
                ("any", address.as_str())
            } else {
                (address.as_str(), "any")
            };
            format!("{action} ip {s} any {dir} {d} any ({})", ids.trim_end())
        })
        .collect();
    Some(lines)
}

/// The text of a warning about a rule: its `sid` first, as a sample shows only the start.
pub(crate) fn with_sid(text: &str) -> String {
    let sid = split_rule(text).and_then(|(_, options)| {
        let (_, sid) = options.into_iter().find(|(k, _)| k.eq_ignore_ascii_case("sid"))?;
        Some(sid)
    });
    sid.map_or_else(|| text.to_string(), |sid| format!("sid:{sid} {text}"))
}

/// True when an address group holds a literal address, negated or not: its addresses narrow
/// the rule, so a name match alone would block more.
fn has_literal(group: &str) -> bool {
    group.split(',').any(|a| {
        IpRange::parse(a.trim_matches(|c: char| matches!(c, '[' | ']' | '!') || c.is_whitespace())).is_some()
    })
}

/// The addresses of a group made only of literal addresses (`1.2.3.4`, `[1.2.3.4,10.0.0.0/8]`);
/// `None` for variables, `any`, negations and mixed groups.
fn literal_addresses(group: &str) -> Option<Vec<IpRange>> {
    let inner = match group.strip_prefix('[') {
        Some(g) => g.strip_suffix(']')?,
        None => group,
    };
    if inner.is_empty() {
        return None;
    }
    inner.split(',').map(|a| IpRange::parse(a.trim())).collect()
}

/// What a rule's options say, when nothing in them narrows the rule beyond its matchers.
struct Options {
    matchers: Vec<Matcher>,
    /// `bsize` on the name buffer.
    bsize: Option<usize>,
    /// `dotprefix` on the name buffer.
    dotprefix: bool,
}

/// Reads the options; `None` when one of them makes the rule unconvertible.
fn read_options(options: &[(String, String)]) -> Option<Options> {
    let mut buf = Buffer::Payload;
    let mut out = Options {
        matchers: Vec::new(),
        bsize: None,
        dotprefix: false,
    };
    let (mut sets, mut unless): (Vec<&str>, Vec<&str>) = (Vec::new(), Vec::new());
    for (name, value) in options {
        let name = name.to_ascii_lowercase();
        let n = name.as_str();
        if NEUTRAL.contains(&n) {
            continue;
        }
        match n {
            "flowbits" => {
                let mut parts = value.split(',').map(str::trim);
                let verb = parts.next().unwrap_or("").to_ascii_lowercase();
                let bit = parts.next().unwrap_or("");
                match verb.as_str() {
                    "set" => sets.push(bit),
                    "unset" | "toggle" => {}
                    "isnotset" => unless.push(bit),
                    _ => return None,
                }
            }
            "dns.query" | "dns_query" | "tls.sni" | "tls_sni" | "http.host" => buf = Buffer::Name,
            "tls.cert_subject" | "tls_cert_subject" => buf = Buffer::Subject,
            "pkt_data" => buf = Buffer::Payload,
            "content" => {
                let (negated, bytes) = content_bytes(value)?;
                out.matchers.push(Matcher::Content {
                    buf,
                    bytes,
                    negated,
                    start: false,
                    end: false,
                    depth: None,
                    offset: None,
                    relative: false,
                });
            }
            "pcre" => {
                let body = pcre_body(value)?;
                out.matchers.push(Matcher::Pcre { buf, body });
            }
            "http_host" => {
                let b = out.matchers.last_mut()?.buf_mut();
                if *b != Buffer::Payload {
                    return None;
                }
                *b = Buffer::Name;
            }
            "startswith" | "endswith" | "depth" | "offset" | "isdataat" | "distance" | "within" => {
                let Some(Matcher::Content {
                    start,
                    end,
                    depth,
                    offset,
                    relative,
                    ..
                }) = out.matchers.last_mut()
                else {
                    return None;
                };
                match n {
                    "startswith" => *start = true,
                    "endswith" => *end = true,
                    "depth" => *depth = Some(value.trim().parse().ok()?),
                    "offset" => *offset = Some(value.trim().parse().ok()?),
                    "isdataat" if value.split_whitespace().collect::<String>() == "!1,relative" => {
                        *end = true
                    }
                    _ => *relative = true,
                }
            }
            "bsize" if buf == Buffer::Name => out.bsize = Some(value.trim().parse().ok()?),
            "dotprefix" if buf == Buffer::Name => out.dotprefix = true,
            // Another sticky buffer, a modifier that narrows (`distance`, `within`, `http_uri`
            // …), `noalert`, or a keyword this module doesn't know.
            _ => return None,
        }
    }
    // `isnotset,X` with `set,X` only stops the rule firing twice on one flow (MISP's
    // `outbound_ioc`); any other `isnotset` can carry an exception.
    if !unless.iter().all(|b| !b.is_empty() && sets.contains(b)) {
        return None;
    }
    Some(out)
}

/// The rule for a rule's name matchers (module docs).
fn name_rules(rule: &Options, strict: bool) -> Line {
    let (mut pcres, mut positives, mut negations) = (Vec::new(), Vec::new(), 0usize);
    for m in &rule.matchers {
        match m {
            Matcher::Pcre {
                buf: Buffer::Name,
                body,
            } => pcres.push(body),
            Matcher::Content { negated: true, .. } => negations = negations.saturating_add(1),
            Matcher::Content { .. } => positives.push(m),
            Matcher::Pcre { .. } => return unconverted(),
        }
    }
    match (pcres.as_slice(), positives.as_slice()) {
        // DNS regex rules are case-insensitive, so `i` changes nothing.
        ([body], []) if negations == 0 && !rule.dotprefix && rule.bsize.is_none() => {
            regex_items(body, strict)
        }
        // The contents are prefilters of a pcre that matches the whole name to its end.
        ([body], [_, ..])
            if negations == 0
                && ends_anchored(body)
                && rule.on_name()
                && (is_too_long(body) || implies(body, &positives, rule)) =>
        {
            regex_items(body, strict)
        }
        ([], [m]) if negations == 0 => content_items(m, rule, strict),
        // `.domain` with `content:!"www"` beside it: the domain.
        ([], [m @ Matcher::Content { bytes, end: true, .. }])
            if bytes.starts_with(b".") && rule.on_name() =>
        {
            content_items(m, rule, strict)
        }
        _ => unconverted(),
    }
}

impl Options {
    /// True when every matcher inspects a name buffer.
    fn on_name(&self) -> bool {
        self.matchers.iter().all(|m| match m {
            Matcher::Content { buf, .. } | Matcher::Pcre { buf, .. } => *buf == Buffer::Name,
        })
    }
}

/// True when every match of the pcre satisfies each content with its anchors, and `bsize`: each
/// content is a literal in the regex's top-level sequence (not inside an alternation or a
/// repetition), right after `^` for `startswith` and right before `$` for `endswith`, and a
/// `bsize` is the length of every match of a regex anchored at both ends. Then the pcre alone
/// matches no more than the rule. Containment in the regex's text isn't enough:
/// `content:"bad"; pcre:"/^(bad|good)\.example$/"` also matches `good.example`.
fn implies(body: &str, contents: &[&Matcher], rule: &Options) -> bool {
    // One that Go refuses gives no rule. With `(?u)`, which only Rust knows, its classes would be read
    // with all their runes.
    if rule.dotprefix || crate::goregex::translate(body).is_err() {
        return false;
    }
    let Ok(hir) = regex_syntax::ParserBuilder::new()
        .unicode(false)
        .utf8(false)
        .build()
        .parse(body)
    else {
        return false;
    };
    let parts = top_level(&hir);
    let anchored = matches!(parts.first(), Some(Part::Start)) && matches!(parts.last(), Some(Part::End));
    if let Some(b) = rule.bsize {
        let p = hir.properties();
        if !anchored || p.minimum_len() != Some(b) || p.maximum_len() != Some(b) {
            return false;
        }
    }
    contents.iter().all(|m| content_implied(m, &parts))
}

/// One element of a regex's top-level sequence; adjacent literals are one run.
#[derive(Debug, PartialEq, Eq)]
enum Part {
    Start,
    End,
    Lit(Vec<u8>),
    Other,
}

/// The regex's top-level sequence.
fn top_level(hir: &regex_syntax::hir::Hir) -> Vec<Part> {
    use regex_syntax::hir::{HirKind, Look};
    let items: &[regex_syntax::hir::Hir] = match hir.kind() {
        HirKind::Concat(items) => items,
        _ => std::slice::from_ref(hir),
    };
    let mut out: Vec<Part> = Vec::new();
    for h in items {
        let part = match h.kind() {
            HirKind::Look(Look::Start) => Part::Start,
            HirKind::Look(Look::End) => Part::End,
            HirKind::Literal(l) => Part::Lit(l.0.to_vec()),
            HirKind::Capture(c) => match c.sub.kind() {
                HirKind::Literal(l) => Part::Lit(l.0.to_vec()),
                _ => Part::Other,
            },
            _ => Part::Other,
        };
        match (out.last_mut(), part) {
            (Some(Part::Lit(run)), Part::Lit(more)) => run.extend_from_slice(&more),
            (_, part) => out.push(part),
        }
    }
    out
}

/// True when every match with this top-level sequence holds the content where it must be.
fn content_implied(m: &Matcher, parts: &[Part]) -> bool {
    let Matcher::Content {
        bytes,
        negated: false,
        start,
        end,
        depth,
        offset,
        relative: false,
        ..
    } = m
    else {
        return false;
    };
    let c = bytes.to_ascii_lowercase();
    if c.is_empty() || offset.is_some_and(|o| o != 0) || depth.is_some_and(|d| d != c.len()) {
        return false;
    }
    let start = *start || depth.is_some();
    let run = |p: Option<&Part>| match p {
        Some(Part::Lit(r)) => Some(r.to_ascii_lowercase()),
        _ => None,
    };
    if start {
        let first = matches!(parts.first(), Some(Part::Start));
        if !first || !run(parts.get(1)).is_some_and(|r| r.starts_with(&c)) {
            return false;
        }
    }
    if *end {
        let n = parts.len();
        let last = matches!(parts.last(), Some(Part::End));
        let before = n.checked_sub(2).and_then(|i| parts.get(i));
        if !last || !run(before).is_some_and(|r| r.ends_with(&c)) {
            return false;
        }
    }
    parts
        .iter()
        .any(|p| run(Some(p)).is_some_and(|r| r.windows(c.len()).any(|w| w == c.as_slice())))
}

/// A rule header's fields: split at whitespace outside brackets, so a spaced address list
/// (`[192.0.2.1, 198.51.100.1]`) stays one field, as Suricata reads it.
fn header_fields(header: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0u32;
    for c in header.chars() {
        match c {
            '[' => depth = depth.saturating_add(1),
            ']' => depth = depth.saturating_sub(1),
            c if c.is_whitespace() && depth == 0 => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
                continue;
            }
            c if c.is_whitespace() => continue,
            _ => {}
        }
        cur.push(c);
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// True for a regex that ends in an unescaped `$`.
fn ends_anchored(body: &str) -> bool {
    let Some(rest) = body.strip_suffix('$') else {
        return false;
    };
    let slashes = rest.bytes().rev().take_while(|&b| b == b'\\').count();
    slashes % 2 == 0
}

/// The rule for one positive content (module docs).
fn content_items(m: &Matcher, rule: &Options, strict: bool) -> Line {
    let Matcher::Content {
        buf,
        bytes,
        start,
        end,
        depth,
        offset,
        relative: false,
        ..
    } = m
    else {
        return unconverted();
    };
    let Ok(text) = std::str::from_utf8(bytes) else {
        return unconverted();
    };
    let text = text.to_ascii_lowercase();
    let len = text.len();
    if offset.is_some_and(|o| o != 0) || depth.is_some_and(|d| d != len) {
        return unconverted();
    }
    let start = *start || depth.is_some();
    match buf {
        Buffer::Name => match rule.bsize {
            None => name_content(&text, start, *end, rule.dotprefix, strict),
            Some(b) if b == len && !rule.dotprefix => name_content(&text, true, true, false, strict),
            // A whole domain in a longer name: the names around a malicious domain.
            Some(b) if b > len && !rule.dotprefix && !start && is_domain(&text) => {
                exact(&text, DomainsAs::Subdomains, strict)
            }
            Some(_) => unconverted(),
        },
        Buffer::Subject => match text.strip_prefix("cn=") {
            Some(cn) => subject_content(cn, *end, strict),
            None if is_domain(without_wildcard(&text).trim_start_matches('.')) => {
                match text.strip_prefix('.') {
                    Some(base) => exact(&format!("*.{base}"), DomainsAs::Exact, strict),
                    None => exact(&text, DomainsAs::Subdomains, strict),
                }
            }
            None => unconverted(),
        },
        Buffer::Payload => unconverted(),
    }
}

/// True for a domain name: name text with a dot inside, not an address.
fn is_domain(text: &str) -> bool {
    is_name_text(text)
        && !text.starts_with('.')
        && !text.ends_with('.')
        && text.contains('.')
        && text.parse::<IpAddr>().is_err()
}

/// A name buffer's content (module docs).
fn name_content(text: &str, start: bool, end: bool, dotprefix: bool, strict: bool) -> Line {
    // An empty label. `dotprefix` puts one dot before the name, so the content may start with one.
    if text.contains("..") || (text.starts_with('.') && start && !dotprefix) {
        return warning(WarnReason::NeverMatches);
    }
    // Suricata's names have no final dot, and a rule for `name.` would be one for `name`.
    if !is_name_text(text) || (text.ends_with('.') && end) {
        return unconverted();
    }
    // `dotprefix` puts a dot before the name: it matters only to a content that starts there.
    let dotted = text.strip_prefix('.');
    match (dotprefix && start, dotprefix, dotted) {
        (true, _, None) => unconverted(),
        (_, true, Some(base)) => match (start, end) {
            (true, true) => exact(base, DomainsAs::Exact, strict),
            (false, true) => exact(base, DomainsAs::Subdomains, strict),
            (true, false) => regex_items(&format!("^{}", escape(base)), strict),
            (false, false) => regex_items(&format!("(^|\\.){}", escape(base)), strict),
        },
        _ => match (start, end, dotted) {
            (true, true, _) => match text.parse::<IpAddr>() {
                Ok(ip) => Line::Items(vec![Item::Rule(ip_indicator(IpRange::single(ip)))]),
                Err(_) => exact(text, DomainsAs::Exact, strict),
            },
            (false, true, Some(base)) => exact(&format!("*.{base}"), DomainsAs::Exact, strict),
            // A whole domain at the end: the domain and its subdomains, not every name ending in
            // its text (`/panhardware\.com$/` would also block `oakspanhardware.com`).
            (false, true, None) if is_domain(text) => exact(text, DomainsAs::Subdomains, strict),
            (false, true, None) => regex_items(&format!("{}$", escape(text)), strict),
            (true, false, _) => regex_items(&format!("^{}", escape(text)), strict),
            (false, false, _) => regex_items(&escape(text), strict),
        },
    }
}

/// A `CN=` content's name: exact (or a wildcard's subdomains) when nothing can follow it,
/// else the names it starts.
fn subject_content(cn: &str, end: bool, strict: bool) -> Line {
    if !is_name_text(without_wildcard(cn)) {
        return unconverted();
    }
    match (end, cn.starts_with("*.")) {
        (true, _) => exact(cn, DomainsAs::Exact, strict),
        (false, true) => unconverted(),
        (false, false) => regex_items(&format!("^{}", escape(cn)), strict),
    }
}

/// A certificate's name without the `*.` that makes it one for the names below it.
fn without_wildcard(name: &str) -> &str {
    name.strip_prefix("*.").unwrap_or(name)
}

/// True for text a name's labels can hold. A star isn't: Suricata has no wildcards in a content, so
/// it looks for that character in the query, and no ordinary name has one.
fn is_name_text(text: &str) -> bool {
    text.contains(|c: char| c.is_ascii_alphanumeric())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// A name rule: the exact name, or the name and its subdomains; `*.name` its subdomains only.
fn exact(name: &str, domains_as: DomainsAs, strict: bool) -> Line {
    let bare = without_wildcard(name);
    if bare.is_empty() || bare.parse::<IpAddr>().is_ok() {
        return unconverted();
    }
    let read = ReadOptions {
        strict_hostnames: strict,
        ..ReadOptions::default()
    };
    match plain_token(name, domains_as, read) {
        Item::Rule(r) => Line::Items(vec![Item::Rule(r)]),
        _ => unconverted(),
    }
}

/// A `/regex/` DNS rule, read as AdGuard reads an `adblock` line; a regex Go's syntax refuses (it
/// would match nothing), or one that isn't a DNS rule, isn't converted.
fn regex_items(re: &str, strict: bool) -> Line {
    if is_too_long(re) {
        let len = re.len().saturating_add(2);
        return warning(WarnReason::PatternTooLong { len });
    }
    let text = regex_pattern(re);
    match classify::name_regex(&text, strict) {
        Item::Rule(r)
            if r.rule_type == crate::RuleType::Dns && crate::adguard::pattern_rust_regex(&r.key).is_ok() =>
        {
            Line::Items(vec![Item::Rule(r)])
        }
        _ => unconverted(),
    }
}

/// True for a regex that no rule holds, with the slashes a rule's text has. Asked before it is read.
fn is_too_long(re: &str) -> bool {
    re.len().saturating_add(2) > MAX_PATTERN_LEN
}

/// The `/re/` pattern for a regex from a format other than `adblock` (a `pcre`, a MISP `regex`).
/// urlfilter's shortcut ([`crate::adguard::shortcut`]) is a guess from the regex's text that
/// `adblock` rules keep for parity: `\bmalware\b` needs `bmalware` and `a\.example|b\.test`
/// needs `example`, so they would match nothing, or only one branch. When the shortcut isn't a
/// literal every match holds, the pattern starts with `(?:)`: it matches the empty string, and
/// its `?` leaves the rule without a shortcut.
pub(crate) fn regex_pattern(re: &str) -> String {
    let text = format!("/{re}/");
    match crate::adguard::shortcut(&text) {
        Some(sc) if !literal_in_every_match(&text, sc.as_bytes()) => format!("/(?:){re}/"),
        _ => text,
    }
}

/// True when `sc` (lowercase) is part of a literal in the top-level sequence of the `/re/`
/// pattern's regex, so every match holds it, or when Go refuses the regex (the rule matches
/// nothing either way). DNS regexes ignore case, and names are lowercase.
fn literal_in_every_match(pattern: &str, sc: &[u8]) -> bool {
    let Ok(rust) = crate::adguard::pattern_rust_regex(pattern) else {
        return true;
    };
    // The translation ignores case with a leading `(?i)`; without it literals stay literals.
    let Some(body) = rust.strip_prefix("(?i)") else {
        return false;
    };
    let Ok(hir) = regex_syntax::ParserBuilder::new().utf8(false).build().parse(body) else {
        return false;
    };
    top_level(&hir).iter().any(|p| match p {
        Part::Lit(run) => run.to_ascii_lowercase().windows(sc.len()).any(|w| w == sc),
        _ => false,
    })
}

/// Name text as a regex literal.
fn escape(text: &str) -> String {
    text.replace('.', "\\.")
}

/// Splits a rule's options at unescaped `;` into (keyword, value) pairs. As in Suricata, quotes
/// don't protect a `;` (a value writes it `\;` or `|3b|`), so a stray quote (`pcre:"/^["']?x/"`)
/// is just a byte.
fn split_options(body: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = body.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                cur.push(c);
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            }
            ';' => {
                push_option(&mut out, &cur);
                cur.clear();
            }
            _ => cur.push(c),
        }
    }
    push_option(&mut out, &cur);
    out
}

fn push_option(out: &mut Vec<(String, String)>, text: &str) {
    let text = text.trim();
    if text.is_empty() {
        return;
    }
    let (k, v) = text.split_once(':').unwrap_or((text, ""));
    out.push((k.trim().to_string(), v.trim().to_string()));
}

/// A `content` value's bytes (`|2e 63|` hex runs and `\` escapes read) and whether it is
/// negated.
fn content_bytes(value: &str) -> Option<(bool, Vec<u8>)> {
    let v = value.trim();
    let (negated, v) = match v.strip_prefix('!') {
        Some(rest) => (true, rest.trim_start()),
        None => (false, v),
    };
    let inner = v.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = Vec::with_capacity(inner.len());
    let mut bytes = inner.bytes();
    while let Some(b) = bytes.next() {
        match b {
            b'\\' => out.push(bytes.next()?),
            b'|' => {
                let mut hex = Vec::new();
                loop {
                    match bytes.next()? {
                        b'|' => break,
                        b' ' => {}
                        h => hex.push(h),
                    }
                }
                if hex.len() % 2 != 0 {
                    return None;
                }
                for pair in hex.chunks(2) {
                    let s = std::str::from_utf8(pair).ok()?;
                    out.push(u8::from_str_radix(s, 16).ok()?);
                }
            }
            _ => out.push(b),
        }
    }
    Some((negated, out))
}

/// A `pcre` value's body; `None` for a negated pcre or one with a flag other than `i` and `s`
/// (relative and buffer flags narrow it).
fn pcre_body(value: &str) -> Option<String> {
    let v = value.trim();
    let inner = v.strip_prefix('"')?.strip_suffix('"')?;
    let inner = inner.replace("\\;", ";").replace("\\\"", "\"");
    let rest = inner.strip_prefix('/')?;
    let close = rest.rfind('/')?;
    let (body, flags) = (rest.get(..close)?, rest.get(close.saturating_add(1)..)?);
    if body.is_empty() || !flags.bytes().all(|f| matches!(f, b'i' | b's')) {
        return None;
    }
    Some(body.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Flags, Kind, RuleType};

    /// The (type, kind, key, flags) of each rule a line gives, or the warning/error.
    fn read(rule: &str) -> Result<Vec<(RuleType, Kind, String, Flags)>, String> {
        match suricata_line(rule, false) {
            Line::Items(items) => {
                let mut out = Vec::new();
                for i in items {
                    match i {
                        Item::Rule(r) => out.push((r.rule_type, r.kind, r.key, r.flags)),
                        Item::Notice(_) => {}
                        other => return Err(format!("{other:?}")),
                    }
                }
                Ok(out)
            }
            Line::Skipped => Err("skipped".into()),
        }
    }

    fn name(rule: &str) -> (String, Flags) {
        let r = read(rule).unwrap();
        assert_eq!(r.len(), 1, "{rule}: {r:?}");
        let (t, k, key, f) = r.into_iter().next().unwrap();
        assert_eq!((t, k), (RuleType::Dns, Kind::Name), "{rule}");
        (key, f)
    }

    fn regex(rule: &str) -> String {
        let r = read(rule).unwrap();
        assert_eq!(r.len(), 1, "{rule}: {r:?}");
        let (t, k, key, _) = r.into_iter().next().unwrap();
        assert_eq!((t, k), (RuleType::Dns, Kind::Regex), "{rule}");
        key
    }

    fn not_converted(rule: &str) {
        assert_eq!(
            read(rule),
            Err(format!(
                "{:?}",
                Item::Warning {
                    rule_type: None,
                    reason: WarnReason::Unconverted
                }
            )),
            "{rule}"
        );
    }

    const DNS: &str = "alert dns $HOME_NET any -> any any";
    const TLS: &str = "alert tls $HOME_NET any -> $EXTERNAL_NET any";

    fn rule(header: &str, opts: &str) -> String {
        format!(
            "{header} (msg:\"ET test\\; with semicolon\"; {opts} classtype:trojan-activity; sid:1; rev:1; metadata:created_at 2020_01_01;)"
        )
    }

    #[test]
    fn exact_names() {
        for opts in [
            "dns.query; content:\"Bad.example\"; bsize:11; nocase;",
            "dns_query; content:\"bad.example\"; depth:11; nocase; isdataat:!1,relative;",
            "dns.query; content:\"bad.example\"; startswith; endswith;",
            "dns.query; dotprefix; content:\".bad.example\"; startswith; endswith;",
            "tls.sni; content:\"bad|2e|example\"; bsize:11;",
            "flow:established,to_server; http.host; content:\"bad.example\"; bsize:11; fast_pattern;",
        ] {
            let header = if opts.contains("dns") { DNS } else { TLS };
            assert_eq!(
                name(&rule(header, opts)),
                ("example.bad".into(), Flags::B_EXACT),
                "{opts}"
            );
        }
        assert_eq!(
            name(&rule(
                TLS,
                "tls_cert_subject; content:\"CN=Bad.example\"; nocase; isdataat:!1,relative;"
            )),
            ("example.bad".into(), Flags::B_EXACT)
        );
        assert_eq!(
            name(&rule(
                TLS,
                "tls.cert_subject; content:\"CN=*.bad.example\"; endswith;"
            )),
            ("example.bad".into(), Flags::B_SUBS)
        );
    }

    #[test]
    fn subdomains() {
        assert_eq!(
            name(&rule(
                DNS,
                "dns.query; dotprefix; content:\".bad.example\"; nocase; endswith;"
            )),
            ("example.bad".into(), Flags::B_EXACT | Flags::B_SUBS)
        );
        assert_eq!(
            name(&rule(
                DNS,
                "dns.query; content:\".bad.example\"; nocase; endswith;"
            )),
            ("example.bad".into(), Flags::B_SUBS)
        );
    }

    #[test]
    fn regexes() {
        // A whole domain at the end: the domain and its subdomains.
        assert_eq!(
            name(&rule(DNS, "dns.query; content:\"panhardware.com\"; endswith;")),
            ("com.panhardware".into(), Flags::B_EXACT | Flags::B_SUBS)
        );
        // Text that isn't a whole domain: names ending in it.
        assert_eq!(
            regex(&rule(DNS, "dns.query; content:\"-cdn\"; endswith;")),
            "/-cdn$/"
        );
        assert_eq!(
            regex(&rule(DNS, "dns.query; content:\"bad.example\"; startswith;")),
            "/^bad\\.example/"
        );
        assert_eq!(
            regex(&rule(DNS, "dns.query; content:\"evil-cdn\";")),
            "/evil-cdn/"
        );
        assert_eq!(
            regex(&rule(DNS, "dns.query; dotprefix; content:\".bad.example\";")),
            "/(^|\\.)bad\\.example/"
        );
        assert_eq!(
            regex(&rule(TLS, "tls_cert_subject; content:\"CN=bad.example\";")),
            "/^bad\\.example/"
        );
        assert_eq!(
            regex(&rule(DNS, "dns.query; pcre:\"/^[a-z]{16}\\.bad\\.example$/i\";")),
            "/^[a-z]{16}\\.bad\\.example$/"
        );
        // A legacy `http_host` content.
        assert_eq!(
            regex(&rule(
                "alert http $HOME_NET any -> $EXTERNAL_NET any",
                "content:\"bad.example\"; http_host;"
            )),
            "/bad\\.example/"
        );
    }

    #[test]
    fn addresses() {
        let r = read(&rule(
            "alert ip $HOME_NET any -> [192.0.2.1,198.51.100.0/24,192.0.2.1,2001:db8::/32] any",
            "threshold: type limit, track by_src, seconds 3600, count 1; flowbits:set,ET.Evil;",
        ))
        .unwrap();
        let keys: Vec<(RuleType, Kind, &str)> =
            r.iter().map(|(t, k, key, _)| (*t, *k, key.as_str())).collect();
        assert_eq!(
            keys,
            [
                (RuleType::Ip, Kind::IpRange, "192.0.2.1"),
                (RuleType::Ip, Kind::IpRange, "198.51.100.0/24"),
                (RuleType::Ip, Kind::IpRange, "2001:db8::/32"),
            ]
        );
        // A spaced list is one field, as Suricata reads it.
        let spaced = read(&rule(
            "alert ip $HOME_NET any -> [192.0.2.1, 198.51.100.1] any",
            "",
        ))
        .unwrap();
        let keys: Vec<&str> = spaced.iter().map(|r| r.2.as_str()).collect();
        assert_eq!(keys, ["192.0.2.1", "198.51.100.1"]);
        let inbound = read(&rule("alert tcp 203.0.113.7 any -> $HOME_NET any", "")).unwrap();
        assert_eq!(inbound.len(), 1);
        assert_eq!(inbound[0].2, "203.0.113.7");
        // MISP's outgoing IP rule: `isnotset` and `set` of one bit only stop a second alert.
        let misp = read(&rule(
            "alert ip $HOME_NET any -> 198.51.100.7 any",
            "flow:not_established,to_server; flowbits:isnotset,outbound_ioc; flowbits:set,outbound_ioc;",
        ))
        .unwrap();
        assert_eq!(misp.len(), 1);
        assert_eq!(misp[0].2, "198.51.100.7");
    }

    #[test]
    fn narrower_rules_are_not_converted() {
        for (header, opts) in [
            // Another buffer narrows the name.
            (
                "alert http $HOME_NET any -> $EXTERNAL_NET any",
                "http.uri; content:\"/gate.php\"; http.host; content:\".ddns.net\"; endswith;",
            ),
            // Two contents on the name.
            (DNS, "dns.query; content:\"bad\"; content:\".example\"; endswith;"),
            // Contents and a pcre not anchored at the end, or a negation beside them.
            (
                DNS,
                "dns.query; content:\"tiktok\"; pcre:\"/tiktok.{0,30}\\.ml/\";",
            ),
            (
                DNS,
                "dns.query; content:\".example\"; content:!\".doh.\"; pcre:\"/^[a-z]+\\.example$/\";",
            ),
            // Two positive contents beside a negation.
            (
                DNS,
                "tls.sni; content:\"outlook\"; content:\".github.io\"; endswith; content:!\"www\";",
            ),
            // A negation on another buffer.
            (
                "alert http $HOME_NET any -> $EXTERNAL_NET any",
                "http.host; content:\".bad.example\"; endswith; http.uri; content:!\"/ok\";",
            ),
            // A larger `bsize` around text that isn't a whole domain, or at its start.
            (DNS, "dns.query; bsize:20; content:\"evil\";"),
            (DNS, "dns.query; bsize:20; content:\"bad.example\"; startswith;"),
            (DNS, "dns.query; content:!\"bad.example\";"),
            (DNS, "dns.query; content:\"bad.example\"; bsize:>20;"),
            (DNS, "dns.query; content:\"bad.example\"; offset:2;"),
            (DNS, "dns.query; content:\"bad.example\"; distance:0;"),
            (
                DNS,
                "flowbits:isset,ET.x; dns.query; content:\"bad.example\"; bsize:11;",
            ),
            (
                DNS,
                "flowbits:noalert; dns.query; content:\"bad.example\"; bsize:11;",
            ),
            // `isnotset` without a `set` of the same bit can be an exception.
            (
                "alert ip $HOME_NET any -> 198.51.100.7 any",
                "flowbits:isnotset,ET.allowed;",
            ),
            (
                "alert ip $HOME_NET any -> 198.51.100.7 any",
                "flowbits:isnotset,ET.allowed; flowbits:set,ET.seen;",
            ),
            (
                DNS,
                "dns.query; content:\"bad.example\"; bsize:11; byte_test:1,>,2,0;",
            ),
            // Literal header addresses narrow the name; a payload match narrows the addresses.
            (
                "alert tls $HOME_NET any -> [192.0.2.1] any",
                "tls.sni; content:\"bad.example\"; bsize:11;",
            ),
            ("alert tcp $HOME_NET any -> 192.0.2.1 any", "content:\"|00 01|\";"),
            // A payload content, a variable header.
            (
                "alert tcp $HOME_NET any -> $EXTERNAL_NET any",
                "content:\"bad.example\";",
            ),
            ("alert ip $HOME_NET any -> $EXTERNAL_NET any", ""),
            ("alert ip $HOME_NET any -> ![192.0.2.1] any", ""),
            // A subject without `CN=`, or a pcre on it.
            (TLS, "tls.cert_subject; content:\"O=Bad Corp\";"),
            (TLS, "tls.cert_subject; pcre:\"/CN=[a-z]+/\";"),
            // A pcre Go's syntax refuses, or with a relative flag.
            (DNS, "dns.query; pcre:\"/^(?=x)bad/\";"),
            (DNS, "dns.query; pcre:\"/bad/R\";"),
            // Content no name holds.
            (DNS, "dns.query; content:\"bad|0d 0a|\";"),
            (
                "pass dns $HOME_NET any -> any any",
                "dns.query; content:\"ok.example\"; bsize:10;",
            ),
        ] {
            not_converted(&rule(header, opts));
        }
    }

    #[test]
    fn several_name_conditions() {
        // Contents that prefilter a pcre anchored at the end: the pcre.
        assert_eq!(
            regex(&rule(
                DNS,
                "dns.query; bsize:13; content:\"thre3\"; fast_pattern; content:\".top\"; nocase; endswith; pcre:\"/^(?:[a-z]{2})thre3(?:[a-z]{2})\\x2etop$/\";",
            )),
            "/^(?:[a-z]{2})thre3(?:[a-z]{2})\\x2etop$/"
        );
        // Contents with positions the pcre's top level doesn't show (`offset`, `distance`).
        not_converted(&rule(
            DNS,
            "dns.query; content:\"61643\"; offset:5; depth:5; content:\"31303\"; distance:7; within:5; pcre:\"/^[a-z0-9]{5}61643[0-9]{2}31303\\.bad\\.example$/\";",
        ));
        // Contents the pcre doesn't hold: the pcre alone would match far more.
        not_converted(&rule(
            "alert http $HOME_NET any -> $EXTERNAL_NET any",
            "http.host; content:\"lnstagram\"; fast_pattern; pcre:\"/\\.(?:tk|gq|ga|xyz|ml|cf)$/\";",
        ));
        not_converted(&rule(
            DNS,
            "dns.query; content:\"efkezwpdxpsq3l\"; startswith; pcre:\"/\\.[a-z]{26}\\.[a-z]{2,8}$/\";",
        ));
        // Containment in the regex's text isn't a proof (an alternation, an anchor the pcre
        // doesn't keep, a length it doesn't fix).
        for opts in [
            "dns.query; content:\"bad\"; pcre:\"/^(bad|good)\\.example$/\";",
            "dns.query; content:\"bad\"; startswith; pcre:\"/^[a-z]*bad\\.example$/\";",
            "dns.query; bsize:20; content:\"bad\"; pcre:\"/^[a-z]*bad\\.example$/\";",
            "dns.query; content:\"bad\"; pcre:\"/^(?:bad)?\\.example$/\";",
        ] {
            not_converted(&rule(DNS, opts));
        }
        // An escaped `$` doesn't anchor.
        not_converted(&rule(DNS, "dns.query; content:\"x\"; pcre:\"/x\\$/\";"));
        // `.domain` with negations beside it: the domain.
        assert_eq!(
            name(&rule(
                DNS,
                "dns.query; dotprefix; content:\".bad.example\"; fast_pattern; nocase; endswith; content:!\"www\";",
            )),
            ("example.bad".into(), Flags::B_EXACT | Flags::B_SUBS)
        );
    }

    #[test]
    fn domains_in_longer_names_and_subjects() {
        // A whole domain under a larger `bsize`: the domain and its subdomains.
        assert_eq!(
            name(&rule(
                DNS,
                "dns.query; bsize:21; content:\"htardwarehu.icu\"; fast_pattern; nocase;"
            )),
            ("icu.htardwarehu".into(), Flags::B_EXACT | Flags::B_SUBS)
        );
        // A subject content that is a domain, without `CN=`.
        assert_eq!(
            name(&rule(
                TLS,
                "tls.cert_subject; content:\"system-services.site\"; fast_pattern;"
            )),
            ("site.system-services".into(), Flags::B_EXACT | Flags::B_SUBS)
        );
        assert_eq!(
            name(&rule(
                TLS,
                "tls.cert_subject; content:\".livehost.live\"; nocase; isdataat:!1,relative;"
            )),
            ("live.livehost".into(), Flags::B_SUBS)
        );
        // An address as the exact host: an `ip` indicator.
        let r = read(&rule(
            "alert http $HOME_NET any -> $EXTERNAL_NET any",
            "flow:established,to_server; http.host; bsize:13; content:\"198.51.100.61\";",
        ))
        .unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!(
            (r[0].0, r[0].1, r[0].2.as_str()),
            (RuleType::Ip, Kind::IpRange, "198.51.100.61")
        );
        // Kill-switch rules convert like any other (#308: a plain block).
        assert_eq!(
            regex(
                "alert http $HOME_NET any -> $EXTERNAL_NET any (msg:\"ET MALWARE W32/WannaCry.Ransomware Killswitch Domain HTTP Request 1\"; flow:established,to_server; http.host; content:\"iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea\"; fast_pattern; sid:2024298; rev:3;)"
            ),
            "/iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea/"
        );
    }

    #[test]
    fn pcre_shortcuts_are_literals_every_match_holds() {
        // urlfilter's shortcut, which `adblock` rules keep, would need `bmalware`, `example` or
        // `x2eevil` here and miss each hit: these start `(?:)`, which leaves them none. `top` is
        // in every match of the last, so it stays.
        use crate::matcher::{BundleMatcher, BundlePurpose, Outcome};
        let ctx = crate::QueryCtx {
            qtype: crate::rrtype::types::A,
            client_ip: None,
            client_names: &[],
            client_tags: &[],
        };
        for (pcre, key, shortcut, hit, miss) in [
            (
                r"/\bmalware\b/",
                r"/(?:)\bmalware\b/",
                None,
                "malware.example",
                "antimalware.example",
            ),
            (
                r"/evil\.example$|bad\.test$/",
                r"/(?:)evil\.example$|bad\.test$/",
                None,
                "bad.test",
                "bad.test.example",
            ),
            (
                r"/\x2eevil\.example$/",
                r"/(?:)\x2eevil\.example$/",
                None,
                "a.evil.example",
                "aevil.example",
            ),
            (
                r"/^[a-z]{8}\.top$/",
                r"/^[a-z]{8}\.top$/",
                Some("top"),
                "abcdefgh.top",
                "abcdefg.top",
            ),
        ] {
            let text = rule(DNS, &format!("dns.query; pcre:\"{pcre}\";"));
            let Line::Items(items) = suricata_line(&text, false) else {
                panic!("{pcre}: skipped");
            };
            let rules: Vec<crate::Rule> = items
                .into_iter()
                .filter_map(|i| if let Item::Rule(r) = i { Some(r) } else { None })
                .collect();
            assert_eq!(
                rules.iter().map(|r| r.key.as_str()).collect::<Vec<_>>(),
                [key],
                "{pcre}"
            );
            let spec = rules[0].pattern_spec().unwrap();
            assert_eq!(spec.shortcut.as_deref(), shortcut, "{pcre}");
            let m = BundleMatcher::new(BundlePurpose::Block, rules);
            assert_eq!(m.match_dotted(hit, &ctx).outcome, Outcome::Block, "{pcre} {hit}");
            assert_eq!(m.match_dotted(miss, &ctx).outcome, Outcome::None, "{pcre} {miss}");
        }
    }

    #[test]
    fn syntax_errors() {
        for line in [
            "alert dns any any -> any any",
            "alert dns any any -> any any (msg:\"x\"",
            "alert dns any any any any (sid:1;)",
            "frobnicate dns any any -> any any (sid:1;)",
        ] {
            assert!(
                matches!(suricata_line(line, false), Line::Items(ref i) if i == &[Item::Error(ErrorReason::Syntax)]),
                "{line}"
            );
        }
    }

    /// Suricata reads a `*` in a content as that character, so such a signature says nothing about the
    /// names below. Only a certificate has names with one.
    #[test]
    fn a_star_is_a_wildcard_only_in_a_certificates_name() {
        for opts in [
            r#"dns.query; content:"*.bad.example"; bsize:13;"#,
            // The domain in a longer name.
            r#"dns.query; content:"*.bad.example"; bsize:20;"#,
            // As a regex, `^*` would match at every place.
            r#"dns.query; content:"*.bad.example"; startswith;"#,
            r#"dns.query; content:"*.bad.example";"#,
            r#"dns.query; dotprefix; content:"*.bad.example"; endswith;"#,
            r#"tls.sni; content:"*.bad.example"; startswith; endswith;"#,
            r#"tls.sni; content:"|2a|.bad.example"; endswith;"#,
            r#"content:"*.bad.example"; http_host; depth:13; isdataat:!1,relative;"#,
            // As for `.example`: without `CN=`, a word isn't a domain.
            r#"tls.cert_subject; content:"*.example"; endswith;"#,
        ] {
            not_converted(&rule(TLS, opts));
        }
        for opts in [
            r#"tls.cert_subject; content:"CN=*.bad.example"; endswith;"#,
            r#"tls.cert_subject; content:"*.bad.example"; endswith;"#,
        ] {
            assert_eq!(
                name(&rule(TLS, opts)),
                ("example.bad".into(), Flags::B_SUBS),
                "{opts}"
            );
        }
        // In a pcre a star is one only when escaped, as in the rule.
        let literal = r#"dns.query; pcre:"/^\*\.bad\.example$/";"#;
        assert_eq!(regex(&rule(DNS, literal)), r"/^\*\.bad\.example$/");
    }

    /// A list's `.name` means the names below, and its `name.` is `name`. In a signature a dot is a dot.
    #[test]
    fn a_dot_too_many_is_not_read_as_in_a_list() {
        let warned = |opts: &str, reason| {
            let want = Item::Warning {
                rule_type: None,
                reason,
            };
            assert_eq!(read(&rule(DNS, opts)), Err(format!("{want:?}")), "{opts}");
        };
        for opts in [
            r#"dns.query; dotprefix; content:"..buzz"; endswith;"#,
            r#"dns.query; dotprefix; content:"..bad.example"; startswith; endswith;"#,
            r#"dns.query; content:"..bad.example"; endswith;"#,
            r#"dns.query; content:"bad..example";"#,
            r#"dns.query; content:".bad.example"; bsize:12;"#,
            r#"tls.sni; content:".bad.example"; startswith;"#,
        ] {
            warned(opts, WarnReason::NeverMatches);
        }
        for opts in [
            r#"http.host; content:"bad.example."; bsize:12;"#,
            r#"dns.query; dotprefix; content:".bad.example."; endswith;"#,
        ] {
            warned(opts, WarnReason::Unconverted);
        }
        // More text than a DNS regex may have.
        let long = "a".repeat(MAX_PATTERN_LEN);
        let too_long = |more: usize| WarnReason::PatternTooLong {
            len: MAX_PATTERN_LEN + more,
        };
        warned(&format!(r#"dns.query; content:"{long}";"#), too_long(2));
        warned(&format!(r#"dns.query; pcre:"/^{long}$/";"#), too_long(4));
        // A certificate's `.name` is for the names below, as its `*.name`.
        assert_eq!(
            name(&rule(
                TLS,
                r#"tls.cert_subject; content:"CN=.bad.example"; endswith;"#
            )),
            ("example.bad".into(), Flags::B_SUBS)
        );
    }

    /// The warning about a rule that never matches names the rule, however many others come first.
    #[test]
    fn a_rule_that_never_matches_is_named_in_the_samples() {
        use crate::formats::{Format, ParseConfig, parse_lines};
        let mut text = format!("{}\n", rule(DNS, "dns.query; content:\"bad\"; offset:2;")).repeat(20);
        text.push_str(
            r#"alert dns any any -> any any (msg:"x"; dns.query; dotprefix; content:"..buzz"; endswith; sid:77;)"#,
        );
        let cfg = ParseConfig::new(Format::Suricata, DomainsAs::Exact, jiff::Timestamp::UNIX_EPOCH);
        let stats = parse_lines(text.as_bytes(), &cfg, |_| {}).unwrap();
        assert_eq!(stats.warning_reasons["NeverMatches"], 1);
        assert_eq!(stats.warning_samples.len(), 6, "five of the others");
        let sample = stats.warning_samples.last().unwrap();
        assert_eq!((sample.line_no, sample.reason.as_str()), (21, "NeverMatches"));
        assert!(sample.text.starts_with("sid:77 alert dns "), "{}", sample.text);
    }

    /// A condition that a name rule or the regex can't hold leaves the rule out.
    #[test]
    fn conditions_beside_a_pcre_or_domain_are_not_dropped() {
        for opts in [
            // A pcre with a negation, `dotprefix` or `bsize` beside it.
            r#"dns.query; pcre:"/^[a-z]+\.bad\.example$/"; content:!"www";"#,
            r#"dns.query; dotprefix; pcre:"/^[a-z]+\.bad\.example$/";"#,
            r#"dns.query; bsize:20; pcre:"/^[a-z]+\.bad\.example$/";"#,
            // Contents the pcre doesn't imply at their place, or a `bsize` it can miss.
            r#"dns.query; content:"bad"; startswith; pcre:"/[a-z]*bad\.example$/";"#,
            r#"dns.query; content:"bad"; offset:4; pcre:"/^bad\.example$/";"#,
            r#"dns.query; bsize:15; content:"bad"; pcre:"/bad\.example$/";"#,
            r#"dns.query; bsize:11; content:"bad"; pcre:"/bad\.example$/";"#,
            r#"dns.query; bsize:12; content:"bad"; pcre:"/^bad[a-z]{1,9}\.example$/";"#,
            // A content narrowed by a negation or by what follows it.
            r#"dns.query; content:"bad.example"; endswith; content:!"www.bad.example";"#,
            r#"dns.query; content:"bad.example"; isdataat:5,relative;"#,
            // Another buffer.
            r#"tls.cert_subject; content:"bad"; tls.sni; pcre:"/^bad\.example$/";"#,
            r#"tls.cert_subject; content:".bad.example"; endswith; tls.sni; content:!"www";"#,
            r#"tls.cert_subject; content:"CN=bad.example"; bsize:14;"#,
            r#"tls.cert_subject; dotprefix; content:".bad.example";"#,
            // Text that can't start a name after `dotprefix`, or is an address.
            r#"dns.query; dotprefix; content:"bad.example"; startswith;"#,
            r#"dns.query; content:".192.0.2.1"; endswith;"#,
        ] {
            not_converted(&rule(DNS, opts));
        }
        // These say no more than the rule they give.
        for opts in [
            r#"dns.query; content:"bad.example"; offset:0; depth:11; endswith;"#,
            r#"dns.query; pkt_data; content:"bad.example"; http_host; startswith; endswith;"#,
        ] {
            let want = ("example.bad".to_string(), Flags::B_EXACT);
            assert_eq!(name(&rule(DNS, opts)), want, "{opts}");
        }
        let captured = r#"dns.query; content:"bad"; startswith; pcre:"/^(bad)\.example$/";"#;
        assert_eq!(regex(&rule(DNS, captured)), r"/^(bad)\.example$/");
    }
}
