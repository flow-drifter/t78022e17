//! The `suricata` format (feeds.md §4): Suricata rule files, such as Emerging Threats Open.
//!
//! Core keeps the rules as written and serves them per bundle (`/lists/<bundle>.rules`). This
//! module copies the rules Picket can express as ordinary entries, each with the rule as its raw
//! text:
//!
//! - **Names.** A rule whose only condition is one `content` (or one `pcre`) on a name buffer
//!   (`dns.query`, `tls.sni`, `http.host`, or a content with the legacy `http_host` modifier),
//!   or one `CN=` content on `tls.cert_subject`, becomes a `dns` rule. A content anchored at both
//!   ends (`bsize` equal to its length, `startswith` with `endswith`, `depth` equal to its length,
//!   `isdataat:!1,relative`) is the exact name; `dotprefix` with `.name` and an end anchor is the
//!   name and its subdomains; `.name` with an end anchor is its subdomains only; any other
//!   content is an escaped `/regex/` rule, and a `pcre` its own regex (when Go's syntax takes it).
//! - **Addresses.** A rule without payload conditions whose header names literal addresses
//!   (`alert ip $HOME_NET any -> [192.0.2.1,198.51.100.0/24] any`) gives an `ip` indicator per
//!   address, whichever side names them. Its protocol and ports aren't kept: a listed address is
//!   blocked whole.
//!
//! Anything else (another buffer, a second content, a negation, `flowbits:isset`, a keyword this
//! module doesn't know, header addresses together with a payload match, `pass` rules, rules
//! their authors rate `confidence Low`, and rules about a malware kill-switch domain, which must
//! keep resolving) isn't
//! copied: blocking the whole name or address would block more than the rule does. Such a rule
//! is a warning ([`WarnReason::Unconverted`]), never a parse error. Commented-out rules are
//! comments.

use std::collections::BTreeSet;
use std::net::IpAddr;

use crate::classify::{self, ErrorReason, Item, Line, WarnReason};
use crate::formats::{DomainsAs, ip_indicator, plain_token};
use crate::ip::IpRange;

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
        start: bool,
        end: bool,
        depth: Option<usize>,
        offset: Option<usize>,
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
    Line::Items(vec![Item::Warning {
        rule_type: None,
        reason: WarnReason::Unconverted,
    }])
}

fn syntax() -> Line {
    Line::Items(vec![Item::Error(ErrorReason::Syntax)])
}

/// Reads one non-comment line of a `suricata` file (module docs).
pub(crate) fn suricata_line(text: &str, strict: bool) -> Line {
    let Some(open) = text.find('(') else {
        return syntax();
    };
    let (Some(header), Some(rest)) = (text.get(..open), text.get(open.saturating_add(1)..)) else {
        return syntax();
    };
    let Some(body) = rest.trim_end().strip_suffix(')') else {
        return syntax();
    };
    let head: Vec<&str> = header.split_whitespace().collect();
    let [action, _proto, src, _sport, dir, dst, _dport] = head.as_slice() else {
        return syntax();
    };
    if !matches!(*dir, "->" | "<>" | "=>") {
        return syntax();
    }
    let action = action.to_ascii_lowercase();
    if action != "pass" && !BLOCK_ACTIONS.contains(&action.as_str()) {
        return syntax();
    }
    let options = split_options(body);
    if action == "pass" {
        return unconverted();
    }
    let Some(rule) = read_options(&options) else {
        return unconverted();
    };
    let addrs: Vec<IpRange> = [src, dst]
        .iter()
        .filter_map(|g| literal_addresses(g))
        .flatten()
        .collect();
    match rule.matchers.as_slice() {
        [] if !addrs.is_empty() => {
            let mut seen = BTreeSet::new();
            Line::Items(
                addrs
                    .into_iter()
                    .filter(|r| seen.insert(r.to_text()))
                    .map(|r| Item::Rule(ip_indicator(r)))
                    .collect(),
            )
        }
        [m] if !has_literal(src) && !has_literal(dst) => name_items(m, &rule, strict),
        _ => unconverted(),
    }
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
    for (name, value) in options {
        let name = name.to_ascii_lowercase();
        let n = name.as_str();
        // A kill-switch domain (WannaCry's) must resolve: blocking it would start the malware.
        if n == "msg" && is_kill_switch(value) {
            return None;
        }
        // A rule its authors rate low-confidence is a lead, not a block.
        if n == "metadata" && is_low_confidence(value) {
            return None;
        }
        if NEUTRAL.contains(&n) {
            continue;
        }
        match n {
            "flowbits" => {
                let verb = value.split(',').next().unwrap_or("").trim().to_ascii_lowercase();
                if !matches!(verb.as_str(), "set" | "unset" | "toggle") {
                    return None;
                }
            }
            "dns.query" | "dns_query" | "tls.sni" | "tls_sni" | "http.host" => buf = Buffer::Name,
            "tls.cert_subject" | "tls_cert_subject" => buf = Buffer::Subject,
            "pkt_data" => buf = Buffer::Payload,
            "content" => {
                let (negated, bytes) = content_bytes(value)?;
                if negated {
                    return None;
                }
                out.matchers.push(Matcher::Content {
                    buf,
                    bytes,
                    start: false,
                    end: false,
                    depth: None,
                    offset: None,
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
            "startswith" | "endswith" | "depth" | "offset" | "isdataat" => {
                let Some(Matcher::Content {
                    start,
                    end,
                    depth,
                    offset,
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
                    _ => {
                        let v: String = value.split_whitespace().collect();
                        if v != "!1,relative" {
                            return None;
                        }
                        *end = true;
                    }
                }
            }
            "bsize" if buf == Buffer::Name => out.bsize = Some(value.trim().parse().ok()?),
            "dotprefix" if buf == Buffer::Name => out.dotprefix = true,
            // Another sticky buffer, a modifier that narrows (`distance`, `within`, `http_uri`
            // …), `noalert`, or a keyword this module doesn't know.
            _ => return None,
        }
    }
    Some(out)
}

/// True for a rule about a kill-switch domain (ET writes "Killswitch" in its message).
fn is_kill_switch(msg: &str) -> bool {
    let m: String = msg
        .chars()
        .filter(|c| c.is_ascii_alphabetic())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    m.contains("killswitch")
}

/// True for `metadata:… confidence Low, …`.
fn is_low_confidence(metadata: &str) -> bool {
    metadata.split(',').any(|kv| {
        let mut w = kv.split_whitespace();
        w.next().is_some_and(|k| k.eq_ignore_ascii_case("confidence"))
            && w.next().is_some_and(|v| v.eq_ignore_ascii_case("low"))
    })
}

/// The rule for a rule's one matcher, when it is on a name buffer (module docs).
fn name_items(m: &Matcher, rule: &Options, strict: bool) -> Line {
    match m {
        // DNS regex rules are case-insensitive, so `i` changes nothing.
        Matcher::Pcre {
            buf: Buffer::Name,
            body,
        } if !rule.dotprefix && rule.bsize.is_none() => regex_items(body, strict),
        Matcher::Content {
            buf,
            bytes,
            start,
            end,
            depth,
            offset,
        } => {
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
                Buffer::Name => {
                    let exact = match rule.bsize {
                        None => false,
                        Some(b) if b == len && !rule.dotprefix => true,
                        Some(_) => return unconverted(),
                    };
                    name_content(&text, start || exact, *end || exact, rule.dotprefix, strict)
                }
                Buffer::Subject => {
                    let Some(cn) = text.strip_prefix("cn=") else {
                        return unconverted();
                    };
                    subject_content(cn, *end, strict)
                }
                Buffer::Payload => unconverted(),
            }
        }
        Matcher::Pcre { .. } => unconverted(),
    }
}

/// A name buffer's content (module docs).
fn name_content(text: &str, start: bool, end: bool, dotprefix: bool, strict: bool) -> Line {
    if !is_name_text(text) {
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
            (true, true, _) => exact(text, DomainsAs::Exact, strict),
            (false, true, Some(base)) => exact(&format!("*.{base}"), DomainsAs::Exact, strict),
            (false, true, None) => regex_items(&format!("{}$", escape(text)), strict),
            (true, false, _) => regex_items(&format!("^{}", escape(text)), strict),
            (false, false, _) => regex_items(&escape(text), strict),
        },
    }
}

/// A `CN=` content's name: exact (or a wildcard's subdomains) when nothing can follow it,
/// else the names it starts.
fn subject_content(cn: &str, end: bool, strict: bool) -> Line {
    if !is_name_text(cn) {
        return unconverted();
    }
    match (end, cn.starts_with("*.")) {
        (true, _) => exact(cn, DomainsAs::Exact, strict),
        (false, true) => unconverted(),
        (false, false) => regex_items(&format!("^{}", escape(cn)), strict),
    }
}

/// True for text a name's labels can hold (a leading `*.` aside).
fn is_name_text(text: &str) -> bool {
    let t = text.strip_prefix("*.").unwrap_or(text);
    t.contains(|c: char| c.is_ascii_alphanumeric())
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// A name rule: the exact name, or the name and its subdomains; `*.name` its subdomains only.
fn exact(name: &str, domains_as: DomainsAs, strict: bool) -> Line {
    let bare = name.strip_prefix("*.").unwrap_or(name);
    if bare.is_empty() || bare.parse::<IpAddr>().is_ok() {
        return unconverted();
    }
    match plain_token(name, domains_as, strict) {
        Item::Rule(r) => Line::Items(vec![Item::Rule(r)]),
        _ => unconverted(),
    }
}

/// A `/regex/` DNS rule, read as an `adblock` line reads it; a regex Go's syntax refuses (it
/// would match nothing), or one that isn't a DNS rule, isn't converted.
fn regex_items(re: &str, strict: bool) -> Line {
    let text = format!("/{re}/");
    match classify::classify_adblock_with(&text, false, strict) {
        Line::Items(items)
            if items.iter().any(|i| {
                matches!(i, Item::Rule(r) if r.rule_type == crate::RuleType::Dns
                    && crate::adguard::pattern_rust_regex(&r.key).is_ok())
            }) =>
        {
            Line::Items(items)
        }
        _ => unconverted(),
    }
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
        assert_eq!(
            regex(&rule(DNS, "dns.query; content:\"bad.example\"; endswith;")),
            "/bad\\.example$/"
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
        let inbound = read(&rule("alert tcp 203.0.113.7 any -> $HOME_NET any", "")).unwrap();
        assert_eq!(inbound.len(), 1);
        assert_eq!(inbound[0].2, "203.0.113.7");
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
            // A content and a pcre.
            (
                DNS,
                "dns.query; content:\".example\"; pcre:\"/^[a-z]+\\.example$/\";",
            ),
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
            (DNS, "dns.query; content:\"1.2.3.4\"; bsize:7;"),
            (
                "pass dns $HOME_NET any -> any any",
                "dns.query; content:\"ok.example\"; bsize:10;",
            ),
        ] {
            not_converted(&rule(header, opts));
        }
        // A kill-switch domain keeps resolving.
        not_converted(
            "alert http $HOME_NET any -> $EXTERNAL_NET any (msg:\"ET MALWARE W32/WannaCry.Ransomware Killswitch Domain HTTP Request 1\"; flow:established,to_server; http.host; content:\"iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea\"; fast_pattern; sid:2024298; rev:3;)",
        );
        not_converted(&rule(
            DNS,
            "msg:\"Kill-Switch lookup\"; dns.query; content:\"ks.example\"; bsize:10;",
        ));
        // A low-confidence rule (ET: phishing "possibly" hosted on a whole hosting domain).
        not_converted(&rule(
            DNS,
            "dns.query; dotprefix; content:\".host.example\"; endswith; metadata:created_at 2023_01_01, confidence Low, signature_severity Major;",
        ));
        assert!(
            read(&rule(
                DNS,
                "dns.query; content:\"ok.example\"; bsize:10; metadata:confidence Medium;"
            ))
            .is_ok()
        );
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
}
