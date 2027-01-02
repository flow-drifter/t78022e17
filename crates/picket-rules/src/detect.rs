//! Content-based feed format detection, confirmed-format compatibility checks, and defanged-query
//! normalization shared by feed discovery, ingestion, and entry search.

use std::io::{self, BufRead, Read};

use serde::{Deserialize, Serialize};

use crate::classify::{self, Item, Line};
use crate::formats::{
    DEFAULT_MAX_LINE_LEN, Format, ReadLine, ReadOptions, address_row, read_bounded_line, slash_comment,
};
use crate::ip::IpRange;
use crate::name::{RuleName, literal_ace, malformed_address, root_path_host, without_root_path};
use crate::suricata::parse_original_signature;

/// The start of a file that tells a text list from binary data, a web page or a JSON document.
pub const MAX_DETECT_BYTES: usize = 256 * 1024;
/// Rule lines a later file's format is checked on.
const MAX_SAMPLE_LINES: usize = 500;

/// Result of inspecting feed content to determine its format.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectOutcome {
    /// Unambiguously identified as one supported format.
    Detected(Format),
    /// No non-empty, non-comment rule lines were found.
    Empty,
    /// Multiple supported formats match cleanly; requires explicit operator selection.
    Ambiguous,
    /// Input does not match any supported feed format (e.g. HTML error page or binary data).
    Unrecognized,
    /// A list in a format Picket knows and doesn't read.
    Unsupported(Unsupported),
}

/// A list format that is refused by its name. Adblock reads its lines as parts of addresses, so the
/// list would be taken and block nothing in DNS.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Unsupported {
    Dnsmasq,
    Rpz,
}

impl Unsupported {
    /// What the file is, for a message.
    pub fn describe(self) -> &'static str {
        match self {
            Unsupported::Dnsmasq => {
                "a dnsmasq configuration (local=/, server=/ or address=/ lines), which Picket doesn't read"
            }
            Unsupported::Rpz => "a DNS response policy zone (RPZ), which Picket doesn't read",
        }
    }
}

/// Content-based detection result with candidate formats.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Detection {
    pub outcome: DetectOutcome,
    /// The formats that read the file, a detected one first.
    pub candidates: Vec<Format>,
    /// Its lines are addresses and ranges by themselves, but for a few: a list made to block
    /// those, unlike a list of names with some among them.
    pub addresses_only: bool,
}

impl Detection {
    pub fn detected_format(&self) -> Option<Format> {
        match self.outcome {
            DetectOutcome::Detected(f) => Some(f),
            _ => None,
        }
    }

    /// Narrows a content-based detection result to formats supported by the source module.
    ///
    /// Empty, unrecognized and unsupported files stay unchanged. The detected format stays when it is
    /// `allowed`; else, as for an ambiguous file, a single allowed candidate is the format and none
    /// leaves the file unrecognized.
    pub fn constrain(mut self, allowed: &[Format]) -> Self {
        self.candidates.retain(|fmt| allowed.contains(fmt));
        self.outcome = match (self.outcome, self.candidates.as_slice()) {
            (
                outcome
                @ (DetectOutcome::Empty | DetectOutcome::Unrecognized | DetectOutcome::Unsupported(_)),
                _,
            ) => outcome,
            (_, []) => DetectOutcome::Unrecognized,
            (_, [only]) => DetectOutcome::Detected(*only),
            (DetectOutcome::Detected(fmt), _) if allowed.contains(&fmt) => DetectOutcome::Detected(fmt),
            _ => DetectOutcome::Ambiguous,
        };
        self
    }
}

fn looks_binary(sample: &[u8]) -> bool {
    let check = sample.get(..sample.len().min(8192)).unwrap_or(sample);
    check.contains(&0)
}

/// Whether `sample` is UTF-8, but for a character split at its end, where the file was cut.
fn is_utf8(sample: &[u8]) -> bool {
    std::str::from_utf8(sample).map_or_else(|e| e.error_len().is_none(), |_| true)
}

/// Whether a sample that isn't UTF-8 can be a list with some text in another encoding, for the line
/// scan to judge. Binary data has control characters, but for a PDF whose streams aren't compressed.
/// The scan can't tell: Adblock reads most lines.
fn is_legacy_text(text: &str) -> bool {
    !text.trim_start().starts_with("%PDF-")
        && !text.contains(|c: char| c.is_ascii_control() && !c.is_ascii_whitespace())
}

/// A web page or XML: text that starts with `<` and has a line that starts with one of a page's own
/// tags, which may follow a comment or a title. A list that holds a page further on starts otherwise.
fn looks_html_or_xml(text: &str) -> bool {
    let text = text.trim_start_matches('\u{feff}').trim_start();
    let is_page_tag = |line: &str| {
        ["<!doctype html", "<html", "<?xml", "<head", "<body"]
            .iter()
            .any(|tag| line.get(..tag.len()).is_some_and(|l| l.eq_ignore_ascii_case(tag)))
    };
    text.starts_with('<') && text.lines().any(|l| is_page_tag(l.trim_start()))
}

/// A row of a hosts file: an address and at least one name, as the Hosts parser reads them. A number
/// or an address after it is a column of an IP list.
fn is_hosts_mapping_line(line: &str) -> bool {
    classify::hosts_line_names(line)
        .and_then(|(_, mut names)| names.next())
        .map(|n| root_path_host(n).unwrap_or(n))
        .is_some_and(|n| is_name(n) && !malformed_address(n))
}

/// A name, or one a list has although its `xn--` label is not valid: the parsers count both.
fn is_name(text: &str) -> bool {
    RuleName::parse(text).is_ok() || literal_ace(text).is_some()
}

/// An address or a range, or an IPv6 address in brackets.
fn address(token: &str) -> Option<IpRange> {
    classify::bracketed_ip(token).or_else(|| IpRange::parse(token))
}

/// One Plain value: an address, a range, a name (maybe after `*.` or `.`), a hostname glob or a
/// domain's regex.
fn is_plain_token(token: &str) -> bool {
    if address(token).is_some() || crate::bare::rule(token, ReadOptions::default()).is_some() {
        return true;
    }
    let name = plain_name(token);
    is_name(name) && !malformed_address(name)
}

/// The name of a Plain value, without the `*.` or `.` before it and the `/` after it.
fn plain_name(token: &str) -> &str {
    let token = without_root_path(token);
    token
        .strip_prefix("*.")
        .or_else(|| token.strip_prefix('.'))
        .unwrap_or(token)
}

fn has_adblock_only_syntax(line: &str) -> bool {
    (line.starts_with("//") && slash_comment(line).is_none())
        || line.starts_with("||")
        || line.starts_with("@@")
        || line.starts_with('|')
        || (line.starts_with('/') && line.ends_with('/'))
        || line.contains('^')
        || line.contains("##")
        || line.contains("#@#")
        || line.contains("#?#")
        || line.contains('$')
        || line.contains('*')
}

/// The first token of a line, when any later token is a comment (starts with `#`, `;` or `!`), as
/// the Plain parser reads it.
pub(crate) fn sole_token(line: &str) -> Option<&str> {
    let mut tokens = line.split_whitespace();
    let value = tokens.next()?;
    let rest_is_comment = tokens.next().is_none_or(|t| t.starts_with(['#', ';', '!']));
    rest_is_comment.then_some(value)
}

/// The value of a Plain line: its [`sole_token`], when that is a Plain entry.
pub(crate) fn plain_value(line: &str) -> Option<&str> {
    sole_token(line).filter(|value| is_plain_token(value))
}

/// [`has_adblock_only_syntax`] on a Hosts or Plain line without the inline comment its parser
/// drops: a Hosts line ends at its first `#`, and a line with a [`plain_value`] has none, whatever
/// its comment holds. Other lines, Adblock regex rules among them, are checked whole.
fn has_adblock_only_syntax_outside_comments(line: &str) -> bool {
    if is_hosts_mapping_line(line) {
        return has_adblock_only_syntax(line.split('#').next().unwrap_or(""));
    }
    plain_value(line).is_none() && address_row(line).is_none() && has_adblock_only_syntax(line)
}

/// A line of a web page's styles or scripts, by its end. No list has many of these.
fn is_code(line: &str) -> bool {
    line.ends_with(['{', '}', ';'])
}

/// A line that hardly anything but a list has: one that starts with an address or a domain name, a
/// Suricata rule, a part of an address (`/ads/`, `&ad_box=`), or one with Adblock syntax. Adblock
/// reads nearly any text as a rule, so its reading a line says little. A name without a dot
/// (`Forbidden`) may be a word.
fn is_list_line(line: &str) -> bool {
    // `.error` is a style's selector, as well as a name.
    let is_dotted = |name: &str| name.trim_matches('.').contains('.') && is_plain_token(name);
    let is_value = |v: &str| address(v).is_some() || is_dotted(v);
    if line.starts_with("||")
        || line.starts_with("@@")
        || is_hosts_mapping_line(line)
        || crate::browser::parse_cosmetic(line).is_some()
        || parse_original_signature(line).is_some()
    {
        return true;
    }
    let rule = classify::strip_end_comment(line);
    let one_word = !rule.contains(char::is_whitespace) && rule.contains(char::is_alphanumeric);
    // `/adtech;` too, which is no code.
    if one_word && rule.starts_with(['/', '?', '|']) {
        return true;
    }
    // `ul.nav #main {` is no name with a comment, but `ads.example ; Tracking;` is one.
    if line.ends_with(['{', '}', ',']) {
        return false;
    }
    if plain_value(line).is_some_and(is_value) {
        return true;
    }
    if is_code(line) {
        return false;
    }
    let first = line.split_whitespace().next().unwrap_or("");
    // Without a port or a path.
    let host = first.split([':', '/']).next().unwrap_or("");
    if is_value(first) || is_dotted(host) {
        return true;
    }
    // `images/ads`, but not `nginx/1.24.0`.
    let path = rule
        .split_once('/')
        .is_some_and(|(_, rest)| rest.starts_with(char::is_alphabetic));
    // Text and scripts have Adblock's signs too, but with spaces, or by themselves.
    one_word
        && !rule.ends_with(['(', ')', ':'])
        && (path
            || rule.starts_with(['&', '-', '_'])
            || rule.contains("://")
            || has_adblock_only_syntax(rule))
}

/// A line of words: more than one, and neither a [`plain_value`] nor anything of Adblock's.
fn is_prose(line: &str) -> bool {
    line.contains(char::is_whitespace) && plain_value(line).is_none() && !has_adblock_only_syntax(line)
}

/// A `####` banner: only `#`s, which no list means as a rule (as a cosmetic rule its selector would
/// be `#`s).
fn is_hash_banner(line: &str) -> bool {
    line.len() >= 2 && line.bytes().all(|b| b == b'#')
}

/// A `## heading` line: `#`s, a space and words, a comment in every format.
/// After `##` it may be a cosmetic rule with a type selector, so it holds no selector syntax
/// (`## div.ad` is a rule); after `###` it can't be one. `##.ad`, `###ad` and `## .ad` are never
/// headings.
pub(crate) fn is_hash_heading(line: &str) -> bool {
    let Some(rest) = line.strip_prefix("##") else {
        return false;
    };
    let words = rest.trim_start_matches('#');
    let deep = words.len() < rest.len();
    let Some(text) = words.strip_prefix(char::is_whitespace).map(str::trim_start) else {
        return false;
    };
    text.trim_start_matches(['"', '\''])
        .starts_with(char::is_alphanumeric)
        && (deep || !text.contains(['.', '#', '[', '>', '~', '+', '*', '=']))
}

fn has_adblock_header(line: &str) -> bool {
    let trimmed = line.trim();
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("[adblock") || lower.starts_with("! syntax: adblock")
}

fn is_comment_or_blank(line: &str) -> bool {
    let t = line.trim();
    if t.is_empty() {
        return true;
    }
    if t.starts_with("##") || t.starts_with("#@#") || t.starts_with("#?#") || t.starts_with("#$#") {
        return false;
    }
    t.starts_with('#')
        || t.starts_with('!')
        || t.starts_with(';')
        || t.starts_with("[Adblock")
        || t.starts_with("[adblock")
        || slash_comment(t).is_some()
}

/// A domain's line of a dnsmasq configuration (`local=/ads.example/`, `address=/ads.example/0.0.0.0`).
fn is_dnsmasq_line(line: &str) -> bool {
    ["local=/", "server=/", "address=/"]
        .iter()
        .any(|key| line.strip_prefix(key).is_some_and(|rest| rest.contains('/')))
}

/// A line of a DNS zone file: a directive (`$TTL 60`), or a record as response policy zones have them,
/// with or without its name, TTL and class (`ads.example 60 IN CNAME .`).
fn is_zone_line(line: &str) -> bool {
    let text = line.split(';').next().unwrap_or("");
    let is = |token: &str, name: &str| token.eq_ignore_ascii_case(name);
    let mut tokens = text.split_whitespace();
    let is_directive = tokens.next().is_some_and(|t| is(t, "$TTL") || is(t, "$ORIGIN"));
    if is_directive {
        return tokens.next().is_some();
    }
    let is_record = |tokens: std::str::SplitWhitespace<'_>| {
        let is_ttl =
            |t: &str| t.starts_with(|c: char| c.is_ascii_digit()) && t.chars().all(char::is_alphanumeric);
        let mut rest = tokens.skip_while(|t| is(t, "IN") || is_ttl(t));
        let (Some(kind), Some(data), more) = (rest.next(), rest.next(), rest.next()) else {
            return false;
        };
        match kind.to_ascii_uppercase().as_str() {
            "SOA" => more.is_some(),
            "CNAME" => more.is_none() && data.ends_with('.'),
            "NS" => more.is_none() && data.contains('.'),
            "A" => more.is_none() && data.parse::<std::net::Ipv4Addr>().is_ok(),
            "AAAA" => more.is_none() && data.parse::<std::net::Ipv6Addr>().is_ok(),
            _ => false,
        }
    };
    let whole = text.split_whitespace();
    let mut unnamed = whole.clone();
    unnamed.next();
    // `0.0.0.0 ns ads.example` blocks two names.
    (is_record(whole) || is_record(unnamed)) && !is_hosts_mapping_line(line)
}

#[derive(Default)]
struct LineStats {
    adblock_header: bool,
    /// Lines that aren't UTF-8. Each is an encoding error to the parsers, whatever it holds, so it
    /// is no format's line and not among `rule_lines`.
    unreadable: usize,
    /// The other lines, comments among them, but for blank ones.
    readable: usize,
    rule_lines: usize,
    /// Whether an [`is_list_line`] was among `rule_lines`.
    list: bool,
    /// The lines of a web page, which start with `<`, among `rule_lines`.
    markup: usize,
    /// Those among `unreadable`.
    unreadable_markup: usize,
    /// The [`is_prose`] and [`is_code`] lines among `rule_lines`, counted until there is a list line.
    prose: usize,
    suricata_ok: usize,
    hosts_ok: usize,
    plain_ok: usize,
    adblock_ok: usize,
    adblock_distinct: usize,
    /// Addresses and ranges by themselves, among `plain_ok`.
    addresses: usize,
    /// The [`is_dnsmasq_line`]s among `rule_lines`.
    dnsmasq: usize,
    /// The [`is_zone_line`]s among them, with every line of an SOA record in parentheses.
    zone: usize,
    in_soa: bool,
    /// Those among them with further columns, which only Plain reads ([`address_row`]).
    address_rows: usize,
    /// The format a header names.
    declared: Option<Format>,
}

impl LineStats {
    fn pct(&self, n: usize) -> usize {
        n.saturating_mul(100).checked_div(self.rule_lines).unwrap_or(0)
    }
}

/// The format a comment names (`# format: plain` in an export, `# Format: domains; version=1`).
/// Only a format's own name counts: `//Format: AdGuard Home / AdGuard DNS blocklist` says who the
/// list is for.
fn declared_format(line: &str) -> Option<Format> {
    let body = line
        .strip_prefix(['!', '#', ';'])
        .or_else(|| slash_comment(line))?
        .trim_start();
    const NAME: &str = "format:";
    if !body.get(..NAME.len())?.eq_ignore_ascii_case(NAME) {
        return None;
    }
    let value = body.get(NAME.len()..)?.split(';').next()?.trim();
    match value.to_ascii_lowercase().as_str() {
        "adblock" => Some(Format::Adblock),
        "hosts" => Some(Format::Hosts),
        "plain" | "domain" | "domains" => Some(Format::Plain),
        "suricata" => Some(Format::Suricata),
        "misp-warninglist" => Some(Format::MispWarninglist),
        _ => None,
    }
}

/// Counts the lines of `reader`, all of them or the first `max_rules` rule lines, skipping
/// [`is_hash_banner`] and [`is_hash_heading`] lines, comments in every format.
fn scan_line_stats<R: BufRead>(mut reader: R, max_rules: Option<usize>) -> io::Result<LineStats> {
    let mut s = LineStats::default();
    let mut buf = Vec::new();
    while max_rules.is_none_or(|m| s.rule_lines < m) {
        match read_bounded_line(&mut reader, &mut buf, DEFAULT_MAX_LINE_LEN)? {
            ReadLine::Eof => break,
            ReadLine::Line => match std::str::from_utf8(&buf) {
                Ok(line) => s.count(line.trim_start_matches('\u{feff}').trim()),
                Err(_) => {
                    s.unreadable = s.unreadable.saturating_add(1);
                    if buf.trim_ascii_start().starts_with(b"<") {
                        s.unreadable_markup = s.unreadable_markup.saturating_add(1);
                    }
                }
            },
            // No format reads it.
            ReadLine::TooLong => s.rule_lines = s.rule_lines.saturating_add(1),
        }
    }
    Ok(s)
}

impl LineStats {
    fn count(&mut self, line: &str) {
        if !line.is_empty() {
            self.readable = self.readable.saturating_add(1);
        }
        if let Some(fmt) = declared_format(line) {
            self.declared = Some(fmt);
        }
        if has_adblock_header(line) {
            self.adblock_header = true;
        }
        if is_comment_or_blank(line) || is_hash_banner(line) || is_hash_heading(line) {
            return;
        }
        let add = |n: &mut usize| *n = n.saturating_add(1);
        add(&mut self.rule_lines);
        if is_dnsmasq_line(line) {
            add(&mut self.dnsmasq);
        }
        if self.in_soa || is_zone_line(line) {
            add(&mut self.zone);
            let text = line.split(';').next().unwrap_or("");
            self.in_soa = (self.in_soa || text.contains('(')) && !text.contains(')');
        }
        if line.starts_with('<') {
            add(&mut self.markup);
        } else if !self.list {
            self.list = is_list_line(line);
            if !self.list && (is_prose(classify::strip_end_comment(line)) || is_code(line)) {
                add(&mut self.prose);
            }
        }
        if parse_original_signature(line).is_some() {
            add(&mut self.suricata_ok);
        }
        if is_hosts_mapping_line(line) {
            add(&mut self.hosts_ok);
        }
        let row = address_row(line);
        if row.is_some() {
            add(&mut self.address_rows);
        }
        if let Some(value) = row.as_deref().or_else(|| plain_value(line)) {
            add(&mut self.plain_ok);
            if address(value).is_some() {
                add(&mut self.addresses);
            }
        }
        // Adblock reads `198.51.100` as a name, but a file of those isn't an Adblock list either,
        // whatever their comments hold.
        if sole_token(line).is_some_and(|v| malformed_address(plain_name(v)) && address(v).is_none()) {
            return;
        }
        if has_adblock_only_syntax_outside_comments(line) {
            add(&mut self.adblock_distinct);
        }
        // Files are detected as they come from a provider.
        let read = ReadOptions {
            downloaded: true,
            ..ReadOptions::default()
        };
        if let Line::Items(items) = classify::classify_adblock_with(line, false, read)
            && !items.is_empty()
            && items.iter().all(|i| !matches!(i, Item::Error(_)))
        {
            add(&mut self.adblock_ok);
        }
    }

    /// The lines `format` reads.
    fn ok(&self, format: Format) -> usize {
        match format {
            Format::Adblock => self.adblock_ok,
            Format::Hosts => self.hosts_ok,
            Format::Plain => self.plain_ok,
            Format::Suricata => self.suricata_ok,
            Format::MispWarninglist => 0,
        }
    }

    /// Whether this is a web page or a message, which Adblock would read: mostly markup, or mostly
    /// markup, code and prose without anything that only a list has. A list may have some of either.
    fn is_page(&self) -> bool {
        let lines = self.rule_lines.saturating_add(self.unreadable_markup);
        let markup = self.markup.saturating_add(self.unreadable_markup);
        let most = |n: usize| n > lines / 2;
        // A comment may look like code: `ads.example # {"category":"ads"}`.
        let list = self.list || self.adblock_header || self.plain_ok == lines;
        most(markup) || (!list && most(markup.saturating_add(self.prose)))
    }

    fn detection(&self) -> Detection {
        // Not text, or no text to judge by: never `Empty`, which passes as any format.
        if self.unreadable > self.readable || (self.unreadable > 0 && self.rule_lines == 0) {
            return unrecognized();
        }
        for (lines, format) in [
            (self.dnsmasq, Unsupported::Dnsmasq),
            (self.zone, Unsupported::Rpz),
        ] {
            if lines > self.rule_lines / 2 {
                return of_outcome(DetectOutcome::Unsupported(format));
            }
        }
        if self.is_page() {
            return unrecognized();
        }
        Detection {
            addresses_only: self.addresses > 0 && self.pct(self.addresses) >= 80,
            ..classify_line_stats(self)
        }
    }
}

fn of_outcome(outcome: DetectOutcome) -> Detection {
    Detection {
        outcome,
        candidates: Vec::new(),
        addresses_only: false,
    }
}

fn detected(fmt: Format) -> Detection {
    Detection {
        candidates: vec![fmt],
        ..of_outcome(DetectOutcome::Detected(fmt))
    }
}

fn unrecognized() -> Detection {
    of_outcome(DetectOutcome::Unrecognized)
}

fn classify_line_stats(s: &LineStats) -> Detection {
    if s.rule_lines == 0 {
        return of_outcome(DetectOutcome::Empty);
    }
    // 1. Suricata rules: distinct 7-field header + (...) options + sid.
    if s.suricata_ok > 0 && s.pct(s.suricata_ok) >= 80 {
        return detected(Format::Suricata);
    }
    // 2. Explicit Adblock syntax or Adblock header with valid Adblock lines.
    if (s.adblock_distinct > 0 || s.adblock_header) && s.pct(s.adblock_ok) >= 80 && s.suricata_ok == 0 {
        return detected(Format::Adblock);
    }
    // 3. Hosts file: `IP hostname` pairs without Adblock syntax.
    if s.hosts_ok > 0 && s.pct(s.hosts_ok) >= 80 && s.adblock_distinct == 0 && s.suricata_ok == 0 {
        return detected(Format::Hosts);
    }
    // 4. The format the file names, where its lines are in it.
    if let Some(fmt) = s.declared
        && s.pct(s.ok(fmt)) >= 80
    {
        return detected(fmt);
    }
    // 5. Names, addresses and ranges alone: a Plain list, though an Adblock list reads them too.
    if s.plain_ok > 0 && s.pct(s.plain_ok) >= 80 {
        let mut plain = detected(Format::Plain);
        if s.address_rows == 0 {
            plain.candidates.push(Format::Adblock);
        }
        return plain;
    }
    // 6. Lines of several formats: the one the file names, if it reads half of them, else a choice.
    let cands: Vec<Format> = [Format::Adblock, Format::Hosts, Format::Plain, Format::Suricata]
        .into_iter()
        .filter(|fmt| s.pct(s.ok(*fmt)) >= 50)
        .collect();
    match (cands.as_slice(), s.declared) {
        ([], _) => unrecognized(),
        ([only], _) => detected(*only),
        (_, Some(fmt)) if cands.contains(&fmt) => detected(fmt),
        _ => Detection {
            candidates: cands,
            ..of_outcome(DetectOutcome::Ambiguous)
        },
    }
}

/// How the first [`MAX_DETECT_BYTES`] of a file read, before any line of it does.
enum Sniffed {
    /// Decided: nothing in it, or in no text format.
    Done(Detection),
    /// A JSON object, which only a MISP warninglist is.
    Json,
    Lines,
}

fn sniff(sample: &[u8]) -> Sniffed {
    if sample.is_empty() {
        return Sniffed::Done(of_outcome(DetectOutcome::Empty));
    }
    if looks_binary(sample) {
        return Sniffed::Done(unrecognized());
    }
    let sample = sample.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(sample);
    if sample.iter().copied().find(|b| !b.is_ascii_whitespace()) == Some(b'{') {
        return Sniffed::Json;
    }
    let text = String::from_utf8_lossy(sample);
    if looks_html_or_xml(&text) || (!is_utf8(sample) && !is_legacy_text(&text)) {
        return Sniffed::Done(unrecognized());
    }
    Sniffed::Lines
}

/// Detects the format of a whole file: Adblock, Hosts, Plain, Suricata, a MISP warninglist, or an
/// empty, ambiguous or unrecognized one. A list of names and addresses alone is Plain; one Adblock
/// rule anywhere makes it Adblock, which reads those too.
pub fn detect_format(bytes: &[u8]) -> Detection {
    // In-memory reads don't fail.
    detect_format_reader(|| Ok(bytes)).unwrap_or_else(|_| unrecognized())
}

/// [`detect_format`] on a stream that can be opened again, in bounded memory.
pub fn detect_format_reader<R, O>(open: O) -> io::Result<Detection>
where
    R: BufRead,
    O: FnMut() -> io::Result<R>,
{
    Ok(detect_reader(open, None)?.0)
}

fn detect_reader<R, O>(mut open: O, max_rules: Option<usize>) -> io::Result<(Detection, LineStats)>
where
    R: BufRead,
    O: FnMut() -> io::Result<R>,
{
    let mut sample = Vec::new();
    open()?.take(MAX_DETECT_BYTES as u64).read_to_end(&mut sample)?;
    let whole = match sniff(&sample) {
        Sniffed::Lines => {
            let stats = scan_line_stats(open()?, max_rules)?;
            return Ok((stats.detection(), stats));
        }
        Sniffed::Done(detection) => detection,
        Sniffed::Json if crate::misp::is_valid_warninglist(open()?, DEFAULT_MAX_LINE_LEN)? => {
            detected(Format::MispWarninglist)
        }
        Sniffed::Json => unrecognized(),
    };
    Ok((whole, LineStats::default()))
}

/// Why a later file is not in the `expected` format, or without one, why no format reads it. A list
/// whose lines are still in it stays what it was chosen as, whatever else some of them could be: the
/// parse-error gate judges those.
fn compatibility_of(expected: Option<Format>, det: &Detection, stats: &LineStats) -> Result<(), String> {
    if let DetectOutcome::Unsupported(found) = det.outcome {
        return Err(format!("downloaded content is {}", found.describe()));
    }
    let Some(expected) = expected else {
        return Ok(());
    };
    match det.outcome {
        DetectOutcome::Empty => Ok(()),
        DetectOutcome::Detected(got) if got == expected => Ok(()),
        // An Adblock list has hosts lines and bare names and addresses too.
        DetectOutcome::Detected(Format::Hosts | Format::Plain) if expected == Format::Adblock => Ok(()),
        DetectOutcome::Detected(Format::Adblock) if stats.pct(stats.ok(expected)) >= 80 => Ok(()),
        DetectOutcome::Ambiguous if det.candidates.contains(&expected) => Ok(()),
        DetectOutcome::Detected(got) => Err(format!(
            "downloaded content looks like {} instead of confirmed format {}",
            got.as_str(),
            expected.as_str()
        )),
        DetectOutcome::Ambiguous => Err(format!(
            "downloaded content is ambiguous and does not match confirmed format {}",
            expected.as_str()
        )),
        DetectOutcome::Unrecognized | DetectOutcome::Unsupported(_) => Err(format!(
            "downloaded content is not a valid {} list",
            expected.as_str()
        )),
    }
}

/// Checks whether a downloaded file is compatible with a feed's confirmed `expected` format, from
/// its first [`MAX_SAMPLE_LINES`] rules (every download is checked, and parsed after it).
///
/// Empty downloads return `Ok(())` so the normal `min_entries` gate decides them. Downloads that
/// clearly belong to another format (or are HTML/binary/unrecognized) return `Err(reason)` so
/// ingestion rejects them without replacing active data.
pub fn check_compatible(expected: Format, bytes: &[u8]) -> Result<(), String> {
    check_compatible_reader(Some(expected), || Ok(bytes)).unwrap_or_else(|e| Err(e.to_string()))
}

/// [`check_compatible`] on a stream that can be opened again. Without an `expected` format, only a file
/// in an [`Unsupported`] one is refused.
pub fn check_compatible_reader<R, O>(expected: Option<Format>, open: O) -> io::Result<Result<(), String>>
where
    R: BufRead,
    O: FnMut() -> io::Result<R>,
{
    let (detection, stats) = detect_reader(open, Some(MAX_SAMPLE_LINES))?;
    Ok(compatibility_of(expected, &detection, &stats))
}

/// Normalizes a defanged indicator or query string (`[.]`, `(.)`, `{.}`, `[:]`, `hxxp://`,
/// `hxxps://`, `[at]`) into its canonical literal form for search matching.
pub fn refang(input: &str) -> String {
    let mut s = input.to_ascii_lowercase();
    for (from, to) in [
        ("hxxps://", "https://"),
        ("hxxp://", "http://"),
        ("hxxps[:]", "https:"),
        ("hxxp[:]", "http:"),
        ("[.]", "."),
        ("(.)", "."),
        ("{.}", "."),
        ("[:]", ":"),
        ("(:)", ":"),
        ("[at]", "@"),
        ("(@)", "@"),
    ] {
        if s.contains(from) {
            s = s.replace(from, to);
        }
    }
    s
}

/// True when `haystack` contains `query` either literally (ASCII case-insensitive) or after
/// refanging defanged notation (`evil[.]example`, `1[.]2[.]3[.]4`, `hxxp://...`).
pub fn matches_literal_or_defanged(haystack: &str, query: &str) -> bool {
    if query.is_empty() {
        return true;
    }
    let hay = haystack.to_ascii_lowercase();
    let literal = query.to_ascii_lowercase();
    if hay.contains(&literal) {
        return true;
    }
    let refanged = refang(query);
    refanged != literal && hay.contains(&refanged)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// A list of bare names.
    fn plain_names() -> Detection {
        Detection {
            candidates: vec![Format::Plain, Format::Adblock],
            ..detected(Format::Plain)
        }
    }

    /// A list of bare names or addresses, and `line` after more than the sample a later file is
    /// checked on and more than the bytes that are sniffed.
    fn late(line: &str) -> Vec<u8> {
        let mut text = String::new();
        let mut n = 0;
        while text.len() < MAX_DETECT_BYTES + 1024 {
            n += 1;
            text.push_str(&format!("name-{n}.example.com\n"));
        }
        assert!(n > MAX_SAMPLE_LINES);
        text.push_str(line);
        text.into_bytes()
    }

    /// Only a last label of digits and dashes makes an address of a name.
    #[test]
    fn a_name_ending_in_a_label_with_digits_is_no_address() {
        for name in ["nas.2nd", "printer.4a", "files.1-b"] {
            assert!(is_plain_token(name), "{name}");
        }
        for name in ["198.51.100", "203.0.113.256", "192.0.2.1-9"] {
            assert!(!is_plain_token(name), "{name}");
        }
    }

    #[test]
    fn globs_and_domain_regexes_are_plain_lines() {
        for line in [
            "ad*.bigmir.net\n",
            "ad.*.tbn.ru ! note\n",
            "*.exaapi.com\n",
            "(^|\\.)gvgmall\\.com$\n",
        ] {
            assert_eq!(detect_format(line.as_bytes()), plain_names(), "{line}");
            assert_eq!(detect_format(&late(line)), plain_names(), "{line}");
        }
        for line in [
            "*-ad.sm.cn*\n",
            ".histats.*.js\n",
            "/ad[0-9]+/\n",
            "^ad\\.example\\.com$\n",
        ] {
            let got = detect_format(&late(line)).detected_format();
            assert_eq!(got, Some(Format::Adblock), "{line}");
        }
    }

    /// Adblock reads their lines as parts of addresses, which block nothing in DNS.
    #[test]
    fn a_dnsmasq_list_and_an_rpz_zone_are_refused_by_name() {
        let soa = "$TTL 60\n@ IN SOA localhost. root.localhost. (\n  2026122601 ; serial\n  3600\n  600\n  86400\n  60 )\n  NS localhost.\n";
        for (text, name) in [
            ("local=/ads.example.com/\n".to_string(), "dnsmasq"),
            ("server=/ads.example.com/\nserver=/ads.test/#\n".into(), "dnsmasq"),
            (
                "# ads\naddress=/ads.example.com/0.0.0.0 # note\naddress=/a.test/b.test/::\n".into(),
                "dnsmasq",
            ),
            (
                "no-resolv\nlocal=/ads.example.com/\nlocal=/ads.test/\n".into(),
                "dnsmasq",
            ),
            ("$TTL 60\nads.example.com CNAME .\n".into(), "RPZ"),
            (format!("{soa}ads.example.com CNAME .\n"), "RPZ"),
            (
                format!("{soa}*.ads.example.com 300 IN CNAME *.\n24.0.2.0.192.rpz-ip cname rpz-drop.\n"),
                "RPZ",
            ),
            (
                "ads.example.com CNAME .\n*.ads.example.com CNAME .\n".into(),
                "RPZ",
            ),
            (
                format!("{soa}ads.example.com A 0.0.0.0\nads.example.com IN AAAA ::\n"),
                "RPZ",
            ),
        ] {
            let got = detect_format(text.as_bytes());
            let DetectOutcome::Unsupported(found) = got.outcome else {
                panic!("{text}: {got:?}");
            };
            assert!(found.describe().contains(name), "{text}: {found:?}");
            assert!(got.candidates.is_empty(), "{text}");
            let all = [Format::Adblock, Format::Hosts, Format::Plain];
            assert_eq!(got.clone().constrain(&all), got, "{text}");
            for format in all {
                let why = check_compatible(format, text.as_bytes()).unwrap_err();
                assert!(why.contains(name), "{text}: {why}");
            }
        }
    }

    /// Lists that work today, though some of their lines look like those of the formats refused.
    #[test]
    fn lists_with_a_few_dnsmasq_or_zone_lines_stay_what_they_are() {
        for (text, want) in [
            ("||ads.example^\n||ads.test^\nserver=/ads/\n", Format::Adblock),
            ("address=/banner/*$image\n||ads.example^\n", Format::Adblock),
            ("&server=/ads/\n?local=/ads/\n", Format::Adblock),
            ("0.0.0.0 a ns.example\n0.0.0.0 ns mx.example\n", Format::Hosts),
            ("ads.example # CNAME .\nads.test ; A 0.0.0.0\n", Format::Plain),
            ("ads.example\nads.test\nads.example CNAME .\n", Format::Plain),
        ] {
            let got = detect_format(text.as_bytes());
            assert!(
                !matches!(got.outcome, DetectOutcome::Unsupported(_)),
                "{text}: {got:?}"
            );
            assert!(
                check_compatible(want, text.as_bytes()).is_ok() || got.detected_format().is_none(),
                "{text}"
            );
        }
    }

    #[test]
    fn one_adblock_rule_anywhere_makes_an_adblock_list() {
        for (line, format) in [
            ("||ads.example.com^\n", Format::Adblock),
            ("@@||good.example.com^\n", Format::Adblock),
            ("//t100.ru^$third-party\n", Format::Adblock),
            ("//cdn.example.com/ads.js\n", Format::Adblock),
            ("last.example.com\n", Format::Plain),
            ("192.0.2.1\n", Format::Plain),
        ] {
            let file = late(line);
            assert_eq!(detect_format(&file).detected_format(), Some(format), "{line}");
        }
        let after_500 = format!(
            "{}||ads.example.com^\n",
            "a.example.com\n".repeat(MAX_SAMPLE_LINES)
        );
        assert_eq!(
            detect_format(after_500.as_bytes()).detected_format(),
            Some(Format::Adblock)
        );
    }

    /// Rows of an address and a count, or of a block's ends and its prefix length, list addresses: a
    /// number or an address is no host's name.
    #[test]
    fn an_ip_list_with_further_columns_is_a_plain_list() {
        let counted = "# address count\n192.0.2.1\t10\n192.0.2.2\t9\n2001:db8::1 1\n";
        let blocks = "# Start End Netmask\n192.0.2.0\t192.0.2.255\t24\t812\tEXAMPLE\tZZ\tabuse@example.net\n";
        let commented = "192.0.2.1 10\n192.0.2.2 9\n192.0.2.3 8\n192.0.2.4 7\n192.0.2.9 4 # AS*EXAMPLE\n";
        for text in [counted, blocks, commented] {
            let got = detect_format(text.as_bytes());
            assert_eq!(got.outcome, DetectOutcome::Detected(Format::Plain), "{text}");
            assert_eq!(got.candidates, [Format::Plain], "{text}");
            assert!(got.addresses_only, "{text}");
            assert!(check_compatible(Format::Plain, text.as_bytes()).is_ok());
        }
        // Hosts files stay what they are, whatever a few of their rows map.
        for text in [
            "127.0.0.1 localhost\n255.255.255.255 broadcasthost\n0.0.0.0 0.0.0.0\n0.0.0.0 a.example\n0.0.0.0 b.example\n",
            "0.0.0.0 1.example\n0.0.0.0 163.example\n",
            "192.0.2.1 nas 10\n192.0.2.2 printer\n",
        ] {
            assert_eq!(
                detect_format(text.as_bytes()).detected_format(),
                Some(Format::Hosts),
                "{text}"
            );
        }
    }

    /// The feed's format was chosen: a later file must still read in it, not look like nothing else.
    #[test]
    fn a_later_file_is_judged_in_the_chosen_format() {
        let names = "a.example.com\n".repeat(99);
        let stray = format!("||ads.example.com^\n{names}");
        assert!(check_compatible(Format::Plain, stray.as_bytes()).is_ok());
        assert!(check_compatible(Format::Plain, b"||a.example^\n||b.example^\nc.example\n").is_err());
        assert!(check_compatible(Format::Adblock, names.as_bytes()).is_ok());
        assert!(check_compatible(Format::Hosts, names.as_bytes()).is_err());
    }

    #[test]
    fn a_header_and_the_lines_suggest_the_format() {
        for (text, want) in [
            (
                "# Format: domains; version=1\na.example\nb.example\n",
                Some(Format::Plain),
            ),
            ("; FORMAT: Domain\na.example\n", Some(Format::Plain)),
            // The lines decide against a header that does not fit them.
            (
                "# Format: domains; version=1\n||a.example^\nb.example\n",
                Some(Format::Adblock),
            ),
            ("# Format: hosts\na.example\nb.example\n", Some(Format::Plain)),
            // Half the lines are in each format: the header says which.
            ("0.0.0.0 a.example\nb.example\n", None),
            (
                "# Format: hosts\n0.0.0.0 a.example\nb.example\n",
                Some(Format::Hosts),
            ),
            // No line is in the format the header names, or over half of them are.
            (
                "# Format: hosts\na.example\nb.example\nc.example\nsome words here\nand more words\n",
                None,
            ),
            (
                "# Format: domains\na.example\nb.example\nc.example\nsome words here\nand more words\n",
                Some(Format::Plain),
            ),
            // Who it is for is not what it is.
            (
                "# Format: AdGuard Home / AdGuard DNS blocklist\na.example\n",
                Some(Format::Plain),
            ),
        ] {
            assert_eq!(detect_format(text.as_bytes()).detected_format(), want, "{text}");
        }
    }

    #[test]
    fn slash_comments_leave_a_plain_list_plain() {
        let mut text =
            "//Format: AdGuard Home / AdGuard DNS blocklist\n//https://example.com/list.txt\n".to_string();
        for n in 0..629 {
            text.push_str(&format!("//Section {n}: names seen on devices\n"));
        }
        for n in 0..148 {
            text.push_str(&format!("name-{n}.example.com\n"));
        }
        assert_eq!(detect_format(text.as_bytes()), plain_names());
        // The network rules that start so are no comments.
        for rule in ["//t100.ru^$third-party", "//b.*/iframe/*"] {
            let text = format!("a.example\n{rule}\n");
            assert_eq!(
                detect_format(text.as_bytes()).detected_format(),
                Some(Format::Adblock),
                "{rule}"
            );
        }
    }

    #[test]
    fn a_list_of_addresses_is_told_from_names_with_some() {
        let ips = "192.0.2.1\n192.0.2.0/24 ; SBL1\n2001:db8::/32\n198.51.100.7\n";
        for (text, only) in [
            (ips.to_string(), true),
            (format!("{ips}a.example\n"), true),
            (format!("{ips}{}", "a.example\n".repeat(4)), false),
            ("a.example\n".into(), false),
        ] {
            assert_eq!(detect_format(text.as_bytes()).addresses_only, only, "{text}");
        }
    }

    #[test]
    fn a_list_of_unreadable_addresses_is_in_no_format() {
        let ranges = "203.0.113.0-203.0.113.255\n198.51.100\n192.0.2.256 # note\n";
        assert_eq!(
            detect_format(ranges.as_bytes()).outcome,
            DetectOutcome::Unrecognized
        );
        assert!(check_compatible(Format::Plain, ranges.as_bytes()).is_err());
        for bad in [
            "198.51.100",
            "*.198.51.100",
            "*.192.0.2.1",
            "192.0.2.1-9 # costs $5",
            "192.0.2.1-9 ; *.example",
        ] {
            let few = format!("{}{bad}\n", "ads.example\n".repeat(9));
            let detected = detect_format(few.as_bytes()).detected_format();
            assert_eq!(detected, Some(Format::Plain), "{bad}");
        }
    }

    #[test]
    fn detects_all_supported_formats_empty_ambiguous_and_unrecognized() {
        assert_eq!(detect_format(b"").outcome, DetectOutcome::Empty);
        assert_eq!(
            detect_format(b"# just comments\n! another\n\n").outcome,
            DetectOutcome::Empty
        );

        assert_eq!(
            detect_format(b"! Title: Test\n||ads.example.com^\n@@||good.example.com^\n").outcome,
            DetectOutcome::Detected(Format::Adblock)
        );
        assert_eq!(
            detect_format(b"# hosts\n0.0.0.0 bad.example.com\n127.0.0.1 evil.example.com\n").outcome,
            DetectOutcome::Detected(Format::Hosts)
        );
        assert_eq!(
            detect_format(
                b"alert dns $HOME_NET any -> any any (msg:\"test\"; dns.query; content:\"bad.example\"; sid:1001; rev:1;)\n"
            )
            .outcome,
            DetectOutcome::Detected(Format::Suricata)
        );
        assert_eq!(
            detect_format(br#"{"name":"Test","type":"hostname","list":["example.com"]}"#).outcome,
            DetectOutcome::Detected(Format::MispWarninglist)
        );
        // Bare domains are Plain, which an Adblock list reads too.
        assert_eq!(
            detect_format(b"bad.example.com\nevil.example.org\n"),
            plain_names()
        );
        let amb = detect_format(b"0.0.0.0 bad.example.com\nevil.example.org\n");
        assert_eq!(amb.outcome, DetectOutcome::Ambiguous);
        assert_eq!(
            amb.candidates,
            vec![Format::Adblock, Format::Hosts, Format::Plain]
        );

        // HTML error page and binary are unrecognized.
        assert_eq!(
            detect_format(b"<!DOCTYPE html><html><body>502 Bad Gateway</body></html>").outcome,
            DetectOutcome::Unrecognized
        );
        assert_eq!(
            detect_format(b"\x00\x01\x02\x03").outcome,
            DetectOutcome::Unrecognized
        );
    }

    #[test]
    fn compatibility_guards_confirmed_formats() {
        assert!(check_compatible(Format::Hosts, b"0.0.0.0 a.example\n").is_ok());
        assert!(check_compatible(Format::Hosts, b"||a.example^\n").is_err());
        assert!(check_compatible(Format::Hosts, b"<!DOCTYPE html><html></html>").is_err());
        assert!(check_compatible(Format::Plain, b"a.example\nb.example\n").is_ok());
        assert!(check_compatible(Format::Plain, b"*.a.example\n.b.example\nc.example\n").is_ok());
        assert!(check_compatible(Format::Plain, b"0.0.0.0 a.example\n").is_err());
        assert!(check_compatible(Format::Suricata, b"||a.example^\n").is_err());
        assert!(check_compatible(Format::MispWarninglist, b"a.example\n").is_err());
        assert!(check_compatible(Format::Adblock, b"").is_ok());
    }

    #[test]
    fn large_misp_warninglist_over_256kib_streams_for_detection_and_compatibility() {
        // Real MISP warninglists sort keys alphabetically so `"type"` appears AFTER `"list"`.
        let mut big = String::from("{\"description\":\"Big\",\"list\":[");
        let mut i = 0usize;
        while big.len() < MAX_DETECT_BYTES + 32 * 1024 {
            if i > 0 {
                big.push(',');
            }
            big.push_str(&format!("\"host-{i:06}.example.com\""));
            i += 1;
        }
        big.push_str("],\"name\":\"Big\",\"type\":\"hostname\",\"version\":1}");
        let bytes = big.into_bytes();
        assert!(bytes.len() > MAX_DETECT_BYTES);

        let det = detect_format_reader(|| Ok(Cursor::new(bytes.as_slice()))).unwrap();
        assert_eq!(det.outcome, DetectOutcome::Detected(Format::MispWarninglist));
        assert!(
            check_compatible_reader(Some(Format::MispWarninglist), || Ok(Cursor::new(
                bytes.as_slice()
            )))
            .unwrap()
            .is_ok()
        );
        assert!(
            check_compatible_reader(Some(Format::Hosts), || Ok(Cursor::new(bytes.as_slice())))
                .unwrap()
                .is_err()
        );

        // A truncated/malformed >256 KiB JSON file is still unrecognized.
        let truncated = &bytes[..bytes.len() - 20];
        let bad = detect_format_reader(|| Ok(Cursor::new(truncated))).unwrap();
        assert_eq!(bad.outcome, DetectOutcome::Unrecognized);

        // UTF-8 BOM-prefixed MISP warninglist both detects AND parses cleanly with `parse_misp`.
        let mut with_bom = vec![0xEF, 0xBB, 0xBF];
        with_bom.extend_from_slice(&bytes);
        let bom_det = detect_format_reader(|| Ok(Cursor::new(with_bom.as_slice()))).unwrap();
        assert_eq!(bom_det.outcome, DetectOutcome::Detected(Format::MispWarninglist));
        let cfg = crate::formats::ParseConfig::new(
            Format::MispWarninglist,
            crate::formats::DomainsAs::Exact,
            picket_api::time::Timestamp::UNIX_EPOCH,
        );
        let stats = crate::misp::parse_misp(|| Ok(Cursor::new(with_bom.as_slice())), &cfg, |_| {}).unwrap();
        assert_eq!(stats.errors, 0);
        assert!(stats.entries.dns > 0);
    }

    #[test]
    fn invalid_utf8_is_unrecognized_and_plain_lists_with_bang_headers_stay_compatible() {
        // Invalid UTF-8 at byte 0 (without NUL) must be Unrecognized, never Empty.
        assert_eq!(
            detect_format(b"\xff\xfe\xfd").outcome,
            DetectOutcome::Unrecognized
        );
        assert!(check_compatible(Format::Hosts, b"\xff\xfe\xfd").is_err());

        // Large payload with invalid UTF-8 in the middle returns Unrecognized in linear time.
        let mut mid_bad = vec![b'a'; 128 * 1024];
        mid_bad.push(0xFF);
        mid_bad.extend(std::iter::repeat_n(b'b', 128 * 1024));
        assert_eq!(detect_format(&mid_bad).outcome, DetectOutcome::Unrecognized);

        // `! Title:` and `! Expires:` headers do not make a list of names Adblock.
        let plain_with_header = b"! Title: Domain Blocklist\n! Expires: 1 day\nbad1.example\nbad2.example\n";
        assert_eq!(detect_format(plain_with_header), plain_names());
        assert!(check_compatible(Format::Plain, plain_with_header).is_ok());
        assert!(check_compatible(Format::Adblock, plain_with_header).is_ok());
    }

    #[test]
    fn a_line_that_is_not_utf8_does_not_decide_the_format() {
        let hosts = b"0.0.0.0 ads.example\n0.0.0.0 b.example\n";
        let adblock = b"||ads.example^\n||b.example^\n";
        let plain = b"ads.example\nb.example\n";
        for (format, rules, want) in [
            (Format::Hosts, &hosts[..], detected(Format::Hosts)),
            (Format::Adblock, &adblock[..], detected(Format::Adblock)),
            (Format::Plain, &plain[..], plain_names()),
        ] {
            // A Latin-1 comment, and a rule with a bad byte, which is no Adblock rule either.
            for bad in [&b"# Andr\xe9\n"[..], b"||caf\xe9.example^\n"] {
                let early = [bad, rules].concat();
                // The same line after the bytes that are sniffed.
                let late = [&rules.repeat(MAX_DETECT_BYTES / rules.len() + 1), bad].concat();
                for file in [early, late] {
                    assert_eq!(detect_format(&file), want, "{format:?} {bad:?}");
                    assert_eq!(check_compatible(format, &file), Ok(()), "{format:?} {bad:?}");
                }
            }
        }
        // As many lines that can't be read as ones that can.
        assert_eq!(
            detect_format(b"# Andr\xe9\n0.0.0.0 ads.example\n"),
            detected(Format::Hosts)
        );
        // A long header doesn't use up the lines a later file is checked on.
        let long_header = [b"# Andr\xe9\n".repeat(300), hosts.repeat(MAX_SAMPLE_LINES)].concat();
        assert_eq!(detect_format(&long_header), detected(Format::Hosts));
        assert_eq!(check_compatible(Format::Hosts, &long_header), Ok(()));
        // It does not let another format through.
        assert!(check_compatible(Format::Hosts, b"# Andr\xe9\n||ads.example^\n||b.example^\n").is_err());
    }

    #[test]
    fn a_character_split_at_the_end_of_the_sample_is_read_whole() {
        // The two bytes of the `é` are on either side of the cut.
        // Only a file that isn't UTF-8 is refused for a control character, and this one is UTF-8.
        let mut file = b"0.0.0.0 ads.example\n".repeat(MAX_DETECT_BYTES / 20 - 1);
        file.extend_from_slice(b"# \x07\n");
        file.extend_from_slice(b"# ");
        file.resize(MAX_DETECT_BYTES - 1, b'x');
        file.extend_from_slice("é\n0.0.0.0 b.example\n".as_bytes());
        assert_eq!(detect_format(&file), detected(Format::Hosts));
    }

    #[test]
    fn data_that_is_not_a_list_stays_unrecognized() {
        let utf16: Vec<u8> = "\u{feff}0.0.0.0 ads.example\n"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let files: [&[u8]; 11] = [
            &utf16,
            // Compressed, with no NUL near its start.
            b"BZh91AY&SY\xd8\x72\x01\x2f\x01\x57\x80\x10\nads.example\nb.example\n",
            b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n1 0 obj\nendobj\nstream\nx\x9c\x03\x12\nendstream\n%%EOF\n",
            // One without control characters or lines that start with `<`.
            b"\n%PDF-1.4\n%\xe2\xe3\xcf\xd3\n1 0 obj << /Type /Catalog >> endobj\ntrailer << /Size 1 >>\n%%EOF\n",
            b"<!DOCTYPE html>\n<title>Acc\xe8s refus\xe9</title>\n<p>403</p>\n",
            b"\n <html><body>\xc9chec</body></html>\n",
            b"<!-- cache -->\n<html>\n<title>Acc\xe8s refus\xe9</title>\n<p>403</p>\n",
            // Mostly unreadable, with a line that would be a list by itself.
            b"\xe9t\xe9\n\xe0 la\nads.example\n",
            b"192.0.2.1\n\xff\n\xff\n",
            // No rule to tell a format by.
            b"# Andr\xe9\n",
            b"# Andr\xe9\n# no entries today\n",
        ];
        for file in files {
            let shown = String::from_utf8_lossy(file);
            assert_eq!(detect_format(file), unrecognized(), "{shown}");
            for format in [Format::Adblock, Format::Hosts, Format::Plain, Format::Suricata] {
                assert!(check_compatible(format, file).is_err(), "{format:?} {shown}");
            }
        }
    }

    #[test]
    fn pages_and_messages_are_no_lists() {
        let files: [&[u8]; 16] = [
            b"<!-- cache -->\n<html>\n<head><title>Error</title></head>\n<body>\n<p>Not found</p>\n</body>\n</html>\n",
            b"<title>Error</title>\n<h1>Not found</h1>\n",
            b"Service unavailable\nPlease try again later\n",
            b"Access denied, please try again later.\n",
            b"Acc\xe8s refus\xe9\nVous n'avez pas les droits.\nContactez votre administrateur.\n",
            // More text than tags, with styles and a script.
            b"<!-- error -->\n<style>\nbody {\n  margin: 0 auto;\n}\n* { color: red; }\n</style>\n<script>\n\
              /* retry */\nvar wait = 5;\nif (wait ^ 1) {\n  $(document).ready(go);\n}\n</script>\n\
              The page is gone.\nCome back later, please.\n<p>\nThe server said no.\n</p>\n",
            b"<!-- e -->\n<style>\n.error {\n  color: red;\n}\n</style>\n<h1>Acc\xe8s refus\xe9</h1>\nLa page est partie.\n",
            b"<!-- e -->\n<style>\nbody {\nmargin:0;\npadding:0;\n}\nh1 {\ncolor:red;\n}\n</style>\n<h1>Gone</h1>\n",
            b"<title>Acc\xe8s refus\xe9</title>\n<h1>403 Forbidden</h1>\nnginx/1.24.0\n",
            // The colours are no comments, and the selectors no names.
            b"<title>Acc\xe8s refus\xe9</title>\n<style>\n:root {\n--bg: #fff;\n--fg: #333;\n}\n</style>\n<h1>403</h1>\n",
            b"<title>Acc\xe8s refus\xe9</title>\n<style>\nul.nav #main,\nul.nav #side {\ncolor: #333;\n}\n.error\n{\n\
              color: red;\n}\n</style>\n<h1>403</h1>\n",
            b"<h1>Acc\xe8s refus\xe9</h1>\nVous ne pouvez pas consulter cette page.<br>\n&nbsp;\n<a href=\"/\">Retour</a>\n",
            // Mostly text, with a name at the start of a line.
            b"<title>Acc\xe8s</title>\n<!DOCTYPE html>\nThe list is at\nlists.example for now.\nCome back later.\n",
            // A page is one whatever names it has.
            b"<!-- x -->\n<p>\nads.example\n</p>\n<hr>\n",
            b"Not found\n\n# nginx\n",
            b"The list has moved. See the site for its new address.\n",
        ];
        for file in files {
            let shown = String::from_utf8_lossy(file);
            assert_eq!(detect_format(file), unrecognized(), "{shown}");
            for format in [Format::Adblock, Format::Hosts, Format::Plain, Format::Suricata] {
                assert!(check_compatible(format, file).is_err(), "{format:?} {shown}");
            }
        }
    }

    #[test]
    fn lists_with_some_markup_or_prose_stay_lists() {
        const PROSE: &str = "This list is kept by volunteers\nPlease report mistakes to us\nThanks to all\n";
        let adblock = [
            // Cosmetic, scriptlet and HTML-filtering rules, none with `||`.
            "example.com##.ad\n##.banner > div\nexample.org##+js(set, ads, false)\nexample.net##^script:has-text(ads)\n",
            "example.com#?#div:has(> .ad)\nexample.com#$#body { overflow: auto; }\nexample.com#@#.ad box\n",
            "example.com$$script[tag-content=\"ads\"]\nexample.com#%#window.ads = 1;\n",
            // Parts of addresses alone.
            "-ad-banner.\n&ad_box=\n/adserver/*\n_ads_top.\n",
            "/^https?:\\/\\/ads[0-9]{2}\\./\n",
            "||ads.example^\n",
            "/adtech;\n",
            "|https://ads.example/adtech;\n",
            "/ads/banner.gif # https://example.com/help\n",
            "@@||good.example^$document\n",
            "[Adblock Plus 2.0]\n! Title: Ads\n! A long note\n! Another\n! More\n##.ad\n",
        ];
        for list in adblock {
            for file in [list.to_owned(), format!("{list}<br>\n")] {
                assert_eq!(
                    detect_format(file.as_bytes()),
                    detected(Format::Adblock),
                    "{file}"
                );
                assert_eq!(
                    check_compatible(Format::Adblock, file.as_bytes()),
                    Ok(()),
                    "{file}"
                );
            }
        }
        // Mostly prose, as a header without a comment sign makes a short list.
        for list in [
            "||ads.example^",
            "example.com##.ad",
            "ads.example",
            "0.0.0.0 ads.example",
            "/ads/banner.gif",
            "&ad_box=",
            "-ad-banner.",
            "https://ads.example/x",
            "ads.example:8080",
            "ads.example/banner.js",
            "images/ads",
            "/adtech;",
            "/ads/banner.gif # https://example.com/help",
            "||ads.example^$csp=script-src 'none'",
            "@@||ads.example^$csp=script-src 'none'",
            "example.com##div[title=\"ad box\"]",
        ] {
            let file = format!("{PROSE}{list}\n");
            assert_eq!(
                detect_format(file.as_bytes()),
                detected(Format::Adblock),
                "{file}"
            );
            assert_eq!(
                check_compatible(Format::Adblock, file.as_bytes()),
                Ok(()),
                "{file}"
            );
        }
        // One line of either among the rules of the other formats.
        for (format, rule) in [
            (Format::Hosts, "0.0.0.0 ads.example\n"),
            (Format::Plain, "ads.example\n"),
        ] {
            for stray in ["<br>\n", "Thanks to all\n"] {
                let file = format!("{stray}{}", rule.repeat(5));
                assert_eq!(check_compatible(format, file.as_bytes()), Ok(()), "{file}");
            }
            assert_eq!(check_compatible(format, rule.as_bytes()), Ok(()), "{rule}");
        }
        // An error page that a list of lists took in.
        let file = format!(
            "{}<html>\n<body>\n</body>\n</html>\n",
            "||ads.example^\n".repeat(20)
        );
        assert_eq!(check_compatible(Format::Adblock, file.as_bytes()), Ok(()));
        // Short forms and comments that look like code or prose.
        for (format, file) in [
            (Format::Hosts, "0 ads.example\n0 tracker.example\n"),
            (Format::Hosts, "0.0.0.0 ads.example # a note;\n"),
            (Format::Plain, "ads.example ; Tracking;\n"),
            (
                Format::Plain,
                "Names of the example project\nads.example ; Tracking;\ntrk.example ; Tracking;\n\
                 a.example ; Ads;\nb.example ; Ads;\nc.example ; Ads;\n",
            ),
            (
                Format::Suricata,
                "alert dns any any -> any any (msg:\"Example\"; dns.query; content:\"bad.example\"; sid:1; rev:1;)\n",
            ),
            (
                Format::Plain,
                "ads.example # {\"category\":\"ads\"}\nb.example # {\"category\":\"ads\"}\n",
            ),
        ] {
            assert_eq!(
                detect_format(file.as_bytes()).detected_format(),
                Some(format),
                "{file}"
            );
            assert_eq!(check_compatible(format, file.as_bytes()), Ok(()), "{file}");
        }
        // Names without a dot, which could be words: top-level domains, or `Forbidden`.
        assert_eq!(detect_format(b"zip\nmov\n"), plain_names());
        assert_eq!(detect_format(b"zip\n"), plain_names());
        assert_eq!(detect_format(b"# Nothing today\n").outcome, DetectOutcome::Empty);
        // A stray tag and a comment in Latin-1.
        let file = b"# Andr\xe9\n<br>\n0.0.0.0 ads.example\n0.0.0.0 b.example\n0.0.0.0 c.example\n";
        assert_eq!(check_compatible(Format::Hosts, file), Ok(()));
    }

    #[test]
    fn hash_banners_headings_and_inline_comments_keep_hosts_and_plain_lists() {
        let hosts: [&[u8]; 5] = [
            b"####################\n0.0.0.0 foo.example\n",
            b"## Malware domains\n0.0.0.0 foo.example\n0.0.0.0 bar.example\n",
            b"0.0.0.0 foo.example ## phishing\n0.0.0.0 bar.example\n",
            b"0.0.0.0 foo.example # *note*\n",
            b"# picket-feed-export: 1\n# format: hosts\n#####\n0.0.0.0 foo.example # *note*\n",
        ];
        for sample in hosts {
            let text = String::from_utf8_lossy(sample);
            assert_eq!(detect_format(sample), detected(Format::Hosts), "{text}");
            assert!(check_compatible(Format::Hosts, sample).is_ok(), "{text}");
            assert!(check_compatible(Format::Adblock, sample).is_ok(), "{text}");
            let discovered = detect_format(sample).constrain(&[Format::Hosts, Format::Plain]);
            assert_eq!(discovered, detected(Format::Hosts), "{text}");
        }

        let plain: [&[u8]; 6] = [
            b"192.0.2.0/24 ; $tag\n198.51.100.0/24\n",
            b"192.0.2.0/24 # $actor\n",
            b"####################\n## Bad networks\n192.0.2.0/24\n198.51.100.7\n",
            b"### \"A quote,    ###\n### in two lines\" - someone ###\n192.0.2.0/24\n",
            b"! format: plain\n## Bad hosts\nbad.example ; $tag\n192.0.2.0/24 # $actor\n",
            b"[2001:db8::1]\n[2001:db8::2] # $actor\n",
        ];
        for sample in plain {
            let text = String::from_utf8_lossy(sample);
            assert!(check_compatible(Format::Plain, sample).is_ok(), "{text}");
            for allowed in [
                &[Format::Hosts, Format::Plain][..],
                &[Format::Adblock, Format::Hosts, Format::Plain],
            ] {
                let constrained = detect_format(sample).constrain(allowed);
                assert_eq!(constrained.detected_format(), Some(Format::Plain), "{text}");
            }
        }

        // So is a `## heading` among bare domains.
        let domains: &[u8] = b"## Malware domains\nbad.example\nevil.example ; $tag\n";
        let det = detect_format(domains);
        assert_eq!(det, plain_names());
        assert!(check_compatible(Format::Plain, domains).is_ok());
        assert!(check_compatible(Format::Adblock, domains).is_ok());
        assert_eq!(det.constrain(&[Format::Plain]), detected(Format::Plain));
        assert!(detect_format(b"[2001:db8::1]\n").addresses_only);
        // Headings count for nothing in an Adblock list either.
        let adblock = b"! format: adblock\n## One\n## Two\n## Three\nbad.example\n";
        assert_eq!(detect_format(adblock), detected(Format::Adblock));
    }

    #[test]
    fn banners_and_headings_alone_are_an_empty_list() {
        for sample in [
            &b"####################\n# Malware hosts - 0 entries\n####################\n"[..],
            b"# picket-feed-export: 1\n# format: hosts\n#####\n",
            b"! picket-feed-export: 1\n! format: plain\n## No entries\n",
            b"##\n# Empty hosts list\n",
        ] {
            let text = String::from_utf8_lossy(sample);
            assert_eq!(detect_format(sample).outcome, DetectOutcome::Empty, "{text}");
            for format in [Format::Hosts, Format::Plain, Format::Adblock] {
                assert!(check_compatible(format, sample).is_ok(), "{format:?} {text}");
            }
        }
    }

    #[test]
    fn adblock_cosmetic_and_regex_rules_with_comment_characters_stay_adblock() {
        let adblock: [&[u8]; 13] = [
            b"##.ad\n",
            b"## .ad\n",
            b"###ad\n",
            b"||ads.example^\n## .ad\n##.banner\n",
            b"example.com##div #ad\n",
            b"bad.example\n##.ad\n",
            b"/^[ #a-z]+\\.example$/\n/^ad[0-9]+\\./ # note\n",
            // Spaced cosmetic rules beside host rules or bare names aren't headings.
            b"! Title: Hybrid\n0.0.0.0 ads.example\n## .ad-banner\n## .sponsored\n## #popup\n",
            b"! Title: Custom\nads.example\ntracker.example\n## .ad-banner\n## .sponsored\n## #popup\n",
            b"! Title: Hybrid\n0.0.0.0 ads.example\n## div.ad-banner\n## iframe[src*=\"ads\"]\n",
            b"[Adblock Plus 2.0]\n## div.ad\n## span.ad\n",
            // A first token that isn't a Plain value doesn't make the rest of the line a comment.
            b"192.0.2.0/24#frag ; $tag\n",
            b"example.com#frag ; $third-party\n",
        ];
        for sample in adblock {
            let text = String::from_utf8_lossy(sample);
            assert_eq!(detect_format(sample), detected(Format::Adblock), "{text}");
            assert!(check_compatible(Format::Adblock, sample).is_ok(), "{text}");
            assert!(check_compatible(Format::Hosts, sample).is_err(), "{text}");
            assert!(check_compatible(Format::Plain, sample).is_err(), "{text}");
        }
    }

    #[test]
    fn literal_and_defanged_matching() {
        assert!(matches_literal_or_defanged("||evil.example.com^", "evil.example"));
        assert!(matches_literal_or_defanged(
            "||evil.example.com^",
            "evil[.]example[.]com"
        ));
        assert!(matches_literal_or_defanged("192.0.2.7", "192(.)0(.)2(.)7"));
        assert!(matches_literal_or_defanged(
            "http://bad.example/path",
            "hxxp://bad[.]example"
        ));
        assert!(!matches_literal_or_defanged(
            "||good.example.com^",
            "evil[.]example"
        ));
    }

    #[test]
    fn constrain_narrows_ambiguous_detection_to_module_formats_without_forcing_empty_or_invalid() {
        let misp_hostnames = b"# MISP event 11111111-1111-4111-8111-111111111111, converted by picket\n# picket-first-seen: 2025-02-01T10:20:30Z\nc2.evil.example\nbeacon.evil.example\n";
        let generic = detect_format(misp_hostnames);
        assert_eq!(generic, plain_names());

        // Plain-only module (MISP) resolves hostname-only output to Plain.
        let misp_only = generic.clone().constrain(&[Format::Plain]);
        assert_eq!(misp_only.outcome, DetectOutcome::Detected(Format::Plain));
        assert_eq!(misp_only.candidates, vec![Format::Plain]);

        // Suricata + Plain module (Emerging Threats) has no other candidate either.
        let et_only = generic.clone().constrain(&[Format::Suricata, Format::Plain]);
        assert_eq!(et_only.outcome, DetectOutcome::Detected(Format::Plain));
        assert_eq!(et_only.candidates, vec![Format::Plain]);

        // One that has no Plain lists reads the names as Adblock.
        let adblock_only = generic.clone().constrain(&[Format::Adblock]);
        assert_eq!(adblock_only, detected(Format::Adblock));

        // Multi-format HTTP/GitHub source keeps both candidates.
        let all = [
            Format::Adblock,
            Format::Hosts,
            Format::Plain,
            Format::Suricata,
            Format::MispWarninglist,
        ];
        assert_eq!(generic.constrain(&all), plain_names());

        // Empty and unrecognized content never become Detected on single-format providers.
        let empty =
            detect_format(b"# MISP event 11111111-1111-4111-8111-111111111111, converted by picket\n")
                .constrain(&[Format::Plain]);
        assert_eq!(empty.outcome, DetectOutcome::Empty);
        assert!(empty.candidates.is_empty());

        let html = detect_format(b"<!DOCTYPE html><html>502</html>").constrain(&[Format::Plain]);
        assert_eq!(html.outcome, DetectOutcome::Unrecognized);
        assert!(html.candidates.is_empty());

        // A detected format the module does not support becomes Unrecognized.
        let hosts_on_plain = detect_format(b"0.0.0.0 bad.example\n").constrain(&[Format::Plain]);
        assert_eq!(hosts_on_plain.outcome, DetectOutcome::Unrecognized);
        assert!(hosts_on_plain.candidates.is_empty());

        // Ambiguous candidates outside `allowed` are dropped; 2+ remaining stay Ambiguous.
        let partial = Detection {
            outcome: DetectOutcome::Ambiguous,
            candidates: vec![Format::Adblock, Format::Hosts, Format::Plain],
            addresses_only: false,
        }
        .constrain(&[Format::Hosts, Format::Plain]);
        assert_eq!(partial.outcome, DetectOutcome::Ambiguous);
        assert_eq!(partial.candidates, vec![Format::Hosts, Format::Plain]);
    }

    #[test]
    fn hosts_rows_with_any_address_and_a_trailing_slash_are_hosts() {
        let rows = "0 a.example.com\n::1 v4and6.com\n127.0.0.2 b.example.com\n0.0.0.0 millida.net/\nfe80::1%lo0 localhost\n";
        assert_eq!(
            detect_format(rows.as_bytes()).detected_format(),
            Some(Format::Hosts)
        );
        assert!(check_compatible(Format::Hosts, rows.as_bytes()).is_ok());
        // Names the parser skips are still rows of the list they are in.
        let invalid = "0.0.0.0 xn--999999999999.com\n".repeat(3) + "0.0.0.0 a.example.com\n";
        assert_eq!(
            detect_format(invalid.as_bytes()).detected_format(),
            Some(Format::Hosts)
        );
        let mixed = "::1 xn--999999999999.com\n".repeat(4) + "||valid.example.com^\n";
        assert_eq!(
            detect_format(mixed.as_bytes()).detected_format(),
            Some(Format::Adblock)
        );
        let names = "a.example.com\nmillida.net/\n*.millida.net/\nxn--999999999999.com\n";
        assert_eq!(
            detect_format(names.as_bytes()).detected_format(),
            Some(Format::Plain)
        );
    }

    /// One line that only an Adblock list has makes it one, whatever its form.
    #[test]
    fn every_form_of_adblock_line_makes_an_adblock_list() {
        let names = "b.example\n".repeat(9);
        for line in [
            "@@good.example.com",
            "|ads.example.com",
            "a.example##.ad",
            "a.example#@#.ad",
            "a.example#?#.ad",
            "a.example$script",
            "#@#.ad",
            "#?#.ad",
            "#$#.ad { color: red }",
        ] {
            let got = detect_format(format!("{names}{line}\n").as_bytes()).detected_format();
            assert_eq!(got, Some(Format::Adblock), "{line}");
        }
    }

    #[test]
    fn headers_comments_and_a_stray_signature_of_a_short_list() {
        let one_signature = format!(
            "{}alert ip any any -> 192.0.2.1 any (sid:1;)\n",
            "b.example\n".repeat(9)
        );
        for (text, want) in [
            ("[adblock plus]\na.example\nb.example\n", Format::Adblock),
            ("; one\n; two\n; three\na.example\n", Format::Plain),
            ("# format: plain\n0.0.0.0 a.example\nb.example\n", Format::Plain),
            (one_signature.as_str(), Format::Plain),
        ] {
            assert_eq!(
                detect_format(text.as_bytes()).detected_format(),
                Some(want),
                "{text}"
            );
        }
    }

    /// An error page whose lines could be Adblock rules is no list.
    #[test]
    fn a_page_without_a_doctype_is_no_list() {
        let page = "<title>502</title>\n<p>Error $ref</p>\n<a href=\"/x\">home*</a>\n<br>\n";
        for head in ["<html>", "<head>", "<body>", "<?xml version=\"1.0\"?>"] {
            let got = detect_format(format!("{head}\n{page}").as_bytes()).detected_format();
            assert_eq!(got, None, "{head}");
        }
    }

    /// The bytes looked at may end inside a character, here one of three bytes in the last comment.
    #[test]
    fn a_sample_cut_inside_a_character_is_still_read() {
        for pad in 0..3 {
            let mut text = format!("#{}\n", "x".repeat(254)).repeat(MAX_DETECT_BYTES / 256 - 1);
            text += &format!(
                "#{}{}\n0.0.0.0 a.example\n",
                "x".repeat(pad),
                "\u{20ac}".repeat(100)
            );
            let got = detect_format(text.as_bytes()).detected_format();
            assert_eq!(got, Some(Format::Hosts), "{pad}");
        }
    }

    /// A file that could be of several formats passes as the feed's only when that is one of them.
    #[test]
    fn an_ambiguous_file_is_compatible_with_its_candidates_only() {
        let mixed = b"0.0.0.0 a.example\nb.example\n";
        assert!(check_compatible(Format::Hosts, mixed).is_ok());
        assert!(check_compatible(Format::Suricata, mixed).is_err());
    }
}
