//! Streaming feed parsers (feeds.md §4, §5): `adblock`, `hosts`, `plain`, `suricata` and
//! `misp-warninglist`, the `picket-first-seen` directive, and the counts a run records.
//!
//! Lines are read one at a time from a `BufRead` with a bounded buffer: a line longer than
//! [`ParseConfig::max_line_len`] is a parse error and is skipped without being held in memory.

use std::io::{self, BufRead};

use picket_api::time::Timestamp;
use serde::{Deserialize, Serialize};

use crate::bare::{self, Glob};
use crate::classify::{self, ErrorReason, Item, Line, NoticeReason, WarnReason};
use crate::flags::Flags;
use crate::ip::IpRange;
use crate::misp;
use crate::rule::{Entry, Kind, Rule, RuleSpec, RuleType};

/// Default line limit (64 KiB): long enough for uBlock Origin scriptlet and `$domain=` lines.
pub const DEFAULT_MAX_LINE_LEN: usize = 64 * 1024;
/// The version of what core makes of a feed's file. Bump it with every change that can read the
/// same bytes, with the same settings, as other rules: parsing, classification, normalisation,
/// and what core's feed ingest adds to them. Core then reads each feed's accepted file again. A
/// change of what a bundle makes of stored rules bumps the compiler version instead. A new Public
/// Suffix List is such a change too: it decides which bare names cover their subdomains.
pub const PARSER_VERSION: i64 = 22;
/// How many parse errors a run keeps as samples.
pub const MAX_ERROR_SAMPLES: usize = 20;
/// How many parse warnings of each reason a run keeps as samples ([`ParseStats::warning_samples`]).
pub const MAX_WARNING_SAMPLES: u64 = 5;
/// How many notices of each reason a run keeps as samples ([`ParseStats::notice_samples`]).
pub const MAX_NOTICE_SAMPLES: u64 = 5;
/// The longest `! Expires:` interval a list may ask for (30 days); longer values are clamped.
pub const MAX_EXPIRES_SECS: u64 = 30 * 86_400;

/// A feed's format (feeds.md §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Format {
    Adblock,
    Hosts,
    Plain,
    MispWarninglist,
    /// Suricata rules ([`crate::suricata`]).
    Suricata,
}

impl Format {
    /// Its name, as it is serialised.
    pub fn as_str(self) -> &'static str {
        match self {
            Format::Adblock => "adblock",
            Format::Hosts => "hosts",
            Format::Plain => "plain",
            Format::MispWarninglist => "misp-warninglist",
            Format::Suricata => "suricata",
        }
    }
}

/// `format_options.domains_as`: how a bare name matches, a line of a `plain` or `adblock` list or
/// a blocked name of a `hosts` list. A hostname glob by itself (`ad*.example.com`) is such a name.
/// Rules that say it themselves (`||name^`) keep what they say.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DomainsAs {
    /// The exact name (AdGuard semantics), the default.
    #[default]
    Exact,
    /// The name and its subdomains, as `||name^`. A single label, a public suffix (`com`,
    /// `github.io`) or the parent of an ICANN wildcard (`sch.uk` of `*.sch.uk`) stays exact:
    /// nobody lists every site below one by naming it. `*.name` covers the name too then, unless it is
    /// one of those.
    Subdomains,
}

/// `format_options.bare_ips`: what a line that is only an address or a CIDR block does in a
/// `plain` or `adblock` list. An address in another rule (`||1.2.3.4^`, a hosts line) is not bare.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BareIps {
    /// An IP rule for exactly those addresses, the default.
    #[default]
    Keep,
    /// No rule: counted as [`classify::WarnReason::BareIp`].
    Ignore,
}

/// What changes the meaning of a line of a feed's file: its settings, and where the file is from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ReadOptions {
    pub domains_as: DomainsAs,
    pub bare_ips: BareIps,
    pub strict_hostnames: bool,
    /// Whether a block takes an ASCII name with an `xn--` label no IDN encodes to as written, in
    /// `adblock`, `hosts` and `plain` lists. Otherwise the name is skipped and counted
    /// ([`classify::WarnReason::InvalidPunycode`]). An exception of the name (`@@||name^`) always
    /// takes it. `strict_hostnames` refuses it either way.
    pub literal_punycode: bool,
    /// Whether `||name^` with `$all`, `$document` or `$popup`, with `$badfilter` or not, is a DNS rule
    /// besides a browser rule, and an exception with `$all`, with `$important` or not. Otherwise it is
    /// counted ([`ParseStats::all_rules`]).
    pub all_as_dns: bool,
    /// The same for blocks with `$important`, which an ordinary exception doesn't undo.
    pub important_all_as_dns: bool,
    /// The list comes from a provider, not from a person who writes this feed. Hosts rows that map
    /// a name to its own computer then block it, whichever loopback address they use, and names a
    /// hosts file gives that computer (`localhost`) are skipped.
    pub downloaded: bool,
}

/// How to parse one run.
#[derive(Clone, Debug)]
pub struct ParseConfig {
    pub format: Format,
    pub read: ReadOptions,
    /// The run's time: future first-seen dates are clamped to it (feeds.md §4).
    pub run_time: Timestamp,
    /// Longest line accepted.
    pub max_line_len: usize,
}

impl ParseConfig {
    /// A config with the default line limit.
    pub fn new(format: Format, domains_as: DomainsAs, run_time: Timestamp) -> ParseConfig {
        ParseConfig {
            format,
            read: ReadOptions {
                domains_as,
                ..ReadOptions::default()
            },
            run_time,
            max_line_len: DEFAULT_MAX_LINE_LEN,
        }
    }
}

/// Counts per rule type; `unknown` for warnings whose rule type isn't known (unknown modifiers).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypeCounts {
    pub dns: u64,
    pub ip: u64,
    pub browser: u64,
    pub unknown: u64,
}

impl TypeCounts {
    /// Adds one to the type's count.
    pub fn add(&mut self, t: Option<RuleType>) {
        let c = match t {
            Some(RuleType::Dns) => &mut self.dns,
            Some(RuleType::Ip) => &mut self.ip,
            Some(RuleType::Browser) => &mut self.browser,
            None => &mut self.unknown,
        };
        *c = c.saturating_add(1);
    }

    /// The total.
    pub fn total(&self) -> u64 {
        self.dns
            .saturating_add(self.ip)
            .saturating_add(self.browser)
            .saturating_add(self.unknown)
    }
}

/// One parse error kept as a sample.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorSample {
    pub line_no: u64,
    pub reason: String,
    /// The line, cut to 200 bytes.
    pub text: String,
}

/// What a run's parse found (feeds.md §5, §6).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParseStats {
    /// Physical lines (MISP: list values).
    pub lines: u64,
    /// Empty lines, comments, headers and directives.
    pub skipped: u64,
    /// Non-empty, non-comment lines: the denominator of the parse-error ratio.
    pub rule_lines: u64,
    /// Parse errors: lines the format can't read, and unparseable first-seen directives.
    pub errors: u64,
    /// Rules dropped on purpose, per type.
    pub warnings: TypeCounts,
    /// Rules dropped on purpose, per reason (`UnknownModifier`, `TooWide`, `AdguardOnly`,
    /// `Conditional`, `InvalidModifierValue`, `UnsupportedValue`, `Unconverted`, `NeverMatches`, `BareIp`,
    /// `BareRegex`, `InvalidPunycode`, `LocalName`, `PatternTooLong`, `Unusable`).
    pub warning_reasons: std::collections::BTreeMap<String, u64>,
    /// The first [`MAX_WARNING_SAMPLES`] of those rules for each reason.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warning_samples: Vec<ErrorSample>,
    /// Entries emitted, per type (before modes and `rule_policy`).
    pub entries: TypeCounts,
    /// The first parse errors.
    pub error_samples: Vec<ErrorSample>,
    /// The list has rule lines, but none gives a DNS or IP rule, and hardly any looks like a rule for
    /// browsers: it may be in a format that isn't read.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub nothing_for_dns: bool,
    /// The files the list includes.
    #[serde(default, skip_serializing_if = "Includes::is_empty")]
    pub includes: Includes,
    /// The names [`DomainsAs`] applies to.
    pub bare_names: BareNames,
    /// The lines [`BareIps`] applies to, kept or not.
    pub bare_ips: u64,
    /// The rules [`ReadOptions::all_as_dns`] and [`ReadOptions::important_all_as_dns`] apply to, DNS
    /// rules too or not.
    #[serde(default)]
    pub all_rules: AllRules,
    /// Rules kept that are worth a look, per reason (`BroadBrowser`, `ClientNeverMatches`, …): counted,
    /// never dropped.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub notices: std::collections::BTreeMap<String, u64>,
    /// The first [`MAX_NOTICE_SAMPLES`] of those rules for each reason.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notice_samples: Vec<ErrorSample>,
    /// An `adblock` list's `! Expires:` header in seconds (at most [`MAX_EXPIRES_SECS`]): on cron
    /// schedules, the minimum interval between full downloads (feeds.md §5). Read from the
    /// comments before the first rule; `None` without one or when it can't be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_secs: Option<u64>,
}

/// How many files a run names of those a list includes.
pub const MAX_INCLUDE_NAMES: usize = 20;

/// The files an `adblock`, `hosts` or `plain` list includes (`!#include filters-2020.txt`). Nothing fetches
/// them, so the feed lacks their rules.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Includes {
    /// The files, one named again counted once while it is among `names`.
    pub files: u64,
    /// The first [`MAX_INCLUDE_NAMES`] files as written, each cut to 200 bytes.
    pub names: Vec<String>,
}

impl Includes {
    /// Counts the file of a comment's text after its `!`, if that includes one, as uBlock Origin reads it.
    fn read(&mut self, comment: &str) {
        let Some(rest) = comment.strip_prefix("#include") else {
            return;
        };
        let Some(name) = rest.split_whitespace().next().filter(|_| rest.starts_with(' ')) else {
            return;
        };
        let name = cut(name);
        if self.names.contains(&name) {
            return;
        }
        self.files = self.files.saturating_add(1);
        if self.names.len() < MAX_INCLUDE_NAMES {
            self.names.push(name);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.files == 0
    }
}

/// How many bare names of each kind a [`BareNames`] keeps as samples.
pub const MAX_NAME_SAMPLES: usize = 5;

/// The bare names of a file and what [`DomainsAs::Subdomains`] makes of them, whichever setting
/// read it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BareNames {
    /// Names that cover their subdomains with `subdomains`, hostname globs, and each `*.name`
    /// that covers its name too.
    pub names: u64,
    /// Single labels and public suffixes, exact with either setting.
    pub suffixes: u64,
    /// The first few of `names`.
    pub samples: Vec<String>,
    /// The first few of `suffixes`.
    pub suffix_samples: Vec<String>,
}

impl BareNames {
    fn add(&mut self, name: String, covers_subdomains: bool) {
        let (count, samples) = if covers_subdomains {
            (&mut self.names, &mut self.samples)
        } else {
            (&mut self.suffixes, &mut self.suffix_samples)
        };
        *count = count.saturating_add(1);
        if samples.len() < MAX_NAME_SAMPLES {
            samples.push(name);
        }
    }
}

/// The names of a file's `||name^` rules with `$all`, `$document` or `$popup`: what browsers block, and DNS too with
/// [`ReadOptions::all_as_dns`] or, for those with `$important`, [`ReadOptions::important_all_as_dns`].
/// Exceptions count, as an allow bundle allows their names.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AllRules {
    /// Rules without `$important`.
    pub names: u64,
    /// Blocks with it, which an exception without it doesn't undo.
    pub important: u64,
    /// Exceptions with it, which either option turns on: they undo blocks of both kinds.
    pub important_exceptions: u64,
    /// The first few of `names`.
    pub samples: Vec<String>,
    /// The first few of `important`.
    pub important_samples: Vec<String>,
    /// The first few of `important_exceptions`.
    pub important_exception_samples: Vec<String>,
}

impl AllRules {
    fn add(&mut self, rule: &Rule) {
        // One that takes a rule back blocks nothing.
        if rule.is_badfilter() {
            return;
        }
        let (count, samples) = match (rule.is_important(), rule.is_exception()) {
            (false, _) => (&mut self.names, &mut self.samples),
            (true, false) => (&mut self.important, &mut self.important_samples),
            (true, true) => (
                &mut self.important_exceptions,
                &mut self.important_exception_samples,
            ),
        };
        *count = count.saturating_add(1);
        if samples.len() < MAX_NAME_SAMPLES {
            samples.push(crate::name::reverse_dotted(&rule.key));
        }
    }
}

impl ParseStats {
    /// errors ÷ non-empty, non-comment lines (feeds.md §5); 0 for an empty file.
    pub fn error_ratio(&self) -> f64 {
        if self.rule_lines == 0 {
            if self.errors == 0 { 0.0 } else { 1.0 }
        } else {
            self.errors as f64 / self.rule_lines as f64
        }
    }

    pub(crate) fn error(&mut self, line_no: u64, reason: ErrorReason, text: &str) {
        self.errors = self.errors.saturating_add(1);
        if self.error_samples.len() < MAX_ERROR_SAMPLES {
            self.error_samples
                .push(sample(line_no, format!("{reason:?}"), text));
        }
    }

    /// Counts a rule dropped on purpose, and samples its line while there is room.
    pub(crate) fn warning(
        &mut self,
        line_no: u64,
        rule_type: Option<RuleType>,
        reason: WarnReason,
        text: &str,
    ) {
        self.warnings.add(rule_type);
        let (reason, detail) = (reason.name(), reason.detail());
        let n = self.warning_reasons.entry(reason.clone()).or_insert(0);
        *n = n.saturating_add(1);
        if *n <= MAX_WARNING_SAMPLES {
            let said = detail.map(|detail| format!("{detail}: {text}"));
            self.warning_samples
                .push(sample(line_no, reason, said.as_deref().unwrap_or(text)));
        }
    }

    /// Counts a notice (and samples its line while there is room): the parser's for each line
    /// it notes; a consumer that keeps only some rules counts the ones it keeps
    /// ([`crate::Entry::notice`]).
    pub fn notice(&mut self, line_no: u64, reason: NoticeReason, text: &str) {
        let reason = format!("{reason:?}");
        let n = self.notices.entry(reason.clone()).or_insert(0);
        *n = n.saturating_add(1);
        if *n <= MAX_NOTICE_SAMPLES {
            self.notice_samples.push(sample(line_no, reason, text));
        }
    }
}

/// A line kept as a sample, cut to 200 bytes.
fn sample(line_no: u64, reason: String, text: &str) -> ErrorSample {
    ErrorSample {
        line_no,
        reason,
        text: cut(text),
    }
}

/// Text of a list as a run keeps it: its first 200 bytes.
fn cut(text: &str) -> String {
    text.get(..text.floor_char_boundary(200))
        .unwrap_or("")
        .to_string()
}

/// The value of a `picket-first-seen` directive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Directive {
    /// Lines after it carry this date (clamped).
    Date(Timestamp),
    /// `none`: back to the default.
    Reset,
    /// Unparseable: a parse error; lines use the default.
    Invalid,
}

/// Reads a first-seen directive from a comment's text after its `!` or `#`. `None` when the
/// comment isn't one.
pub fn parse_directive(comment: &str, run_time: Timestamp) -> Option<Directive> {
    let c = comment.trim();
    const NAME: &str = "picket-first-seen:";
    let head = c.get(..NAME.len())?;
    if !head.eq_ignore_ascii_case(NAME) {
        return None;
    }
    let v = c.get(NAME.len()..).unwrap_or("").trim();
    if v.eq_ignore_ascii_case("none") {
        return Some(Directive::Reset);
    }
    Some(match parse_rfc3339(v) {
        Some(t) => Directive::Date(t.min(run_time)),
        None => Directive::Invalid,
    })
}

/// What the lines of a `suricata` file give, as a Picket export of a feed says with a
/// `picket-gives` directive.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Gives {
    /// DNS and IP rules and an original signature: a file without the directive.
    #[default]
    Both,
    /// DNS and IP rules only: the text an entry keeps isn't a signature the feed has.
    Rules,
    /// An original signature only: the feed doesn't have the rules it would give, or has them from
    /// other lines.
    Signature,
}

impl Gives {
    const NAME: &str = "picket-gives:";

    /// Reads the directive from a comment's text after its `#`; `None` when the comment isn't one.
    /// An unknown value is that of a file without it.
    pub fn parse(comment: &str) -> Option<Gives> {
        let c = comment.trim();
        let head = c.get(..Self::NAME.len())?;
        if !head.eq_ignore_ascii_case(Self::NAME) {
            return None;
        }
        Some(Self::from_value(c.get(Self::NAME.len()..).unwrap_or("").trim()))
    }

    /// What a directive's value says.
    pub fn from_value(value: &str) -> Gives {
        match value {
            "rules" => Gives::Rules,
            "signature" => Gives::Signature,
            _ => Gives::Both,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Gives::Both => "both",
            Gives::Rules => "rules",
            Gives::Signature => "signature",
        }
    }

    /// The directive's line.
    pub fn line(self) -> String {
        format!("# {} {}\n", Self::NAME, self.as_str())
    }

    /// The directive before a line that gives this, given what the `last` one did; none when that is
    /// the same.
    pub fn mark(self, last: &mut Gives) -> String {
        if std::mem::replace(last, self) == self {
            return String::new();
        }
        self.line()
    }
}

pub use picket_api::time::parse_rfc3339;

/// Parses a feed, calling `sink` for each entry. `open` gives a fresh reader of the whole file:
/// line formats call it once; `misp-warninglist` may call it twice when `type` follows `list`
/// (bounded memory: the list is never held, [`misp`]).
pub fn parse_feed<R, O, F>(mut open: O, cfg: &ParseConfig, sink: F) -> io::Result<ParseStats>
where
    R: BufRead,
    O: FnMut() -> io::Result<R>,
    F: FnMut(Entry),
{
    match cfg.format {
        Format::MispWarninglist => misp::parse_misp(open, cfg, sink),
        _ => parse_lines(open()?, cfg, sink),
    }
}

/// Parses a line format (`adblock`, `hosts`, `plain`, `suricata`) from one reader.
pub fn parse_lines<R: BufRead, F: FnMut(Entry)>(
    mut reader: R,
    cfg: &ParseConfig,
    mut sink: F,
) -> io::Result<ParseStats> {
    let mut stats = ParseStats::default();
    let mut buf = Vec::with_capacity(256);
    let mut line_no: u64 = 0;
    let mut first_seen: Option<Timestamp> = None;
    let mut if_depth: u32 = 0;
    let mut gives = Gives::Both;
    // Counted until a DNS or IP rule comes, after which nobody asks.
    let mut browser_lines: u64 = 0;
    loop {
        let read = read_bounded_line(&mut reader, &mut buf, cfg.max_line_len)?;
        let too_long = match read {
            ReadLine::Eof => break,
            ReadLine::Line => false,
            ReadLine::TooLong => true,
        };
        line_no = line_no.saturating_add(1);
        stats.lines = stats.lines.saturating_add(1);
        if too_long {
            stats.rule_lines = stats.rule_lines.saturating_add(1);
            stats.error(line_no, ErrorReason::TooLong, "");
            continue;
        }
        let Ok(text) = std::str::from_utf8(&buf) else {
            stats.rule_lines = stats.rule_lines.saturating_add(1);
            stats.error(line_no, ErrorReason::Encoding, &String::from_utf8_lossy(&buf));
            continue;
        };
        let text = text.trim_start_matches('\u{feff}').trim();
        // Comments, directives and first-seen.
        let comment = comment_body(cfg.format, text);
        if text.is_empty() {
            stats.skipped = stats.skipped.saturating_add(1);
            continue;
        }
        if let Some(body) = comment {
            stats.skipped = stats.skipped.saturating_add(1);
            // Only a `!` starts a header or a directive: `//#if` is a comment.
            let bang = cfg.format == Format::Adblock && text.starts_with('!');
            if bang && stats.rule_lines == 0 && stats.expires_secs.is_none() {
                stats.expires_secs = parse_expires_header(body);
            }
            // Plain and Hosts lists have `!` comments too.
            if text.starts_with('!') {
                stats.includes.read(body);
            }
            match parse_directive(body, cfg.run_time) {
                Some(Directive::Date(t)) => first_seen = Some(t),
                Some(Directive::Reset) => first_seen = None,
                Some(Directive::Invalid) => {
                    first_seen = None;
                    stats.error(line_no, ErrorReason::FirstSeen, text);
                }
                None => {}
            }
            if cfg.format == Format::Suricata
                && let Some(g) = Gives::parse(body)
            {
                gives = g;
            }
            if bang {
                track_condition(body, &mut if_depth);
            }
            continue;
        }
        let line = parse_line_with(cfg.format, cfg.read, text, if_depth > 0);
        let mut items = match line {
            Line::Skipped => {
                stats.skipped = stats.skipped.saturating_add(1);
                continue;
            }
            Line::Items(items) => items,
        };
        if gives == Gives::Signature {
            items.retain(|i| matches!(i, Item::Error(_)));
        }
        stats.rule_lines = stats.rule_lines.saturating_add(1);
        if is_bare_ip(cfg.format, text) {
            stats.bare_ips = stats.bare_ips.saturating_add(1);
        }
        let mut line_error = None;
        // A notice is about the line's rule, which comes before it.
        let notice = items.iter().find_map(|i| match i {
            Item::Notice(n) => Some(*n),
            _ => None,
        });
        // Each rule of a hosts line with several names, or of a Suricata rule with several
        // addresses, gets a line of its own: with the whole line in every rule, the text kept
        // would grow with the square of the line.
        // An address with further columns is kept without them: a count changes with every download.
        let mut own_lines: Box<dyn Iterator<Item = String>> = match (items.len() > 1, cfg.format) {
            (false, Format::Plain) => Box::new(address_row(text).into_iter()),
            (false, _) => Box::new(std::iter::empty()),
            (true, Format::Suricata) => Box::new(crate::suricata::address_lines(text).into_iter().flatten()),
            (true, _) => Box::new(
                classify::hosts_line_names(text)
                    .into_iter()
                    .flat_map(|(address, names)| names.map(move |name| format!("{address} {name}"))),
            ),
        };
        for item in items {
            let own_line = own_lines.next();
            match item {
                Item::Rule(rule) => {
                    stats.entries.add(Some(rule.rule_type));
                    if let Some((name, covers)) = bare_name(cfg.format, text, &rule) {
                        stats.bare_names.add(name, covers);
                    }
                    if rule.spec.is_page_rule() {
                        stats.all_rules.add(&rule);
                    }
                    sink(Entry {
                        rule,
                        raw: own_line.unwrap_or_else(|| text.to_string()),
                        line_no,
                        first_seen,
                        notice,
                    });
                }
                Item::Warning { rule_type, reason } => {
                    let named = (reason == WarnReason::NeverMatches).then(|| crate::suricata::with_sid(text));
                    stats.warning(line_no, rule_type, reason, named.as_deref().unwrap_or(text));
                }
                Item::BrowserOnly(rule) => stats.all_rules.add(&rule),
                Item::Error(e) => line_error = line_error.or(Some(e)),
                Item::Notice(n) => stats.notice(line_no, n, text),
            }
        }
        if let Some(e) = line_error {
            stats.error(line_no, e, text);
        }
        if stats.entries.dns == 0 && stats.entries.ip == 0 && has_browser_syntax(text) {
            browser_lines = browser_lines.saturating_add(1);
        }
    }
    // Suricata rules that give no name or address still go to an intrusion detection system.
    stats.nothing_for_dns = cfg.format != Format::Suricata
        && stats.rule_lines > 0
        && stats.entries.dns == 0
        && stats.entries.ip == 0
        && browser_lines.saturating_mul(100) < stats.rule_lines;
    Ok(stats)
}

/// A line with syntax that only a list for browsers has: a cosmetic rule, an option or an exception.
/// Even a list of network rules alone has some of these (2 % in the lowest seen), while Adblock reads the lines of nearly any other
/// format as parts of addresses, without them.
fn has_browser_syntax(line: &str) -> bool {
    line.starts_with("@@")
        || ["##", "#@", "#?", "#$", "#%"].iter().any(|m| line.contains(m))
        || line
            .split('$')
            .skip(1)
            .any(|option| option.starts_with(|c: char| c == '~' || c.is_ascii_alphabetic()))
}

/// Counts an adblock list's open `!#if`s in `depth`, given the text of a comment after its `!`.
pub fn track_condition(comment: &str, depth: &mut u32) {
    let d = comment.trim_start();
    if d.starts_with("#if") {
        *depth = depth.saturating_add(1);
    } else if d.starts_with("#endif") {
        *depth = depth.saturating_sub(1);
    }
}

/// Reads an `Expires:` header from a comment's text after its `!` (`! Expires: 4 days (update
/// frequency)`): a count of days by default, or of hours with a unit starting `h`, as uBlock
/// Origin reads it. Clamped to [`MAX_EXPIRES_SECS`]; `None` when the comment isn't one or the
/// value can't be read.
pub fn parse_expires_header(comment: &str) -> Option<u64> {
    const NAME: &str = "expires:";
    let c = comment.trim_start();
    let head = c.get(..NAME.len())?;
    if !head.eq_ignore_ascii_case(NAME) {
        return None;
    }
    let v = c.get(NAME.len()..)?.trim_start();
    let digits_end = v.find(|ch: char| !ch.is_ascii_digit()).unwrap_or(v.len());
    let n: u64 = v.get(..digits_end)?.parse().ok()?;
    let unit = v.get(digits_end..)?.trim_start();
    let per = match unit.bytes().next().map(|b| b.to_ascii_lowercase()) {
        Some(b'h') => 3_600u64,
        None | Some(b'd' | b'(') => 86_400,
        _ => return None,
    };
    Some(n.saturating_mul(per).min(MAX_EXPIRES_SECS))
}

/// The text after a line's comment marker when the line is a comment in this format
/// (`picket-provider-run` keeps the other lines).
pub fn comment_body(format: Format, text: &str) -> Option<&str> {
    match format {
        Format::Adblock => text.strip_prefix('!').or_else(|| slash_comment(text)),
        Format::Suricata => text.strip_prefix('#'),
        Format::Hosts | Format::Plain => text
            .strip_prefix('!')
            .or_else(|| text.strip_prefix('#'))
            .or_else(|| text.strip_prefix(';'))
            .or_else(|| slash_comment(text)),
        Format::MispWarninglist => None,
    }
}

/// True when line `text` of a list is a comment, which the parser reads no rule from.
pub fn is_comment(format: Format, text: &str) -> bool {
    let text = text.trim_start_matches('\u{feff}').trim();
    let in_adblock = || classify::is_adguard_comment(text) || crate::detect::is_hash_heading(text);
    comment_body(format, text).is_some() || (format == Format::Adblock && in_adblock())
}

/// An entry's line without the note at its end that the parser takes off.
pub fn without_note(format: Format, line: &str) -> &str {
    match format {
        Format::Adblock => classify::without_note(line),
        Format::Hosts => classify::strip_end_comment(line),
        Format::Plain => crate::detect::sole_token(line).unwrap_or(line),
        Format::Suricata | Format::MispWarninglist => line,
    }
}

/// The text of a `//` comment line of an `adblock`, `plain` or `hosts` list, a commented-out URL or
/// name included. Network rules and regexes start so too (`//t100.ru^$third-party`,
/// `//b.*/iframe/*`, `//cdn.example.com/ads.js`): they are rules of an Adblock list, and parse errors
/// in the others, since a list of them is in another format.
pub(crate) fn slash_comment(text: &str) -> Option<&str> {
    let body = text.strip_prefix("//")?;
    // A rule follows its slashes at once; what comes after its first word proves nothing, since
    // rules may have a comment or an option with a space.
    let word = body.split_whitespace().next().unwrap_or("");
    let is_rule = body.starts_with(word)
        && !word.split_once("://").is_some_and(|(scheme, _)| {
            scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        })
        && word.contains(|c: char| c.is_alphanumeric())
        && (word.contains(['^', '|', '\\'])
            || ["$~", "$1p", "$3p", ".*", "*.", "/*", "*/"]
                .iter()
                .any(|m| word.contains(m))
            || word
                .split_once('$')
                .is_some_and(|(_, options)| options.starts_with(|c: char| c.is_ascii_alphabetic()))
            // A star inside a label (`//ad*server.example.com`), unlike one of `//**note**`.
            || word.split_once('*').is_some_and(|(before, after)| {
                before.ends_with(char::is_alphanumeric) && after.starts_with(char::is_alphanumeric)
            })
            || word.ends_with('/')
            || word.split_once('/').is_some_and(|(host, _)| host.contains('.')));
    (!is_rule).then_some(body)
}

/// True for a line that is only an address or a CIDR block, where [`BareIps`] applies.
fn is_bare_ip(format: Format, text: &str) -> bool {
    match format {
        Format::Adblock => classify::bare_ip(classify::strip_plain_note(text)).is_some(),
        Format::Plain => {
            address_row(text).is_some()
                || crate::detect::sole_token(text).is_some_and(|t| plain_ip(t).is_some())
        }
        _ => false,
    }
}

/// The name or [`Glob`] of a line that gives no coverage itself, where [`DomainsAs`] applies, and
/// whether `subdomains` makes it cover what is below it.
fn bare_name(format: Format, text: &str, rule: &Rule) -> Option<(String, bool)> {
    match (format, rule.kind) {
        (Format::Plain | Format::Adblock, Kind::Regex) => {
            let glob = Glob::parse(rule.spec.glob.as_deref()?, false)?;
            Some((glob.text(), glob.covers_subdomains()))
        }
        // `*.name` gains the name, unless that is a public suffix: then the setting does nothing.
        (Format::Plain | Format::Adblock, Kind::Name)
            if text.starts_with("*.") && rule.spec.pattern.as_ref().is_none_or(|p| !p.ends_with('^')) =>
        {
            let name = crate::name::reverse_dotted(&rule.key);
            crate::name::covers_subdomains(&name).then(|| (format!("*.{name}"), true))
        }
        (Format::Plain | Format::Hosts | Format::Adblock, Kind::Name)
            // An Adblock list's hosts lines stay exact, and its network rules keep their pattern.
            if rule.spec.pattern.is_none()
                && !(format == Format::Adblock && classify::hosts_line_names(text).is_some())
                // `.name` and a domain's regex say what is below the name.
                && !text.starts_with(['*', '.', '^', '(']) =>
        {
            let name = crate::name::reverse_dotted(&rule.key);
            let covers = crate::name::covers_subdomains(&name);
            Some((name, covers))
        }
        _ => None,
    }
}

/// Classifies one non-comment line of a line format. Core also uses it to re-classify a stored
/// `raw` line (feeds.md §8 "classified from raw").
pub fn parse_line(format: Format, domains_as: DomainsAs, text: &str, in_conditional: bool) -> Line {
    let read = ReadOptions {
        domains_as,
        ..ReadOptions::default()
    };
    parse_line_with(format, read, text, in_conditional)
}

pub fn parse_line_with(format: Format, read: ReadOptions, text: &str, in_conditional: bool) -> Line {
    match format {
        Format::Adblock => classify::classify_adblock_with(text, in_conditional, read),
        Format::Hosts => hosts_line(text, read),
        Format::Plain => plain_line(text, read),
        Format::Suricata => crate::suricata::suricata_line(text, read.strict_hostnames),
        Format::MispWarninglist => Line::Items(vec![Item::Error(ErrorReason::Syntax)]),
    }
}

/// A `hosts` line: `address name…`, or a single host name, read as AdGuard reads host rules.
fn hosts_line(text: &str, read: ReadOptions) -> Line {
    if comment_body(Format::Hosts, text).is_some() {
        return Line::Skipped;
    }
    // A name with a slash is a site in a list of hosts; in an Adblock list it is part of a URL.
    let mut tokens = classify::host_rule_tokens(text);
    let text = match (tokens.next().and_then(crate::name::root_path_host), tokens.next()) {
        (Some(host), None) => host,
        _ => text,
    };
    match classify::host_rule_items(text, read, read.domains_as) {
        Some(items) => Line::Items(items),
        None => Line::Items(vec![Item::Error(ErrorReason::Syntax)]),
    }
}

/// The address or block of an IP list's row that has further columns: an address and a number, such
/// as how often it was seen (`192.0.2.1 10`), or the first and last address of a block and its prefix
/// length (`192.0.2.0 192.0.2.255 24`), and whatever follows.
pub(crate) fn address_row(text: &str) -> Option<String> {
    let mut columns = text.split_whitespace();
    let first = columns.next().filter(|t| plain_ip(t).is_some())?;
    let second = columns.next()?;
    if second.bytes().all(|b| b.is_ascii_digit()) {
        return Some(first.to_string());
    }
    let row = format!("{first}/{}", columns.next()?);
    let (block, last) = (IpRange::parse(&row)?, IpRange::parse(second)?);
    let ends = (plain_ip(first)?.first_ip(), last.last_ip());
    (ends == (block.first_ip(), block.last_ip())).then_some(row)
}

/// A `plain` line: one name, address or CIDR, a hostname glob or a domain's regex, maybe followed
/// by a comment, or an [`address_row`].
fn plain_line(text: &str, read: ReadOptions) -> Line {
    let row = address_row(text);
    let text = row.as_deref().unwrap_or(text);
    let mut tokens = text.split_whitespace();
    let Some(token) = tokens.next() else {
        return Line::Skipped;
    };
    if let Some(next) = tokens.next()
        && !next.starts_with(['#', ';', '!'])
    {
        return Line::Items(vec![Item::Error(ErrorReason::Syntax)]);
    }
    let token = crate::name::without_root_path(token);
    if let Some(rule) = bare::rule(token, read) {
        return Line::Items(vec![Item::Rule(rule)]);
    }
    let item = match plain_token(token, DomainsAs::Exact, read) {
        Item::Rule(r) if r.kind == Kind::IpRange => classify::bare_ip_item(r, read.bare_ips),
        Item::Rule(r) if r.flags == Flags::B_EXACT || token.starts_with("*.") => {
            classify::bare_name_item(r, read.domains_as)
        }
        item => item,
    };
    Line::Items(vec![item])
}

/// The addresses of a `plain` value that is an address or a CIDR block.
fn plain_ip(token: &str) -> Option<IpRange> {
    if let Some(range) = classify::bracketed_ip(token) {
        return Some(range);
    }
    let may_be = token.contains(':') || token.bytes().next().is_some_and(|b| b.is_ascii_digit());
    may_be.then(|| IpRange::parse(token)).flatten()
}

/// One `plain` value, or a Suricata rule's name: an address or CIDR → an `ip` indicator; `*.name`
/// or `.name` → subdomains only (as `*.d^` and `.d^`); a name → exact or name and subdomains per
/// `domains_as`. An address that can't be read is an error, not a name.
pub(crate) fn plain_token(token: &str, domains_as: DomainsAs, read: ReadOptions) -> Item {
    if let Some(range) = plain_ip(token) {
        return Item::Rule(ip_indicator(range));
    }
    if token.contains(':')
        || (token.contains('/') && token.bytes().next().is_some_and(|b| b.is_ascii_digit()))
    {
        return Item::Error(ErrorReason::BadAddress);
    }
    let (subs_only, name) = match token.strip_prefix("*.").or_else(|| token.strip_prefix('.')) {
        Some(n) => (true, n),
        None => (false, token),
    };
    if crate::name::malformed_address(name) {
        return Item::Error(ErrorReason::BadAddress);
    }
    match classify::block_name(name, read) {
        Ok(name) => {
            let flags = if subs_only {
                Flags::B_SUBS
            } else {
                match domains_as {
                    DomainsAs::Exact => Flags::B_EXACT,
                    DomainsAs::Subdomains => Flags::B_EXACT | Flags::B_SUBS,
                }
            };
            Item::Rule(classify::name_rule(&name, flags, RuleSpec::default()))
        }
        Err(e) => classify::refused_name(name, &e, read),
    }
}

/// An IP or CIDR indicator rule.
pub(crate) fn ip_indicator(range: IpRange) -> Rule {
    Rule {
        rule_type: RuleType::Ip,
        kind: Kind::IpRange,
        key: range.to_text(),
        flags: Flags::B_EXACT,
        spec: RuleSpec::default(),
    }
}

/// Result of reading one bounded line via [`read_bounded_line`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadLine {
    Eof,
    Line,
    TooLong,
}

/// Reads one line (without its `\n`/`\r\n`) into `buf`, never holding more than `max` bytes: a
/// longer line is consumed to its end and reported as too long.
pub fn read_bounded_line<R: BufRead>(reader: &mut R, buf: &mut Vec<u8>, max: usize) -> io::Result<ReadLine> {
    buf.clear();
    let mut too_long = false;
    let mut any = false;
    loop {
        let available = match reader.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if available.is_empty() {
            if !any {
                return Ok(ReadLine::Eof);
            }
            break;
        }
        any = true;
        let (chunk, done, used) = match available.iter().position(|&b| b == b'\n') {
            Some(i) => (available.get(..i).unwrap_or(&[]), true, i.saturating_add(1)),
            None => (available, false, available.len()),
        };
        if !too_long {
            if buf.len().saturating_add(chunk.len()) > max {
                too_long = true;
                buf.clear();
            } else {
                buf.extend_from_slice(chunk);
            }
        }
        reader.consume(used);
        if done {
            break;
        }
    }
    if too_long {
        return Ok(ReadLine::TooLong);
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    Ok(ReadLine::Line)
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::civil;
    use jiff::tz::Offset;

    /// The instant at a UTC date and time.
    fn utc(y: i16, mo: i8, d: i8, h: i8, mi: i8) -> Timestamp {
        Offset::UTC
            .to_timestamp(civil::datetime(y, mo, d, h, mi, 0, 0))
            .unwrap()
    }

    fn run(format: Format, domains_as: DomainsAs, text: &str) -> (Vec<Entry>, ParseStats) {
        let cfg = ParseConfig::new(format, domains_as, utc(2026, 11, 21, 0, 0));
        let mut out = Vec::new();
        let stats = parse_lines(text.as_bytes(), &cfg, |e| out.push(e)).unwrap();
        (out, stats)
    }

    #[test]
    fn plain_mix() {
        let text = "# comment\n; another\n! third\nexample.com\n*.wild.example\n1.2.3.4\n10.0.0.0/8\n2001:db8::/32\n::ffff:9.9.9.9\nexample.org # note\nbad..name\n300.1.1.1/8\n\n";
        let (e, s) = run(Format::Plain, DomainsAs::Exact, text);
        let keys: Vec<(&str, Flags, Kind)> = e
            .iter()
            .map(|e| (e.rule.key.as_str(), e.rule.flags, e.rule.kind))
            .collect();
        assert_eq!(
            keys,
            vec![
                ("com.example", Flags::B_EXACT, Kind::Name),
                ("example.wild", Flags::B_SUBS, Kind::Name),
                ("1.2.3.4", Flags::B_EXACT, Kind::IpRange),
                ("10.0.0.0/8", Flags::B_EXACT, Kind::IpRange),
                ("2001:db8::/32", Flags::B_EXACT, Kind::IpRange),
                ("9.9.9.9", Flags::B_EXACT, Kind::IpRange),
                ("org.example", Flags::B_EXACT, Kind::Name),
            ]
        );
        assert_eq!(s.errors, 2);
        assert_eq!(s.skipped, 4);
        assert_eq!(s.rule_lines, 9);
        assert_eq!(s.entries.dns, 3);
        assert_eq!(s.entries.ip, 4);
        let (e, _) = run(Format::Plain, DomainsAs::Subdomains, "example.com\n");
        assert_eq!(e[0].rule.flags, Flags::B_EXACT | Flags::B_SUBS);
    }

    #[test]
    fn a_plain_address_may_have_further_columns() {
        for (line, want) in [
            ("192.0.2.1\t10", Some("192.0.2.1")),
            ("2001:db8::1 3 # seen", Some("2001:db8::1")),
            ("198.51.100.0/24 5 2026-12-26", Some("198.51.100.0/24")),
            ("192.0.2.0\t192.0.2.255\t24\t812\tEXAMPLE", Some("192.0.2.0/24")),
            // Not a block's ends and its length: nothing says what the columns are.
            ("192.0.2.0 192.0.2.127 24", None),
            ("192.0.2.9 192.0.2.255 24", None),
            ("192.0.2.1 192.0.2.9", None),
            ("192.0.2.1 host.example", None),
            ("ads.example 10", None),
            ("10 192.0.2.1", None),
        ] {
            let mut got = Vec::new();
            let cfg = ParseConfig::new(Format::Plain, DomainsAs::default(), Timestamp::UNIX_EPOCH);
            let stats =
                parse_lines(line.as_bytes(), &cfg, |e| got.push((e.rule.key.clone(), e.raw))).unwrap();
            // Kept without the columns, which change with every download.
            let want: Vec<_> = want.map(|w| (w.to_string(), w.to_string())).into_iter().collect();
            assert_eq!(got, want, "{line}");
            assert_eq!(stats.errors, u64::from(want.is_empty()), "{line}");
        }
    }

    #[test]
    fn a_plain_value_that_is_nearly_an_address_is_an_error() {
        for text in [
            "203.0.113.0-203.0.113.255",
            "203.0.113.1-9 # a range",
            "001.002.003.004",
            "203.0.113.256",
            "198.51.100",
            "198.51.100.",
            "*.198.51.100",
        ] {
            let line = parse_line(Format::Plain, DomainsAs::Subdomains, text, false);
            let want = Line::Items(vec![Item::Error(ErrorReason::BadAddress)]);
            assert_eq!(line, want, "{text}");
        }
        // Numbers elsewhere in a name say nothing.
        let (e, s) = run(
            Format::Plain,
            DomainsAs::Exact,
            "1.2.3.4.example\n360.cn\nhost-1\n203.0.113.xn--p1ai\n",
        );
        assert_eq!((e.len(), s.errors), (4, 0));
    }

    /// What a list has in other files is missing from it: the run names them, a bounded number of them.
    #[test]
    fn included_files_are_named() {
        let text = "! Title: parts\n!#include filters-1.txt\n!#if env_mobile\n!#include  sub/mobile.txt  \n!#endif\n\
                    ||ads.example^\n!#include filters-1.txt\n!#include\n!#included x.txt\n! #include note.txt\n";
        for format in [Format::Adblock, Format::Plain] {
            let (_, s) = run(format, DomainsAs::Exact, text);
            assert_eq!(s.includes.files, 2, "{format:?}");
            assert_eq!(
                s.includes.names,
                ["filters-1.txt", "sub/mobile.txt"],
                "{format:?}"
            );
        }
        let long = "x".repeat(5000);
        let many: String = (0..500).map(|n| format!("!#include {n}-{long}\n")).collect();
        let (_, s) = run(Format::Adblock, DomainsAs::Exact, &many);
        assert_eq!(
            (s.includes.files, s.includes.names.len()),
            (500, MAX_INCLUDE_NAMES)
        );
        assert!(s.includes.names.iter().all(|n| n.len() <= 200));
        let (_, s) = run(
            Format::Hosts,
            DomainsAs::Exact,
            "#!#include a.txt\n0.0.0.0 ads.example\n",
        );
        assert_eq!(s.includes, Includes::default());
    }

    /// A list that does nothing in DNS says so, unless browsers are what it is for.
    #[test]
    fn a_list_without_a_dns_rule_is_told_from_one_for_browsers() {
        for (format, text, want) in [
            (Format::Adblock, "zone=/ads.example/\nzone=/ads.test/\n", true),
            (
                Format::Adblock,
                "http://ads.example/a.js\nhttp://ads.test/b\n",
                true,
            ),
            (Format::Hosts, "127.0.0.1 localhost\n", true),
            (Format::Adblock, "zone=/ads.example/\n||ads.test^\n", false),
            (Format::Adblock, "zone=/ads.example/\n192.0.2.1\n", false),
            (Format::Adblock, "##.ad\nexample.org###banner\n", false),
            (Format::Adblock, "/ad.js$script\n/ads/*\n&ad_box=\n", false),
            (Format::Adblock, "*$removeparam=utm_source\n", false),
            (Format::Adblock, "@@/ads/ok.js\n", false),
            // Scripts for browsers that uBlock Origin can't run.
            (Format::Adblock, "example.org#%#window.ads = 1;\n", false),
            (Format::Adblock, "! nothing yet\n", false),
        ] {
            let (_, s) = read(format, downloaded(), text);
            assert_eq!(s.nothing_for_dns, want, "{text}");
        }
        let unconverted = "alert tcp any any -> any any (msg:\"x\"; content:\"abc\"; sid:1; rev:1;)\n";
        assert!(
            !run(Format::Suricata, DomainsAs::Exact, unconverted)
                .1
                .nothing_for_dns
        );
    }

    fn read(format: Format, read: ReadOptions, text: &str) -> (Vec<Entry>, ParseStats) {
        let cfg = ParseConfig {
            read,
            ..ParseConfig::new(format, DomainsAs::Exact, utc(2026, 11, 21, 0, 0))
        };
        let mut out = Vec::new();
        let stats = parse_lines(text.as_bytes(), &cfg, |e| out.push(e)).unwrap();
        (out, stats)
    }

    /// The parser version covers what the bundled Public Suffix List decides: refreshing it needs a
    /// new version here too.
    #[test]
    fn the_parser_version_goes_with_its_suffix_list() {
        let list = crate::psl::BUNDLED_TEXT
            .lines()
            .find_map(|l| l.strip_prefix("// VERSION: "));
        assert_eq!((PARSER_VERSION, list), (22, Some("2026-11-19_08-30-20_UTC")));
    }

    fn downloaded() -> ReadOptions {
        ReadOptions {
            downloaded: true,
            ..ReadOptions::default()
        }
    }

    /// Each rule as its kind, its name or pattern, and what a mapping answers.
    fn hosts_rules(format: Format, options: ReadOptions, line: &str) -> Vec<String> {
        let (entries, stats) = read(format, options, line);
        assert_eq!(stats.errors, 0, "{line}");
        entries
            .iter()
            .map(|e| {
                let name = e
                    .rule
                    .name()
                    .map_or_else(|| e.rule.key.clone(), |n| n.to_string());
                match e.rule.spec.hosts_ip {
                    Some(ip) => format!("{name} -> {ip}"),
                    None => name,
                }
            })
            .collect()
    }

    #[test]
    fn downloaded_rows_with_any_sinkhole_address_block() {
        for format in [Format::Hosts, Format::Adblock] {
            for (line, manual) in [
                ("0 ads.example.com", "ads.example.com"),
                ("0.0.0.0 ads.example.com", "ads.example.com"),
                ("127.0.0.1\tads.example.com # note", "ads.example.com"),
                (":: ads.example.com", "ads.example.com"),
                // A person who writes these gives the name that address.
                ("0.0.0.1 ads.example.com", "ads.example.com -> 0.0.0.1"),
                ("127.0.0.2 ads.example.com", "ads.example.com -> 127.0.0.2"),
                ("::1 ads.example.com", "ads.example.com -> ::1"),
            ] {
                assert_eq!(
                    hosts_rules(format, downloaded(), line),
                    ["ads.example.com"],
                    "{line}"
                );
                assert_eq!(
                    hosts_rules(format, ReadOptions::default(), line),
                    [manual],
                    "{line}"
                );
            }
            // Other addresses are mappings wherever the list is from.
            for ip in ["192.0.2.1", "0.0.0.2", "10.0.0.1", "2001:db8::1", "::2"] {
                for options in [downloaded(), ReadOptions::default()] {
                    let got = hosts_rules(format, options, &format!("{ip} nas.example.com"));
                    assert_eq!(got, [format!("nas.example.com -> {ip}")]);
                }
            }
            assert_eq!(
                hosts_rules(format, downloaded(), "::1 v4and6.com b.example.com"),
                ["v4and6.com", "b.example.com"]
            );
        }
    }

    #[test]
    fn downloaded_rows_about_their_own_computer_are_skipped() {
        for format in [Format::Hosts, Format::Adblock] {
            for line in [
                "127.0.0.1 local",
                "127.0.0.1 localhost",
                "127.0.0.1 LocalHost.LocalDomain.",
                "::1 ip6-localhost ip6-loopback",
                "fe80::1%lo0 localhost",
                "ff00::0 ip6-localnet",
                "ff00::0 ip6-mcastprefix",
                "ff02::1 ip6-allnodes",
                "ff02::2 ip6-allrouters",
                "ff02::3 ip6-allhosts",
                "0.0.0.0 0.0.0.0",
            ] {
                let (entries, stats) = read(format, downloaded(), line);
                assert!(entries.is_empty(), "{line}: {entries:?}");
                assert_eq!((stats.errors, stats.warnings.dns > 0), (0, true), "{line}");
                assert_eq!(stats.warning_reasons.keys().collect::<Vec<_>>(), ["LocalName"]);
                let manual = read(format, ReadOptions::default(), line).0;
                assert!(!manual.is_empty(), "a person who writes {line} means it");
            }
            // Each name counts by itself, and keeps the line that gives it alone.
            let (entries, stats) = read(
                format,
                downloaded(),
                "127.0.0.1 localhost ads.example.com local tracker.example.com",
            );
            let raws: Vec<&str> = entries.iter().map(|e| e.raw.as_str()).collect();
            assert_eq!(
                raws,
                ["127.0.0.1 ads.example.com", "127.0.0.1 tracker.example.com"]
            );
            assert_eq!(stats.warning_reasons["LocalName"], 2);
            // No other name is one of them.
            for name in [
                "localhost8000.fun",
                "local.example.com",
                "my-localhost.com",
                "localhost.example.com",
                "broadcasthost",
            ] {
                assert_eq!(
                    hosts_rules(format, downloaded(), &format!("127.0.0.1 {name}")),
                    [name]
                );
            }
            let self_only = read(format, downloaded(), "0.0.0.0 0.0.0.1");
            assert_eq!(self_only.0.len(), 1, "an address to block");
        }
    }

    #[test]
    fn a_slash_after_a_host_names_the_host() {
        for (format, line) in [
            (Format::Hosts, "0.0.0.0 millida.net/"),
            (Format::Hosts, "millida.net/ # note"),
            (Format::Plain, "millida.net/"),
            (Format::Plain, "millida.net/ # note"),
            (Format::Adblock, "0.0.0.0 millida.net/"),
            (Format::Adblock, "||millida.net/"),
            (Format::Adblock, "||MILLIDA.net/$important"),
        ] {
            let (entries, stats) = read(format, ReadOptions::default(), line);
            assert_eq!((entries.len(), stats.errors), (1, 0), "{line}");
            let rule = &entries[0].rule;
            assert_eq!(
                (rule.rule_type, rule.kind, rule.key.as_str()),
                (RuleType::Dns, Kind::Name, "net.millida"),
                "{line}"
            );
            assert!(rule.flags.intersects(Flags::ALL_BLOCK), "{line}");
            assert_eq!(
                rule.flags
                    .intersects(Flags(Flags::B_SUBS.0 | Flags::IMP_B_SUBS.0)),
                line.starts_with("||"),
                "{line}"
            );
        }
        // What has more than the host, or is no block, stays what it was.
        for line in [
            "||host.example.com/ads",
            "||host.example.com/ads/",
            "||host.example.com//",
            "||host.example.com/$third-party",
            "||host.example.com/$dnsrewrite=192.0.2.1",
            "||192.0.2.1/",
            "@@||host.example.com/$third-party",
            "@@||host.example.com/ads",
            "|https://host.example.com/ads/",
            "https://host.example.com/a/",
            "host.example.com/",
            "-client-tracking.example.com/",
        ] {
            let (entries, _) = read(Format::Adblock, ReadOptions::default(), line);
            assert_eq!(entries.len(), 1, "{line}");
            assert_eq!(entries[0].rule.kind, Kind::Network, "{line}");
        }
        let regex = read(Format::Adblock, ReadOptions::default(), "/ads[0-9]+/").0;
        assert_eq!(regex[0].rule.kind, Kind::Regex);
        for line in [".millida.net/", "*.millida.net/", "*.millida.net/ # note"] {
            let (entries, stats) = read(Format::Plain, ReadOptions::default(), line);
            let rules: Vec<_> = entries.iter().map(|e| (&*e.rule.key, e.rule.flags)).collect();
            assert_eq!(
                (rules, stats.errors),
                (vec![("net.millida", Flags::B_SUBS)], 0),
                "{line}"
            );
        }
        for line in [
            "192.0.2.1/",
            "10.0/",
            "millida.net//",
            "millida.net/ads",
            "*.192.0.2.1/",
            "*.millida.net//",
            "*.*.millida.net/",
            "*/",
        ] {
            assert_eq!(
                read(Format::Plain, ReadOptions::default(), line).1.errors,
                1,
                "{line}"
            );
        }
    }

    #[test]
    fn a_slash_block_is_cancelled_by_its_own_text() {
        let rules = |text: &str| -> Vec<Rule> {
            read(Format::Adblock, ReadOptions::default(), text)
                .0
                .into_iter()
                .map(|e| e.rule)
                .collect()
        };
        let cancelled = rules("||a.example.com/\n||a.example.com/$badfilter");
        assert!(crate::badfilter::cancels(&cancelled[1], &cancelled[0]));
        let other = rules("||a.example.com^\n||a.example.com/$badfilter");
        assert!(!crate::badfilter::cancels(&other[1], &other[0]));
    }

    #[test]
    fn invalid_punycode_names_only_what_is_written() {
        const NAME: &str = "xn--2022kirazhesapavantajlari-1p5o.ml";
        let literal = ReadOptions {
            literal_punycode: true,
            ..ReadOptions::default()
        };
        let strict = ReadOptions {
            strict_hostnames: true,
            ..literal
        };
        for (format, line) in [
            (Format::Adblock, format!("||{NAME}^")),
            (Format::Adblock, format!("||{}^$important", NAME.to_uppercase())),
            (Format::Adblock, format!("||{NAME}/")),
            (Format::Adblock, format!("||{NAME}^ !-- note")),
            (Format::Adblock, format!("|https://{NAME}^")),
            (Format::Adblock, NAME.into()),
            (Format::Adblock, format!("0.0.0.0 {NAME}")),
            (Format::Hosts, format!("0.0.0.0 {NAME}")),
            (Format::Hosts, NAME.into()),
            (Format::Plain, NAME.into()),
            (Format::Plain, format!("*.{NAME}")),
            (Format::Adblock, format!("*.{NAME}")),
        ] {
            let (entries, stats) = read(format, ReadOptions::default(), &line);
            assert!(entries.is_empty(), "{line}");
            assert_eq!(
                (stats.errors, stats.warning_reasons["InvalidPunycode"]),
                (0, 1),
                "{line}"
            );
            let (entries, stats) = read(format, literal, &line);
            assert_eq!(stats.warnings.total() + stats.errors, 0, "{line}");
            let rule = &entries[0].rule;
            assert_eq!(rule.name().unwrap().as_str(), NAME, "{line}");
            let stored = Rule::from_stored(
                rule.rule_type.as_str(),
                rule.kind.as_str(),
                &rule.key,
                rule.flags.0,
                &rule.value_json(),
            );
            assert_eq!(stored.as_ref(), Ok(rule), "{line}");
            assert_eq!(read(format, strict, &line).1.errors, 1, "{line}");
        }
        // An exception names it whatever the option says, and nothing else.
        for line in [
            format!("@@||{NAME}^"),
            format!("@@||{}^$important", NAME.to_uppercase()),
            format!("@@|{NAME}^"),
            format!("@@||{NAME}^$badfilter"),
            format!("@@||{NAME}^ !-- note"),
            format!("@@||{NAME}/"),
        ] {
            for options in [ReadOptions::default(), literal] {
                let (entries, stats) = read(Format::Adblock, options, &line);
                assert_eq!(stats.warnings.total() + stats.errors, 0, "{line}");
                let mut dns = entries.iter().filter(|e| e.rule.rule_type == RuleType::Dns);
                let rule = &dns.next().unwrap().rule;
                assert!(rule.is_exception() && dns.next().is_none(), "{line}");
                assert_eq!(rule.name().unwrap().as_str(), NAME, "{line}");
            }
            assert_eq!(read(Format::Adblock, strict, &line).1.errors, 1, "{line}");
        }
        for line in [format!("@@||{NAME}^|"), format!("@@||{NAME}|")] {
            let (entries, stats) = read(Format::Adblock, ReadOptions::default(), &line);
            assert_eq!((entries.len(), stats.errors), (1, 0), "{line}");
            let rules = vec![entries[0].rule.clone()];
            let m = crate::BundleMatcher::new(crate::BundlePurpose::Allow, rules);
            let allows = |name: &str| {
                let r = m.match_dotted(name, &crate::QueryCtx::default());
                r.outcome == crate::Outcome::Allow
            };
            assert!(allows(NAME) && allows(&format!("www.{NAME}")), "{line}");
            for other in [format!("a{NAME}"), format!("{NAME}x"), format!("{NAME}.com")] {
                assert!(!allows(&other), "{line} {other}");
            }
        }
        // Names DNS can't carry, Unicode ones, and rules that are neither.
        let long = format!("xn--{}.com", "a".repeat(60));
        for line in [
            "||a\u{200d}b.com^".to_owned(),
            "||xn--.com^$dnsrewrite=192.0.2.1".to_owned(),
            format!("||{long}^"),
            format!("@@||{long}^"),
            // Text that a longer label may hold or start with, up to every IDN there is.
            "@@xn--".to_owned(),
            "@@||xn--".to_owned(),
            "@@|xn--".to_owned(),
            format!("@@{NAME}^"),
            format!("@@{NAME}"),
            format!("@@||{NAME}"),
            format!("@@|https://{NAME}"),
            "@@||a\u{200d}b.com^".to_owned(),
            format!("@@||{NAME}^$dnsrewrite=192.0.2.1"),
            format!("@@||{NAME}^$third-party"),
            format!("||{NAME}^$dnsrewrite=192.0.2.1"),
            format!("||ok.example.com^$dnsrewrite=NOERROR;CNAME;{NAME}"),
            format!("||ok.example.com^$denyallow={NAME}"),
            format!("192.0.2.1 {NAME}"),
            format!("{NAME}##.ad"),
            format!("||{NAME}^$redirect=noopjs"),
            format!("||{NAME}^$csp=script-src 'none'"),
            format!("||{NAME}^$third-party"),
        ] {
            for options in [ReadOptions::default(), literal] {
                let (entries, stats) = read(Format::Adblock, options, &line);
                assert_eq!((entries.len(), stats.errors), (0, 1), "{line}");
            }
        }
        // A valid one is read as before with either setting.
        for options in [ReadOptions::default(), literal, strict] {
            let e = read(Format::Adblock, options, "||xn--bcher-kva.example^").0;
            assert_eq!(e[0].rule.key, "example.xn--bcher-kva");
        }
    }

    const CLOUDFLARE: &str = "||heroagigo.com^$all\n||cloudflare.com^$important,all\n||cloudflare.net^$all,important\n||cloudflare.org^$important,all\n||cloudflare.net^$xhr,important\n";

    fn as_dns() -> ReadOptions {
        ReadOptions {
            all_as_dns: true,
            important_all_as_dns: true,
            ..ReadOptions::default()
        }
    }

    #[test]
    fn all_rules_of_a_name_block_in_dns_only_on_request() {
        let (off, stats) = read(Format::Adblock, ReadOptions::default(), CLOUDFLARE);
        assert!(off.iter().all(|e| e.rule.rule_type == RuleType::Browser));
        assert_eq!(off.len(), 5);
        let want = AllRules {
            names: 1,
            important: 3,
            samples: vec!["heroagigo.com".into()],
            important_samples: ["cloudflare.com", "cloudflare.net", "cloudflare.org"]
                .map(String::from)
                .into(),
            ..AllRules::default()
        };
        assert_eq!(stats.all_rules, want);

        // Each option is for its own kind.
        for (important, keys) in [
            (false, &["com.heroagigo"][..]),
            (true, &["com.cloudflare", "net.cloudflare", "org.cloudflare"]),
        ] {
            let options = ReadOptions {
                all_as_dns: !important,
                important_all_as_dns: important,
                ..ReadOptions::default()
            };
            let (entries, stats) = read(Format::Adblock, options, CLOUDFLARE);
            assert_eq!(stats.all_rules, want);
            let dns: Vec<&str> = entries
                .iter()
                .filter(|e| e.rule.rule_type == RuleType::Dns)
                .map(|e| e.rule.key.as_str())
                .collect();
            assert_eq!(dns, keys);
        }

        let (on, stats) = read(Format::Adblock, as_dns(), CLOUDFLARE);
        assert_eq!(stats.all_rules, want);
        let (browser, dns): (Vec<_>, Vec<_>) = on.iter().partition(|e| e.rule.rule_type == RuleType::Browser);
        assert_eq!(
            browser.iter().map(|e| &e.rule).collect::<Vec<_>>(),
            off.iter().map(|e| &e.rule).collect::<Vec<_>>(),
            "the browser rules stay"
        );
        let both = Flags::B_EXACT | Flags::B_SUBS;
        let got: Vec<_> = dns
            .iter()
            .map(|e| (e.rule.key.as_str(), e.rule.flags, e.raw.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("com.heroagigo", both, "||heroagigo.com^$all"),
                (
                    "com.cloudflare",
                    both.with_important(),
                    "||cloudflare.com^$important,all"
                ),
                (
                    "net.cloudflare",
                    both.with_important(),
                    "||cloudflare.net^$all,important"
                ),
                (
                    "org.cloudflare",
                    both.with_important(),
                    "||cloudflare.org^$important,all"
                ),
            ]
        );
        for line in [
            "||host.example.com/ads$all",
            "||host.example.com^path$all",
            "||host.example.com/*$all",
            "||host.example.com^$all,important=false",
            "||host.example.com^$all=x",
            "||host.example.com$all",
            "||host*.example.com^$all",
            "||host.example.com:8080^$all",
            "|host.example.com^$all",
            "|https://host.example.com^$all",
            "host.example.com^$all",
            "||192.0.2.1^$all",
            "@@||host.example.com^$all,third-party",
            "@@||host.example.com/ads$all",
            "||host.example.com^$all,domain=~example.org",
            "||host.example.com^$all,third-party",
            "||host.example.com^$all,to=~cloudflare.net",
            "||host.example.com^$all,match-case",
            "||host.example.com^$all,~image",
            "||host.example.com^$all,dnstype=A",
            "||host.example.com^$~all",
            "||host.example.com^$document,third-party",
            "@@||host.example.com^$document",
            "||host.example.com^$third-party",
        ] {
            let (entries, stats) = read(Format::Adblock, as_dns(), line);
            assert!(
                entries.iter().all(|e| e.rule.rule_type == RuleType::Browser),
                "{line}"
            );
            assert_eq!(stats.all_rules, AllRules::default(), "{line}");
        }
        let (entries, _) = read(
            Format::Adblock,
            as_dns(),
            "!#if env_mobile\n||a.example.com^$all\n!#endif",
        );
        assert!(entries.is_empty(), "a rule for some browsers");
        let slash = read(Format::Adblock, as_dns(), "||a.example.com/$all").0;
        assert_eq!(slash.len(), 2);
    }

    #[test]
    fn a_converted_rule_is_cancelled_only_as_it_was_written() {
        let dns = |text: &str| -> Vec<Rule> {
            read(Format::Adblock, as_dns(), text)
                .0
                .into_iter()
                .map(|e| e.rule)
                .filter(|r| r.rule_type == RuleType::Dns)
                .collect()
        };
        for (block, badfilter, cancels) in [
            ("$all", "$all,badfilter", true),
            ("$important,all", "$badfilter,all,important", true),
            ("$important,all", "$all,badfilter", false),
            ("$all", "$badfilter", false),
            ("", "$all,badfilter", false),
        ] {
            let rules = dns(&format!("||a.example.com^{block}\n||a.example.com^{badfilter}"));
            assert_eq!(rules.len(), 2, "{block} {badfilter}");
            assert_eq!(
                crate::badfilter::cancels(&rules[1], &rules[0]),
                cancels,
                "{block} {badfilter}"
            );
            for r in &rules {
                let stored = Rule::from_stored("dns", r.kind.as_str(), &r.key, r.flags.0, &r.value_json());
                assert_eq!(stored.as_ref(), Ok(r));
            }
        }
    }

    /// `@@||name/` and, with `all_as_dns`, `@@||name^$all` are read as the blocks they undo.
    #[test]
    fn exceptions_are_read_as_the_blocks_of_their_form() {
        use crate::matcher::{BundleMatcher, BundlePurpose, Outcome};
        let rules = |text: &str, options: ReadOptions| -> Vec<Rule> {
            let (entries, stats) = read(Format::Adblock, options, text);
            assert_eq!(stats.errors, 0, "{text}");
            entries
                .into_iter()
                .map(|e| e.rule)
                .filter(|r| r.rule_type == RuleType::Dns)
                .collect()
        };
        let sub = |rules: Vec<Rule>| {
            BundleMatcher::new(BundlePurpose::Block, rules)
                .match_dotted("x.a.example.com", &Default::default())
                .outcome
        };
        for (block, exception, want) in [
            ("^$all", "^$all", Outcome::Exception),
            ("/$all", "^$all", Outcome::Exception),
            ("^$all,important", "^$all", Outcome::Block),
            ("^$all,important", "^$important,all", Outcome::Exception),
            ("/", "/", Outcome::Exception),
            ("/$important", "/", Outcome::Block),
            ("/$important", "/$important", Outcome::Exception),
            ("^", "/", Outcome::Exception),
            ("^", "/$dnstype=AAAA", Outcome::Block),
        ] {
            let text = format!("||a.example.com{block}\n@@||a.example.com{exception}");
            let read = rules(&text, as_dns());
            assert_eq!(read.len(), 2, "{text}");
            for r in &read {
                let stored = Rule::from_stored("dns", r.kind.as_str(), &r.key, r.flags.0, &r.value_json());
                assert_eq!(stored.as_ref(), Ok(r));
            }
            assert_eq!(sub(read), want, "{text}");
        }
        // Without the option neither `$all` rule acts in DNS, and a cancelled exception undoes nothing.
        let all = "||a.example.com^\n@@||a.example.com^$all\n";
        assert_eq!(sub(rules(all, ReadOptions::default())), Outcome::Block);
        for (text, undone) in [("^$all", "$all,badfilter"), ("/", "/$badfilter")] {
            let undone = undone.trim_start_matches('/');
            let form = text.trim_end_matches("$all");
            let text = format!("||a.example.com^\n@@||a.example.com{text}\n@@||a.example.com{form}{undone}");
            assert_eq!(sub(rules(&text, as_dns())), Outcome::Block, "{text}");
        }
        // With one option on, an exception is read where it can undo a block that is.
        let one = |all, important| ReadOptions {
            all_as_dns: all,
            important_all_as_dns: important,
            ..ReadOptions::default()
        };
        for (exception, all, important) in [("^$all", true, false), ("^$important,all", true, true)] {
            let line = format!("@@||a.example.com{exception}");
            assert_eq!(!rules(&line, one(true, false)).is_empty(), all, "{line}");
            assert_eq!(!rules(&line, one(false, true)).is_empty(), important, "{line}");
            assert_eq!(rules(&line, one(false, false)), [], "{line}");
        }
        // For some browsers alone, `||name/` blocks in DNS and its exception counts there too.
        let text = "!#if env_mobile\n||a.example.com/\n@@||a.example.com/\n!#endif";
        assert_eq!(sub(rules(text, as_dns())), Outcome::Exception);
        // The browser rule goes, and is counted as any other there.
        let conditional = |line: &str| {
            let text = format!("!#if env_mobile\n{line}\n!#endif");
            let (entries, stats) = read(Format::Adblock, as_dns(), &text);
            assert!(entries.iter().all(|e| e.raw == line), "{line}");
            let warned = stats.warning_reasons.get("Conditional").copied();
            (entries.len(), warned.unwrap_or(0))
        };
        assert_eq!(conditional("@@||a.example.com/"), (1, 1));
        assert_eq!(conditional("@@||a.example.com/$third-party"), (0, 1));
        assert_eq!(conditional("||a.example.com/"), (1, 0));
        // Each stays a browser rule too, and is counted with what turns it on.
        for (exception, counted) in [
            ("@@||a.example.com^$all", (1, 0, 0)),
            ("@@||a.example.com^$important,all", (0, 0, 1)),
            ("||a.example.com^$important,all", (0, 1, 0)),
            ("@@||a.example.com/", (0, 0, 0)),
        ] {
            let (entries, stats) = read(Format::Adblock, as_dns(), exception);
            let types: Vec<_> = entries.iter().map(|e| e.rule.rule_type).collect();
            assert_eq!(types, [RuleType::Browser, RuleType::Dns], "{exception}");
            let all = stats.all_rules;
            let got = (all.names, all.important, all.important_exceptions);
            assert_eq!(got, counted, "{exception}");
        }
    }

    #[test]
    fn a_stored_row_moves_to_a_manual_feed_as_the_block_it_is() {
        for line in [
            "::1 a.example.com",
            "127.0.0.2\ta.example.com # x",
            "127.0.0.2 2001:db8::1",
            "0 a.example.com",
            "127.0.0.2 !a.example.com",
        ] {
            let e = read(Format::Hosts, downloaded(), line).0;
            let moved = classify::portable_line(Format::Hosts, &e[0].raw);
            let manual = read(Format::Hosts, ReadOptions::default(), &moved).0;
            assert_eq!(manual[0].rule, e[0].rule, "{line}");
        }
        for line in [
            "||a.example.com^",
            "0.0.0.0 a.example.com",
            "192.0.2.1 a.example.com",
            "a.example.com",
            "::1 a b",
        ] {
            assert_eq!(classify::portable_line(Format::Hosts, line), line);
        }
    }

    #[test]
    fn bare_names_cover_what_the_feed_says() {
        const EXACT: Flags = Flags::B_EXACT;
        let both = Flags::B_EXACT | Flags::B_SUBS;
        for (format, line, subdomains) in [
            (Format::Plain, "0-0-1.xyz", both),
            (Format::Plain, "x.0-0-1.xyz", both),
            (Format::Plain, "gihub.com # typo", both),
            (Format::Plain, "someone.github.io", both),
            (Format::Plain, "printer.lan", both),
            (Format::Plain, "com", EXACT),
            (Format::Plain, "lan", EXACT),
            (Format::Plain, "co.uk", EXACT),
            (Format::Plain, "GitHub.io", EXACT),
            (Format::Plain, "foo.ck", EXACT),
            (Format::Plain, "sch.uk", EXACT),
            (Format::Plain, "a.sch.uk", EXACT),
            (Format::Plain, "b.a.sch.uk", both),
            (Format::Plain, "city.kawasaki.jp", both),
            (Format::Hosts, "0.0.0.0 kawasaki.jp", EXACT),
            (Format::Adblock, "nom.br", EXACT),
            (Format::Hosts, "0.0.0.0 0-0-1.xyz", both),
            (Format::Hosts, "single.example.com", both),
            (Format::Hosts, "0.0.0.0 github.io", EXACT),
            (Format::Adblock, "gihub.com", both),
            (Format::Adblock, "www.gihub.com", both),
            (Format::Adblock, "github.io", EXACT),
            // A hosts line in an Adblock list says which names.
            (Format::Adblock, "0.0.0.0 gihub.com", EXACT),
        ] {
            for (domains_as, want) in [(DomainsAs::Exact, EXACT), (DomainsAs::Subdomains, subdomains)] {
                let (e, s) = run(format, domains_as, line);
                assert_eq!(e[0].rule.flags, want, "{line} {domains_as:?}");
                let row = format == Format::Adblock && line.contains(' ');
                let (names, suffixes) = (u64::from(subdomains == both), u64::from(subdomains != both));
                let counted = if row { (0, 0) } else { (names, suffixes) };
                assert_eq!((s.bare_names.names, s.bare_names.suffixes), counted, "{line}");
            }
        }
    }

    #[test]
    fn a_rule_that_says_its_coverage_keeps_it() {
        for (format, line) in [
            (Format::Plain, ".0-0-1.xyz"),
            (Format::Plain, "*.github.io"),
            (Format::Plain, "*.com"),
            (Format::Plain, r"(^|\.)gvgmall\.com$"),
            (Format::Hosts, "192.0.2.10 mapped.example.com"),
            (Format::Adblock, "||github.io^"),
            (Format::Adblock, "|gihub.com^"),
            (Format::Adblock, "@@||gihub.com^"),
            (Format::Adblock, "||gihub.com^$important"),
            (Format::Adblock, "gihub.com^"),
            (Format::Adblock, "*.gihub.com^"),
            (Format::Adblock, "*.github.io"),
            (Format::Adblock, "ads*.gihub.com^"),
            (Format::Adblock, "||ads*.gihub.com"),
            (Format::Adblock, "ads*.gihub.com$important"),
            (Format::Adblock, r"(^|\.)gameforge\.com$ # note"),
        ] {
            let rules = [DomainsAs::Exact, DomainsAs::Subdomains].map(|d| {
                let (e, s) = run(format, d, line);
                assert_eq!((s.bare_names, s.bare_ips), Default::default(), "{line}");
                e[0].rule.clone()
            });
            assert_eq!(rules[0], rules[1], "{line}");
        }
    }

    #[test]
    fn a_leading_star_is_what_is_below_and_with_subdomains_the_name() {
        let both = Flags::B_EXACT | Flags::B_SUBS;
        for format in [Format::Plain, Format::Adblock] {
            for (line, key, subdomains) in [
                ("*.exaapi.com", "com.exaapi", both),
                ("*.exaapi.com # note", "com.exaapi", both),
                ("*.github.io", "io.github", Flags::B_SUBS),
                ("*.sch.uk", "uk.sch", Flags::B_SUBS),
                ("*.com", "com", Flags::B_SUBS),
            ] {
                for (domains_as, want) in [
                    (DomainsAs::Exact, Flags::B_SUBS),
                    (DomainsAs::Subdomains, subdomains),
                ] {
                    let (e, s) = run(format, domains_as, line);
                    let rule = &e[0].rule;
                    assert_eq!(
                        (rule.kind, rule.key.as_str(), rule.flags),
                        (Kind::Name, key, want),
                        "{line}"
                    );
                    let gains = u64::from(subdomains == both);
                    let counted = (s.bare_names.names, s.bare_names.suffixes);
                    assert_eq!((s.errors, counted), (0, (gains, 0)), "{line}");
                }
            }
        }
        // Text of URLs in an Adblock list, and any name in a Plain one.
        for line in ["*.min.js", "*.exaapi.com.", "*.exaapi.com/x"] {
            let (e, _) = run(Format::Adblock, DomainsAs::Subdomains, line);
            assert_ne!(e[0].rule.kind, Kind::Name, "{line}");
        }
        let (e, _) = run(Format::Plain, DomainsAs::Subdomains, "*.printer.lan");
        assert_eq!(e[0].rule.flags, both);
    }

    #[test]
    fn globs_of_a_list_are_rules_whatever_their_share() {
        let globs = "ad*.bigmir.net\nad.*.tbn.ru # note\nanalytics*.*.mcafee.com\nco*.uk\nlist.example.com\n";
        for format in [Format::Plain, Format::Adblock] {
            for domains_as in [DomainsAs::Exact, DomainsAs::Subdomains] {
                let (e, s) = run(format, domains_as, globs);
                assert_eq!((s.errors, s.warnings.total(), e.len()), (0, 0, 5), "{format:?}");
                assert_eq!(e.iter().filter(|e| e.rule.kind == Kind::Regex).count(), 4);
                assert_eq!((s.bare_names.names, s.bare_names.suffixes), (4, 1));
                assert_eq!(s.bare_names.samples[0], "ad*.bigmir.net");
                assert_eq!(s.bare_names.suffix_samples, ["co*.uk"]);
            }
        }
        // What only an Adblock list can mean stays an error in a Plain one.
        let (_, s) = run(
            Format::Plain,
            DomainsAs::Exact,
            "*-ad.sm.cn*\nlurkmore.*\n10.10.34.*\n.histats.*.js\n",
        );
        assert_eq!((s.errors, s.rule_lines), (4, 4));
    }

    #[test]
    fn an_exception_of_a_glob_is_one_for_dns_and_browsers() {
        let line = "@@ads*.bücher.de";
        for (text, kinds) in [
            (line.to_string(), &[Kind::Regex, Kind::Network][..]),
            (format!("!#if env_firefox\n{line}\n!#endif\n"), &[Kind::Regex]),
            (format!("{line}$badfilter"), &[Kind::Badfilter, Kind::Network]),
        ] {
            let (e, s) = run(Format::Adblock, DomainsAs::Subdomains, &text);
            assert_eq!(e.iter().map(|e| e.rule.kind).collect::<Vec<_>>(), kinds, "{text}");
            assert!(e[0].rule.is_exception(), "{text}");
            assert_eq!(e[0].rule.spec.glob.as_deref(), Some("ads*.xn--bcher-kva.de"));
            // `domains_as` applies to it as to the glob.
            assert_eq!(s.bare_names.names, u64::from(kinds[0] == Kind::Regex), "{text}");
        }
    }

    /// The exceptions of a domain's regex and of an address in brackets are read as their blocks.
    #[test]
    fn an_exception_of_a_bare_form_is_read_as_its_block() {
        let rules = |line: &str| -> Vec<Rule> {
            let (e, s) = run(Format::Adblock, DomainsAs::Exact, line);
            assert_eq!((s.errors, s.warnings.total(), s.bare_ips), (0, 0, 0), "{line}");
            e.into_iter().map(|e| e.rule).collect()
        };
        for (line, kind, key, in_browsers) in [
            ("@@[2001:db8::1] # note", Kind::IpRange, "2001:db8::1", true),
            (r"@@(^|\.)x\.com$", Kind::Name, "com.x", false),
            // As AdGuard reads them.
            ("@@192.0.2.1", Kind::Pattern, "192.0.2.1", false),
            ("@@2001:db8::1", Kind::Pattern, "2001:db8::1", false),
            ("@@*.example.com", Kind::Pattern, "*.example.com", true),
        ] {
            let (own, browser) = (rules(line), format!("!#if env_firefox\n{line}\n!#endif\n"));
            assert_eq!((own[0].kind, &*own[0].key), (kind, key), "{line}");
            assert!(own[0].is_exception(), "{line}");
            assert_eq!(own.len(), 1 + usize::from(in_browsers), "{line}");
            assert_eq!(rules(&browser), own[..1], "{line}");
        }
        let cancel = rules("@@[2001:db8::1]$badfilter");
        assert!(crate::badfilter::cancels(
            &cancel[0],
            &rules("@@[2001:db8::1]")[0]
        ));
        // A range, and a regex that is none of a domain, stay the browser rules they were.
        for line in ["@@192.0.2.0/24", "@@[::ffff:192.0.2.1]", "@@^banner[0-9]$"] {
            let got = rules(line);
            assert_eq!((got.len(), got[0].kind), (1, Kind::Network), "{line}");
        }
    }

    #[test]
    fn regexes_without_slashes_are_domains_or_reported() {
        let domains = "(^|\\.)gvgmall\\.com$\n(^|\\.)gameforge\\.com$ # note\n";
        let others = "^ad[0-9]+\\.example\\.com$\n(^|\\.)gvgmall.com\\b$\n\\.zip$\n^ads[0-9]+[.]example[.]com$\nad[0-9]+\\.example\\.com$\n";
        for format in [Format::Plain, Format::Adblock] {
            let (e, s) = run(format, DomainsAs::Exact, domains);
            let keys: Vec<_> = e.iter().map(|e| (e.rule.key.as_str(), e.rule.flags)).collect();
            let both = Flags::B_EXACT | Flags::B_SUBS;
            assert_eq!(keys, [("com.gvgmall", both), ("com.gameforge", both)]);
            assert_eq!((s.errors, s.warnings.total()), (0, 0));
            let (e, s) = run(format, DomainsAs::Exact, others);
            assert!(e.is_empty());
            if format == Format::Plain {
                assert_eq!((s.errors, s.error_samples[0].line_no), (5, 1));
            } else {
                assert_eq!((s.errors, s.warning_reasons["BareRegex"]), (0, 5));
            }
        }
        // Adblock rules with an escape in an option, or of a literal `$`.
        for line in [
            r"^banner^$script,domain=/^www\.site/",
            r"^banner\$foo^$script",
            r"\$ads$script",
        ] {
            let (e, _) = run(Format::Adblock, DomainsAs::Exact, line);
            assert_eq!((e[0].rule.kind, e[0].rule.key.as_str()), (Kind::Network, line));
        }
        let (e, _) = run(Format::Adblock, DomainsAs::Exact, "/(^|\\.)gvgmall\\.com$/");
        assert_eq!(
            (e[0].rule.kind, e[0].rule.key.as_str()),
            (Kind::Regex, "/(^|\\.)gvgmall\\.com$/")
        );
    }

    #[test]
    fn dns_names_no_host_name_check_takes_are_names() {
        for line in [
            "-access-logs-1.net.daraz.com",
            "access-logs-.net.daraz.com",
            "ad_server.example.com",
            "_dmarc.example.co.uk",
            "my_site.github.io",
        ] {
            for format in [Format::Plain, Format::Adblock] {
                let (e, s) = run(format, DomainsAs::Exact, line);
                let rule = &e[0].rule;
                assert_eq!(
                    (rule.kind, rule.key.as_str(), rule.flags),
                    (
                        Kind::Name,
                        crate::name::reverse_dotted(line).as_str(),
                        Flags::B_EXACT
                    ),
                    "{line}"
                );
                assert_eq!(s.bare_names.names, 1, "{line}");
            }
        }
        // Either spelling of a name is that name.
        for line in ["_sip.b\u{fc}cher.com", "_sip.xn--bcher-kva.com"] {
            let (e, _) = run(Format::Adblock, DomainsAs::Exact, line);
            let rule = &e[0].rule;
            assert_eq!(
                (rule.kind, rule.key.as_str()),
                (Kind::Name, "com.xn--bcher-kva._sip")
            );
        }
        // Parts of a URL, and names nobody can register.
        for line in [
            "-728x90-",
            "banner_ad",
            "_ad.png",
            "-ads.js",
            "-banner.",
            ".ads_",
            "_ad.py",
            "-ads.com",
            "ad_box.html",
        ] {
            let (e, _) = run(Format::Adblock, DomainsAs::Subdomains, line);
            assert_eq!((e[0].rule.kind, e[0].rule.key.as_str()), (Kind::Pattern, line));
        }
        let strict = ReadOptions {
            strict_hostnames: true,
            ..ReadOptions::default()
        };
        for format in [Format::Plain, Format::Adblock] {
            let (_, s) = read(format, strict, "-access-logs-1.net.daraz.com\n_sip.example.com\n");
            assert_eq!((s.errors, s.entries.dns), (1, 1));
        }
    }

    #[test]
    fn bare_addresses_are_ranges_or_nothing() {
        let bare = "77.83.39.188\n10.0.0.0/8 # note\n2001:db8::1\n2001:db8::/32\n";
        let keys = ["77.83.39.188", "10.0.0.0/8", "2001:db8::1", "2001:db8::/32"];
        let ignore = ReadOptions {
            bare_ips: BareIps::Ignore,
            ..ReadOptions::default()
        };
        for format in [Format::Plain, Format::Adblock] {
            let (e, s) = read(format, ReadOptions::default(), bare);
            assert!(e.iter().all(|e| e.rule.kind == Kind::IpRange));
            assert_eq!(e.iter().map(|e| e.rule.key.as_str()).collect::<Vec<_>>(), keys);
            assert_eq!((s.errors, s.bare_ips, s.warnings.total()), (0, 4, 0));
            let (e, s) = read(format, ignore, &format!("{bare}a.example.com\n"));
            assert_eq!(e.len(), 1);
            assert_eq!((s.errors, s.bare_ips, s.warnings.ip, s.rule_lines), (0, 4, 4, 5));
            assert_eq!(s.warning_reasons["BareIp"], 4);
        }
        // A comment needs a space before it, as after a rule: the address is never cut.
        for line in ["192.0.2.0/24#note", "1.2.3.44#note", "2001:db8::44#note"] {
            let (e, s) = read(Format::Adblock, ReadOptions::default(), line);
            assert!(e.iter().all(|e| e.rule.kind != Kind::IpRange), "{line}: {e:?}");
            assert_eq!(s.bare_ips, 0, "{line}");
        }
        // Addresses in rules, and sinkholes, are not bare.
        let rules = "||77.83.39.188^\n|77.83.39.188^\n77.83.39.188^\n10.10.34.*\n0.0.0.0 ads.example.com\n0.0.0.0 2001:db8::1\n";
        let (kept, s) = read(Format::Adblock, ignore, rules);
        // `10.10.34.*` is a browser rule too.
        assert_eq!((kept.len(), s.bare_ips), (7, 0));
        assert_eq!(kept, read(Format::Adblock, ReadOptions::default(), rules).0);
        // A hosts list has addresses with names only, and a Plain list reads none of its rows.
        let (_, s) = read(Format::Hosts, ignore, "77.83.39.188\n");
        assert_eq!((s.errors, s.bare_ips), (1, 0));
        let rows = "0.0.0.0 ads.example.com\n192.0.2.1 a.example.com b.example.com\n192.0.2.1 10\n";
        let (_, s) = read(Format::Plain, ignore, rows);
        assert_eq!((s.errors, s.bare_ips), (2, 1));
    }

    /// The parser skips the comments that detection does, so a Hosts list with a long header isn't refused.
    #[test]
    fn a_hosts_list_may_have_comments_of_every_kind() {
        let text =
            "! Title: ads\n; by example.com\n# note\n// note\n!#include more.txt\n0.0.0.0 ads.example\n";
        let detected = crate::detect::detect_format(text.as_bytes());
        assert_eq!(detected.detected_format(), Some(Format::Hosts));
        let (e, s) = run(Format::Hosts, DomainsAs::Exact, text);
        assert_eq!((e.len(), s.skipped, s.rule_lines, s.errors), (1, 5, 1, 0));
        assert_eq!(s.includes.names, ["more.txt"]);
        for line in ["! note", "; note", ";0.0.0.0 ads.example"] {
            assert!(is_comment(Format::Hosts, line), "{line}");
        }
    }

    /// What is shown as an entry's note is what the parser takes off: without it the line reads the same.
    #[test]
    fn a_note_is_what_the_parser_takes_off() {
        for (format, line, rule) in [
            (Format::Adblock, "ads.example ; note", "ads.example"),
            (Format::Adblock, "192.0.2.1 ! note", "192.0.2.1"),
            (Format::Adblock, "||ads.example^ !-- note", "||ads.example^"),
            (
                Format::Adblock,
                "||ads.example^$badfilter\t# a ; b",
                "||ads.example^$badfilter",
            ),
            (Format::Adblock, "/ads #[0-9]/ # note", "/ads #[0-9]/"),
            (
                Format::Adblock,
                "0.0.0.0 ads.example # note",
                "0.0.0.0 ads.example",
            ),
            (
                Format::Adblock,
                "ads.example##.a ; b #top",
                "ads.example##.a ; b #top",
            ),
            (Format::Adblock, "/ads/ ; note", "/ads/ ; note"),
            (Format::Hosts, "0.0.0.0 ads.example # note", "0.0.0.0 ads.example"),
            (
                Format::Hosts,
                "0.0.0.0 ads.example ; note",
                "0.0.0.0 ads.example ; note",
            ),
            (Format::Plain, "ads.example ;note", "ads.example"),
            (Format::Plain, "*.ads.example # note", "*.ads.example"),
            (Format::Suricata, "alert # a", "alert # a"),
        ] {
            assert_eq!(without_note(format, line), rule, "{line}");
            let read = |text| parse_line(format, DomainsAs::Exact, text, false);
            assert_eq!(read(line), read(rule), "{line}");
        }
    }

    #[test]
    fn slash_comments() {
        for line in [
            "//Format: AdGuard Home / AdGuard DNS blocklist",
            "//https://example.com/lists/dns.txt",
            "//https://example.com/lists/",
            "//https://example.com/lists/*.txt",
            "//with/without ads",
            "// ||ads.example.com^ is in the other list",
            "//ads.example.com",
            "//",
            "//////////",
            "//***",
            "//Prices from $5",
            "//**note**",
            "//tracker.example.com",
        ] {
            assert!(slash_comment(line).is_some(), "{line}");
            for format in [Format::Adblock, Format::Plain, Format::Hosts] {
                assert!(is_comment(format, line), "{line}");
                let (e, s) = run(format, DomainsAs::Exact, line);
                assert_eq!((e.len(), s.skipped, s.errors), (0, 1, 0), "{line}");
            }
        }
        for (line, comment) in [("## heading", true), ("### note", true), ("##.ad", false)] {
            assert_eq!(is_comment(Format::Adblock, line), comment, "{line}");
        }
        assert!(is_comment(
            Format::Hosts,
            "\u{feff}  # first line of a file with a BOM"
        ));
        for line in [
            "//t100.ru^$third-party",
            "//t100.ru$third-party # note",
            "//b.*/iframe/*",
            "//ads[0-9]+\\.example/",
            "//banner/",
            "//tracker.example.com$3p",
            "//tracker.example.com$1p,script",
            "//ad*server.example.com",
            "//cdn.example.com/ads.js",
            "//cdn.example.com/redirect?url=https://ads.example.com^",
        ] {
            assert_eq!(slash_comment(line), None, "{line}");
            assert!(!is_comment(Format::Adblock, line), "{line}");
            for format in [Format::Plain, Format::Hosts] {
                assert!(!is_comment(format, line), "{line}");
                let (_, s) = run(format, DomainsAs::Exact, line);
                assert_eq!((s.skipped, s.errors), (0, 1), "{line}");
            }
        }
        // They are rules of an Adblock list.
        for line in [
            "//t100.ru^$third-party",
            "//b.*/iframe/*",
            "//ads.example.com$script",
            "//tracker.example.com$3p",
        ] {
            let (e, _) = run(Format::Adblock, DomainsAs::Exact, line);
            let rule = &e[0].rule;
            assert_eq!((rule.kind, rule.key.as_str()), (Kind::Network, line));
        }
        // Headers and directives start with `!`, so this browser rule is under no condition.
        let text = "// Expires: 30 days\n! Expires: 1 hour\n//#if false\n||ads.example.com^$script\n";
        let (e, s) = run(Format::Adblock, DomainsAs::Exact, text);
        assert_eq!((e.len(), s.skipped, s.warnings.total()), (1, 3, 0));
        assert_eq!(s.expires_secs, Some(3_600));
    }

    #[test]
    fn first_seen_each_format() {
        let text = "! picket-first-seen: 2021-06-01\n||old.example^\n! picket-first-seen: 2023-02-14T09:30:00Z\n||phish.example^\n! picket-first-seen: none\n||new.example^\n! picket-first-seen: 2099-01-01\n||future.example^\n! picket-first-seen: yesterday\n||after-bad.example^\n! picket-first-seen: 2023-02-14T09:30:00+02:00\n||zoned.example^\n! picket-first-seen: 2023-02-14 09:30:00\n||naive.example^\n";
        let (e, s) = run(Format::Adblock, DomainsAs::Exact, text);
        let fs: Vec<Option<Timestamp>> = e.iter().map(|e| e.first_seen).collect();
        assert_eq!(
            fs,
            vec![
                Some(utc(2021, 6, 1, 0, 0)),
                Some(utc(2023, 2, 14, 9, 30)),
                None,
                Some(utc(2026, 11, 21, 0, 0)),
                None,
                Some(utc(2023, 2, 14, 7, 30)),
                Some(utc(2023, 2, 14, 9, 30)),
            ]
        );
        assert_eq!(s.errors, 1);
        let (e, _) = run(
            Format::Hosts,
            DomainsAs::Exact,
            "# picket-first-seen: 2020-01-01\n0.0.0.0 a.example\n",
        );
        assert_eq!(e[0].first_seen, Some(utc(2020, 1, 1, 0, 0)));
        let (e, _) = run(
            Format::Plain,
            DomainsAs::Exact,
            "! picket-first-seen: 2020-01-01\na.example\n",
        );
        assert_eq!(e[0].first_seen, Some(utc(2020, 1, 1, 0, 0)));
    }

    #[test]
    fn hosts_format() {
        let text = "127.0.0.1 localhost\n0.0.0.0 ads.example # comment\n192.0.2.10 mapped.example other.example\nnot a hosts line\n0.0.0.0 bad..name\nsingle.example\n";
        let (e, s) = run(Format::Hosts, DomainsAs::Exact, text);
        let kinds: Vec<(&str, Kind)> = e.iter().map(|e| (e.rule.key.as_str(), e.rule.kind)).collect();
        assert_eq!(
            kinds,
            vec![
                ("localhost", Kind::Name),
                ("example.ads", Kind::Name),
                ("example.mapped", Kind::HostMapping),
                ("example.other", Kind::HostMapping),
                ("example.single", Kind::Name),
            ]
        );
        assert_eq!(s.errors, 2);
    }

    #[test]
    fn a_hosts_line_gives_each_name_its_own_line() {
        let text = "0.0.0.0\tAds.example  bad..name a!b.example 2001:db8::1 last.com#x\n192.0.2.10 a.example b.example # note\n0.0.0.0  one.example # kept\n";
        for format in [Format::Hosts, Format::Adblock] {
            let (e, s) = run(format, DomainsAs::Exact, text);
            let raws: Vec<(&str, u64)> = e.iter().map(|e| (e.raw.as_str(), e.line_no)).collect();
            assert_eq!(
                raws,
                vec![
                    ("0.0.0.0 Ads.example", 1),
                    ("0.0.0.0 a!b.example", 1),
                    ("0.0.0.0 2001:db8::1", 1),
                    ("0.0.0.0 last.co", 1),
                    ("192.0.2.10 a.example", 2),
                    ("192.0.2.10 b.example", 2),
                    ("0.0.0.0  one.example # kept", 3),
                ]
            );
            assert_eq!(s.errors, 1);
            // Each is the rule it came with when read again, as an import of an export does.
            for e in &e {
                let (again, _) = run(format, DomainsAs::Exact, &e.raw);
                assert_eq!(again.len(), 1, "{}", e.raw);
                assert_eq!(again[0].rule, e.rule, "{}", e.raw);
            }
        }
    }

    #[test]
    fn a_long_hosts_lines_text_is_kept_once() {
        let mut line = "0.0.0.0".to_string();
        while line.len() < DEFAULT_MAX_LINE_LEN - 8 {
            line.push_str(" a.b");
        }
        let (e, s) = run(Format::Hosts, DomainsAs::Exact, &line);
        assert_eq!(s.errors, 0);
        assert!(e.len() > 16_000);
        let kept: usize = e.iter().map(|e| e.raw.len()).sum();
        assert!(kept < 4 * line.len(), "{kept} bytes from {}", line.len());
    }

    /// A Suricata rule with several addresses gives each address a short rule of its own: both
    /// sides, each range once (however written) and written as its key, the `gid`, `sid` and
    /// `rev`, no other option.
    #[test]
    fn a_suricata_rule_gives_each_address_its_own_rule() {
        let big = "x".repeat(4096);
        let text = format!(
            "alert tcp [192.0.2.1,198.51.100.0/24,192.0.2.1] [80,443] <> [2001:DB8::/32,192.0.2.1/32,203.0.113.9] any (msg:\"{big}\"; flowbits:set,ET.x; gid:1; sid:2024001; rev:3; metadata:note {big};)\n\
             drop ip $HOME_NET any -> 203.0.113.5 any (msg:\"one\"; sid:7;)\n\
             ALERT ip $HOME_NET any -> [192.0.2.8,192.0.2.9] any (msg:\"bad ids\"; sid:x; rev:99999999999;)\n\
             alert ip [fe80::1%[a,fe80::2%b]] any => any any (sid:9;)\n"
        );
        let (e, s) = run(Format::Suricata, DomainsAs::Exact, &text);
        assert_eq!((s.errors, s.warnings.total()), (0, 0));
        let raws: Vec<(&str, String, u64)> = e
            .iter()
            .map(|e| (e.rule.key.as_str(), e.raw.clone(), e.line_no))
            .collect();
        let ids = "(gid:1; sid:2024001; rev:3;)";
        assert_eq!(
            raws,
            vec![
                ("192.0.2.1", format!("alert ip 192.0.2.1 any <> any any {ids}"), 1),
                (
                    "198.51.100.0/24",
                    format!("alert ip 198.51.100.0/24 any <> any any {ids}"),
                    1
                ),
                (
                    "2001:db8::/32",
                    format!("alert ip any any <> 2001:db8::/32 any {ids}"),
                    1
                ),
                (
                    "203.0.113.9",
                    format!("alert ip any any <> 203.0.113.9 any {ids}"),
                    1
                ),
                (
                    "203.0.113.5",
                    "drop ip $HOME_NET any -> 203.0.113.5 any (msg:\"one\"; sid:7;)".into(),
                    2
                ),
                ("192.0.2.8", "ALERT ip any any -> 192.0.2.8 any ()".into(), 3),
                ("192.0.2.9", "ALERT ip any any -> 192.0.2.9 any ()".into(), 3),
                ("fe80::1", "alert ip fe80::1 any => any any (sid:9;)".into(), 4),
                ("fe80::2", "alert ip fe80::2 any => any any (sid:9;)".into(), 4),
            ]
        );
        // Each is the rule it came with when read again, as an import of an export does.
        for e in &e {
            let (again, _) = run(Format::Suricata, DomainsAs::Exact, &e.raw);
            assert_eq!(again.len(), 1, "{}", e.raw);
            assert_eq!(again[0].rule, e.rule, "{}", e.raw);
        }
    }

    #[test]
    fn a_long_suricata_rules_text_is_kept_once() {
        let mut line = "alert ip $HOME_NET any -> [198.18.0.0".to_string();
        let mut n = 0u32;
        while line.len() < DEFAULT_MAX_LINE_LEN - 4096 {
            n += 1;
            line.push_str(&format!(
                ",198.{}.{}.{}",
                18 + (n >> 16 & 1),
                n >> 8 & 255,
                n & 255
            ));
        }
        line.push_str(&format!(
            "] any (msg:\"{}\"; sid:2024002; rev:1;)",
            "x".repeat(2048)
        ));
        let (e, s) = run(Format::Suricata, DomainsAs::Exact, &line);
        assert_eq!(s.errors, 0);
        assert!(e.len() > 4_000);
        let kept: usize = e.iter().map(|e| e.raw.len()).sum();
        assert!(kept < 8 * line.len(), "{kept} bytes from {}", line.len());
    }

    #[test]
    fn conditional_browser_rules() {
        let text = "!#if env_mobile\nexample.org##.ad\n||inside.example^\n!#endif\nexample.org##.ad\n";
        let (e, s) = run(Format::Adblock, DomainsAs::Exact, text);
        assert_eq!(e.len(), 2);
        assert_eq!(e[0].rule.key, "example.inside");
        assert_eq!(e[1].rule.rule_type, RuleType::Browser);
        assert_eq!(s.warnings.browser, 1);
        assert_eq!(s.warning_reasons.get("Conditional"), Some(&1));
    }

    /// Broad browser rules are kept as entries and counted as notices, with a few samples;
    /// a broad DNS rule is still dropped as `TooWide`.
    #[test]
    fn broad_browser_rules_are_kept_and_noticed() {
        let mut text = String::from("||ok.example^\n$removeparam=utm_source\n*$third-party\n@@*$script\n*\n");
        for i in 0..10 {
            text.push_str(&format!("$image,{}\n", if i % 2 == 0 { "1p" } else { "3p" }));
        }
        let (e, s) = run(Format::Adblock, DomainsAs::Exact, &text);
        let browser: Vec<&str> = e
            .iter()
            .filter(|e| e.rule.rule_type == RuleType::Browser)
            .map(|e| e.rule.key.as_str())
            .collect();
        assert_eq!(browser.len(), 13);
        assert_eq!(
            &browser[..3],
            ["$removeparam=utm_source", "*$third-party", "@@*$script"]
        );
        assert_eq!(s.entries.browser, 13);
        assert_eq!(s.warnings.browser, 0);
        assert_eq!(s.warning_reasons.get("TooWide"), Some(&1), "the DNS `*`");
        assert_eq!(s.notices.get("BroadBrowser"), Some(&13));
        assert_eq!(s.notice_samples.len() as u64, MAX_NOTICE_SAMPLES);
        assert_eq!(
            (
                s.notice_samples[0].line_no,
                s.notice_samples[0].reason.as_str(),
                s.notice_samples[0].text.as_str()
            ),
            (2, "BroadBrowser", "$removeparam=utm_source")
        );
        assert_eq!(s.errors, 0);
        // Stats from before notices existed still read.
        let mut v = serde_json::to_value(&s).unwrap();
        v.as_object_mut().unwrap().remove("notices");
        v.as_object_mut().unwrap().remove("notice_samples");
        let back: ParseStats = serde_json::from_value(v).unwrap();
        assert!(back.notices.is_empty());
    }

    #[test]
    fn bounded_lines() {
        let long = "a".repeat(100);
        let text = format!("||ok.example^\n{long}\n||after.example^\r\n");
        let cfg = ParseConfig {
            max_line_len: 50,
            ..ParseConfig::new(Format::Adblock, DomainsAs::Exact, Timestamp::now())
        };
        let mut out = Vec::new();
        let s = parse_lines(
            std::io::BufReader::with_capacity(16, text.as_bytes()),
            &cfg,
            |e| out.push(e),
        )
        .unwrap();
        assert_eq!(out.len(), 2);
        assert_eq!(out[1].rule.key, "example.after");
        assert_eq!(out[1].line_no, 3);
        assert_eq!(s.errors, 1);
        let bad = b"\xff\xfe||x.example^\n";
        let s = parse_lines(&bad[..], &cfg, |_| {}).unwrap();
        assert_eq!(s.errors, 1);
    }

    #[test]
    fn expires_header() {
        assert_eq!(
            parse_expires_header(" Expires: 4 days (update frequency)"),
            Some(4 * 86_400)
        );
        assert_eq!(parse_expires_header(" expires: 12 hours"), Some(12 * 3_600));
        assert_eq!(parse_expires_header("Expires:1h"), Some(3_600));
        assert_eq!(parse_expires_header(" Expires: 2"), Some(2 * 86_400));
        assert_eq!(
            parse_expires_header(" Expires: 9999 days"),
            Some(MAX_EXPIRES_SECS)
        );
        assert_eq!(parse_expires_header(" Expires: soon"), None);
        assert_eq!(parse_expires_header(" Expires: 3 weeks"), None);
        assert_eq!(parse_expires_header(" Title: Expires: 1 day"), None);
        let text = "[Adblock Plus 2.0]\n! Title: x\n! Expires: 2 days\n||a.example^\n! Expires: 1 hours\n";
        let (_, s) = run(Format::Adblock, DomainsAs::Exact, text);
        assert_eq!(s.expires_secs, Some(2 * 86_400));
        let (_, s) = run(
            Format::Adblock,
            DomainsAs::Exact,
            "||a.example^\n! Expires: 1 hours\n",
        );
        assert_eq!(
            s.expires_secs, None,
            "only the header before the first rule counts"
        );
        let (_, s) = run(
            Format::Hosts,
            DomainsAs::Exact,
            "# Expires: 1 day\n0.0.0.0 a.example\n",
        );
        assert_eq!(s.expires_secs, None);
    }

    #[test]
    fn plain_leading_dot() {
        let (e, s) = run(
            Format::Plain,
            DomainsAs::Subdomains,
            ".dot.example\n*.wild.example\n.\n",
        );
        let keys: Vec<(&str, Flags)> = e.iter().map(|e| (e.rule.key.as_str(), e.rule.flags)).collect();
        assert_eq!(
            keys,
            vec![
                ("example.dot", Flags::B_SUBS),
                ("example.wild", Flags::B_EXACT | Flags::B_SUBS)
            ]
        );
        assert_eq!(s.errors, 1);
    }

    #[test]
    fn rfc3339() {
        assert!(parse_rfc3339("2021-06-01").is_some());
        assert!(parse_rfc3339("2021-13-01").is_none());
        assert!(parse_rfc3339("2021-06-01t10:00:00z").is_some());
        assert!(parse_rfc3339("June 1").is_none());
    }

    /// jiff's RFC 3339 reader takes forms chrono refused; feeds still have them refused.
    #[test]
    fn rfc3339_refuses_what_chrono_refused() {
        for input in [
            "2026-11-13T10:22Z",
            "2026-11-13T10:22",
            "2026-11-13T10Z",
            "2026-11-13T10:22:01+0200",
            "2026-11-13T10:22:01+02",
            "2026-11-13T10:22:01,5Z",
            "2026-11-13T10:22:01Z[UTC]",
            "2026-11-13T10:22:01[UTC]",
            "20261113T102201Z",
            "2026-11-13T10:22:01.Z",
            "+2026-11-13T10:22:01Z",
            "2026-11-13T10:22:01+02:0",
        ] {
            assert_eq!(parse_rfc3339(input), None, "{input:?}");
        }
        assert_eq!(
            parse_rfc3339("2026-11-13T05:22:01.5-05:00")
                .as_ref()
                .map(picket_api::time::format_micros)
                .as_deref(),
            Some("2026-11-13T10:22:01.500000Z")
        );
    }

    /// chrono read dates past jiff's range and the run's time clamped them; long fractions were
    /// truncated; a leap second reads as `:59`.
    #[test]
    fn rfc3339_edges_read_as_chrono_did() {
        let f1 = |v: &str| parse_rfc3339(v).as_ref().map(picket_api::time::format_micros);
        for never in [
            "9999-12-31",
            "9999-12-31T23:59:59Z",
            "9999-12-31 23:59:59",
            "9999-12-31T00:00:00+00:00",
        ] {
            assert_eq!(parse_rfc3339(never), Some(Timestamp::MAX), "{never:?}");
            let run = utc(2026, 11, 21, 0, 0);
            assert_eq!(
                parse_directive(&format!("picket-first-seen: {never}"), run),
                Some(Directive::Date(run)),
                "{never:?}"
            );
        }
        for long in [
            "2026-11-13T10:22:01.1234567891Z",
            "2026-11-13T10:22:01.123456789123",
            "2026-11-13 10:22:01.1234567891",
        ] {
            assert_eq!(
                f1(long).as_deref(),
                Some("2026-11-13T10:22:01.123456Z"),
                "{long:?}"
            );
        }
        for leap in ["2026-11-13T10:22:60Z", "2026-11-13T10:22:60"] {
            assert_eq!(
                f1(leap).as_deref(),
                Some("2026-11-13T10:22:59.000000Z"),
                "{leap:?}"
            );
        }
        assert_eq!(f1("2026-11-13T10:22:61Z"), None);
        assert_eq!(f1("2026-11-13T10:22:01+24:00"), None);
    }

    /// The no-zone forms take chrono's `%Y`: a signed year of any length within chrono's years,
    /// an unsigned one of up to four digits. Instants as chrono read them (Unix seconds,
    /// recorded from chrono 0.4.45); past the timestamp range they saturate.
    #[test]
    fn rfc3339_signed_years_read_as_chrono_did() {
        let secs = |v: &str| parse_rfc3339(v).map(Timestamp::as_second);
        for (input, want) in [
            ("+002026-11-13T10:22:01", Some(1_794_565_321)),
            ("+0002026-11-13T10:22:01", Some(1_794_565_321)),
            ("+2026-11-13 10:22:01", Some(1_794_565_321)),
            ("-0001-11-13T10:22:01", Some(-62_171_415_479)),
            ("-999-01-01", Some(-93_692_592_000)),
            ("+999-01-01", Some(-30_641_760_000)),
            ("02026-11-13T10:22:01", None),
            ("+10001-02-29T00:00:00", None),
            ("+262143-12-31T23:59:59", None),
            ("-262144-01-01T00:00:00", None),
            ("+002026-11-13T10:22:01Z", None),
        ] {
            assert_eq!(secs(input), want, "{input:?}");
        }
        let run = utc(2026, 11, 21, 0, 0);
        for (input, want) in [
            ("+10000-11-13T10:22:01", Timestamp::MAX),
            ("+262142-12-31T23:59:59", Timestamp::MAX),
            ("+10004-02-29T00:00:00", Timestamp::MAX),
            ("-12026-11-13T10:22:01", Timestamp::MIN),
        ] {
            assert_eq!(parse_rfc3339(input), Some(want), "{input:?}");
        }
        assert_eq!(
            parse_directive("picket-first-seen: +10000-11-13T10:22:01", run),
            Some(Directive::Date(run))
        );
    }

    /// Golden (plan §5 step 1): each date and the instant read, as F1, recorded from chrono and
    /// unchanged after the move to jiff. Left out: `2026-11-13T10:22Z`, which chrono refuses and
    /// jiff's RFC 3339 parser reads.
    #[test]
    fn golden_rfc3339_corpus() {
        const CORPUS: &[(&str, Option<&str>)] = &[
            ("2026-11-13", Some("2026-11-13T00:00:00.000000Z")),
            ("2026-11-13T10:22:01Z", Some("2026-11-13T10:22:01.000000Z")),
            ("2026-11-13t10:22:01z", Some("2026-11-13T10:22:01.000000Z")),
            ("2026-11-13 10:22:01Z", Some("2026-11-13T10:22:01.000000Z")),
            ("2026-11-13T10:22:01", Some("2026-11-13T10:22:01.000000Z")),
            ("2026-11-13 10:22:01", Some("2026-11-13T10:22:01.000000Z")),
            ("2026-11-13T10:22:01.123456", Some("2026-11-13T10:22:01.123456Z")),
            (
                "2026-11-13T10:22:01.123456789",
                Some("2026-11-13T10:22:01.123456Z"),
            ),
            ("2026-11-13T10:22:01.5", Some("2026-11-13T10:22:01.500000Z")),
            ("2026-11-13T12:22:01+02:00", Some("2026-11-13T10:22:01.000000Z")),
            ("2026-11-13T10:22:01.120Z", Some("2026-11-13T10:22:01.120000Z")),
            ("2026-11-13T10:22", None),
            ("2026-02-30", None),
            ("2026-1-1", None),
            ("20261113", None),
            ("2026-11-13X", None),
            ("2026/11/13", None),
            ("", None),
            ("2026-11-13T10:22:01.Z", None),
            ("2026-11-13T25:00:00", None),
            ("1970-01-01", Some("1970-01-01T00:00:00.000000Z")),
            ("9999-12-30", Some("9999-12-30T00:00:00.000000Z")),
        ];
        for (input, want) in CORPUS {
            let got = parse_rfc3339(input).as_ref().map(picket_api::time::format_micros);
            assert_eq!(got.as_deref(), *want, "{input:?}");
        }
    }

    #[test]
    fn a_suricata_line_gives_rules_unless_it_is_marked_a_signature() {
        let rule = |n: u32| format!("alert ip 192.0.2.{n} any -> any any (sid:{n};)\n");
        let text = [
            rule(1),
            Gives::Signature.line(),
            rule(2),
            "no rule\n".into(),
            Gives::Rules.line(),
            rule(3),
            Gives::Signature.line(),
            rule(4),
            Gives::Both.line(),
            rule(5),
        ]
        .concat();
        let mut keys = Vec::new();
        let cfg = ParseConfig::new(Format::Suricata, DomainsAs::default(), Timestamp::UNIX_EPOCH);
        let stats = parse_lines(text.as_bytes(), &cfg, |e| keys.push(e.rule.key.clone())).unwrap();
        assert_eq!(keys, ["192.0.2.1", "192.0.2.3", "192.0.2.5"]);
        assert_eq!(
            (stats.rule_lines, stats.errors),
            (6, 1),
            "a bad line is one wherever it stands"
        );
        for gives in [Gives::Both, Gives::Rules, Gives::Signature] {
            assert_eq!(
                Gives::parse(gives.line().trim().trim_start_matches('#')),
                Some(gives)
            );
        }
        assert_eq!(Gives::parse(" picket-first-seen: none"), None);
    }
}
