//! Line classification (rules.md §2) for AdGuard/ABP/uBO syntax, with AdGuard's own reading of
//! each line (urlfilter `NewRule`: cosmetic first, then host rule, then network rule).

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use crate::adguard::{self, MatchTarget};
use crate::browser::{self, CosmeticParse};
use crate::flags::Flags;
use crate::formats::{BareIps, DomainsAs, Format, ReadOptions, comment_body, ip_indicator};
use crate::ip::{IpRange, canonical_ip, go_ip_string, parse_go_ip};
use crate::modifiers::{ClientCond, DenyallowError, DnsTypeCond, TagCond, parse_denyallow_with};
use crate::name::{MAX_NAME_LEN, NameError, RuleName, is_adguard_host_name};
use crate::reading;
use crate::rewrite::parse_dnsrewrite_with;
use crate::rule::{Kind, Rule, RuleSpec, RuleType, SourceOption};
use crate::wildcard::MAX_PATTERN_LEN;

/// Why a rule was dropped on purpose (a parse warning, feeds.md §5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WarnReason {
    /// An option neither AdGuard's DNS engine nor browsers know (rules.md §2).
    UnknownModifier,
    /// A DNS rule whose pattern is under 3 characters (or `*`, `|`, `||`) with no restriction
    /// (rules.md §2). A browser rule like it is kept ([`NoticeReason::BroadBrowser`]).
    TooWide,
    /// AdGuard-only browser syntax uBlock Origin can't read: `#%#`, `#@%#`, `$$`, `$@$`, and
    /// options such as `$replace`, `$cookie`, `$network`, `$jsonprune` (`ADGUARD_ONLY_MODIFIERS`).
    AdguardOnly,
    /// A `browser` rule between `!#if` and its `!#endif`.
    Conditional,
    /// A DNS modifier with a value AdGuard refuses (`$dnstype=`, `$ctag=Bad`, …).
    InvalidModifierValue,
    /// A value Picket can't express: a host-IP mapping whose name isn't a key name, or a MISP `regex`
    /// with a flag or syntax that Go's regexes don't have.
    UnsupportedValue,
    /// A Suricata rule with conditions a name or address rule can't express: it stays in the
    /// bundle's rules file only ([`crate::suricata`]).
    Unconverted,
    /// A Suricata rule for a name with an empty label (`content:"..name"` after `dotprefix`). No query
    /// has such a name, so the rule never matches as written.
    NeverMatches,
    /// A line that is only an address or a CIDR block, in a feed that ignores those
    /// ([`BareIps::Ignore`]).
    BareIp,
    /// A regular expression without the `/…/` that marks one, which AdGuard reads as text no name
    /// holds. Only one for a domain and its subdomains is read as such ([`crate::bare`]).
    BareRegex,
    /// A block of an ASCII name with an `xn--` label no IDN encodes to, in a feed that doesn't
    /// take those as written ([`ReadOptions::literal_punycode`]).
    InvalidPunycode,
    /// A name of the computer a hosts file is on (`127.0.0.1 localhost`), in a downloaded list.
    LocalName,
    /// A DNS pattern or regex longer than [`MAX_PATTERN_LEN`]: `len` bytes.
    PatternTooLong { len: usize },
    /// Text that is no rule for DNS nor for browsers: a sentence, several names on a line, other
    /// scripts, or text only a browser could meet with an option only DNS has (`&ad=$dnstype=A`).
    Unusable,
}

impl WarnReason {
    /// Its name, by which a run counts it.
    pub fn name(self) -> String {
        match self {
            WarnReason::PatternTooLong { .. } => "PatternTooLong".into(),
            reason => format!("{reason:?}"),
        }
    }

    /// What the name doesn't say about the rule.
    pub fn detail(self) -> Option<String> {
        match self {
            WarnReason::PatternTooLong { len } => {
                Some(format!("pattern of {len} bytes, at most {MAX_PATTERN_LEN}"))
            }
            _ => None,
        }
    }
}

/// Something worth knowing about a rule that is kept (it doesn't drop the rule).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NoticeReason {
    /// Final label absent from the bundled IANA root snapshot.
    UndelegatedTld,
    /// A delegated TLD where public suffix boundaries use the implicit PSL rule.
    UnknownPublicSuffix,
    /// A browser network rule whose pattern is under 3 characters (or `*`, `|`, `||`) with no
    /// restriction (`$image`, `*$third-party`, `$removeparam=utm_source`): it applies to most
    /// requests. The browser blocker applies it with its own semantics, so it is kept; only DNS
    /// rules are dropped for this (rules.md §2).
    BroadBrowser,
    /// A `$client` value that is neither an address, a range nor a MAC, or is an IPv4-mapped address
    /// (`$client='Kids iPad'`): no client matches it, so with `~` it leaves nobody out.
    ClientNeverMatches,
    /// A `$ctag` value that is no profile's tag (`$ctag=device_phone`): the same.
    TagNeverMatches,
    /// An exception of a range (`@@192.0.2.0/24`), which is a rule for browsers and exempts no address
    /// ([`is_range_exception`]).
    RangeException,
}

/// Why a line can't be read (a parse error, feeds.md §5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorReason {
    /// Not valid syntax for the format.
    Syntax,
    /// A name that fails normalisation (rules.md §1).
    BadName,
    /// An address that doesn't parse.
    BadAddress,
    /// Longer than the line limit.
    TooLong,
    /// Not valid UTF-8.
    Encoding,
    /// An unparseable `picket-first-seen` directive.
    FirstSeen,
}

/// One result of a line: a rule, a warning or an error. A hosts line with several names gives
/// one item per name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Item {
    Rule(Rule),
    Warning {
        rule_type: Option<RuleType>,
        reason: WarnReason,
    },
    Error(ErrorReason),
    /// About the rule before it on the same line, which is kept.
    Notice(NoticeReason),
    /// The DNS rule [`ReadOptions::all_as_dns`] or [`ReadOptions::important_all_as_dns`] would add to
    /// the `$all`, `$document` or `$popup` rule before it.
    BrowserOnly(Rule),
}

/// What a line is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Line {
    /// Empty, comment, header or directive.
    Skipped,
    /// Rules, warnings and errors.
    Items(Vec<Item>),
}

/// Request types urlfilter knows; their negations are allowed in `dns` rules.
const URLFILTER_TYPES: &[&str] = &[
    "script",
    "stylesheet",
    "subdocument",
    "object",
    "image",
    "xmlhttprequest",
    "media",
    "font",
    "websocket",
    "ping",
    "other",
];

/// Modifiers browsers (uBlock Origin, ABP, AdGuard) know that make a rule `browser`.
const BROWSER_MODIFIERS: &[&str] = &[
    "script",
    "stylesheet",
    "subdocument",
    "object",
    "object-subrequest",
    "image",
    "xmlhttprequest",
    "media",
    "font",
    "websocket",
    "webrtc",
    "ping",
    "beacon",
    "other",
    "document",
    "doc",
    "popup",
    "popunder",
    "third-party",
    "first-party",
    "3p",
    "1p",
    "strict1p",
    "strict3p",
    "strict-first-party",
    "strict-third-party",
    "all",
    "domain",
    "from",
    "to",
    "csp",
    "redirect",
    "redirect-rule",
    "removeparam",
    "queryprune",
    "rewrite",
    "empty",
    "mp4",
    "inline-script",
    "inline-font",
    "xhr",
    "frame",
    "css",
    "ehide",
    "elemhide",
    "ghide",
    "generichide",
    "shide",
    "specifichide",
    "genericblock",
    "header",
    "method",
    "permissions",
    "cname",
    "ipaddress",
    "uritransform",
    "urltransform",
    "urlskip",
    "match-case",
    "sitekey",
    "reason",
    "_",
];

/// Options only AdGuard reads: uBlock Origin can't, so a rule with one is dropped and counted
/// (rules.md §2, with `$replace`).
const ADGUARD_ONLY_MODIFIERS: &[&str] = &[
    "replace",
    "cookie",
    "network",
    "app",
    "jsinject",
    "urlblock",
    "content",
    "extension",
    "stealth",
    "removeheader",
    "hls",
    "jsonprune",
    "xmlprune",
    "referrerpolicy",
];

/// Classifies one line of an `adblock` feed. `in_conditional` is true between `!#if` and its
/// `!#endif`; directives themselves are skipped here and tracked by the caller.
pub fn classify_adblock_line(line: &str, in_conditional: bool) -> Line {
    classify_adblock_with(line, in_conditional, ReadOptions::default())
}

pub(crate) fn classify_adblock_with(line: &str, in_conditional: bool, read: ReadOptions) -> Line {
    let strict = read.strict_hostnames;
    let line = line.trim();
    if line.is_empty() {
        return Line::Skipped;
    }
    if comment_body(Format::Adblock, line).is_some() {
        return Line::Skipped;
    }
    // Before all else, since the note may hold cosmetic syntax.
    let line = strip_plain_note(line);
    let header = line.starts_with('[') && line.ends_with(']') && !line.contains('$');
    if header && bracketed_ip(line).is_none() {
        return Line::Skipped;
    }
    // `## heading` too, which may be a cosmetic rule with a type selector by its form.
    if is_adguard_comment(line) || crate::detect::is_hash_heading(line) {
        return Line::Skipped;
    }
    let line = strip_note(line);
    // 1. Cosmetic (urlfilter tries these first). The `$$` of `(^|\.)example\.com$$badfilter` is the end of a regex
    // and the start of its option.
    let cancels_regex = line.strip_suffix("$badfilter").is_some_and(|rule| {
        crate::bare::domain_regex(rule.strip_prefix("@@").unwrap_or(rule), strict).is_some()
    });
    if !cancels_regex && let Some(c) = browser::parse_cosmetic(line) {
        let item = match c {
            CosmeticParse::AdguardOnly => Item::Warning {
                rule_type: Some(RuleType::Browser),
                reason: WarnReason::AdguardOnly,
            },
            CosmeticParse::Invalid => Item::Error(ErrorReason::Syntax),
            CosmeticParse::Rule(ref r)
                if r.domains.iter().any(|d| invalid_domain_operand(&d.name, strict)) =>
            {
                Item::Error(ErrorReason::BadName)
            }
            CosmeticParse::Rule(_) if in_conditional => Item::Warning {
                rule_type: Some(RuleType::Browser),
                reason: WarnReason::Conditional,
            },
            CosmeticParse::Rule(r) => Item::Rule(browser_rule(r.kind, line)),
        };
        return Line::Items(vec![item]);
    }
    // 2. An address or a CIDR block by itself: as text it would match inside other addresses and
    // names.
    if let Some(range) = bare_ip(line) {
        return Line::Items(vec![bare_ip_item(ip_indicator(range), read.bare_ips)]);
    }
    // 3. Host rule (hosts line or a single valid host name).
    if let Some(items) = host_rule_items(line, read, DomainsAs::Exact) {
        return Line::Items(items);
    }
    let line = strip_end_comment(line);
    // 4. A wildcard hostname or a domain's regex by itself.
    if let Some(item) = bare_form_item(line, read) {
        return Line::Items(vec![item]);
    }
    // Its exception. Browsers read a wildcard as AdGuard's and an address as part of a URL, but no regex
    // without slashes.
    if let Some(rule) = bare_exception(line, read) {
        let browser = !in_conditional && rule.key_kind() != Kind::Name;
        let browser = browser.then(|| browser_rule(Kind::Network, line));
        return Line::Items(std::iter::once(rule).chain(browser).map(Item::Rule).collect());
    }
    // 5. Network rule, without an end-of-line comment.
    let mut more = None;
    let item = classify_network_inner(line, in_conditional, false, read, &mut more);
    if more.is_none() && matches!(item, Item::Rule(_)) && is_range_exception(line) {
        more = Some(Item::Notice(NoticeReason::RangeException));
    }
    Line::Items(std::iter::once(item).chain(more).collect())
}

/// `||host^` or `@@||host^`, with `$important` or not, without the `!--` note after it:
/// `||x.example^ !-- note` is `||x.example^`. The marker stands by itself, with whitespace before it
/// and whitespace or nothing after it. Every other line is returned whole
/// (`crates/picket-rules/PARITY.md`).
fn strip_note(line: &str) -> &str {
    let Some((rule, rest)) = line.split_once([' ', '\t']) else {
        return line;
    };
    let note = rest.trim_start_matches([' ', '\t']).strip_prefix("!--");
    if !note.is_some_and(|n| n.is_empty() || n.starts_with([' ', '\t'])) {
        return line;
    }
    let host = rule
        .strip_prefix("@@")
        .unwrap_or(rule)
        .strip_prefix("||")
        .and_then(|r| r.strip_suffix("$important").unwrap_or(r).strip_suffix('^'));
    let named = |h: &str| crate::name::is_adguard_host_name(h) || crate::name::literal_ace(h).is_some();
    if host.is_some_and(|h| h.contains('.') && named(h)) {
        rule
    } else {
        line
    }
}

/// A value as Plain lists have it without the note after it: `ads.example ; note` is `ads.example`. One
/// Adblock rule makes an Adblock list of such lines. Every other line is returned whole.
pub(crate) fn strip_plain_note(line: &str) -> &str {
    if !line.contains(char::is_whitespace) {
        return line;
    }
    crate::detect::plain_value(line).unwrap_or(line)
}

/// A line of an Adblock list without the note that [`classify_adblock_with`] takes off: none in a cosmetic rule.
pub(crate) fn without_note(line: &str) -> &str {
    let line = strip_note(strip_plain_note(line));
    match browser::find_cosmetic_marker(line) {
        Some(_) => line,
        None => strip_end_comment(line),
    }
}

/// A network rule without its end-of-line comment: whitespace, `#`, then the rest of the line
/// (`||x^$badfilter  # note` is `||x^$badfilter`). A `#` with no whitespace before it is rule text
/// (`||x^#y`). urlfilter rejects such lines; Picket reads them as uBlock Origin does
/// (`crates/picket-rules/PARITY.md`).
pub fn strip_end_comment(line: &str) -> &str {
    // A `/…/` regex pattern may hold ` #`: search for a comment only after its closing `/`.
    let (prefix_len, rule) = match line.strip_prefix("@@") {
        Some(rest) => (2usize, rest),
        None => (0usize, line),
    };
    let after = regex_close(rule).map_or(0, |close| prefix_len.saturating_add(close));
    line.match_indices('#')
        .filter(|(i, _)| *i > after)
        .map(|(i, _)| line.get(..i).unwrap_or(line))
        .find(|before| before.ends_with([' ', '\t']))
        .map_or(line, str::trim_end)
}

/// Byte index in `rule` of the closing `/` of a `/…/` regex pattern, or `None` when `rule` is
/// not a regex rule: its first unescaped `/` outside `[…]`, if the line ends there or `$` (options), or
/// whitespace and `#` (an end-of-line comment) follow. A regex for URLs (`/^https://…/`) may hold more
/// slashes: the first that such an end follows closes it.
fn regex_close(rule: &str) -> Option<usize> {
    let is_closing = |close: &usize| {
        let tail = rule.get(close.saturating_add(1)..).unwrap_or("");
        tail.is_empty()
            || tail.starts_with('$')
            || (tail.starts_with([' ', '\t']) && tail.trim_start_matches([' ', '\t']).starts_with('#'))
    };
    let slashes = if rule.starts_with("/^http") { usize::MAX } else { 1 };
    adguard::regex_slashes(rule).take(slashes).find(is_closing)
}

/// urlfilter `isComment`: `!…`, or `#…` that isn't a cosmetic rule without domains.
pub(crate) fn is_adguard_comment(line: &str) -> bool {
    if line.starts_with('!') {
        return true;
    }
    if !line.starts_with('#') {
        return false;
    }
    if line.len() == 1 {
        return true;
    }
    ![
        "##", "#@#", "#?#", "#@?#", "#$#", "#@$#", "#$?#", "#@$?#", "#%#", "#@%#",
    ]
    .iter()
    .any(|m| line.starts_with(m))
}

fn browser_rule(kind: Kind, text: &str) -> Rule {
    Rule {
        rule_type: RuleType::Browser,
        kind,
        key: text.to_string(),
        flags: Flags::NONE,
        spec: RuleSpec::default(),
    }
}

/// True for the addresses whose hosts lines block (feeds.md §4): `0.0.0.0`, `127.0.0.1`, `::`.
pub fn is_block_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_unspecified() || v4.octets() == [127, 0, 0, 1],
        IpAddr::V6(v6) => v6.is_unspecified(),
    }
}

/// The names a hosts file gives the computer it is on, and the groups that computer is in.
const LOCAL_NAMES: &[&str] = &[
    "local",
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "ip6-localnet",
    "ip6-mcastprefix",
    "ip6-allnodes",
    "ip6-allrouters",
    "ip6-allhosts",
];

/// True for a hosts row that is about the computer the file is on, not about a site to block.
fn is_local_row(ip: IpAddr, name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    LOCAL_NAMES.iter().any(|l| name.eq_ignore_ascii_case(l))
        || (ip == IpAddr::V4(Ipv4Addr::UNSPECIFIED) && name == "0.0.0.0")
}

/// True for the addresses whose rows block in a list of this origin. The ones only a downloaded
/// list blocks with are mappings where a person writes them (`127.0.0.2 printer.lan`).
fn is_sinkhole(ip: IpAddr, read: ReadOptions) -> bool {
    is_block_address(ip)
        || (read.downloaded && (ip.is_loopback() || ip == IpAddr::V4(Ipv4Addr::new(0, 0, 0, 1))))
}

/// The address of a hosts row; `0` is short for `0.0.0.0`.
fn hosts_address(token: &str) -> Option<IpAddr> {
    if token == "0" {
        return Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    }
    parse_go_ip(token)
}

/// The line of an entry of a downloaded `adblock` or `hosts` list as any such list reads it: a row
/// may block there with an address that is a mapping in a list a person writes ([`is_sinkhole`]).
pub fn portable_line(format: Format, line: &str) -> Cow<'_, str> {
    let downloaded = ReadOptions {
        downloaded: true,
        ..ReadOptions::default()
    };
    // An address by itself, with a note.
    let row = if format == Format::Adblock {
        strip_plain_note(line)
    } else {
        line
    };
    if let Some((address, mut names)) = hosts_line_names(row)
        && hosts_address(address).is_some_and(|ip| is_sinkhole(ip, downloaded) && !is_block_address(ip))
        && let (Some(name), None) = (names.next(), names.next())
    {
        return Cow::Owned(format!("0.0.0.0 {name}"));
    }
    Cow::Borrowed(line)
}

/// A host rule's tokens: its address and names, or a single name. The comment stripping cuts the
/// line one byte before the first `#` (`ruleText[0 : commentIndex-1]`), as AdGuard does.
pub(crate) fn host_rule_tokens(line: &str) -> impl Iterator<Item = &str> {
    let mut text = line;
    if let Some(idx) = line.find('#')
        && idx > 0
    {
        let cut = idx.saturating_sub(1);
        text = line.get(..cut).unwrap_or_else(|| line.get(..idx).unwrap_or(""));
    }
    text.split([' ', '\t']).filter(|t| !t.is_empty())
}

/// The address of a hosts line and its names as written, one for each item of
/// [`host_rule_items`]. `None` when the line doesn't start with an address.
pub(crate) fn hosts_line_names(line: &str) -> Option<(&str, impl Iterator<Item = &str>)> {
    let mut tokens = host_rule_tokens(line);
    let address = tokens.next().filter(|t| hosts_address(t).is_some())?;
    Some((address, tokens))
}

/// The addresses of a line that is only an address, in brackets or not, or a CIDR block. `1.2.3.4^`, `10.10.34.*` and
/// an address with a zone are patterns.
pub(crate) fn bare_ip(line: &str) -> Option<IpRange> {
    // Not as a hosts line is cut (one byte before its `#`): that takes a digit off the address.
    let text = strip_end_comment(line);
    (!text.contains([' ', '\t', '%']))
        .then(|| bracketed_ip(text).or_else(|| IpRange::parse(text)))
        .flatten()
}

/// The address of `[2001:db8::1]`, without a port or a zone.
pub(crate) fn bracketed_ip(text: &str) -> Option<IpRange> {
    let ip: std::net::Ipv6Addr = text.strip_prefix('[')?.strip_suffix(']')?.parse().ok()?;
    Some(IpRange::single(canonical_ip(IpAddr::V6(ip))))
}

/// The rule of a bare address, unless the feed ignores those.
pub(crate) fn bare_ip_item(rule: Rule, bare_ips: BareIps) -> Item {
    match bare_ips {
        BareIps::Keep => Item::Rule(rule),
        BareIps::Ignore => Item::Warning {
            rule_type: Some(RuleType::Ip),
            reason: WarnReason::BareIp,
        },
    }
}

/// The rule of a bare name, or of `*.name`, with the coverage the feed gives those: with
/// `subdomains` a name covers what is below it, and `*.name` the name too.
pub(crate) fn bare_name_item(mut rule: Rule, domains_as: DomainsAs) -> Item {
    if domains_as == DomainsAs::Subdomains
        && crate::name::covers_subdomains(&crate::name::reverse_dotted(&rule.key))
    {
        rule.flags |= Flags::B_EXACT | Flags::B_SUBS;
    }
    Item::Rule(rule)
}

/// A line of an Adblock list that is only `*.name`, a hostname glob, a domain's regex, or an address or a
/// CIDR block that [`bare_ip_item`] doesn't judge. With `$badfilter` it cancels that rule, which the compiler
/// looks for under the same key. `*.name` has to end in a known public suffix: `*.min.js` is part of a URL.
fn bare_form_item(line: &str, read: ReadOptions) -> Option<Item> {
    let (text, cancels) = match line.strip_suffix("$badfilter") {
        Some(text) => (text, true),
        None => (line, false),
    };
    let below = || {
        let name = block_name(text.strip_prefix("*.")?, read).ok()?;
        let known = crate::psl::bundled()
            .trie()
            .public_suffix_match(name.as_str())
            .known;
        let rule = name_rule(&name, Flags::B_SUBS, RuleSpec::default());
        match bare_name_item(rule, read.domains_as) {
            Item::Rule(rule) if known && !text.ends_with('.') => Some(rule),
            _ => None,
        }
    };
    let address = bare_ip(text).map(ip_indicator);
    let Some(mut rule) = address.or_else(|| crate::bare::rule(text, read)).or_else(below) else {
        return crate::bare::is_undelimited_regex(text).then_some(Item::Warning {
            rule_type: Some(RuleType::Dns),
            reason: WarnReason::BareRegex,
        });
    };
    // An address is known by its key, as on a line by itself.
    if rule.kind != Kind::IpRange {
        rule.spec.pattern = Some(text.to_string());
    }
    if cancels {
        rule.spec.target = Some(rule.kind);
        rule.kind = Kind::Badfilter;
    }
    Some(Item::Rule(rule))
}

/// The DNS or IP rule of `@@ads*.example.com`, `@@(^|\.)example\.com$` and `@@[2001:db8::1]`, with `$badfilter`
/// or not: an exception of that [`bare_form_item`], which lifts the block written like it. `@@*.name` and
/// `@@192.0.2.1` lift theirs as AdGuard's text, and stay that. `@@192.0.2.0/24` stays a browser rule: Core's
/// compiler knows no exception of a range.
fn bare_exception(line: &str, read: ReadOptions) -> Option<Rule> {
    let text = line.strip_prefix("@@")?;
    match bare_form_item(text, read)? {
        Item::Rule(mut rule)
            if !text.starts_with("*.")
                && rule.ip_range().is_none_or(|ip| text.starts_with('[') && !ip.v4) =>
        {
            rule.flags = rule.flags.as_exception();
            Some(rule)
        }
        _ => None,
    }
}

/// True for an exception of a CIDR block, with or without anchors, that is meant for DNS: `@@192.0.2.0/24`,
/// `@@||192.0.2.0/24^$important`. With options for browsers it is part of a URL.
pub fn is_range_exception(line: &str) -> bool {
    if !line.starts_with("@@") {
        return false;
    }
    adguard::split_network(strip_end_comment(line)).is_some_and(|rule| {
        let range = rule.pattern.trim_start_matches('|').trim_end_matches(['^', '|']);
        range.contains('/')
            && IpRange::parse(range).is_some()
            && matches!(read_options(&rule.options, false), OptionsOutcome::Dns(opts) if !opts.badfilter)
    })
}

/// urlfilter `NewHostRule`. `None` when the line isn't a host rule. `rows`: how the blocked names
/// of a line with an address match.
pub(crate) fn host_rule_items(line: &str, read: ReadOptions, rows: DomainsAs) -> Option<Vec<Item>> {
    let strict = read.strict_hostnames;
    let mut tokens = host_rule_tokens(line);
    let first = tokens.next()?;
    let rest: Vec<&str> = tokens.collect();
    if rest.is_empty() {
        // One token: a host rule if it passes AdGuard's host-name check (rules.md §3), checked on
        // the A-label, lowercase form. A trailing dot fails that check, so such a line stays a
        // pattern (`ads.` is a fragment, not the name `ads`); only keyed forms strip it (§1).
        if first.ends_with('.') {
            return None;
        }
        if !crate::name::literal_shape(first) {
            return None;
        }
        // urlfilter reads a name with an `_` or an outer `-` as text to find anywhere in a name.
        let literal = !is_adguard_host_name(first)
            && RuleName::parse(first)
                .is_ok_and(|n| !is_adguard_host_name(n.as_str()) && crate::name::is_dns_literal(n.as_str()));
        if strict && !literal && !bare_hostname_candidate(first) {
            return None;
        }
        let name = match RuleName::parse_with(first, strict) {
            Ok(name) => name,
            Err(e) if crate::name::hostname_error(first, &e) => {
                return Some(vec![match block_name(first, read) {
                    Ok(name) => bare_name_item(
                        name_rule(&name, Flags::B_EXACT, RuleSpec::default()),
                        read.domains_as,
                    ),
                    Err(e) => refused_name(first, &e, read),
                }]);
            }
            Err(_) => return None,
        };
        if !literal && !is_adguard_host_name(name.as_str()) {
            return None;
        }
        let rule = name_rule(&name, Flags::B_EXACT, RuleSpec::default());
        return Some(vec![bare_name_item(rule, read.domains_as)]);
    }
    let ip = hosts_address(first)?;
    let item = |n: &&str| match hosts_name(ip, n, read) {
        Item::Rule(r) if r.kind == Kind::Name => bare_name_item(r, rows),
        item => item,
    };
    Some(rest.iter().map(item).collect())
}

/// The name of a block rule or an exception: normalised, or as written where `read` takes invalid
/// `xn--` labels.
pub(crate) fn block_name(text: &str, read: ReadOptions) -> Result<RuleName, NameError> {
    RuleName::parse_with(text, read.strict_hostnames).or_else(|e| {
        (e == NameError::Idna && read.literal_punycode && !read.strict_hostnames)
            .then(|| crate::name::literal_ace(text))
            .flatten()
            .ok_or(e)
    })
}

/// What a block of a name that [`block_name`] refuses is.
pub(crate) fn refused_name(text: &str, e: &NameError, read: ReadOptions) -> Item {
    if *e == NameError::Idna && !read.strict_hostnames && crate::name::literal_ace(text).is_some() {
        return Item::Warning {
            rule_type: Some(RuleType::Dns),
            reason: WarnReason::InvalidPunycode,
        };
    }
    Item::Error(ErrorReason::BadName)
}

/// One name of a hosts line.
fn hosts_name(ip: IpAddr, name: &str, read: ReadOptions) -> Item {
    if read.downloaded && is_local_row(ip, name) {
        return Item::Warning {
            rule_type: Some(RuleType::Dns),
            reason: WarnReason::LocalName,
        };
    }
    let blocks = is_sinkhole(ip, read);
    let (name, parsed) = if blocks {
        let name = crate::name::root_path_host(name).unwrap_or(name);
        (name, block_name(name, read))
    } else {
        (name, RuleName::parse_with(name, read.strict_hostnames))
    };
    let name = match parsed {
        Ok(n) => n,
        // Only bytes keys can't hold make a text rule; rules.md §1 rejects empty labels, names
        // over 253 bytes and failed IDN mappings.
        Err(NameError::BadByte(_)) if name.is_ascii() && name.len() <= MAX_NAME_LEN => {
            return hosts_text_rule(ip, name, blocks);
        }
        Err(e) if blocks => return refused_name(name, &e, read),
        Err(_) => return Item::Error(ErrorReason::BadName),
    };
    if blocks {
        Item::Rule(name_rule(&name, Flags::B_EXACT, RuleSpec::default()))
    } else {
        Item::Rule(Rule {
            rule_type: RuleType::Dns,
            kind: Kind::HostMapping,
            key: name.reversed(),
            flags: Flags::B_EXACT,
            spec: RuleSpec {
                hosts_ip: Some(ip),
                ..RuleSpec::default()
            },
        })
    }
}

/// A hosts-line name that isn't a key name (urlfilter's `NewHostRule` takes any token): AdGuard's
/// host rule matches exactly that text, which the pattern `|token|` does on the text form
/// (case-insensitively, as rules.md §1 lowercases rule names). An IPv6 address there blocks that
/// answer address, as AdGuard Home's answer check matches its text (rules.md §6). A token holding a
/// pattern mask (`*`, `^`, `|`) can't be written so and is a parse error. A mapping to an address
/// that doesn't block (`192.0.2.1 2001:db8::1`) is the same pattern carrying `hosts_ip`:
/// it answers the text name with its address, and an answer address it matches is blocked, as
/// AdGuard Home's response check does (rules.md §3, §6; review round 2, CC8).
fn hosts_text_rule(ip: IpAddr, token: &str, blocks: bool) -> Item {
    // rules.md §1 for rule text: one trailing dot stripped; empty labels rejected.
    let token = token.strip_suffix('.').unwrap_or(token);
    if token.is_empty() || token.split('.').any(str::is_empty) || token.contains(['*', '^', '|']) {
        return Item::Error(ErrorReason::BadName);
    }
    let hosts_ip = (!blocks).then_some(ip);
    let rule_type = if parse_go_ip(token).is_some() {
        RuleType::Ip
    } else {
        RuleType::Dns
    };
    Item::Rule(Rule {
        rule_type,
        kind: Kind::Pattern,
        key: format!("|{token}|"),
        flags: Flags::B_EXACT,
        spec: RuleSpec {
            host_rule: true,
            hosts_ip,
            ..RuleSpec::default()
        },
    })
}

pub(crate) fn name_rule(name: &RuleName, flags: Flags, spec: RuleSpec) -> Rule {
    Rule {
        rule_type: RuleType::Dns,
        kind: Kind::Name,
        key: name.reversed(),
        flags,
        spec,
    }
}

/// The DNS options of a network rule that passed the modifier check.
#[derive(Default)]
struct DnsOptions {
    important: bool,
    badfilter: bool,
    spec: RuleSpec,
    restricted: bool,
}

enum OptionsOutcome {
    BadName,
    Dns(DnsOptions),
    /// A browser rule; `restricted` when it has a restriction (urlfilter `hasNoRestrictions`:
    /// `$domain`, and the DNS ones; uBlock Origin's `from` and `to` are `$domain` forms).
    Browser {
        restricted: bool,
        /// Its options say that it blocks whole pages ([`page_options`]): these.
        page: Option<DnsOptions>,
    },
    /// `$network`, and maybe `$important` and `$badfilter`: an address by itself.
    Network(DnsOptions),
    Warn(WarnReason),
}

/// Browser options that restrict where a rule applies, for the too-wide check (rules.md §2).
const BROWSER_RESTRICTIONS: &[&str] = &["domain", "from", "to"];

enum OtherModifier<'a> {
    AdguardOnly,
    Unknown,
    NegatedType(&'a str),
    Browser { restricted: bool },
    BadName,
}

/// Options that DNS rules take, in lower case only.
const DNS_OPTIONS: &[&str] = &[
    "important",
    "badfilter",
    "dnstype",
    "dnsrewrite",
    "client",
    "ctag",
    "denyallow",
];

/// True for uBlock Origin's filler, an option of underscores only, which says nothing.
fn is_filler(option: &str) -> bool {
    !option.is_empty() && option.bytes().all(|b| b == b'_')
}

/// True when `options` has options and AdGuard or uBlock Origin know each, whatever their values.
pub(crate) fn are_known_options(options: &str) -> bool {
    let options = adguard::split_escaped(options, ',', '\\');
    !options.is_empty()
        && options.iter().all(|o| {
            let name = o
                .split_once('=')
                .filter(|(n, _)| !n.is_empty())
                .map_or(o.as_str(), |(n, _)| n);
            let bare = name.strip_prefix('~').unwrap_or(name);
            let lower = bare.to_ascii_lowercase();
            DNS_OPTIONS.contains(&name)
                || is_filler(bare)
                || BROWSER_MODIFIERS.contains(&lower.as_str())
                || ADGUARD_ONLY_MODIFIERS.contains(&lower.as_str())
        })
}

/// The options of a browser rule that blocks whole pages, when nothing else narrows it: `$all`,
/// `$document` and `$popup`, with `$important` and `$badfilter`. Beside the last two pages options,
/// uBlock Origin's `reason=` and filler say nothing about the rule.
fn page_options(options: &[String]) -> Option<BTreeSet<SourceOption>> {
    let mut from = BTreeSet::new();
    let mut remarks = false;
    for option in options {
        match option.to_ascii_lowercase().as_str() {
            "all" => from.insert(SourceOption::All),
            "document" | "doc" => from.insert(SourceOption::Document),
            "popup" => from.insert(SourceOption::Popup),
            _ if option == "important" || option == "badfilter" => true,
            _ if option.starts_with("reason=") || is_filler(option) => {
                remarks = true;
                true
            }
            _ => return None,
        };
    }
    (!from.is_empty() && !(remarks && is_all_alone(&from))).then_some(from)
}

/// True for the DNS rule of a rule with `$all` and neither `$document` nor `$popup`.
fn is_all_alone(from: &BTreeSet<SourceOption>) -> bool {
    from.iter().eq([&SourceOption::All])
}

/// Classify a modifier outside the DNS set, including urlfilter's negated resource types.
fn other_modifier<'a>(name: &'a str, value: &str, strict: bool) -> OtherModifier<'a> {
    let bare = name.strip_prefix('~').unwrap_or(name);
    let lower = bare.to_ascii_lowercase();
    if ADGUARD_ONLY_MODIFIERS.contains(&lower.as_str()) {
        return OtherModifier::AdguardOnly;
    }
    if name.starts_with('~') && URLFILTER_TYPES.contains(&bare) {
        return OtherModifier::NegatedType(bare);
    }
    if !BROWSER_MODIFIERS.contains(&lower.as_str()) && !is_filler(bare) {
        return OtherModifier::Unknown;
    }
    let restricted = !name.starts_with('~') && BROWSER_RESTRICTIONS.contains(&lower.as_str());
    if restricted
        && browser::split_domain_list(value, b'|')
            .into_iter()
            .any(|d| invalid_domain_operand(d, strict))
    {
        return OtherModifier::BadName;
    }
    OtherModifier::Browser { restricted }
}

/// Sorts the options of a network rule into DNS modifiers, browser modifiers and unknown ones.
fn read_options(options: &str, strict: bool) -> OptionsOutcome {
    let mut d = DnsOptions::default();
    let mut browser = false;
    let mut browser_restricted = false;
    let mut unknown = false;
    let mut adguard_only = false;
    let mut invalid = None;
    let options = adguard::split_escaped(options, ',', '\\');
    for opt in &options {
        let (name, value) = opt
            .split_once('=')
            .filter(|(n, _)| !n.is_empty())
            .unwrap_or((opt, ""));
        match name {
            "important" => d.important = true,
            "badfilter" => d.badfilter = true,
            "dnstype" => match DnsTypeCond::parse(value) {
                Some(c) => {
                    d.spec.dnstype = Some(c);
                    d.restricted = true;
                }
                None => invalid = invalid.or(Some(WarnReason::InvalidModifierValue)),
            },
            "dnsrewrite" => match parse_dnsrewrite_with(value, strict) {
                Err(_) => return OptionsOutcome::BadName,
                Ok(Some(r)) => d.spec.dnsrewrite = Some(r),
                Ok(None) => invalid = invalid.or(Some(WarnReason::InvalidModifierValue)),
            },
            "client" => match ClientCond::parse(value) {
                Some(c) => {
                    d.spec.client = Some(c);
                    d.restricted = true;
                }
                None => invalid = invalid.or(Some(WarnReason::InvalidModifierValue)),
            },
            "ctag" => match TagCond::parse(value) {
                Some(c) => {
                    d.spec.ctag = Some(c);
                    d.restricted = true;
                }
                None => invalid = invalid.or(Some(WarnReason::InvalidModifierValue)),
            },
            "denyallow" => match parse_denyallow_with(value, strict) {
                Ok((names, entities)) => {
                    d.spec.denyallow = names;
                    d.spec.denyallow_entities = entities;
                    d.restricted = true;
                }
                Err(DenyallowError::BadName) => return OptionsOutcome::BadName,
                Err(DenyallowError::Invalid) => invalid = invalid.or(Some(WarnReason::InvalidModifierValue)),
            },
            n => match other_modifier(n, value, strict) {
                OtherModifier::AdguardOnly => adguard_only = true,
                OtherModifier::Unknown => unknown = true,
                OtherModifier::BadName => return OptionsOutcome::BadName,
                OtherModifier::NegatedType(t) => d.spec.not_types.push(t.to_owned()),
                OtherModifier::Browser { restricted } => {
                    browser = true;
                    browser_restricted |= restricted;
                }
            },
        }
    }
    let only_network = || {
        options
            .iter()
            .all(|o| matches!(o.as_str(), "network" | "important" | "badfilter"))
    };
    if adguard_only && !unknown && only_network() {
        d.spec.from_options.insert(SourceOption::Network);
        return OptionsOutcome::Network(d);
    }
    if adguard_only {
        return OptionsOutcome::Warn(WarnReason::AdguardOnly);
    }
    if unknown {
        return OptionsOutcome::Warn(WarnReason::UnknownModifier);
    }
    if browser {
        let restricted = browser_restricted || d.restricted;
        let page = page_options(&options).map(|from| {
            d.spec.from_options = from;
            d
        });
        return OptionsOutcome::Browser { restricted, page };
    }
    if let Some(w) = invalid {
        return OptionsOutcome::Warn(w);
    }
    d.spec.not_types.sort();
    d.spec.not_types.dedup();
    OptionsOutcome::Dns(d)
}

/// The rule of a `/regex/` from a format other than `adblock`, whose regexes are meant for names: read
/// as it is, whatever it can match.
pub(crate) fn name_regex(text: &str, strict_hostnames: bool) -> Item {
    let read = ReadOptions {
        strict_hostnames,
        ..ReadOptions::default()
    };
    classify_network_inner(text, false, true, read, &mut None)
}

// URL authority ends at a path, query or fragment. Adblock also has its own anchors.
const HOST_END: [char; 6] = ['^', '/', ':', '|', '?', '#'];

/// The literal hostname portion of an Adblock pattern. Empty for patterns without a host.
fn literal_operand(pattern: &str) -> &str {
    let anchored = pattern.strip_prefix("||").or_else(|| pattern.strip_prefix('|'));
    let operand = anchored.unwrap_or(pattern);
    let operand = operand.strip_prefix("*.").unwrap_or(operand);
    if let Some((scheme, rest)) = operand.split_once("://")
        && scheme
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'.' | b'-'))
    {
        rest.split(HOST_END).next().unwrap_or_default()
    } else if anchored.is_some() {
        operand.split(HOST_END).next().unwrap_or_default()
    } else if let Some(name) = operand.strip_suffix('^') {
        name.strip_prefix('.').unwrap_or(name)
    } else if pattern.starts_with("*.") || bare_hostname_candidate(operand) {
        operand
    } else {
        ""
    }
}

/// True when `pattern` matches the host it names from its first label to its end (`||host^`,
/// `|https://host/`), and not a longer label that holds it (`host^`) or starts with it (`||host`).
fn is_bounded(pattern: &str) -> bool {
    let host = literal_operand(pattern);
    pattern.starts_with('|')
        && !host.is_empty()
        && pattern.split_once(host).is_some_and(|(_, end)| !end.is_empty())
}

/// The item of a rule whose pattern names a host that is refused; `blocks` for a block of the name.
fn refused_host(pattern: &str, blocks: bool, read: ReadOptions) -> Option<Item> {
    let host = literal_operand(pattern);
    invalid_literal(host, read).then(|| {
        if blocks {
            refused_name(host, &NameError::Idna, read)
        } else {
            Item::Error(ErrorReason::BadName)
        }
    })
}

/// What goes with a browser rule: the DNS rule of one that blocks whole pages, with the options `page`,
/// or a notice that it applies to most requests.
fn beside_browser_rule(
    pattern: &str,
    exception: bool,
    restricted: bool,
    page: Option<DnsOptions>,
    read: ReadOptions,
) -> Option<Item> {
    if !restricted && adguard::is_pattern_too_wide(pattern) {
        return Some(Item::Notice(NoticeReason::BroadBrowser));
    }
    let rule = page_rule(pattern, exception, page?, read)?;
    // An important exception undoes blocks of both kinds.
    let in_dns = match rule.is_important() {
        true => read.important_all_as_dns || exception && read.all_as_dns,
        false => read.all_as_dns,
    };
    Some(if in_dns {
        Item::Rule(rule)
    } else {
        Item::BrowserOnly(rule)
    })
}

/// The type of a pattern, `ip` when it is written as an address.
fn pattern_type(ip: bool) -> RuleType {
    if ip { RuleType::Ip } else { RuleType::Dns }
}

/// The options of a DNS rule, or the item of a rule that has others, with what goes with it in `more`.
fn dns_options(
    options: OptionsOutcome,
    text: &adguard::NetworkText,
    browser_item: impl Fn() -> Item,
    read: ReadOptions,
    more: &mut Option<Item>,
) -> Result<DnsOptions, Box<Item>> {
    Err(Box::new(match options {
        OptionsOutcome::Dns(d) => return Ok(d),
        OptionsOutcome::BadName => Item::Error(ErrorReason::BadName),
        // A browser rule is the browser blocker's to apply, however wide its pattern: kept, with
        // a notice when it applies to most requests (the too-wide drop is for DNS rules only).
        OptionsOutcome::Browser { restricted, page } => {
            let item = browser_item();
            if matches!(item, Item::Rule(_)) {
                *more = beside_browser_rule(&text.pattern, text.exception, restricted, page, read);
            }
            item
        }
        OptionsOutcome::Network(d) => {
            let address = (!text.exception)
                .then(|| network_address(&text.pattern, d))
                .flatten();
            address.map_or(
                Item::Warning {
                    rule_type: Some(RuleType::Browser),
                    reason: WarnReason::AdguardOnly,
                },
                Item::Rule,
            )
        }
        OptionsOutcome::Warn(reason) => Item::Warning {
            rule_type: (reason == WarnReason::AdguardOnly).then_some(RuleType::Browser),
            reason,
        },
    }))
}

/// The item of a network rule, and in `more` what goes with it: a notice, the DNS rule of a rule that
/// blocks whole pages or of an exception `@@||host/`, or the browser rule of text that names and URLs
/// can both hold. `for_names`: the text is meant for names, whatever it can match ([`name_regex`]).
fn classify_network_inner(
    line: &str,
    in_conditional: bool,
    for_names: bool,
    mut read: ReadOptions,
    more: &mut Option<Item>,
) -> Item {
    let strict = read.strict_hostnames;
    let browser_item = || {
        if in_conditional {
            Item::Warning {
                rule_type: Some(RuleType::Browser),
                reason: WarnReason::Conditional,
            }
        } else {
            Item::Rule(browser_rule(Kind::Network, line))
        }
    };
    let Some(text) = adguard::split_network(line) else {
        return Item::Error(ErrorReason::Syntax);
    };
    let mut options = read_options(&text.options, strict);
    // An exception with `$document` or `$popup` turns blocking off on the page, not for the name.
    if let OptionsOutcome::Browser { page, .. } = &mut options
        && text.exception
    {
        page.take_if(|d| !is_all_alone(&d.spec.from_options));
    }
    // A block of a whole site, or an exception to one: no redirect, nor what else a browser rule may
    // do. Only these may take the name as written: a block where the feed says so, and an exception of
    // the whole name always, since it lifts only what is blocked under that very name.
    let whole = match &options {
        OptionsOutcome::Dns(d) => d.spec.dnsrewrite.is_none(),
        OptionsOutcome::Browser { page, .. } => page.is_some(),
        _ => false,
    };
    let blocks = whole && !text.exception;
    read.literal_punycode = whole
        && match text.exception {
            true => is_bounded(&text.pattern),
            false => read.literal_punycode,
        };
    // Check the host before options can reclassify the rule or a path becomes a pattern.
    if let Some(item) = refused_host(&text.pattern, blocks, read) {
        return item;
    }
    let opts = match dns_options(options, &text, browser_item, read, more) {
        Ok(opts) => opts,
        Err(item) => return *item,
    };
    if adguard::is_pattern_too_wide(&text.pattern) && !opts.restricted {
        return Item::Warning {
            rule_type: Some(RuleType::Dns),
            reason: WarnReason::TooWide,
        };
    }
    let pattern = adguard::normalize_pattern(&text.pattern);
    let site = whole.then(|| root_path_block(&pattern)).flatten();
    let form = analyse_pattern(
        site.as_deref().unwrap_or(&pattern),
        text.exception,
        for_names,
        read,
    );
    // A rewrite keeps to the text as written, since an answer must not reach more names.
    let rewrites = opts.spec.dnsrewrite.is_some();
    let Reading {
        form,
        text: read_text,
    } = if rewrites || for_names {
        Reading { form, text: None }
    } else {
        read_by_match(form, &pattern, text.exception, read)
    };
    let unusable = Item::Warning {
        rule_type: Some(RuleType::Dns),
        reason: WarnReason::Unusable,
    };
    let key_text = read_text.as_deref().unwrap_or(&pattern);
    let written = read_text.is_some().then(|| pattern_key(&pattern));
    let for_browsers = !rewrites && !for_names && !in_conditional && !opts.restricted;
    let in_browsers = for_browsers && may_match_urls(&form, key_text);
    if is_too_long(&form, key_text) {
        *more = in_browsers.then(browser_item);
        return Item::Warning {
            rule_type: Some(RuleType::Dns),
            reason: WarnReason::PatternTooLong { len: key_text.len() },
        };
    }
    let (rule_type, kind, key, flags, spec_pattern, extension) = match form {
        Form::BadName => return Item::Error(ErrorReason::BadName),
        Form::Browser => return browser_item(),
        // A browser reads no rule with the options of DNS rules.
        Form::NotInDns if opts.restricted => return unusable,
        Form::NotInDns => return browser_item(),
        Form::NoRule => return unusable,
        Form::Keyed {
            name,
            flags,
            extension,
        } => (
            RuleType::Dns,
            Kind::Name,
            name.reversed(),
            flags,
            Some(pattern_key(&pattern)),
            extension,
        ),
        Form::IpLiteral {
            range,
            flags,
            extension,
        } => (
            RuleType::Ip,
            Kind::IpLiteral,
            go_ip_string(range.first_ip()),
            flags,
            Some(pattern_key(&pattern)),
            extension,
        ),
        Form::IpAddress { range, extension } => (
            RuleType::Ip,
            Kind::IpRange,
            range.to_text(),
            Flags::B_EXACT,
            Some(pattern_key(&pattern)),
            extension,
        ),
        Form::Pattern { ip } => (
            pattern_type(ip),
            Kind::Pattern,
            pattern_key(key_text),
            Flags::B_EXACT,
            written,
            false,
        ),
        Form::Regex => (
            RuleType::Dns,
            Kind::Regex,
            pattern_key(key_text),
            Flags::B_EXACT,
            written,
            false,
        ),
    };
    // The protocol/port extension reads "block https://host" as "block host". A rewrite scoped to
    // one scheme or port would answer every protocol of the host with other records, which its
    // author didn't ask for and AdGuard Home never does: such a rule stays a browser rule, as a
    // path rule with `$dnsrewrite` does (#151).
    if extension && opts.spec.dnsrewrite.is_some() {
        return browser_item();
    }
    let mut flags = flags;
    if opts.important {
        flags = flags.with_important();
    }
    if text.exception {
        flags = flags.as_exception();
    }
    let mut spec = opts.spec;
    spec.extension = extension;
    // urlfilter: `matchesNothing: pattern == "^"`, on the pattern before `/*` normalisation.
    spec.matches_nothing = text.pattern == "^";
    let rule = if opts.badfilter {
        spec.target = Some(kind);
        spec.pattern = Some(spec_pattern.unwrap_or_else(|| key.clone()));
        Rule {
            rule_type,
            kind: Kind::Badfilter,
            key,
            flags,
            spec,
        }
    } else {
        spec.pattern = spec_pattern;
        Rule {
            rule_type,
            kind,
            key,
            flags,
            spec,
        }
    };
    // `@@||host/` lifts what browsers block of the site as well. For some browsers alone that rule is
    // dropped, with a warning; the DNS rule counts, as the block's does.
    if text.exception && site.is_some() {
        *more = Some(Item::Rule(rule));
        return browser_item();
    }
    if in_browsers {
        *more = Some(browser_item());
    }
    Item::Rule(rule)
}

/// True for a pattern or regex that is longer than one may be.
fn is_too_long(form: &Form, text: &str) -> bool {
    matches!(form, Form::Pattern { .. } | Form::Regex) && text.len() > MAX_PATTERN_LEN
}

/// True for a DNS pattern that may be meant for URLs too: open text, and a regex that is too long to work
/// out whether it can match a name.
fn may_match_urls(form: &Form, text: &str) -> bool {
    match form {
        Form::Pattern { ip } => !ip && is_open_text(text),
        Form::Regex => is_too_long(form, text),
        _ => false,
    }
}

/// How a DNS pattern is read by what it can match.
struct Reading {
    form: Form,
    /// The text it is read as, when that isn't the one written.
    text: Option<String>,
}

/// The reading of a rule that `form` says of `pattern` alone. Forms with a key keep it; other text is
/// a name, an address or a pattern by what it can match, or no DNS rule
/// (`docs/hostname-policy.md`, "Which rules go where").
fn read_by_match(form: Form, pattern: &str, exception: bool, read: ReadOptions) -> Reading {
    let as_written = |form| Reading { form, text: None };
    let ip = match form {
        Form::Browser if !exception => return as_written(http_host(pattern, read).unwrap_or(form)),
        Form::Regex => {
            let text = reading::without_scheme(pattern);
            let form = if text.is_some() || reading::can_match_dns(pattern) {
                Form::Regex
            } else {
                Form::NotInDns
            };
            return Reading { form, text };
        }
        Form::Pattern { ip } => ip,
        form => return as_written(form),
    };
    let host = pattern
        .strip_prefix("||")
        .map(|h| h.strip_suffix('^').unwrap_or(h));
    if let Some(range) = host.and_then(bracketed_ip) {
        // `@@||[::ffff:192.0.2.1]^` is `@@|192.0.2.1^`, which lifts a block by the address's key too.
        return as_written(if exception && range.v4 {
            Form::IpLiteral {
                range,
                flags: Flags::B_EXACT,
                extension: false,
            }
        } else {
            Form::IpAddress {
                range,
                extension: false,
            }
        });
    }
    let text = reading::host_start_as_label_start(pattern);
    let moved = text.as_deref().unwrap_or(pattern);
    let whole_name = reading::open_ended_host(moved)
        .and_then(|host| keyable_name(host, read).ok())
        .filter(|name| reading::is_complete_name(name.as_str()));
    let form = if let Some(name) = whole_name {
        Form::Keyed {
            name,
            flags: Flags::B_EXACT | Flags::B_SUBS,
            extension: false,
        }
    } else if reading::is_no_rule(moved) {
        Form::NoRule
    } else if !reading::can_match_dns(moved) {
        Form::NotInDns
    } else {
        Form::Pattern {
            ip: ip || (text.is_some() && ip_literal_form(moved).is_some()),
        }
    };
    Reading { form, text }
}

/// `|http://host^` and the other forms of a whole site: the host exactly, as with `https`
/// ([`extension_form`]). The host is a complete name or an address.
fn http_host(pattern: &str, read: ReadOptions) -> Option<Form> {
    let url = parse_url_form(pattern).filter(|u| u.scheme.as_deref() == Some("http"))?;
    extension_form(&url, read).filter(|form| match form {
        Form::Keyed { name, .. } => reading::is_complete_name(name.as_str()),
        _ => true,
    })
}

/// True for text without an anchor or an end, which a URL can hold as well as a name.
fn is_open_text(pattern: &str) -> bool {
    !pattern.starts_with('|') && !pattern.ends_with(['^', '|']) && !pattern.contains(':')
}

/// The rule of `address$network`, with or without anchors and a port: AdGuard blocks connections to
/// it. An IPv4 address only.
fn network_address(pattern: &str, opts: DnsOptions) -> Option<Rule> {
    let host = pattern.trim_start_matches('|');
    let host = host.strip_suffix('^').unwrap_or(host);
    let host = match host.split_once(':') {
        Some((host, port)) => port.parse::<u16>().ok().map(|_| host)?,
        None => host,
    };
    let ip: Ipv4Addr = host.parse().ok()?;
    let flags = Flags::B_EXACT;
    let mut spec = opts.spec;
    spec.pattern = Some(pattern_key(pattern));
    spec.target = opts.badfilter.then_some(Kind::IpLiteral);
    Some(Rule {
        rule_type: RuleType::Ip,
        kind: if opts.badfilter {
            Kind::Badfilter
        } else {
            Kind::IpLiteral
        },
        key: ip.to_string(),
        flags: if opts.important {
            flags.with_important()
        } else {
            flags
        },
        spec,
    })
}

/// `||host/` as `||host^`: every URL of a site starts with that slash. Its text stays the rule's
/// pattern, so a `$badfilter` still names the rule it is about.
fn root_path_block(pattern: &str) -> Option<String> {
    let host = crate::name::root_path_host(pattern.strip_prefix("||")?)?;
    Some(format!("||{host}^"))
}

/// True for a line with DNS options or none that is read as a DNS rule and a browser rule: `@@||host/`,
/// and text that names and URLs can both hold.
pub(crate) fn is_read_twice(text: &adguard::NetworkText) -> bool {
    let OptionsOutcome::Dns(opts) = read_options(&text.options, false) else {
        return false;
    };
    let pattern = adguard::normalize_pattern(&text.pattern);
    let read = ReadOptions::default();
    let both = || {
        let form = analyse_pattern(&pattern, text.exception, false, read);
        let reading = read_by_match(form, &pattern, text.exception, read);
        matches!(reading.form, Form::Pattern { ip: false })
            && is_open_text(reading.text.as_deref().unwrap_or(&pattern))
    };
    opts.spec.dnsrewrite.is_none()
        && (text.exception && root_path_block(&pattern).is_some()
            || !opts.restricted && is_open_text(&pattern) && both())
}

/// The DNS rule of a rule that blocks whole pages, when its pattern is a name and nothing more:
/// `||name^` or `||name/`, and with `$document` or `$popup` also `||name` and `||name^|`. Never an ICANN
/// public suffix (`||com^$all`) or a name with only such suffixes below it (`||np^$all`,
/// `||sch.uk^$all`), and with those two no private suffix either.
fn page_rule(pattern: &str, exception: bool, opts: DnsOptions, read: ReadOptions) -> Option<Rule> {
    let all_alone = is_all_alone(&opts.spec.from_options);
    let open = || {
        let host = reading::open_ended_host(pattern).filter(|_| !all_alone)?;
        let name = keyable_name(host, read).ok()?;
        reading::is_complete_name(name.as_str()).then_some(host)
    };
    let site = root_path_block(pattern).or_else(|| open().map(|host| format!("||{host}^")));
    let name = site.as_deref().unwrap_or(pattern);
    let Form::Keyed {
        name,
        flags,
        extension: false,
    } = analyse_pattern(name.strip_prefix("||").map(|_| name)?, false, false, read)
    else {
        return None;
    };
    let list = crate::psl::bundled();
    if list.is_icann_wildcard_parent(name.as_str()) {
        return None;
    }
    match list.public_suffix_section(name.as_str()) {
        Some(icann) if icann || !all_alone => return None,
        _ => {}
    }
    let flags = if opts.important {
        flags.with_important()
    } else {
        flags
    };
    Some(Rule {
        rule_type: RuleType::Dns,
        kind: if opts.badfilter {
            Kind::Badfilter
        } else {
            Kind::Name
        },
        key: name.reversed(),
        flags: if exception { flags.as_exception() } else { flags },
        spec: RuleSpec {
            pattern: Some(pattern_key(pattern)),
            target: opts.badfilter.then_some(Kind::Name),
            from_options: opts.spec.from_options,
            ..RuleSpec::default()
        },
    })
}

/// The key text of a pattern: the pattern as urlfilter keeps it (`/*` → `^`), case kept. Matching
/// is case-insensitive either way, but urlfilter's `negatesBadfilter` compares the text as
/// written (`r.pattern != other.pattern`), so `||Example.org^$badfilter` doesn't remove
/// `||example.org^` (rules.md §3).
fn pattern_key(pattern: &str) -> String {
    pattern.to_string()
}

/// What a (normalised) DNS pattern is.
enum Form {
    BadName,
    /// Folds into a key (rules.md §3) or a protocol/port extension form (rules.md §2).
    Keyed {
        name: RuleName,
        flags: Flags,
        extension: bool,
    },
    /// `||a.b.c.d^` / `|a.b.c.d^` (or an extension form on an IPv4 host).
    IpLiteral {
        range: IpRange,
        flags: Flags,
        extension: bool,
    },
    /// A bracketed IPv6 host (`||[2001:db8::1]^`), or an extension form on one
    /// (`|https://[2001:db8::1]^`): an IP rule for that address, as an IPv4 host's form is.
    IpAddress {
        range: IpRange,
        extension: bool,
    },
    /// A wildcard pattern; `ip` when it is an IP literal kept as a pattern (IPv6, other forms).
    Pattern {
        ip: bool,
    },
    /// `/regex/`.
    Regex,
    /// Not applicable to DNS: a URL path, or an exception with another scheme or a port.
    Browser,
    /// Text or a regex that matches no name and no address, but may match a URL.
    NotInDns,
    /// Text that is no rule.
    NoRule,
}

/// The forms that fold into a key: a name between an anchor and `^`.
fn keyed_form(p: &str, read: ReadOptions) -> Option<Form> {
    for (prefix, flags) in [
        ("||", Flags::B_EXACT | Flags::B_SUBS),
        ("|", Flags::B_EXACT),
        ("://", Flags::B_EXACT),
        ("*.", Flags::B_SUBS),
        (".", Flags::B_SUBS),
    ] {
        if let Some(d) = p.strip_prefix(prefix).and_then(|r| r.strip_suffix('^')) {
            match keyable_name(d, read) {
                Err(e) if crate::name::literal_shape(d) && crate::name::hostname_error(d, &e) => {
                    return Some(Form::BadName);
                }
                Err(_) => {}
                // The start of an address (`||10.10.34.^`), not the name `10.10.34`, below which are the
                // addresses that end so. No address has a separator after a dot.
                Ok(name) if d.ends_with('.') && starts_address(&name) => {
                    return Some(Form::NotInDns);
                }
                Ok(name) => {
                    return Some(Form::Keyed {
                        name,
                        flags,
                        extension: false,
                    });
                }
            }
        }
    }
    None
}

/// True for up to three labels of digits (`10.10.34`).
fn starts_address(name: &RuleName) -> bool {
    name.label_count() < 4 && name.as_str().bytes().all(|b| b.is_ascii_digit() || b == b'.')
}

fn analyse_pattern(p: &str, exception: bool, for_names: bool, read: ReadOptions) -> Form {
    // `/regex/` rules run on the name's text form; one that can't match any is a browser rule
    // ([`read_by_match`]).
    if adguard::is_regex_pattern(p) {
        return Form::Regex;
    }
    // IP literals.
    if let Some(f) = ip_literal_form(p) {
        return f;
    }
    // Protocol/port forms.
    if let Some(u) = parse_url_form(p) {
        if invalid_literal(&u.host, read) {
            return Form::BadName;
        }
        let other_scheme = u
            .scheme
            .as_deref()
            .is_some_and(|s| !s.is_empty() && !s.eq_ignore_ascii_case("http"));
        if other_scheme || u.port {
            if exception {
                return Form::Browser;
            }
            if let Some(f) = extension_form(&u, read) {
                return f;
            }
            return Form::Browser;
        }
    }
    if let Some(form) = keyed_form(p, read) {
        return form;
    }
    if wildcard_applies(p) || for_names {
        Form::Pattern { ip: false }
    } else {
        Form::Browser
    }
}

fn bare_hostname_candidate(d: &str) -> bool {
    !d.is_ascii() || d.split('.').any(crate::hostname::ace) || is_adguard_host_name(d)
}

fn invalid_domain_operand(d: &str, strict: bool) -> bool {
    let domain = d.trim().strip_prefix('~').unwrap_or(d.trim());
    let read = ReadOptions {
        strict_hostnames: strict,
        ..ReadOptions::default()
    };
    invalid_literal(domain.strip_suffix(".*").unwrap_or(domain), read)
}

fn invalid_literal(d: &str, read: ReadOptions) -> bool {
    if !read.strict_hostnames && d.is_ascii() && !d.split('.').any(crate::hostname::ace) {
        return false;
    }
    crate::name::literal_shape(d) && block_name(d, read).is_err_and(|e| crate::name::hostname_error(d, &e))
}

/// A name from rule text that may become a key: normalised (rules.md §1).
fn keyable_name(d: &str, read: ReadOptions) -> Result<RuleName, crate::name::NameError> {
    if d.contains(['*', '|', '^', '/', ':', '%', '$']) {
        return Err(crate::name::NameError::BadByte(b'*'));
    }
    block_name(d, read)
}

struct UrlForm {
    anchor_subs: bool,
    scheme: Option<String>,
    host: String,
    port: bool,
    tail_ok: bool,
}

/// Reads `[||||]scheme://host[:port][tail]` or `||host:port[tail]`. `None` when the pattern has
/// neither a scheme nor a port.
fn parse_url_form(p: &str) -> Option<UrlForm> {
    let (anchor_subs, rest) = if let Some(r) = p.strip_prefix("||") {
        (true, r)
    } else if let Some(r) = p.strip_prefix('|') {
        (false, r)
    } else {
        (false, p)
    };
    let (scheme, rest) = match rest.find("://") {
        Some(i) => {
            let s = rest.get(..i).unwrap_or("");
            let valid = s.is_empty()
                || (s.starts_with(|c: char| c.is_ascii_alphabetic())
                    && s.chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-')));
            if !valid || anchor_subs {
                (None, rest)
            } else {
                (
                    Some(s.to_ascii_lowercase()),
                    rest.get(i.saturating_add(3)..).unwrap_or(""),
                )
            }
        }
        None => (None, rest),
    };
    let host_end = if rest.starts_with('[') {
        // A bracketed IPv6 host (RFC 3986) holds the `:` that would end a host.
        rest.find(']').map_or(rest.len(), |i| i.saturating_add(1))
    } else {
        rest.find(HOST_END).unwrap_or(rest.len())
    };
    let host = rest.get(..host_end).unwrap_or("").to_string();
    let mut tail = rest.get(host_end..).unwrap_or("");
    let mut port = false;
    if let Some(after) = tail.strip_prefix(':') {
        let digits_end = after.find(|c: char| !c.is_ascii_digit()).unwrap_or(after.len());
        let digits = after.get(..digits_end).unwrap_or("");
        let next = after.get(digits_end..).unwrap_or("");
        let valid =
            !digits.is_empty() && digits.len() <= 5 && digits.parse::<u32>().is_ok_and(|v| v <= 65535);
        if valid && (next.is_empty() || next.starts_with(['^', '/', '|'])) {
            port = true;
            tail = next;
        }
    }
    if scheme.as_deref().is_none_or(str::is_empty) && !port {
        return None;
    }
    let tail_ok = matches!(tail, "" | "^" | "/" | "|" | "^|");
    Some(UrlForm {
        anchor_subs,
        scheme,
        host,
        port,
        tail_ok,
    })
}

/// The protocol/port extension (rules.md §2): `scheme://d`, `|scheme://d^`, `scheme://d/*` block
/// `d` exactly; `||d:port^` blocks `d` and its subdomains; no path other than `/` or `/*`.
fn extension_form(u: &UrlForm, read: ReadOptions) -> Option<Form> {
    // A host ending in `.` is a fragment in AdGuard's reading, as the host-rule path treats `ads.`
    // (rules.md §3): `https://ads.` doesn't name the host `ads`, so it stays a browser rule.
    if !u.tail_ok || u.host.is_empty() || u.host.contains('*') || u.host.ends_with('.') {
        return None;
    }
    if u.anchor_subs && u.scheme.is_some() {
        return None;
    }
    let flags = if u.anchor_subs {
        Flags::B_EXACT | Flags::B_SUBS
    } else {
        Flags::B_EXACT
    };
    if let Some(IpAddr::V4(v4)) = parse_go_ip(&u.host) {
        return Some(Form::IpLiteral {
            range: IpRange::single(IpAddr::V4(v4)),
            flags,
            extension: true,
        });
    }
    if let Some(inner) = u.host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        return match inner.parse::<std::net::Ipv6Addr>() {
            Ok(v6) => Some(Form::IpAddress {
                range: IpRange::single(IpAddr::V6(v6)),
                extension: true,
            }),
            Err(_) => None,
        };
    }
    let name = keyable_name(&u.host, read).ok()?;
    Some(Form::Keyed {
        name,
        flags,
        extension: true,
    })
}

/// `||a.b.c.d^` and `|a.b.c.d^` become IP rules; other IP-literal patterns (IPv6, other anchors)
/// stay patterns of type `ip` (rules.md §1, §2).
fn ip_literal_form(p: &str) -> Option<Form> {
    let (anchor, rest) = if let Some(r) = p.strip_prefix("||") {
        (2u8, r)
    } else if let Some(r) = p.strip_prefix('|') {
        (1, r)
    } else {
        (0, p)
    };
    let (core, caret) = match rest.strip_suffix('^') {
        Some(c) => (c, true),
        None => (rest.strip_suffix('|').unwrap_or(rest), false),
    };
    let ip = parse_go_ip(core)?;
    if core.contains('%') {
        return Some(Form::Pattern { ip: true });
    }
    match ip {
        IpAddr::V4(_) if caret && anchor == 2 => Some(Form::IpLiteral {
            range: IpRange::single(ip),
            flags: Flags::B_EXACT | Flags::B_SUBS,
            extension: false,
        }),
        IpAddr::V4(_) if caret && anchor == 1 => Some(Form::IpLiteral {
            range: IpRange::single(ip),
            flags: Flags::B_EXACT,
            extension: false,
        }),
        _ => Some(Form::Pattern { ip: true }),
    }
}

/// True when a wildcard pattern has no URL path, so AdGuard's DNS engine applies it to names
/// (rules.md §2: network rules with a URL path are `browser`). The path is a `/` after the part
/// that aligns with `http://` in AdGuard's match target: `||`, `http://`, `://`, or the leading
/// slashes of a `/…​.` pattern. Masks and anchors are not literals.
fn wildcard_applies(p: &str) -> bool {
    let body = match adguard::match_target(p) {
        MatchTarget::Host => p.strip_prefix('|').unwrap_or(p),
        MatchTarget::HttpHost => {
            if let Some(r) = p.strip_prefix("||") {
                r
            } else if let Some(r) = p.strip_prefix("http://") {
                r
            } else if let Some(r) = p.strip_prefix("://") {
                r
            } else if p.starts_with("https://") {
                return false;
            } else {
                let r = p.strip_prefix('/').unwrap_or(p);
                r.strip_prefix('/').unwrap_or(r)
            }
        }
    };
    !body.contains('/')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(line: &str) -> Item {
        match classify_adblock_line(line, false) {
            Line::Items(mut v) if v.len() == 1 || is_dns_and_browser(&v) => v.remove(0),
            other => panic!("{line}: {other:?}"),
        }
    }

    /// The items of text that DNS and browsers both take: the DNS rule, then the line as it is.
    fn is_dns_and_browser(items: &[Item]) -> bool {
        matches!(items, [Item::Rule(dns), Item::Rule(browser)]
            if !dns.kind.is_browser() && browser.kind == Kind::Network)
    }

    fn rule(line: &str) -> Rule {
        match one(line) {
            Item::Rule(r) => r,
            other => panic!("{line}: {other:?}"),
        }
    }

    fn kind(line: &str) -> (RuleType, Kind) {
        let r = rule(line);
        (r.rule_type, r.kind)
    }

    #[test]
    fn skipped() {
        for l in [
            "",
            "   ",
            "! comment",
            "!#if env_mobile",
            "!#endif",
            "!#include x.txt",
            "[Adblock Plus 2.0]",
            "# comment",
            "#",
        ] {
            assert_eq!(classify_adblock_line(l, false), Line::Skipped, "{l}");
        }
    }

    #[test]
    fn notes_after_a_hostname_rule() {
        for (with, without) in [
            (
                "||x.example^\t!-- not sure it is ad domain or not",
                "||x.example^",
            ),
            ("||x.example^ \t  !--   note", "||x.example^"),
            ("||x.example^ !--", "||x.example^"),
            ("||x.example^ !--\tnote", "||x.example^"),
            ("||x.example^ !-- 추가는 했지만", "||x.example^"),
            ("||x.example^ !-- see example.org##.ad", "||x.example^"),
            ("||x.example^ !-- see example.org#@#.ad", "||x.example^"),
            ("||x.example^ !-- a # b", "||x.example^"),
            ("||x.example^$important !-- note", "||x.example^$important"),
            ("@@||x.example^\t!-- note", "@@||x.example^"),
            ("@@||x.example^$important !-- note", "@@||x.example^$important"),
            ("||X.Example^ !-- note", "||X.Example^"),
        ] {
            assert_eq!(
                classify_adblock_line(with, false),
                classify_adblock_line(without, false),
                "{with}"
            );
        }
        for whole in [
            "||x.example^!-- note",
            "||x.example^ -- note",
            "||x.example^ !- note",
            "||x.example^ !--- note",
            "||x.example^ !--note",
            "||x.example !-- note",
            "|x.example^ !-- note",
            "x.example^ !-- note",
            "||localhost^ !-- note",
            "||x.example.^ !-- note",
            "||192.0.2.1^ !-- note",
            "||x.example/ads^ !-- note",
            "||x.example^/ads !-- note",
            "||ads*.example.com^ !-- note",
            "/^ad[0-9]+\\.example/ !-- note",
            "example.org##.ad !-- note",
            "||x.example^$badfilter !-- note",
            "||x.example^$important,script !-- note",
            "||x.example^ x !-- note",
            "||bücher.example^ !-- note",
        ] {
            assert_eq!(strip_note(whole), whole);
        }
        assert_eq!(classify_adblock_line("!-- ||x.example^", false), Line::Skipped);
    }

    #[test]
    fn a_noted_exception_cancels_a_block_of_its_own_feed_only() {
        use crate::{BundleMatcher, BundlePurpose, Outcome, QueryCtx};
        let block = || rule("||x.example^ !-- note");
        let allow = rule("@@||x.example^ !-- note");
        let outcome = |rules, feeds: &[u8]| {
            let bundle = BundleMatcher::by_feed(BundlePurpose::Block, rules, feeds);
            [&[&b"x"[..], b"example"][..], &[b"www", b"x", b"example"]]
                .map(|name| bundle.match_name(name, &QueryCtx::default()).outcome)
        };
        assert_eq!(outcome(vec![block()], &[1]), [Outcome::Block, Outcome::Block]);
        assert_eq!(
            outcome(vec![block(), allow.clone()], &[1, 1]),
            [Outcome::Exception, Outcome::Exception]
        );
        assert_eq!(
            outcome(vec![block(), allow, block()], &[1, 1, 2]),
            [Outcome::Block, Outcome::Block]
        );
    }

    #[test]
    fn end_of_line_comments() {
        for (with, without) in [
            ("||x.example^$badfilter  # note", "||x.example^$badfilter"),
            ("||x.example^$important # note", "||x.example^$important"),
            ("||x.example^\t# note # more", "||x.example^"),
            ("@@||x.example^ #note", "@@||x.example^"),
            ("||ads*.example^ # note", "||ads*.example^"),
            ("/^ad[0-9]+\\./ # note", "/^ad[0-9]+\\./"),
            ("@@/^ad[0-9]+\\./$important # note", "@@/^ad[0-9]+\\./$important"),
            // Regex rules whose comments hold `/`.
            ("/^ad[0-9]+\\./ # see a/b", "/^ad[0-9]+\\./"),
            ("/^ad[0-9]+\\./ # https://example.com/", "/^ad[0-9]+\\./"),
            ("/^ad[0-9]+\\./\t# see a/b", "/^ad[0-9]+\\./"),
            ("/^ad[0-9]+\\./$important # see a/b", "/^ad[0-9]+\\./$important"),
            (
                "@@/^ad[0-9]+\\./$important # see a/b",
                "@@/^ad[0-9]+\\./$important",
            ),
            (
                "/^https?:\\/\\/[a-z]+\\.example\\.com\\/ads/ # see a/b",
                "/^https?:\\/\\/[a-z]+\\.example\\.com\\/ads/",
            ),
            ("/foo\\\\/ # see a/b", "/foo\\\\/"),
            ("/foo\\\\\\/bar/ # see a/b", "/foo\\\\\\/bar/"),
            ("/^[ #a-z]+\\.example$/ # see a/b", "/^[ #a-z]+\\.example$/"),
            (
                "/^[ #a-z]+\\.example$/$important # see a/b",
                "/^[ #a-z]+\\.example$/$important",
            ),
            ("/^[a/b #]+\\.example$/ # see a/b", "/^[a/b #]+\\.example$/"),
            ("/^[[:space:]/]+ #foo/ # see a/b", "/^[[:space:]/]+ #foo/"),
            ("/^[]/] #foo/ # see a/b", "/^[]/] #foo/"),
            ("/^[^]/] #foo/ # see a/b", "/^[^]/] #foo/"),
            ("/^[^^]/ # see a/b", "/^[^^]/"),
            ("/^[\\\\]/ # see a/b", "/^[\\\\]/"),
            ("/^[\\]/]/ # see a/b", "/^[\\]/]/"),
            ("/^foo\\[/ # see a/b", "/^foo\\[/"),
            ("/a # bar/ # see c/d", "/a # bar/"),
            // Slash-leading non-regex rules whose comments hold `/`.
            ("/ads$script # https://example.com/help", "/ads$script"),
            ("/ads$script # https://example.com/", "/ads$script"),
            ("/ads$script # see a/b", "/ads$script"),
            ("@@/ads$script # https://example.com/help", "@@/ads$script"),
            ("/ads/banner.gif # https://example.com/help", "/ads/banner.gif"),
            ("/ads/banner.gif # https://example.com/", "/ads/banner.gif"),
            (
                "/ads/banner.gif$image # https://example.com/help",
                "/ads/banner.gif$image",
            ),
            ("/banner. # https://example.com/help", "/banner."),
            (
                "//ads.example.com$script # https://example.com/help",
                "//ads.example.com$script",
            ),
            (
                "/ads$replace=/a/b/ # https://example.com/help",
                "/ads$replace=/a/b/",
            ),
            ("/ads/foo#bar # see a/b", "/ads/foo#bar"),
            ("/banner-ad. # on a.example/ and b.example/", "/banner-ad."),
            ("/banner-ad. # on a.example/#top", "/banner-ad."),
            ("/ads[0-9]$script # https://example.com/help", "/ads[0-9]$script"),
            (
                "/ads[unclosed$script # https://example.com/help",
                "/ads[unclosed$script",
            ),
        ] {
            assert_eq!(
                classify_adblock_line(with, false),
                classify_adblock_line(without, false),
                "{with}"
            );
        }
        // Check concrete classifications of both issue examples.
        let r = rule("/^ad[0-9]+\\./ # see a/b");
        assert_eq!(
            (r.rule_type, r.kind, r.key.as_str()),
            (RuleType::Dns, Kind::Regex, "/^ad[0-9]+\\./")
        );
        let r = rule("/ads$script # https://example.com/help");
        assert_eq!(
            (r.rule_type, r.kind, r.key.as_str()),
            (RuleType::Browser, Kind::Network, "/ads$script")
        );
        // A `#` without whitespace before it stays rule text.
        assert_eq!(rule("||x.example^#y").key, "||x.example^#y");
        // So does a ` #` inside a regex (Suricata `pcre` bodies arrive as `/…/`).
        for (line, expected_key) in [
            ("/^[ #a-z]+\\.example$/", "/^[ #a-z]+\\.example$/"),
            ("@@/^[ #a-z]+\\.example$/", "/^[ #a-z]+\\.example$/"),
            ("@@/a( #)?/", "/a( #)?/"),
            ("/^[ #a-z]+\\.example$/$important", "/^[ #a-z]+\\.example$/"),
            ("/^foo\\/ #bar|x/", "/^foo\\/ #bar|x/"),
            ("/^[a/b] #bar|x/", "/^[a/b] #bar|x/"),
            ("/^[[:space:]/] #bar|x/", "/^[[:space:]/] #bar|x/"),
            // Whatever other classes and groups it has.
            (r"/^[ab]ds[ #x]\.example$/", r"/^[ab]ds[ #x]\.example$/"),
            (
                r"/^[ #x][[:alpha:]]ds\.example$/",
                r"/^[ #x][[:alpha:]]ds\.example$/",
            ),
            (r"/^(x|[ab/])ds[ #x]\.example$/", r"/^(x|[ab/])ds[ #x]\.example$/"),
            // Ambiguous case: a comment whose first `/` ends the line is indistinguishable from a
            // `/…/` regex holding ` #`, and urlfilter itself reads it as a regex.
            ("/ads$script # see a|b/", "/ads$script # see a|b/"),
        ] {
            let r = rule(line);
            assert_eq!((r.kind, r.key.as_str()), (Kind::Regex, expected_key), "{line}");
        }
    }

    #[test]
    fn dns_forms() {
        let r = rule("||example.org^");
        assert_eq!(
            (r.kind, r.key.as_str(), r.flags),
            (Kind::Name, "org.example", Flags::B_EXACT | Flags::B_SUBS)
        );
        assert_eq!(r.spec.pattern.as_deref(), Some("||example.org^"));
        assert_eq!(rule("|example.org^").flags, Flags::B_EXACT);
        assert_eq!(rule("://example.org^").flags, Flags::B_EXACT);
        assert_eq!(rule("*.example.org^").flags, Flags::B_SUBS);
        assert!(rule("*.example.org^$important").is_important());
        assert_eq!(rule(".example.org^").flags, Flags::B_SUBS);
        let r = rule("example.org");
        assert_eq!(
            (r.kind, r.flags, r.spec.pattern.clone()),
            (Kind::Name, Flags::B_EXACT, None)
        );
        let r = rule("@@||example.org^$important");
        assert_eq!(
            r.flags,
            Flags::A_EXACT | Flags::A_SUBS | Flags::IMP_A_EXACT | Flags::IMP_A_SUBS
        );
        assert_eq!(
            rule("|d.example^$important").flags,
            Flags::B_EXACT | Flags::IMP_B_EXACT
        );
        assert_eq!(rule("||Example.ORG/*").key, "org.example");
        assert_eq!(kind("||ads*.example.org^"), (RuleType::Dns, Kind::Pattern));
        assert_eq!(kind("/^ad[0-9]+\\./"), (RuleType::Dns, Kind::Regex));
        assert_eq!(kind("-728x90-"), (RuleType::Dns, Kind::Pattern));
        assert_eq!(kind("example.org^"), (RuleType::Dns, Kind::Pattern));
        assert_eq!(kind("/banner."), (RuleType::Dns, Kind::Pattern));
        assert_eq!(kind("||example.org^$dnstype=A"), (RuleType::Dns, Kind::Name));
        assert_eq!(kind("||example.org^$~image"), (RuleType::Dns, Kind::Name));
        assert_eq!(
            rule("||example.org^$~image").spec.not_types,
            vec!["image".to_string()]
        );
        assert_eq!(kind("http://example.org^"), (RuleType::Dns, Kind::Pattern));
        // rules.md §3: a host rule is a token that passes AdGuard's host-name check, which a
        // trailing dot fails; such a line stays a pattern (`ads.` is a fragment, not the name `ads`).
        for l in ["ads.", "example.com.", "Example.COM."] {
            assert_eq!(kind(l), (RuleType::Dns, Kind::Pattern), "{l}");
        }
        assert_eq!(
            rule("||example.com.^").key,
            "com.example",
            "a key's name is normalised"
        );
        assert_eq!(rule("0.0.0.0 example.com.").key, "com.example");
    }

    #[test]
    fn hosts_lines() {
        let r = rule("0.0.0.0 ads.example.org");
        assert_eq!(
            (r.kind, r.key.as_str(), r.flags),
            (Kind::Name, "org.example.ads", Flags::B_EXACT)
        );
        let r = rule("192.0.2.10 ads.example.org");
        assert_eq!(r.kind, Kind::HostMapping);
        assert_eq!(r.spec.hosts_ip, Some("192.0.2.10".parse().unwrap()));
        assert_eq!(rule("127.0.0.1 x.example").kind, Kind::Name);
        assert_eq!(rule(":: x.example").kind, Kind::Name);
        assert_eq!(rule("::1 x.example").kind, Kind::HostMapping);
        match classify_adblock_line("0.0.0.0 a.example b.example", false) {
            Line::Items(v) => assert_eq!(v.len(), 2),
            other => panic!("{other:?}"),
        }
        // AdGuard cuts one byte before an inline `#`.
        assert_eq!(rule("0.0.0.0 example.com#x").key, "co.example");
        assert_eq!(rule("0.0.0.0 example.com #x").key, "com.example");
        assert_eq!(
            rule("0.0.0.0 jackbootedroom.com  ## phishing").key,
            "com.jackbootedroom"
        );
    }

    #[test]
    fn ip_rules() {
        let r = rule("||1.2.3.4^");
        assert_eq!(
            (r.rule_type, r.kind, r.key.as_str()),
            (RuleType::Ip, Kind::IpLiteral, "1.2.3.4")
        );
        assert_eq!(r.flags, Flags::B_EXACT | Flags::B_SUBS);
        assert_eq!(rule("|1.2.3.4^").flags, Flags::B_EXACT);
        assert_eq!(kind("||2001:db8::1^"), (RuleType::Ip, Kind::Pattern));
        assert_eq!(kind("1.2.3.4^"), (RuleType::Ip, Kind::Pattern));
        assert_eq!(kind("1.2.3.4"), (RuleType::Ip, Kind::IpRange));
        assert_eq!(kind("||10.0.0^"), (RuleType::Dns, Kind::Name));
    }

    #[test]
    fn extension() {
        for (l, flags) in [
            ("https://example.org", Flags::B_EXACT),
            ("|https://example.org^", Flags::B_EXACT),
            ("https://example.org/*", Flags::B_EXACT),
            ("wss://example.org^", Flags::B_EXACT),
            ("||example.org:8443^", Flags::B_EXACT | Flags::B_SUBS),
            ("||example.org:8443", Flags::B_EXACT | Flags::B_SUBS),
            ("https://example.org/", Flags::B_EXACT),
        ] {
            let r = rule(l);
            assert_eq!(
                (r.kind, r.key.as_str(), r.flags, r.spec.extension),
                (Kind::Name, "org.example", flags, true),
                "{l}"
            );
        }
        assert_eq!(
            kind("https://example.org/path"),
            (RuleType::Browser, Kind::Network)
        );
        // A trailing dot makes the host a fragment, as for host rules (`ads.` is a pattern).
        assert_eq!(kind("https://ads."), (RuleType::Browser, Kind::Network));
        assert_eq!(kind("||ads.:443^"), (RuleType::Browser, Kind::Network));
        assert_eq!(kind("@@https://example.org^"), (RuleType::Browser, Kind::Network));
        assert_eq!(kind("@@||example.org:443^"), (RuleType::Browser, Kind::Network));
        assert_eq!(kind("https://*.example.org^"), (RuleType::Browser, Kind::Network));
        assert_eq!(kind("|http://example.org^"), (RuleType::Dns, Kind::Name));
        // A rewrite scoped to a scheme or port stays a browser rule, as AdGuard Home does (#151).
        assert_eq!(
            kind("https://example.org^$dnsrewrite=NOERROR;A;192.0.2.1"),
            (RuleType::Browser, Kind::Network)
        );
        assert_eq!(
            kind("||example.org:8443^$dnsrewrite=NOERROR;A;192.0.2.1"),
            (RuleType::Browser, Kind::Network)
        );
        // `$important` is kept: the host is blocked over its exceptions (PARITY.md §1).
        let r = rule("https://example.org^$important");
        assert_eq!(
            (r.kind, r.key.as_str(), r.flags, r.spec.extension),
            (Kind::Name, "org.example", Flags::B_EXACT.with_important(), true)
        );
        // A bracketed IPv6 host: an IP rule for that address, as for an IPv4 host.
        for l in [
            "|https://[2001:db8::1]^",
            "https://[2001:DB8::1]/",
            "||[2001:db8::1]:443^",
        ] {
            let r = rule(l);
            assert_eq!(
                (r.rule_type, r.kind, r.key.as_str(), r.flags, r.spec.extension),
                (RuleType::Ip, Kind::IpRange, "2001:db8::1", Flags::B_EXACT, true),
                "{l}"
            );
        }
        let r = rule("|https://1.2.3.4^");
        assert_eq!(
            (r.kind, r.key.as_str(), r.spec.extension),
            (Kind::IpLiteral, "1.2.3.4", true)
        );
        assert_eq!(
            kind("https://[2001:db8::1]/ads"),
            (RuleType::Browser, Kind::Network)
        );
        assert_eq!(
            kind("https://[fe80::1%eth0]^"),
            (RuleType::Browser, Kind::Network)
        );
        assert_eq!(
            kind("@@|https://[2001:db8::1]^"),
            (RuleType::Browser, Kind::Network)
        );
        assert_eq!(kind("||[2001:db8::1]^"), (RuleType::Ip, Kind::IpRange));
        let b = rule("|https://[2001:db8::1]^$badfilter");
        assert_eq!((b.kind, b.spec.target), (Kind::Badfilter, Some(Kind::IpRange)));
    }

    #[test]
    fn browser_and_dropped() {
        assert_eq!(kind("example.org##.ad"), (RuleType::Browser, Kind::Cosmetic));
        assert_eq!(kind("##.ad"), (RuleType::Browser, Kind::Cosmetic));
        assert_eq!(kind("example.org#@#.ad"), (RuleType::Browser, Kind::Cosmetic));
        assert_eq!(
            kind("example.org#?#div:has(.ad)"),
            (RuleType::Browser, Kind::Procedural)
        );
        assert_eq!(
            kind("example.org##+js(nobab)"),
            (RuleType::Browser, Kind::Scriptlet)
        );
        assert_eq!(
            kind("example.org#$#body { color: red }"),
            (RuleType::Browser, Kind::CssInject)
        );
        assert_eq!(
            kind("||example.org^$third-party"),
            (RuleType::Browser, Kind::Network)
        );
        assert_eq!(kind("||example.org^$image"), (RuleType::Browser, Kind::Network));
        assert_eq!(
            kind("||example.org^$domain=a.com"),
            (RuleType::Browser, Kind::Network)
        );
        assert_eq!(kind("||example.org/ads/*"), (RuleType::Browser, Kind::Network));
        assert_eq!(kind("/ads/banner.gif"), (RuleType::Browser, Kind::Network));
        assert_eq!(kind("&ad_type="), (RuleType::Browser, Kind::Network));
        assert_eq!(kind("/[!]/"), (RuleType::Browser, Kind::Network));
        for page in ["||example.org^$popup", "||example.org^$document"] {
            // DNS too where the feed asks for it.
            assert!(
                matches!(classify_adblock_line(page, false), Line::Items(v)
                    if matches!(&v[..], [Item::Rule(r), Item::BrowserOnly(_)] if r.kind == Kind::Network)),
                "{page}"
            );
        }
        assert_eq!(
            kind("||example.org^$csp=script-src 'none'"),
            (RuleType::Browser, Kind::Network)
        );
        assert_eq!(
            kind("/^https?:\\/\\/[a-z]+\\.example\\.com\\/ads/"),
            (RuleType::Browser, Kind::Network)
        );
        let w = |l: &str| match one(l) {
            Item::Warning { reason, .. } => reason,
            other => panic!("{l}: {other:?}"),
        };
        assert_eq!(w("||example.org^$bogus"), WarnReason::UnknownModifier);
        assert_eq!(
            kind("ab"),
            (RuleType::Dns, Kind::Name),
            "a valid host name, as in AdGuard"
        );
        assert_eq!(w("a*"), WarnReason::TooWide);
        assert_eq!(w("*"), WarnReason::TooWide);
        assert_eq!(w("example.org#%#window.x=1"), WarnReason::AdguardOnly);
        assert_eq!(w("example.org$$script[data-x]"), WarnReason::AdguardOnly);
        assert_eq!(w("||example.org^$replace=/a/b/"), WarnReason::AdguardOnly);
        assert_eq!(w("||example.org^$dnstype="), WarnReason::InvalidModifierValue);
        assert!(matches!(one("a*$dnstype=A"), Item::Rule(_)));
        match classify_adblock_line("example.org##.ad", true) {
            Line::Items(v) => assert_eq!(
                v,
                vec![Item::Warning {
                    rule_type: Some(RuleType::Browser),
                    reason: WarnReason::Conditional
                }]
            ),
            other => panic!("{other:?}"),
        }
        assert!(
            matches!(classify_adblock_line("||example.org^", true), Line::Items(v) if matches!(v[0], Item::Rule(_)))
        );
    }

    #[test]
    fn adguard_only_modifiers() {
        // rules.md §2 "(dropped)": AdGuard-only syntax uBlock Origin can't read.
        let w = |l: &str| match one(l) {
            Item::Warning { rule_type, reason } => (rule_type, reason),
            other => panic!("{l}: {other:?}"),
        };
        for l in [
            "||example.org^$cookie=NAME",
            "@@||example.org^$network",
            "@@||example.org^$jsinject,content",
            "@@||example.org^$extension",
            "@@||example.org^$~extension",
            "@@||example.org^$stealth",
            "@@||example.org^$urlblock",
            "||example.org^$app=org.example.app",
            "||example.org^$removeheader=refresh",
            "||example.org/v.m3u8$hls=/ad/",
            "||example.org/a.json$jsonprune=\\$.ads",
            "||example.org/v.xml$xmlprune=/ad",
            "||example.org^$referrerpolicy=origin",
        ] {
            assert_eq!(w(l), (Some(RuleType::Browser), WarnReason::AdguardOnly), "{l}");
        }
        // uBlock Origin's own options stay browser rules; `$_` is its no-op separator.
        for l in [
            "||example.org^$_,script",
            "||example.org^$permissions=browsing-topics=()",
            "||example.org/a$urlskip=?url",
            "||example.org^$header=via:1.1 google",
            "||example.org^$ipaddress=1.2.3.4",
        ] {
            assert_eq!(kind(l), (RuleType::Browser, Kind::Network), "{l}");
        }
    }

    #[test]
    fn broad_browser_rules_are_kept_with_a_notice() {
        // Patterns under 3 characters with no restriction, whatever the modifiers: a browser
        // rule (the line itself, its modifiers and exception as written) and a notice; `$domain`,
        // `from`, `to` and the DNS restrictions count as restrictions (no notice).
        for l in [
            "$image",
            "*$third-party",
            "|$popup",
            "||$script,third-party",
            "$removeparam=utm_source",
            "@@*$script",
            "@@$image,1p",
        ] {
            let Line::Items(items) = classify_adblock_line(l, false) else {
                panic!("{l}")
            };
            assert_eq!(
                items,
                vec![
                    Item::Rule(Rule {
                        rule_type: RuleType::Browser,
                        kind: Kind::Network,
                        key: l.to_string(),
                        flags: Flags::NONE,
                        spec: RuleSpec::default(),
                    }),
                    Item::Notice(NoticeReason::BroadBrowser),
                ],
                "{l}"
            );
        }
        for l in [
            "*$image,domain=example.org",
            "$popup,third-party,domain=~example.org",
            "*$script,from=example.org",
            "*$script,to=example.org",
            "*$image,client=kid",
            "ads$image",
        ] {
            assert_eq!(kind(l), (RuleType::Browser, Kind::Network), "{l}");
            let Line::Items(items) = classify_adblock_line(l, false) else {
                panic!("{l}")
            };
            assert_eq!(items.len(), 1, "no notice: {l}");
        }
        // Inside `!#if`, a browser rule is dropped as conditional whatever its pattern.
        assert_eq!(
            classify_adblock_line("$image", true),
            Line::Items(vec![Item::Warning {
                rule_type: Some(RuleType::Browser),
                reason: WarnReason::Conditional
            }])
        );
        // AdGuard-only and unknown options are still warnings, not kept rules.
        assert!(matches!(
            one("$replace=/a/b/"),
            Item::Warning {
                reason: WarnReason::AdguardOnly,
                ..
            }
        ));
        assert!(matches!(
            one("*$bogusmodifier"),
            Item::Warning {
                reason: WarnReason::UnknownModifier,
                ..
            }
        ));
        // The DNS too-wide drop is unchanged.
        for l in ["*", "||", "|", "a*", "*$dnstype=A,important", "$important"] {
            let got = classify_adblock_line(l, false);
            let Line::Items(items) = &got else { panic!("{l}") };
            if l.contains("dnstype") {
                assert!(matches!(items[..], [Item::Rule(_)]), "restricted: {l}: {got:?}");
            } else {
                assert_eq!(
                    items,
                    &vec![Item::Warning {
                        rule_type: Some(RuleType::Dns),
                        reason: WarnReason::TooWide
                    }],
                    "{l}"
                );
            }
        }
    }

    #[test]
    fn bare_separator_matches_nothing() {
        // urlfilter NewNetworkRule: `matchesNothing: pattern == "^"` (before `/*` normalisation).
        let r = rule("^$dnstype=A");
        assert!(r.spec.matches_nothing);
        let spec = r.pattern_spec().unwrap();
        assert_eq!(spec.form, crate::rule::PatternForm::Nothing);
        let r = rule("/*$dnstype=A");
        assert!(
            !r.spec.matches_nothing,
            "/* normalises to ^ and matches everything"
        );
        assert!(r.pattern_spec().unwrap().takes_place());
        assert_ne!(rule("^$dnstype=A"), r, "distinct identities");
        assert!(matches!(
            one("^"),
            Item::Warning {
                reason: WarnReason::TooWide,
                ..
            }
        ));
    }

    #[test]
    fn hosts_line_text_names() {
        // urlfilter NewHostRule takes any token; an IPv6 address there blocks that answer address.
        let r = rule("0.0.0.0 2001:db8::1");
        assert_eq!(
            (r.rule_type, r.kind, r.key.as_str(), r.spec.host_rule),
            (RuleType::Ip, Kind::Pattern, "|2001:db8::1|", true)
        );
        let r = rule("0.0.0.0 a!b.example");
        assert_eq!((r.rule_type, r.key.as_str()), (RuleType::Dns, "|a!b.example|"));
        assert!(
            !crate::badfilter::is_target(&r),
            "a host rule is never a $badfilter target"
        );
        // A mapping of such a token keeps it, with its address (CC8): AdGuard answers the text
        // name with it and blocks an answer address it matches.
        let r = rule("192.0.2.1 2001:db8::1");
        assert_eq!(
            (
                r.rule_type,
                r.kind,
                r.key.as_str(),
                r.spec.host_rule,
                r.spec.hosts_ip
            ),
            (
                RuleType::Ip,
                Kind::Pattern,
                "|2001:db8::1|",
                true,
                Some("192.0.2.1".parse().unwrap())
            )
        );
        assert!(r.is_mapping() && r.spec.is_rich());
        let back = Rule::from_stored(
            r.rule_type.as_str(),
            r.kind.as_str(),
            &r.key,
            r.flags.0,
            &serde_json::to_string(&r.spec).unwrap(),
        )
        .unwrap();
        assert_eq!(back, r);
        for name in ["a*b.example", "a!\u{e9}.example", "a!..example"] {
            assert_eq!(
                one(&format!("0.0.0.0 {name}")),
                Item::Error(ErrorReason::BadName),
                "{name}"
            );
        }
    }

    #[test]
    fn badfilter() {
        let r = rule("||example.org^$badfilter");
        assert_eq!(
            (r.kind, r.key.as_str(), r.spec.target),
            (Kind::Badfilter, "org.example", Some(Kind::Name))
        );
        assert_eq!(r.spec.pattern.as_deref(), Some("||example.org^"));
        let r = rule("||ads*.example^$badfilter,dnstype=A");
        assert_eq!((r.kind, r.spec.target), (Kind::Badfilter, Some(Kind::Pattern)));
        assert_eq!(
            kind("||example.org^$badfilter,domain=a.com"),
            (RuleType::Browser, Kind::Network)
        );
    }

    #[test]
    fn a_bad_port_or_scheme_blocks_no_host() {
        for line in [
            "||a.example:99999^",
            "||a.example:^",
            "|1x://a.example^",
            "|x_y://a.example^",
        ] {
            assert_ne!(kind(line).1, Kind::Name, "{line}");
        }
    }

    /// The limit counts the pattern as it is kept, with a regex's slashes and without the options.
    #[test]
    fn a_dns_pattern_has_a_longest_length() {
        let items = |line: &str| match classify_adblock_line(line, false) {
            Line::Items(items) => items,
            Line::Skipped => panic!("{line}"),
        };
        let too_long = |len: usize| Item::Warning {
            rule_type: Some(RuleType::Dns),
            reason: WarnReason::PatternTooLong { len },
        };
        let regex = |len: usize| format!("/^{}$/", "a".repeat(len - 4));
        let text = |len: usize| format!("||a*{}^", "b".repeat(len - 5));
        let options = format!("$denyallow={}", vec!["ok.example"; 500].join("|"));
        for (prefix, options) in [("", ""), ("@@", ""), ("", "$badfilter"), ("", options.as_str())] {
            for of in [&regex as &dyn Fn(usize) -> String, &text] {
                let line = |len| format!("{prefix}{}{options}", of(len));
                assert!(
                    matches!(items(&line(MAX_PATTERN_LEN))[..], [Item::Rule(_)]),
                    "{prefix}{options}"
                );
                assert_eq!(
                    items(&line(MAX_PATTERN_LEN + 1))[0],
                    too_long(MAX_PATTERN_LEN + 1),
                    "{prefix}{options}"
                );
            }
        }
        // A regex for URLs is read without its scheme, which takes a translation of the whole.
        let url = |len: usize| format!("/^https:\\/\\/{}$/", "a".repeat(len - 14));
        assert!(
            matches!(items(&url(MAX_PATTERN_LEN))[..], [Item::Rule(ref r)] if r.key == regex(MAX_PATTERN_LEN - 10))
        );
        assert_eq!(items(&url(MAX_PATTERN_LEN + 1))[0], too_long(MAX_PATTERN_LEN + 1));
        // What is for browsers stays, whatever its length.
        let long = "a".repeat(MAX_PATTERN_LEN + 1);
        for line in [
            format!("||ads.example^*?x={long}"),
            format!("&ad={long}^"),
            format!("/{long}/$script"),
            format!("||a.example/{long}"),
            format!("example.com##{long}"),
        ] {
            assert!(
                matches!(items(&line)[..], [Item::Rule(ref r)] if r.rule_type == RuleType::Browser),
                "{:.40}",
                line
            );
        }
        // Where DNS and browsers may both be meant, browsers keep it.
        for line in [
            format!("-{long}-"),
            format!("/^https:\\/\\/a\\.example\\/{long}/"),
        ] {
            let both = items(&line);
            assert_eq!(both[0], too_long(line.len()));
            assert!(matches!(both[1..], [Item::Rule(ref r)] if r.rule_type == RuleType::Browser));
        }
    }

    /// The report of a feed says which rule it was, how long and how long it may be.
    #[test]
    fn a_long_pattern_is_named_in_the_samples() {
        use crate::formats::{ParseConfig, parse_lines};
        let list = format!("||a.example^\n/{}/\n", "ab".repeat(2_500));
        let cfg = ParseConfig::new(Format::Adblock, DomainsAs::Exact, jiff::Timestamp::UNIX_EPOCH);
        let stats = parse_lines(list.as_bytes(), &cfg, |_| {}).unwrap();
        assert_eq!(stats.warning_reasons["PatternTooLong"], 1);
        let sample = &stats.warning_samples[0];
        assert_eq!((sample.line_no, sample.reason.as_str()), (2, "PatternTooLong"));
        let start = "pattern of 5002 bytes, at most 4096: /abab";
        assert!(sample.text.starts_with(start), "{}", sample.text);
    }
}
