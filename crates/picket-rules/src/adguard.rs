//! AdGuard's network-rule text model, as urlfilter v0.23 implements it (rules.md §3).
//!
//! Everything here mirrors `urlfilter/rules/network.go` and `rules/regexp.go`: splitting a rule
//! into pattern and options, the pattern → regex conversion, the match target (the name's text, or
//! `"http://"` + text) and the *shortcut*, the literal urlfilter requires in `"http://"` + text
//! before it runs a rule's regex (its `matchShortcut`). The shortcut is part of AdGuard's decision:
//! a rule whose shortcut is absent never matches, even if its regex would, so Picket keeps it as a
//! hard requirement (the "required literal" of `patterns.bin`, bundles.md §4).

use serde::{Deserialize, Serialize};

use crate::goregex::{self, GoRegexError};

/// AdGuard's separator class (`^`).
pub const REGEX_SEPARATOR: &str = "([^ a-zA-Z0-9.%_-]|$)";
/// AdGuard's `||` prefix.
pub const REGEX_START_URL: &str = r"^(http|https|ws|wss)://([a-z0-9-_.]+\.)?";
/// The prefix of the URL urlfilter builds for a hostname request.
pub const URL_PREFIX: &str = "http://";

/// What a pattern's regex runs against (rules.md §3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchTarget {
    /// The name's text form (or an address's text).
    Host,
    /// `"http://"` + that text: patterns starting `||`, `http://`, `https://` or `://`, or starting
    /// with `/` and ending with `.` (at least 4 bytes).
    HttpHost,
}

/// A network rule split as urlfilter's `parseRuleText` does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkText {
    /// `@@` rule.
    pub exception: bool,
    /// The pattern, before the `/*` → `^` normalisation.
    pub pattern: String,
    /// The options text after the last unescaped `$`; empty when none. [`split_network`] unescapes
    /// its `\$`, [`split_network_as_written`] keeps them.
    pub options: String,
    /// True when a `$` delimiter was found.
    pub has_options: bool,
}

/// Splits network rule text into exception marker, pattern and options (urlfilter
/// `parseRuleText`). `None` for `""` and `"@@"`.
pub fn split_network(text: &str) -> Option<NetworkText> {
    let mut split = split_network_as_written(text)?;
    split.options = split.options.replace("\\$", "$");
    Some(split)
}

/// [`split_network`] with the options as written: in a browser rule's regex `$` ends the text and
/// `\$` is a dollar sign.
pub(crate) fn split_network_as_written(text: &str) -> Option<NetworkText> {
    if text.is_empty() || text == "@@" {
        return None;
    }
    let (exception, rest) = match text.strip_prefix("@@") {
        Some(r) => (true, r),
        None => (false, text),
    };
    // Where Picket differs: known options tell where the pattern ends. A rewrite keeps to AdGuard's
    // reading, since an answer must not reach more names.
    if let Some((pattern, options)) = split_at_known_options(rest)
        && !split_escaped(options, ',', '\\')
            .iter()
            .any(|o| o == "dnsrewrite" || o.starts_with("dnsrewrite="))
    {
        return Some(NetworkText {
            exception,
            pattern: pattern.to_string(),
            options: options.to_string(),
            has_options: true,
        });
    }
    // A regex rule without options: `/…/` with no `replace=` inside.
    if rest.starts_with('/') && rest.ends_with('/') && !rest.contains("replace=") {
        return Some(NetworkText {
            exception,
            pattern: rest.to_string(),
            options: String::new(),
            has_options: false,
        });
    }
    let bytes = rest.as_bytes();
    let mut idx = None;
    let mut i = bytes.len();
    while i > 0 {
        i = i.saturating_sub(1);
        if bytes.get(i) != Some(&b'$') {
            continue;
        }
        if i > 0 && bytes.get(i.saturating_sub(1)) == Some(&b'\\') {
            continue;
        }
        idx = Some(i);
        break;
    }
    match idx {
        None => Some(NetworkText {
            exception,
            pattern: rest.to_string(),
            options: String::new(),
            has_options: false,
        }),
        Some(i) => {
            let pattern = rest.get(..i).unwrap_or("").to_string();
            let options = rest.get(i.saturating_add(1)..).unwrap_or("").to_string();
            Some(NetworkText {
                exception,
                pattern,
                options,
                has_options: true,
            })
        }
    }
}

/// How many `$` of a rule are tried as the start of its options.
const MAX_OPTION_STARTS: usize = 16;

/// The pattern and the options of `rule` where all options are known ones. A pattern that starts with
/// `/` ends at the first `/` outside `[…]` that such options follow or that ends the line. In other text
/// the options start at the last unescaped `$`, or at one before it when they hold a `$` themselves
/// (`$document,ipaddress=/^192\.0\.2\.1$/`).
fn split_at_known_options(rule: &str) -> Option<(&str, &str)> {
    let at = |i: usize| {
        let options = rule.get(i..)?.strip_prefix('$')?;
        crate::classify::are_known_options(options).then_some((rule.get(..i)?, options))
    };
    let mut tried = 0usize;
    for slash in regex_slashes(rule) {
        let end = slash.saturating_add(1);
        if end == rule.len() {
            return None;
        }
        if rule.get(end..).is_some_and(|tail| tail.starts_with('$')) && tried < MAX_OPTION_STARTS {
            tried = tried.saturating_add(1);
            if let Some(split) = at(end) {
                return Some(split);
            }
        }
    }
    rule.rmatch_indices('$')
        .map(|(i, _)| i)
        .filter(|&i| !rule.get(..i).is_some_and(|before| before.ends_with('\\')))
        .take(MAX_OPTION_STARTS)
        .find_map(at)
}

/// The places in a rule that starts with `/` where a regex can end: each later `/` that isn't escaped
/// and is outside `[…]` (a leading `]` or `^]` and POSIX `[:…:]` groups are part of a class).
pub(crate) fn regex_slashes(rule: &str) -> impl Iterator<Item = usize> {
    let body = rule.strip_prefix('/').unwrap_or("");
    let mut chars = body.char_indices().peekable();
    let mut in_class = false;
    let mut first_in_class = false;
    std::iter::from_fn(move || {
        while let Some((offset, ch)) = chars.next() {
            if ch == '\\' {
                chars.next();
                first_in_class = false;
                continue;
            }
            if in_class {
                if ch == ']' && !first_in_class {
                    in_class = false;
                    continue;
                }
                first_in_class = false;
                if ch == '['
                    && let Some(skip) = posix_class_len(body.get(offset..).unwrap_or(""))
                {
                    let end = offset.saturating_add(skip);
                    while chars.peek().is_some_and(|&(next, _)| next < end) {
                        chars.next();
                    }
                }
                continue;
            }
            match ch {
                '[' => {
                    in_class = true;
                    if chars.peek().is_some_and(|&(_, next)| next == '^') {
                        chars.next();
                    }
                    first_in_class = true;
                }
                '/' => return Some(offset.saturating_add(1)),
                _ => {}
            }
        }
        None
    })
}

/// Byte length of a leading POSIX character class (`[:alpha:]`, `[:^space:]`, …) inside `[…]`.
fn posix_class_len(s: &str) -> Option<usize> {
    let after_open = s.strip_prefix("[:")?;
    let name = after_open.strip_prefix('^').unwrap_or(after_open);
    let alpha_len = name.bytes().take_while(u8::is_ascii_alphabetic).count();
    if alpha_len == 0 {
        return None;
    }
    let after_name = name.get(alpha_len..)?;
    after_name.starts_with(":]").then(|| {
        let prefix_len = s.len().saturating_sub(name.len());
        prefix_len.saturating_add(alpha_len).saturating_add(2)
    })
}

/// Splits `s` at `sep`, where `esc` + `sep` is a literal `sep`, dropping empty parts (urlfilter
/// `splitWithEscapeCharacter`). Other escapes are kept as written.
pub fn split_escaped(s: &str, sep: char, esc: char) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == esc && chars.peek() == Some(&sep) {
            cur.push(sep);
            chars.next();
        } else if c == sep {
            if !cur.is_empty() {
                parts.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        parts.push(cur);
    }
    parts
}

/// The pattern as urlfilter keeps it: `…/*` becomes `…^`.
pub fn normalize_pattern(pattern: &str) -> String {
    match pattern.strip_suffix("/*") {
        Some(p) => format!("{p}^"),
        None => pattern.to_string(),
    }
}

/// True for a `/…/` regex pattern (urlfilter `isRegexPattern`).
pub fn is_regex_pattern(pattern: &str) -> bool {
    pattern.len() > 1 && pattern.starts_with('/') && pattern.ends_with('/')
}

/// urlfilter's `isPatternTooWide`, applied to the pattern before `/*` normalisation; such a rule is
/// refused unless it has a restriction (`$domain`, `$client`, `$ctag`, `$dnstype`, `$denyallow`).
pub fn is_pattern_too_wide(pattern: &str) -> bool {
    pattern == "||" || pattern == "|" || pattern == "*" || pattern.is_empty() || pattern.len() < 3
}

/// The match target of a (normalised) pattern (urlfilter `shouldMatchHostname`).
pub fn match_target(pattern: &str) -> MatchTarget {
    if pattern.starts_with("||")
        || pattern.starts_with("http://")
        || pattern.starts_with("https://")
        || pattern.starts_with("://")
        || (pattern.len() >= 4 && pattern.starts_with('/') && pattern.ends_with('.'))
    {
        MatchTarget::HttpHost
    } else {
        MatchTarget::Host
    }
}

/// True when urlfilter treats the pattern's regex as matching everything (`.*`).
pub fn matches_all(pattern: &str) -> bool {
    pattern == "||" || pattern == "|" || pattern == "*" || pattern.is_empty()
}

/// urlfilter `patternToRegexp` for a normalised pattern, in Go syntax, without the `(?i)` prefix.
/// Linear in the pattern length.
pub fn pattern_to_go_regex(pattern: &str) -> String {
    if matches_all(pattern) {
        return ".*".to_string();
    }
    if is_regex_pattern(pattern) {
        return pattern
            .get(1..pattern.len().saturating_sub(1))
            .unwrap_or("")
            .to_string();
    }
    // 1. Escape special characters (a byte-wise replacer in Go).
    let mut s = String::with_capacity(pattern.len().saturating_mul(2));
    for c in pattern.chars() {
        if matches!(
            c,
            '.' | '+' | '?' | '$' | '{' | '}' | '(' | ')' | '[' | ']' | '/' | '\\'
        ) {
            s.push('\\');
        }
        s.push(c);
    }
    // 2. Escape pipes between the prefix (`|` or `||`) and the last byte.
    let s = escape_pipes(&s);
    // 3. Masks: `*` → `.*`, `^` → the separator class.
    let mut m = String::with_capacity(s.len().saturating_mul(2));
    for c in s.chars() {
        match c {
            '*' => m.push_str(".*"),
            '^' => m.push_str(REGEX_SEPARATOR),
            _ => m.push(c),
        }
    }
    // 4. Prefix and 5. suffix.
    let mut r = if let Some(rest) = m.strip_prefix("||") {
        format!("{REGEX_START_URL}{rest}")
    } else if let Some(rest) = m.strip_prefix('|') {
        format!("^{rest}")
    } else {
        m
    };
    if r.ends_with('|') {
        r.pop();
        r.push('$');
    }
    r
}

fn escape_pipes(s: &str) -> String {
    let b = s.as_bytes();
    if b.len() <= 1 {
        return s.to_string();
    }
    let prefix_len = if s.starts_with("||") { 2 } else { 1 };
    let last = b.len().saturating_sub(1);
    if last < prefix_len {
        return s.to_string();
    }
    // Byte-wise, as Go slices it; `|` is ASCII, so UTF-8 sequences stay intact.
    let mut out: Vec<u8> = Vec::with_capacity(b.len().saturating_add(8));
    out.extend_from_slice(b.get(..prefix_len).unwrap_or(&[]));
    for &c in b.get(prefix_len..last).unwrap_or(&[]) {
        if c == b'|' {
            out.push(b'\\');
        }
        out.push(c);
    }
    out.extend_from_slice(b.get(last..).unwrap_or(&[]));
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

/// The full Go regex urlfilter compiles for a DNS rule: `(?i)` + the converted pattern
/// (`$match-case` makes a rule `browser`, so DNS rules are always case-insensitive).
pub fn pattern_go_regex_full(pattern: &str) -> String {
    format!("(?i){}", pattern_to_go_regex(pattern))
}

/// The Rust regex equivalent to [`pattern_go_regex_full`], or the reason Go would refuse it (the
/// rule then matches nothing, as in AdGuard).
pub fn pattern_rust_regex(pattern: &str) -> Result<String, GoRegexError> {
    goregex::translate(&pattern_go_regex_full(pattern))
}

/// [`pattern_rust_regex`] for ASCII text only ([`goregex::translate_ascii`]).
pub(crate) fn pattern_ascii_regex(pattern: &str) -> Result<String, GoRegexError> {
    goregex::translate_ascii(&pattern_go_regex_full(pattern))
}

/// urlfilter's shortcut for a normalised pattern: the literal that must occur in `"http://"` +
/// text (lowercased) for the rule to match, or `None` when it has none (shorter than 2 bytes).
pub fn shortcut(pattern: &str) -> Option<String> {
    let s = if is_regex_pattern(pattern) {
        find_regexp_shortcut(pattern)
    } else {
        find_shortcut(pattern)
    };
    if s.len() > 1 { Some(s.to_lowercase()) } else { None }
}

/// The longest substring without `*`, `^` or `|`; the first one on a tie (urlfilter
/// `findShortcut`).
fn find_shortcut(pattern: &str) -> String {
    let mut best = "";
    for part in pattern.split(['*', '^', '|']) {
        if part.len() > best.len() {
            best = part;
        }
    }
    best.to_string()
}

/// urlfilter `findRegexpShortcut`, quirks included: the bracket strippers are greedy, the
/// "escaped characters" pattern only matches the literal text `[a-zA-Z]`, and a `?` anywhere
/// means no shortcut.
fn find_regexp_shortcut(pattern: &str) -> String {
    let inner = pattern.get(1..pattern.len().saturating_sub(1)).unwrap_or("");
    if inner.contains('?') {
        return String::new();
    }
    let mut s = format!("...{inner}");
    s = strip_brackets(&s, '{', '}');
    s = strip_brackets(&s, '(', ')');
    s = strip_brackets(&s, '[', ']');
    s = strip_escaped_letters_literal(&s);
    let mut best = "";
    for part in s.split([
        '\\', '^', '$', '*', '+', '?', '.', '(', ')', '|', '[', ']', '{', '}',
    ]) {
        if part.len() > best.len() {
            best = part;
        }
    }
    best.to_string()
}

/// Go `regexp.MustCompile("([^\\])\\" + open + ".*[^\\]\\" + close).ReplaceAllString(s, "$1...")`:
/// leftmost match, greedy, so at most one replacement: from the first `open` preceded by a
/// non-backslash to the last `close` preceded by a non-backslash at least two characters later.
fn strip_brackets(s: &str, open: char, close: char) -> String {
    let chars: Vec<char> = s.chars().collect();
    // Last valid close: chars[j] == close && chars[j-1] != '\\'.
    let mut last_close = None;
    for j in (1..chars.len()).rev() {
        if chars.get(j) == Some(&close) && chars.get(j.saturating_sub(1)) != Some(&'\\') {
            last_close = Some(j);
            break;
        }
    }
    let Some(lc) = last_close else {
        return s.to_string();
    };
    for p in 0..chars.len() {
        let (Some(&pc), Some(&oc)) = (chars.get(p), chars.get(p.saturating_add(1))) else {
            break;
        };
        if pc != '\\' && oc == open && lc >= p.saturating_add(3) {
            let mut out: String = chars.get(..=p).unwrap_or(&[]).iter().collect();
            out.push_str("...");
            out.extend(chars.get(lc.saturating_add(1)..).unwrap_or(&[]).iter());
            return out;
        }
    }
    s.to_string()
}

/// Go `regexp.MustCompile("([^\\])\\[a-zA-Z]").ReplaceAllString(s, "$1...")`: in Go syntax `\[`
/// is a literal `[`, so this replaces the literal text `[a-zA-Z]` after a non-backslash.
fn strip_escaped_letters_literal(s: &str) -> String {
    const LIT: &[char] = &['[', 'a', '-', 'z', 'A', '-', 'Z', ']'];
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while let Some(&c) = chars.get(i) {
        let rest = chars.get(i.saturating_add(1)..).unwrap_or(&[]);
        if c != '\\' && rest.starts_with(LIT) {
            out.push(c);
            out.push_str("...");
            i = i.saturating_add(1).saturating_add(LIT.len());
            continue;
        }
        out.push(c);
        i = i.saturating_add(1);
    }
    out
}

/// True when `shortcut` is absent or occurs in `"http://"` + `text` (urlfilter `matchShortcut`).
pub fn shortcut_present(shortcut: Option<&str>, text: &str) -> bool {
    match shortcut {
        None => true,
        Some(sc) => {
            if text.contains(sc) {
                return true;
            }
            // Occurrences overlapping the `http://` prefix.
            let mut url = String::with_capacity(URL_PREFIX.len().saturating_add(sc.len()));
            url.push_str(URL_PREFIX);
            url.push_str(text.get(..sc.len().min(text.len())).unwrap_or(text));
            url.contains(sc)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split() {
        let t = split_network("@@||example.org^$important,dnstype=A").unwrap();
        assert!(t.exception);
        assert_eq!(t.pattern, "||example.org^");
        assert_eq!(t.options, "important,dnstype=A");
        let t = split_network("/ads$/").unwrap();
        assert_eq!(t.pattern, "/ads$/");
        assert!(!t.has_options);
        let t = split_network("/ads$/$important").unwrap();
        assert_eq!(t.pattern, "/ads$/");
        assert_eq!(t.options, "important");
        let t = split_network("||a.com^$dnsrewrite=NOERROR;TXT;a\\$b").unwrap();
        assert_eq!(t.options, "dnsrewrite=NOERROR;TXT;a$b");
        assert!(split_network("@@").is_none());
        // The options hold regexes themselves.
        for (rule, pattern, options) in [
            (
                r"/^x\.js$/$script,header=etag:/^W/",
                r"/^x\.js$/",
                "script,header=etag:/^W/",
            ),
            (r"/[/$script]a/$image", r"/[/$script]a/", "image"),
            (
                r"||x.com^$doc,ipaddress=/^(1\.2)$/",
                "||x.com^",
                r"doc,ipaddress=/^(1\.2)$/",
            ),
            (
                r"||x.com^$doc,ipaddress=/a$/|/b$/",
                "||x.com^",
                "doc,ipaddress=/a$/|/b$/",
            ),
            ("/a$domain=x/", "/a$domain=x/", ""),
            ("/a$/$image/", "/a$/$image/", ""),
            // Unknown options: the last `$`, as urlfilter has it.
            ("||x.com^$doc,bogus$image=1,x", "||x.com^$doc,bogus", "image=1,x"),
        ] {
            let t = split_network(rule).unwrap();
            assert_eq!(
                (t.pattern.as_str(), t.options.as_str()),
                (pattern, options),
                "{rule}"
            );
        }
        assert_eq!(split_escaped("a,,b\\,c", ',', '\\'), vec!["a", "b,c"]);
    }

    /// Each `$` tried as the start of the options costs a read of the rest of the line, so only
    /// sixteen from each end are: without that limit a line of 65 KB takes seconds.
    #[test]
    fn sixteen_option_starts_are_tried() {
        let pattern_of = |rule: &str| split_network(rule).unwrap().pattern;
        // The first and the last sixteen of a pattern that starts with `/`.
        let options = |inner: usize| format!("$image,ipaddress={}", "$b".repeat(inner));
        for (before, inner, found) in [(15, 16, true), (16, 15, true), (16, 16, false)] {
            let pattern = format!("/x{}/", "/$a".repeat(before));
            let rule = format!("{pattern}{}", options(inner));
            assert_eq!(pattern_of(&rule) == pattern, found, "{rule}");
        }
        // The last sixteen of any other.
        for (inner, found) in [(15, true), (16, false)] {
            let rule = format!("||x.com^{}", options(inner));
            assert_eq!(pattern_of(&rule) == "||x.com^", found, "{rule}");
        }
    }

    #[test]
    fn regexes() {
        assert_eq!(
            pattern_to_go_regex("||example.org^"),
            format!("{REGEX_START_URL}example\\.org{REGEX_SEPARATOR}")
        );
        assert_eq!(pattern_to_go_regex("|example.org|"), "^example\\.org$");
        assert_eq!(pattern_to_go_regex("a|b"), "a\\|b");
        assert_eq!(pattern_to_go_regex("ads*.com"), "ads.*\\.com");
        assert_eq!(pattern_to_go_regex("/a.b/"), "a.b");
        assert_eq!(pattern_to_go_regex("||"), ".*");
        assert_eq!(pattern_to_go_regex("|"), ".*");
        assert_eq!(pattern_to_go_regex("x|"), "x$");
        assert_eq!(pattern_to_go_regex("a||"), "a\\|$");
        assert_eq!(pattern_to_go_regex("|||"), format!("{REGEX_START_URL}$"));
        assert_eq!(pattern_to_go_regex("*ad*"), ".*ad.*");
    }

    #[test]
    fn targets() {
        assert_eq!(match_target("||a.com^"), MatchTarget::HttpHost);
        assert_eq!(match_target("://a.com^"), MatchTarget::HttpHost);
        assert_eq!(match_target("/banner."), MatchTarget::HttpHost);
        assert_eq!(match_target("/ba."), MatchTarget::HttpHost);
        assert_eq!(match_target("/b."), MatchTarget::Host);
        assert_eq!(match_target("|a.com^"), MatchTarget::Host);
        assert_eq!(match_target("/regex/"), MatchTarget::Host);
        assert_eq!(
            match_target("HTTP://x"),
            MatchTarget::Host,
            "the prefix test is case-sensitive"
        );
        assert_eq!(match_target("ads."), MatchTarget::Host);
    }

    #[test]
    fn shortcuts() {
        assert_eq!(shortcut("||example.org^").as_deref(), Some("example.org"));
        assert_eq!(shortcut("||ads*.example.org^").as_deref(), Some(".example.org"));
        assert_eq!(shortcut("a^").as_deref(), None);
        assert_eq!(shortcut("/ads|tracker/").as_deref(), Some("tracker"));
        assert_eq!(shortcut(r"/\bads\b/").as_deref(), Some("bads"));
        assert_eq!(shortcut("/ads?x/").as_deref(), None);
        assert_eq!(shortcut("/(ads|track)er/").as_deref(), Some("er"));
        assert_eq!(shortcut("/ad\\.server/").as_deref(), Some("server"));
        assert_eq!(shortcut("/[a-z]{3}banner/").as_deref(), Some("banner"));
        assert_eq!(shortcut("/x[a-zA-Z]yz/").as_deref(), None.or(Some("yz")));
        assert_eq!(shortcut("||example.org^*ads").as_deref(), Some("example.org"));
        assert_eq!(shortcut("http://ads.").as_deref(), Some("http://ads."));
        assert_eq!(
            shortcut("ads-one*two-xyz").as_deref(),
            Some("ads-one"),
            "the first of two as long"
        );
        assert_eq!(shortcut("/a{2}b{3}/"), None, "a one-byte shortcut is none");
        assert_eq!(shortcut("/\\101/").as_deref(), Some("101"));
        assert!(shortcut_present(Some("://ex"), "example.org"));
        assert!(shortcut_present(Some("p://"), "x"));
        assert!(!shortcut_present(Some("bads"), "ads.example"));
    }

    #[test]
    fn regexp_shortcut_bracket_stripping() {
        assert_eq!(strip_brackets("...a{1}b{2}c", '{', '}'), "...a...c");
        assert_eq!(strip_brackets("...a\\{1\\}b", '{', '}'), "...a\\{1\\}b");
        assert_eq!(strip_escaped_letters_literal("...x[a-zA-Z]yz"), "...x...yz");
        assert_eq!(strip_escaped_letters_literal("\\[a-zA-Z]"), "\\[a-zA-Z]");
    }
}
