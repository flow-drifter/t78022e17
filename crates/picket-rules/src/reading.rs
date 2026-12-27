//! What the text of a network rule can match, which decides what the rule is for: DNS, browsers,
//! both or neither (`docs/hostname-policy.md`, "Which rules go where").

use std::sync::OnceLock;

use crate::adguard::{self, MatchTarget};
use crate::analysis::{self, Budget, NFA_SIZE_LIMIT};
use crate::psl;
use crate::wildcard::MAX_PATTERN_LEN;

/// The work that deciding a rule may take ([`Budget`]). A list is read whole before any limit on the
/// number of its rules applies, so one line can't take long; past it, or past [`MAX_PATTERN_LEN`], a rule
/// keeps the reading of its form.
const DECIDING_WORK: u64 = 100_000;
/// The largest automaton built to read a rule, besides what its own text takes. Building one isn't
/// charged to the work, and `a{1000}` asks for a large one in a few bytes. The largest in 114 public
/// lists takes 180 kB.
const NFA_LIMIT: usize = 512 * 1024;
/// About what a byte of text takes in an automaton without a repeat, so a long list of names has room.
const NFA_BYTES_PER_BYTE: usize = 64;

/// The bytes of ordinary hostnames, of IPv4 texts and of IPv6 texts.
const TEXTS: [&[u8]; 3] = [
    b"abcdefghijklmnopqrstuvwxyz0123456789-_.",
    b"0123456789.",
    b"0123456789abcdef:",
];

/// True unless `pattern` (normalised, or a `/regex/`) can match no ordinary hostname, no IPv4 text
/// and no IPv6 text, such as `&ad=` and `||example.com^*?ad`. One that can't be decided can match, and
/// so can a regex that Go refuses, which is left as it is.
pub(crate) fn can_match_dns(pattern: &str) -> bool {
    if adguard::matches_all(pattern) || !may_need_proof(pattern) {
        return true;
    }
    let mut texts: Vec<&[u8]> = TEXTS.to_vec();
    texts.retain(|bytes| !holds_other_bytes(pattern, bytes));
    if texts.is_empty() {
        return false;
    }
    pattern.len() > MAX_PATTERN_LEN || is_bounded_name(pattern) || is_proven_to_match(pattern, &texts)
}

/// `||name^|` and `|name^|` with a name of ordinary labels, which match that name.
fn is_bounded_name(pattern: &str) -> bool {
    let name = pattern.strip_prefix("||").or_else(|| pattern.strip_prefix('|'));
    name.and_then(|name| name.strip_suffix("^|")).is_some_and(|name| {
        name.split('.')
            .all(|l| !l.is_empty() && picket_api::names::is_ordinary_label(l.as_bytes()))
    })
}

/// True unless the automaton of `pattern` matches nothing made of the bytes of one of `texts`.
fn is_proven_to_match(pattern: &str, texts: &[&[u8]]) -> bool {
    // A regex that Go refuses, or one too large.
    let regex = adguard::pattern_ascii_regex(pattern).ok();
    let Some(nfa) = regex.and_then(|regex| analysis::build_nfa(&regex, nfa_limit(pattern))) else {
        return true;
    };
    let prefix = analysis::prefix_of(adguard::match_target(pattern));
    let mut budget = Budget::new(DECIDING_WORK);
    texts
        .iter()
        .any(|text| analysis::can_match_text(&nfa, prefix, text, &mut budget) != Ok(Some(false)))
}

/// The size limit for the automaton of `pattern`.
fn nfa_limit(pattern: &str) -> usize {
    let text = pattern.len().saturating_mul(NFA_BYTES_PER_BYTE);
    NFA_LIMIT.saturating_add(text).min(NFA_SIZE_LIMIT)
}

/// True for text that needs a byte outside `bytes` in the name or address itself, not in the `http://` a
/// few rules are matched with: a quick answer for most rules that need a proof.
fn holds_other_bytes(pattern: &str, bytes: &[u8]) -> bool {
    let in_text = pattern.starts_with("||") || adguard::match_target(pattern) == MatchTarget::Host;
    let text = pattern.trim_start_matches('|');
    let text = text.strip_suffix('|').unwrap_or(text);
    in_text
        && !adguard::is_regex_pattern(pattern)
        && text
            .bytes()
            .any(|b| !matches!(b, b'*' | b'^') && !bytes.contains(&b.to_ascii_lowercase()))
}

/// False for text made of hostname bytes, stars and anchors, with a `^` at most at its end.
fn may_need_proof(pattern: &str) -> bool {
    let text = pattern.strip_suffix('^').unwrap_or(pattern);
    adguard::is_regex_pattern(pattern)
        || !text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'*' | b'|'))
}

/// True for text that is no rule: whitespace, quotes, markup, other scripts, or a comma in text
/// that is no part of a URL (`a.example,b.example`). What follows a `^` is one (`||example.com^*,`).
pub(crate) fn is_no_rule(pattern: &str) -> bool {
    let host = pattern.split('^').next().unwrap_or(pattern);
    !pattern.is_ascii()
        || pattern.contains(|c: char| c.is_ascii_whitespace() || matches!(c, '<' | '>' | '"'))
        || (host.contains(',') && !pattern.contains(['?', '&', '=', '/', '%']))
}

/// `/^https?:\/\/host/` as `/^host/`, when what is left names particular hosts. Names have no scheme,
/// so the regex as written matches none.
pub(crate) fn without_scheme(pattern: &str) -> Option<String> {
    if pattern.len() > MAX_PATTERN_LEN {
        return None;
    }
    let body = pattern.strip_prefix("/^http")?.strip_suffix('/')?;
    let body = body
        .strip_prefix("s?")
        .or_else(|| body.strip_prefix('s'))
        .unwrap_or(body)
        .strip_prefix(':')?;
    let slash = |s| str::strip_prefix(s, "\\/").or_else(|| str::strip_prefix(s, "/"));
    let rest = slash(slash(body)?)?;
    // The `^` belongs to the first of several alternatives only. A rest that isn't a regex by itself
    // starts with a repetition of the last slash.
    let ast = regex_syntax::ast::parse::Parser::new().parse(rest).ok()?;
    if matches!(ast, regex_syntax::ast::Ast::Alternation(_)) {
        return None;
    }
    let host = format!("/^{rest}/");
    names_hosts(&host).then_some(host)
}

/// True for a regex that matches something and none of the names and addresses that a rule for
/// particular hosts would not match: well-known ones, made-up ones for every first character, and
/// documentation addresses.
fn names_hosts(pattern: &str) -> bool {
    let Ok(regex) = adguard::pattern_ascii_regex(pattern) else {
        return false;
    };
    let Ok(built) = analysis::build_regex_within(&regex, nfa_limit(pattern)) else {
        return false;
    };
    let shortcut = adguard::shortcut(pattern);
    let hit = |text: &str| adguard::shortcut_present(shortcut.as_deref(), text) && built.is_match(text);
    let made_up = || {
        (b'a'..=b'z').chain(b'0'..=b'9').any(|c| {
            ["com", "net", "org", "invalid"]
                .iter()
                .any(|tld| hit(&format!("{}picket-probe.{tld}", char::from(c))))
        })
    };
    can_match_dns(pattern)
        && !crate::compile::PROBE_NAMES.iter().any(|name| hit(name))
        && !["192.0.2.1", "203.0.113.77"].iter().any(|ip| hit(ip))
        && !made_up()
}

/// `://text` as `||text`, for text with an open end. Not when an ICANN public suffix begins with the
/// text's hostname bytes: `://com` finds names that start with `com`, and `||com` blocks all of `.com`.
pub(crate) fn host_start_as_label_start(pattern: &str) -> Option<String> {
    let text = pattern.strip_prefix("://")?;
    let is_host_byte = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
    let fixed = text.split(|c| !is_host_byte(c)).next().unwrap_or("");
    (!text.ends_with(['^', '|']) && !begins_public_suffix(fixed)).then(|| format!("||{text}"))
}

/// True when an ICANN public suffix starts with `text`. `*.ck` makes every `label.ck` one.
fn begins_public_suffix(text: &str) -> bool {
    /// The suffixes, and what follows the star of those with one.
    static SUFFIXES: OnceLock<[Vec<&str>; 2]> = OnceLock::new();
    let [suffixes, below] = SUFFIXES.get_or_init(|| {
        let icann = || psl::bundled().rules().iter().filter(|r| r.icann);
        let mut all: Vec<&str> = icann()
            .map(|r| r.rule.trim_start_matches(['*', '.', '!']))
            .collect();
        let mut below: Vec<&str> = icann().filter_map(|r| r.rule.strip_prefix("*.")).collect();
        all.sort_unstable();
        below.sort_unstable();
        [all, below]
    });
    // The first that doesn't sort before the text starts with it if any does.
    let begins = |sorted: &[&str], text: &str| {
        let first = sorted.partition_point(|s| *s < text);
        sorted.get(first).is_some_and(|s| s.starts_with(text))
    };
    let text = text.to_ascii_lowercase();
    let rest = text.split_once('.').map_or("", |(_, rest)| rest);
    begins(suffixes, &text) || (!rest.is_empty() && begins(below, rest))
}

/// The host of `||name` or `||name^|` when it may be a whole name rather than its beginning: no star,
/// separator, port or trailing dot.
pub(crate) fn open_ended_host(pattern: &str) -> Option<&str> {
    let host = pattern.strip_prefix("||")?;
    let host = host.strip_suffix("^|").unwrap_or(host);
    (!host.ends_with('.') && !host.contains(['*', '^', '|', '/', ':'])).then_some(host)
}

/// True for a normalised name of two labels or more under a known public suffix.
pub(crate) fn is_complete_name(name: &str) -> bool {
    let list = psl::bundled();
    name.contains('.') && list.trie().public_suffix_match(name).known && !list.is_public_suffix(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_dns_can_match() {
        for text in [
            "||a.com^*",
            "||a.com^^",
            "db8:*",
            "^abcd",
            "ads",
            "/^2001:db8:/",
            "/foo|https?:/",
            "*",
            "/(?=x)/",
        ] {
            assert!(can_match_dns(text), "{text}");
        }
        for text in [
            "&ad=",
            "||a.com^*?x",
            "^mgnl.js^",
            "stun:1.2.3.4^",
            "/^88\\.208:/",
            "/^https:\\/\\/foo\\//",
        ] {
            assert!(!can_match_dns(text), "{text}");
        }
    }

    /// `||name^|` is read without its automaton, and as that would have it.
    #[test]
    fn a_bounded_name_needs_no_automaton() {
        let long = "a".repeat(300);
        let names = [
            ("h1.dom1.lan", true),
            ("lan", true),
            ("Ads.LAN", true),
            ("_dmarc.corp-1.lan", true),
            ("-a-.b_", true),
            ("192.0.2.1", true),
            ("xn--999999999999.lan", true),
            (long.as_str(), true),
            ("", false),
            (".lan", false),
            ("a..lan", false),
            ("a.lan.", false),
            ("ads*.lan", false),
            ("a|b.lan", false),
            ("a.lan|", false),
            ("||a.lan", false),
            ("a^b.lan", false),
            ("a.lan^", false),
            ("a!b.lan", false),
            ("a/b.lan", false),
            ("a=b.lan", false),
            ("2001:db8::1", false),
            ("[2001:db8::1]", false),
            ("\u{e9}.lan", false),
        ];
        for (name, bounded) in names {
            for pattern in [format!("||{name}^|"), format!("|{name}^|")] {
                assert_eq!(is_bounded_name(&pattern), bounded, "{pattern}");
                assert_eq!(
                    can_match_dns(&pattern),
                    is_proven_to_match(&pattern, &TEXTS),
                    "{pattern}"
                );
            }
        }
        for pattern in [
            "a.lan^|",
            "||a.lan^",
            "||a.lan|",
            "||a.lan",
            "|a.lan^",
            "/^a.lan^|/",
        ] {
            assert!(!is_bounded_name(pattern), "{pattern}");
        }
    }

    /// Past the limits a rule keeps the reading of its form.
    #[test]
    fn automata_are_limited() {
        let large = "a{1000}".repeat(30);
        assert!(can_match_dns(&format!("/&{large}/")), "undecided");
        assert!(!can_match_dns("/&a{1000}/"));
        let hosts = format!("/^https?:\\/\\/ads{large}/");
        assert_eq!(without_scheme(&hosts), None);
        assert!(can_match_dns(&hosts));
    }

    /// A large but ordinary list of names in one regex isn't too large, nor are classes beyond ASCII.
    #[test]
    fn long_and_unicode_regexes_are_decided() {
        let names: Vec<String> = (0..230).map(|i| format!("ads{i}x\\.example")).collect();
        let regex = format!("^({})$/", names.join("|"));
        assert_eq!(
            without_scheme(&format!("/^https?:\\/\\/{}", &regex[1..])),
            Some(format!("/{regex}"))
        );
        assert_eq!(
            without_scheme(r"/^https?:\/\/ads[\pL\d]{1,63}\.com$/").as_deref(),
            Some(r"/^ads[\pL\d]{1,63}\.com$/")
        );
        for text in [r"/\p{Greek}{1000}/", r"/[\x{180}-\x{2000}]/", r"/&\pL/"] {
            assert!(!can_match_dns(text), "{text}");
        }
        for text in [r"/^zz1\pL{1000}$/", r"/\P{Greek}/", r"/[\x{100}-\x{3000}]/"] {
            assert!(can_match_dns(text), "{text}");
        }
    }

    #[test]
    fn schemes_leave_a_regex_for_particular_hosts() {
        assert_eq!(
            without_scheme("/^https://ads\\d+\\.com/").as_deref(),
            Some("/^ads\\d+\\.com/")
        );
        assert_eq!(
            without_scheme("/^http:\\/\\/ads\\d+\\.com$/").as_deref(),
            Some("/^ads\\d+\\.com$/")
        );
        assert_eq!(
            without_scheme("/^https?:\\//ads\\d+\\.com$/").as_deref(),
            Some("/^ads\\d+\\.com$/")
        );
        for regex in [
            "/^https?:\\/\\//",
            "/^https?:\\/\\/a/",
            "/^https?:\\/\\/z.*\\.net$/",
            "/^https?:\\/\\/ads\\.com$|^foo\\.com$/",
            "/^https?:\\/\\/[[:alnum:](]foo|^bar$/",
            "/^https?:\\/\\/?ads1\\.com/",
            "/^https?:\\/\\/\\d+\\.\\d+\\.\\d+\\.\\d+/",
            "/^https?:\\/\\/ads\\.com\\/x/",
            "/^ads\\.com/",
        ] {
            assert_eq!(without_scheme(regex), None, "{regex}");
        }
    }

    #[test]
    fn suffixes_that_begin_with_a_text() {
        for text in [
            "",
            "c",
            "com",
            "COM",
            "co.u",
            "co.uk",
            "kawasaki.jp",
            "co.ck",
            "x.kawasaki.j",
        ] {
            assert!(begins_public_suffix(text), "{text}");
        }
        for text in ["ads.", "ad-api-", "com.x", "193.143.1.", "github.io"] {
            assert!(!begins_public_suffix(text), "{text}");
        }
        assert_eq!(
            host_start_as_label_start("://r.rek*.com").as_deref(),
            Some("||r.rek*.com")
        );
        for text in ["://c*m", "://com^*", "://co.ck", "://com/*x"] {
            assert_eq!(host_start_as_label_start(text), None, "{text}");
        }
        assert_eq!(host_start_as_label_start("://ads*.co^"), None);
    }

    #[test]
    fn complete_names() {
        for (text, host) in [
            ("||a.com", Some("a.com")),
            ("||a.com^|", Some("a.com")),
            ("||a.com|", None),
            ("||a.", None),
            ("||a*.com", None),
        ] {
            assert_eq!(open_ended_host(text), host, "{text}");
        }
        assert!(is_complete_name("a.com") && is_complete_name("a.github.io"));
        for name in ["com", "co.uk", "github.io", "printer.lan", "countly-"] {
            assert!(!is_complete_name(name), "{name}");
        }
    }
}
