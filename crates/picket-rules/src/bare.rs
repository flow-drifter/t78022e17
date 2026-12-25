//! Lines that are only a hostname glob (`ad*.bigmir.net`) or a regex for a domain and its
//! subdomains (`(^|\.)gvgmall\.com$`), as Plain and mixed lists hold them. urlfilter reads both as
//! text to find anywhere in a name, so the glob would block `bad1.bigmir.net.evil.net` and the
//! regex nothing. Lines with Adblock syntax (`||ad*.bigmir.net^`, `/…/`) are never read here.

use crate::flags::Flags;
use crate::formats::{DomainsAs, ReadOptions};
use crate::name::{MAX_NAME_LEN, RuleName, is_key_byte};
use crate::rule::{Kind, Rule, RuleSpec, RuleType};

/// A hostname with `*` in it, lowercase. A star inside a label takes any bytes of that label, or
/// none; a label that is only a star is one label or more, whatever they hold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Glob {
    labels: Vec<String>,
}

impl Glob {
    /// Reads a token that can only mean a hostname: every label is one, and the labels after the
    /// last star are fixed and end in a known public suffix. That leaves out parts of URLs
    /// (`.histats.*.js`), addresses (`10.10.34.*`) and open endings (`lurkmore.*`, `ads*.example.`).
    /// A star at the start (`*-ad.example.com`) is Adblock's "anything before", dots included.
    pub fn parse(token: &str, strict: bool) -> Option<Glob> {
        if !token.contains('*')
            || token.starts_with('*')
            || token.contains("**")
            || token.len() > MAX_NAME_LEN
        {
            return None;
        }
        let labels: Vec<String> = token
            .split('.')
            .map(|l| glob_label(l, strict))
            .collect::<Option<_>>()?;
        let glob = Glob { labels };
        let suffixes = crate::psl::bundled().trie();
        (suffixes.public_suffix_match(&glob.ending()).known && glob.text().len() <= MAX_NAME_LEN)
            .then_some(glob)
    }

    /// The labels after the last star.
    fn ending(&self) -> String {
        let fixed = self.labels.iter().rev().take_while(|l| !l.contains('*')).count();
        let from = self.labels.len().saturating_sub(fixed);
        self.labels.get(from..).unwrap_or(&[]).join(".")
    }

    pub fn text(&self) -> String {
        self.labels.join(".")
    }

    /// True when [`DomainsAs::Subdomains`] makes the glob cover the names below its matches: not
    /// when a public suffix may be one of them (`c*.uk` matches `co.uk`).
    pub fn covers_subdomains(&self) -> bool {
        !crate::psl::bundled().trie().may_hold_suffix(&self.labels)
    }

    /// The rule: a regex, since AdGuard's `*` crosses labels and this one doesn't. A backslash starts an
    /// escape in a name's text form, where `\.` is a dot inside a label and no boundary.
    pub fn rule(&self, domains_as: DomainsAs) -> Rule {
        let subdomains = domains_as == DomainsAs::Subdomains && self.covers_subdomains();
        let labels: Vec<String> = self
            .labels
            .iter()
            .map(|l| match l.as_str() {
                "*" => r"[^\\.]+(\.[^\\.]+)*".to_string(),
                l => l.replace('*', r"[^\\.]*"),
            })
            .collect();
        Rule {
            rule_type: RuleType::Dns,
            kind: Kind::Regex,
            key: format!(
                "/{}{}$/",
                if subdomains { r"(^|[^\\]\.)" } else { "^" },
                labels.join(r"\.")
            ),
            flags: Flags::B_EXACT,
            spec: RuleSpec {
                glob: Some(self.text()),
                ..RuleSpec::default()
            },
        }
    }
}

fn glob_label(label: &str, strict: bool) -> Option<String> {
    if label.contains('*') {
        let label = label.to_ascii_lowercase();
        let ok = label.len() <= crate::name::MAX_LABEL_LEN && label.bytes().all(|b| b == b'*' || is_key_byte(b))
            // Strict names check what is written around a star too.
            && (!strict || RuleName::parse_with(&label.replace('*', "a"), true).is_ok());
        return ok.then_some(label);
    }
    // One label by itself: a Unicode full stop would make two.
    let name = RuleName::parse_with(label, strict).ok()?;
    (name.label_count() == 1).then(|| name.as_str().to_string())
}

/// What stands before the name in a regex that matches a name and everything below it.
const NAME_AND_BELOW: &[&str] = &[
    r"(^|\.)",
    r"(\.|^)",
    r"(?:^|\.)",
    r"(?:\.|^)",
    r"^(.*\.)?",
    r"^(.+\.)?",
    r"^(?:.*\.)?",
    r"^(?:.+\.)?",
];

/// The name of a regex that matches exactly that name and everything below it. One that matches
/// anything else, if only through an unescaped dot, is not such a regex.
pub(crate) fn domain_regex(token: &str, strict: bool) -> Option<RuleName> {
    let body = token.strip_suffix('$')?;
    let body = NAME_AND_BELOW.iter().find_map(|p| body.strip_prefix(p))?;
    let mut text = String::with_capacity(body.len());
    let mut chars = body.chars();
    while let Some(c) = chars.next() {
        text.push(match c {
            '\\' => chars.next().filter(|c| matches!(c, '.' | '-'))?,
            c if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') => c.to_ascii_lowercase(),
            _ => return None,
        });
    }
    RuleName::parse_with(&text, strict)
        .ok()
        .filter(|n| n.as_str() == text)
}

/// The rule of a token that is a [`Glob`] or a [`domain_regex`].
pub(crate) fn rule(token: &str, read: ReadOptions) -> Option<Rule> {
    if let Some(name) = domain_regex(token, read.strict_hostnames) {
        let flags = Flags::B_EXACT | Flags::B_SUBS;
        return Some(crate::classify::name_rule(&name, flags, RuleSpec::default()));
    }
    Glob::parse(token, read.strict_hostnames).map(|g| g.rule(read.domains_as))
}

/// True for text that is meant as a regex and has no `/…/` around it: it has an escape after an
/// anchor or a group, or it ends in `$` and has regex syntax. No name or Adblock pattern does. An
/// escaped `$` is a literal one in Adblock rules, and their options may hold a regex
/// (`^banner^$domain=/^www\./`).
pub(crate) fn is_undelimited_regex(text: &str) -> bool {
    let text = text.replace(r"\$", "");
    let pattern = text.split('$').next().unwrap_or(&text);
    (pattern.starts_with(['^', '(', '\\']) && pattern.contains('\\'))
        || (text.strip_suffix('$') == Some(pattern)
            && !pattern.starts_with(['/', '|', '@'])
            && pattern.contains(['\\', '[', '(']))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BundleMatcher, BundlePurpose, Outcome, QueryCtx};

    const LOOSE: ReadOptions = ReadOptions {
        domains_as: DomainsAs::Exact,
        bare_ips: crate::formats::BareIps::Keep,
        strict_hostnames: false,
        literal_punycode: false,
        all_as_dns: false,
        important_all_as_dns: false,
        downloaded: false,
    };
    const WIDE: ReadOptions = ReadOptions {
        domains_as: DomainsAs::Subdomains,
        ..LOOSE
    };

    /// Whether `rule`, read back from storage, blocks `name` as a bundle's matcher decides it.
    fn applies(rule: &Rule, name: &str) -> bool {
        let stored = Rule::from_stored(
            rule.rule_type.as_str(),
            rule.kind.as_str(),
            &rule.key,
            rule.flags.bits(),
            &rule.value_json(),
        );
        assert_eq!(stored.as_ref(), Ok(rule));
        let bundle = BundleMatcher::new(BundlePurpose::Block, vec![rule.clone()]);
        let labels: Vec<&[u8]> = name.split('.').map(str::as_bytes).collect();
        bundle.match_name(&labels, &QueryCtx::default()).outcome == Outcome::Block
    }

    fn matches(token: &str, read: ReadOptions, name: &str) -> bool {
        let rule = rule(token, read).unwrap_or_else(|| panic!("{token} is no bare form"));
        applies(&rule, name)
    }

    #[test]
    fn a_glob_is_anchored_and_its_stars_stay_in_their_labels() {
        for (glob, yes, no) in [
            (
                "ad*.bigmir.net",
                &["ad1.bigmir.net", "ad.bigmir.net", "ad-x_1.bigmir.net"][..],
                &[
                    "bad1.bigmir.net",
                    "ad.x.bigmir.net",
                    "bigmir.net",
                    "ad1.bigmir.net.evil.net",
                    "ad1.bigmir.network",
                    "ad1xbigmir.net",
                ][..],
            ),
            (
                "ad.*.tbn.ru",
                &["ad.x.tbn.ru", "ad.x.y.tbn.ru"],
                &["ad.tbn.ru", "bad.x.tbn.ru", "ad.x.tbn.ru.evil.net"],
            ),
            (
                "tags.*.greylabeldelivery.com",
                &[
                    "tags.eu.greylabeldelivery.com",
                    "tags.nba.com.greylabeldelivery.com",
                    "tags.kmart.com.au.greylabeldelivery.com",
                ],
                &[
                    "tags.greylabeldelivery.com",
                    "webtags.nba.com.greylabeldelivery.com",
                    "tags.nba.com.greylabeldelivery.com.evil.net",
                ],
            ),
            (
                "analytics*.*.mcafee.com",
                &[
                    "analytics2.eu.mcafee.com",
                    "analytics.eu.mcafee.com",
                    "analytics2.eu.x.mcafee.com",
                ],
                &["analytics2.mcafee.com", "x.analytics.mcafee.com"],
            ),
            ("AD*.Bigmir.net", &["ad1.bigmir.net"], &["bad1.bigmir.net"]),
            (
                "mkt*1.com",
                &["mkt21.com", "mkt1.com"],
                &["mkt2.com", "mkt.x1.com"],
            ),
            ("ad*.bücher.de", &["ad1.xn--bcher-kva.de"], &["ad1.bucher.de"]),
        ] {
            for name in yes {
                assert!(matches(glob, LOOSE, name), "{glob} {name}");
                assert!(!matches(glob, LOOSE, &format!("www.{name}")), "{glob} www.{name}");
                assert!(matches(glob, WIDE, name), "{glob} {name}");
                assert!(matches(glob, WIDE, &format!("a.www.{name}")), "{glob} www.{name}");
            }
            for name in no {
                assert!(!matches(glob, LOOSE, name), "{glob} {name}");
                assert!(!matches(glob, WIDE, name), "{glob} {name}");
            }
        }
    }

    #[test]
    fn other_text_with_a_star_is_no_glob() {
        for text in [
            "*-ad.sm.cn*",
            "*norgeskosalg.",
            ".histats.*.js",
            "directtrack.*.js",
            "lurkmore.*",
            "10.10.34.*",
            "10.*.34.1",
            "cms-clickmap-prod-*.*.",
            "adservice.google..*",
            "rgmechanicsgames.com*VPN.exe",
            "*-ad.sm.cn",
            "*.ad*.bigmir.net",
            "ad**.bigmir.net",
            "ad*.bigmir.net^",
            "||ad*.bigmir.net",
            "ad*.bigmir.net/x",
            "ad*.home.lan",
            "ad*",
            "*",
            "bigmir.net",
        ] {
            assert_eq!(rule(text, WIDE), None, "{text}");
        }
        assert_eq!(rule(&format!("a*.{}example.com", "x.".repeat(130)), WIDE), None);
        for (text, strict) in [
            ("ad*.example.com", true),
            ("ad_*.example.com", false),
            ("-ad*.example.com", false),
        ] {
            assert!(Glob::parse(text, false).is_some(), "{text}");
            assert_eq!(Glob::parse(text, true).is_some(), strict, "{text}");
        }
    }

    #[test]
    fn a_glob_that_may_be_a_public_suffix_never_covers_what_is_below() {
        for (glob, covers) in [
            ("c*.uk", false),
            ("co*.uk", false),
            ("g*b.io", false),
            ("a*.uk", false),
            ("sch*.uk", false),
            ("kawa*.jp", false),
            ("sch*.co.uk", true),
            ("comp*.amazonaws.com", true),
            ("tracker*.uk", true),
            ("cow*.uk", true),
            ("mkt*1.com", true),
            ("x*.compute.amazonaws.com", false),
            ("ad*.github.io", true),
            ("s*.amazonaws.com", false),
            ("ad*.bigmir.net", true),
            // A star that is a whole label may hold more labels of a suffix: `pvt.k12.ma.us` and
            // `*.hosting.myjino.ru` are some.
            ("pvt.*.us", false),
            ("reklama.*.ru", false),
            ("ad.*.tbn.ru", true),
            ("tags.*.greylabeldelivery.com", true),
        ] {
            let parsed = Glob::parse(glob, false).unwrap();
            assert_eq!(parsed.covers_subdomains(), covers, "{glob}");
        }
        assert!(matches("co*.uk", WIDE, "co.uk"));
        assert!(!matches("co*.uk", WIDE, "example.co.uk"));
        assert!(matches("pvt.*.us", WIDE, "pvt.k12.ma.us"));
        assert!(!matches("pvt.*.us", WIDE, "tenant.pvt.k12.ma.us"));
    }

    /// The text looked for is a glob's own, as names have it, and is in all that the glob matches.
    #[test]
    fn a_glob_is_found_by_its_longest_text() {
        for (glob, text, name) in [
            ("ad*.bigmir.net", ".bigmir.net", "ad1.bigmir.net"),
            ("AD*.Bigmir.net", ".bigmir.net", "ad1.bigmir.net"),
            ("ad*.bücher.de", ".xn--bcher-kva.de", "ad1.xn--bcher-kva.de"),
            (
                "safety.apple.com.*.science",
                "safety.apple.com.",
                "safety.apple.com.x.science",
            ),
            ("a*b*cow.uk", "cow.uk", "a1b2cow.uk"),
        ] {
            for read in [LOOSE, WIDE] {
                let r = rule(glob, read).unwrap();
                assert_eq!(
                    r.pattern_spec().unwrap().shortcut.as_deref(),
                    Some(text),
                    "{glob}"
                );
                assert!(applies(&r, name), "{glob} {name}");
            }
            assert!(matches(glob, WIDE, &format!("www.{name}")), "{glob}");
        }
        // The same regex written in a list keeps AdGuard's.
        let written = Rule {
            spec: RuleSpec::default(),
            ..rule("ad*.bigmir.net", LOOSE).unwrap()
        };
        let shortcut = written.pattern_spec().unwrap().shortcut;
        assert_eq!(shortcut.as_deref(), Some("bigmir"));
    }

    #[test]
    fn a_dot_inside_a_label_is_no_boundary() {
        let hits = |read, labels: &[&[u8]]| {
            let bundle =
                BundleMatcher::new(BundlePurpose::Block, vec![rule("ad*.bigmir.net", read).unwrap()]);
            bundle.match_name(labels, &QueryCtx::default()).outcome == Outcome::Block
        };
        for read in [LOOSE, WIDE] {
            assert!(hits(read, &[b"ad!1", b"bigmir", b"net"]));
            assert!(!hits(read, &[b"ad1.bigmir", b"net"]));
            assert!(!hits(read, &[b"x.ad1", b"bigmir", b"net"]));
        }
    }

    #[test]
    fn domain_regexes_are_the_name_and_below() {
        let both = Flags::B_EXACT | Flags::B_SUBS;
        for prefix in NAME_AND_BELOW {
            for (name, key) in [
                (r"gvgmall\.com", "com.gvgmall"),
                (r"Game\-forge\.com", "com.game-forge"),
            ] {
                let rule = rule(&format!("{prefix}{name}$"), LOOSE).unwrap();
                assert_eq!(
                    (rule.kind, rule.key.as_str(), rule.flags),
                    (Kind::Name, key, both)
                );
                // The regex itself, written with its slashes, decides the same.
                let regex = Rule {
                    kind: Kind::Regex,
                    key: format!("/{prefix}{name}$/"),
                    flags: Flags::B_EXACT,
                    ..rule.clone()
                };
                for host in [
                    "gvgmall.com",
                    "www.gvgmall.com",
                    "notgvgmall.com",
                    "gvgmall.com.evil.net",
                ] {
                    assert_eq!(
                        applies(&rule, host),
                        applies(&regex, host),
                        "{prefix}{name} {host}"
                    );
                }
            }
        }
        for text in [
            r"(^|\.)gvgmall.com$",
            r"(^|\.)gvgmall\.com",
            r"gvgmall\.com$",
            r"^gvgmall\.com$",
            r"(^|\.)gvg[a-z]+\.com$",
            r"(^|\.)(a|b)\.com$",
            r"(^|\.)gvgmall\.com\.$",
            r"(^|\.)gvgmall\d\.com$",
            r"(^|\.)$",
            r"(^|\.)bücher\.de$",
            r"/(^|\.)gvgmall\.com$/",
        ] {
            assert_eq!(domain_regex(text, false), None, "{text}");
        }
    }
}
