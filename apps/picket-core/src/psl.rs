//! Registrable domains from the Public Suffix List, bundled in `data/public_suffix_list.dat`
//! (publicsuffix.org, MPL-2.0; refreshed with releases). Core never fetches it at run time, so
//! operator rules and alert grouping work offline and decide the same way on every instance of a
//! release.

use std::sync::OnceLock;

const ROOT: &str = include_str!("../data/tlds-alpha-by-domain.txt");

pub fn root_version() -> &'static str {
    ROOT.lines().next().unwrap_or_default().trim_start_matches("# ")
}

/// Look up the root label once per entry. For the few root labels without an explicit
/// PSL rule, check the full name as well (the PSL can contain a wildcard or a child).
fn feed_notice(key: &str) -> Option<picket_rules::classify::NoticeReason> {
    use picket_rules::classify::NoticeReason;
    static ROOT_LABELS: OnceLock<std::collections::HashMap<String, bool>> = OnceLock::new();
    let root = ROOT_LABELS.get_or_init(|| {
        let trie = rules_list().trie();
        ROOT.lines()
            .skip(1)
            .map(|line| {
                let label = line.to_ascii_lowercase();
                let known = trie.public_suffix_match(&label).known;
                (label, known)
            })
            .collect()
    });
    let tld = key.split('.').next()?;
    match root.get(tld) {
        None => Some(NoticeReason::UndelegatedTld),
        Some(true) => None,
        Some(false) => {
            let name = picket_rules::name::reverse_dotted(key);
            (!rules_list().trie().public_suffix_match(&name).known)
                .then_some(NoticeReason::UnknownPublicSuffix)
        }
    }
}

pub fn rule_notice(rule: &picket_rules::Rule) -> Option<picket_rules::classify::NoticeReason> {
    match rule.kind {
        picket_rules::Kind::Name | picket_rules::Kind::HostMapping => feed_notice(&rule.key),
        _ => None,
    }
}

pub fn suffix_version() -> &'static str {
    picket_rules::psl::BUNDLED_TEXT
        .lines()
        .find_map(|l| l.strip_prefix("// VERSION: "))
        .unwrap_or_default()
}

/// The bundled list parsed once into [`picket_rules::psl::PublicSuffixList`]: used for
/// `$denyallow` entity expansion, the reference matcher, the public-suffix guardrail,
/// registrable-domain extraction, and feed root notices.
pub fn rules_list() -> &'static picket_rules::psl::PublicSuffixList {
    picket_rules::psl::bundled()
}

/// The registrable domain of `name` (its public suffix plus one label), lowercase, without a
/// trailing dot; `None` for a name that is itself a public suffix (`co.uk`, `com`), an IP
/// address, an invalid label, or empty. Unknown suffixes follow the list's implicit `*` rule
/// (the last label). `name` is log text, whose `\DDD` escapes make a name longer than 253 bytes; a dot
/// inside a label is one of them.
pub fn registrable_domain(name: &str) -> Option<String> {
    let n = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if n.is_empty() || n.len() > crate::logs::decode::MAX_NAME || n.split('.').any(str::is_empty) {
        return None;
    }
    let suffix = rules_list().trie().public_suffix_match(&n).suffix;
    if suffix.is_empty() || suffix.len() >= n.len() {
        return None;
    }
    let prefix = n.strip_suffix(suffix)?.strip_suffix('.')?;
    let label = prefix.rsplit('.').next()?;
    if label.is_empty() {
        return None;
    }
    Some(format!("{label}.{suffix}"))
}

/// Names reserved for local use that the list carries only because they sit in a delegated
/// zone: `home.arpa` (RFC 8375), the default `lanca.zones`.
const LOCAL_USE: &[&str] = &["home.arpa"];

/// True when `name` is itself a public suffix by an explicit rule of the list (`com`, `co.uk`,
/// `github.io`, `in-addr.arpa`), other than a name reserved for local use (`home.arpa`). A name
/// that is a suffix only by the implicit `*` rule (`lan`, `internal`) isn't one: nobody on the
/// internet registers under it.
pub fn is_public_suffix(name: &str) -> bool {
    let n = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if n.is_empty() || n.split('.').any(str::is_empty) || LOCAL_USE.contains(&n.as_str()) {
        return false;
    }
    let m = rules_list().trie().public_suffix_match(&n);
    m.known && m.suffix == n
}

/// The key security alerts about a name group on: its registrable domain, or the full name when
/// it has none.
pub fn grouping_key(name: &str) -> String {
    registrable_domain(name).unwrap_or_else(|| name.trim().trim_end_matches('.').to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_list_parses() {
        assert!(!rules_list().is_empty());
    }

    #[test]
    fn feed_root_diagnostics_are_independent_of_psl_boundaries() {
        assert_eq!(
            feed_notice("lan.printer"),
            Some(picket_rules::classify::NoticeReason::UndelegatedTld)
        );
        assert_eq!(feed_notice("uk.co.example"), None);
        assert_eq!(
            feed_notice("za.example"),
            Some(picket_rules::classify::NoticeReason::UnknownPublicSuffix)
        );
        assert_eq!(feed_notice("za.co.example"), None);
        assert_eq!(feed_notice("io.github"), None);
        assert!(is_public_suffix("github.io"));
        assert!(root_version().contains("UTC"));
        assert!(suffix_version().contains("UTC"));
    }

    #[test]
    fn public_suffixes() {
        for n in [
            "com",
            "co.uk",
            "github.io",
            "in-addr.arpa",
            "arpa",
            "Com.",
            "foo.ck",
        ] {
            assert!(is_public_suffix(n), "{n}");
        }
        for n in [
            "home.arpa",
            "lan",
            "internal",
            "za",
            "www.ck",
            "example.com",
            "home.example.co.uk",
            "192.0.2.1",
            ".com",
            "",
        ] {
            assert!(!is_public_suffix(n), "{n}");
        }
    }

    #[test]
    fn grouping() {
        assert_eq!(grouping_key("a.b.Example.co.uk."), "example.co.uk");
        assert_eq!(grouping_key("com"), "com");
        assert_eq!(grouping_key("localhost"), "localhost");
        assert_eq!(registrable_domain("printer.lan").as_deref(), Some("printer.lan"));
        assert_eq!(registrable_domain("www.ck").as_deref(), Some("www.ck"));
        assert_eq!(registrable_domain("foo.ck"), None);
        assert_eq!(registrable_domain("a.foo.ck").as_deref(), Some("a.foo.ck"));
        assert_eq!(registrable_domain("192.0.2.1"), None);
        assert_eq!(registrable_domain(".example.com"), None);
        assert_eq!(registrable_domain("a..example.com"), None);
        // A name of bytes that logs escape: 240 of them in four labels, one of them a dot.
        let label = "\\200".repeat(60);
        let long = format!("{label}.{label}.{label}.{label}");
        assert_eq!(grouping_key(&format!("{long}.example.com")), "example.com");
        assert_eq!(grouping_key("a\\046b.example.com"), "example.com");
        assert_eq!(grouping_key(r"x.a\046b.com"), r"a\046b.com");
        assert_eq!(registrable_domain(&"a.".repeat(600)), None);
    }

    /// A block of a delegated top-level domain is broad, however the lists are refreshed.
    #[test]
    fn a_block_of_any_delegated_domain_is_broad() {
        for tld in super::ROOT.lines().skip(1) {
            let line = format!("||{tld}^");
            let items = picket_rules::classify::classify_adblock_line(&line, false);
            let picket_rules::classify::Line::Items(items) = items else {
                panic!("{line}: skipped");
            };
            let broad = items.iter().any(|i| match i {
                picket_rules::classify::Item::Rule(r) => picket_rules::compile::is_broad(r),
                _ => false,
            });
            assert!(broad, "{line}");
        }
    }
}
