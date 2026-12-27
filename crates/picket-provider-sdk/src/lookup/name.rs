//! The name label check: the `LookupClient` passes a module only names whose labels hold just letters,
//! digits, hyphens and underscores; any other name is Unknown without a call, unless its caller asks
//! about the domain it is in ([`judged_name`]). Names that pass are also exactly the ones whose log text
//! and AdGuard text form are the name itself.

use std::borrow::Cow;

/// The longest name in text form, without a trailing dot (RFC 1035 §3.1: 255 wire bytes).
pub const MAX_NAME: usize = 253;
/// The longest label.
pub const MAX_LABEL: usize = 63;

/// The name a module gets: ASCII-lowercased, without a trailing dot. `None` when a label is
/// empty, longer than 63 bytes or holds anything but letters, digits, `-` and `_`, when the name
/// is longer than 253 bytes, or when it is the root.
pub fn check_name(name: &str) -> Option<Cow<'_, str>> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() || name.len() > MAX_NAME {
        return None;
    }
    let mut upper = false;
    for label in name.split('.') {
        if label.is_empty() || label.len() > MAX_LABEL {
            return None;
        }
        for b in label.bytes() {
            match b {
                b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' => {}
                b'A'..=b'Z' => upper = true,
                _ => return None,
            }
        }
    }
    Some(if upper {
        Cow::Owned(name.to_ascii_lowercase())
    } else {
        Cow::Borrowed(name)
    })
}

/// The name a provider can be asked about for `name`, in log text (a dot within a label is `\046` there, so
/// each `.` parts two labels): `name` itself as [`check_name`] gives it, or for one with an odd label the
/// longest domain it is in that passes and has two labels or more. Without that, anyone could get
/// past a provider that knows a domain with a label such as `a!`. The caller sees to it that the domain is
/// one it may ask about.
pub fn judged_name(name: &str) -> Option<Cow<'_, str>> {
    let text = name.strip_suffix('.').unwrap_or(name);
    let mut longest = check_name(text);
    if longest.is_none() {
        for (dot, _) in text.rmatch_indices('.') {
            let Some(domain) = check_name(&text[dot + 1..]) else {
                break;
            };
            if domain.contains('.') {
                longest = Some(domain);
            }
        }
    }
    longest
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_with_an_odd_label_gives_the_domain_it_is_in() {
        for (name, judged) in [
            ("a.example.com.", Some("a.example.com")),
            ("A!b.Evil.example", Some("evil.example")),
            ("ok.a b.www.evil.example.", Some("www.evil.example")),
            ("a\\092.evil.example", Some("evil.example")),
            ("a\\046b.evil.example", Some("evil.example")),
            ("a!b.example", None),
            ("a..evil.example", Some("evil.example")),
            ("", None),
            (".", None),
        ] {
            assert_eq!(judged_name(name).as_deref(), judged, "{name:?}");
        }
    }

    #[test]
    fn label_check() {
        assert_eq!(check_name("Ads.Example.com.").unwrap(), "ads.example.com");
        assert_eq!(check_name("a_b-c.d9").unwrap(), "a_b-c.d9");
        assert!(matches!(check_name("x.example"), Some(Cow::Borrowed(_))));
        for bad in [
            "",
            ".",
            "a..b",
            ".a",
            "a b.c",
            "a!b.c",
            "é.example",
            "a\\.b.c",
            "*.example",
        ] {
            assert!(check_name(bad).is_none(), "{bad:?}");
        }
        assert!(check_name(&"a".repeat(63)).is_some());
        assert!(check_name(&"a".repeat(64)).is_none());
        let long = vec!["abcdefghi"; 26].join("."); // 26*10-1 = 259
        assert!(check_name(&long).is_none());
    }
}
