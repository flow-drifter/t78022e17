//! Rule-text hostname validation. Wire names never pass through this module.
use std::borrow::Cow;

use icu_properties::{CodePointMapData, props::Script};

use crate::name::NameError;

mod pvalid;

pub(crate) fn ace(label: &str) -> bool {
    label.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("xn--"))
}

/// Process already encoded labels with the same UTS 46 settings as Unicode input.
/// The common ASCII case avoids the Unicode tables.
pub(crate) fn ascii(name: &str, strict: bool) -> Result<Cow<'_, str>, NameError> {
    let encoded = if name.is_ascii() && !name.split('.').any(ace) {
        Cow::Borrowed(name)
    } else {
        let ascii = encode_hostname(name)?;
        if label_dropped(name, &ascii) || (name.is_ascii() && !name.eq_ignore_ascii_case(&ascii)) {
            return Err(NameError::Idna);
        }
        Cow::Owned(ascii)
    };
    if strict {
        validate_strict(name, &encoded)?;
    }
    Ok(encoded)
}

// Reject UTS 46 normalization that collapses a non-empty label to empty (e.g. a soft-hyphen
// label) or changes the label count, while leaving existing empty labels for `check_rule_name`.
fn label_dropped(name: &str, ascii: &str) -> bool {
    let mut orig = name.split(['.', '\u{3002}', '\u{ff0e}', '\u{ff61}']);
    let mut enc = ascii.split('.');
    loop {
        match (orig.next(), enc.next()) {
            (Some(o), Some(e)) => {
                if !o.is_empty() && e.is_empty() {
                    return true;
                }
            }
            (None, None) => return false,
            _ => return true,
        }
    }
}

fn service_label(label: &str) -> bool {
    label.strip_prefix('_').is_some_and(|s| {
        !s.is_empty()
            && !s.starts_with('-')
            && !s.ends_with('-')
            && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

// Preserve DNS service labels while UTS 46 checks bidi across the hostname labels.
fn encode_hostname(name: &str) -> Result<String, NameError> {
    let labels = name.split(['.', '\u{3002}', '\u{ff0e}', '\u{ff61}']);
    // The usual case, without the work for service labels.
    if !name.contains('_') || !labels.clone().any(service_label) {
        return idna::domain_to_ascii(name).map_err(|_| NameError::Idna);
    }
    let masked: Vec<_> = labels
        .clone()
        .map(|s| if service_label(s) { "a" } else { s })
        .collect();
    let ascii = idna::domain_to_ascii(&masked.join(".")).map_err(|_| NameError::Idna)?;
    let mut encoded: Vec<_> = ascii.split('.').collect();
    if encoded.len() != masked.len() {
        return Err(NameError::Idna);
    }
    for (label, original) in encoded.iter_mut().zip(labels) {
        if service_label(original) {
            *label = original;
        }
    }
    Ok(encoded.join("."))
}

// The UTS 46 implementation checks joiner context, leading combining marks, hyphens,
// DNS lengths and the domain-wide bidi rule. Require the unmapped Unicode spelling
// to encode identically as well (including NFC), and apply RFC 5892's character rules.
fn validate_strict(name: &str, ascii: &str) -> Result<(), NameError> {
    let mut hostname = Vec::new();
    let mut encoded = ascii.split('.');
    for original in name.split('.') {
        let label = encoded.next().ok_or(NameError::Idna)?;
        if original.is_empty() {
            if !label.is_empty() {
                return Err(NameError::Idna);
            }
            continue;
        }
        if original.starts_with('_') {
            if !service_label(original) {
                return Err(NameError::Idna);
            }
            hostname.push("a");
            continue;
        }
        hostname.push(label);
        let unicode = if ace(original) {
            let lower = original.to_ascii_lowercase();
            Cow::Owned(
                idna::punycode::decode_to_string(lower.get(4..).ok_or(NameError::Idna)?)
                    .ok_or(NameError::Idna)?,
            )
        } else if original.is_ascii() {
            continue;
        } else if original.bytes().any(|b| b.is_ascii_uppercase()) {
            // ASCII case is insignificant in both the U-label and its A-label.
            Cow::Owned(original.to_ascii_lowercase())
        } else {
            Cow::Borrowed(original)
        };
        let payload = label.get(4..).filter(|_| ace(label)).ok_or(NameError::Idna)?;
        if !idna::punycode::encode_str(&unicode).is_some_and(|p| p.eq_ignore_ascii_case(payload))
            || !permitted(&unicode)
        {
            return Err(NameError::Idna);
        }
    }
    if encoded.next().is_some() {
        return Err(NameError::Idna);
    }
    if hostname.is_empty() {
        return Ok(());
    }
    idna::domain_to_ascii_strict(&hostname.join("."))
        .map(|_| ())
        .map_err(|_| NameError::Idna)
}

fn permitted(label: &str) -> bool {
    let script = CodePointMapData::<Script>::new();
    let mut previous = None;
    let mut chars = label.chars().peekable();
    while let Some(c) = chars.next() {
        let ok = match c {
            '\u{200c}' | '\u{200d}' => true, // CONTEXTJ is checked by idna.
            '·' => previous == Some('l') && chars.peek() == Some(&'l'),
            '\u{375}' => chars.peek().is_some_and(|&n| script.get(n) == Script::Greek),
            '\u{5f3}' | '\u{5f4}' => previous.is_some_and(|n| script.get(n) == Script::Hebrew),
            '・' => label
                .chars()
                .any(|n| matches!(script.get(n), Script::Han | Script::Hiragana | Script::Katakana)),
            '\u{660}'..='\u{669}' => !label.chars().any(|n| ('\u{6f0}'..='\u{6f9}').contains(&n)),
            '\u{6f0}'..='\u{6f9}' => true, // The other digit set checks for mixing.
            _ => {
                let cp = u32::from(c);
                let pos = pvalid::RANGES.partition_point(|&(_, end)| end < cp);
                pvalid::RANGES.get(pos).is_some_and(|&(start, _)| start <= cp)
            }
        };
        if !ok {
            return false;
        }
        previous = Some(c);
    }
    true
}

#[cfg(test)]
mod tests {
    use crate::classify::{ErrorReason, Item, Line, WarnReason};
    use crate::formats::{Format, ReadOptions, parse_line_with};
    use crate::rule::Kind;

    fn item(format: Format, text: &str, strict: bool) -> Item {
        let read = ReadOptions {
            strict_hostnames: strict,
            ..ReadOptions::default()
        };
        let Line::Items(mut items) = parse_line_with(format, read, text, false) else {
            panic!("missing result for {text}");
        };
        // Text that names and URLs can both hold is a browser rule too.
        if let [Item::Rule(_), Item::Rule(browser)] = items.as_slice() {
            assert_eq!(browser.kind, Kind::Network, "{text}");
            items.pop();
        }
        assert_eq!(items.len(), 1, "{text}");
        items.remove(0)
    }

    #[test]
    fn unicode_and_encoded_spellings_have_one_literal_policy() {
        for (name, strict_ok) in [
            ("XN--BCHER-KVA.com", true),
            ("bücher.com", true),
            ("Bücher.com", true),
            ("L·L.com", true),
            ("ab--cd.example.com", false),
            ("é.com", true),
            ("xn--9ca.com", true),
            ("faß.de", true),
            ("xn--fa-hia.de", true),
            ("l·l.com", true),
            ("xn--ll-0ea.com", true),
            ("ب\u{200c}ب.com", true),
            ("a·b.com", false),
            ("xn--ab-0ea.com", false),
            ("☃.com", false),
            ("xn--n3h.com", false),
            ("😀.com", false),
            ("xn--e28h.com", false),
            ("a’b.com", false),
            ("xn--ab-n2t.com", false),
            ("Ⅷ.com", false),
            ("e\u{301}.com", false),
            ("a・b.com", false),
            ("カ・ナ.com", true),
        ] {
            for strict in [false, true] {
                for (format, line) in [
                    (Format::Plain, name.to_owned()),
                    (Format::Hosts, format!("0.0.0.0 {name}")),
                    (Format::Adblock, name.to_owned()),
                    (Format::Adblock, format!("||{name}^")),
                ] {
                    let result = item(format, &line, strict);
                    if !strict || strict_ok {
                        assert!(
                            matches!(result, Item::Rule(ref r) if r.kind == Kind::Name),
                            "{line} ({strict}): {result:?}"
                        );
                    } else {
                        assert_eq!(result, Item::Error(ErrorReason::BadName), "{line}");
                    }
                }
            }
        }
    }

    #[test]
    fn service_labels_survive_idna_and_keep_the_owner_name_limits() {
        use crate::name::RuleName;
        for strict in [false, true] {
            for (source, expected) in [
                ("_sip._tcp.bücher.com", "_sip._tcp.xn--bcher-kva.com"),
                ("_SIP._tcp.א.com", "_sip._tcp.xn--4db.com"),
                ("_sip._tcp.xn--4db.com", "_sip._tcp.xn--4db.com"),
            ] {
                assert_eq!(RuleName::parse_with(source, strict).unwrap().as_str(), expected);
                assert!(matches!(item(Format::Plain, source, strict), Item::Rule(r) if r.kind == Kind::Name));
            }
            let service = format!("_{}", "a".repeat(62));
            for bad in [
                "_sip.1a.א.com".to_string(),
                format!("{service}x.א.com"),
                format!("{service}.{service}.{service}.{service}.א.com"),
            ] {
                assert!(RuleName::parse_with(&bad, strict).is_err(), "{bad}");
            }
        }
        assert_eq!(
            RuleName::parse("_sip。א.com").unwrap().as_str(),
            "_sip.xn--4db.com"
        );
        assert!(RuleName::parse_with("_sip。א.com", true).is_err());
    }

    #[test]
    fn strict_hosts_preserve_adblock_fragments_and_check_domain_operands() {
        for strict in [false, true] {
            for line in [".bücher.com^", ".xn--bcher-kva.com^", ".example.com^"] {
                assert!(
                    matches!(item(Format::Adblock, line, strict), Item::Rule(r) if r.kind == Kind::Name),
                    "{line}"
                );
            }
            for line in [
                "||site.com^$domain=ok.com | xn--a.com",
                "||site.com^$from=~xn--a.com.*",
                "||site.com^$to=xn--a.com.*",
                "xn--a.com.*##.ad",
            ] {
                assert_eq!(
                    item(Format::Adblock, line, strict),
                    Item::Error(ErrorReason::BadName),
                    "{line}"
                );
            }
        }
        for line in ["-728x90-", "banner_ad", "ads.", ".gif$image", "-ads-$script"] {
            let default = item(Format::Adblock, line, false);
            assert!(matches!(default, Item::Rule(_)), "{line}: {default:?}");
            assert_eq!(item(Format::Adblock, line, true), default, "{line}");
        }
        assert!(matches!(
            item(Format::Adblock, "||site.com^$denyallow=a..b.*", false),
            Item::Rule(_)
        ));
    }

    #[test]
    fn dns_limits_apply_equally_to_encoded_and_unicode_literals() {
        let label = "ü".repeat(60);
        let payload = idna::punycode::encode_str(&label).unwrap();
        assert!(payload.len() + 4 > 63);
        for name in [format!("{label}.com"), format!("xn--{payload}.com")] {
            for strict in [false, true] {
                for line in [
                    name.clone(),
                    format!(".{name}"),
                    format!("||{name}^"),
                    format!("||site.com^$denyallow={name}"),
                    format!("||site.com^$dnsrewrite=NOERROR;CNAME;{name}"),
                ] {
                    assert_eq!(
                        item(Format::Adblock, &line, strict),
                        Item::Error(ErrorReason::BadName),
                        "{line}"
                    );
                }
            }
        }
    }

    #[test]
    fn malformed_rewrite_fields_remain_modifier_warnings() {
        for strict in [false, true] {
            for corrupt in [
                "xn--a.com.",
                "aא.com.",
                "a\u{200d}b.com.",
                "1a.xn--4db.com.",
                "a.\u{00ad}.com.",
            ] {
                let line = format!("||site.com^$dnsrewrite=NOERROR;CNAME;{corrupt}");
                assert_eq!(
                    item(Format::Adblock, &line, strict),
                    Item::Error(ErrorReason::BadName),
                    "{line} ({strict})"
                );
            }
            for target in ["bad..name", "example.com.", "xn--n3h.com."] {
                let line = format!("||site.com^$dnsrewrite=NOERROR;CNAME;{target}");
                assert!(
                    matches!(
                        item(Format::Adblock, &line, strict),
                        Item::Warning {
                            reason: crate::classify::WarnReason::InvalidModifierValue,
                            ..
                        }
                    ),
                    "{line}"
                );
            }
        }
    }

    #[test]
    fn corrupt_literals_never_reach_adblock_pattern_fallback() {
        for bad in [
            "xn--999999999999.com",
            "XN--.com",
            "xn--a.com",
            "xn--ab-r13a.com",
            "xn--dca.com",
            "a\u{200d}b.com",
            "aא.com",
        ] {
            for strict in [false, true] {
                for line in [
                    bad.to_owned(),
                    format!("||{bad}^"),
                    format!("|{bad}^"),
                    format!("*.{bad}^"),
                    format!("||{bad}$important"),
                    format!("||{bad}/path$image"),
                    format!("|https://{bad}/path$script"),
                    format!("|https://{bad}?q"),
                    format!("||{bad}?q"),
                    format!("|https://{bad}#fragment"),
                    format!("||{bad}#fragment"),
                    format!("0.0.0.0 {bad}"),
                    format!("||ok.example^$denyallow={bad}"),
                    format!("||ok.example^$dnsrewrite=NOERROR;CNAME;{bad}"),
                    format!("||ok.example^$domain={bad}"),
                ] {
                    // DNS carries the encoded ones as they are: a block of one is skipped as that.
                    let block = !line.contains('$') || line.ends_with("$important");
                    let literal = !strict && bad.is_ascii() && block;
                    let want = if literal {
                        Item::Warning {
                            rule_type: Some(crate::RuleType::Dns),
                            reason: WarnReason::InvalidPunycode,
                        }
                    } else {
                        Item::Error(ErrorReason::BadName)
                    };
                    assert_eq!(item(Format::Adblock, &line, strict), want, "{line}");
                }
            }
        }
        for text in [
            "/xn--.*/",
            "*xn--999999999999*",
            "|https://good.com/?xn--a.com",
            "|https://good.com#xn--a.com",
            "||good.com?xn--a.com",
            "||site.com^$domain=/x|xn--a.com|y/",
        ] {
            assert!(
                matches!(item(Format::Adblock, text, true), Item::Rule(_)),
                "{text}"
            );
        }
    }

    #[test]
    fn empty_label_adblock_fragments_and_operands_preserve_idn_validity() {
        for strict in [false, true] {
            // Leading-dot Adblock fragments and anchored empty-label patterns keep pattern/network
            // classification for valid ASCII, Unicode and A-label spellings alike.
            for (line, kind) in [
                (".example.com", Kind::Pattern),
                (".xn--bcher-kva.com", Kind::Pattern),
                (".xn--p1ai", Kind::Pattern),
                ("||.example.com^", Kind::Pattern),
                ("||.xn--bcher-kva.com^", Kind::Pattern),
                ("||..^$dnstype=A", Kind::Pattern),
                (".example.com$image", Kind::Network),
                (".bücher.com$image", Kind::Network),
                (".xn--bcher-kva.com$image", Kind::Network),
                (".рф$image", Kind::Network),
                (".xn--p1ai$image", Kind::Network),
            ] {
                assert!(
                    matches!(item(Format::Adblock, line, strict), Item::Rule(ref r) if r.kind == kind),
                    "{line} ({strict}): {:?}",
                    item(Format::Adblock, line, strict)
                );
            }
            // No name has such text, and a browser meets the encoded spelling.
            for line in [".bücher.com", ".рф", "||.bücher.com^"] {
                let unusable = Item::Warning {
                    rule_type: Some(crate::rule::RuleType::Dns),
                    reason: WarnReason::Unusable,
                };
                assert_eq!(item(Format::Adblock, line, strict), unusable, "{line}");
            }
            // Plain and hosts feeds still reject empty labels as BadName.
            for (fmt, line) in [
                (Format::Plain, "..bücher.com"),
                (Format::Plain, "a..xn--bcher-kva.com"),
                (Format::Hosts, "0.0.0.0 .bücher.com"),
                (Format::Hosts, "0.0.0.0 .xn--bcher-kva.com"),
            ] {
                assert_eq!(
                    item(fmt, line, strict),
                    Item::Error(ErrorReason::BadName),
                    "{line} ({strict})"
                );
            }
            // Corrupt A-labels and normalization-dropped labels remain BadName even with empty labels
            // or earlier syntax-invalid $denyallow operands.
            for line in [
                ".xn--a.com",
                ".xn--a.com$image",
                "||.xn--a.com^",
                "a.\u{00ad}.com",
                "\u{00ad}.com",
                "||site.com^$denyallow=a..xn--a.*",
                "||site.com^$denyallow=bad..name|xn--a.com,image",
                "||site.com^$denyallow=xn--a.com|bad..name,image",
                "||site.com^$denyallow=~ok.com|xn--a.com,image",
                "||site.com^$denyallow=~xn--a.com,image",
                "||site.com^$denyallow=1.2.3.4|xn--a.com",
            ] {
                assert_eq!(
                    item(Format::Adblock, line, strict),
                    Item::Error(ErrorReason::BadName),
                    "{line} ({strict})"
                );
            }
            // Empty-label $denyallow entities and invalid values match across compatible and strict modes.
            for line in [
                "||site.com^$denyallow=a..b.*",
                "||site.com^$denyallow=a..bücher.*",
                "||site.com^$denyallow=a..xn--bcher-kva.*",
            ] {
                assert!(
                    matches!(item(Format::Adblock, line, strict), Item::Rule(ref r) if r.kind == Kind::Name),
                    "{line} ({strict}): {:?}",
                    item(Format::Adblock, line, strict)
                );
            }
            assert!(
                matches!(
                    item(Format::Adblock, "||site.com^$denyallow=bad..name", strict),
                    Item::Warning {
                        reason: crate::classify::WarnReason::InvalidModifierValue,
                        ..
                    }
                ),
                "bad..name ({strict})"
            );
        }
        // Strict-invalid IDN labels with leading dots are read as valid ones in compatible mode and fail in
        // strict mode.
        assert!(
            matches!(item(Format::Adblock, ".xn--n3h.com", false), Item::Rule(ref r) if r.kind == Kind::Pattern)
        );
        for line in [".☃.com", ".xn--n3h.com"] {
            assert_eq!(
                item(Format::Adblock, line, true),
                Item::Error(ErrorReason::BadName),
                "{line} (strict)"
            );
        }
    }

    #[test]
    fn strict_hosts_reach_suricata_names_domain_lists_and_cosmetic_rules() {
        let sig = r#"alert dns any any -> any any (dns.query; content:"ab--cd.example"; startswith; endswith; sid:1;)"#;
        assert!(matches!(item(Format::Suricata, sig, false), Item::Rule(_)));
        assert!(!matches!(item(Format::Suricata, sig, true), Item::Rule(_)));
        for line in ["||site.example^$domain=ab--cd.example", "ab--cd.example##.ad"] {
            assert!(
                matches!(item(Format::Adblock, line, false), Item::Rule(_)),
                "{line}"
            );
            assert_eq!(
                item(Format::Adblock, line, true),
                Item::Error(ErrorReason::BadName),
                "{line}"
            );
        }
    }

    #[test]
    fn strict_hosts_check_service_labels_and_characters_in_context() {
        for (name, ok) in [
            ("_a-b.example.com", true),
            ("_.example.com", false),
            ("_-a.example.com", false),
            ("_a-.example.com", false),
            ("_a_b.example.com", false),
            // RFC 5892, appendix A: characters allowed only beside certain others.
            ("l\u{b7}a.example", false),
            ("\u{375}\u{3b1}.example", true),
            ("\u{375}a.example", false),
            ("\u{5d0}\u{5f3}.example", true),
            ("\u{628}\u{5f3}.example", false),
            ("\u{628}\u{661}.example", true),
            ("\u{628}\u{6f1}.example", true),
        ] {
            let got = matches!(item(Format::Plain, name, true), Item::Rule(_));
            assert_eq!(got, ok, "{name}");
        }
    }
}
