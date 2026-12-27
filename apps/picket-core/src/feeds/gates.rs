//! Update gates (feeds.md §5), as pure decisions over a run's counts.
//!
//! - **Parse errors** ≤ `max_parse_error_ratio` (errors ÷ non-empty, non-comment lines).
//! - `min_entries` ≤ total ≤ `max_entries` (per feed, across types).
//! - **Change ratio** per type: `|added| + |removed| ≤ max(max_change_ratio × previous total,
//!   min_change_allowance)`; skipped on a feed's first source run. Full replacements count
//!   missing aggregate entries as removals in both the applied and held comparisons.
//! - **Drop** per type that the listing replaces, where the change-ratio gate applies: a net drop (removed −
//!   added) of at least `reject_drop_ratio` × previous total, from `reject_drop_min_entries`
//!   previous entries.
//! - **Size**: what the feed would then hold stays within what core can hold in memory for one feed
//!   ([`size_gate`]). The limits are fixed, and every run that adds entries is judged by them.
//! - A parse-error, entry-count, drop or size failure **rejects** the run; a change-ratio failure
//!   **holds** it. Manual feeds skip the entry-count, drop and change-ratio gates.

use super::types::{ParseSummary, PolicyCounts, TypeCounts};
use crate::config::model::UpdateGates;
use crate::store::run::Load;

/// The gate of [`size_gate`].
pub const TOO_LARGE: &str = "too_large";
/// The most rules at one name, address or pattern. A build reads those at a key together, and some of
/// its steps compare them with each other. In 114 public lists the most is 5.
pub const MAX_AT_ONE_KEY: u64 = 1_000;
/// The most rules for IP addresses and ranges: half of what a bundle can be built with. The largest of 12 public
/// address lists has 3.04 million. Host names, in hosts format too, have no such limit.
pub const MAX_ADDRESS_RULES: u64 = 5_000_000;
/// The most of them for IPv6, and the most for IPv4 in one network like 10.0.0.0/8: half of what a bundle can be
/// built with. The largest of the 12 lists has 98,000 in one such network.
pub const MAX_IPV6_RULES: u64 = 1_000_000;
pub const MAX_IN_ONE_NET: u64 = 1_000_000;
/// The most bytes of patterns ([`Load::pattern_bytes`]). A build holds several copies, some of them
/// many times as long as the text. 114 public lists together have 0.07 MiB.
pub const MAX_PATTERN_BYTES: u64 = 8 << 20;
/// The most rules for patterns ([`Load::patterns`]). A build reads those of all its feeds at once, and stops
/// at 200,000. In 114 public lists the most is 1,420, in a Pi-hole user's 20,620.
pub const MAX_PATTERNS: u64 = 100_000;
/// The most bytes of conditions ([`Load::condition_bytes`]). A build holds every name, client and tag of
/// a rule by itself, which takes many times the memory of its text.
pub const MAX_CONDITION_BYTES: u64 = 8 << 20;
/// The most names, record types, clients and tags in the conditions of the rules for one name or address, or
/// for patterns that run together. The edge goes through them for each query of the name, about 27 ns for one.
pub const MAX_VALUES_TOGETHER: u64 = 10_000;
/// The most conditions that `$badfilter` rules leave in the rules they cancel for some queries only
/// ([`Load::badfilter_copies`]). A bundle can't be built with more than
/// [`picket_rules::badfilter::MAX_SUPPRESSOR_COPIES`], of all its feeds.
pub const MAX_BADFILTER_COPIES: u64 = 25_000;
/// The most exceptions with `$dnsrewrite` for patterns that nearly every name runs, and the most for patterns
/// whose text to search for starts alike. A bundle leaves out blocks past these numbers, but no exception, since
/// what it cancels would stand. 135 public lists have none.
pub const MAX_ALIKE_ANSWERS: u64 = picket_rules::admission::MAX_ALIKE as u64;
/// The most Suricata signatures, disabled ones included. A run holds them in memory. The Emerging
/// Threats Open rules have about 70,000.
pub const MAX_SIGNATURES: u64 = 500_000;

/// A gate's verdict.
#[derive(Clone, Debug, PartialEq)]
pub enum Verdict {
    Pass,
    /// Never applied (`rejected`).
    Reject {
        gate: &'static str,
        reason: String,
    },
    /// Waits for confirmation (`held`).
    Hold {
        reason: String,
    },
}

/// The change counts of one run against a reference set (the applied entries, or a held run's).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Changes {
    pub added: TypeCounts,
    pub removed: TypeCounts,
}

/// The parse-error and entry-count gates.
///
/// `dropped`: the rules the feed's `rule_policy` dropped, by option.
pub fn reject_gates(
    s: &UpdateGates,
    manual: bool,
    parse: &ParseSummary,
    dropped: &PolicyCounts,
    total: u64,
) -> Verdict {
    let ratio = parse.error_ratio();
    if ratio > s.max_parse_error_ratio {
        return Verdict::Reject {
            gate: "parse_errors",
            reason: format!(
                "{} of {} rule lines can't be read ({:.2} % > {:.2} %)",
                parse.errors,
                parse.rule_lines,
                ratio * 100.0,
                s.max_parse_error_ratio * 100.0
            ),
        };
    }
    if manual {
        return Verdict::Pass;
    }
    if let Some(min) = s.min_entries
        && total < min
    {
        let mut reason = format!("{total} entries, fewer than min_entries {min}");
        if let Some(ignored) = parse.warnings.get("BareIp") {
            reason.push_str(&format!(
                "; {ignored} lines are only an address, which the feed ignores (format_options.bare_ips)"
            ));
        }
        for (option, n) in dropped.iter().filter(|(_, n)| **n > 0) {
            let what = match option.as_str() {
                "redirects" => "send names to another address",
                "client_rules" => "are for some clients only",
                _ => "change pages in a browser",
            };
            reason.push_str(&format!(
                "; {n} rules {what}, which the feed drops (rule_policy.{option})"
            ));
        }
        return Verdict::Reject {
            gate: "entries",
            reason,
        };
    }
    if let Some(max) = s.max_entries
        && total > max
    {
        return Verdict::Reject {
            gate: "entries",
            reason: format!("{total} entries, more than max_entries {max}"),
        };
    }
    Verdict::Pass
}

/// The most changes a type may make against `prev_total` entries.
pub fn allowance(s: &UpdateGates, prev_total: u64) -> u64 {
    let by_ratio = (s.max_change_ratio * prev_total as f64).floor();
    let by_ratio = if by_ratio.is_finite() && by_ratio > 0.0 {
        crate::util::f64_to_u64(by_ratio)
    } else {
        0
    };
    by_ratio.max(s.min_change_allowance)
}

/// The size gate: `None` when a feed with `load` and `signatures` or more Suricata signatures stays
/// within what core can hold for one feed, else what it would have too much of.
pub fn size_gate(load: &Load, signatures: u64) -> Option<String> {
    let such_as = |what: &str, line: &str| {
        let line = crate::util::sanitize_for_message(line, 200);
        format!("{what}, such as \"{line}\"")
    };
    let (at_one_key, line) = &load.at_one_key;
    let (values, values_line) = &load.values_together;
    let (copies, copies_line) = &load.badfilter_copies;
    let (for_most, for_most_line) = &load.answers_for_most;
    let (alike, alike_line) = &load.answers_alike;
    [
        (
            *at_one_key,
            MAX_AT_ONE_KEY,
            "",
            such_as("rules for one name, address or pattern", line),
        ),
        (load.addresses, MAX_ADDRESS_RULES, "", "IP address rules (host names aren't limited in number)".into()),
        (load.addresses_v6, MAX_IPV6_RULES, "", "IP address rules for IPv6".into()),
        (
            load.in_one_net.0,
            MAX_IN_ONE_NET,
            "",
            format!("IP address rules in the network {}.0.0.0/8", load.in_one_net.1),
        ),
        (
            load.pattern_bytes,
            MAX_PATTERN_BYTES,
            "",
            "bytes of patterns and regular expressions with their options".into(),
        ),
        (
            load.patterns,
            MAX_PATTERNS,
            "",
            "rules with wildcards, regular expressions or parts of names".into(),
        ),
        (
            load.condition_bytes,
            MAX_CONDITION_BYTES,
            "",
            "bytes of conditions ($denyallow, $client, $ctag, $dnstype)".into(),
        ),
        (
            *values,
            MAX_VALUES_TOGETHER,
            "",
            such_as(
                "names, record types, clients and tags in the conditions of rules for one name or address, or for similar patterns",
                values_line,
            ),
        ),
        (
            *copies,
            MAX_BADFILTER_COPIES,
            "",
            such_as(
                "conditions that $badfilter rules can add to other rules",
                copies_line,
            ),
        ),
        (
            *for_most,
            MAX_ALIKE_ANSWERS,
            "",
            such_as(
                "exceptions with $dnsrewrite so general that nearly every name has to be compared with them, or with more than 8 signs ^",
                for_most_line,
            ),
        ),
        (
            *alike,
            MAX_ALIKE_ANSWERS,
            "",
            such_as(
                "exceptions with $dnsrewrite for patterns whose longest texts start alike",
                alike_line,
            ),
        ),
        (
            signatures,
            MAX_SIGNATURES,
            "at least ",
            "Suricata signatures".into(),
        ),
    ]
    .into_iter()
    .find(|(n, max, ..)| n > max)
    .map(|(n, max, at_least, of)| {
        format!(
            "With this update the feed would have {at_least}{} {of}. A feed can have {}; this limit is fixed.",
            grouped(n),
            grouped(max)
        )
    })
}

/// `n` with a comma every three digits.
fn grouped(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, d) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(d);
    }
    out
}

/// The change-ratio gate, per type: `None` when every type is within its limit, else which
/// type passed it and by how much.
pub fn change_gate(s: &UpdateGates, changes: &Changes, prev: &TypeCounts) -> Option<String> {
    for t in picket_rules::RuleType::ALL {
        let n = changes.added.get(t).saturating_add(changes.removed.get(t));
        let limit = allowance(s, prev.get(t));
        if n > limit {
            return Some(format!(
                "{} {} changes (+{} −{}) against {} entries, over the limit of {limit}",
                n,
                t.as_str(),
                changes.added.get(t),
                changes.removed.get(t),
                prev.get(t)
            ));
        }
    }
    None
}

/// The drop gate, per type: `None` when no type lost `reject_drop_ratio` of its previous
/// entries (net of the ones added), else which type did and by how much. Types with fewer than
/// `reject_drop_min_entries` previous entries are skipped.
pub fn drop_gate(s: &UpdateGates, changes: &Changes, prev: &TypeCounts) -> Option<String> {
    let ratio = s.reject_drop_ratio?;
    for t in picket_rules::RuleType::ALL {
        let before = prev.get(t);
        if before == 0 || before < s.reject_drop_min_entries {
            continue;
        }
        let dropped = changes.removed.get(t).saturating_sub(changes.added.get(t));
        #[allow(clippy::cast_precision_loss, reason = "a share of entry counts")]
        let share = dropped as f64 / before as f64;
        if share >= ratio {
            let after = before.saturating_sub(dropped);
            return Some(format!(
                "{} entries down from {before} to {after} (−{:.2} %, at least {:.2} %)",
                t.as_str(),
                share * 100.0,
                ratio * 100.0
            ));
        }
    }
    None
}

/// Change-ratio gate for original Suricata signatures.
pub fn suricata_change_gate(s: &UpdateGates, added: u64, removed: u64, prev: u64) -> Option<String> {
    let n = added.saturating_add(removed);
    let limit = allowance(s, prev);
    if n > limit {
        return Some(format!(
            "{n} suricata signature changes (+{added} −{removed}) against {prev} signatures, over the limit of {limit}"
        ));
    }
    None
}

/// Drop gate for original Suricata signatures.
pub fn suricata_drop_gate(s: &UpdateGates, added: u64, removed: u64, prev: u64) -> Option<String> {
    let ratio = s.reject_drop_ratio?;
    if prev == 0 || prev < s.reject_drop_min_entries {
        return None;
    }
    let dropped = removed.saturating_sub(added);
    #[allow(clippy::cast_precision_loss, reason = "a share of entry counts")]
    let share = dropped as f64 / prev as f64;
    if share >= ratio {
        let after = prev.saturating_sub(dropped);
        return Some(format!(
            "suricata signatures down from {prev} to {after} (−{:.2} %, at least {:.2} %)",
            share * 100.0,
            ratio * 100.0
        ));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(errors: u64, rule_lines: u64) -> ParseSummary {
        ParseSummary {
            errors,
            rule_lines,
            ..ParseSummary::default()
        }
    }

    #[test]
    fn each_gate() {
        let s = UpdateGates {
            min_entries: Some(10),
            max_entries: Some(100),
            ..UpdateGates::default()
        };
        assert_eq!(
            reject_gates(&s, false, &parse(0, 50), &PolicyCounts::new(), 50),
            Verdict::Pass
        );
        assert!(matches!(
            reject_gates(&s, false, &parse(2, 100), &PolicyCounts::new(), 50),
            Verdict::Reject {
                gate: "parse_errors",
                ..
            }
        ));
        assert_eq!(
            reject_gates(&s, false, &parse(1, 100), &PolicyCounts::new(), 50),
            Verdict::Pass,
            "1 % is allowed"
        );
        assert!(matches!(
            reject_gates(&s, false, &parse(0, 5), &PolicyCounts::new(), 5),
            Verdict::Reject { gate: "entries", .. }
        ));
        assert!(matches!(
            reject_gates(&s, false, &parse(0, 500), &PolicyCounts::new(), 500),
            Verdict::Reject { gate: "entries", .. }
        ));
        // Manual feeds keep the parse-error gate only.
        assert_eq!(
            reject_gates(&s, true, &parse(0, 5), &PolicyCounts::new(), 5),
            Verdict::Pass
        );
        assert!(matches!(
            reject_gates(&s, true, &parse(5, 5), &PolicyCounts::new(), 5),
            Verdict::Reject { .. }
        ));
        // Default min_entries (1) rejects empty non-manual runs, while manual feeds skip it.
        let def = UpdateGates::default();
        assert_eq!(def.min_entries, Some(1));
        assert!(matches!(
            reject_gates(&def, false, &parse(0, 0), &PolicyCounts::new(), 0),
            Verdict::Reject { gate: "entries", .. }
        ));
        assert_eq!(
            reject_gates(&def, false, &parse(0, 1), &PolicyCounts::new(), 1),
            Verdict::Pass
        );
        assert_eq!(
            reject_gates(&def, true, &parse(0, 0), &PolicyCounts::new(), 0),
            Verdict::Pass
        );
        // Explicit null keeps min_entries disabled (e.g. saved feeds or intentional overrides).
        let explicit_null: UpdateGates = serde_json::from_str(r#"{"min_entries":null}"#).unwrap();
        assert_eq!(explicit_null.min_entries, None);
    }

    /// What core can hold of one feed: each limit itself passes, one more doesn't, and the reason has
    /// the count and the limit.
    #[test]
    fn a_feed_has_a_size() {
        let load = |at_one_key, addresses, pattern_bytes, condition_bytes| Load {
            at_one_key: (at_one_key, "||x.example^".into()),
            addresses,
            addresses_v6: MAX_IPV6_RULES,
            in_one_net: (MAX_IN_ONE_NET, 10),
            pattern_bytes,
            condition_bytes,
            patterns: MAX_PATTERNS,
            values_together: (MAX_VALUES_TOGETHER, String::new()),
            badfilter_copies: (MAX_BADFILTER_COPIES, String::new()),
            answers_for_most: (MAX_ALIKE_ANSWERS, String::new()),
            answers_alike: (MAX_ALIKE_ANSWERS, String::new()),
        };
        let full = load(
            MAX_AT_ONE_KEY,
            MAX_ADDRESS_RULES,
            MAX_PATTERN_BYTES,
            MAX_CONDITION_BYTES,
        );
        assert_eq!(size_gate(&full, MAX_SIGNATURES), None);
        for (load, signatures, says) in [
            (
                load(1_001, 0, 0, 0),
                0,
                "1,001 rules for one name, address or pattern, such as \"||x.example^\". A feed can have 1,000;",
            ),
            (
                load(1, 5_000_001, 0, 0),
                0,
                "5,000,001 IP address rules (host names aren't limited in number). A feed can have 5,000,000;",
            ),
            (
                load(1, 0, 8_388_609, 0),
                0,
                "8,388,609 bytes of patterns and regular expressions with their options. A feed can have 8,388,608;",
            ),
            (
                load(1, 0, 0, 8_388_609),
                0,
                "8,388,609 bytes of conditions ($denyallow, $client, $ctag, $dnstype). A feed can have 8,388,608;",
            ),
            (
                load(1, 0, 0, 0),
                500_001,
                "at least 500,001 Suricata signatures. A feed can have 500,000;",
            ),
        ] {
            let reason = size_gate(&load, signatures).unwrap();
            assert!(reason.contains(says), "{reason}");
        }
        let load = Load {
            addresses_v6: MAX_IPV6_RULES + 1,
            ..full.clone()
        };
        let reason = size_gate(&load, 0).unwrap();
        let says = "have 1,000,001 IP address rules for IPv6. A feed can have 1,000,000;";
        assert!(reason.contains(says), "{reason}");
        let load = Load {
            in_one_net: (MAX_IN_ONE_NET + 1, 10),
            ..full.clone()
        };
        let reason = size_gate(&load, 0).unwrap();
        let says = "have 1,000,001 IP address rules in the network 10.0.0.0/8. A feed can have 1,000,000;";
        assert!(reason.contains(says), "{reason}");
        let load = Load {
            patterns: MAX_PATTERNS + 1,
            ..full.clone()
        };
        let reason = size_gate(&load, 0).unwrap();
        let says = "have 100,001 rules with wildcards, regular expressions or parts of names. A feed can have 100,000;";
        assert!(reason.contains(says), "{reason}");
        let past = |field: fn(&mut Load) -> &mut (u64, String), says: &str| {
            let mut load = full.clone();
            let field = field(&mut load);
            *field = (field.0 + 1, "@@a*b^".into());
            let reason = size_gate(&load, 0).unwrap();
            assert!(reason.contains(says), "{reason}");
        };
        past(
            |l| &mut l.values_together,
            "have 10,001 names, record types, clients and tags in the conditions of rules for one name or \
             address, or for similar patterns, such as \"@@a*b^\". A feed can have 10,000;",
        );
        past(
            |l| &mut l.badfilter_copies,
            "have 25,001 conditions that $badfilter rules can add to other rules, such as \"@@a*b^\". A feed \
             can have 25,000;",
        );
        past(
            |l| &mut l.answers_for_most,
            "have 1,001 exceptions with $dnsrewrite so general that nearly every name has to be compared with them, or with \
             more than 8 signs ^, such as \"@@a*b^\". A feed can have 1,000;",
        );
        past(
            |l| &mut l.answers_alike,
            "have 1,001 exceptions with $dnsrewrite for patterns whose longest texts start alike, such as \
             \"@@a*b^\". A feed can have 1,000;",
        );
    }

    #[test]
    fn change_ratio() {
        let s = UpdateGates::default(); // 0.50, allowance 100
        assert_eq!(allowance(&s, 10_000), 5_000);
        assert_eq!(allowance(&s, 10), 100);
        let prev = TypeCounts {
            dns: 10_000,
            ip: 0,
            browser: 0,
        };
        let mut c = Changes::default();
        c.added.dns = 3_500;
        c.removed.dns = 1_500;
        assert_eq!(change_gate(&s, &c, &prev), None);
        c.removed.dns = 1_501;
        assert!(change_gate(&s, &c, &prev).unwrap().contains("dns"));
        // allowance 0 leaves only the ratio
        let s0 = UpdateGates {
            min_change_allowance: 0,
            ..UpdateGates::default()
        };
        let mut c = Changes::default();
        c.added.ip = 1;
        assert!(change_gate(&s0, &c, &TypeCounts::default()).is_some());
    }

    #[test]
    fn extreme_drop() {
        let s = UpdateGates::default(); // 99 %, from 100 previous entries
        let prev = TypeCounts {
            dns: 1_000_000,
            ip: 99,
            browser: 0,
        };
        let mut c = Changes::default();
        c.removed.dns = 989_999;
        assert_eq!(drop_gate(&s, &c, &prev), None, "98.9999 % passes");
        c.removed.dns = 990_000;
        let reason = drop_gate(&s, &c, &prev).unwrap();
        assert!(reason.contains("dns") && reason.contains("to 10000"), "{reason}");
        // The drop is net: a source that replaces its entries isn't dropping them.
        c.added.dns = 500_000;
        assert_eq!(drop_gate(&s, &c, &prev), None);
        // Below reject_drop_min_entries a type may lose everything.
        let mut c = Changes::default();
        c.removed.ip = 99;
        assert_eq!(drop_gate(&s, &c, &prev), None);
        let prev100 = TypeCounts {
            ip: 100,
            ..TypeCounts::default()
        };
        c.removed.ip = 99;
        assert!(drop_gate(&s, &c, &prev100).unwrap().contains("ip"));
        // Null turns it off.
        let off = UpdateGates {
            reject_drop_ratio: None,
            ..UpdateGates::default()
        };
        c.removed.ip = 100;
        assert_eq!(drop_gate(&off, &c, &prev100), None);
        // Saved update_gates without the new fields gets the defaults.
        let saved: UpdateGates = serde_json::from_str(r#"{"max_change_ratio":0.2}"#).unwrap();
        assert_eq!(
            (saved.reject_drop_ratio, saved.reject_drop_min_entries),
            (Some(0.99), 100)
        );
    }

    /// The same limits for Suricata signatures, which are counted apart.
    #[test]
    fn signatures_have_the_same_limits() {
        let s = UpdateGates::default(); // changes: 50 %, 100 at least; drop: 99 %, from 100 on
        for (added, removed, prev, held) in [
            (3_500, 1_500, 10_000, false),
            (3_500, 1_501, 10_000, true),
            (60, 40, 100, false),
            (60, 41, 100, true),
        ] {
            let gate = suricata_change_gate(&s, added, removed, prev);
            assert_eq!(gate.is_some(), held, "+{added} -{removed} of {prev}");
        }
        for (added, removed, prev, refused) in [
            (0, 989, 1_000, false),
            (0, 990, 1_000, true),
            (1, 990, 1_000, false),
            (0, 99, 99, false),
            (0, 100, 100, true),
            (0, 0, 0, false),
        ] {
            let gate = suricata_drop_gate(&s, added, removed, prev);
            assert_eq!(gate.is_some(), refused, "+{added} -{removed} of {prev}");
        }
        let off = UpdateGates {
            reject_drop_ratio: None,
            ..UpdateGates::default()
        };
        assert_eq!(suricata_drop_gate(&off, 0, 1_000, 1_000), None);
    }

    /// A list of redirects alone, which feeds drop unless told to keep them, says so.
    #[test]
    fn a_run_with_too_few_entries_names_the_policy_that_dropped_them() {
        let dropped = PolicyCounts::from([("redirects".to_string(), 7), ("client_rules".into(), 0)]);
        let Verdict::Reject { reason, .. } =
            reject_gates(&UpdateGates::default(), false, &parse(0, 7), &dropped, 0)
        else {
            panic!("not rejected");
        };
        assert!(
            reason.contains("7 rules send names to another address"),
            "{reason}"
        );
        assert!(reason.contains("rule_policy.redirects"), "{reason}");
        assert!(!reason.contains("client_rules"), "{reason}");
    }
}
