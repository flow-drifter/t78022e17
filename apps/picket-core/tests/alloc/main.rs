//! Cumulative bytes requested by one synchronous operation on the test thread.
//! Core already links all four paths. Keep the counting allocator in this binary
//! so the rest of the suite pays no allocation tracking cost.

use picket_core::logs::decode::{BatchError, Context, LIMITS, decode_lines};
use picket_provider_sdk::download::glob;
use picket_rules::classify::{Item, Line};
use picket_rules::formats::{Format, ReadOptions, parse_line_with};
use picket_rules::rewrite::{RewriteCandidate, apply_rewrite_exceptions_by, parse_dnsrewrite};
use picket_rules::{analysis, goregex};

fn within_bytes<T>(limit: u64, operation: impl FnOnce() -> T) -> T {
    let mut result = None;
    let bytes = allocation_counter::measure(|| result = Some(operation())).bytes_total;
    eprintln!("allocated {bytes} bytes (limit {limit})");
    assert!(bytes <= limit, "allocated {bytes} bytes, limit {limit}");
    #[expect(clippy::expect_used, reason = "a missing result fails this test")]
    result.expect("measure calls the operation once")
}

#[test]
fn log_index_stops_at_the_record_limit() {
    let now = jiff::Timestamp::UNIX_EPOCH;
    let ctx = Context { now, oldest: now };
    let lines = b"a\n".repeat(65_536);
    let result = within_bytes(64 * 1024, || decode_lines(&lines, &ctx, &LIMITS));
    assert!(matches!(result, Err(BatchError::TooManyRecords)));
}

#[test]
fn regex_alternatives_do_not_copy_the_growing_class() {
    // Descending, non-adjacent runes keep the class growing on every merge.
    let pattern = (0..512)
        .rev()
        .map(|i| char::from_u32(0x4e00 + 2 * i).unwrap().to_string())
        .collect::<Vec<_>>()
        .join("|");
    let translated = within_bytes(2 * 1024 * 1024, || goregex::translate(&pattern)).unwrap();
    let re = analysis::build_regex(&translated).unwrap();
    assert!(re.is_match("\u{4e00}") && re.is_match("\u{51fe}"));
    assert!(!re.is_match("\u{4e01}"));
}

#[test]
fn nested_groups_keep_no_copy_of_what_they_hold() {
    let groups = |open: usize, inner: &str, after: &str| {
        format!(
            "{}{inner}{}",
            "(?:".repeat(open),
            format!("{after})").repeat(open)
        )
    };
    // A sequence that grows by one in each group, and a class.
    for pattern in [
        groups(400, &"^".repeat(1_500), "^"),
        groups(400, &"a|b|".repeat(500), ""),
    ] {
        within_bytes(8 * 1024 * 1024, || goregex::translate(&pattern)).unwrap();
    }
}

#[test]
fn a_signatures_regex_is_refused_before_it_is_read() {
    let groups = format!("{}a{}", "(?:".repeat(9_000), "^)".repeat(9_000));
    let unicode = format!("^ads(?ui){}$", "[!-\u{10FFFF}]".repeat(400));
    for (content, regex, want) in [
        ("", groups, "PatternTooLong"),
        ("content:\"ads\"; ", unicode, "Unconverted"),
    ] {
        let line = format!(
            "alert dns any any -> any any (msg:\"x\"; dns.query; {content}pcre:\"/{regex}/\"; sid:1;)"
        );
        let read = || parse_line_with(Format::Suricata, ReadOptions::default(), &line, false);
        let Line::Items(items) = within_bytes(4 * 1024 * 1024, read) else {
            panic!("no rule line");
        };
        let [Item::Warning { reason, .. }] = &items[..] else {
            panic!("{items:?}");
        };
        assert_eq!(reason.name(), want);
    }
}

#[test]
fn rewrite_attribution_does_not_clone_survivors_per_exception() {
    let values: Vec<_> = (0..256)
        .map(|i| parse_dnsrewrite(&format!("10.1.0.{i}")).unwrap())
        .collect();
    let candidates: Vec<_> = values
        .iter()
        .enumerate()
        .map(|(i, rewrite)| RewriteCandidate {
            rewrite,
            exception: i >= 128,
            important: false,
        })
        .collect();
    let (left, removed) = within_bytes(16 * 1024, || apply_rewrite_exceptions_by(&candidates));
    assert!(left.into_iter().eq(0..128));
    assert!(removed.is_empty());
}

#[test]
fn glob_matching_reuses_rows_across_segments() {
    let pattern = "**/".repeat(128) + "x";
    glob::check(&pattern).unwrap();
    let path = vec!["d"; 1024].join("/");
    assert!(!within_bytes(96 * 1024, || glob::matches(&pattern, &path)));
}
