//! Manual exceptions a block bundle can't apply are refused where they are written
//! (`docs/decisions/0310-feed-local-exceptions.md`). A downloaded list's unsupported exception
//! leaves its block in place and a build warning; the author of a manual one can change it, so a
//! file, a feed's settings or a bundle's members that would leave one out aren't accepted, and what
//! was there before stays.
//!
//! Refused: an exception of a kind no block can carry that meets a block, one whose own name a
//! wildcard or regular expression still blocks, and one past what a block or a feed carries. One that misses
//! only other names (`ads.ok.example` for `@@||ok.example^` beside `/^ads\./`) is accepted: nearly
//! every list with a wildcard block has some, and the build reports them.
//!
//! The check reads the file as its run would, for each block bundle that lists the feed, with the
//! rule types that bundle takes. It refuses an exception that the scan finds to meet a block, and a
//! file with exceptions too large to check. Left to the build's report: what a scan its work limit stops did not get to, and the
//! rules an aggregating feed keeps from earlier files. Such a scan still checks each exception's own
//! name; a file with too many exceptions and wildcard blocks for that is refused.

use std::collections::{HashMap, HashSet};
use std::io::BufRead;

use picket_rules::badfilter::{
    BadfilterEffect, DEFAULT_KEPT_BYTES, DEFAULT_OWN_NAMES, ScanLimits, left_out_exceptions_within, resolve,
};
use picket_rules::exclusion::{
    LocalExceptions, Reach, Unsupported, exempt_addresses, is_local_exception, unsupported_cause,
};
use picket_rules::{Flags, Rule, RuleType};

use super::types::IngestParams;
use crate::compiler::source::{MAX_LOCAL_EXCEPTIONS, domain_key};
use crate::compiler::spec;
use crate::config::model::{Mode, Model};
use crate::config::validate::{Issue, Severity};

/// Rules one check holds.
pub const MAX_CHECKED_RULES: usize = 500_000;
/// Work of one scan (a few seconds of CPU). A list of 208,956 rules needs 163 million.
const WORK: u64 = 700_000_000;
const LIMITS: ScanLimits = ScanLimits {
    work: WORK,
    own_names: DEFAULT_OWN_NAMES,
    kept_bytes: DEFAULT_KEPT_BYTES,
};
/// Exceptions one refusal names.
const NAMED: usize = 5;
/// Bytes of a rule's text a refusal shows.
const SHOWN: usize = 200;

/// An exception that would be left out, with a block of the file it leaves whole.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeftOut {
    pub line: u64,
    pub rule: String,
    pub cause: Unsupported,
    pub block_line: u64,
    pub block: String,
}

impl LeftOut {
    fn message(&self) -> String {
        let why = match self.cause {
            Unsupported::Conditional => {
                "an exception with $dnstype, $client, $ctag or $denyallow can't narrow a block"
            }
            Unsupported::Regex => "a regular expression can't be used as an exception to a block",
            Unsupported::Wildcard => {
                "a wildcard exception to other blocks must be written like @@||ads*.example.com^, with a fixed name of at least two labels at its end"
            }
            Unsupported::PatternBlock => "a wildcard or regular expression block can't have exceptions",
            Unsupported::AddressText => "an exception for part of an address's text can't narrow an IP rule",
            Unsupported::TooMany => "the block has too many exceptions",
        };
        format!(
            "line {}: {} can't apply to {} (line {}): {why}. Change the block, or put the exception in an allow bundle",
            self.line, self.rule, self.block, self.block_line
        )
    }
}

/// Whether a feed read with `params` stores a rule and a bundle that takes `types` of it gets it.
pub fn takes(params: &IngestParams, types: &[RuleType]) -> impl Fn(&Rule) -> bool {
    let policy = params.policy();
    move |r| {
        r.rule_type != RuleType::Browser
            && types.contains(&r.rule_type)
            && params.mode(r.rule_type) != Mode::Drop
            && policy.dropping(r).is_empty()
    }
}

/// The exceptions of a file read with `params` that a block bundle taking `types` from the feed
/// would leave out, at most [`NAMED`]; or why it takes none of them. `open` opens the file's text.
pub fn left_out<R: BufRead>(
    open: impl Fn() -> std::io::Result<R>,
    params: &IngestParams,
    types: &[RuleType],
) -> std::io::Result<Result<Vec<LeftOut>, String>> {
    left_out_within(open, params, types, LIMITS)
}

/// [`left_out`], its scan within `limits`.
fn left_out_within<R: BufRead>(
    open: impl Fn() -> std::io::Result<R>,
    params: &IngestParams,
    types: &[RuleType],
    limits: ScanLimits,
) -> std::io::Result<Result<Vec<LeftOut>, String>> {
    let cfg = super::ingest::parse_config(params, jiff::Timestamp::UNIX_EPOCH);
    let takes = takes(params, types);
    // Most manual files hold no exception: nothing is kept for those.
    let mut any = false;
    picket_rules::formats::parse_feed(&open, &cfg, |e| {
        any |= is_local_exception(&e.rule) && takes(&e.rule);
    })?;
    if !any {
        return Ok(Ok(Vec::new()));
    }
    let (mut rules, mut lines, mut past) = (Vec::new(), Vec::new(), false);
    let mut seen = HashSet::new();
    picket_rules::formats::parse_feed(&open, &cfg, |e| {
        let r = &e.rule;
        // Import keeps one of an exception's copies. Past the limit nothing more is kept.
        if past
            || !takes(r)
            || r.is_exception()
                && !seen.insert((r.rule_type, r.kind, r.key.clone(), r.flags.bits(), r.value_json()))
        {
            return;
        }
        past = rules.len() >= MAX_CHECKED_RULES;
        if !past {
            lines.push((e.line_no, crate::util::sanitize_for_message(&e.raw, SHOWN)));
            rules.push(e.rule);
        }
    })?;
    if past {
        return Ok(Err(format!(
            "the file has exceptions and more than {MAX_CHECKED_RULES} rules, too many to check them. Put them in an allow bundle"
        )));
    }
    // As the compiler counts them ([`crate::compiler::source::View::local_exceptions`]).
    let exceptions = rules
        .iter()
        .filter(|r| r.is_exception() && (is_local_exception(r) || r.is_badfilter()));
    if exceptions.count() > MAX_LOCAL_EXCEPTIONS {
        return Ok(Err(format!(
            "the file has more than {MAX_LOCAL_EXCEPTIONS} exceptions, so none would apply. Put them in an allow bundle"
        )));
    }
    Ok(find(rules, &lines, limits))
}

/// The refusals among `rules`, each at its place in `lines`, or why the rules can't be checked. The rules
/// are moved, never copied: a large list's take hundreds of bytes each.
fn find(rules: Vec<Rule>, lines: &[(u64, String)], limits: ScanLimits) -> Result<Vec<LeftOut>, String> {
    let effects = resolve(&rules);
    let index = LocalExceptions::of(rules.iter().zip(&effects));
    // The rules no `$badfilter` cancels, and the line of each.
    let (mut kept, mut at) = (Vec::with_capacity(rules.len()), Vec::with_capacity(rules.len()));
    for (i, (mut r, effect)) in rules.into_iter().zip(&effects).enumerate() {
        match effect {
            BadfilterEffect::Removed { .. } => continue,
            // Cancelled for some queries, an exception applies to none: a kind no block carries.
            BadfilterEffect::Suppressed { .. } if is_local_exception(&r) => {
                r.spec.ctag.get_or_insert_default();
            }
            _ => {}
        }
        kept.push(r);
        at.push(i);
    }
    drop(effects);
    let pair = |e: usize, b: usize, cause: Unsupported| -> Option<LeftOut> {
        let line = |i: usize| lines.get(*at.get(i)?).cloned();
        let ((line, rule), (block_line, block)) = (line(e)?, line(b)?);
        Some(LeftOut {
            line,
            rule,
            cause,
            block_line,
            block,
        })
    };
    let report = left_out_exceptions_within(&kept, &vec![(); kept.len()], limits);
    let mut out: Vec<LeftOut> = report
        .cancellers
        .iter()
        // One that isn't proven may meet more than its sample, which counts as for any other.
        .filter_map(|c| {
            let exception = kept.get(c.canceller)?;
            let carried = Reach::of(exception).is_ok() || exempt_addresses(exception).is_some();
            if !c.own_name && carried {
                return None;
            }
            pair(c.canceller, *c.sample.first()?, unsupported_cause(exception))
        })
        .collect();
    // Blocks with more exceptions than they carry: the first one that falls off.
    let crowded = !index.crowded().is_empty();
    // By reversed name, the first exception there: a wildcard, if it has one, since only those are too many
    // for a block of one name.
    let mut first_at = HashMap::new();
    if crowded {
        for (e, r) in kept.iter().enumerate() {
            if let Ok(Some(reach)) = Reach::of(r) {
                let wildcard = matches!(reach, Reach::Glob { .. });
                let first = first_at.entry(reach.anchor().reversed()).or_insert((wildcard, e));
                if wildcard && !first.0 {
                    *first = (true, e);
                }
            }
        }
    }
    // By a block's reversed name and its forms, which decide it.
    let mut cuts: HashMap<_, Option<&str>> = HashMap::new();
    for (b, r) in kept.iter().enumerate().filter(|_| crowded) {
        if r.is_exception() || r.is_badfilter() || r.is_rewrite() {
            continue;
        }
        if let Some(key) = domain_key(r)
            && let Some(cut) = cuts
                .entry((key.clone(), r.flags.bits()))
                .or_insert_with(|| index.cut(&key, r.level()?, r.flags.and(Flags::ALL_LEVELS)))
            && let Some(&(_, e)) = first_at.get(*cut)
        {
            out.extend(pair(e, b, Unsupported::TooMany));
        }
    }
    if let Some(cut) = report.own_names_cut.filter(|_| out.is_empty()) {
        return Err(format!(
            "the file has {} exceptions and {} blocks with a wildcard, a regular expression, an open end or a range of addresses, too many to check them against each other. Split the file, or use fewer of either",
            cut.exceptions, cut.blocks
        ));
    }
    out.sort_by_key(|l| l.line);
    out.truncate(NAMED);
    Ok(out)
}

/// The rule types each block bundle takes from `feed`, once per different set.
pub fn block_uses(model: &Model, feed: &str) -> Vec<Vec<RuleType>> {
    let mut out: Vec<Vec<RuleType>> = Vec::new();
    for def in model.bundles.values().filter(|b| spec::isolates_feeds(b.purpose)) {
        let s = spec::Spec::of(def, model);
        for types in s
            .members
            .iter()
            .filter(|m| m.feed == feed)
            .map(|m| s.compiled_types(m))
        {
            if !types.is_empty() && !out.contains(&types) {
                out.push(types);
            }
        }
    }
    out
}

/// The refusals of feed `feed`'s file under `model`; `open` opens its text.
pub fn issues<R: BufRead>(
    model: &Model,
    feed: &str,
    open: impl Fn() -> std::io::Result<R>,
) -> std::io::Result<Vec<Issue>> {
    let Some(def) = model.feeds.get(feed).filter(|f| f.is_manual()) else {
        return Ok(Vec::new());
    };
    let params = IngestParams::of(def);
    let mut found: Vec<String> = Vec::new();
    for types in block_uses(model, feed) {
        let messages = match left_out(&open, &params, &types)? {
            Ok(rules) => rules.iter().map(LeftOut::message).collect(),
            Err(none) => vec![none],
        };
        for m in messages {
            if !found.contains(&m) {
                found.push(m);
            }
        }
    }
    Ok(found
        .into_iter()
        .map(|message| Issue {
            severity: Severity::Error,
            entity: "feed".into(),
            id: feed.into(),
            field: Some("file".into()),
            code: "unsupported_exception".into(),
            message,
        })
        .collect())
}

/// True when both models read manual feed `feed`'s file alike, for bundles that take the same of it.
pub fn same_uses(a: &Model, b: &Model, feed: &str) -> bool {
    let params = |m: &Model| m.feeds.get(feed).map(IngestParams::of);
    let alike = match (params(a), params(b)) {
        (Some(x), Some(y)) => !x.reads_differently(&y),
        (None, None) => true,
        _ => false,
    };
    alike && block_uses(a, feed) == block_uses(b, feed)
}

/// The refusals a change from `before` to `after` brings: of each manual feed that a block bundle
/// now takes other rules from, or whose settings now read its file otherwise.
pub fn change_issues(
    c: &rusqlite::Connection,
    data_dir: &std::path::Path,
    before: &Model,
    after: &Model,
) -> anyhow::Result<Vec<Issue>> {
    let mut out = Vec::new();
    for id in after.feeds.values().filter(|f| f.is_manual()).map(|f| &f.id) {
        if same_uses(before, after, id) || block_uses(after, id).is_empty() {
            continue;
        }
        // A file whose text is missing makes no run either.
        if let Some((blob, ..)) = super::store::manual_file(c, id)?
            && crate::blobs::try_has_text(data_dir, &blob)?
        {
            out.extend(issues(after, id, || {
                crate::blobs::open_text(data_dir, &blob).map(std::io::BufReader::new)
            })?);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::model::{FeedDef, FeedFormat};

    fn check(text: &str) -> Vec<LeftOut> {
        checked(text).unwrap()
    }

    fn checked(text: &str) -> Result<Vec<LeftOut>, String> {
        checked_within(text, WORK)
    }

    fn checked_within(text: &str, work: u64) -> Result<Vec<LeftOut>, String> {
        checked_with(text, ScanLimits { work, ..LIMITS })
    }

    fn checked_with(text: &str, limits: ScanLimits) -> Result<Vec<LeftOut>, String> {
        let def = FeedDef {
            format: FeedFormat::Adblock,
            ..FeedDef::default()
        };
        let params = IngestParams::of(&def);
        let types = [RuleType::Dns, RuleType::Ip];
        left_out_within(|| Ok(text.as_bytes()), &params, &types, limits).unwrap()
    }

    #[test]
    fn names_the_line_and_the_block_it_leaves() {
        for (text, cause) in [
            (
                "||a.example.com^\n@@||a.example.com^$dnstype=A\n",
                Unsupported::Conditional,
            ),
            ("||a.example.com^\n@@/^x\\.a\\.example/\n", Unsupported::Regex),
            ("||a.example.com^\n@@||x*\n", Unsupported::Wildcard),
            (
                "||ads*.example.com^\n@@||ads1.example.com^\n",
                Unsupported::PatternBlock,
            ),
            ("/ads1.\n@@||ads1.exam\n", Unsupported::Wildcard),
            ("ads*.example.com\n@@ad*.example.com\n", Unsupported::Wildcard),
            ("/ads1.\n@@||ads1.example.com\n", Unsupported::PatternBlock),
            (
                "||example.com^\n@@||ok.example.com^\n@@||ok.example.com^$dnstype=A,badfilter\n",
                Unsupported::Conditional,
            ),
            ("||192.0.2.1^\n@@||2.1^\n", Unsupported::AddressText),
            ("||192.0.2.1^\n@@||1*.2.1^|\n", Unsupported::AddressText),
            (
                "||example.com^$dnstype=AAAA\n@@||ok.example.com^\n@@||ok.example.com^$dnstype=A,badfilter\n",
                Unsupported::Conditional,
            ),
            ("||ads.exam\n@@||ads.example.com^\n", Unsupported::PatternBlock),
            ("||2001:db8::1^|\n@@||2001:db8::1^\n", Unsupported::PatternBlock),
            ("/^2001:/\n@@2001:db8::1\n", Unsupported::PatternBlock),
            // A range that may meet the exception too, which no scan decides, changes nothing.
            ("||ads.example.com^\n@@/^ad/\n2001:db8::/32\n", Unsupported::Regex),
            (
                "||192.0.2.1^\n@@|192.0.2.1|$client=kid\n192.0.2.0/24\n",
                Unsupported::Conditional,
            ),
        ] {
            let l = check(text);
            assert_eq!(l.len(), 1, "{text}: {l:?}");
            assert_eq!((l[0].line, l[0].block_line, l[0].cause), (2, 1, cause), "{text}");
            assert!(l[0].message().starts_with("line 2: @@"), "{}", l[0].message());
        }
    }

    #[test]
    fn accepts_what_a_block_can_carry_and_what_meets_no_block() {
        for text in [
            "||example.com^\n@@||ok.example.com^\n@@|x.example.com^|\n@@||api*.example.com^|\n",
            "||example.com^$important\n@@||ok.example.com^$dnstype=A\n",
            "||ads*.example.com^\n@@||other.example.org^\n",
            "||ads*.example.com^\n||ads*.example.com^$badfilter\n@@||ads1.example.com^\n",
            "ads*.example.com\n||example.org^\n@@ads*.example.com\n",
            "||192.0.2.1^\n@@||192.0.2.1^\n",
            "192.0.2.0/24\n||192.0.2.1^\n||192.0.2.10^\n/ads/\n@@192.0.2.1\n",
            "2001:db8::/32\n||2001:db8::1^\n||192.0.2.1^\n/ads/\n@@||2001:db8::1^\n",
            "||a.example.com^$dnstype=AAAA\n@@||a.example.com^$dnstype=A\n",
            "||192.0.2.1^$client=192.0.2.2\n@@||192.0.2.1^$client=192.0.2.3\n",
            "||track*.example.com^\n@@||ads*.example.net^$dnstype=A\n",
            "@@/^anything/\n@@||x.example.com^$client=kid\n",
            "||direct.example\n/^ads[0-9]+\\./\n@@||ok.example.com^|\n@@||ok.example.org^\n",
            // Only an address range may meet these, which no scan decides.
            "2001:db8::/32\n@@/^ad/\n",
            "192.0.2.0/24\n@@|192.0.2.1|$client=kid\n",
        ] {
            assert_eq!(check(text), [], "{text}");
        }
    }

    /// However early the scan stops, the exception whose own name stays blocked is refused.
    #[test]
    fn a_large_file_still_checks_each_exceptions_own_name() {
        let mut text = String::from("/smartpixel.\n@@||smartpixel.tv\n");
        for i in 0..1500 {
            text.push_str(&format!("/[a-f]+{i}[a-z0-9]*x/\n@@||ok{i}.example^\n"));
        }
        let l = checked_within(&text, 0).unwrap();
        assert_eq!(l.len(), 1, "{l:?}");
        assert_eq!((l[0].line, l[0].block_line), (2, 1));
    }

    /// A scan that stops decides on an exception with a name as the full one does.
    #[test]
    fn a_large_file_is_refused_only_for_what_stays_blocked() {
        for (text, cause) in [
            // The inner `|` is a character, so the block matches no name.
            ("||ads.example.com||\n@@||ads.example.com^\n", None),
            ("||ads.example.com^\n@@||example.com^\n", None),
            // The exception covers the block's name, but can't narrow the block.
            (
                "||ads.corp.lan^|\n@@||corp.lan^\n",
                Some(Unsupported::PatternBlock),
            ),
            (
                "||ads.example.com^\n@@||example.com^$client=kid\n",
                Some(Unsupported::Conditional),
            ),
            (
                "192.0.2.0/24\n@@||192.0.2.1^$dnstype=A\n",
                Some(Unsupported::Conditional),
            ),
        ] {
            for work in [0, WORK] {
                let l = checked_within(text, work).unwrap();
                let found: Vec<_> = l.iter().map(|l| (l.line, l.block_line, l.cause)).collect();
                let want: Vec<_> = cause.map(|c| (2, 1, c)).into_iter().collect();
                assert_eq!(found, want, "{work}: {text}");
            }
        }
    }

    /// A file is refused as too large to check only where the look at own names can't finish.
    #[test]
    fn refuses_more_names_and_wildcards_than_it_can_look_at() {
        let mut text = String::from("||own.lan^|\n");
        for i in 0..200 {
            text.push_str(&format!("||a{i}*.example.com^\n"));
        }
        for i in 0..10 {
            text.push_str(&format!("@@||n{i}.example.com^\n"));
        }
        let within = |text: &str, work, own_names| {
            let limits = ScanLimits {
                work,
                own_names,
                ..LIMITS
            };
            checked_with(text, limits)
        };
        // The fewest steps that are enough for it.
        let (mut few, mut enough) = (0, 100_000);
        while few < enough {
            let most = u64::midpoint(few, enough);
            if within(&text, 0, most).is_err() {
                few = most + 1;
            } else {
                enough = most;
            }
        }
        assert!((2_000..4_000).contains(&enough), "{enough}");
        assert_eq!(within(&text, 0, enough), Ok(Vec::new()));
        let refused = within(&text, 0, enough - 1).unwrap_err();
        assert!(
            refused.contains("10 exceptions and 200 blocks") && refused.contains("Split the file"),
            "{refused}"
        );
        // The scan itself has no such limit.
        assert_eq!(within(&text, WORK, 0), Ok(Vec::new()));
        // What it did find is said, not that it couldn't look at all.
        let blocked = format!("{text}@@||a.own.lan^\n");
        let l = within(&blocked, 0, 0).unwrap();
        assert_eq!((l[0].line, l[0].block_line), (212, 1), "{l:?}");
    }

    #[test]
    fn refuses_more_exceptions_than_a_feed_applies() {
        let mut text = String::from("||example.com^\n@@||ok.example.com^\n");
        for i in 0..MAX_LOCAL_EXCEPTIONS {
            text.push_str(&format!("@@||n{i}.other.org^\n"));
        }
        assert!(checked(&text).unwrap_err().contains("exceptions"));
    }

    /// Import keeps one of an exception's copies, so they fill neither a block nor a feed.
    #[test]
    fn copies_of_an_exception_count_once() {
        let copies = "@@|ok.example.com^\n".repeat(MAX_LOCAL_EXCEPTIONS + 1);
        assert_eq!(check(&format!("||example.com^\n{copies}")), []);
        let l = check(&format!("||example.com^\n{copies}@@||*x\n@@||*x\n"));
        assert_eq!(
            l.iter().map(|l| l.cause).collect::<Vec<_>>(),
            [Unsupported::Wildcard]
        );
    }

    #[test]
    fn names_the_first_exception_past_the_cap() {
        let mut text = String::from("||example.com^\n");
        for i in 0..=picket_rules::exclusion::MAX_EXCLUSIONS {
            text.push_str(&format!("@@||n{i:05}.example.com^\n"));
        }
        let l = check(&text);
        assert_eq!(l.len(), 1);
        assert_eq!((l[0].line, l[0].cause), (1026, Unsupported::TooMany));
        // A block below the name they all share.
        let globs = |i| format!("@@||x{i:05}*.example.com^|\n");
        let text: String = (0..=picket_rules::exclusion::MAX_EXCLUSIONS).map(globs).collect();
        for block in ["||www.example.com^", "|www.example.com^"] {
            let l = check(&format!("{block}\n{text}"));
            assert_eq!(
                l.iter().map(|l| l.cause).collect::<Vec<_>>(),
                [Unsupported::TooMany],
                "{block}"
            );
        }
        // An exception that isn't a wildcard doesn't fall off.
        let l = check(&format!("|www.example.com^\n@@|example.com^\n{text}"));
        assert_eq!(l.iter().map(|l| l.line).collect::<Vec<_>>(), [3]);
    }
}
