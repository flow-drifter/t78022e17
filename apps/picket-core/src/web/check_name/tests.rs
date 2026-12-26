//! The edge's order (`ladder` in apps/picket-edge/src/dns/filter.rs, `run_lookups` and
//! `response_checks` in its pipeline.rs) over bundles whose outcomes are given.

use picket_api::edge_config::{BlockResponse, ResponseChecks};
use picket_rules::rewrite::RewriteValue;
use serde_json::{Value as Json, json};

use super::*;
use crate::lookups::api::{EffectiveScope, ScopeList};

const A: u16 = 1;
const AAAA: u16 = 28;
const TXT: u16 = 16;

fn cname() -> Outcome {
    Outcome::Rewrite(RewriteAnswer::Cname("safe.example".into()))
}

fn records(qtype: u16, ip: &str) -> Outcome {
    Outcome::Rewrite(RewriteAnswer::Records(vec![(
        qtype,
        RewriteValue::Ip(ip.parse().unwrap()),
    )]))
}

fn mapping(ips: &[&str]) -> Outcome {
    Outcome::HostMapping(ips.iter().map(|ip| ip.parse().unwrap()).collect())
}

type Given<'a> = &'a [(&'a str, Result<Outcome, StepReason>)];

fn read(bundles: Given<'_>) -> ReadBundles {
    let answer = |outcome: &Outcome| BundleAnswer {
        outcome: outcome.clone(),
        matches: vec![],
        more_matches: 0,
        rewrite_order_unknown: false,
        built: BuiltMatch::Same,
    };
    bundles
        .iter()
        .map(|(id, o)| ((*id).into(), o.as_ref().map(|o| vec![answer(o)]).map_err(|e| *e)))
        .collect()
}

fn profile(allow: &[&str], block: &[&str]) -> Profile {
    let ids = |l: &[&str]| l.iter().map(|b| (*b).to_string()).collect();
    Profile {
        allow: ids(allow),
        block: ids(block),
        ..Default::default()
    }
}

fn shown(steps: &[CheckStep]) -> Vec<String> {
    let steps = steps.iter().map(|s| {
        let result = serde_json::to_value(s.result).unwrap();
        format!("{}={}", s.id, result.as_str().unwrap())
    });
    steps.collect()
}

/// The steps and the decision of a query's name.
fn name(p: &Profile, bundles: Given<'_>, qtype: u16) -> (Vec<String>, Json) {
    let (steps, decision) = walk(p, &read(bundles), 0, Some(qtype));
    (shown(&steps), serde_json::to_value(decision).unwrap())
}

fn undecided(exception: Json) -> Json {
    json!({"kind": "none", "exception": exception, "rewrite": null})
}

#[test]
fn the_first_deciding_bundle_ends_the_walk() {
    use Outcome::{Allow, Block, Exception, InScope, None};
    let unread = || Err(StepReason::Unreadable);
    // Allow bundles come first, and only an allow counts there.
    let p = profile(&["a1", "a2"], &["b1"]);
    let given = [("a1", Ok(None)), ("a2", Ok(Allow)), ("b1", Ok(Block))];
    let (steps, decision) = name(&p, &given, A);
    assert_eq!(steps, ["a1=passes", "a2=decides", "b1=skipped"]);
    assert_eq!(decision, json!({"kind": "allow", "bundle": "a2"}));
    let given = [("a1", Ok(Block)), ("a2", Ok(None)), ("b1", Ok(InScope))];
    let (steps, decision) = name(&p, &given, A);
    assert_eq!(steps, ["a1=passes", "a2=passes", "b1=passes"]);
    assert_eq!(decision, undecided(Json::Null));

    let p = profile(&[], &["b1", "b2", "b3"]);
    let block = |bundle: &str| json!({"kind": "block", "bundle": bundle});
    let (steps, decision) = name(&p, &[("b1", Ok(None)), ("b2", Ok(Block)), ("b3", Ok(Block))], A);
    assert_eq!(steps, ["b1=passes", "b2=decides", "b3=skipped"]);
    assert_eq!(decision, block("b2"));
    // An exception cancels its own feed's block only.
    let (steps, decision) = name(
        &p,
        &[("b1", Ok(Exception)), ("b2", Ok(Exception)), ("b3", Ok(Block))],
        A,
    );
    assert_eq!(steps, ["b1=exception", "b2=exception", "b3=decides"]);
    assert_eq!(decision, block("b3"));
    let (_, decision) = name(
        &p,
        &[("b1", Ok(None)), ("b2", Ok(Exception)), ("b3", Ok(Exception))],
        A,
    );
    assert_eq!(decision, undecided(json!("b2")));
    // What can't be read makes the rest unknown, but no decision before it.
    let (steps, decision) = name(&p, &[("b1", Ok(None)), ("b2", unread()), ("b3", Ok(Block))], A);
    assert_eq!(steps, ["b1=passes", "b2=unknown", "b3=skipped"]);
    assert_eq!(decision, json!({"kind": "unknown", "bundle": "b2"}));
    let (steps, decision) = name(&p, &[("b1", Ok(Block)), ("b2", unread()), ("b3", Ok(None))], A);
    assert_eq!(steps, ["b1=decides", "b2=skipped", "b3=skipped"]);
    assert_eq!(decision, block("b1"));
    let exception_first = [
        ("b1", Ok(Exception)),
        ("b2", Err(StepReason::TooManyPatterns)),
        ("b3", Ok(None)),
    ];
    assert_eq!(name(&p, &exception_first, A).1["kind"], "unknown");
    // An edge skips a bundle that doesn't exist.
    let missing = || Err(StepReason::Missing);
    let (steps, decision) = name(&p, &[("b1", missing()), ("b2", Ok(Block)), ("b3", missing())], A);
    assert_eq!(steps, ["b1=skipped", "b2=decides", "b3=skipped"]);
    assert_eq!(decision, block("b2"));
}

#[test]
fn a_rewrite_counts_as_a_block_unless_it_gives_records() {
    let decide = |outcome: Outcome, qtype, kind| {
        let mut p = profile(&[], &["b1", "b2"]);
        p.block_response = BlockResponse {
            kind,
            ..Default::default()
        };
        let (steps, decision) = name(&p, &[("b1", Ok(outcome)), ("b2", Ok(Outcome::Block))], qtype);
        assert_eq!(steps, ["b1=decides", "b2=skipped"]);
        decision
    };
    let replace = |records: bool| json!({"kind": "replace", "bundle": "b1", "records": records});
    let null_ip = BlockResponseType::NullIp;
    let rcode = || Outcome::Rewrite(RewriteAnswer::Rcode(3));
    for (outcome, qtype, gives) in [
        (cname(), A, true),
        (records(A, "192.0.2.1"), A, true),
        // The edge answers NOERROR without records: `rewrites_host_mappings_and_cname_rewrites` in
        // apps/picket-edge/tests/dns.rs.
        (records(A, "192.0.2.1"), AAAA, false),
        (Outcome::Rewrite(RewriteAnswer::Records(vec![])), A, false),
        (rcode(), A, false),
    ] {
        assert_eq!(decide(outcome, qtype, null_ip), replace(gives));
    }
    let block = json!({"kind": "block", "bundle": "b1"});
    let both = || mapping(&["192.0.2.10", "2001:db8::10"]);
    for (outcome, qtype, kind, rewrites) in [
        (mapping(&["192.0.2.10"]), A, null_ip, true),
        (mapping(&["192.0.2.10"]), AAAA, null_ip, false),
        (mapping(&["2001:db8::10"]), AAAA, null_ip, true),
        (mapping(&["2001:db8::10"]), A, null_ip, false),
        (both(), A, null_ip, true),
        (both(), AAAA, null_ip, true),
        (both(), TXT, null_ip, false),
        (both(), A, BlockResponseType::Nxdomain, false),
        (both(), A, BlockResponseType::Refused, false),
        (both(), A, BlockResponseType::CustomIp, false),
    ] {
        let want = if rewrites { replace(true) } else { block.clone() };
        assert_eq!(decide(outcome, qtype, kind), want, "{qtype} {kind:?}");
    }
}

/// In an answer a host mapping blocks, whatever the block response, and a rewrite ends the value's
/// check without changing it.
#[test]
fn an_answers_value_is_blocked_by_mappings_and_not_by_rewrites() {
    let p = profile(&["a1"], &["b1", "b2"]);
    let answer = |b1: Outcome| {
        let given = [
            ("a1", Ok(Outcome::None)),
            ("b1", Ok(b1)),
            ("b2", Ok(Outcome::Block)),
        ];
        let (steps, decision) = walk(&p, &read(&given), 0, None);
        (shown(&steps), serde_json::to_value(decision).unwrap())
    };
    let (steps, decision) = answer(mapping(&["192.0.2.10"]));
    assert_eq!(steps, ["a1=passes", "b1=decides", "b2=skipped"]);
    assert_eq!(decision, json!({"kind": "block", "bundle": "b1"}));
    let (steps, decision) = answer(cname());
    assert_eq!(steps, ["a1=passes", "b1=passes", "b2=skipped"]);
    assert_eq!(
        decision,
        json!({"kind": "none", "exception": null, "rewrite": "b1"})
    );
    assert_eq!(answer(Outcome::Exception).1["bundle"], "b2");
}

#[test]
fn a_trial_counts_only_where_the_profile_answers() {
    let bundles = ["t1".to_string(), "t2".to_string()];
    let given = read(&[("t1", Ok(Outcome::Block)), ("t2", Ok(Outcome::None))]);
    let run = |decision: CheckDecision| shown(&trials(&bundles, &given, &decision));
    let bundle = || "b".to_string();
    let undecided = CheckDecision::None {
        exception: Some(bundle()),
        rewrite: None,
    };
    let replace = |records| CheckDecision::Replace {
        bundle: bundle(),
        records,
    };
    assert_eq!(run(undecided), ["t1=would_block", "t2=passes"]);
    assert_eq!(run(replace(true)), ["t1=would_block", "t2=passes"]);
    for decision in [
        replace(false),
        CheckDecision::Allow { bundle: bundle() },
        CheckDecision::Block { bundle: bundle() },
        CheckDecision::Unknown { bundle: bundle() },
    ] {
        assert_eq!(run(decision), ["t1=skipped", "t2=skipped"]);
    }
    for (outcome, want) in [
        (Ok(cname()), "t1=would_block"),
        (Ok(mapping(&["192.0.2.1"])), "t1=would_block"),
        (Ok(Outcome::Exception), "t1=passes"),
        (Err(StepReason::Unreadable), "t1=unknown"),
        (Err(StepReason::Missing), "t1=skipped"),
    ] {
        let steps = trials(&bundles[..1], &read(&[("t1", outcome)]), &replace(true));
        assert_eq!(shown(&steps), [want]);
    }
}

#[test]
fn a_lookup_is_asked_within_its_scope() {
    let given = read(&[
        ("in", Ok(Outcome::InScope)),
        ("blocks", Ok(Outcome::Block)),
        ("exc", Ok(Outcome::Exception)),
        ("out", Ok(Outcome::None)),
        ("bad", Err(StepReason::Unreadable)),
        ("gone", Err(StepReason::Missing)),
    ]);
    let undecided = || CheckDecision::None {
        exception: None,
        rewrite: None,
    };
    let ids = |l: &[&str]| -> Vec<String> { l.iter().map(|b| (*b).to_string()).collect() };
    let step = |skips: &[&str], only: &[&[&str]], qtype, decision: &CheckDecision| {
        let scope = EffectiveScope {
            exclude_bundles: ids(skips),
            include_all_of: only
                .iter()
                .map(|l| ScopeList {
                    from: "provider".into(),
                    bundles: ids(l),
                })
                .collect(),
            qtypes: ids(&["A", "aaaa"]),
        };
        let s = lookup_step(&("q9", Some(scope)), &given, qtype, decision);
        (s.result, s.reason)
    };
    use StepResult::{Asked, Skipped, Unknown};
    let out = (Skipped, Some(StepReason::OutOfScope));
    let unknown = (Unknown, Some(StepReason::ScopeUnknown));
    let cases: [(&[&str], &[&[&str]], _); 14] = [
        (&[], &[], (Asked, None)),
        (&["in"], &[], out),
        (&["blocks"], &[], out),
        // An exception or nothing isn't in a bundle.
        (&["exc", "out"], &[], (Asked, None)),
        (&[], &[&["in"]], (Asked, None)),
        (&[], &[&["out", "blocks"]], (Asked, None)),
        (&[], &[&["out"]], out),
        // One bundle of each list must hold the name.
        (&[], &[&["in"], &["out"]], out),
        (&[], &[&["bad"]], unknown),
        // The edge stops at the first that holds it.
        (&[], &[&["bad", "in"]], (Asked, None)),
        (&["bad"], &[], unknown),
        (&["bad", "in"], &[], out),
        // `Scope` in filter.rs: a bundle the edge doesn't have can't tell.
        (&["gone"], &[], unknown),
        (&[], &[&["gone"]], unknown),
    ];
    for (skips, only, want) in cases {
        assert_eq!(step(skips, only, A, &undecided()), want, "{skips:?} {only:?}");
    }
    let by_type = (Skipped, Some(StepReason::QueryType));
    for (qtype, want) in [(AAAA, (Asked, None)), (TXT, by_type), (255, by_type)] {
        assert_eq!(step(&[], &[], qtype, &undecided()), want);
    }
    // The scope is judged before the type.
    assert_eq!(step(&["in"], &[], TXT, &undecided()), out);
    let bundle = || "b".to_string();
    for (decision, result) in [
        (CheckDecision::Allow { bundle: bundle() }, Skipped),
        (CheckDecision::Block { bundle: bundle() }, Skipped),
        (CheckDecision::Unknown { bundle: bundle() }, Unknown),
    ] {
        assert_eq!(step(&[], &[], A, &decision), (result, None));
    }
    let missing = lookup_step(&("gone", None), &given, A, &undecided());
    assert_eq!(
        (missing.result, missing.reason),
        (Skipped, Some(StepReason::Missing))
    );
}

#[test]
fn an_allow_skips_the_answers_check_unless_the_profile_checks_all() {
    let allow = CheckDecision::Allow { bundle: "a".into() };
    let block = CheckDecision::Block { bundle: "b".into() };
    let undecided = CheckDecision::None {
        exception: Some("b".into()),
        rewrite: None,
    };
    for (decision, checks, want) in [
        (&allow, ResponseChecks::SkipAfterAllow, false),
        (&allow, ResponseChecks::All, true),
        (&undecided, ResponseChecks::SkipAfterAllow, true),
        (&undecided, ResponseChecks::All, true),
        (&block, ResponseChecks::All, false),
    ] {
        assert_eq!(checks_answer(checks, A, decision), want);
        assert!(!checks_answer(checks, rtype::ANY, decision));
    }
}
