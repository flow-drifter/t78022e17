//! The version a block or scope bundle keeps while its parts swap ([`Bundle::keeping`]), cut down shard by
//! shard ([`Bundle::shrink_kept`]): in every order of the swaps, a name that both versions block stays
//! blocked, and one that both leave alone stays alone.

use std::sync::Arc;

use crate::common::*;
use picket_bundle::alloc::Allowance;
use picket_bundle::compile::{BuildOptions, CompileOptions, build, compile_rules};
use picket_bundle::hash::KeyHash;
use picket_bundle::ips::IpShardId;
use picket_bundle::matcher::{Bundle, Cold, ColdPart};
use picket_bundle::overrides::OverridesPart;
use picket_bundle::page::MemPages;
use picket_rules::matcher::{BundlePurpose, Outcome};

/// A part of the new version that differs from the old one's.
#[derive(Clone, Copy, Debug)]
enum Swap {
    Hot(u32),
    Ip(IpShardId),
    Patterns,
}

/// An old version, each key in a shard of its own as far as the names allow, and the new one over it.
struct Case {
    old: Bundle,
    /// The new version read from its files, and with its hot shards as changes to the old ones.
    new: [Bundle; 2],
    /// The old version before any swap: under both versions' exceptions and at the new head.
    start: [Bundle; 2],
    queries: Vec<(Query, Outcome, Outcome)>,
}

/// Names in both versions, so that there are several shards.
const FILL: [&str; 4] = ["||p1.test^", "||p2.test^", "||p3.test^", "||p4.test^"];

fn hit(o: &Outcome) -> bool {
    matches!(o, Outcome::Block | Outcome::InScope)
}

impl Case {
    fn new(purpose: BundlePurpose, old: &[&str], new: &[&str], queries: &[Query]) -> Case {
        let rules = |lines: &[&str]| {
            let all: Vec<String> = lines.iter().chain(&FILL).map(ToString::to_string).collect();
            parse_rules(&all)
        };
        let compiled =
            |lines: &[&str]| compile_rules(&rules(lines), &CompileOptions::new(purpose, Some(psl())));
        let mut options = BuildOptions::new("kept", purpose);
        options.max_shard_keys = 1;
        let built = build(&compiled(old), &options).unwrap();
        let (head, store, _, _) = incremental(&built, &compiled(new), None, 1);
        let (o, _) = load(&built.head, &built.blobs);
        let (whole, _) = load(&head, &store);
        let changed = whole
            .hot_shards()
            .iter()
            .map(|s| {
                let was = o.hot_shards().iter().find(|x| x.number == s.number).unwrap();
                let r = head.shard(s.number).unwrap();
                let deltas: Vec<&[u8]> = r.deltas.iter().map(|d| store[&d.blake3].as_slice()).collect();
                Arc::new(
                    was.apply_deltas(&deltas, Arc::clone(&s.head), Arc::clone(s.rich_arc()))
                        .unwrap(),
                )
            })
            .collect();
        let over = whole.with_hot(whole.hot_dir().entries(), changed).unwrap();
        // The layer an edge attaches where the exceptions differ.
        let mut layered = o.clone();
        if built.head.overrides != head.overrides {
            let part = |h: &picket_bundle::head::Head, id: &str| {
                let r = h.overrides.as_ref().unwrap();
                OverridesPart::load_within(
                    id.into(),
                    r,
                    &store[&r.blob],
                    h.hash_seed,
                    &Allowance::unlimited(),
                )
                .unwrap()
            };
            let parts = vec![part(&built.head, o.head()), part(&head, whole.head())];
            layered = o.with_layer_of(&head, whole.head().into(), parts).unwrap();
        }
        let stepped = layered.with_head(&head, whole.head().into()).unwrap();
        let reference = |lines: &[&str]| picket_rules::matcher::BundleMatcher::new(purpose, rules(lines));
        let (old_ref, new_ref) = (reference(old), reference(new));
        Case {
            start: [stepped.clone(), stepped.keeping(Arc::new(o.clone()))],
            old: o,
            new: [whole, over],
            queries: queries
                .iter()
                .map(|q| {
                    (
                        q.clone(),
                        reference_outcome(&old_ref, q),
                        reference_outcome(&new_ref, q),
                    )
                })
                .collect(),
        }
    }

    /// The parts that change, and the shard of `x.test`, as if rebuilt for a name nobody looks up.
    fn swaps(&self) -> Vec<Swap> {
        let [new, _] = &self.new;
        let x = new.hot_dir().shard_of(KeyHash::of(new.hash_seed(), b"test.x"));
        let hot = new.hot_shards().iter().filter_map(|n| {
            let was = self.old.hot_shards().iter().find(|o| o.number == n.number)?;
            (n.number == x || was.checksum() != n.checksum()).then_some(Swap::Hot(n.number))
        });
        let mut ips: Vec<IpShardId> = new
            .ip_shards()
            .chain(self.old.ip_shards())
            .map(|s| s.id)
            .collect();
        ips.sort_unstable();
        ips.dedup();
        hot.chain(ips.into_iter().map(Swap::Ip))
            .chain([Swap::Patterns])
            .collect()
    }

    fn swap(b: &Bundle, new: &Bundle, s: Swap) -> Bundle {
        match s {
            Swap::Hot(n) => {
                let shard = new.hot_shards().iter().find(|s| s.number == n).unwrap();
                b.with_hot(b.hot_dir().entries(), vec![Arc::clone(shard)])
                    .unwrap()
                    .shrink_kept(&[n], &Allowance::unlimited())
                    .unwrap()
            }
            Swap::Ip(id) => match new.ip_shards().find(|s| s.id == id) {
                Some(s) => b.with_ip_shard(Arc::clone(s)),
                None => b.without_ip_shard(id),
            },
            Swap::Patterns => b.with_patterns(new.patterns().clone()),
        }
    }

    /// Runs `f` on every state of every order of the swaps, with the version kept or not.
    fn each_state(&self, keep: bool, mut f: impl FnMut(&Bundle, &[Swap])) {
        for new in &self.new {
            for order in orders(self.swaps()) {
                let mut b = self.start[usize::from(keep)].clone();
                f(&b, &[]);
                for (i, s) in order.iter().enumerate() {
                    b = Self::swap(&b, new, *s);
                    f(&b, &order[..=i]);
                }
            }
        }
    }

    /// Every state blocks what both versions block, and nothing that both leave alone.
    fn check(&self, what: &str) {
        self.each_state(true, |b, done| {
            for (q, old, new) in &self.queries {
                let got = bundle_decision(b, &MemPages::default(), q).outcome;
                if hit(old) == hit(new) {
                    assert_eq!(hit(&got), hit(old), "{what}: {q:?} is {got:?} after {done:?}");
                }
                if !hit(&got) {
                    assert!(
                        [old, new].contains(&&got) || got == Outcome::None,
                        "{what}: {q:?} {got:?}"
                    );
                }
            }
        });
    }

    /// The names that some state answers although both versions block them.
    fn gaps(&self, keep: bool) -> usize {
        let mut gaps = 0;
        self.each_state(keep, |b, _| {
            gaps += self
                .queries
                .iter()
                .filter(|(q, old, new)| {
                    hit(old) && hit(new) && !hit(&bundle_decision(b, &MemPages::default(), q).outcome)
                })
                .count();
        });
        gaps
    }
}

fn orders(all: Vec<Swap>) -> Vec<Vec<Swap>> {
    assert!(all.len() <= 6, "too many orders: {all:?}");
    if all.is_empty() {
        return vec![vec![]];
    }
    (0..all.len())
        .flat_map(|i| {
            let mut rest = all.clone();
            let first = rest.remove(i);
            orders(rest).into_iter().map(move |mut o| {
                o.insert(0, first);
                o
            })
        })
        .collect()
}

fn names(all: &[&str]) -> Vec<Query> {
    all.iter().map(|n| Query::name(n)).collect()
}

/// The covering rule moves: between names above and below one another, both ways at once, and between a
/// name, a pattern and an address. Without the version kept, each of these has a gap.
#[test]
fn a_block_holds_wherever_its_rule_moves() {
    let ip = |a: &str| Query::ip(a.parse().unwrap());
    let probes = || {
        names(&[
            "x.test",
            "a.x.test",
            "b.a.x.test",
            "y.test",
            "a.y.test",
            "c.y.test",
            "z.test",
        ])
    };
    for (what, old, new, queries) in [
        ("narrower", vec!["||x.test^"], vec!["||a.x.test^"], probes()),
        ("wider", vec!["||a.x.test^"], vec!["||x.test^"], probes()),
        (
            "both ways at once",
            vec!["||x.test^", "||a.y.test^"],
            vec!["||a.x.test^", "||y.test^"],
            probes(),
        ),
        (
            "key to pattern",
            vec!["||x.test^"],
            vec!["/^a\\.x\\.test$/"],
            probes(),
        ),
        (
            "pattern to key",
            vec!["/^a\\.x\\.test$/"],
            vec!["||x.test^"],
            probes(),
        ),
        (
            "address to pattern",
            vec!["||192.0.2.1^"],
            vec!["/^192\\.0\\.2\\./"],
            vec![ip("192.0.2.1"), ip("192.0.2.2")],
        ),
        (
            "pattern to address",
            vec!["/^192\\.0\\.2\\./"],
            vec!["||192.0.2.1^"],
            vec![ip("192.0.2.1"), ip("192.0.2.2")],
        ),
    ] {
        let case = Case::new(BundlePurpose::Block, &old, &new, &queries);
        assert!(case.gaps(false) > 0, "{what}: the case shows the fault");
        case.check(what);
    }
}

/// The key stays with less: the names below it gone, a condition or an exception added, `$important`
/// dropped, or a `$badfilter` against it. What it no longer blocks may have moved to another shard.
#[test]
fn a_key_that_blocks_less_than_before_is_kept() {
    let kid = Query {
        client_name: Some("kid".into()),
        ..Query::name("a.x.test")
    };
    let aaaa = Query {
        qtype: 28,
        ..Query::name("a.x.test")
    };
    let mut queries = names(&["x.test", "a.x.test", "b.a.x.test", "c.x.test"]);
    queries.extend([kid, aaaa]);
    for less in [
        "|x.test^",
        "||x.test^$client=kid",
        "||x.test^$dnstype=AAAA",
        "||x.test^$denyallow=a.x.test",
        "||x.test^$ctag=device_phone",
    ] {
        for (old, new) in [
            (vec!["||x.test^"], vec![less, "||a.x.test^"]),
            (vec![less, "||a.x.test^"], vec!["||x.test^"]),
            (vec!["||x.test^$important"], vec![less, "||a.x.test^"]),
        ] {
            let case = Case::new(BundlePurpose::Block, &old, &new, &queries);
            assert!(
                case.gaps(false) > 0,
                "{old:?} to {new:?}: the case shows the fault"
            );
            case.check(&format!("{old:?} to {new:?}"));
        }
    }
    for (old, new) in [
        (
            vec!["||x.test^"],
            vec!["||x.test^", "||a.x.test^$important", "@@||x.test^"],
        ),
        (
            vec!["||x.test^"],
            vec!["||x.test^", "||x.test^$badfilter", "||a.x.test^"],
        ),
        (
            vec!["||x.test^", "@@||c.x.test^"],
            vec!["||x.test^", "@@||a.x.test^", "||b.a.x.test^$important"],
        ),
        (vec!["||x.test^$important"], vec!["||x.test^"]),
    ] {
        Case::new(BundlePurpose::Block, &old, &new, &queries).check(&format!("{old:?} to {new:?}"));
    }
}

/// A scope bundle's parent rule and the exception to it, in two shards: the kept version keeps every exception,
/// so a name that both versions leave out never comes in.
#[test]
fn a_kept_rule_keeps_its_exceptions() {
    let queries = names(&["x.test", "a.x.test", "b.a.x.test", "c.x.test", "y.test"]);
    let parent = ["||x.test^", "@@||a.x.test^"];
    for (old, new) in [
        (parent.to_vec(), vec!["||y.test^"]),
        (vec!["||y.test^"], parent.to_vec()),
        (parent.to_vec(), vec!["||c.x.test^"]),
        (vec!["||c.x.test^"], parent.to_vec()),
        (parent.to_vec(), vec!["||c.x.test^", "@@||a.x.test^"]),
        (parent.to_vec(), vec!["||x.test^", "@@||a.x.test^", "||c.x.test^"]),
        (
            vec!["||x.test^$important", "@@||a.x.test^$important"],
            vec!["||c.x.test^"],
        ),
        (vec!["||x.test^", "@@/^a\\.x\\.test$/"], vec!["||c.x.test^"]),
        // The new exception stands against the block both have, until the new `$important` one comes.
        (
            vec!["||x.test^"],
            vec!["||x.test^", "@@||a.x.test^", "||a.x.test^$important"],
        ),
    ] {
        Case::new(BundlePurpose::LookupScope, &old, &new, &queries).check(&format!("{old:?} to {new:?}"));
    }
}

/// On the SSD, a key that comes back with less hides the old one in the part being replaced: what the old one
/// blocked besides, which a key in memory covers now, stays blocked in every step.
#[test]
fn a_key_on_the_ssd_that_blocks_less_hides_no_kept_rule() {
    let of = |lines: &[&str]| {
        let all: Vec<String> = lines.iter().chain(&FILL).map(ToString::to_string).collect();
        let c = compile_rules(
            &parse_rules(&all),
            &CompileOptions::new(BundlePurpose::Block, Some(psl())),
        );
        let part = |key: &str, _: picket_rules::Flags| match key {
            "test.x" | "test.p1" => picket_rules::compile::Part::Cold,
            _ => picket_rules::compile::Part::Hot,
        };
        let mut options = BuildOptions::new("kept", BundlePurpose::Block);
        options.part_of = Some(&part);
        let built = build(&c, &options).unwrap();
        load(&built.head, &built.blobs)
    };
    let (o, pages) = of(&["||x.test^"]);
    let (n, more) = of(&["|x.test^", "||a.x.test^"]);
    let mut pages = pages;
    pages.files.extend(more.files);
    let (Cold::Loaded(oc), Cold::Loaded(nc)) = (o.cold(), n.cold()) else {
        panic!("both have a part on the SSD")
    };
    let moving = ColdPart::new(nc.dir().entries(), nc.shards().to_vec(), Some(Arc::clone(oc))).unwrap();
    let start = o.keeping(Arc::new(o.clone()));
    let cold = start.with_cold(Cold::Loaded(Arc::new(moving)));
    let hot = cold
        .with_hot(n.hot_dir().entries(), n.hot_shards().to_vec())
        .unwrap()
        .shrink_kept(&[o.hot_shards()[0].number], &Allowance::unlimited())
        .unwrap();
    let settled = hot.with_cold(n.cold().clone());
    for (step, b) in [
        ("start", &start),
        ("cold", &cold),
        ("hot", &hot),
        ("settled", &settled),
    ] {
        for name in ["x.test", "a.x.test", "b.a.x.test", "p1.test", "p2.test"] {
            let d = bundle_decision(b, &pages, &Query::name(name));
            assert_eq!(d.outcome, Outcome::Block, "{name} after {step}");
        }
        let d = bundle_decision(b, &pages, &Query::name("y.test"));
        assert_eq!(d.outcome, Outcome::None, "{step}");
    }
}

/// Once the new part on the SSD has replaced the old one, or the list has none there any more, the kept version still
/// asks its own. A key that is only in the new part blocks too, and a part that can't be read is no miss.
#[test]
fn a_kept_version_asks_its_own_part_on_the_ssd() {
    let of = |lines: &[&str]| {
        let all: Vec<String> = lines.iter().chain(&FILL).map(ToString::to_string).collect();
        let c = compile_rules(
            &parse_rules(&all),
            &CompileOptions::new(BundlePurpose::Block, Some(psl())),
        );
        let part = |key: &str, _: picket_rules::Flags| match key {
            "test.x" | "test.n" => picket_rules::compile::Part::Cold,
            _ => picket_rules::compile::Part::Hot,
        };
        let mut options = BuildOptions::new("kept", BundlePurpose::Block);
        options.part_of = Some(&part);
        let built = build(&c, &options).unwrap();
        load(&built.head, &built.blobs)
    };
    let (o, mut pages) = of(&["||x.test^"]);
    let (n, more) = of(&["||n.test^", "||a.x.test^"]);
    pages.files.extend(more.files);
    assert!(matches!((o.cold(), n.cold()), (Cold::Loaded(_), Cold::Loaded(_))));
    let start = o.keeping(Arc::new(o.clone()));
    for (cold, blocks_new) in [(n.cold().clone(), true), (Cold::None, false)] {
        // The key in memory that covers `a.x.test` isn't there yet.
        let b = start.with_cold(cold);
        for (name, blocked) in [
            ("a.x.test", true),
            ("x.test", true),
            ("n.test", blocks_new),
            ("y.test", false),
        ] {
            let want = if blocked { Outcome::Block } else { Outcome::None };
            let got = bundle_decision(&b, &pages, &Query::name(name)).outcome;
            assert_eq!(got, want, "{name}, {blocks_new}");
        }
        let labels: [&[u8]; 3] = [b"a", b"x", b"test"];
        assert!(b.lookup_cold_labels(&labels, &MemPages::default()).failed);
        assert!(!b.lookup_cold_labels(&labels, &pages).failed);
    }
}

/// The version kept only blocks: a rewrite both versions give is answered by the version that serves,
/// and one that only the kept version has isn't answered.
#[test]
fn a_kept_version_answers_nothing() {
    let queries = names(&["x.test", "a.x.test", "r.test", "b.r.test"]);
    let rewrite = "||r.test^$dnsrewrite=192.0.2.9";
    let old = ["||x.test^", rewrite];
    let new = ["||a.x.test^", rewrite];
    let case = Case::new(BundlePurpose::Block, &old, &new, &queries);
    case.check("a rewrite in both");
    case.each_state(true, |b, done| {
        for (q, old, new) in &case.queries {
            if old == new {
                let got = bundle_decision(b, &MemPages::default(), q).outcome;
                assert_eq!(&got, old, "{q:?} after {done:?}");
            }
        }
    });
    // The rewrite left only in the kept version isn't answered.
    let gone = Case::new(BundlePurpose::Block, &old, &["||x.test^"], &queries);
    let mut b = gone.start[1].clone();
    for s in gone.swaps() {
        b = Case::swap(&b, &gone.new[0], s);
    }
    assert_eq!(
        bundle_decision(&b, &MemPages::default(), &Query::name("r.test")).outcome,
        Outcome::None
    );
}

/// Cutting down leaves the keys the new version doesn't block, and costs what they take.
#[test]
fn a_cut_down_version_holds_only_what_is_left() {
    let old: Vec<String> = (0..20_000).map(|i| format!("||n{i}.test^")).collect();
    let new: Vec<String> = (40..20_000).map(|i| format!("||n{i}.test^")).collect();
    let built = |lines: &[String]| {
        let c = compile_rules(
            &parse_rules(lines),
            &CompileOptions::new(BundlePurpose::Block, Some(psl())),
        );
        build(&c, &BuildOptions::new("kept", BundlePurpose::Block)).unwrap()
    };
    let (o, n) = (built(&old), built(&new));
    let (ob, _) = load(&o.head, &o.blobs);
    let (nb, _) = load(&n.head, &n.blobs);
    let whole = nb.keeping(Arc::new(ob.clone()));
    assert!(whole.keeps() && whole.kept_hot_bytes() > 50_000);
    let number = ob.hot_shards()[0].number;
    let cut = whole.shrink_kept(&[number], &Allowance::unlimited()).unwrap();
    // A table has some 7 KB of its own.
    assert!(cut.kept_hot_bytes() < 10_000, "{}", cut.kept_hot_bytes());
    for i in [0, 39] {
        let q = Query::name(&format!("n{i}.test"));
        assert_eq!(
            bundle_decision(&cut, &MemPages::default(), &q).outcome,
            Outcome::Block
        );
    }
    // Nothing is left of a shard that goes on unchanged, and it costs nothing to keep.
    assert_eq!(ob.keeping(Arc::new(ob.clone())).kept_hot_bytes(), 0);
    // Too little room is an error, not a version with holes.
    assert!(whole.shrink_kept(&[number], &Allowance::new(100)).is_err());
    // Its record names it, and says that it blocks.
    let picket_api::logs::BundleVersion::Parts(parts) = cut.versions() else {
        panic!("a version kept is listed")
    };
    assert!(parts.previous_blocks);
    assert_eq!(*parts.previous.unwrap(), ob.versions());
}

/// Cutting down stays within what it charges before it allocates, also when every key names a rule of its own.
#[test]
fn cutting_down_stays_within_its_charge() {
    let of = |form: &dyn Fn(usize) -> String| {
        let lines: Vec<String> = (0..20_000).map(form).collect();
        let c = compile_rules(
            &parse_rules(&lines),
            &CompileOptions::new(BundlePurpose::Block, Some(psl())),
        );
        let b = build(&c, &BuildOptions::new("kept", BundlePurpose::Block)).unwrap();
        load(&b.head, &b.blobs).0
    };
    let new = of(&|i| format!("||new{i}.test^"));
    for (what, old) in [
        ("plain", of(&|i| format!("||n{i}.test^"))),
        ("rich", of(&|i| format!("||n{i}.test^$client=c{i}"))),
    ] {
        let number = old.hot_shards()[0].number;
        let whole = new.keeping(Arc::new(old));
        let allowance = Allowance::unlimited();
        let mut cut = None;
        let used = allocation_counter::measure(|| cut = whole.shrink_kept(&[number], &allowance).ok());
        assert!(cut.unwrap().kept_hot_bytes() > 50_000, "{what}: every key stays");
        assert!(
            used.bytes_max <= allowance.peak(),
            "{what}: {} bytes at most, {} charged",
            used.bytes_max,
            allowance.peak()
        );
    }
}
