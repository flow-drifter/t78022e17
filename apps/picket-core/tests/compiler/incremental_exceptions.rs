//! Builds of block bundles whose feeds hold exceptions (`docs/decisions/0310-feed-local-exceptions.md`):
//! an incremental build finds every key a changed exception concerns, and no more than it must, so
//! that it publishes what a build from scratch does.

use std::collections::{BTreeMap, BTreeSet};

use crate::common;
use common::Core;
use common::bundles::*;
use picket_api::logs::{BundleParts, BundleVersion};
use picket_bundle::matcher::{Cold, ColdPart};
use picket_core::compiler::BuildCx;
use picket_rules::matcher::{BundleMatcher, BundlePurpose, Outcome};
use picket_rules::{QueryCtx, Rule};
use serde_json::{Value, json};

use super::builds::{build_tiered, canonical_bundle_state, core};

const NAMES: &[&str] = &[
    "com",
    "nero.com",
    "webstatic.nero.com",
    "a.webstatic.nero.com",
    "x!.webstatic.nero.com",
    "x.nero.com",
    "api-v1.nero.com",
    "a.api-v1.nero.com",
    "api-v1.x.nero.com",
    "api-w.nero.com",
    "other.com",
    "sub.other.com",
    "3.4",
    "1.3.4",
    "example",
];
const HOT: [&str; 2] = ["hot", "hot"];
const COLD: [&str; 2] = ["hot", "cold"];
/// Every key can be cold, and without a `hot_max_mib` those of `a` are hot.
const AUTO: [&str; 2] = ["auto", "cold"];
const ADDRESSES: &[&str] = &[
    "192.0.2.0",
    "192.0.2.1",
    "192.0.2.7",
    "192.0.2.255",
    "192.0.3.1",
    "2001:db8::1",
    "2001:db8::2",
    "2001:db8::9",
];

/// One revision of the feeds, as `inc` published it.
struct Revision {
    head: String,
    /// Each name and address, and whether the feeds block it when each is matched on its own.
    blocks: BTreeMap<String, bool>,
    /// The reversed names the feeds block, and those the published version holds.
    listed: BTreeSet<String>,
    held: BTreeSet<String>,
    lines: [Vec<String>; 2],
}

/// Two bundles of the feeds `a` and `b`: `inc` builds on from revision to revision, and `fresh` is
/// built from scratch at each.
struct Pair {
    c: Core,
    revisions: Vec<Revision>,
}

impl Pair {
    /// `tiers`: the feeds'.
    async fn new(tiers: [&str; 2], max_shard_keys: u32) -> Pair {
        let c = core().await;
        for f in ["a", "b"] {
            manual_feed(&c, f, json!({})).await;
        }
        for id in ["inc", "fresh"] {
            put_entity(
                &c,
                "bundles",
                id,
                json!({"id": id, "name": id, "max_shard_keys": max_shard_keys,
                       "feeds": [{"feed": "a", "tier": tiers[0]}, {"feed": "b", "tier": tiers[1]}]}),
            )
            .await;
        }
        Pair {
            c,
            revisions: Vec::new(),
        }
    }

    /// Saves the feeds, builds both bundles, and compares them with each other and with each feed's
    /// own matcher. Returns the keys the build of `inc` compiled.
    async fn revise(&mut self, a: &[&str], b: &[&str]) -> u64 {
        let c = &self.c;
        {
            // One build for both saves: they are one revision.
            let _suppress = c.state.feeds.dirty().suppress_dispatch();
            for (feed, lines) in [("a", a), ("b", b)] {
                save(c, feed, &(lines.join("\n") + "\n")).await;
            }
            common::idle(c).await;
            for id in ["inc", "fresh"] {
                c.state.feeds.dirty().take(id);
            }
        }
        if self.revisions.is_empty() {
            // The split of a bundle with a cold part waits for its dry run: until then a build
            // applies another one, and the next would be a full one.
            build_tiered(c, "inc").await;
            build_tiered(c, "fresh").await;
        }
        let head = build(c, "inc").await.unwrap();
        picket_core::compiler::retire(&BuildCx::of(&c.state), "fresh", None)
            .await
            .unwrap();
        let fresh = build(c, "fresh").await.unwrap();
        let what = format!("revision {}: a {a:?}, b {b:?}", self.revisions.len());
        let stats = stats(c, "inc", &head).await;
        let first = self.revisions.is_empty();
        if !first {
            assert_eq!(stats["mode"], "incremental", "{what}");
        }
        assert_eq!(
            canonical_bundle_state(c, "inc", &head),
            canonical_bundle_state(c, "fresh", &fresh),
            "{what}: the incremental build holds what the fresh one does"
        );
        let want = alone(&[a, b]);
        for h in [&head, &fresh] {
            assert_eq!(blocked(c, h), want, "{what}: {h}");
        }
        check_hints(c, &head);
        let listed = rules(a).into_iter().chain(rules(b));
        self.revisions.push(Revision {
            blocks: want,
            listed: listed
                .filter(|r| !r.is_exception() && !r.is_badfilter())
                .map(|r| r.key)
                .collect(),
            held: c
                .state
                .keys
                .head_rows("inc")
                .unwrap()
                .into_iter()
                .map(|k| k.0)
                .collect(),
            lines: [a, b].map(|l| l.iter().map(ToString::to_string).collect()),
            head,
        });
        stats["changed_keys"].as_u64().unwrap()
    }

    /// The states an edge can stand in between the last two versions, each hot shard, each IP shard
    /// and the cold part at one of them, or the cold part moving: from the parts' versions replay
    /// finds what the edge's matcher does, or says that it can't tell. Returns how many states
    /// decided some query as neither version does as a whole, and how many answers replay left open.
    async fn check_between(&self) -> (usize, usize) {
        let [.., old, new] = self.revisions.as_slice() else {
            return (0, 0);
        };
        let ((from, mut pages, _), (to, more, head)) = (load(&self.c, &old.head), load(&self.c, &new.head));
        pages.files.extend(more.files);
        let what = |v: &BundleVersion| format!("{v:?}: {:?} -> {:?}", old.lines, new.lines);
        for (b, r) in [(&from, old), (&to, new)] {
            let whole = r.blocks.iter().map(|(n, b)| (n.clone(), Some(*b))).collect();
            assert_eq!(
                self.replayed(b.versions()).await,
                whole,
                "{}",
                what(&b.versions())
            );
        }
        if old.head == new.head || from.hot_dir().entries() != to.hot_dir().entries() {
            return (0, 0);
        }
        // An edge swaps the cold part first, and a moving one keeps its previous half.
        let colds = match (from.cold(), to.cold()) {
            (Cold::Loaded(a), Cold::Loaded(b)) => {
                let moving = ColdPart::new(b.dir().entries(), b.shards().to_vec(), Some(a.clone())).unwrap();
                vec![
                    from.cold().clone(),
                    Cold::Loaded(moving.into()),
                    to.cold().clone(),
                ]
            }
            (Cold::Loaded(_), _) => vec![from.cold().clone()],
            _ => vec![to.cold().clone()],
        };
        let shards = to.hot_shards();
        let moved = |mask: usize, i: usize| mask >> (i % 3) & 1 == 1;
        // Replay reads the feeds' rules, also one that a parent covered in the version its key is
        // read at. The edge has no such key, and lacks the block while the parent is at another
        // version.
        let covered = |n: &str| {
            let reversed = n.rsplit('.').collect::<Vec<_>>().join(".");
            let under = |k: &String| {
                let rest = reversed.strip_prefix(k.as_str());
                rest.is_some_and(|x| x.is_empty() || x.starts_with('.'))
            };
            [old, new]
                .iter()
                .any(|r| r.blocks[n] && r.listed.difference(&r.held).any(under))
        };
        let (mut own, mut open) = (0, 0);
        for cold in &colds {
            for mask in 0..1usize << shards.len().min(3) {
                let add = shards
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| moved(mask, *i))
                    .map(|(_, s)| s.clone())
                    .collect();
                let mut b = from
                    .with_head(&head, new.head.as_str().into())
                    .and_then(|b| b.with_hot(&head.shard_dir, add))
                    .unwrap()
                    .with_cold(cold.clone());
                // The IP shards go with the first hot shard.
                for s in to.ip_shards().filter(|_| moved(mask, 0)) {
                    b = b.with_ip_shard(s.clone());
                }
                let edge: BTreeMap<String, bool> = queries()
                    .map(|(n, q)| (n.to_string(), decide(&b, &pages, &q) == "block"))
                    .collect();
                let versions = b.versions();
                for (n, replayed) in self.replayed(versions.clone()).await {
                    match replayed {
                        None => open += 1,
                        Some(r) => assert!(
                            r == edge[&n] || r && covered(&n),
                            "{n}: replay {r}, edge {}: {}",
                            edge[&n],
                            what(&versions)
                        ),
                    }
                }
                own += usize::from(edge != old.blocks && edge != new.blocks);
            }
        }
        (own, open)
    }

    /// What replay finds the parts `versions` names to block; `None` where it can't tell.
    async fn replayed(&self, versions: BundleVersion) -> BTreeMap<String, Option<bool>> {
        use picket_core::logs::replay::{BundleAt, CandKey, ClientCtx, ReplayCaches, Value, candidates};
        let caches = ReplayCaches::new(self.c.state.entries.clone());
        let model = self.c.state.config.model().await.unwrap();
        self.c
            .state
            .db
            .read(move |db| {
                let at = BundleAt::resolve(&caches, db, &model, "inc", &versions)?;
                assert!(at.unavailable().is_none(), "{:?}", at.unavailable());
                let client = ClientCtx {
                    ip: None,
                    names: Vec::new(),
                    tags: Vec::new(),
                    identity_known: true,
                };
                queries()
                    .map(|(n, q)| {
                        let value = match q.ip {
                            Some(ip) => Value::Ip(ip),
                            None => Value::Name(n.split('.').map(|l| l.as_bytes().to_vec()).collect()),
                        };
                        let key = CandKey {
                            versions: "mixed".into(),
                            value: value.clone(),
                            qtype: 1,
                            profile: String::new(),
                            bundle: "inc".into(),
                            retained: false,
                        };
                        let cands = candidates(db, &caches, &at, key)?;
                        let blocks = client.eval(&cands, &value, 1).outcome == Outcome::Block;
                        Ok((n.to_string(), (!cands.partial).then_some(blocks)))
                    })
                    .collect::<anyhow::Result<_>>()
            })
            .await
            .unwrap()
    }

    /// A record that names a part of a version another compiler built isn't replayed, whichever
    /// part it is: that compiler may have read the same rules differently.
    async fn check_policies(&self) {
        use picket_core::logs::replay::{BundleAt, ReplayCaches};
        let [.., old, new] = self.revisions.as_slice() else {
            panic!("two versions");
        };
        let short = |h: &str| picket_api::ids::short_id(h).to_string();
        let mut mixed = BundleParts {
            head: short(&new.head),
            ..BundleParts::default()
        };
        mixed.shards.insert("0".into(), short(&old.head));
        let caches = ReplayCaches::new(self.c.state.entries.clone());
        let model = self.c.state.config.model().await.unwrap();
        let old = old.head.clone();
        self.c
            .state
            .db
            .write(move |db| {
                let at = |db: &rusqlite::Connection, v: BundleVersion| {
                    BundleAt::resolve(&caches, db, &model, "inc", &v).map(|a| a.unavailable())
                };
                let v = BundleVersion::Parts(mixed.clone());
                assert_eq!(at(db, v.clone())?.map(|u| u.reason), None);
                db.execute(
                    "UPDATE bundle_versions SET compiler = compiler - 1 WHERE head_id = ?1",
                    [&old],
                )?;
                caches.clear();
                let u = at(db, v)?.expect("a part of another compiler's version");
                assert_eq!(u.head, short(&old));
                assert_eq!(at(db, BundleVersion::Plain(mixed.head))?.map(|u| u.reason), None);
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
    }

    /// Every version published so far still decides as it did.
    fn check_versions(&self) {
        for (i, r) in self.revisions.iter().enumerate() {
            assert_eq!(blocked(&self.c, &r.head), r.blocks, "revision {i}");
        }
    }
}

pub async fn stats(c: &Core, bundle: &str, head: &str) -> Value {
    let (b, h) = (bundle.to_string(), head.to_string());
    let s: String = c
        .state
        .db
        .read(move |db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT stats_json FROM bundle_versions WHERE bundle_id = ?1 AND head_id = ?2",
                [b, h],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    serde_json::from_str(&s).unwrap()
}

/// The names and addresses every version is asked about.
fn queries() -> impl Iterator<Item = (&'static str, Q)> {
    let names = NAMES.iter().map(|n| (*n, Q::name(n)));
    names.chain(ADDRESSES.iter().map(|ip| (*ip, Q::ip(ip))))
}

/// What a published head blocks.
fn blocked(c: &Core, head: &str) -> BTreeMap<String, bool> {
    let (b, pages, _) = load(c, head);
    queries()
        .map(|(n, q)| (n.to_string(), decide(&b, &pages, &q) == "block"))
        .collect()
}

/// What the feeds block when each is matched on its own.
fn alone(feeds: &[&[&str]]) -> BTreeMap<String, bool> {
    let feeds: Vec<BundleMatcher> = feeds
        .iter()
        .map(|lines| BundleMatcher::new(BundlePurpose::Block, rules(lines)))
        .collect();
    let ctx = QueryCtx {
        qtype: 1,
        ..Default::default()
    };
    let any = |f: &dyn Fn(&BundleMatcher) -> Outcome| feeds.iter().any(|m| f(m) == Outcome::Block);
    let names = NAMES
        .iter()
        .map(|n| (n.to_string(), any(&|m| m.match_dotted(n, &ctx).outcome)));
    let addresses = ADDRESSES.iter().map(|ip| {
        let addr = ip.parse().unwrap();
        (ip.to_string(), any(&|m| m.match_ip(addr, &ctx).outcome))
    });
    names.chain(addresses).collect()
}

fn rules(lines: &[&str]) -> Vec<Rule> {
    use picket_rules::formats::{DomainsAs, Format, ParseConfig, parse_lines};
    let cfg = ParseConfig::new(Format::Adblock, DomainsAs::Exact, jiff::Timestamp::UNIX_EPOCH);
    let mut out = Vec::new();
    parse_lines(lines.join("\n").as_bytes(), &cfg, |e| out.push(e.rule)).unwrap();
    out
}

/// The edits the decision record names, in one chain of versions. The names and the addresses
/// don't meet, so each revision changes some of both.
async fn edits(tiers: [&str; 2]) {
    const PARENT: &str = "||nero.com^";
    const EXEMPT: &str = "@@||webstatic.nero.com^";
    const CHILD: &str = "||webstatic.nero.com^";
    const API: &str = "@@||api-v*.nero.com^|";
    const NO_API: &str = "@@||api-v*.nero.com^|$badfilter";
    const ONE: &str = "||192.0.2.1^";
    const SEVEN: &str = "||192.0.2.7^";
    const V6: &str = "2001:db8::/126";
    const NINE: &str = "||2001:db8::9^";
    const THREE: &str = "192.0.3.0/31";
    const AS_NAME: &str = "@@://192.0.3.1^";
    let revisions: [(&[&str], &[&str]); 15] = [
        (&[PARENT, EXEMPT, ONE, SEVEN], &[CHILD, SEVEN]),
        // An IPv6 range and address that stay while their exceptions come, are cancelled and go.
        (&[PARENT, EXEMPT, ONE, SEVEN, V6, NINE, THREE], &[SEVEN]),
        // Nothing else changes with an address exception that is stored as a name.
        (&[PARENT, EXEMPT, ONE, SEVEN, V6, NINE, THREE, AS_NAME], &[SEVEN]),
        (
            &[
                PARENT,
                EXEMPT,
                ONE,
                SEVEN,
                V6,
                NINE,
                THREE,
                AS_NAME,
                "@@://192.0.3.1^$badfilter",
            ],
            &[SEVEN],
        ),
        (
            &[
                PARENT,
                ONE,
                SEVEN,
                V6,
                NINE,
                "@@||2001:db8::1^",
                "@@||2001:db8::9^",
                "@@192.0.2.1",
            ],
            &[SEVEN],
        ),
        (
            &[
                PARENT,
                EXEMPT,
                ONE,
                SEVEN,
                V6,
                NINE,
                "@@||2001:db8::1^",
                "@@||2001:db8::1^$badfilter",
            ],
            &[SEVEN],
        ),
        (&[PARENT, EXEMPT, ONE, SEVEN], &[CHILD, SEVEN]),
        // B stops blocking the name: A's exception stands alone.
        (&[PARENT, EXEMPT, ONE, SEVEN, "@@||192.0.2.1^"], &[SEVEN]),
        // The exception goes, and A's parent covers its siblings again. Another comes for the one
        // name, and one that writes an address as a name.
        (&[PARENT, ONE, SEVEN, "@@|192.0.2.7^|"], &[]),
        (
            &[PARENT, "@@|webstatic.nero.com^", ONE, SEVEN, "@@|192.0.2.7^|"],
            &[SEVEN],
        ),
        // A wildcard over the parent, which a `$badfilter` then cancels.
        (&[PARENT, API, ONE, SEVEN, "@@||192.0.2.7^|"], &[]),
        (&[PARENT, API, NO_API, ONE, SEVEN], &[]),
        // Both sides of a handover at once: A takes the exemption back as B drops its block.
        (&[PARENT, API, EXEMPT, ONE, SEVEN], &[CHILD, SEVEN]),
        (&[PARENT], &[]),
        // The parent moves up and turns important under an exception that stays, then follows it.
        (
            &["||com^$important", EXEMPT, "@@||x.nero.com^$important"],
            &[CHILD],
        ),
    ];
    let mut p = Pair::new(tiers, 1).await;
    let (mut between, mut open) = (0, 0);
    for (a, b) in revisions {
        let siblings = ["||x.nero.com^", "||api-v1.nero.com^", "||other.com^"];
        p.revise(a, &[&siblings, b].concat()).await;
        let (own, left) = p.check_between().await;
        between += own;
        open += left;
    }
    p.check_versions();
    p.check_policies().await;
    let one = |i: usize| p.revisions[i].blocks["192.0.2.1"];
    assert!(one(0) && !one(7), "A's address, and its exemption");
    let v6 = |i: usize| ["2001:db8::1", "2001:db8::2", "2001:db8::9"].map(|ip| p.revisions[i].blocks[ip]);
    assert_eq!(v6(1), [true; 3]);
    assert_eq!(v6(4), [false, true, false]);
    assert!(one(3) && !one(4), "an exception without anchors");
    let three = [1, 2, 3].map(|i: usize| p.revisions[i].blocks["192.0.3.1"]);
    assert_eq!(three, [true, false, true]);
    checked(tiers, between, open);
}

/// Some state decided as neither version does. Replay left an answer open only where it can't know
/// the part an `auto` key was in.
fn checked(tiers: [&str; 2], between: usize, open: usize) {
    assert!(between > 0, "{tiers:?}: no state decided as neither version");
    assert!(
        open == 0 || tiers.contains(&"auto"),
        "{tiers:?}: {open} answers left open"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exception_edits_build_as_from_scratch() {
    edits(HOT).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exception_edits_build_as_from_scratch_with_a_cold_part() {
    edits(COLD).await;
}

/// Blocks that never change, which keep the shards' layout the same from version to version.
fn fill() -> Vec<String> {
    (0..32).map(|i| format!("||f{i}.test^")).collect()
}

/// A handover in one step, and back: A takes back its exemption as B drops its own block of the
/// name, B's cold block of another name loses one form, and A blocks an address where neither
/// blocked one. The edge stands between the two versions with any mix of their parts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_handover_is_replayed_from_the_parts_the_edge_held() {
    let fill = fill();
    let with = |lines: &[&'static str]| -> Vec<&str> {
        fill.iter()
            .map(String::as_str)
            .chain(lines.iter().copied())
            .collect()
    };
    let before = (
        with(&["||nero.com^", "@@||webstatic.nero.com^"]),
        with(&["||other.com^", "||webstatic.nero.com^"]),
    );
    let after = (
        with(&["||nero.com^", "||192.0.2.1^"]),
        with(&["||other.com^", "@@|other.com^"]),
    );
    let mut p = Pair::new(COLD, 16).await;
    let (mut between, mut open) = (0, 0);
    for (a, b) in [&before, &after, &before] {
        p.revise(a, b).await;
        let (own, left) = p.check_between().await;
        between += own;
        open += left;
    }
    p.check_versions();
    checked(COLD, between, open);
}

/// A chain of random revisions. Each feed blocks a parent throughout while the exceptions below it,
/// and now and then other blocks, come and go: a changed exception mostly meets a block that
/// didn't change.
async fn random_edits(tiers: [&str; 2], seed: u64) {
    let exceptions = [
        "@@||{}^",
        "@@||{}^",
        "@@|{}^",
        "@@.{}^",
        "@@||{}^|",
        "@@||{}^$important",
        "@@||{}^$badfilter",
    ];
    let below_parents = [
        "webstatic.nero.com",
        "a.webstatic.nero.com",
        "x.nero.com",
        "api-v1.x.nero.com",
        "sub.other.com",
        "1.3.4",
    ];
    let blocks = ["||{}^", "|{}^", ".{}^", "||{}^$important", "||{}^$badfilter"];
    let fixed = [
        "@@||api-v*.nero.com^|",
        "@@||*.webstatic.nero.com^",
        "@@||api-v*.nero.com^|$badfilter",
        "@@||192.0.2.1^",
        "@@|192.0.2.7^|",
    ];
    let mut rng = seed;
    let mut below = move |n: usize| {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        usize::try_from(rng % n as u64).unwrap()
    };
    let fill = fill();
    let mut p = Pair::new(tiers, 16).await;
    let (mut between, mut open) = (0, 0);
    let mut feeds: [Vec<String>; 2] = Default::default();
    let parents = [
        ["||nero.com^", "||3.4^", "||192.0.2.1^", "||192.0.2.7^"],
        ["||com^", "||webstatic.nero.com^", "||x.nero.com^", "||fill.test^"],
    ];
    for _ in 0..8 {
        for _ in 0..1 + below(3) {
            let f = below(2);
            let line = match below(8) {
                0 => blocks[below(blocks.len())].replace("{}", below_parents[below(below_parents.len())]),
                1 => fixed[below(fixed.len())].to_string(),
                _ => exceptions[below(exceptions.len())]
                    .replace("{}", below_parents[below(below_parents.len())]),
            };
            // A line that is there goes, so exceptions leave as often as they come.
            match feeds[f].iter().position(|l| *l == line) {
                Some(i) => drop(feeds[f].remove(i)),
                None if feeds[f].len() > 3 => drop(feeds[f].remove(below(4))),
                None => feeds[f].push(line),
            }
        }
        let text = |f: usize| -> Vec<&str> {
            let own = feeds[f].iter().map(String::as_str);
            let parents = parents[f].iter().copied();
            fill.iter()
                .map(String::as_str)
                .chain(parents)
                .chain(own)
                .collect()
        };
        p.revise(&text(0), &text(1)).await;
        let (own, left) = p.check_between().await;
        between += own;
        open += left;
    }
    p.check_versions();
    checked(tiers, between, open);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn random_exception_edits_build_as_from_scratch() {
    random_edits(HOT, 0x1710).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn random_exception_edits_build_as_from_scratch_with_a_cold_part() {
    random_edits(COLD, 0x2712).await;
}

/// An edit under one name compiles that name, the names above it and those below it. The rest of
/// `com` joins only when the block at `com` starts or stops covering it, and no exception, a
/// wildcard one included, changes the patterns segment.
async fn concerned(tiers: [&str; 2]) {
    const SIBLINGS: usize = 300;
    let siblings: Vec<String> = (0..SIBLINGS).map(|i| format!("||s{i}.com^")).collect();
    let b: Vec<&str> = siblings
        .iter()
        .map(String::as_str)
        .chain(["||ads*.example^", "||webstatic.nero.com^"])
        .collect();
    let (top, first) = ("||com^", "@@||x.nero.com^");
    let mut p = Pair::new(tiers, 1000).await;
    p.revise(&[top], &b).await;
    // The first exception makes the block conditional: it covers its siblings no longer.
    let n = p.revise(&[top, first], &b).await;
    assert!(n >= SIBLINGS as u64, "{n}");
    // Further ones change what it carries and nothing below it.
    let more = [
        top,
        first,
        "@@||webstatic.nero.com^",
        "@@||api-v*.nero.com^|",
        "@@|sub.other.com^",
    ];
    for a in [&more[..], &more[..2]] {
        let n = p.revise(a, &b).await;
        assert!(n < 16, "{a:?}: {n} keys");
    }
    let n = p.revise(&[top], &b).await;
    assert!(n >= SIBLINGS as u64, "{n}");
    let patterns: BTreeSet<String> = p
        .revisions
        .iter()
        .map(|r| {
            let head = load(&p.c, &r.head).2;
            head.segment(picket_bundle::head::PATTERNS).unwrap().to_string()
        })
        .collect();
    assert_eq!(patterns.len(), 1, "one patterns segment for every version");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_exception_edit_reads_the_keys_it_concerns() {
    concerned(HOT).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_exception_edit_reads_the_keys_it_concerns_with_a_cold_part() {
    concerned(COLD).await;
}

/// A feed with too many exceptions applies none. Passing the number, and dropping back below it,
/// changes blocks the edit itself doesn't touch, so both builds compare every key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_feed_passing_the_most_exceptions_compares_every_key() {
    use picket_core::compiler::source::MAX_LOCAL_EXCEPTIONS;
    let lists = Lists::start().await;
    let c = lists.core().await;
    let mut text = String::from("||small.test^\n@@||ok.small.test^\n");
    for i in 2..=MAX_LOCAL_EXCEPTIONS {
        text.push_str(&format!("@@||n{i}.test^\n"));
    }
    for (extra, mode, want) in [
        ("", None, "none"),
        ("@@||one.more.test^\n", Some("full"), "block"),
        ("||another.test^\n", Some("full"), "none"),
    ] {
        lists.set(&c, "many", &format!("{text}{extra}")).await;
        if mode.is_none() {
            put_entity(
                &c,
                "bundles",
                "many",
                json!({"id": "many", "name": "many", "feeds": [{"feed": "many"}]}),
            )
            .await;
        }
        let head = build(&c, "many").await.unwrap();
        if let Some(mode) = mode {
            assert_eq!(stats(&c, "many", &head).await["mode"], mode, "{extra}");
        }
        let (b, pages, _) = load(&c, &head);
        assert_eq!(decide(&b, &pages, &Q::name("ok.small.test")), want, "{extra}");
    }
}

/// A `$badfilter` rule on an exception no block can carry decides whether it is reported. The blocks
/// it meets didn't change, so an incremental build checks it against every key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unsupported_exception_is_reported_as_its_badfilter_goes() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    let text = "||ads1.example^\n||pad.example^\n@@||ads*\n";
    let cancelled = format!("{text}@@||ads*$badfilter\n");
    lists.set(&c, "lb", &cancelled).await;
    put_entity(
        &c,
        "bundles",
        "ub",
        json!({"id": "ub", "name": "ub", "feeds": [{"feed": "lb"}]}),
    )
    .await;
    build(&c, "ub").await.unwrap();
    for (text, reported) in [
        (cancelled.as_str(), 0),
        (text, 1),
        (cancelled.as_str(), 0),
        (text, 1),
    ] {
        lists.set(&c, "lb", text).await;
        let head = build(&c, "ub").await.unwrap();
        assert_ne!(stats(&c, "ub", &head).await["mode"], "full");
        let (_, v) = get(&c, "/bundles/ub/cancellations").await;
        assert_eq!(v["items"].as_array().unwrap().len(), reported, "{text}: {v}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exception_edits_build_as_from_scratch_with_auto_keys() {
    edits(AUTO).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn random_exception_edits_build_as_from_scratch_with_auto_keys() {
    random_edits(AUTO, 0x3710).await;
}

/// Exceptions with more names above them than a build looks at one by one: every key is compared.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exceptions_with_too_many_names_above_compare_every_key() {
    let mut p = Pair::new(HOT, 1_000_000).await;
    let b = ["||x.nero.com^", "||other.com^"];
    p.revise(&["||nero.com^"], &b).await;
    // Each has a hundred names of its own above it. One more meets a block, above its name.
    let deep: Vec<String> = (0..2_100)
        .map(|i| format!("@@||{}n{i}.test^", "l.".repeat(98)))
        .collect();
    let a: Vec<&str> = ["||nero.com^", "@@||webstatic.nero.com^"]
        .into_iter()
        .chain(deep.iter().map(String::as_str))
        .collect();
    p.revise(&a, &b).await;
    p.revise(&["||nero.com^"], &b).await;
    p.check_versions();
}
