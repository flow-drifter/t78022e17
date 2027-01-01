//! Everything that says what a bundle does to a name reads the feeds' rules in its own way: the build
//! and the edge's matcher, picket-rules' reference matcher, Explain, replay (trials, self-checks and
//! previews use it) and the scope of a lookup provider. Here generated lists go through all of them,
//! and each must answer as the edge does. The other files check one kind of rule each; this one mixes
//! kinds, feeds, clients and query types, and edits the lists, so that a build works from the one
//! before.

use picket_api::logs::BundleVersion;
use picket_core::logs::replay::{BundleAt, CandKey, ClientCtx, ReplayCaches, Value as Logged, candidates};
use picket_rules::Outcome;
use serde_json::json;

use crate::common::bundles::*;
use crate::common::{Core, idle};

/// Rules in the forms lists use, with a name of [`NAMES`] for `{D}` and one for `{E}`.
const FORMS: &[&str] = &[
    "||{D}^",
    "||{D}^",
    "||{D}^",
    "|{D}^",
    "{D}^",
    "{D}",
    "0.0.0.0 {D}",
    "192.0.2.7 {D}",
    "*.{D}",
    "||*.{D}^",
    "||a*.{D}^",
    "||{D}^$important",
    "||{D}^$denyallow={E}",
    "||{D}^$dnstype=A",
    "||{D}^$dnstype=~A",
    "||{D}^$client=192.0.2.20",
    "||{D}^$client=~192.0.2.20",
    "||{D}^$ctag=kids",
    "||{D}^$dnsrewrite=NXDOMAIN",
    "||{D}^$dnsrewrite=198.51.100.9",
    "||{D}^$dnsrewrite={E}",
    "||{D}^$badfilter",
    "||{D}^$important,badfilter",
    "||{D}^$dnstype=A,badfilter",
    "@@||{D}^",
    "@@||{D}^",
    "@@|{D}^",
    "@@||*.{D}^",
    "@@||{D}^$important",
    "@@||{D}^$dnstype=AAAA",
    "@@||{D}^$client=192.0.2.20",
    "@@||{D}^$dnsrewrite",
    "@@||{D}^$badfilter",
];

/// Rules that are no name: patterns and addresses. As in [`NAMES`], `#` is the group's number, and
/// `%` the first address of its sixteen.
const OTHERS: &[&str] = &[
    "/^ad[sz]?\\.shop\\.g#\\./",
    "/track(er|ing)\\.g#/",
    "||ad*.g#.test^",
    "@@/^ads\\.shop\\.g#\\./",
    "@@||ad*.shop.g#.test^",
    "tracker*.g#.test",
    "||198.51.100.%^",
    "198.51.100.%/30",
    "@@||198.51.100.%^",
    "@@198.51.100.%/31",
    "||198.51.100.%^$dnsrewrite=NXDOMAIN",
    "2001:db8:#::/48",
    "@@||2001:db8:#::1^",
];

const NAMES: &[&str] = &[
    "g#.test",
    "shop.g#.test",
    "ads.shop.g#.test",
    "x.ads.shop.g#.test",
    "ad1.g#.test",
    "tracker.g#.test",
    "tracker-2.g#.test",
];

/// Names that no line has.
const ASKED: &[&str] = &["other.g#.test", "y.ad1.g#.test", "x.tracking.g#.test"];

const ADDRESSES: &[&str] = &["198.51.100.%", "198.51.100.1%", "2001:db8:#::1", "2001:db8:#::2"];

/// The lines of one group say nothing about the names and addresses of another, so a list holds as
/// many cases as it has groups.
const GROUPS: usize = 12;
/// Lines of one group in one list.
const LINES: usize = 5;

fn of_group(text: &str, group: usize) -> String {
    let first = 16 * group;
    text.replace("1%", &(first + 1).to_string())
        .replace('%', &first.to_string())
        .replace('#', &group.to_string())
}

/// A small generator (splitmix64): the lists are the same on every run.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        usize::try_from((z ^ (z >> 31)) % n as u64).unwrap()
    }

    /// A line for a list that has `lines`: a third are about one of those, cancelling or lifting it.
    fn line(&mut self, lines: &[String]) -> String {
        if !lines.is_empty() && self.below(3) == 0 {
            let of = &lines[self.below(lines.len())];
            let rule = of.starts_with('/') || of.starts_with("||");
            if rule && !of.contains("badfilter") {
                let sep = if of.contains('$') { ',' } else { '$' };
                return match self.below(2) {
                    0 => format!("{of}{sep}badfilter"),
                    _ => format!("@@{of}"),
                };
            }
        }
        if self.below(4) == 0 {
            return OTHERS[self.below(OTHERS.len())].to_owned();
        }
        let (d, e) = (NAMES[self.below(NAMES.len())], NAMES[self.below(NAMES.len())]);
        FORMS[self.below(FORMS.len())].replace("{D}", d).replace("{E}", e)
    }
}

/// Every group's names and addresses, each for the two query types and with and without a known client.
fn questions() -> Vec<Q> {
    let mut out = Vec::new();
    for group in 0..GROUPS {
        let names = NAMES.iter().chain(ASKED).map(|n| Q::name(&of_group(n, group)));
        let addresses = ADDRESSES.iter().map(|ip| Q::ip(&of_group(ip, group)));
        for q in names.chain(addresses) {
            out.extend([1, 28].map(|qtype| Q { qtype, ..q.clone() }));
            out.extend([1, 28].map(|qtype| Q {
                qtype,
                client_ip: Some("192.0.2.20".parse().unwrap()),
                tags: vec!["kids".to_owned()],
                ..q.clone()
            }));
        }
    }
    out
}

/// A list of all groups' lines.
fn list(groups: &[Vec<String>]) -> String {
    let lines = groups.iter().enumerate();
    lines
        .flat_map(|(g, lines)| lines.iter().map(move |l| of_group(l, g) + "\n"))
        .collect()
}

fn text(o: Outcome) -> String {
    match o {
        // An edge finds nothing where core can name the exception that lifted the block.
        Outcome::Exception => outcome(&Outcome::None),
        o => outcome(&o),
    }
}

/// Explain's answers at version `head`.
async fn explained(c: &Core, bundle: &str, head: &str, qs: &[Q]) -> Vec<String> {
    let mut out = Vec::new();
    for q in qs {
        let name = q.ip.map_or_else(|| q.name.clone().unwrap(), |ip| ip.to_string());
        let mut path = format!(
            "/bundles/{bundle}/explain?name={name}&head={head}&qtype={}",
            if q.qtype == 1 { "A" } else { "AAAA" }
        );
        if let Some(ip) = q.client_ip {
            path.push_str(&format!("&source_addr={ip}&tags={}", q.tags.join(",")));
        }
        let (st, e) = get(c, &path).await;
        assert_eq!(st, 200, "{path}: {e}");
        assert_eq!(e["rewrite_order_unknown"], false, "{path}: {e}");
        out.push(text(serde_json::from_value(e["outcome"].clone()).unwrap()));
    }
    out
}

/// Replay's answers at version `head`.
async fn replayed(c: &Core, bundle: &'static str, head: &str, qs: &[Q]) -> Vec<String> {
    let caches = ReplayCaches::new(c.state.entries.clone());
    let versions = BundleVersion::Plain(picket_api::ids::short_id(head).to_string());
    let qs = qs.to_vec();
    c.state
        .db
        .read(move |db| {
            let at = BundleAt::resolve(&caches, db, bundle, &versions)?;
            assert!(at.unavailable().is_none(), "{:?}", at.unavailable());
            qs.iter()
                .map(|q| {
                    let client = ClientCtx {
                        ip: q.client_ip,
                        names: Vec::new(),
                        tags: q.tags.clone(),
                        identity_known: true,
                    };
                    let value = match (&q.name, q.ip) {
                        (_, Some(ip)) => Logged::Ip(ip),
                        (Some(n), None) => {
                            Logged::Name(n.split('.').map(|l| l.as_bytes().to_vec()).collect())
                        }
                        _ => unreachable!(),
                    };
                    let key = CandKey {
                        versions: "one".into(),
                        value: value.clone(),
                        qtype: q.qtype,
                        profile: String::new(),
                        bundle: bundle.into(),
                        retained: false,
                    };
                    let cands = candidates(db, &caches, &at, key)?;
                    assert!(!cands.partial, "{q:?}");
                    Ok(text(client.eval(&cands, &value, q.qtype).outcome))
                })
                .collect::<anyhow::Result<_>>()
        })
        .await
        .unwrap()
}

/// Whether a lookup provider limited to `bundle` is asked for each of the names; `None`: undecided.
async fn in_scope(c: &Core, bundle: &'static str, names: Vec<String>) -> Vec<Option<bool>> {
    let entries = c.state.entries.clone();
    let model = c.state.config.model().await.unwrap();
    c.state
        .db
        .read(move |db| {
            let hit = |n: &String| {
                let ask = |undecided| {
                    picket_core::lookups::scope::in_bundle(db, &entries, &model, bundle, n, undecided)
                };
                let held = ask(true)?;
                Ok((held == ask(false)?).then_some(held))
            };
            names.iter().map(hit).collect::<anyhow::Result<_>>()
        })
        .await
        .unwrap()
}

/// A lookup provider's scope against the edge's answers for `qs`: what it says of a name holds for each of the
/// name's queries.
async fn scope_agrees(
    c: &Core,
    bundle: &'static str,
    text: &[Vec<Vec<String>>; 2],
    qs: &[Q],
    edge: &[String],
) {
    // Which of two rewrites counts depends on every rule before them. The scope check reads one name's
    // rules and doesn't take the order the build stored, so it may be undecided there. So it may where a rule
    // depends on the query, and nowhere else.
    let may_differ = |i: usize| {
        let of = i * GROUPS / qs.len();
        let lines = || text.iter().flat_map(|groups| &groups[of]);
        let conditions = ["dnstype", "client", "ctag"];
        lines().filter(|l| l.contains("dnsrewrite")).count() > 1
            || lines().any(|l| conditions.iter().any(|c| l.contains(c)))
    };
    // A name's queries follow each other.
    let mut names: Vec<(String, Vec<bool>, bool)> = Vec::new();
    for (i, (q, answer)) in qs.iter().zip(edge).enumerate() {
        let Some(name) = q.name.as_ref().filter(|_| q.ip.is_none()) else {
            continue;
        };
        if names.last().is_none_or(|(n, ..)| n != name) {
            names.push((name.clone(), Vec::new(), may_differ(i)));
        }
        names.last_mut().unwrap().1.push(answer == "in-scope");
    }
    let scope = in_scope(c, bundle, names.iter().map(|(n, ..)| n.clone()).collect()).await;
    let undecided = scope.iter().filter(|s| s.is_none()).count();
    assert!(undecided * 2 < scope.len(), "{undecided} of {}", scope.len());
    for ((n, edge, may_differ), scope) in names.iter().zip(scope) {
        assert_eq!(edge.len(), 4, "{n}");
        let right = scope.map_or(*may_differ, |s| edge.iter().all(|e| *e == s));
        assert!(right, "scope: {n}: {scope:?}, edge {edge:?}: {text:#?}");
    }
}

async fn agree(seed: u64) {
    let lists = Lists::start().await;
    let c = lists.core().await;
    let (mut rng, mut ignores) = (Rng(seed), Rng(seed + 100));
    let mut text = [(); 2].map(|()| vec![Vec::new(); GROUPS]);
    for lines in text.iter_mut().flatten() {
        for _ in 0..LINES {
            let line = rng.line(lines);
            lines.push(line);
        }
    }
    for (feed, groups) in ["one", "two"].iter().zip(&text) {
        lists.set(&c, feed, &list(groups)).await;
    }
    let bundles = [("rb", "block"), ("ra", "allow"), ("rs", "lookup_scope")];
    for (id, purpose) in bundles {
        let feeds = json!([{"feed": "one"}, {"feed": "two"}]);
        let def = json!({"id": id, "name": id, "purpose": purpose, "feeds": feeds});
        put_entity(&c, "bundles", id, def).await;
    }
    let qs = questions();
    for revision in 0..3 {
        if revision > 0 {
            for (feed, groups) in ["one", "two"].iter().zip(&mut text) {
                for lines in groups.iter_mut() {
                    let at = rng.below(lines.len());
                    lines[at] = rng.line(lines);
                }
                lists.set(&c, feed, &list(groups)).await;
            }
        }
        // Names and addresses whose rules the block bundle leaves out.
        let ignored = (0..GROUPS).map(|group| {
            let (name, ip) = (
                NAMES[ignores.below(NAMES.len())],
                ["||198.51.100.%^", "198.51.100.%/30"],
            );
            of_group(&format!("{name}\n{}\n", ip[ignores.below(2)]), group)
        });
        let ignored = ignored.collect::<String>();
        save(&c, "manual-ignore", &ignored).await;
        idle(&c).await;
        for (id, _) in bundles {
            let head = build(&c, id).await.unwrap();
            let (b, pages, _) = load(&c, &head);
            let reference = reference(&c, id).await;
            let edge: Vec<String> = qs.iter().map(|q| decide(&b, &pages, q)).collect();
            let replay = replayed(&c, id, &head, &qs).await;
            let what = |i: usize| {
                let of = i * GROUPS / qs.len();
                let lines = [&text[0][of], &text[1][of]];
                format!(
                    "seed {seed}, revision {revision}, {id}, {:?}: group {of}: {lines:#?}, ignored {ignored}",
                    qs[i]
                )
            };
            // One request each, so only some of them, others at each revision.
            let some: Vec<usize> = (3 * revision..qs.len()).step_by(11).collect();
            let ask: Vec<Q> = some.iter().map(|i| qs[*i].clone()).collect();
            for (i, explained) in some.iter().zip(explained(&c, id, &head, &ask).await) {
                assert_eq!(explained, edge[*i], "Explain: {}", what(*i));
            }
            for (i, q) in qs.iter().enumerate() {
                assert_eq!(decide_ref(&reference, q), edge[i], "reference: {}", what(i));
                assert_eq!(replay[i], edge[i], "replay: {}", what(i));
            }
            if id == "rs" {
                scope_agrees(&c, id, &text, &qs, &edge).await;
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_reader_decides_mixed_lists_as_the_edge_does() {
    agree(1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_reader_decides_other_mixed_lists_as_the_edge_does() {
    agree(2).await;
}
