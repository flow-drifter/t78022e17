//! Ignored rules (`docs/decisions/0460-ignored-rules.md`): a block bundle is built as if the lists of its
//! providers didn't have them, and everything that explains it says the same.

use std::collections::BTreeSet;

use crate::common;
use common::Core;
use common::bundles::*;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

use super::builds::{build_tiered, canonical_bundle_state};

/// What bundle `id`'s newest head and the reference matcher decide, which must agree.
async fn decides(c: &Core, id: &str, head: &str, q: &Q) -> String {
    let (bundle, pages, _) = load(c, head);
    let got = decide(&bundle, &pages, q);
    assert_eq!(got, decide_ref(&reference(c, id).await, q), "{id}: {q:?}");
    got
}

async fn mode(c: &Core, id: &str) -> String {
    let (_, st) = get(c, &format!("/bundles/{id}/status")).await;
    st["stats"]["mode"].as_str().unwrap_or_default().to_string()
}

async fn block_bundle(c: &Core, id: &str, feeds: Value, extra: Value) {
    let mut def = json!({"id": id, "name": id, "feeds": feeds});
    def.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    put_entity(c, "bundles", id, def).await;
}

/// The table of #3070, each way a list can write the name, and what an entry leaves alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_entry_takes_the_rules_for_exactly_its_name() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    manual_feed(&c, "own", json!({})).await;
    lists.set(&c, "ads", "||start.example^\n").await;
    lists
        .set_as(&c, "hosts", "0.0.0.0 start.example\n", json!({"format": "hosts"}))
        .await;
    lists
        .set_as(&c, "plain", "start.example\n", json!({"format": "plain"}))
        .await;
    let feeds = json!([{"feed": "ads"}, {"feed": "hosts"}, {"feed": "plain"}, {"feed": "own"}]);
    block_bundle(&c, "bb", feeds, json!({})).await;
    let (site, sub) = ("site.example", "sub.site.example");
    // The lists, the ignored entries, and whether the name and one below it are blocked.
    for (ads, hosts, plain, own, ignored, want) in [
        ("||site.example^", "", "", "", "", [true, true]),
        ("||site.example^", "", "", "", "site.example", [false, false]),
        ("||site.example^", "", "", "", "||site.example^", [false, false]),
        (
            "||site.example^\n||sub.site.example^",
            "",
            "",
            "",
            "site.example",
            [false, true],
        ),
        ("||sub.site.example^", "", "", "", "site.example", [false, true]),
        ("||site.example^", "", "", "", "sub.site.example", [true, true]),
        ("||example^", "", "", "", "site.example", [true, true]),
        // Every way to write it, in every list.
        (
            "||site.example^",
            "0.0.0.0 site.example",
            "site.example",
            "",
            "site.example",
            [false, false],
        ),
        (
            "||site.example^$important",
            "",
            "",
            "",
            "site.example",
            [false, false],
        ),
        ("|site.example^", "", "", "", "site.example", [false, false]),
        (
            "||site.example^$dnstype=A",
            "",
            "",
            "",
            "site.example",
            [false, false],
        ),
        ("*.site.example^", "", "", "", "site.example", [false, true]),
        ("*.site.example^", "", "", "", "*.site.example^", [false, false]),
        // Own rules, wildcards and regexes aren't taken.
        (
            "||site.example^",
            "",
            "",
            "||site.example^",
            "site.example",
            [true, true],
        ),
        ("||si*e.example^", "", "", "", "site.example", [true, true]),
        ("/^site\\.example$/", "", "", "", "site.example", [true, false]),
        // An entry with a condition takes nothing, nor does an exception.
        (
            "||site.example^",
            "",
            "",
            "",
            "||site.example^$dnstype=A",
            [true, true],
        ),
        ("||site.example^", "", "", "", "@@||site.example^", [true, true]),
    ] {
        let what = format!("{ads:?} {hosts:?} {plain:?} {own:?}, ignored {ignored:?}");
        let rest = "||other.example^\n";
        lists.set(&c, "ads", &format!("{rest}{ads}\n")).await;
        lists
            .set(&c, "hosts", &format!("0.0.0.0 h.other.example\n{hosts}\n"))
            .await;
        lists
            .set(&c, "plain", &format!("p.other.example\n{plain}\n"))
            .await;
        save(&c, "own", &format!("{own}\n")).await;
        save(&c, "manual-ignore", &format!("{ignored}\n")).await;
        let head = build(&c, "bb").await.unwrap();
        for (name, want) in [(site, want[0]), (sub, want[1]), ("other.example", true)] {
            let want = if want { "block" } else { "none" };
            assert_eq!(
                decides(&c, "bb", &head, &Q::name(name)).await,
                want,
                "{name}: {what}"
            );
        }
    }
}

/// An address and a range, however they are written, and no other range that holds them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_entry_takes_exactly_its_address_or_range() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    let text = "||192.0.2.1^\n192.0.2.9\n198.51.100.0/24\n203.0.113.0/25\n2001:db8:1::/48\n2001:db8::7\n";
    // IPv6 addresses as patterns, in each spelling.
    let patterns = "||2001:db8::9^\n||2001:DB8::A^\n||2001:dB8::b^\n";
    lists.set(&c, "ips", &format!("{text}{patterns}")).await;
    lists
        .set_as(
            &c,
            "hosts",
            "0.0.0.0 198.51.100.200\n0.0.0.0 1.1.1.1\n",
            json!({"format": "hosts"}),
        )
        .await;
    block_bundle(&c, "bb", json!([{"feed": "ips"}, {"feed": "hosts"}]), json!({})).await;
    build(&c, "bb").await.unwrap();
    let all = [
        "192.0.2.1",
        "192.0.2.9",
        "198.51.100.5",
        "203.0.113.5",
        "2001:db8:1::1",
        "2001:db8::7",
        "1.1.1.1",
        "2001:db8::9",
        "2001:db8::a",
        "2001:db8::b",
    ];
    for (ignored, open) in [
        ("1.1.1.1", vec!["1.1.1.1"]),
        ("", vec![]),
        ("0.0.0.0 1.1.1.1", vec!["1.1.1.1"]),
        ("||2001:db8::9^", vec!["2001:db8::9"]),
        ("", vec![]),
        ("2001:db8::9\n2001:db8::a", vec!["2001:db8::9", "2001:db8::a"]),
        ("2001:db8::b", vec!["2001:db8::b"]),
        ("192.0.2.1", vec!["192.0.2.1"]),
        ("||192.0.2.9^", vec!["192.0.2.9"]),
        (
            "198.51.100.0/24\n2001:db8:1::/48",
            vec!["198.51.100.5", "2001:db8:1::1"],
        ),
        ("198.51.100.5\n203.0.113.0/24\n2001:db8::/32", vec![]),
        ("2001:db8:0::7", vec!["2001:db8::7"]),
        ("", vec![]),
    ] {
        save(&c, "manual-ignore", &format!("{ignored}\n")).await;
        let head = build(&c, "bb").await.unwrap();
        assert_eq!(mode(&c, "bb").await, "incremental");
        for ip in all {
            let want = if open.contains(&ip) { "none" } else { "block" };
            assert_eq!(
                decides(&c, "bb", &head, &Q::ip(ip)).await,
                want,
                "{ip}, ignored {ignored:?}"
            );
        }
        // The name that looks like the address.
        let want = if open.contains(&"192.0.2.1") {
            "none"
        } else {
            "block"
        };
        assert_eq!(
            decides(&c, "bb", &head, &Q::name("192.0.2.1")).await,
            want,
            "{ignored:?}"
        );
    }
}

struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % n as u64).unwrap()
    }

    fn some<'a>(&mut self, of: &[&'a str], one_in: usize) -> Vec<&'a str> {
        let mut out = of.to_vec();
        out.retain(|_| self.below(one_in) == 0);
        out
    }
}

/// Random edits of two lists, of own rules and of the entries: a build that goes on from the last one holds what
/// one from scratch does, and both what the same lists give without the lines that are ignored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn builds_are_as_if_the_lists_lacked_the_rules() {
    as_if_the_lists_lacked_the_rules(["hot", "hot"]).await;
}

/// The same with names that are in the cold part.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn builds_with_a_cold_part_are_as_if_the_lists_lacked_the_rules() {
    as_if_the_lists_lacked_the_rules(["hot", "cold"]).await;
}

async fn as_if_the_lists_lacked_the_rules(tiers: [&str; 2]) {
    const NAMES: &[&str] = &[
        "a.example",
        "b.a.example",
        "c.b.a.example",
        "d.a.example",
        "e.example",
        "f.e.example",
        "example",
        "x.y.test",
        "y.test",
        "192.0.2.1",
        "192.0.2.0/28",
        "198.51.100.7",
        "2001:db8::9",
    ];
    {
        let lists = Lists::start().await;
        let c = lists.core().await;
        manual_feed(&c, "own", json!({})).await;
        for f in ["la", "lb", "wa", "wb"] {
            lists.set(&c, f, "||start.test^\n").await;
        }
        let members = |a: &str, b: &str| json!([{"feed": a, "tier": tiers[0]}, {"feed": b, "tier": tiers[1]}, {"feed": "own"}]);
        for id in ["inc", "fresh"] {
            block_bundle(&c, id, members("la", "lb"), json!({})).await;
        }
        // The lists without the ignored lines, and nothing ignored.
        block_bundle(
            &c,
            "want",
            members("wa", "wb"),
            json!({"ignore": {"bundle": null}}),
        )
        .await;
        let mut random = Random(0x5eed + tiers[1].len() as u64);
        let mut modes = BTreeSet::new();
        for round in 0..8 {
            let _quiet = c.state.feeds.dirty().suppress_dispatch();
            let ignored = random.some(NAMES, 3);
            save(&c, "manual-ignore", &(ignored.join("\n") + "\n")).await;
            let own = random.some(NAMES, 6);
            save(&c, "own", &(own.join("\n") + "\n")).await;
            for (list, without) in [("la", "wa"), ("lb", "wb")] {
                let mut lines = vec![("keep.test".to_string(), "||keep.test^".to_string())];
                for name in random.some(NAMES, 2) {
                    let line = match (name.parse::<std::net::IpAddr>(), random.below(3)) {
                        _ if name.contains('/') => name.to_string(),
                        (Ok(_), 0) => name.to_string(),
                        (Ok(ip), 1) if ip.is_ipv4() => format!("0.0.0.0 {name}"),
                        (Ok(_), _) => format!("||{name}^"),
                        (_, 0) => name.to_string(),
                        (_, 1) => format!("||{name}^$important"),
                        _ => format!("||{name}^"),
                    };
                    lines.push((name.to_string(), line));
                }
                let text = |keep: &dyn Fn(&str) -> bool| {
                    let kept = lines.iter().filter(|(name, _)| keep(name));
                    kept.map(|(_, line)| format!("{line}\n")).collect::<String>()
                };
                lists.set(&c, list, &text(&|_| true)).await;
                lists
                    .set(&c, without, &text(&|name| !ignored.contains(&name)))
                    .await;
            }
            common::idle(&c).await;
            for id in ["inc", "fresh", "want"] {
                c.state.feeds.dirty().take(id);
                if round == 0 {
                    build_tiered(&c, id).await;
                }
            }
            let what = format!("{tiers:?}, round {round}: ignored {ignored:?}, own {own:?}");
            let inc = build(&c, "inc").await.unwrap();
            modes.insert(mode(&c, "inc").await);
            retire(&c, "fresh").await;
            let fresh = build(&c, "fresh").await.unwrap();
            let want = build(&c, "want").await.unwrap();
            assert_eq!(
                canonical_bundle_state(&c, "inc", &inc),
                canonical_bundle_state(&c, "fresh", &fresh),
                "{what}"
            );
            let (bundle, pages, _) = load(&c, &want);
            for name in NAMES.iter().filter(|n| !n.contains('/')) {
                let q = match name.parse::<std::net::IpAddr>() {
                    Ok(_) => Q::ip(name),
                    Err(_) => Q::name(name),
                };
                let below = (!name.contains(':')).then(|| Q::name(&format!("z.{name}")));
                for q in std::iter::once(q).chain(below) {
                    let want = decide(&bundle, &pages, &q);
                    assert_eq!(decides(&c, "inc", &inc, &q).await, want, "{q:?}: {what}");
                }
            }
        }
        assert_eq!(modes, BTreeSet::from(["incremental".to_string()]), "{tiers:?}");
    }
}

/// A block bundle follows Picket's default, names another ignore bundle, or none; each change is an incremental
/// build, and what it is built from is what its feeds had then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_setting_chooses_the_entries() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    lists
        .set(&c, "ads", "||one.example^\n||two.example^\n||a.two.example^\n")
        .await;
    manual_feed(&c, "mine", json!({})).await;
    save(&c, "mine", "two.example\n").await;
    save(&c, "manual-ignore", "one.example\n").await;
    let other = json!({"id": "other", "name": "other", "purpose": "ignore", "feeds": [{"feed": "mine"}]});
    put_entity(&c, "bundles", "other", other).await;
    let feeds = || json!([{"feed": "ads"}]);
    block_bundle(&c, "bb", feeds(), json!({})).await;
    let mut heads = Vec::new();
    for (i, (ignore, want)) in [
        (None, ["none", "block", "block"]),
        (Some(json!({"bundle": "other"})), ["block", "none", "block"]),
        (Some(json!({"bundle": null})), ["block", "block", "block"]),
        (
            Some(json!({"bundle": "ignore-common"})),
            ["none", "block", "block"],
        ),
        (None, ["none", "block", "block"]),
    ]
    .into_iter()
    .enumerate()
    {
        let extra = ignore.clone().map_or(json!({}), |i| json!({"ignore": i}));
        block_bundle(&c, "bb", feeds(), extra).await;
        let (_, def) = get(&c, "/bundles/bb").await;
        assert_eq!(def.get("ignore").cloned(), ignore, "{def}");
        let head = build(&c, "bb").await.unwrap();
        if i > 0 {
            assert_eq!(mode(&c, "bb").await, "incremental", "{ignore:?}");
        }
        for (name, want) in ["one.example", "two.example", "a.two.example"]
            .into_iter()
            .zip(want)
        {
            assert_eq!(
                decides(&c, "bb", &head, &Q::name(name)).await,
                want,
                "{name}: {ignore:?}"
            );
        }
        heads.push((head, want));
    }
    // An earlier version is explained with the entries it had.
    for (head, want) in &heads {
        for (name, want) in ["one.example", "two.example"].into_iter().zip(want) {
            let (st, v) = get(&c, &format!("/bundles/bb/explain?name={name}&head={head}")).await;
            assert_eq!(st, StatusCode::OK, "{v}");
            assert_eq!(v["outcome"], *want, "{name} at {head}: {v}");
        }
    }
}

async fn refused(c: &Core, id: &str, def: Value) -> Vec<String> {
    let r = ui(c, Method::PUT, &format!("/bundles/{id}"))
        .json(&def)
        .send()
        .await
        .unwrap();
    let (st, v): (_, Value) = (r.status(), r.json().await.unwrap());
    assert!(st.is_client_error(), "{v}");
    let issues = v["error"]["issues"].as_array().unwrap_or_else(|| panic!("{v}"));
    issues
        .iter()
        .map(|i| i["code"].as_str().unwrap().to_string())
        .collect()
}

/// While nothing is ignored a bundle is the same, byte for byte, as one without an ignore bundle.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_empty_ignore_bundle_changes_nothing() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    lists
        .set(
            &c,
            "ads",
            "||one.example^\n||two.example^$dnstype=A\n/ads[0-9]/\n192.0.2.0/24\n",
        )
        .await;
    block_bundle(
        &c,
        "bb",
        json!([{"feed": "ads"}]),
        json!({"ignore": {"bundle": null}}),
    )
    .await;
    let without = build(&c, "bb").await.unwrap();
    block_bundle(&c, "bb", json!([{"feed": "ads"}]), json!({})).await;
    for text in [
        "! only a comment\n",
        "@@||one.example^\n",
        "||one.example^$dnstype=A\n",
    ] {
        save(&c, "manual-ignore", text).await;
        assert_eq!(build(&c, "bb").await.unwrap(), without, "{text:?}");
    }
    save(&c, "manual-ignore", "one.example\n").await;
    let head = build(&c, "bb").await.unwrap();
    assert_ne!(head, without);
    let (.., head) = load(&c, &head);
    assert!(head.feed_runs.contains_key("manual-ignore"));
}

/// The records of an ignore bundle's feed say which of them ignore anything. Those of other feeds don't say.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_says_whether_it_ignores() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    lists.set(&c, "ads", "||one.example^\n").await;
    let entries = [
        ("one.example", true),
        ("192.0.2.0/24", true),
        ("||two.example^$dnstype=A", false),
        ("@@||three.example^", false),
        ("/ads[0-9]/", false),
    ];
    save(
        &c,
        "manual-ignore",
        &entries.map(|(line, _)| format!("{line}\n")).concat(),
    )
    .await;
    let said = async |path: &str| {
        let (_, page) = get(&c, path).await;
        let items = page["items"].as_array().unwrap().iter();
        let said = items.map(|e| (e["raw"].as_str().unwrap().to_owned(), e["ignores"].clone()));
        said.collect::<std::collections::BTreeMap<_, _>>()
    };
    let want = entries.map(|(line, ignores)| (line.to_owned(), json!(ignores)));
    assert_eq!(said("/feeds/manual-ignore/entries").await, want.clone().into());
    let dns = said("/feeds/manual-ignore/entries?rule_type=dns").await;
    assert!(!dns.is_empty() && dns.iter().all(|e| want.contains(&(e.0.clone(), e.1.clone()))));
    assert_eq!(
        said("/feeds/ads/entries").await,
        [("||one.example^".to_owned(), Value::Null)].into()
    );

    manual_feed(&c, "sigs", json!({"format": "suricata"})).await;
    let feeds = json!([{"feed": "manual-ignore"}, {"feed": "sigs"}]);
    let def = json!({"id": "ignore-common", "name": "Ignores", "purpose": "ignore", "feeds": feeds});
    put_entity(&c, "bundles", "ignore-common", def).await;
    let signature = r#"alert dns any any -> any any (msg:"m"; sid:1000001; rev:1;)"#;
    save(&c, "sigs", &format!("{signature}\n")).await;
    let want = [(signature.to_owned(), json!(false))].into();
    assert_eq!(said("/feeds/sigs/entries?rule_type=suricata").await, want);
}

/// What an ignore bundle can hold, and who can use one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_save_refuses() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    lists.set(&c, "ads", "||one.example^\n").await;
    block_bundle(&c, "bb", json!([{"feed": "ads"}]), json!({})).await;
    let ignores = |feed: &str| json!({"id": "ignore-common", "name": "x", "purpose": "ignore", "feeds": [{"feed": feed}]});
    // A list from a provider could let names through.
    assert_eq!(
        refused(&c, "ignore-common", ignores("ads")).await,
        ["ignore_not_manual"]
    );
    // What blocks or allows somewhere isn't an entry too.
    manual_feed(&c, "own", json!({})).await;
    block_bundle(&c, "mine", json!([{"feed": "own"}]), json!({})).await;
    assert_eq!(
        refused(&c, "ignore-common", ignores("own")).await,
        ["ignore_shared"]
    );
    let mut typed = ignores("manual-ignore");
    typed["feeds"][0]["rule_types"] = json!(["ip"]);
    assert_eq!(refused(&c, "ignore-common", typed).await, ["ignore_rule_types"]);
    let with =
        |ignore: Value| json!({"id": "bb", "name": "bb", "feeds": [{"feed": "ads"}], "ignore": ignore});
    assert_eq!(
        refused(&c, "bb", with(json!({"bundle": "nowhere"}))).await,
        ["unknown_bundle"]
    );
    assert_eq!(
        refused(&c, "bb", with(json!({"bundle": "warn-common"}))).await,
        ["wrong_action"]
    );
    let mut reference = with(json!({"bundle": null}));
    (reference["id"], reference["purpose"]) = (json!("warn-common"), json!("reference"));
    assert_eq!(refused(&c, "warn-common", reference).await, ["ignore_not_block"]);
    for (field, code) in [
        ("allow", "wrong_action"),
        ("block", "wrong_action"),
        ("trial_bundles", "trial_not_block"),
    ] {
        let (_, mut p) = get(&c, "/profiles/default").await;
        p[field] = json!(["ignore-common"]);
        let r = ui(&c, Method::PUT, "/profiles/default")
            .json(&p)
            .send()
            .await
            .unwrap();
        let v: Value = r.json().await.unwrap();
        assert!(v.to_string().contains(code), "{field}: {v}");
    }
    // One in use stays; the page that lists its uses names the bundle.
    let other = json!({"id": "other", "name": "other", "purpose": "ignore", "feeds": []});
    put_entity(&c, "bundles", "other", other).await;
    put_entity(&c, "bundles", "bb", with(json!({"bundle": "other"}))).await;
    let r = ui(&c, Method::DELETE, "/bundles/other").send().await.unwrap();
    assert!(r.status().is_client_error());
    let v: Value = r.json().await.unwrap();
    assert!(v.to_string().contains("bb"), "{v}");
}

/// A broad block that is ignored isn't in force: its alert goes, and comes back with the rule.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn alerts_follow_what_is_ignored() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    lists.set(&c, "ads", "||com^\n||co.uk^\n").await;
    block_bundle(&c, "bb", json!([{"feed": "ads"}]), json!({})).await;
    for (ignored, open) in [("", true), ("com\nco.uk", false), ("", true)] {
        save(&c, "manual-ignore", &format!("{ignored}\n")).await;
        build(&c, "bb").await.unwrap();
        for kind in ["broad_block", "bundle_guardrail"] {
            let alerts = open_alerts(&c, kind, "bb").await;
            assert_eq!(
                !alerts.is_empty(),
                open,
                "{kind}, ignored {ignored:?}: {alerts:?}"
            );
        }
    }
}

/// Saving a bundle without its ignores asks about the broad blocks that come back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn broad_blocks_that_come_back_are_reviewed() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    lists.set(&c, "ads", "||com^\n||site.example^\n").await;
    block_bundle(&c, "bb", json!([{"feed": "ads"}]), json!({})).await;
    for (ignored, status) in [
        ("site.example\n", StatusCode::OK),
        ("com\n", StatusCode::CONFLICT),
    ] {
        save(&c, "manual-ignore", ignored).await;
        block_bundle(&c, "bb", json!([{"feed": "ads"}]), json!({})).await;
        let none = json!({"id": "bb", "name": "bb", "feeds": [{"feed": "ads"}], "ignore": {"bundle": null}});
        let r = ui(&c, Method::PUT, "/bundles/bb?review_broad=true")
            .json(&none)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), status, "{ignored}");
        if status == StatusCode::CONFLICT {
            let v: Value = r.json().await.unwrap();
            assert!(v.to_string().contains("||com^"), "{v}");
        }
    }
}

/// So does saving an ignore list without an entry, of each bundle that no longer ignores the block for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn broad_blocks_that_an_entry_kept_out_are_reviewed() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    let ads = [
        "||com^",
        "||site.example^",
        "||org^",
        "||org^$badfilter",
        "||net^",
        "@@||net^",
        "||co.uk^$important",
        "11.0.0.0/8",
    ];
    lists.set(&c, "ads", &format!("{}\n", ads.join("\n"))).await;
    lists
        .set_as(&c, "hosts", "0.0.0.0 com\n", json!({"format": "hosts"}))
        .await;
    manual_feed(&c, "own", json!({})).await;
    save(&c, "own", "||com^\n").await;
    manual_feed(&c, "more", json!({})).await;
    save(&c, "more", "co.uk\n").await;
    let ignores = |id: &str, feeds: &[&str]| {
        let feeds: Vec<Value> = feeds.iter().map(|f| json!({"feed": f})).collect();
        json!({"id": id, "name": id, "purpose": "ignore", "feeds": feeds})
    };
    put_entity(&c, "bundles", "both", ignores("both", &["manual-ignore", "more"])).await;
    let feeds = json!([{"feed": "ads"}, {"feed": "hosts"}, {"feed": "own"}]);
    block_bundle(&c, "b1", feeds.clone(), json!({"ignore": {"bundle": "both"}})).await;
    block_bundle(&c, "b2", feeds.clone(), json!({"ignore": {"bundle": "both"}})).await;
    block_bundle(&c, "none", feeds.clone(), json!({"ignore": {"bundle": null}})).await;
    let put = async |text: &str| {
        let before = runs(&c, "manual-ignore").await;
        let (_, file) = get(&c, "/feeds/manual-ignore/file").await;
        let base = file["version"].as_str().map(|v| format!("&base_version={v}"));
        let path = format!(
            "/feeds/manual-ignore/file?review_broad=true{}",
            base.unwrap_or_default()
        );
        let r = ui(&c, Method::PUT, &path)
            .header("content-type", "text/plain")
            .body(text.to_string())
            .send()
            .await
            .unwrap();
        let status = r.status();
        let v: Value = r.json().await.unwrap();
        if v["changed"] == true {
            save_ran(&c, "manual-ignore", before).await;
        }
        let mut rules: Vec<String> = v["error"]["details"]["rules"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|r| {
                format!(
                    "{} {} {}",
                    r["feed"].as_str().unwrap(),
                    r["rule"].as_str().unwrap(),
                    r["line"]
                )
            })
            .collect();
        rules.sort();
        assert_eq!(
            v["error"]["details"]["total"].as_u64().unwrap_or(0),
            rules.len() as u64
        );
        (status, rules)
    };
    let all = "com\nsite.example\norg\nnet\nco.uk\n11.0.0.0/8\n";
    // Each text that replaces `all`, and what comes back: not what a `$badfilter` or an exception of the list
    // cancels, nor what another feed of the ignore bundle has too.
    for (text, back) in [
        (all, &[][..]),
        ("||com^\nco.uk\n11.0.0.0/8\n", &[]),
        ("co.uk\n11.0.0.0/8\n", &["ads ||com^ 1"]),
        ("com\n", &["ads 11.0.0.0/8 8"]),
        // With a condition it ignores nothing.
        ("||com^$dnstype=A\n11.0.0.0/8\n", &["ads ||com^ 1"]),
        ("", &["ads 11.0.0.0/8 8", "ads ||com^ 1"]),
    ] {
        save(&c, "manual-ignore", all).await;
        let status = if back.is_empty() {
            StatusCode::OK
        } else {
            StatusCode::CONFLICT
        };
        let (got, rules) = put(text).await;
        assert_eq!(
            (got, rules),
            (status, back.iter().map(|r| r.to_string()).collect()),
            "{text:?}"
        );
    }
    // A bundle that lacks the other feed gets its block back too, which both lists then name once.
    save(&c, "manual-ignore", all).await;
    block_bundle(&c, "b3", feeds, json!({})).await;
    let (_, rules) = put("com\n").await;
    assert_eq!(rules, ["ads 11.0.0.0/8 8", "ads ||co.uk^$important 7"]);
    // Nor does an ignore bundle lose a list unasked.
    let mut fewer = ignores("both", &["more"]);
    fewer["revision"] = get(&c, "/bundles/both").await.1["revision"].clone();
    let path = "/bundles/both?review_broad=true";
    let r = ui(&c, Method::PUT, path).json(&fewer).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["error"]["details"]["total"], 2, "{v}");
    for back in ["||com^", "11.0.0.0/8"] {
        assert!(v.to_string().contains(back), "{v}");
    }
    // What a list that gathers its entries no longer has in its file stays ignored.
    let (_, mut def) = get(&c, "/feeds/manual-ignore").await;
    let gather = json!({"mode": "aggregate"});
    def["modes"] = json!({"dns": gather, "ip": gather});
    put_entity(&c, "feeds", "manual-ignore", def).await;
    save(&c, "manual-ignore", all).await;
    assert_eq!(put("com\n").await, (StatusCode::OK, Vec::new()));
}

/// The browser lists lack the rule too, and have what DNS no longer covers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_browser_lists_lack_an_ignored_rule() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    let replace = json!({"mode": "replace"});
    let modes = json!({"modes": {"dns": replace, "ip": replace, "browser": replace}});
    let rules = [
        "||site.example^$third-party",
        "||site.example^$document",
        "||site.example/$third-party",
        "||site.example/*$popup",
        "||site.example/ads.js",
        "||sub.site.example^$script",
        "@@||site.example^$image",
        "site.example##.ad",
        "||other.example^$third-party",
    ];
    lists
        .set_as(
            &c,
            "ads",
            &format!("||site.example^\n{}\n", rules.join("\n")),
            modes,
        )
        .await;
    block_bundle(&c, "bb", json!([{"feed": "ads"}]), json!({})).await;
    let (_, mut p) = get(&c, "/profiles/default").await;
    (p["allow"], p["block"]) = (json!([]), json!(["bb"]));
    put_entity(&c, "profiles", "default", p).await;
    let served = async |path: &str| {
        let r = common::client()
            .get(format!("{}{path}", c.downloads("http")))
            .send()
            .await
            .unwrap();
        r.text().await.unwrap()
    };
    for ignored in [false, true, false] {
        save(&c, "manual-ignore", if ignored { "site.example\n" } else { "\n" }).await;
        build(&c, "bb").await.unwrap();
        picket_core::lists::build_bundle_list(&c.state, "bb")
            .await
            .unwrap();
        picket_core::lists::build_profile_lists(&c.state, "default")
            .await
            .unwrap();
        let taken = &rules[..4];
        for path in [
            "/lists/bb.txt",
            "/lists/profiles/default-all.txt",
            "/lists/profiles/default.txt",
        ] {
            let list = served(path).await;
            let has = |rule: &str| list.lines().any(|l| l == rule);
            let pruned = path.ends_with("default.txt");
            for rule in taken {
                // The list of what DNS doesn't block keeps this form.
                let pruned = pruned && !rule.contains("/*");
                assert_eq!(
                    has(rule),
                    !ignored && !pruned,
                    "{rule} in {path}, {ignored}: {list}"
                );
            }
            // DNS blocks the site while its rule counts, and the list leaves this one out.
            assert_eq!(has(rules[4]), ignored || !pruned, "{path}, {ignored}: {list}");
            assert!(has(rules[8]), "{path}: {list}");
        }
    }
}

/// What a bundle's last build left: its attempt and the head.
async fn last_build(c: &Core, id: &str) -> (i64, String) {
    let id = id.to_owned();
    let read = move |db: &rusqlite::Connection| {
        let sql = "SELECT iif(status = 'ok', attempt, 0), head_id FROM bundle_builds WHERE bundle_id = ?1";
        Ok::<_, anyhow::Error>(db.query_row(sql, [id], |r| Ok((r.get(0)?, r.get(1)?)))?)
    };
    c.state.db.read(read).await.unwrap()
}

/// An entry that the last release's build read takes what it takes by now from the first start on, in the browser
/// lists too, and no later start builds again. Nor does one where nothing is ignored. Where the entries can't be read
/// until their store is rebuilt, core starts, and the bundle follows then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_update_looks_up_the_entries_that_are_there_once() {
    let some = "192.0.2.50\nroot.example\n";
    for (ignored, damaged) in [(some, false), (some, true), ("", false)] {
        let lists = Lists::start().await;
        let c = lists.core().await;
        let modes = json!({"modes": {"browser": {"mode": "replace"}}});
        let rules = "||other.example^\n||root.example/$third-party\n||kept.example^$third-party\n";
        lists.set_as(&c, "ads", rules, modes).await;
        lists
            .set_as(&c, "rows", "0.0.0.0 192.0.2.50\n", json!({"format": "hosts"}))
            .await;
        block_bundle(&c, "bb", json!([{"feed": "ads"}, {"feed": "rows"}]), json!({})).await;
        build(&c, "bb").await.unwrap();
        picket_core::lists::build_bundle_list(&c.state, "bb")
            .await
            .unwrap();
        // The entries are there, and the last build passed over what they take.
        let quiet = c.state.feeds.dirty().suppress_dispatch();
        save(&c, "manual-ignore", ignored).await;
        let (attempt, _) = last_build(&c, "bb").await;
        let dir = tempfile::tempdir().unwrap();
        common::snapshot_dir(c.dir.path(), dir.path());
        let init = c.init.clone();
        drop(quiet);
        drop(c);
        let db = rusqlite::Connection::open(dir.path().join("core.db")).unwrap();
        db.execute_batch(
            "UPDATE bundle_builds SET state_json = json_remove(state_json, '$.ignored_as'),
                feed_runs_json = json_set(feed_runs_json, '$.manual-ignore',
                    (SELECT max(id) FROM feed_runs WHERE feed_id = 'manual-ignore'))",
        )
        .unwrap();
        if damaged {
            let sql = "UPDATE feed_store SET damaged = 'test' WHERE feed_id = 'manual-ignore'";
            assert_eq!(db.execute(sql, []).unwrap(), 1);
        }
        drop(db);
        let c = common::start_core_in(dir, init, lists.options()).await;
        let taken = !ignored.is_empty();
        if damaged {
            common::feeds::wait_until("the bundle to be built", || async {
                last_build(&c, "bb").await.0 > attempt
            })
            .await;
        }
        let (built, head) = last_build(&c, "bb").await;
        if !damaged {
            assert_eq!(built, attempt + i64::from(taken), "{ignored:?}");
        }
        let want = if taken { "none" } else { "block" };
        assert_eq!(decides(&c, "bb", &head, &Q::ip("192.0.2.50")).await, want);
        assert_eq!(decides(&c, "bb", &head, &Q::name("other.example")).await, "block");
        if taken && !damaged {
            assert_eq!(mode(&c, "bb").await, "incremental");
        }
        let list = format!("{}/lists/bb.txt", c.downloads("http"));
        let has = async || {
            let text = common::client()
                .get(&list)
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            // Until it is there.
            let whole = text.contains("||kept.example^$third-party");
            (whole, text.contains("||root.example/$third-party"))
        };
        common::feeds::wait_until("the browser list", || async { has().await == (true, !taken) }).await;

        let dir = tempfile::tempdir().unwrap();
        common::snapshot_dir(c.dir.path(), dir.path());
        let init = c.init.clone();
        drop(c);
        let c = common::start_core_in(dir, init, lists.options()).await;
        if !damaged {
            assert_eq!(last_build(&c, "bb").await.0, built, "{ignored:?}");
        }
    }
}

/// More entries than a build takes, over all the bundle's feeds: the last version stays, and the alert says what
/// to do.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn too_many_entries_keep_the_last_version() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    lists.set(&c, "ads", "||site.example^\n").await;
    manual_feed(&c, "more", json!({})).await;
    let feeds = json!([{"feed": "manual-ignore"}, {"feed": "more"}]);
    let ignores = json!({"id": "ignore-common", "name": "Ignores", "purpose": "ignore", "feeds": feeds});
    put_entity(&c, "bundles", "ignore-common", ignores).await;
    block_bundle(&c, "bb", json!([{"feed": "ads"}]), json!({})).await;
    let first = build(&c, "bb").await.unwrap();
    let half = picket_core::compiler::ignore::MAX_IGNORED / 2 + 1;
    let names = |p: &str| (0..half).map(|i| format!("{p}{i}.example\n")).collect::<String>();
    save(&c, "manual-ignore", &format!("site.example\n{}", names("a"))).await;
    save(&c, "more", &names("b")).await;
    wait("the refused build", || async {
        let (_, st) = get(&c, "/bundles/bb/status").await;
        st["status"] == "failed"
    })
    .await;
    let (_, st) = get(&c, "/bundles/bb/status").await;
    assert_eq!(
        (&st["status"], &st["head"]),
        (&json!("failed"), &json!(first)),
        "{st}"
    );
    let alerts = open_alerts(&c, "bundle_build_failed", "bb").await;
    assert!(
        serde_json::to_string(&alerts).unwrap().contains("take some out"),
        "{alerts:?}"
    );
    // No review stands in the way of what the alert asks for.
    let other = json!({"id": "bb", "name": "bb", "feeds": [{"feed": "ads"}], "ignore": {"bundle": null}});
    let r = ui(&c, Method::PUT, "/bundles/bb?review_broad=true")
        .json(&other)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
    block_bundle(&c, "bb", json!([{"feed": "ads"}]), json!({})).await;
    let shrink = async || {
        let before = runs(&c, "more").await;
        let (_, file) = get(&c, "/feeds/more/file").await;
        let base = file["version"].as_str().unwrap();
        let path = format!("/feeds/more/file?review_broad=true&base_version={base}");
        let put = ui(&c, Method::PUT, &path).header("content-type", "text/plain");
        let status = put.body("\n").send().await.unwrap().status();
        if status == StatusCode::OK {
            save_ran(&c, "more", before).await;
        }
        status
    };
    assert_eq!(shrink().await, StatusCode::OK);
    let head = build(&c, "bb").await.unwrap();
    assert_eq!(decides(&c, "bb", &head, &Q::name("site.example")).await, "none");
    // Nor where one list alone has too many.
    save(&c, "more", &format!("com\n{}{}", names("a"), names("b"))).await;
    // An earlier release's build read fewer entries in them: once none is ignored, the next build still works.
    common::idle(&c).await;
    let read_then = |db: &mut rusqlite::Connection| {
        let run = "(SELECT max(id) FROM feed_runs WHERE feed_id = ";
        let sql = format!(
            "UPDATE bundle_builds SET state_json = json_remove(state_json, '$.ignored_as'), feed_runs_json =
                json_set(feed_runs_json, '$.more', {run}'more'), '$.manual-ignore', {run}'manual-ignore'))
             WHERE bundle_id = 'bb'"
        );
        Ok::<_, anyhow::Error>(db.execute(&sql, [])?)
    };
    assert_eq!(c.state.db.write(read_then).await.unwrap(), 1);
    block_bundle(
        &c,
        "bb",
        json!([{"feed": "ads"}]),
        json!({"ignore": {"bundle": null}}),
    )
    .await;
    let head = build(&c, "bb").await.unwrap();
    assert_eq!(decides(&c, "bb", &head, &Q::name("site.example")).await, "block");
    assert_eq!(shrink().await, StatusCode::OK);
}

/// What the console shows before an entry is saved.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_preview_says_what_an_entry_does() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    manual_feed(&c, "own", json!({})).await;
    save(&c, "own", "||mine.example^\n").await;
    lists.set(&c, "ads", "||site.example^\n||mine.example^\n||si*e.test^\n@@||ok.example^\n||192.0.2.1^\n||example.net^\n||www.example.net^\n").await;
    lists
        .set_as(
            &c,
            "hosts",
            "0.0.0.0 first.example site.example\n",
            json!({"format": "hosts"}),
        )
        .await;
    let feeds = json!([{"feed": "ads"}, {"feed": "hosts"}, {"feed": "own"}]);
    block_bundle(&c, "bb", feeds.clone(), json!({})).await;
    block_bundle(&c, "strict", feeds, json!({"ignore": {"bundle": null}})).await;
    let ask = async |feed: &str, rule: &str, more: &str| {
        let q = form_urlencoded(&[("feed", feed), ("rule", rule)]);
        let (st, v) = get(&c, &format!("/ignore-preview?{q}{more}")).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        v
    };
    let v = ask("ads", "||site.example^", "&bundle=bb&name=www.site.example").await;
    let want = json!({"target": "site.example", "entry": "site.example", "subdomains": true, "save_to": "manual-ignore",
        "exists": false, "reason": null, "bundles": ["bb", "block-common"], "profiles": ["default"], "rules": 2, "feeds": 2,
        "more": false, "blocked_by": null});
    // `block-common` uses the same entries.
    assert_eq!(v, want);
    // The name of a hosts line that was asked for.
    let v = ask(
        "hosts",
        "0.0.0.0 first.example site.example",
        "&bundle=bb&name=site.example",
    )
    .await;
    assert_eq!(
        (&v["target"], &v["rules"]),
        (&json!("site.example"), &json!(2)),
        "{v}"
    );
    let v = ask("ads", "||192.0.2.1^", "").await;
    assert_eq!(
        (&v["entry"], &v["rules"]),
        (&json!("192.0.2.1"), &json!(1)),
        "{v}"
    );
    // The address that was asked for, in a row that names a site first.
    lists
        .set(&c, "hosts", "0.0.0.0 first.example site.example 192.0.2.60\n")
        .await;
    let row = "0.0.0.0 first.example site.example 192.0.2.60";
    let v = ask("hosts", row, "&bundle=bb&name=192.0.2.60").await;
    assert_eq!(v["entry"], "192.0.2.60", "{v}");
    // A browser rule for an address of IPv6 has it in brackets, a DNS rule doesn't. The root of a site is the site.
    let modes = json!({"modes": {"browser": {"mode": "replace"}}});
    let web = "||[2001:db8::1]^$script\n||2001:db8::2^\n||root.example/$third-party\n||star.example/*$all\n||192.0.2.70/\n||[2001:db8::7]/$script\n";
    lists.set_as(&c, "web", web, modes).await;
    lists
        .set_as(&c, "rows", "0.0.0.0 192.0.2.50\n", json!({"format": "hosts"}))
        .await;
    block_bundle(&c, "wb", json!([{"feed": "web"}, {"feed": "rows"}]), json!({})).await;
    for (feed, rule, entry) in [
        ("web", "||[2001:db8::1]^$script", "2001:db8::1"),
        ("web", "||2001:db8::2^", "2001:db8::2"),
        ("web", "||root.example/$third-party", "root.example"),
        ("web", "||star.example/*$all", "star.example"),
        ("web", "||192.0.2.70/", "192.0.2.70"),
        ("web", "||[2001:db8::7]/$script", "2001:db8::7"),
        ("rows", "0.0.0.0 192.0.2.50", "192.0.2.50"),
    ] {
        let v = ask(feed, rule, "").await;
        assert_eq!(
            (&v["entry"], &v["save_to"], &v["rules"], &v["blocked_by"]),
            (&json!(entry), &json!("manual-ignore"), &json!(1), &Value::Null),
            "{rule}: {v}"
        );
    }
    // Still blocked: by an own rule, and by a rule above.
    let v = ask("ads", "||mine.example^", "&bundle=bb").await;
    assert_eq!(
        v["blocked_by"],
        json!({"bundle": "bb", "feed": "own", "rule": "||mine.example^", "line": 1, "rewrites": false})
    );
    let v = ask("ads", "||www.example.net^", "&bundle=bb").await;
    assert_eq!(v["blocked_by"]["rule"], "||example.net^", "{v}");
    for (feed, rule, more, reason) in [
        ("own", "||mine.example^", "", "manual_rule"),
        ("ads", "||si*e.test^", "", "pattern"),
        ("ads", "@@||ok.example^", "", "not_a_block"),
        ("ads", "||site.example^", "&bundle=strict", "no_ignore_bundle"),
    ] {
        let v = ask(feed, rule, more).await;
        assert_eq!(
            (&v["reason"], &v["entry"]),
            (&json!(reason), &Value::Null),
            "{rule}: {v}"
        );
    }
    // For who asked, and what for.
    save(
        &c,
        "own",
        "||site.example^$dnstype=AAAA\n||example.net^$client=192.0.2.20\n",
    )
    .await;
    for (rule, more, blocked) in [
        ("||site.example^", "&bundle=bb", false),
        ("||site.example^", "&bundle=bb&qtype=AAAA", true),
        ("||example.net^", "&bundle=bb", false),
        ("||example.net^", "&bundle=bb&source_addr=192.0.2.20", true),
    ] {
        let v = ask("ads", rule, more).await;
        assert_eq!(!v["blocked_by"].is_null(), blocked, "{rule} {more}: {v}");
    }
    save(&c, "manual-ignore", "site.example  # why\n").await;
    assert_eq!(ask("ads", "||site.example^", "").await["exists"], true);

    // In another ignore bundle, the entry goes to a list that is on.
    manual_feed(&c, "b-off", json!({"enabled": false})).await;
    manual_feed(&c, "c-on", json!({})).await;
    let ignores = |feeds: Value| json!({"id": "other", "name": "other", "purpose": "ignore", "feeds": feeds});
    put_entity(&c, "bundles", "other", ignores(json!([{"feed": "b-off"}]))).await;
    let other = json!({"ignore": {"bundle": "other"}});
    block_bundle(&c, "bo", json!([{"feed": "ads"}]), other).await;
    let v = ask("ads", "||www.example.net^", "&bundle=bo").await;
    assert_eq!(
        (&v["reason"], &v["save_to"]),
        (&json!("no_manual_feed"), &Value::Null),
        "{v}"
    );
    let all = json!([{"feed": "b-off"}, {"feed": "c-on"}]);
    put_entity(&c, "bundles", "other", ignores(all)).await;
    let v = ask("ads", "||www.example.net^", "&bundle=bo").await;
    assert_eq!(
        (&v["save_to"], &v["entry"], &v["bundles"]),
        (&json!("c-on"), &json!("www.example.net"), &json!(["bo"])),
        "{v}"
    );
    // A rule is one line, and a name isn't longer than DNS allows.
    for (rule, name) in [
        ("||a.example^\n||b.example^", "a.example"),
        ("||a.example^", &"a.".repeat(128)),
    ] {
        let q = form_urlencoded(&[("feed", "ads"), ("rule", rule), ("name", name)]);
        let (st, v) = get(&c, &format!("/ignore-preview?{q}")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
    }
}

/// Whom an entry concerns, and what still decides the name once it is saved, for the query and for a value of the
/// answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_preview_says_whom_it_concerns_and_what_stays() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    for feed in ["own", "more"] {
        manual_feed(&c, feed, json!({})).await;
    }
    lists
        .set(
            &c,
            "ads",
            "||site.example^\n||cdn.example^\n||new.example^\n||host.example^\n||198.51.100.1^\n||wild.example^\n||w*ld.example^\n",
        )
        .await;
    save(
        &c,
        "own",
        "||cdn.example^$dnstype=CNAME\n||new.example^$dnsrewrite=192.0.2.9\n192.0.2.10 host.example\n198.51.100.0/24\n",
    )
    .await;
    save(&c, "more", "||site.example^\n||new.example^\n").await;
    // Two bundles share the ignore bundle, and a third has none.
    block_bundle(&c, "b1", json!([{"feed": "ads"}, {"feed": "own"}]), json!({})).await;
    block_bundle(&c, "b2", json!([{"feed": "ads"}]), json!({})).await;
    block_bundle(
        &c,
        "b3",
        json!([{"feed": "more"}]),
        json!({"ignore": {"bundle": null}}),
    )
    .await;
    // A fourth has the feed and an ignore bundle of its own, which the entry isn't saved in.
    manual_feed(&c, "other-ignores", json!({})).await;
    let other = json!({"id": "ig", "name": "ig", "purpose": "ignore", "feeds": [{"feed": "other-ignores"}]});
    put_entity(&c, "bundles", "ig", other).await;
    block_bundle(
        &c,
        "b4",
        json!([{"feed": "ads"}]),
        json!({"ignore": {"bundle": "ig"}}),
    )
    .await;
    let (_, default) = get(&c, "/profiles/default").await;
    for (id, block) in [
        ("kids", json!(["b1", "b3"])),
        ("guests", json!(["b2"])),
        ("staff", json!(["b3", "b4"])),
    ] {
        let mut p = json!({"id": id, "name": id, "upstream_group": default["upstream_group"]});
        (p["allow"], p["block"]) = (json!([]), block);
        put_entity(&c, "profiles", id, p).await;
    }
    let ask = async |name: &str, more: &str| {
        let q = form_urlencoded(&[("feed", "ads"), ("rule", &format!("||{name}^")), ("name", name)]);
        let (st, v) = get(&c, &format!("/ignore-preview?{q}{more}")).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        v
    };
    let v = ask("site.example", "&bundle=b1").await;
    let ids = |field: &str| -> Vec<String> { serde_json::from_value(v[field].clone()).unwrap() };
    assert_eq!(ids("bundles"), ["b1", "b2", "block-common"], "{v}");
    let profiles = ids("profiles");
    assert!(
        profiles.contains(&"kids".into()) && profiles.contains(&"guests".into()),
        "{v}"
    );
    assert!(!profiles.contains(&"staff".into()), "{v}");
    // A query of before can name a rule that left its feed, or a feed that left the bundle.
    for (name, bundle) in [("left.example", "b1"), ("site.example", "b3")] {
        let v = ask(name, &format!("&bundle={bundle}")).await;
        assert_eq!(
            (&v["reason"], &v["entry"]),
            (&json!("gone"), &Value::Null),
            "{name}: {v}"
        );
    }
    // A list whose addresses only one bundle takes, and that one has another ignore bundle.
    lists
        .set(
            &c,
            "mixed",
            "||203.0.113.7^\n||mixed.example^\n||web.example^$script\n",
        )
        .await;
    let only = |types: &[&str]| json!([{"feed": "mixed", "rule_types": types}]);
    block_bundle(&c, "m1", only(&["dns"]), json!({})).await;
    block_bundle(&c, "m2", only(&["ip"]), json!({"ignore": {"bundle": "ig"}})).await;
    let mixed = async |rule: &str| {
        let q = form_urlencoded(&[("feed", "mixed"), ("rule", rule)]);
        get(&c, &format!("/ignore-preview?{q}")).await.1
    };
    for (rule, save_to, bundle) in [
        ("||203.0.113.7^", "other-ignores", "m2"),
        ("||mixed.example^", "manual-ignore", "m1"),
    ] {
        let v = mixed(rule).await;
        assert_eq!((&v["save_to"], &v["rules"]), (&json!(save_to), &json!(1)), "{v}");
        let bundles: Vec<String> = serde_json::from_value(v["bundles"].clone()).unwrap();
        assert!(bundles.contains(&bundle.to_owned()), "{v}");
    }
    // No bundle takes its browser rules.
    assert_eq!(mixed("||web.example^$script").await["reason"], "gone");
    for (name, more, blocked) in [
        // Another bundle of the profile has the name too.
        (
            "site.example",
            "&bundle=b1&profile=kids",
            Some(("b3", "||site.example^", false)),
        ),
        ("site.example", "&bundle=b2&profile=guests", None),
        // A wildcard isn't taken.
        (
            "wild.example",
            "&bundle=b2&profile=guests",
            Some(("b2", "||w*ld.example^", false)),
        ),
        // A rule for one type of record, for a value of the answer.
        (
            "cdn.example",
            "&bundle=b1&profile=kids&answer=true&qtype=CNAME",
            Some(("b1", "||cdn.example^$dnstype=CNAME", false)),
        ),
        ("cdn.example", "&bundle=b1&profile=kids&answer=true&qtype=A", None),
        // A name that is spelled like an address isn't one.
        (
            "198.51.100.1",
            "&bundle=b1&profile=kids&answer=true&qtype=A",
            Some(("b1", "198.51.100.0/24", false)),
        ),
        (
            "198.51.100.1",
            "&bundle=b1&profile=kids&answer=true&qtype=CNAME&value_type=name",
            None,
        ),
        // A rewrite answers the query. In an answer it leaves the value, and no later bundle is asked.
        (
            "new.example",
            "&bundle=b1&profile=kids",
            Some(("b1", "||new.example^$dnsrewrite=192.0.2.9", true)),
        ),
        ("new.example", "&bundle=b1&profile=kids&answer=true", None),
        // A hosts line with an address of its own answers a query for one, and blocks any other.
        (
            "host.example",
            "&bundle=b1&profile=kids",
            Some(("b1", "192.0.2.10 host.example", true)),
        ),
        (
            "host.example",
            "&bundle=b1&profile=kids&qtype=HTTPS",
            Some(("b1", "192.0.2.10 host.example", false)),
        ),
        (
            "host.example",
            "&bundle=b1&profile=kids&answer=true&qtype=CNAME",
            Some(("b1", "192.0.2.10 host.example", false)),
        ),
    ] {
        let v = ask(name, more).await;
        let got = v["blocked_by"].as_object().map(|b| {
            (
                b["bundle"].as_str().unwrap(),
                b["rule"].as_str().unwrap(),
                b["rewrites"].as_bool().unwrap(),
            )
        });
        assert_eq!(got, blocked, "{name} {more}: {v}");
    }
}

fn form_urlencoded(pairs: &[(&str, &str)]) -> String {
    reqwest::Url::parse_with_params("http://x/", pairs)
        .unwrap()
        .query()
        .unwrap()
        .to_string()
}
