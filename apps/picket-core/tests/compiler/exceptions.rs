//! Exceptions of a block bundle act on their own feed only (`docs/decisions/0310-feed-local-exceptions.md`): downloaded
//! lists and manual feeds through the real ingest, compiler, blob store and reader.

use std::collections::BTreeMap;
use std::fmt::Write;

use serde_json::{Value, json};

use crate::common::bundles::*;
use crate::common::{Core, start_core};
use crate::compiler::incremental_exceptions::stats;
use picket_core::compiler::guard::{aggregate_key, cancel_key, unsupported_key};

/// The bundle's decisions for `names`, from its published head read as an edge reads it, checked
/// against core's own reference matcher.
async fn blocked(c: &Core, bundle: &str, names: &[&str]) -> Vec<bool> {
    let head = build(c, bundle).await.unwrap();
    let (b, pages, _) = load(c, &head);
    let reference = reference(c, bundle).await;
    names
        .iter()
        .map(|n| {
            let q = n
                .parse::<std::net::IpAddr>()
                .map_or_else(|_| Q::name(n), |_| Q::ip(n));
            let got = decide(&b, &pages, &q);
            assert_eq!(got, decide_ref(&reference, &q), "{bundle}: {n}");
            got == "block"
        })
        .collect()
}

async fn bundle(c: &Core, id: &str, feeds: &[(&str, &str)]) {
    let feeds: Vec<Value> = feeds
        .iter()
        .map(|(f, tier)| json!({"feed": f, "tier": tier}))
        .collect();
    put_entity(c, "bundles", id, json!({"id": id, "name": id, "feeds": feeds})).await;
}

const A: &str = "||nero.com^\n@@||webstatic.nero.com^\n||trbo.com^\n@@||api-v*.trbo.com^|\n\
                 ||evergage.com^\n@@||bcicl.*.evergage.com^|\n||guard.example^\n@@||ok.guard.example^|\n\
                 ||3.4^\n@@||x.3.4^|\n||192.0.2.9^\n@@||192.0.2.9^\n||imp.example^$important\n\
                 @@||sub.imp.example^\n@@|sub.imp.example^$important\n";

/// A's exceptions exempt names from A's blocks in either feed order, hot and cold, and B's own
/// blocks of the same name, a parent or a child stand. When B removes them A's exceptions work again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_exception_leaves_other_feeds_blocks() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    lists.set(&c, "la", A).await;
    lists.set(&c, "lb", "||b.example^\n").await;
    for (id, feeds) in [
        ("ab", [("la", "hot"), ("lb", "hot")]),
        ("ba", [("lb", "hot"), ("la", "hot")]),
        ("cold", [("la", "cold"), ("lb", "cold")]),
    ] {
        bundle(&c, id, &feeds).await;
    }
    let names = [
        ("webstatic.nero.com", false),
        ("x!.webstatic.nero.com", false),
        ("www.nero.com", true),
        ("::1%x.other.nero.com", true),
        ("api-v1.trbo.com", false),
        ("api-vfoo.bar.trbo.com", false),
        ("x!.api-v1.trbo.com", true),
        ("ad.trbo.com", true),
        ("bcicl.x.y.evergage.com", false),
        ("ok.guard.example", false),
        ("x.ok.guard.example", false),
        ("x!.ok.guard.example", true),
        ("x.3.4", false),
        ("192.0.2.9", false),
        ("sub.imp.example", false),
        ("x.sub.imp.example", true),
    ];
    let ask: Vec<&str> = names.iter().map(|n| n.0).collect();
    let alone: Vec<bool> = names.iter().map(|n| n.1).collect();
    for id in ["ab", "ba", "cold"] {
        assert_eq!(blocked(&c, id, &ask).await, alone, "{id}");
    }
    for text in [
        "||webstatic.nero.com^\n||api-v1.trbo.com^\n||192.0.2.9^\n",
        "||nero.com^\n||trbo.com^\n||192.0.2.9^\n",
        "|webstatic.nero.com^\n|api-v1.trbo.com^\n||192.0.2.9^\n",
    ] {
        lists.set(&c, "lb", text).await;
        for id in ["ab", "ba", "cold"] {
            let got = blocked(&c, id, &["webstatic.nero.com", "api-v1.trbo.com", "192.0.2.9"]).await;
            assert_eq!(got, [true; 3], "{id}: {text}");
        }
    }
    // B's blocks go as A's cancellation changes: both at once.
    lists.set(&c, "lb", "||b.example^\n").await;
    lists
        .set(&c, "la", &A.replace("@@||webstatic.nero.com^\n", ""))
        .await;
    let mut changed = alone.clone();
    changed[0] = true;
    changed[1] = true;
    for id in ["ab", "ba", "cold"] {
        assert_eq!(blocked(&c, id, &ask).await, changed, "{id}");
    }
    assert!(open_alerts(&c, "bundle_guardrail", "ab").await.is_empty());
}

/// The rules of a bundle's unsupported exceptions, with their causes.
async fn left_out(c: &Core, bundle: &str) -> BTreeMap<String, Value> {
    let (_, v) = get(c, &format!("/bundles/{bundle}/cancellations")).await;
    v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| (i["rule"].as_str().unwrap().to_string(), i.clone()))
        .collect()
}

/// A downloaded exception no indexed block can carry leaves its block in place, with a warning that
/// names it, the cause and the block; a build that no longer has one clears it. It never lets
/// another feed's name through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unsupported_exceptions_keep_the_block_and_are_reported() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    let wild = "*ad.durasite.net^\n@@||proto2ad.durasite.net^|\n||sax*.sina.\n@@||sax.sina.com.cn^|\n";
    lists
        .set(
            &c,
            "lw",
            &format!(
                "{wild}||cond.example^\n@@||cond.example^$dnstype=A\n||re.example^\n@@/^x[0-9]\\.re\\./\n\
                 @@||fine.example^\n||carried.example^\n@@||ok.carried.example^\n"
            ),
        )
        .await;
    bundle(&c, "uw", &[("lw", "hot")]).await;
    let names = [
        "proto2ad.durasite.net",
        "proto2ad.durasite.net!",
        "proto2ad.durasite.net/",
        "proto2ad.durasite.net:",
        "proto2ad.durasite.net!x",
        "proto2ad.durasite.net!!",
        "sax.sina.com.cn",
        "cond.example",
        "x1.re.example",
        "ok.carried.example",
    ];
    let mut want = vec![true; names.len()];
    want[9] = false;
    let got = blocked(&c, "uw", &names).await;
    assert_eq!(got, want, "{names:?}");
    let found = left_out(&c, "uw").await;
    let causes: BTreeMap<&str, (&str, bool)> = found
        .iter()
        .map(|(r, v)| {
            let own = v["own_name"].as_bool().unwrap();
            (r.as_str(), (v["cause"].as_str().unwrap(), own))
        })
        .collect();
    // `||sax*.sina.` also meets every other exception, at names like `sax.sina.fine.example`.
    assert_eq!(
        causes,
        BTreeMap::from([
            ("@@||proto2ad.durasite.net^|", ("pattern_block", true)),
            ("@@||sax.sina.com.cn^|", ("pattern_block", true)),
            ("@@||cond.example^$dnstype=A", ("conditional", true)),
            ("@@/^x[0-9]\\.re\\./", ("regex", false)),
            ("@@||fine.example^", ("pattern_block", false)),
            ("@@||ok.carried.example^", ("pattern_block", false)),
        ])
    );
    let w = &found["@@||proto2ad.durasite.net^|"];
    assert_eq!(w["sample"][0], "*ad.durasite.net^ (lw)", "{w}");
    let key = unsupported_key("uw", "lw");
    let open = open_alerts(&c, "bundle_guardrail", "uw").await;
    assert_eq!(open.len(), 1, "{open:?}");
    assert_eq!(open[0].dedupe_key, key);
    assert_eq!(
        open[0].title,
        "3 exceptions in feed lw can't fully apply in bundle uw: the blocks stay; \
         3 more can't exempt every name they match"
    );
    assert_eq!(open[0].severity, picket_core::alerts::Severity::Warning);
    // An unrelated edit keeps the list; one that takes the blocks away clears it.
    lists.set(&c, "lw", &format!("{wild}||more.example^\n")).await;
    build(&c, "uw").await.unwrap();
    assert_eq!(left_out(&c, "uw").await.len(), 2);
    // Only odd names left: no warning, but still reported.
    lists
        .set(&c, "lw", "||sax*.sina.\n||more.example^\n@@||fine.example^\n")
        .await;
    build(&c, "uw").await.unwrap();
    assert_eq!(left_out(&c, "uw").await.len(), 1);
    let open = open_alerts(&c, "bundle_guardrail", "uw").await;
    assert_eq!(open.len(), 1, "{open:?}");
    assert_eq!(open[0].severity, picket_core::alerts::Severity::Info);
    lists
        .set(&c, "lw", "||more.example^\n@@||sax.sina.com.cn^|\n")
        .await;
    build(&c, "uw").await.unwrap();
    assert!(left_out(&c, "uw").await.is_empty());
    assert!(open_alerts(&c, "bundle_guardrail", "uw").await.is_empty());
    // An address by part of its text, and an exception cancelled for some queries.
    let partial =
        "||192.0.2.1^\n@@||2.1^\n||a.example^\n@@||ok.a.example^\n@@||ok.a.example^$dnstype=A,badfilter\n";
    lists.set(&c, "lw", partial).await;
    let head = build(&c, "uw").await.unwrap();
    assert_eq!(blocked(&c, "uw", &["192.0.2.1", "ok.a.example"]).await, [true; 2]);
    assert_eq!(left_out(&c, "uw").await["@@||2.1^"]["cause"], "address_text");
    let open = open_alerts(&c, "bundle_guardrail", "uw").await;
    assert!(open.iter().any(|a| a.title.contains("$badfilter")), "{open:?}");
    let sql = format!("SELECT left_out FROM bundle_versions WHERE head_id = '{head}'");
    assert_eq!(count(&c, sql).await, 2);
    // The open warning follows the build when another one is left out, without a new occurrence.
    let key = aggregate_key("uw", "too_many_exceptions");
    let first = c.state.alerts.get_by_key(&key).await.unwrap().unwrap();
    assert_eq!(first.details["conditional"], 1, "{first:?}");
    let more = format!("{partial}||b.example^\n@@||ok.b.example^\n@@||ok.b.example^$dnstype=A,badfilter\n");
    lists.set(&c, "lw", &more).await;
    build(&c, "uw").await.unwrap();
    let now = c.state.alerts.get_by_key(&key).await.unwrap().unwrap();
    assert_eq!(now.details["conditional"], 2, "{now:?}");
    assert_ne!(now.title, first.title);
    assert_eq!((now.id, now.count), (first.id, first.count));
    // A wildcard exception ending in octets meets the address too; one that meets only a block its
    // own feed cancels leaves nothing out.
    let octets = "||192.0.2.1^\n@@||1*.2.1^|\n||gone.example^\n||gone.example^$badfilter\n@@/^gone\\.example$/\n\
         ||[2001:db8::1]^\n||[2001:db8::1]^$badfilter\n@@||2001:db8::1^$dnstype=AAAA\n";
    lists.set(&c, "lw", octets).await;
    build(&c, "uw").await.unwrap();
    let found = left_out(&c, "uw").await;
    assert_eq!(found.keys().collect::<Vec<_>>(), ["@@||1*.2.1^|"]);
    // Any range of the family that stands is met, also after a cancelled one.
    lists.set(&c, "lw", &format!("{octets}||[2001:db8::2]^\n")).await;
    build(&c, "uw").await.unwrap();
    assert!(
        left_out(&c, "uw")
            .await
            .contains_key("@@||2001:db8::1^$dnstype=AAAA")
    );
}

async fn count(c: &Core, sql: String) -> i64 {
    c.state
        .db
        .read(move |db| Ok::<_, anyhow::Error>(db.query_row(&sql, [], |r| r.get(0))?))
        .await
        .unwrap()
}

async fn write(c: &Core, sql: &'static str) {
    let n = c
        .state
        .db
        .write(move |db| Ok::<_, anyhow::Error>(db.execute(sql, [])?))
        .await;
    assert!(n.unwrap() > 0);
}

/// Puts `body` and returns the status and answer.
async fn try_put(c: &Core, path: &str, body: Value) -> (u16, Value) {
    let r = ui(c, reqwest::Method::PUT, path)
        .json(&body)
        .send()
        .await
        .unwrap();
    (r.status().as_u16(), r.json().await.unwrap_or(Value::Null))
}

/// A manual feed's exception its block bundle can't apply is refused where it is written, with its
/// line: on a save, on lines added, when the feed joins the bundle, and when a setting would take
/// new rules from the file. What was there stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn manual_exceptions_are_refused_at_their_source() {
    let c = crate::common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    manual_feed(&c, "mf", json!({})).await;
    manual_feed(&c, "mg", json!({})).await;
    bundle(&c, "mb", &[("mf", "hot")]).await;
    // The exception misses only names such as `ads.carried.example`, which the build reports.
    save(&c, "mf", "||ads*.example^\n@@||carried.example^\n").await;
    let (_, file) = get(&c, "/feeds/mf/file").await;
    let version = file["version"].clone();
    let refused = |st: u16, v: &Value, line: &str| {
        assert_eq!(st, 422, "{v}");
        let text = v.to_string();
        assert!(
            text.contains("unsupported_exception") && text.contains(line),
            "{v}"
        );
    };
    // Lines added.
    let r = ui(&c, reqwest::Method::POST, "/feeds/mf/file/lines")
        .json(&json!({"lines": ["||x.example^", "@@||ads1.example^"]}))
        .send()
        .await
        .unwrap();
    let st = r.status().as_u16();
    refused(st, &r.json().await.unwrap(), "line 4: @@||ads1.example^");
    // A whole file.
    let r = ui(
        &c,
        reqwest::Method::PUT,
        &format!("/feeds/mf/file?base_version={}", version.as_str().unwrap()),
    )
    .header("content-type", "text/plain")
    .body("||a.example^\n@@||a.example^$client=kid\n")
    .send()
    .await
    .unwrap();
    let st = r.status().as_u16();
    refused(st, &r.json().await.unwrap(), "line 2: @@||a.example^$client=kid");
    assert_eq!(
        get(&c, "/feeds/mf/file").await.1["version"],
        version,
        "nothing stored"
    );
    // Fine in a feed no block bundle lists, until one does.
    save(&c, "mg", "||ads*.example^\n@@||ads1.example^\n").await;
    let feeds = json!([{"feed": "mf"}, {"feed": "mg"}]);
    let joined = |purpose: &str| json!({"id": "mb", "name": "mb", "purpose": purpose, "feeds": feeds});
    let (st, v) = try_put(&c, "/bundles/mb", joined("block")).await;
    refused(st, &v, "line 2: @@||ads1.example^");
    // A trial takes the feed into a block bundle of its own.
    let r = ui(&c, reqwest::Method::POST, "/profiles/default/trials")
        .json(&json!({"feed": "mg"}))
        .send()
        .await
        .unwrap();
    let st = r.status().as_u16();
    refused(st, &r.json().await.unwrap(), "line 2: @@||ads1.example^");
    let (st, v) = try_put(&c, "/bundles/mb", joined("allow")).await;
    assert_eq!(st, 200, "{v}");
    let (st, v) = try_put(&c, "/bundles/mb", joined("block")).await;
    refused(st, &v, "line 2: @@||ads1.example^");
}

/// Whether each name is in `bundle` for a lookup scope; `undecided`: the answer when it can't tell.
async fn in_scope_bundle(c: &Core, bundle: &str, names: &[&'static str], undecided: bool) -> Vec<bool> {
    let entries = c.state.entries.clone();
    let model = c.state.config.model().await.unwrap();
    let (bundle, names) = (bundle.to_string(), names.to_vec());
    c.state
        .db
        .read(move |db| {
            names
                .iter()
                .map(|n| {
                    picket_core::lookups::scope::in_bundle(db, &entries, &model, &bundle, n, undecided)
                        .map_err(anyhow::Error::from)
                })
                .collect::<anyhow::Result<Vec<bool>>>()
        })
        .await
        .unwrap()
}

/// A block bundle that leaves exceptions out blocks names its feeds don't: it can't become a lookup
/// exclusion, and one that is an exclusion keeps its version when a list would make it so. Lookups
/// follow the version that stays, and the refusal names the exceptions.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bundle_that_leaves_exceptions_out_is_no_lookup_exclusion() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    let lossy = "||ads*.example^\n@@||ads1.example^\n||192.0.2.7^\n";
    lists.set(&c, "lx", lossy).await;
    bundle(&c, "xb", &[("lx", "hot")]).await;
    build(&c, "xb").await.unwrap();
    let provider = json!({
        "id": "lp", "name": "LP", "module": "http_json", "recheck": {"enabled": false},
        "scope": {"exclude_bundles": ["xb"]},
        "config": {"url": "https://lookup.example/{domain}", "verdict": {"path": "$.risk", "block_if": ">= 7"}},
    });
    let post = async |body: &Value| {
        let r = ui(&c, reqwest::Method::POST, "/lookup-providers")
            .json(body)
            .send()
            .await
            .unwrap();
        (
            r.status().as_u16(),
            r.json::<Value>().await.unwrap_or(Value::Null),
        )
    };
    let (st, v) = post(&provider).await;
    assert_eq!(st, 422, "{v}");
    assert!(v.to_string().contains("scope_bundle_incomplete"), "{v}");
    lists
        .set(&c, "lx", "||plain.example^\n||gone*.example^\n||192.0.2.7^\n")
        .await;
    let good = build(&c, "xb").await.unwrap();
    let (st, v) = post(&provider).await;
    assert_eq!(st, 201, "{v}");
    // The list turns lossy again: its build is refused, and the version stays.
    lists.set(&c, "lx", lossy).await;
    wait("the build to be refused", || async {
        build_row(&c, "xb").await.is_some_and(|r| r.0 == "failed")
    })
    .await;
    assert_eq!(
        build_row(&c, "xb").await.unwrap().1.as_deref(),
        Some(good.as_str())
    );
    let names = ["plain.example", "gone1.example", "ads1.example", "ads2.example"];
    let published = [true, true, false, false];
    assert_eq!(in_scope_bundle(&c, "xb", &names, true).await, published);
    let alert = open_alerts(&c, "bundle_build_failed", "xb").await.remove(0);
    let error = alert.details["error"].as_str().unwrap().to_owned();
    assert!(
        error.ends_with(": @@||ads1.example^ (feed lx)")
            && error.contains("the changes of all its feeds wait"),
        "{error}"
    );
    // Nor does a new definition count, whose build is refused as well.
    lists.set(&c, "ly", "||other.example^\n").await;
    let feeds = json!([{"feed": "lx", "rule_types": ["dns"]}, {"feed": "ly"}]);
    put_entity(
        &c,
        "bundles",
        "xb",
        json!({"id": "xb", "name": "xb", "feeds": feeds}),
    )
    .await;
    let names = ["192.0.2.7", "other.example"];
    assert_eq!(in_scope_bundle(&c, "xb", &names, true).await, [true, false]);
    // A version whose feed runs are gone leaves the answer to the caller.
    write(
        &c,
        "UPDATE bundle_versions SET feed_runs_json = '{\"lx\": 999999}'",
    )
    .await;
    for undecided in [true, false] {
        assert_eq!(in_scope_bundle(&c, "xb", &names, undecided).await, [undecided; 2]);
    }
    // So does a bundle with no version yet, whether it is to keep names back or to let them through.
    // Its alert says that lookups wait for it.
    c.state.compiler.fail_next_build("nb", "injected failure");
    bundle(&c, "nb", &[("ly", "hot")]).await;
    wait("the first build to fail", || async {
        build_row(&c, "nb").await.is_some_and(|r| r.0 == "failed")
    })
    .await;
    for undecided in [true, false] {
        assert_eq!(in_scope_bundle(&c, "nb", &names, undecided).await, [undecided; 2]);
    }
    let pauses = async || {
        let alerts = open_alerts(&c, "bundle_build_failed", "nb").await;
        let text = "Lookups that exclude its names pause until its first version";
        alerts.iter().any(|a| a.title.ends_with(text))
    };
    assert!(!pauses().await, "no lookup excludes it");
    // A saved configuration builds again what failed.
    c.state.compiler.fail_next_build("nb", "injected failure");
    let mut excludes = provider;
    excludes["id"] = json!("lp2");
    excludes["name"] = json!("LP2");
    excludes["scope"]["exclude_bundles"] = json!(["nb"]);
    let (st, v) = post(&excludes).await;
    assert_eq!(st, 201, "{v}");
    wait("the next failure to say so", pauses).await;
}

/// A block bundle that leaves rules out lets names through that its feeds block: it can't become a lookup
/// exclusion, and one that is an exclusion keeps its version when a list would make it so. The refusal
/// names what is left out and the feed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bundle_that_leaves_blocks_out_is_no_lookup_exclusion() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    let provider = |id: &str, bundle: &str| {
        json!({
            "id": id, "name": id, "module": "http_json", "recheck": {"enabled": false},
            "scope": {"exclude_bundles": [bundle]},
            "config": {"url": "https://lookup.example/{domain}", "verdict": {"path": "$.risk", "block_if": ">= 7"}},
        })
    };
    let post = async |body: Value| {
        let r = ui(&c, reqwest::Method::POST, "/lookup-providers")
            .json(&body)
            .send()
            .await
            .unwrap();
        (r.status().as_u16(), r.json::<Value>().await.unwrap_or_default())
    };
    let most = picket_core::compiler::build::MAX_PATTERN_RULES;
    let number: String = (0..=most).map(|i| format!("||ads*.n{i}.test^\n")).collect();
    let separators = format!("||plain.example^\n{}\n", "^001".repeat(9));
    let entities: String = (0..9)
        .map(|i| format!("||ent{i}.example^$denyallow=entity{i}.*\n"))
        .collect();
    let regexes: String = (0..500).map(|i| format!("/^ad{i:05}[a-z]+\\./\n")).collect();

    // Whatever limit leaves the rules out.
    lists.set(&c, "budget", &regexes).await;
    let small = json!({"id": "sb", "name": "sb", "pattern_budget_mib": 1, "feeds": [{"feed": "budget"}]});
    put_entity(&c, "bundles", "sb", small).await;
    build(&c, "sb").await.unwrap();
    // The feed takes a list however much of it changes.
    let gates = json!({"min_change_allowance": 200_000, "reject_drop_ratio": null});
    let gates = json!({"update_gates": gates});
    lists.set_as(&c, "lx", &number, gates).await;
    bundle(&c, "xb", &[("lx", "hot")]).await;
    build(&c, "xb").await.unwrap();
    for bundle in ["sb", "xb"] {
        let (st, v) = post(provider("lp", bundle)).await;
        assert_eq!(st, 422, "{v}");
        assert!(v.to_string().contains("scope_bundle_incomplete"), "{v}");
    }

    // Nothing is lost of what the feed cancels itself.
    let cancelled = format!(
        "{0}\n{0}$badfilter\n{1}\n@@{1}\n",
        "^001".repeat(9),
        "^002".repeat(9)
    );
    let list = format!("||plain.example^\n||gone*.example^\n{cancelled}");
    lists.set(&c, "lx", &list).await;
    let good = build(&c, "xb").await.unwrap();
    let (st, v) = post(provider("lp", "xb")).await;
    assert_eq!(st, 201, "{v}");
    for (list, what) in [
        (
            &separators,
            "1 with wildcards, regular expressions or parts of names, 1 of the 1 of feed lx",
        ),
        (&entities, "1 with $denyallow entities"),
        (
            &number,
            "1 with wildcards, regular expressions or parts of names, 1 of the 65537 of feed lx",
        ),
    ] {
        lists.set(&c, "lx", list).await;
        let refused = async || {
            c.state
                .db
                .read(|db| {
                    let sql = "SELECT coalesce(error, '') FROM bundle_builds WHERE bundle_id = 'xb'";
                    Ok::<_, anyhow::Error>(db.query_row(sql, [], |r| r.get::<_, String>(0))?)
                })
                .await
                .unwrap()
        };
        wait(what, async || refused().await.contains(what)).await;
        assert!(refused().await.contains("could be sent to the lookup provider"));
        assert_eq!(
            build_row(&c, "xb").await.unwrap().1.as_deref(),
            Some(good.as_str())
        );
    }
    let names = ["plain.example", "gone1.example", "ads1.n0.test"];
    assert_eq!(in_scope_bundle(&c, "xb", &names, true).await, [true, true, false]);
}

/// A lookup scope that a limit leaves rules out of could let a name be sent that they exclude: its build is
/// refused, and Core's own check, which reads the feeds as they are now, can't decide a name. Rules that a
/// `$badfilter` cancels are no loss. An allow bundle goes on without what doesn't fit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lookup_scope_that_loses_rules_is_refused() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    let regexes: String = (0..500).map(|i| format!("/^ad{i:05}[a-z]+\\./\n")).collect();
    let entities: String = (0..9)
        .map(|i| format!("||ent{i}.example^$denyallow=entity{i}.*\n"))
        .collect();
    // Its NFA passes the limit.
    let too_large = format!("/(?:{}){{1000}}/", "[a-z]x".repeat(600));
    let fits = format!("||plain.example^\n||gone*.example^\n{too_large}\n{too_large}$badfilter\n");
    let gates = json!({"min_change_allowance": 1_000, "reject_drop_ratio": null});
    lists
        .set_as(&c, "lx", &fits, json!({"update_gates": gates}))
        .await;
    let def = |id: &str, purpose: &str| json!({"id": id, "name": id, "purpose": purpose, "pattern_budget_mib": 1, "feeds": [{"feed": "lx"}]});
    put_entity(&c, "bundles", "sc", def("sc", "lookup_scope")).await;
    let good = build(&c, "sc").await.unwrap();
    let names = ["plain.example", "gone1.example", "other.example"];
    for undecided in [true, false] {
        assert_eq!(
            in_scope_bundle(&c, "sc", &names, undecided).await,
            [true, true, false]
        );
    }
    for (list, what) in [
        (&regexes, "with wildcards, regular expressions or parts of names"),
        (&entities, "1 with $denyallow entities"),
    ] {
        lists.set(&c, "lx", list).await;
        let error = async || {
            c.state
                .db
                .read(|db| {
                    let sql = "SELECT coalesce(error, '') FROM bundle_builds WHERE bundle_id = 'sc'";
                    Ok::<_, anyhow::Error>(db.query_row(sql, [], |r| r.get::<_, String>(0))?)
                })
                .await
                .unwrap()
        };
        wait(what, async || error().await.contains(what)).await;
        assert!(
            error().await.starts_with("the bundle is a lookup scope"),
            "{}",
            error().await
        );
        assert_eq!(
            build_row(&c, "sc").await.unwrap().1.as_deref(),
            Some(good.as_str())
        );
        for undecided in [true, false] {
            assert_eq!(in_scope_bundle(&c, "sc", &names, undecided).await, [undecided; 3]);
        }
    }
    lists.set(&c, "lx", &regexes).await;
    put_entity(&c, "bundles", "al", def("al", "allow")).await;
    build(&c, "al").await.unwrap();
    let alerts = open_alerts(&c, "bundle_guardrail", "al").await;
    let key = aggregate_key("al", "patterns_over_budget");
    assert!(alerts.iter().any(|a| a.dedupe_key == key), "{alerts:?}");
}

/// The order of rewrites is for what an edge answers, so a reference bundle takes any number of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reference_takes_any_number_of_rewrites() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    let list: String = (0..=picket_core::compiler::build::MAX_WIDE_RULES)
        .map(|i| format!("||o{i}.example^$dnsrewrite=NXDOMAIN;;\n"))
        .collect();
    lists.set(&c, "lx", &list).await;
    let def = json!({"id": "rf", "name": "rf", "purpose": "reference", "feeds": [{"feed": "lx"}]});
    put_entity(&c, "bundles", "rf", def).await;
    build(&c, "rf").await;
    assert_eq!(build_row(&c, "rf").await.unwrap().0, "ok");
}

/// None of the exceptions of a feed with more than 100,000 applies, those on its wildcards and
/// regular expressions neither: a lookup scope holds the names the published bundle blocks, whether
/// the patterns alone decide or a rule at the name's keys is there too. Another feed's still apply.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lookup_scope_leaves_out_pattern_exceptions_as_the_bundle_does() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    let few = "|mixed.example^\n/^few\\.example$/\n@@/^few\\.example$/\n\
               /^few\\.mixed\\.example$/\n@@/^few\\.mixed\\.example$/\n";
    let mut many = String::from(
        "/^wide\\.example$/\n@@/^wide\\.example$/\n\
         /^wide\\.mixed\\.example$/\n@@/^wide\\.mixed\\.example$/\n",
    );
    for i in 0..100_000 {
        many.push_str(&format!("@@||n{i}.test^\n"));
    }
    lists.set(&c, "few", few).await;
    lists.set(&c, "many", &many).await;
    bundle(&c, "sb", &[("few", "hot"), ("many", "hot")]).await;
    let head = build(&c, "sb").await.unwrap();
    let (b, pages, _) = load(&c, &head);
    let names = [
        "wide.example",
        "wide.mixed.example",
        "few.example",
        "few.mixed.example",
        "mixed.example",
    ];
    let published = [true, true, false, false, true];
    let edge = names.map(|n| decide(&b, &pages, &Q::name(n)) == "block");
    assert_eq!(edge, published);
    assert_eq!(in_scope_bundle(&c, "sb", &names, false).await, published);
}

/// Two Adblock lists with an exception, a cancellation and an `$all` rule between them: one shared
/// bundle in either feed order blocks what the two lists block in bundles of their own. A's
/// exception and cancellation leave B's blocks alone and work once B's go, the target an exempt
/// name may lead to stays blocked by B, and A's `$all` rule adds no DNS block by default.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_lists_share_a_bundle_as_they_block_apart() {
    const A: &str = "||nero.com^\n@@||webstatic.nero.com^\n||pl.ua^\n||pl.ua^$badfilter\n\
                     ||cloudflare.net^$important,all\n";
    let lists = Lists::start().await;
    let c = lists.core().await;
    lists.set(&c, "la", A).await;
    lists.set(&c, "lb", "||later.example^\n").await;
    for (id, feeds) in [
        ("ab", &[("la", "hot"), ("lb", "hot")][..]),
        ("ba", &[("lb", "hot"), ("la", "hot")]),
        ("a", &[("la", "hot")]),
        ("b", &[("lb", "hot")]),
    ] {
        bundle(&c, id, feeds).await;
    }
    let names = [
        "nero.com",
        "webstatic.nero.com",
        "pl.ua",
        "www.pl.ua",
        "later.example",
        "cloudflare.net",
        "cdn.cloudflare.net",
    ];
    let a = [true, false, false, false, false, false, false];
    for (step, lb, b) in [
        (
            "B blocks both names itself",
            "||webstatic.nero.com^\n||pl.ua^\n||later.example^\n",
            [false, true, true, true, true, false, false],
        ),
        (
            "B no longer does",
            "||later.example^\n",
            [false, false, false, false, true, false, false],
        ),
    ] {
        lists.set(&c, "lb", lb).await;
        assert_eq!(blocked(&c, "a", &names).await, a, "{step}: a");
        assert_eq!(blocked(&c, "b", &names).await, b, "{step}: b");
        let either: Vec<bool> = a.iter().zip(b).map(|(a, b)| *a || b).collect();
        for id in ["ab", "ba"] {
            assert_eq!(blocked(&c, id, &names).await, either, "{step}: {id}");
        }
    }
}

/// `@@||name^$all` and `@@||name/` lift the blocks written as they are, in their own feed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_exception_lifts_the_block_of_its_form() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    let options = json!({"format_options": {"all_as_dns": true}});
    let text = "||tracker.example^$all\n@@||ok.tracker.example^$all\n||ads.example.com/\n\
                @@||ok.ads.example.com/\n||same.example^$all\n@@||same.example^$all\n";
    lists.set_as(&c, "all", text, options).await;
    lists.set(&c, "other", "||x.ok.tracker.example^\n").await;
    bundle(&c, "fb", &[("all", "hot"), ("other", "hot")]).await;
    let names = [
        ("tracker.example", true),
        ("ok.tracker.example", false),
        ("x.ok.tracker.example", true),
        ("ads.example.com", true),
        ("ok.ads.example.com", false),
        ("same.example", false),
    ];
    let ask: Vec<&str> = names.iter().map(|n| n.0).collect();
    let want: Vec<bool> = names.iter().map(|n| n.1).collect();
    assert_eq!(blocked(&c, "fb", &ask).await, want);
}

/// An exception written like a hostname glob lifts it in its own list, and an incremental build follows
/// the exception as a fresh bundle does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_exception_lifts_the_hostname_glob_of_its_text() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    let options = json!({"format_options": {"domains_as": "subdomains"}});
    let (block, other) = ("ads*.example.com\nads*.bücher.de\n", "ads*.example.com\n");
    lists.set_as(&c, "globs", block, options).await;
    lists.set(&c, "other", "||x.example^\n").await;
    let feeds = [("globs", "hot"), ("other", "hot")];
    bundle(&c, "inc", &feeds).await;
    let names = [
        "ads1.example.com",
        "x.ads1.example.com",
        "ads1.xn--bcher-kva.de",
        "ad.example.com",
    ];
    let lifting = format!("{block}@@ads*.example.com\n");
    for (step, (list, text, want)) in [
        ("globs", block, [true, true, true, false]),
        ("globs", &lifting, [false, false, true, false]),
        ("other", other, [true, false, true, false]),
        ("other", "||x.example^\n", [false, false, true, false]),
        ("globs", block, [true, true, true, false]),
    ]
    .into_iter()
    .enumerate()
    {
        lists.set(&c, list, text).await;
        let fresh = format!("new{step}");
        bundle(&c, &fresh, &feeds).await;
        for id in ["inc", &fresh] {
            assert_eq!(blocked(&c, id, &names).await, want, "{step}: {id}");
            assert!(left_out(&c, id).await.is_empty(), "{step}: {id}");
        }
    }
}

/// A list's exceptions for names only `literal_punycode` takes work like others: at the block's own name
/// and below a block, which then carries the name to the edge.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_literal_punycode_name_is_exempt_from_its_lists_blocks() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    let ace = "xn--2022kirazhesapavantajlari-1p5o";
    let text = format!(
        "||example.com^\n@@||{ace}.example.com^\n||{ace}.example.net^\n@@||{ace}.example.net^\n\
         ||example.org^\n@@||{ace}.example.org^|\n"
    );
    let options = json!({"format_options": {"literal_punycode": true}});
    lists.set_as(&c, "ace", &text, options).await;
    bundle(&c, "of", &[("ace", "hot")]).await;
    let of = |zone: &str| format!("{ace}.example.{zone}");
    let (com, net, org) = (of("com"), of("net"), of("org"));
    let below = format!("www.{com}");
    let names = [
        "example.com",
        &com,
        &below,
        &net,
        &org,
        "example.org",
        "www.example.org",
    ];
    assert_eq!(
        blocked(&c, "of", &names).await,
        [true, false, false, false, false, true, true]
    );
}

/// An `@@||name^|` line that stays one (no known suffix) over a name only `literal_punycode` takes doesn't stop the bundle: another
/// feed's new block is published.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ordinary_exception_leaves_the_bundle_building() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    let ace = "xn--2022kirazhesapavantajlari-1p5o.example.lan";
    let options = json!({"format_options": {"literal_punycode": true}});
    lists
        .set_as(&c, "ace", &format!("||{ace}^\n@@||example.lan^|\n"), options)
        .await;
    lists.set(&c, "other", "||first.example^\n").await;
    bundle(&c, "of", &[("ace", "hot"), ("other", "hot")]).await;
    let unusual = format!("x!.{ace}");
    let names = [ace, &unusual, "first.example", "second.example"];
    assert_eq!(blocked(&c, "of", &names).await, [false, true, true, false]);
    lists.set(&c, "other", "||second.example^\n").await;
    assert_eq!(blocked(&c, "of", &names).await, [false, true, false, true]);
}

/// `$badfilter` rules of addresses and CIDR blocks by themselves, and exceptions of addresses in brackets, lift
/// the blocks written so in their own list, in an incremental build as in a fresh one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_exception_lifts_addresses_as_they_are_written() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    let (block, same) = (
        "192.0.2.0/24\n198.51.100.1\n[2001:db8::1]\n||192.0.2.7^\n",
        "192.0.2.1\n",
    );
    lists.set(&c, "own", block).await;
    lists.set(&c, "other", "||x.example^\n").await;
    let feeds = [("own", "hot"), ("other", "hot")];
    bundle(&c, "inc", &feeds).await;
    let names = [
        "192.0.2.1",
        "192.0.2.7",
        "192.0.2.77",
        "198.51.100.1",
        "2001:db8::1",
    ];
    let exempt = format!("{block}@@[2001:db8::1]\n");
    let cancel = format!("{block}192.0.2.0/24$badfilter\n198.51.100.1$badfilter\n");
    for (step, (list, text, want)) in [
        ("own", block, [true; 5]),
        ("own", &exempt, [true, true, true, true, false]),
        ("other", same, [true, true, true, true, false]),
        ("own", &cancel, [true, true, false, false, true]),
        ("other", "||x.example^\n", [false, true, false, false, true]),
        ("own", block, [true; 5]),
    ]
    .into_iter()
    .enumerate()
    {
        lists.set(&c, list, text).await;
        let fresh = format!("new{step}");
        bundle(&c, &fresh, &feeds).await;
        for id in ["inc", &fresh] {
            assert_eq!(blocked(&c, id, &names).await, want, "{step}: {id}");
        }
    }
}

/// Explain names a feed's exception for an address of a range, when no keyed rule matches it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn explain_applies_an_address_exception_beside_a_range() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    lists
        .set(
            &c,
            "la",
            "192.0.2.0/24\n@@||192.0.2.7^|\n@@|192.0.2.9^|\n||zzz.test^\n",
        )
        .await;
    bundle(&c, "ea", &[("la", "hot")]).await;
    for (address, blocks) in [("192.0.2.7", false), ("192.0.2.8", true), ("192.0.2.9", false)] {
        assert_eq!(blocked(&c, "ea", &[address]).await, [blocks], "{address}");
        let (_, e) = get(&c, &format!("/bundles/ea/explain?name={address}")).await;
        let want = if blocks { "block" } else { "exception" };
        assert_eq!(e["outcome"], want, "{address}: {e}");
    }
}

/// Explain names the feeds in which a new block of the name, `||name^`, would do nothing: the
/// feed's own exceptions and `$badfilter` rules that are in force, as adding the line shows.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn explain_says_where_a_new_block_would_be_cancelled() {
    let c = start_core(Some(json!({"web": {"tls": "off"}}))).await;
    let line = "||ads.example.com^";
    let cases = [
        ("own", "@@||ads.example.com^", true),
        ("parent", "@@||example.com^", true),
        ("pattern", "@@||ads*.example.com^", true),
        ("apex", "@@|ads.example.com^|", true),
        ("child", "@@||www.ads.example.com^", false),
        (
            "off",
            "@@||ads.example.com^\n@@||ads.example.com^$badfilter",
            false,
        ),
        ("block-off", "||ads.example.com^$badfilter", true),
        ("rewrite", "@@||ads.example.com^$dnsrewrite", false),
    ];
    for (id, text, _) in cases {
        manual_feed(&c, id, json!({})).await;
        save(&c, id, &format!("{text}\n")).await;
    }
    let feeds: Vec<(&str, &str)> = cases.iter().map(|(id, _, _)| (*id, "hot")).collect();
    bundle(&c, "all", &feeds).await;
    let path = "/bundles/all/explain?name=ads.example.com";
    let (_, e) = get(&c, path).await;
    let mut said: Vec<&str> = e["block_cancelled_in"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f.as_str().unwrap())
        .collect();
    said.sort_unstable();
    let mut want: Vec<&str> = cases.iter().filter(|c| c.2).map(|c| c.0).collect();
    want.sort_unstable();
    assert_eq!(said, want, "{e}");

    // Of a parent's block, only what cancels it for the name counts.
    let (_, e) = get(
        &c,
        "/bundles/all/explain?name=www.ads.example.com&block=ads.example.com",
    )
    .await;
    let said = e["block_cancelled_in"].as_array().unwrap();
    assert!(
        said.contains(&json!("child")) && !said.contains(&json!("apex")),
        "{e}"
    );

    let (st, e) = get(
        &c,
        "/bundles/all/explain?name=www.ads.example.com&block=s.example.com",
    )
    .await;
    assert_eq!(st.as_u16(), 400, "{e}");

    // The answer is what adding the line to each feed does.
    for (id, text, _) in cases {
        save(&c, id, &format!("{text}\n{line}\n")).await;
    }
    let (_, e) = get(&c, path).await;
    for (id, _, cancelled) in cases {
        let role = e["matches"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["feed"] == id && m["rule"] == line)
            .map(|m| m["role"].clone());
        assert_eq!(role.unwrap()["overridden"].is_null(), !cancelled, "{id}: {e}");
    }

    // An allow bundle blocks nothing, and an address is no name to block.
    put_entity(
        &c,
        "bundles",
        "ok",
        json!({"id": "ok", "name": "ok", "purpose": "allow", "feeds": [{"feed": "own"}]}),
    )
    .await;
    for path in [
        "/bundles/ok/explain?name=ads.example.com",
        "/bundles/all/explain?name=192.0.2.1",
    ] {
        let (_, e) = get(&c, path).await;
        assert_eq!(e["block_cancelled_in"], json!([]), "{path}: {e}");
    }
}

/// The feeds of an allow bundle act as one list, so a `$badfilter` rule of any of them cancels a new allow
/// line of its text: explain names it, and says what adding the line then does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn explain_names_what_cancels_a_new_allow() {
    let c = start_core(Some(json!({"web": {"tls": "off"}}))).await;
    manual_feed(&c, "mine", json!({})).await;
    manual_feed(&c, "other", json!({})).await;
    let feeds = json!([{"feed": "mine"}, {"feed": "other"}]);
    let ok = json!({"id": "ok", "name": "ok", "purpose": "allow", "feeds": feeds});
    put_entity(&c, "bundles", "ok", ok).await;
    let cancelled = "@@||ads.example.com^$badfilter";
    for (other, query, line, cancels) in [
        (cancelled, "name=ads.example.com", "@@||ads.example.com^", true),
        (
            cancelled,
            "name=www.ads.example.com&block=ads.example.com",
            "@@||ads.example.com^",
            true,
        ),
        (
            cancelled,
            "name=www.ads.example.com",
            "@@||www.ads.example.com^",
            false,
        ),
        // Another text: the bundle's block lines allow too, but this is not one.
        (
            "||ads.example.com^$badfilter",
            "name=ads.example.com",
            "@@||ads.example.com^",
            false,
        ),
        (
            "@@||ads.example.com^$badfilter,dnstype=AAAA",
            "name=ads.example.com",
            "@@||ads.example.com^",
            false,
        ),
        (
            "@@||ads.example.com^$badfilter,dnstype=AAAA",
            "name=ads.example.com&qtype=AAAA",
            "@@||ads.example.com^",
            true,
        ),
        // `$denyallow` keeps the names it lists.
        (
            "@@||ads.example.com^$badfilter,denyallow=ads.example.*",
            "name=ads.example.com",
            "@@||ads.example.com^",
            false,
        ),
        // Of another text, though it matches the name too.
        (
            "@@||ads*.example.com^$badfilter",
            "name=ads.example.com",
            "@@||ads.example.com^",
            false,
        ),
        // An exception allows in an allow bundle, as every line.
        (
            "@@||ads.example.com^$important",
            "name=ads.example.com",
            "@@||ads.example.com^",
            false,
        ),
        (
            "@@||192.0.2.1^$badfilter",
            "name=192.0.2.1",
            "@@||192.0.2.1^",
            true,
        ),
    ] {
        save(&c, "mine", "||unrelated.example^\n").await;
        save(&c, "other", &format!("! a comment\n{other}\n")).await;
        let path = format!("/bundles/ok/explain?{query}");
        let (_, e) = get(&c, &path).await;
        let want = match cancels {
            true => json!([{"feed": "other", "rule": other, "line": 2}]),
            false => json!([]),
        };
        assert_eq!(e["allow_cancelled_by"], want, "{other}: {e}");
        save(&c, "mine", &format!("{line}\n")).await;
        let (_, e) = get(&c, &path).await;
        assert_eq!(e["outcome"] == "allow", !cancels, "{other}: {e}");
    }

    // Only those that cancel it for the query are named.
    let both = "@@||ads.example.com^$badfilter,dnstype=A\n@@||ads.example.com^$badfilter,dnstype=AAAA\n";
    save(&c, "other", both).await;
    let (_, e) = get(&c, "/bundles/ok/explain?name=ads.example.com&qtype=AAAA").await;
    let named = e["allow_cancelled_by"].as_array().unwrap();
    assert_eq!(
        named.iter().map(|r| &r["line"]).collect::<Vec<_>>(),
        [&json!(2)],
        "{e}"
    );

    // A type the edge logs by its number.
    let (_, e) = get(&c, "/bundles/ok/explain?name=ads.example.com&qtype=TYPE1234").await;
    assert_eq!(e["allow_cancelled_by"], json!([]), "{e}");

    // A block bundle's feeds don't cancel each other's rules.
    bundle(&c, "all", &[("mine", "hot"), ("other", "hot")]).await;
    let (_, e) = get(&c, "/bundles/all/explain?name=192.0.2.1").await;
    assert_eq!(e["allow_cancelled_by"], json!([]), "{e}");
}

/// A profile that checks every answer still blocks a query for what its answer points to, also after an
/// allow for the name asked for, unless the allow covers that value too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn explain_says_whether_a_new_allow_leaves_the_answer() {
    let c = start_core(Some(json!({"web": {"tls": "off"}}))).await;
    manual_feed(&c, "mine", json!({})).await;
    save(&c, "mine", "||unrelated.example^\n").await;
    for (id, purpose) in [("ok", "allow"), ("no", "block")] {
        let feeds = json!([{"feed": "mine"}]);
        let def = json!({"id": id, "name": id, "purpose": purpose, "feeds": feeds});
        put_entity(&c, "bundles", id, def).await;
    }
    for (id, checks) in [("every", json!("all")), ("skip", json!("skip_after_allow"))] {
        let def = json!({"id": id, "name": id, "allow": ["ok"], "block": [], "response_checks": checks});
        put_entity(&c, "profiles", id, def).await;
    }
    for (bundle, query, want) in [
        ("ok", "profile=every&answer=tracker.example", true),
        ("ok", "profile=every&answer=192.0.2.1", true),
        ("ok", "profile=every&answer=cdn.shop.example.", false),
        ("ok", "profile=skip&answer=tracker.example", false),
        ("ok", "profile=gone&answer=tracker.example", false),
        ("ok", "profile=every", false),
        ("no", "profile=every&answer=tracker.example", false),
    ] {
        let (_, e) = get(
            &c,
            &format!("/bundles/{bundle}/explain?name=shop.example&{query}"),
        )
        .await;
        assert_eq!(e["allow_leaves_answer"], want, "{bundle} {query}: {e}");
    }
    let parent = "/bundles/ok/explain?name=www.shop.example&profile=every&answer=cdn.shop.example";
    for (block, want) in [("shop.example", false), ("www.shop.example", true)] {
        let (_, e) = get(&c, &format!("{parent}&block={block}")).await;
        assert_eq!(e["allow_leaves_answer"], want, "{block}: {e}");
    }
}

/// The rules of `bundle`'s open `broad_block` alerts.
async fn broad(c: &Core, bundle: &str) -> Vec<String> {
    let open = open_alerts(c, "broad_block", bundle).await;
    let mut rules: Vec<String> = open
        .iter()
        .map(|a| a.details["rule"].as_str().unwrap().to_string())
        .collect();
    rules.sort();
    rules
}

/// Saves `text` as manual feed `id`'s file with a review of its broad blocks: the rules a refusal
/// names, each with its line, or none once saved and read.
async fn reviewed(c: &Core, id: &str, text: &str) -> Vec<(String, Option<i64>)> {
    let before = runs(c, id).await;
    let (_, file) = get(c, &format!("/feeds/{id}/file")).await;
    let version = file["version"].as_str().unwrap();
    let path = format!("/feeds/{id}/file?review_broad=true&base_version={version}");
    let r = ui(c, reqwest::Method::PUT, &path)
        .header("content-type", "text/plain")
        .body(text.to_string())
        .send()
        .await
        .unwrap();
    let (st, v): (_, Value) = (r.status().as_u16(), r.json().await.unwrap());
    if st == 200 {
        save_ran(c, id, before).await;
        return Vec::new();
    }
    assert_eq!(v["error"]["code"], "broad_blocks_review", "{st} {v}");
    let rules = v["error"]["details"]["rules"].as_array().unwrap();
    rules
        .iter()
        .map(|r| (r["rule"].as_str().unwrap().to_string(), r["line"].as_i64()))
        .collect()
}

/// A broad block that its feed's own exceptions cancel whole isn't in force: it raises no alert, and
/// a manual save that takes the exception away, or cancels it, is one to review. An exception for
/// part of the block changes neither.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_broad_block_its_feed_exempts_is_reviewed_when_that_ends() {
    let c = crate::common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    manual_feed(&c, "mf", json!({})).await;
    manual_feed(&c, "ma", json!({"modes": {"dns": {"mode": "aggregate"}}})).await;
    bundle(&c, "mb", &[("mf", "hot")]).await;
    bundle(&c, "ab", &[("ma", "hot")]).await;
    let blocks = "||ads.example^\n||com^\n||co.uk^\n";
    let part = format!("{blocks}@@||shop.com^\n@@.co.uk^\n");
    let whole = format!("{part}@@||com^\n@@|co.uk^\n");
    let all = vec![("||com^".to_string(), Some(2)), ("||co.uk^".to_string(), Some(3))];
    save(&c, "mf", &whole).await;
    let names = ["x.com", "co.uk", "x.co.uk"];
    assert_eq!(blocked(&c, "mb", &names).await, [false; 3]);
    assert!(broad(&c, "mb").await.is_empty());
    let suffixes = async || get(&c, "/bundles/mb/public-suffixes?feed=mf").await.1["total"].clone();
    assert_eq!(suffixes().await, 0);
    // The rest of the exceptions goes, or a `$badfilter` cancels it.
    assert_eq!(reviewed(&c, "mf", &part).await, all);
    let cancelled = format!("{whole}@@||com^$badfilter\n");
    assert_eq!(reviewed(&c, "mf", &cancelled).await, all[..1]);
    assert_eq!(blocked(&c, "mb", &names).await, [false; 3]);
    // An edit elsewhere isn't held up.
    let more = format!("{whole}||more.example^\n");
    assert!(reviewed(&c, "mf", &more).await.is_empty());
    save(&c, "mf", &part).await;
    assert_eq!(blocked(&c, "mb", &names).await, [true, true, false]);
    assert_eq!(broad(&c, "mb").await, ["||com^"]);
    assert_eq!(suffixes().await, 1);
    // Those blocks are in force already: losing an exception for part of one raises nothing more.
    let com = open_alerts(&c, "broad_block", "mb").await;
    let com = com.iter().find(|a| a.details["rule"] == "||com^").unwrap();
    let r = ui(&c, reqwest::Method::POST, &format!("/alerts/{}/resolve", com.id))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.status());
    assert!(reviewed(&c, "mf", blocks).await.is_empty());
    build(&c, "mb").await.unwrap();
    assert!(broad(&c, "mb").await.is_empty());
    // Exempt again, then not.
    save(&c, "mf", &whole).await;
    build(&c, "mb").await.unwrap();
    assert!(broad(&c, "mb").await.is_empty());
    assert_eq!(suffixes().await, 0);
    save(&c, "mf", &format!("{whole}@@||com^$badfilter\n")).await;
    build(&c, "mb").await.unwrap();
    assert_eq!(broad(&c, "mb").await, ["||com^"]);

    // A feed that keeps the rules its file drops keeps the exception and the block too.
    save(&c, "ma", "||com^\n@@||com^\n").await;
    assert!(reviewed(&c, "ma", "||com^\n||a.example^\n").await.is_empty());
    let found = reviewed(&c, "ma", "||b.example^\n@@||com^$badfilter\n").await;
    assert_eq!(found, [("||com^".to_string(), None)]);
}

/// Blocks that an exception no longer cancels are counted beside those the feed gains, each once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocks_back_in_force_are_counted_once() {
    let c = crate::common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    manual_feed(&c, "mf", json!({})).await;
    bundle(&c, "mb", &[("mf", "hot")]).await;
    let mut text = String::from("||z.ck^\n");
    for i in 0..12_000 {
        writeln!(text, "||n{i}.ck^").unwrap();
    }
    // Nor does it matter that a `$badfilter` rule on each new block goes too.
    let cancelled = text.replace("^\n", "^$badfilter\n");
    save(
        &c,
        "mf",
        &format!(
            "||z.ck^\n@@||ck^\n{}",
            cancelled.replace("||z.ck^$badfilter\n", "")
        ),
    )
    .await;
    build(&c, "mb").await.unwrap();
    let suffixes = async || get(&c, "/bundles/mb/public-suffixes?feed=mf").await.1["total"].clone();
    assert_eq!(suffixes().await, 0);
    save(&c, "mf", &text).await;
    build(&c, "mb").await.unwrap();
    assert_eq!(suffixes().await, 12_001);
}

/// A review of more broad rules than it holds says that there may be more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_review_of_too_many_rules_says_so() {
    let c = crate::common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    manual_feed(&c, "mf", json!({})).await;
    bundle(&c, "mb", &[("mf", "hot")]).await;
    save(&c, "mf", "||ads.example^\n").await;
    let review = async |text: String| {
        let version = get(&c, "/feeds/mf/file").await.1["version"]
            .as_str()
            .unwrap()
            .to_string();
        let path = format!("/feeds/mf/file?review_broad=true&base_version={version}");
        let put = ui(&c, reqwest::Method::PUT, &path).header("content-type", "text/plain");
        let put = put.timeout(std::time::Duration::from_secs(120)).body(text);
        let v: Value = put.send().await.unwrap().json().await.unwrap();
        assert_eq!(v["error"]["code"], "broad_blocks_review", "{v}");
        v["error"]["details"].clone()
    };
    let few = review("||n1.ck^\n||n2.ck^\n".into()).await;
    assert_eq!((&few["total"], &few["more"]), (&json!(2), &json!(false)), "{few}");
    // Exceptions have a limit of their own.
    let mut text = String::from("||net^\n||com^\n");
    for i in 0..90_000 {
        writeln!(text, "@@||n{i}.example^").unwrap();
    }
    let excepted = review(text + "@@||com^\n").await;
    assert_eq!(
        (&excepted["total"], &excepted["more"]),
        (&json!(1), &json!(false)),
        "{excepted}"
    );
    assert_eq!(excepted["rules"][0]["rule"], "||net^");
    // The conditions count too.
    let clients: Vec<String> = (0..100).map(|i| format!("c{i:04}")).collect();
    let mut text = String::new();
    for i in 0..30_000 {
        writeln!(text, "||n{i}.ck^$client={}", clients.join("|")).unwrap();
    }
    let many = review(text).await;
    assert_eq!(many["more"], true);
    let total = many["total"].as_u64().unwrap();
    assert!((1_000..30_000).contains(&total), "{total}");
    assert_eq!(many["rules"][0]["line"], 1);
}

/// A file saved to a disabled manual feed is read once the feed is enabled, and nothing asks then: its
/// broad blocks are reviewed at the save. The same file still saves without a review.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_broad_block_saved_to_a_disabled_feed_is_reviewed() {
    let c = crate::common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    manual_feed(&c, "mf", json!({})).await;
    bundle(&c, "mb", &[("mf", "hot")]).await;
    save(&c, "mf", "||ads.example^\n").await;
    manual_feed(&c, "mf", json!({"enabled": false})).await;
    let file = async || get(&c, "/feeds/mf/file").await.1;
    let put = async |query: &str, text: &str| {
        let version = file().await["version"].as_str().unwrap().to_string();
        let path = format!("/feeds/mf/file?base_version={version}{query}");
        let r = ui(&c, reqwest::Method::PUT, &path)
            .header("content-type", "text/plain")
            .body(text.to_string())
            .send()
            .await
            .unwrap();
        (r.status().as_u16(), r.json::<Value>().await.unwrap())
    };
    let review = "&review_broad=true";
    // Cancelled in the same file: nothing to ask.
    let (st, v) = put(review, "||ads.example^\n||com^\n@@||com^\n").await;
    assert_eq!(st, 200, "{v}");

    let text = "||ads.example^\n||com^\n";
    let stored = file().await;
    let (st, v) = put(review, text).await;
    assert_eq!(
        (st, &v["error"]["code"]),
        (409, &json!("broad_blocks_review")),
        "{v}"
    );
    let details = &v["error"]["details"];
    assert_eq!(details["total"], 1, "{v}");
    assert_eq!(details["rules"][0]["rule"], "||com^", "{v}");
    assert_eq!(details["rules"][0]["line"], 2, "{v}");
    assert_eq!(file().await, stored, "nothing is stored");

    let (st, v) = put("", text).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(blocked(&c, "mb", &["x.com"]).await, [false], "not read yet");
    let before = runs(&c, "mf").await;
    manual_feed(&c, "mf", json!({"enabled": true})).await;
    save_ran(&c, "mf", before).await;
    assert_eq!(blocked(&c, "mb", &["x.com"]).await, [true]);
    assert_eq!(broad(&c, "mb").await, ["||com^"]);
}

/// The same alerts for a downloaded list, and the review of a bundle that gains one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_downloaded_broad_block_alerts_only_while_no_exception_cancels_it() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    lists.set(&c, "la", "||com^\n@@||com^\n").await;
    lists.set(&c, "lb", "||net^\n@@||a.net^\n").await;
    bundle(&c, "db", &[("la", "hot")]).await;
    build(&c, "db").await.unwrap();
    assert!(broad(&c, "db").await.is_empty());
    lists.set(&c, "la", "||com^\n@@||other.example^\n").await;
    build(&c, "db").await.unwrap();
    assert_eq!(broad(&c, "db").await, ["||com^"]);
    lists.set(&c, "la", "||com^\n@@||com^\n").await;
    build(&c, "db").await.unwrap();
    assert!(broad(&c, "db").await.is_empty());
    // Another feed's exception cancels nothing.
    bundle(&c, "nb", &[]).await;
    let gains = json!({"id": "nb", "name": "nb", "feeds": [{"feed": "la"}, {"feed": "lb"}]});
    let (st, v) = try_put(&c, "/bundles/nb?review_broad=true", gains).await;
    assert_eq!(st, 409, "{v}");
    let details = &v["error"]["details"];
    assert_eq!(details["total"], 1, "{v}");
    assert_eq!(details["rules"][0]["rule"], "||net^", "{v}");
}

/// More exceptions than a block carries are reported only where the feed has such a block.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exceptions_past_the_cap_are_reported_where_a_block_has_them() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    let globs = |name: &str| -> String {
        (0..=picket_rules::exclusion::MAX_EXCLUSIONS)
            .map(|i| format!("@@||api{i}*.{name}^|\n"))
            .collect()
    };
    let (names, octets) = (globs("example.com"), globs("2.1"));
    // The first exempts ordinary blocks below the name, so that only important ones have too many.
    let important = format!("@@||example.com^\n{}", names.replace("^|\n", "^|$important\n"));
    let bad = "||www.example.com^\n||www.example.com^$badfilter\n";
    for (feed, globs, blocks, want) in [
        ("names", &names, "||other.test^\n", 0),
        ("names", &names, "||www.example.com^\n||other.test^\n", 1),
        ("names", &names, "|www.example.com^\n||other.test^\n", 1),
        // An exception for its own name exempts the block however many wildcards there are.
        (
            "names",
            &names,
            "|www.example.com^\n@@|www.example.com^\n||other.test^\n",
            0,
        ),
        ("names", &names, bad, 0),
        (
            "important",
            &important,
            "|www.example.com^$important\n||other.test^\n",
            1,
        ),
        (
            "important",
            &important,
            "||www.example.com^$important\n||other.test^\n",
            1,
        ),
        ("octets", &octets, "||other.test^\n", 0),
        ("octets", &octets, "||x.2.1^\n", 1),
    ] {
        lists.set(&c, feed, &format!("{blocks}{globs}")).await;
        bundle(&c, "mb", &[(feed, "hot")]).await;
        let head = build(&c, "mb").await.unwrap();
        let sql = format!("SELECT left_out FROM bundle_versions WHERE head_id = '{head}'");
        assert_eq!(count(&c, sql).await, want, "{blocks}");
        let alerts = open_alerts(&c, "bundle_guardrail", "mb").await;
        assert_eq!(alerts.len() as i64, want, "{blocks}: {alerts:?}");
        let blocks_name = blocks.contains("www.") && !blocks.contains("@@") && !blocks.contains("$badfilter");
        assert_eq!(
            blocked(&c, "mb", &["www.example.com"]).await,
            [blocks_name],
            "{blocks}"
        );
        for a in alerts {
            assert!(
                a.title
                    .contains("blocks at or below 1 name(s) have more than the 1024 one takes"),
                "{}",
                a.title
            );
        }
    }
}

/// What a bundle reports of the exceptions it leaves out: its rows, their number as its version
/// has it, and its open alerts, without the bundle's own name.
async fn report(c: &Core, bundle: &str) -> Value {
    let head = build(c, bundle).await.unwrap();
    let sql =
        format!("SELECT left_out FROM bundle_versions WHERE bundle_id = '{bundle}' AND head_id = '{head}'");
    let mut alerts: Vec<Value> = open_alerts(c, "bundle_guardrail", bundle)
        .await
        .into_iter()
        .map(|a| {
            let text = json!([a.dedupe_key, a.title, a.severity, a.details]).to_string();
            serde_json::from_str(&text.replace(bundle, "BUNDLE")).unwrap()
        })
        .collect();
    alerts.sort_by_key(Value::to_string);
    json!({"rows": left_out(c, bundle).await, "left_out": count(c, sql).await, "alerts": alerts})
}

/// After an update of a list, an incremental build reports the exceptions left out as a fresh bundle
/// of the same lists does; what it reports of the other list stands.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_incremental_build_reports_what_a_fresh_one_does() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    let cond = "||cond.example^\n@@||cond.example^$dnstype=A\n@@/^never\\.test$/\n";
    lists
        .set(&c, "other", &format!("/^ads/\n@@||*.2.1^|\n{cond}"))
        .await;
    let ads = "/^ads/\n||x.example^\n@@||*.2.1^|\n";
    let pixel = "||pixel.example^\n||one.test^\n||two.test^\n@@/pixel\\./\n";
    let cases = [
        (
            "cancelled",
            cond,
            format!("{cond}@@||cond.example^$badfilter\n"),
            0,
        ),
        ("block gone", ads, ads.replace("/^ads/\n", ""), 0),
        ("block cancelled", ads, format!("{ads}/^ads/$badfilter\n"), 0),
        ("another block gone", pixel, pixel.replace("||two.test^\n", ""), 1),
        ("a block more", pixel, format!("{pixel}||three.test^\n"), 1),
        (
            "own block gone",
            pixel,
            pixel.replace("||pixel.example^\n", ""),
            1,
        ),
        (
            "exception back",
            &format!("{cond}@@||cond.example^$badfilter\n"),
            cond.into(),
            1,
        ),
    ];
    for (i, (what, before, after, rows)) in cases.iter().enumerate() {
        let list = format!("l{i}");
        lists.set(&c, &list, before).await;
        let feeds = [(list.as_str(), "hot"), ("other", "hot")];
        for (id, feeds) in [("inc", &feeds[..]), ("one", &feeds[..1])] {
            bundle(&c, &format!("{id}{i}"), feeds).await;
            build(&c, &format!("{id}{i}")).await.unwrap();
        }
        lists.set(&c, &list, after).await;
        for (id, feeds) in [("inc", &feeds[..]), ("one", &feeds[..1])] {
            let got = report(&c, &format!("{id}{i}")).await;
            let fresh = format!("new-{id}{i}");
            bundle(&c, &fresh, feeds).await;
            assert_eq!(got, report(&c, &fresh).await, "{what}: {id}");
            if id == "one" {
                assert_eq!(got["left_out"], *rows, "{what}");
            }
        }
    }
    // With its last unsupported exception gone, the bundle can be a lookup exclusion.
    let provider = json!({
        "id": "lp", "name": "LP", "module": "http_json", "recheck": {"enabled": false},
        "scope": {"exclude_bundles": ["one0"]},
        "config": {"url": "https://lookup.example/{domain}", "verdict": {"path": "$.risk", "block_if": ">= 7"}},
    });
    let r = ui(&c, reqwest::Method::POST, "/lookup-providers")
        .json(&provider)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 201, "{}", r.text().await.unwrap());
}

/// The warning on a scan that left something unchecked stands while the feed it left it in hasn't been
/// scanned in full, whichever other feed a build scans. After a skipped scan every feed is due, even
/// with its warning deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_feeds_unchecked_exceptions_are_kept_in_mind() {
    use picket_core::compiler::guard::{BELOW_PER_CANCELLER, MAX_CANCELLERS, incomplete_key};
    let lists = Lists::start().await;
    let c = lists.core().await;
    let warns = async |bundle: &str, key: &str| {
        let open = open_alerts(&c, "bundle_guardrail", bundle).await;
        open.into_iter().find(|a| a.dedupe_key == key)
    };
    let small = "||cond.example^\n@@||cond.example^$dnstype=A\n";
    // Lines that stay, so that no update drops too much of a list.
    let kept: String = (0..300).map(|i| format!("@@||e{i}.test^\n")).collect();
    let names: String = (0..=BELOW_PER_CANCELLER)
        .map(|i| format!("||k{i}.example.org^\n"))
        .collect();
    let wide = format!("{kept}@@||example.org^$dnstype=A\n");
    lists.set(&c, "la", &format!("{wide}{names}")).await;
    lists.set(&c, "lb", small).await;
    bundle(&c, "xb", &[("la", "hot"), ("lb", "hot")]).await;
    build(&c, "xb").await.unwrap();
    let cut = incomplete_key("xb");
    assert!(warns("xb", &cut).await.is_some());
    for text in ["||cond.example^\n||more.example^\n", small] {
        lists.set(&c, "lb", text).await;
        build(&c, "xb").await.unwrap();
        assert!(warns("xb", &cut).await.is_some(), "{text}");
    }
    lists.set(&c, "la", &format!("{wide}||k0.example.org^\n")).await;
    build(&c, "xb").await.unwrap();
    assert!(warns("xb", &cut).await.is_none());
    assert_eq!(left_out(&c, "xb").await.len(), 2);

    // Too many exceptions: none is scanned, and what the other list holds isn't known.
    let many: String = (0..=MAX_CANCELLERS)
        .map(|i| format!("@@||e{i}.test^\n"))
        .collect();
    lists.set(&c, "lc", &many).await;
    bundle(&c, "yb", &[("lc", "hot"), ("lb", "hot")]).await;
    build(&c, "yb").await.unwrap();
    assert!(left_out(&c, "yb").await.is_empty());
    let skipped = warns("yb", &aggregate_key("yb", "cancel_scan")).await.unwrap();
    let path = format!("/alerts/{}", skipped.id);
    let r = ui(&c, reqwest::Method::DELETE, &path).send().await.unwrap();
    assert!(r.status().is_success(), "{}", r.status());
    lists.set(&c, "lc", &kept).await;
    build(&c, "yb").await.unwrap();
    assert_eq!(left_out(&c, "yb").await.len(), 1);
}

/// With more `$badfilter` rules than the scan reads it can't tell which blocks they remove, and says so
/// until there are fewer, whichever other feed a build scans.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn too_many_badfilter_rules_leave_the_check_incomplete() {
    use picket_core::compiler::guard::{MAX_CANCELLERS, incomplete_key};
    let lists = Lists::start().await;
    let c = lists.core().await;
    let reasons = async || {
        let open = open_alerts(&c, "bundle_guardrail", "zb").await;
        let cut = open.into_iter().find(|a| a.dedupe_key == incomplete_key("zb"));
        cut.map(|a| a.details["reasons"].clone())
    };
    let kept: String = (0..300).map(|i| format!("||e{i}.test^$badfilter\n")).collect();
    let own = "||gone.example^\n||gone.example^$badfilter\n@@/^gone\\.example$/\n";
    let many: String = (300..=MAX_CANCELLERS)
        .map(|i| format!("||e{i}.test^$badfilter\n"))
        .collect();
    lists.set(&c, "la", &format!("{own}{kept}{many}")).await;
    lists.set(&c, "lb", "||more.example^\n").await;
    bundle(&c, "zb", &[("la", "hot"), ("lb", "hot")]).await;
    build(&c, "zb").await.unwrap();
    assert_eq!(reasons().await, Some(json!(["badfilter_cap"])));
    lists
        .set(
            &c,
            "lb",
            "||more.example^\n||cond.example^\n@@||cond.example^$dnstype=A\n",
        )
        .await;
    build(&c, "zb").await.unwrap();
    assert!(reasons().await.is_some(), "the first list is as it was");
    lists.set(&c, "la", &format!("{own}{kept}")).await;
    build(&c, "zb").await.unwrap();
    assert_eq!(reasons().await, None);
    assert_eq!(
        left_out(&c, "zb").await.len(),
        1,
        "only the second list's exception"
    );
}

/// Exceptions meet the block patterns over several steps, and count what they meet in each.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exceptions_meet_every_page_of_block_patterns() {
    use picket_core::compiler::guard::PATTERNS_PER_STEP;
    let lists = Lists::start().await;
    let c = lists.core().await;
    let n = 4 * PATTERNS_PER_STEP + 1;
    let blocks: String = (0..n).map(|i| format!("||ads{i:04}*.example^\n")).collect();
    let last = format!("@@|ads{:04}.example^", n - 1);
    let text = format!(
        "{blocks}@@/^ads/\n@@|ads0000.example^\n{last}\n@@||other.test^\n\
                        com.example.org^\n@@||example.org^\n"
    );
    lists.set(&c, "lp", &text).await;
    bundle(&c, "pb", &[("lp", "hot")]).await;
    build(&c, "pb").await.unwrap();
    let found = left_out(&c, "pb").await;
    let counts: BTreeMap<&str, u64> = found
        .iter()
        .map(|(rule, v)| (rule.as_str(), v["cancelled"].as_u64().unwrap()))
        .collect();
    // The last pair is a pattern whose text reads as a key below the exception's.
    let want = [
        ("@@/^ads/", n as u64 + 1),
        ("@@|ads0000.example^", 1),
        (&last, 1),
        ("@@||example.org^", 1),
    ];
    assert_eq!(counts, BTreeMap::from(want));
    assert!(found.values().all(|v| v["exhaustive"] == true), "{found:?}");
    assert_eq!(found[&last]["own_name"], true);
    assert_eq!(
        found[&last]["sample"][0],
        format!("||ads{:04}*.example^ (lp)", n - 1)
    );
}

/// In a bundle that acts as one list, a rewrite's exception meets every way its address is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rewrite_exception_meets_each_text_of_its_address() {
    let c = crate::common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    for (id, text) in [
        ("ra", "@@||192.0.2.1^$dnsrewrite\n"),
        (
            "rb",
            "||192.0.2.1.^$dnsrewrite=NXDOMAIN\n||192.0.2.2^$dnsrewrite=NXDOMAIN\n",
        ),
    ] {
        manual_feed(&c, id, json!({})).await;
        save(&c, id, text).await;
    }
    let feeds = json!([{"feed": "ra"}, {"feed": "rb"}]);
    let allow = json!({"id": "rw", "name": "rw", "purpose": "allow", "feeds": feeds});
    put_entity(&c, "bundles", "rw", allow).await;
    build(&c, "rw").await.unwrap();
    let found = left_out(&c, "rw").await;
    assert_eq!(found["@@||192.0.2.1^$dnsrewrite"]["cancelled"], 1, "{found:?}");
    // The rewrite leaves, in an incremental build.
    save(&c, "rb", "||192.0.2.2^$dnsrewrite=NXDOMAIN\n").await;
    let head = build(&c, "rw").await.unwrap();
    assert_eq!(stats(&c, "rw", &head).await["mode"], "incremental");
    assert!(left_out(&c, "rw").await.is_empty());
    save(&c, "rb", "||192.0.2.1^$dnsrewrite=NXDOMAIN\n").await;
    build(&c, "rw").await.unwrap();
    assert_eq!(left_out(&c, "rw").await.len(), 1);
}

/// A feed's own wildcard exceptions are no patterns of the bundle, so they don't count for its limit on
/// them. They still act on the feed's blocks, for the build and for all that decides from its rules.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wildcard_exceptions_do_not_count_as_patterns() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    let mut big = "||still.example^\n||pat*.gone.example^\n@@||pat*.gone.example^\n||pat*.here.example^\n\
                   ||carried.example^\n@@||ok*.carried.example^\n"
        .to_string();
    for i in 0..=picket_core::compiler::build::MAX_PATTERN_RULES {
        writeln!(big, "@@||ad*.n{i}.test^").unwrap();
    }
    lists.set(&c, "big", &big).await;
    lists.set(&c, "other", "||second.example^\n").await;
    put_entity(
        &c,
        "bundles",
        "pb",
        json!({"id": "pb", "name": "pb", "feeds": [{"feed": "big"}, {"feed": "other"}]}),
    )
    .await;
    let head = build(&c, "pb").await.unwrap();
    let (b, pages, _) = load(&c, &head);
    assert_eq!(b.patterns().patterns.len(), 1);
    let expected = [
        ("still.example", true),
        ("pat1.gone.example", false),
        ("pat1.here.example", true),
        ("carried.example", true),
        ("ok1.carried.example", false),
        ("second.example", true),
    ];
    let names = expected.iter().map(|e| e.0.to_string()).collect();
    let replay = super::rich_limit::replayed_in(&c, "pb", &head, names).await;
    for ((name, blocked), replay) in expected.into_iter().zip(replay) {
        assert_eq!(decide(&b, &pages, &Q::name(name)) == "block", blocked, "{name}");
        // It keeps no more rows of a feed than 64 MiB hold, and says so.
        assert_eq!(replay, "incomplete", "{name}");
        let (st, v) = get(&c, &format!("/bundles/pb/explain?name={name}&head={head}")).await;
        assert_eq!(st, 200, "{v}");
        assert_eq!(v["outcome"] == "block", blocked, "{name}: {v}");
    }
    let (entries, model) = (c.state.entries.clone(), c.state.config.model().await.unwrap());
    c.state
        .db
        .read(move |db| {
            for (name, blocked) in expected {
                let got = picket_core::lookups::scope::in_bundle(db, &entries, &model, "pb", name, !blocked)?;
                assert_eq!(got, blocked, "{name}");
            }
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
}

/// Builds `inc` on from its last version and `fresh` from scratch, and returns the cancellations of
/// `inc`, the same in both, with those behind each of the two warnings as `(feed, rule)`.
async fn built_alike(c: &Core) -> (Value, [Vec<(String, String)>; 2]) {
    // The builds that the changes started end first: one of `fresh` could commit after it is retired.
    let _suppress = c.state.feeds.dirty().suppress_dispatch();
    crate::common::idle(c).await;
    let head = build(c, "inc").await.unwrap();
    assert_eq!(stats(c, "inc", &head).await["mode"], "incremental");
    retire(c, "fresh").await;
    let head = build(c, "fresh").await.unwrap();
    assert_eq!(stats(c, "fresh", &head).await["mode"], "fresh");
    let mut all = Vec::new();
    for id in ["inc", "fresh"] {
        all.push(get(c, &format!("/bundles/{id}/cancellations")).await.1);
    }
    assert_eq!(all[0], all[1]);
    let mut kinds = [Vec::new(), Vec::new()];
    for (rules, warning) in kinds
        .iter_mut()
        .zip(["cross_feed_cancellation", "unsupported_exception"])
    {
        let (_, v) = get(c, &format!("/bundles/inc/cancellations?warning={warning}")).await;
        for i in v["items"].as_array().unwrap() {
            let text = |k: &str| i[k].as_str().unwrap().to_string();
            assert_eq!(i["cause"].is_null(), warning == "cross_feed_cancellation", "{i}");
            rules.push((text("feed"), text("rule")));
        }
        assert_eq!(v["total"], rules.len(), "{v}");
        rules.sort();
        for id in ["inc", "fresh"] {
            let mut feeds: Vec<String> = open_alerts(c, "bundle_guardrail", id)
                .await
                .iter()
                .filter(|a| a.details["warning"] == warning)
                .map(|a| a.details["feed"].as_str().unwrap().to_string())
                .collect();
            feeds.sort();
            let mut listed: Vec<String> = rules.iter().map(|r| r.0.clone()).collect();
            listed.dedup();
            assert_eq!(feeds, listed, "{id}: {warning}");
        }
    }
    (all.swap_remove(0), kinds)
}

const REWRITES: &str =
    "||use-application-dns.net^$dnsrewrite=NXDOMAIN;;\n||mask.example^$dnsrewrite=REFUSED;;\n";
const REWRITE_EXCEPTIONS: &str =
    "@@||use-application-dns.net^$dnsrewrite\n@@||mask.example^$dnsrewrite=REFUSED;;\n";

/// `inc` and `fresh`, built from the lists `ra` ([`REWRITES`]) and `rb` (`text`).
async fn rewrite_lists(text: &str) -> (Lists, Core) {
    let lists = Lists::start().await;
    let c = lists.core().await;
    lists.set(&c, "ra", REWRITES).await;
    lists.set(&c, "rb", text).await;
    for id in ["inc", "fresh"] {
        bundle(&c, id, &[("ra", "hot"), ("rb", "hot")]).await;
        build(&c, id).await.unwrap();
    }
    (lists, c)
}

fn rules_of(feed: &str, rules: &[&str]) -> Vec<(String, String)> {
    rules.iter().map(|r| (feed.to_string(), r.to_string())).collect()
}

/// [`REWRITE_EXCEPTIONS`] as [`built_alike`] lists them.
fn both_exceptions() -> Vec<(String, String)> {
    let mut v = rules_of("rb", &REWRITE_EXCEPTIONS.lines().collect::<Vec<_>>());
    v.sort();
    v
}

/// A rewrite's exception acts across the feeds of a block bundle, and is listed with its warning
/// while it cancels another feed's rewrite. A change of either feed brings it in or takes it out of
/// the next build, as of a fresh one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rewrite_exception_that_cancels_another_feeds_rewrite_is_reported() {
    let (lists, c) = rewrite_lists("||b.example^\n").await;
    let answered = async || {
        let head = build(&c, "inc").await.unwrap();
        let (b, pages, _) = load(&c, &head);
        ["use-application-dns.net", "mask.example"].map(|n| decide(&b, &pages, &Q::name(n)) != "none")
    };
    assert_eq!(answered().await, [true, true]);
    lists.set(&c, "rb", REWRITE_EXCEPTIONS).await;
    let (all, kinds) = built_alike(&c).await;
    assert_eq!(kinds, [both_exceptions(), vec![]]);
    assert_eq!(answered().await, [false, false]);
    let first = &all["items"][0];
    assert_eq!(
        (&first["cancelled"], &first["exhaustive"]),
        (&json!(1), &json!(true))
    );
    let samples: Vec<&str> = all["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["sample"][0].as_str().unwrap())
        .collect();
    assert!(
        samples.contains(&"||mask.example^$dnsrewrite=REFUSED;; (ra)"),
        "{all}"
    );
    let alerts = open_alerts(&c, "bundle_guardrail", "inc").await;
    let alert = alerts.iter().find(|a| a.dedupe_key == cancel_key("inc", "rb"));
    assert_eq!(alert.unwrap().details["cancellers"], 2);
    // An exception at a parent name acts too.
    lists.set(&c, "rb", "@@||example^$dnsrewrite\n").await;
    assert_eq!(
        built_alike(&c).await.1,
        [rules_of("rb", &["@@||example^$dnsrewrite"]), vec![]]
    );
    assert_eq!(answered().await, [true, false]);
    lists.set(&c, "rb", REWRITE_EXCEPTIONS).await;
    // Only the rewrites' feed changes.
    let mask = "||mask.example^$dnsrewrite=REFUSED;;";
    lists.set(&c, "ra", &format!("{mask}\n")).await;
    let left = rules_of("rb", &[&format!("@@{mask}")]);
    assert_eq!(built_alike(&c).await.1, [left, vec![]]);
    lists.set(&c, "ra", "||a.example^\n").await;
    assert_eq!(built_alike(&c).await.1, [vec![], vec![]]);
}

/// A feed's cancelled rewrites and its unsupported exceptions are listed apart, and each kind goes on
/// its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_feed_has_rewrite_cancellations_and_unsupported_exceptions() {
    let wild = "||ads*.example^\n@@||ads1.example^\n";
    let (lists, c) = rewrite_lists(wild).await;
    let own = rules_of("rb", &["@@||ads1.example^"]);
    lists.set(&c, "rb", &format!("{REWRITE_EXCEPTIONS}{wild}")).await;
    assert_eq!(built_alike(&c).await.1, [both_exceptions(), own.clone()]);
    lists.set(&c, "ra", "||a.example^\n").await;
    assert_eq!(built_alike(&c).await.1, [vec![], own]);
    lists.set(&c, "ra", REWRITES).await;
    lists.set(&c, "rb", REWRITE_EXCEPTIONS).await;
    assert_eq!(built_alike(&c).await.1, [both_exceptions(), vec![]]);
}

/// The feeds of a pair join and leave the bundle: the build of the new definition reports what an
/// incremental one after it does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rewrite_cancellations_follow_the_bundles_feeds() {
    let (lists, c) = rewrite_lists(REWRITE_EXCEPTIONS).await;
    // One exception as `rb` has, reported beside it.
    let same = "||c.example^\n@@||mask.example^$dnsrewrite=REFUSED;;\n";
    let mut three = both_exceptions();
    three.extend(rules_of("rc", &["@@||mask.example^$dnsrewrite=REFUSED;;"]));
    lists.set(&c, "rc", same).await;
    for (feeds, want) in [(&["ra", "rb", "rc"][..], three), (&["rb", "rc"][..], vec![])] {
        let members: Vec<(&str, &str)> = feeds.iter().map(|f| (*f, "hot")).collect();
        for id in ["inc", "fresh"] {
            bundle(&c, id, &members).await;
        }
        build(&c, "inc").await.unwrap();
        let (_, v) = get(&c, "/bundles/inc/cancellations").await;
        assert_eq!(v["total"], want.len(), "{feeds:?}: {v}");
        let alerts = open_alerts(&c, "bundle_guardrail", "inc").await;
        let open = alerts.iter().any(|a| a.dedupe_key == cancel_key("inc", "rb"));
        assert_eq!(open, !want.is_empty(), "{feeds:?}");
        let text = format!("{REWRITE_EXCEPTIONS}||pad{}.example^\n", feeds.len());
        lists.set(&c, "rb", &text).await;
        assert_eq!(built_alike(&c).await.1, [want, vec![]], "{feeds:?}");
    }
}

/// A rewrite cancelled across feeds is no exception left out: the bundle can be a lookup exclusion.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancelled_rewrite_leaves_a_lookup_exclusion_allowed() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    lists
        .set(&c, "ea", "||mask.example^$dnsrewrite=REFUSED;;\n")
        .await;
    let b = "@@||mask.example^$dnsrewrite\n||b.example^\n";
    lists.set(&c, "eb", b).await;
    bundle(&c, "xc", &[("ea", "hot"), ("eb", "hot")]).await;
    build(&c, "xc").await.unwrap();
    assert_eq!(get(&c, "/bundles/xc/cancellations").await.1["total"], 1);
    let provider = json!({
        "id": "lp", "name": "LP", "module": "http_json", "recheck": {"enabled": false},
        "scope": {"exclude_bundles": ["xc"]},
        "config": {"url": "https://lookup.example/{domain}", "verdict": {"path": "$.risk", "block_if": ">= 7"}},
    });
    let r = ui(&c, reqwest::Method::POST, "/lookup-providers")
        .json(&provider)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 201, "{}", r.text().await.unwrap());
    // A build that finds it again isn't refused.
    lists.set(&c, "eb", &format!("{b}||b2.example^\n")).await;
    build(&c, "xc").await.unwrap();
}
