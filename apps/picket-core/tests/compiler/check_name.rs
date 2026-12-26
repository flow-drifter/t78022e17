//! "Check a name" (`POST profiles/{id}/check-name`): real feeds and bundles through the endpoint, with
//! no edge at all. The order itself is tabled in `web::check_name`'s unit tests.

use serde_json::{Value, json};

use crate::common::bundles::*;
use crate::common::{Core, client, start_core};

const ADS: &str = "||ads.example^\n||tree.example^\n@@||safe.tree.example^\n\
    ||own.example^\n@@||own.example^\n||re.example^$dnsrewrite=NOERROR;A;192.0.2.1\n\
    ||alias.example^$dnsrewrite=NOERROR;CNAME;safe.example\n||gone.example^$dnsrewrite=NXDOMAIN;;\n\
    ||tagged.example^$ctag=picket_kids\n||phone.example^$client=192.0.2.50\n\
    ||mac.example^$client='02:00:00:00:00:50'\n||hex.example^$client='02:00:00:00:00:ab'\n||tablet.example^$client=tablet\n||wild*.example^\n||ok.example^\n@@||ok.example^\n\
    192.0.2.9 mapped.example\n||off.example^\n||off.example^$badfilter\n\
    ||two.example^$dnsrewrite=REFUSED;;\n||two.example^$dnsrewrite=NOERROR;CNAME;safe.example\n";
const MORE: &str = "||safe.tree.example^\n||bad.example^\n||198.51.100.7^\n203.0.113.0/24\n\
    ||as-alias.example^$dnstype=CNAME\n||2001:db8::7^\n@@||203.0.113.9^|\n";

async fn bundle(c: &Core, id: &str, purpose: &str, feeds: &[&str]) {
    let feeds: Vec<Value> = feeds.iter().map(|f| json!({"feed": f})).collect();
    let def = json!({"id": id, "name": id, "purpose": purpose, "feeds": feeds});
    put_entity(c, "bundles", id, def).await;
}

fn kids() -> Value {
    json!({"id": "kids", "name": "Kids", "allow": ["allowed"], "block": ["ads", "more"],
           "trial_bundles": ["trial"], "forward_zones": ["lan", "printers"]})
}

async fn setup() -> Core {
    let c = start_core(Some(json!({"web": {"tls": "off"}}))).await;
    for (feed, text) in [
        ("f-ads", ADS),
        ("f-more", MORE),
        ("f-allow", "||vip.ads.example^\n||cdn.bad.example^\n"),
        ("f-trial", "||tried.example^\n||re.example^\n||ads.example^\n"),
    ] {
        manual_feed(&c, feed, json!({})).await;
        save(&c, feed, text).await;
    }
    bundle(&c, "ads", "block", &["f-ads"]).await;
    bundle(&c, "more", "block", &["f-more"]).await;
    bundle(&c, "both", "block", &["f-ads", "f-more"]).await;
    bundle(&c, "allowed", "allow", &["f-allow"]).await;
    bundle(&c, "trial", "block", &["f-trial"]).await;
    for (id, zone) in [
        ("lan", "lan.example"),
        ("printers", "printers.lan.example"),
        ("lab", "lab.test"),
    ] {
        let zone = json!({"id": id, "zone": zone, "group": "cloudflare", "fallback": "none"});
        put_entity(&c, "forward-zones", id, zone).await;
    }
    put_entity(&c, "profiles", "kids", kids()).await;
    c
}

async fn check(c: &Core, body: Value) -> Value {
    let (status, v) = check_name(c, "kids", body).await;
    assert_eq!(status, 200, "{v}");
    v
}

fn results(steps: &Value) -> Vec<String> {
    let text = |v: &Value| v.as_str().unwrap().to_string();
    let steps = steps.as_array().unwrap().iter();
    steps
        .map(|s| format!("{}={}", text(&s["id"]), text(&s["result"])))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_name_is_decided_by_the_feeds_in_the_edges_order() {
    let c = setup().await;
    let block = |b: &str| json!({"kind": "block", "bundle": b});
    let replace = |records: bool| json!({"kind": "replace", "bundle": "ads", "records": records});
    let undecided = |exception: Value| json!({"kind": "none", "exception": exception, "rewrite": null});
    for (name, qtype, want) in [
        ("ads.example", "A", block("ads")),
        (
            "vip.ads.example",
            "A",
            json!({"kind": "allow", "bundle": "allowed"}),
        ),
        ("wild7.example", "A", block("ads")),
        // An exception of one feed, and a block of another bundle's.
        ("safe.tree.example", "A", block("more")),
        ("own.example", "A", undecided(json!("ads"))),
        ("re.example", "A", replace(true)),
        ("re.example", "AAAA", replace(false)),
        ("alias.example", "TXT", replace(true)),
        ("gone.example", "A", replace(false)),
        ("mapped.example", "A", replace(true)),
        ("mapped.example", "AAAA", block("ads")),
        // The edge tags the queries of a profile with it.
        ("tagged.example", "A", block("ads")),
        ("phone.example", "A", undecided(Value::Null)),
        ("tried.example", "A", undecided(Value::Null)),
        // An IP rule doesn't take a name spelled like its address.
        ("203.0.113.8", "A", undecided(Value::Null)),
    ] {
        let v = check(&c, json!({"name": name, "qtype": qtype})).await;
        assert_eq!(v["decision"], want, "{name} {qtype}: {v}");
        assert_eq!(v["edge_names_first"], true, "{name}");
        assert_eq!(v["checks_answer"], want["kind"] == "none", "{name}");
    }
    for (body, bundle) in [
        (
            json!({"name": "phone.example", "source_addr": "192.0.2.50"}),
            "ads",
        ),
        (
            json!({"name": "mac.example", "client": "02:00:00:00:00:50"}),
            "ads",
        ),
        (
            json!({"name": "hex.example", "client": "02:00:00:00:00:AB"}),
            "ads",
        ),
    ] {
        assert_eq!(check(&c, body).await["decision"], block(bundle));
    }
    // A client's name in a rule is its MAC, on an edge as here.
    let v = check(&c, json!({"name": "tablet.example", "client": "tablet"})).await;
    assert_eq!(v["decision"]["kind"], "none", "{v}");

    let v = check(&c, json!({"name": "re.example"})).await;
    assert_eq!(
        results(&v["steps"]),
        [
            "allowed=passes",
            "ads=decides",
            "more=skipped",
            "trial=would_block"
        ]
    );
    let hit = &v["steps"][1]["rules"]["matches"][0];
    assert_eq!(
        (&hit["feed"], &hit["rule"], &hit["line"], &hit["role"]),
        (
            &json!("f-ads"),
            &json!("||re.example^$dnsrewrite=NOERROR;A;192.0.2.1"),
            &json!(6),
            &json!("decisive")
        ),
        "{v}"
    );
    let v = check(&c, json!({"name": "ads.example"})).await;
    assert_eq!(
        results(&v["steps"]),
        ["allowed=passes", "ads=decides", "more=skipped", "trial=skipped"]
    );
    // An exception in one feed leaves the block of another in the same bundle.
    let mut p = kids();
    p["block"] = json!(["both"]);
    put_entity(&c, "profiles", "kids", p).await;
    let v = check(&c, json!({"name": "safe.tree.example"})).await;
    assert_eq!(v["decision"], block("both"), "{v}");
    c.stop.cancel();
}

/// Names no list is asked about: those the edge answers itself, and a forward zone's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn special_names_and_forward_zones_come_before_the_lists() {
    let c = setup().await;
    let mut p = kids();
    p["forward_zones"] = json!(["lan", "printers", "lab"]);
    put_entity(&c, "profiles", "kids", p.clone()).await;
    let local = |rcode: &str, ips: &[&str]| json!({"kind": "local", "rcode": rcode, "addresses": ips});
    let forward = |zone: &str| json!({"kind": "forward", "zone": zone, "group": "cloudflare"});
    let private = "1.1.168.192.in-addr.arpa";
    for (name, qtype, want, edge_names_first) in [
        ("App.localhost", "A", local("NOERROR", &["127.0.0.1"]), false),
        ("localhost", "AAAA", local("NOERROR", &["::1"]), false),
        ("localhost", "TXT", local("NOERROR", &[]), false),
        ("a.invalid", "A", local("NXDOMAIN", &[]), false),
        ("x.onion", "A", local("NXDOMAIN", &[]), false),
        ("resolver.arpa", "A", local("NOERROR", &[]), false),
        ("printer.local", "A", local("NXDOMAIN", &[]), true),
        ("nas.home.arpa", "A", local("NXDOMAIN", &[]), true),
        ("other.test", "A", local("NXDOMAIN", &[]), true),
        (private, "PTR", local("NXDOMAIN", &[]), true),
        ("a.lab.test", "A", forward("lab"), true),
        ("p1.printers.lan.example", "A", forward("printers"), true),
    ] {
        let v = check(
            &c,
            json!({"name": name, "qtype": qtype, "answers": [
            {"value": "bad.example", "value_type": "name", "qtype": "CNAME"}]}),
        )
        .await;
        assert_eq!(v["decision"], want, "{name}: {v}");
        assert_eq!(v["edge_names_first"], edge_names_first, "{name}");
        assert_eq!((&v["checks_answer"], &v["answers"]), (&json!(false), &json!([])));
        let first = if want["kind"] == "local" {
            &json!(name)
        } else {
            &want["zone"]
        };
        assert_eq!(&v["steps"][0]["id"], first, "{v}");
        assert_eq!(
            results(&v["steps"])[1..],
            ["allowed=skipped", "ads=skipped", "more=skipped", "trial=skipped"]
        );
        assert_eq!(v["steps"][2]["rules"], json!(null), "no list is read");
    }
    p["forward_zones"] = json!(["lan"]);
    p["private_reverse"] = json!("upstream");
    put_entity(&c, "profiles", "kids", p).await;
    for name in ["wlan.example", private] {
        let v = check(&c, json!({"name": name, "qtype": "PTR"})).await;
        assert_eq!(v["decision"]["kind"], "none", "{name}: {v}");
    }
    c.stop.cancel();
}

/// An allowed name whose answer holds blocked names and addresses, with the edge's cases
/// (`answers_are_checked_after_a_blocklist_exception` in apps/picket-edge/tests/dns.rs). Every bundle's
/// answer is what `explain` gives for the value alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answers_values_are_checked_after_the_name() {
    let c = setup().await;
    // Built, so that no build comes between a check and its `explain`.
    for bundle in ["ads", "more", "allowed"] {
        build(&c, bundle).await.unwrap();
    }
    let values = [
        ("h1.example", "name", "CNAME", json!({"kind": "none"})),
        (
            "x.bad.example",
            "name",
            "CNAME",
            json!({"kind": "block", "bundle": "more"}),
        ),
        (
            "cdn.bad.example",
            "name",
            "CNAME",
            json!({"kind": "allow", "bundle": "allowed"}),
        ),
        (
            "as-alias.example",
            "name",
            "CNAME",
            json!({"kind": "block", "bundle": "more"}),
        ),
        ("as-alias.example", "name", "HTTPS", json!({"kind": "none"})),
        (
            "198.51.100.7",
            "address",
            "A",
            json!({"kind": "block", "bundle": "more"}),
        ),
        (
            "::ffff:198.51.100.7",
            "address",
            "AAAA",
            json!({"kind": "block", "bundle": "more"}),
        ),
        (
            "2001:db8::7",
            "address",
            "AAAA",
            json!({"kind": "block", "bundle": "more"}),
        ),
        (
            "203.0.113.8",
            "address",
            "HTTPS",
            json!({"kind": "block", "bundle": "more"}),
        ),
        (
            "203.0.113.9",
            "address",
            "A",
            json!({"kind": "none", "exception": "more"}),
        ),
        // A name spelled like an address isn't one.
        ("203.0.113.8", "name", "CNAME", json!({"kind": "none"})),
        // Rewrites leave a value alone, a host mapping blocks it.
        (
            "alias.example",
            "name",
            "CNAME",
            json!({"kind": "none", "rewrite": "ads"}),
        ),
        (
            "mapped.example",
            "name",
            "CNAME",
            json!({"kind": "block", "bundle": "ads"}),
        ),
        (
            "off.example",
            "name",
            "CNAME",
            json!({"kind": "none", "rewrite": null}),
        ),
        // The build knows which of two rewrites answers.
        (
            "two.example",
            "name",
            "CNAME",
            json!({"kind": "none", "rewrite": "ads"}),
        ),
        // An edge answers it itself only as a query.
        ("printer.local", "name", "CNAME", json!({"kind": "none"})),
    ];
    let answers: Vec<Value> = values
        .iter()
        .map(|(v, t, q, _)| json!({"value": v, "value_type": t, "qtype": q}))
        .collect();
    let v = check(&c, json!({"name": "ok.example", "answers": answers})).await;
    assert_eq!(
        v["decision"],
        json!({"kind": "none", "exception": "ads", "rewrite": null})
    );
    let checked = v["answers"].as_array().unwrap();
    assert_eq!(checked.len(), values.len());
    for (got, (value, value_type, qtype, want)) in checked.iter().zip(&values) {
        assert_eq!((&got["value"], &got["qtype"]), (&json!(value), &json!(qtype)));
        for (key, want) in want.as_object().unwrap() {
            assert_eq!(&got["decision"][key], want, "{value} {qtype}: {got}");
        }
        for step in got["steps"].as_array().unwrap() {
            let bundle = step["id"].as_str().unwrap();
            let path = format!(
                "/bundles/{bundle}/explain?name={value}&value_type={value_type}&qtype={qtype}&tags=picket_kids"
            );
            let (_, alone) = get(&c, &path).await;
            for part in ["outcome", "matches", "built", "rewrite_order_unknown"] {
                assert_eq!(step["rules"][part], alone[part], "{bundle} {value}: {part}");
            }
        }
    }

    // After an allow bundle the answer is checked only under `all`, after a block never.
    let bad = json!([{"value": "198.51.100.7", "value_type": "address", "qtype": "A"}]);
    let vip = json!({"name": "vip.ads.example", "answers": bad});
    let v = check(&c, vip.clone()).await;
    assert_eq!((&v["checks_answer"], &v["answers"]), (&json!(false), &json!([])));
    let mut p = kids();
    p["response_checks"] = json!("all");
    put_entity(&c, "profiles", "kids", p).await;
    let v = check(&c, vip).await;
    assert_eq!(v["decision"]["kind"], "allow");
    assert_eq!(
        v["answers"][0]["decision"],
        json!({"kind": "block", "bundle": "more"}),
        "{v}"
    );
    let v = check(&c, json!({"name": "ads.example", "answers": bad})).await;
    assert_eq!(v["answers"], json!([]));
    c.stop.cancel();
}

/// Lookups are listed with their scope, and never asked; a bundle's step says whether edges get this
/// content.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lookups_and_unbuilt_content_are_named() {
    let c = setup().await;
    let provider = |id: &str, scope: Value| {
        json!({"id": id, "name": id, "module": "http_json", "scope": scope, "recheck": {"enabled": false},
               "config": {"url": "https://lookup.example/{domain}",
                          "verdict": {"path": "$.risk", "block_if": ">= 7"}}})
    };
    bundle(&c, "scope", "lookup_scope", &["f-trial"]).await;
    for (id, scope) in [
        ("any", json!({"qtypes": ["A", "AAAA"]})),
        ("skips", json!({"exclude_bundles": ["scope"]})),
        ("only", json!({"include_bundles": ["scope"]})),
        ("later", json!({})),
    ] {
        put_entity(&c, "lookup-providers", id, provider(id, scope)).await;
    }
    let mut p = kids();
    p["trial_bundles"] = json!([]);
    p["lookup_providers"] = json!([
        {"provider": "any", "timing": "before_answer"},
        {"provider": "skips", "timing": "before_answer"},
        {"provider": "only", "timing": "before_answer", "exclude_bundles": ["more"]},
        {"provider": "later", "timing": "after_answer"},
    ]);
    put_entity(&c, "profiles", "kids", p).await;
    for (name, qtype, want) in [
        ("tried.example", "A", ["any=asked", "skips=skipped", "only=asked"]),
        ("plain.example", "A", ["any=asked", "skips=asked", "only=skipped"]),
        (
            "own.example",
            "TXT",
            ["any=skipped", "skips=skipped", "only=skipped"],
        ),
        (
            "ads.example",
            "A",
            ["any=skipped", "skips=skipped", "only=skipped"],
        ),
    ] {
        let v = check(&c, json!({"name": name, "qtype": qtype})).await;
        assert_eq!(results(&v["steps"])[3..], want, "{name}: {v}");
    }

    build(&c, "ads").await.unwrap();
    let built = |v: &Value| v["steps"][1]["rules"]["built"].clone();
    assert_eq!(built(&check(&c, json!({"name": "new.example"})).await), "same");
    let two = "||two.example^$dnsrewrite=REFUSED;;\n||two.example^$dnsrewrite=NOERROR;CNAME;safe.example\n";
    save_only(&c, "f-ads", &format!("||new.example^\n{two}"), &["ads", "both"]).await;
    let v = check(&c, json!({"name": "two.example"})).await;
    assert_eq!(v["decision"]["kind"], "replace", "{v}");
    assert_eq!(v["steps"][1]["rules"]["rewrite_order_unknown"], true, "{v}");
    let v = check(&c, json!({"name": "new.example"})).await;
    assert_eq!(built(&v), "differs", "{v}");
    assert_eq!(v["decision"], json!({"kind": "block", "bundle": "ads"}));
    c.stop.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn it_takes_a_session_and_bounded_input() {
    let c = start_core(Some(json!({"web": {"tls": "off"}}))).await;
    put_entity(&c, "profiles", "kids", json!({"id": "kids", "name": "Kids"})).await;
    let url = format!("{}/api/ui/v1/profiles/kids/check-name", c.base("http"));
    let body = json!({"name": "ads.example"});
    let send =
        |header: (&'static str, String)| client().post(&url).header(header.0, header.1).json(&body).send();
    assert_eq!(send(("cookie", c.cookie())).await.unwrap().status(), 403);
    assert_eq!(send(("X-Picket-UI", "1".into())).await.unwrap().status(), 401);
    assert_eq!(check_name(&c, "gone", body.clone()).await.0, 404);
    let answers = |n: usize| {
        let value = json!({"value": "a.example", "value_type": "name", "qtype": "CNAME"});
        json!({"name": "ads.example", "answers": vec![value; n]})
    };
    assert_eq!(check_name(&c, "kids", answers(32)).await.0, 200);
    let one = |value: &str, kind: &str, qtype: &str| json!({"name": "ads.example", "answers": [{"value": value, "value_type": kind, "qtype": qtype}]});
    for bad in [
        answers(33),
        json!({"name": "x".repeat(254)}),
        json!({"name": ""}),
        json!({"name": "ads.example", "qtype": "nonsense"}),
        // The edge answers NOTIMP before it reads any list.
        json!({"name": "ads.example", "qtype": "AXFR"}),
        one("not-an-address", "address", "A"),
        one("a..example", "name", "CNAME"),
        one("a.example", "name", "nonsense"),
    ] {
        let (status, v) = check_name(&c, "kids", bad.clone()).await;
        assert_eq!(status, 400, "{bad}: {v}");
    }
    c.stop.cancel();
}
