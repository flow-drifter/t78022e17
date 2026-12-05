//! #12: lookup providers store their intent and inherit live defaults. A provider made from a
//! preset (or from the code defaults alone) stores only what the admin set; the rest follows the
//! release's defaults and the preset as it builds it, with each field's provenance.

use crate::common;

use common::bundles::get;
use common::feeds::ui;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

async fn send(c: &common::Core, method: Method, path: &str, body: Value) -> (StatusCode, Value) {
    let r = ui(c, method, path).json(&body).send().await.unwrap();
    let st = r.status();
    let text = r.text().await.unwrap();
    (st, serde_json::from_str(&text).unwrap_or(Value::String(text)))
}

async fn ok(c: &common::Core, method: Method, path: &str, body: Value) -> Value {
    let (st, v) = send(c, method, path, body).await;
    assert!(st.is_success(), "{path}: {st} {v}");
    v
}

/// Stops `c` and starts a core on a copy of its data directory.
async fn restarted(c: common::Core) -> common::Core {
    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let init = c.init.clone();
    drop(c);
    common::start_core_in(
        dir,
        init,
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            ..Default::default()
        },
    )
    .await
}

fn quad9(transport: &str) -> Value {
    json!({"id": "q9", "name": "Quad9", "module": "dns", "preset": {"id": "quad9", "params": {"transport": transport}}})
}

/// Both inheritance paths for a new provider, sparse saves, explicit overrides that equal the
/// inherited value, explicit `null`, reset, and the provenance the UI shows.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn providers_inherit_from_defaults_and_presets() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    // Defaults → Preset → provider: only the overrides are sent.
    let mut body = quad9("dot");
    body["cache"] = json!({"clean_ttl_s": 60});
    ok(&c, Method::POST, "/lookup-providers", body.clone()).await;
    let (_, p) = get(&c, "/lookup-providers/q9").await;
    assert_eq!(p["config"]["servers"].as_array().unwrap().len(), 4, "from the preset: {p}");
    assert_eq!(p["config"]["transport"], "dot");
    assert_eq!(p["category"], "security", "the preset's category");
    assert_eq!(p["cache"]["clean_ttl_s"], 60);
    assert_eq!(p["cache"]["block_ttl_s"], 86_400, "the code default");
    let (st, v) = get(&c, "/lookup-providers/q9/resolved").await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["stored"]["cache"], json!({"clean_ttl_s": 60}), "only the override is stored: {v}");
    assert!(v["stored"].get("config").is_none(), "the preset's config isn't copied");
    assert_eq!(v["stored"]["preset"]["id"], "quad9");
    let prov = &v["provenance"];
    assert_eq!(prov["config.servers"]["source"], "preset");
    assert_eq!(prov["config.servers"]["preset"], "quad9");
    assert_eq!(prov["cache.block_ttl_s"]["source"], "default");
    assert_eq!(prov["cache.clean_ttl_s"], json!({"source": "override", "inherited": 21_600, "inherited_from": "default"}));
    let layers: Vec<&str> = v["chain"].as_array().unwrap().iter().map(|l| l["layer"].as_str().unwrap()).collect();
    assert_eq!(layers, ["defaults", "preset", "provider"]);
    assert_eq!(v["chain"][1]["title"], "Quad9");
    assert!(v["chain"][1]["revision"].as_str().unwrap().contains('+'), "release and preset digest: {v}");

    // A change of preset parameters changes the inherited config; the override stays.
    let mut doh = quad9("doh");
    doh["cache"] = json!({"clean_ttl_s": 60});
    ok(&c, Method::PUT, "/lookup-providers/q9", doh).await;
    let (_, p) = get(&c, "/lookup-providers/q9").await;
    assert_eq!(p["config"]["transport"], "doh");
    assert_eq!(p["config"]["servers"][0]["path"], "/dns-query");
    assert_eq!(p["cache"]["clean_ttl_s"], 60);

    // A sparse save of other fields keeps the overrides it sends and inherits the rest; an
    // explicit value equal to the inherited one stays an override; `null` is a value.
    let mut edit = quad9("doh");
    edit["name"] = json!("Quad9 (DoH)");
    edit["cache"] = json!({"block_ttl_s": 86_400});
    edit["recheck"] = json!({"max_per_day": null});
    edit["config"] = json!({"self_test": null});
    ok(&c, Method::PUT, "/lookup-providers/q9", edit).await;
    let (_, v) = get(&c, "/lookup-providers/q9/resolved").await;
    assert_eq!(v["effective"]["name"], "Quad9 (DoH)");
    assert_eq!(v["effective"]["cache"]["clean_ttl_s"], 21_600, "left out: inherited again (reset)");
    assert_eq!(v["provenance"]["cache.clean_ttl_s"]["source"], "default");
    assert_eq!(v["provenance"]["cache.block_ttl_s"]["source"], "override", "equal, but set here");
    assert_eq!(v["effective"]["recheck"]["max_per_day"], Value::Null);
    assert_eq!(v["provenance"]["recheck.max_per_day"]["source"], "override");
    assert_eq!(v["effective"]["config"]["self_test"], Value::Null, "the preset's self-test is turned off");
    assert_eq!(v["provenance"]["config.self_test"]["inherited"]["name"], "isitblocked.org");

    // Defaults → provider, no preset.
    ok(
        &c,
        Method::POST,
        "/lookup-providers",
        json!({"id": "own", "name": "Own", "module": "dns", "config": {"servers": [{"ip": "192.0.2.53", "tls_host": "dns.example"}]}}),
    )
    .await;
    let (_, v) = get(&c, "/lookup-providers/own/resolved").await;
    assert_eq!(v["chain"].as_array().unwrap().len(), 2, "{v}");
    assert_eq!(v["provenance"]["config.servers"]["source"], "override");
    assert_eq!(v["provenance"]["fail_mode"]["source"], "default");
    // The module's own defaults are resolved on core: the effective config (and so the edge's)
    // holds them, as defaults.
    assert_eq!(v["effective"]["config"]["qtype"], "A");
    assert_eq!(v["effective"]["config"]["transport"], "dot");
    assert_eq!(v["provenance"]["config.qtype"]["source"], "default");
    // An unknown setting is refused at any depth, never stored unread.
    let (st, v) = send(&c, Method::PUT, "/lookup-providers/own", json!({"id": "own", "name": "Own", "module": "dns",
        "config": {"servers": [{"ip": "192.0.2.53", "tls_host": "dns.example"}]}, "cache": {"api_key": "x"}}))
    .await;
    assert!(st.is_client_error() && v.to_string().contains("cache.api_key"), "{st} {v}");

    // A draft's view changes nothing.
    let (st, v) = send(&c, Method::POST, "/lookup-modules/dns/resolve", json!({"preset": {"id": "nextdns", "params": {"profile": "abc123"}}})).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["effective"]["config"]["servers"][0]["tls_host"], "abc123.dns.nextdns.io");
    assert_eq!(v["effective"]["category"], "mixed");
    let (st, v) = send(&c, Method::POST, "/lookup-modules/dns/resolve", json!({"preset": {"id": "nope"}})).await;
    assert_eq!(st, StatusCode::OK);
    assert!(v["preset_problem"].as_str().unwrap().contains("no preset"), "{v}");
    // A provider may be called `resolve`: the draft view lives outside the providers' ids.
    ok(&c, Method::POST, "/lookup-providers", json!({"id": "resolve", "name": "R", "module": "dns", "config": {"servers": [{"ip": "192.0.2.53", "tls_host": "dns.example"}]}})).await;
    let (st, _) = get(&c, "/lookup-providers/resolve").await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = send(&c, Method::POST, "/lookup-modules/nope/resolve", json!({})).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    // A preset that doesn't exist or doesn't build is refused on save.
    let (st, v) = send(&c, Method::POST, "/lookup-providers", json!({"id": "bad", "name": "Bad", "module": "dns", "preset": {"id": "nope"},
        "config": {"servers": [{"ip": "192.0.2.53", "tls_host": "dns.example"}]}}))
    .await;
    assert!(st.is_client_error(), "{v}");
    assert!(v.to_string().contains("bad_preset"), "{v}");
    // Only inheritable fields are stored: an unknown one is refused, never kept unread.
    let mut extra = quad9("dot");
    extra["$overrides"] = json!(["cache"]);
    let (st, v) = send(&c, Method::PUT, "/lookup-providers/q9", extra).await;
    assert!(st.is_client_error() && v.to_string().contains("unknown field"), "{st} {v}");
    let (_, v) = get(&c, "/lookup-providers/q9/resolved").await;
    assert_eq!(v["provenance"]["cache.block_ttl_s"]["inherited_from"], "default", "{v}");
}

/// A release that ships other defaults or presets changes inherited values at its first start,
/// with no save, and never an override: the effective rows (SQL readers included), the API and
/// core's lookup client follow.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_release_update_changes_inherited_values_only() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    let mut body = quad9("dot");
    body["cache"] = json!({"clean_ttl_s": 60});
    ok(&c, Method::POST, "/lookup-providers", body).await;
    // What an earlier release resolved and wrote: other defaults and another preset build.
    c.state
        .db
        .write(|db| {
            db.execute(
                "UPDATE lookup_providers SET cache_json = ?1, config_json = ?2 WHERE id = 'q9'",
                [
                    json!({"block_ttl_s": 7, "clean_ttl_s": 60, "unknown_ttl_s": 7, "error_ttl_s": 7, "max_mib": 1}).to_string(),
                    json!({"transport": "dot", "servers": [{"ip": "192.0.2.9", "tls_host": "old.example"}]}).to_string(),
                ],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let c = restarted(c).await;
    let (_, p) = get(&c, "/lookup-providers/q9").await;
    assert_eq!(p["cache"]["block_ttl_s"], 86_400, "this release's default: {p}");
    assert_eq!(p["cache"]["clean_ttl_s"], 60, "the override stays");
    assert_eq!(p["config"]["servers"][0]["ip"], "9.9.9.9", "this release's preset");
    let row: String = c
        .state
        .db
        .read(|db| Ok::<_, anyhow::Error>(db.query_row("SELECT cache_json FROM lookup_providers WHERE id = 'q9'", [], |r| r.get(0))?))
        .await
        .unwrap();
    let row: Value = serde_json::from_str(&row).unwrap();
    assert_eq!((row["block_ttl_s"].as_u64(), row["clean_ttl_s"].as_u64()), (Some(86_400), Some(60)), "the rows SQL readers use");
    assert!(c.state.lookups.reloaded(&c.state, std::time::Duration::from_secs(10)).await);
    let client = c.state.lookups.client("q9").expect("core runs the provider");
    assert_eq!(client.settings().cache.block_ttl_s, 86_400);
}

/// The config export keeps each provider's intent beside its effective definition; a restore
/// stores the intent, so the provider keeps inheriting. A document without intents (from before
/// #12) restores every field as set.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn export_and_restore_keep_the_intent() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    let mut body = quad9("dot");
    body["cache"] = json!({"clean_ttl_s": 60});
    ok(&c, Method::POST, "/lookup-providers", body).await;
    let r = ui(&c, Method::GET, "/config/export").send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let doc: Value = r.json().await.unwrap();
    let cfg = &doc["configuration"];
    assert_eq!(cfg["lookup_provider_intents"]["q9"], json!({"cache": {"clean_ttl_s": 60}}), "{cfg}");
    let full = cfg["lookup_providers"].as_array().unwrap().iter().find(|p| p["id"] == "q9").unwrap();
    assert_eq!(full["cache"]["block_ttl_s"], 86_400, "the effective definition too");

    let restore = |doc: Value| {
        let req = ui(&c, Method::PUT, "/config/export").json(&doc);
        async move {
            let r = req.send().await.unwrap();
            assert!(r.status().is_success(), "{}", r.text().await.unwrap());
        }
    };
    restore(doc.clone()).await;
    let (_, v) = get(&c, "/lookup-providers/q9/resolved").await;
    assert_eq!(v["stored"]["cache"], json!({"clean_ttl_s": 60}), "{v}");
    assert_eq!(v["provenance"]["config.servers"]["source"], "preset");

    let mut old = doc.clone();
    old["configuration"].as_object_mut().unwrap().remove("lookup_provider_intents");
    restore(old).await;
    let (_, v) = get(&c, "/lookup-providers/q9/resolved").await;
    assert_eq!(v["provenance"]["config.servers"]["source"], "override", "an older document's fields stay set: {v}");
    assert_eq!(v["provenance"]["cache.block_ttl_s"]["source"], "override");
    assert_eq!(v["effective"]["cache"]["block_ttl_s"], 86_400);

    // An older document's provider that copied a preset and then dropped its rules and its
    // self-test keeps them dropped: what was left out isn't brought back by the live preset.
    let mut old = doc;
    let cfg = old["configuration"].as_object_mut().unwrap();
    cfg.remove("lookup_provider_intents");
    for p in cfg["lookup_providers"].as_array_mut().unwrap() {
        if p["id"] == "q9" {
            let c = p["config"].as_object_mut().unwrap();
            c.remove("rules");
            c.remove("self_test");
        }
    }
    restore(old).await;
    let (_, v) = get(&c, "/lookup-providers/q9/resolved").await;
    assert_eq!(v["effective"]["config"]["rules"], json!([]), "{v}");
    assert_eq!(v["effective"]["config"]["self_test"], Value::Null, "{v}");
    // A document whose intent a save would refuse is refused before anything is replaced.
    let r = ui(&c, Method::GET, "/config/export").send().await.unwrap();
    let mut bad: Value = r.json().await.unwrap();
    bad["configuration"]["lookup_provider_intents"]["q9"] = json!({"before_answer_timeout_ms": "soon"});
    let r = ui(&c, Method::PUT, "/config/export").json(&bad).send().await.unwrap();
    assert!(r.status().is_client_error(), "{}", r.status());
    let (_, v) = get(&c, "/lookup-providers/q9/resolved").await;
    assert_eq!(v["effective"]["config"]["rules"], json!([]), "unchanged");
}
