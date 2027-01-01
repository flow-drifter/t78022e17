//! #12: lookup providers, upstreams and upstream groups store their intent and inherit live
//! defaults. One made from a preset (or from the code defaults alone) stores only what the admin
//! set; the rest follows the release's defaults and the preset as it builds it, with each field's
//! provenance. A group preset's members are the group's own upstreams, built on every read.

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

/// A group from the `quad9` group preset (#12), as a `dns` provider names it.
async fn quad9_group(c: &common::Core, id: &str, transport: &str) {
    ok(
        c,
        Method::POST,
        "/upstream-groups",
        json!({"id": id, "name": id, "preset": {"id": "quad9", "params": {"transport": transport}}}),
    )
    .await;
}

/// A `dns` provider from the `quad9` preset, asking group `q9`.
fn quad9() -> Value {
    json!({"id": "q9", "name": "Quad9", "module": "dns", "preset": {"id": "quad9"}, "config": {"servers": {"group": "q9"}}})
}

/// Both inheritance paths for a new provider, sparse saves, explicit overrides that equal the
/// inherited value, explicit `null`, reset, a swapped preset, and the provenance the UI shows.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn providers_inherit_from_defaults_and_presets() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    quad9_group(&c, "q9", "dot").await;
    // Defaults → Preset → provider: only the overrides are sent.
    let mut body = quad9();
    body["cache"] = json!({"clean_ttl_s": 60});
    ok(&c, Method::POST, "/lookup-providers", body.clone()).await;
    let (_, p) = get(&c, "/lookup-providers/q9").await;
    assert_eq!(p["config"]["servers"], json!({"group": "q9"}), "its group: {p}");
    assert!(p["config"].get("transport").is_none(), "the group's members say");
    assert_eq!(
        p["config"]["rules"].as_array().unwrap().len(),
        4,
        "from the preset"
    );
    assert_eq!(p["category"], "security", "the preset's category");
    assert_eq!(p["cache"]["clean_ttl_s"], 60);
    assert_eq!(p["cache"]["block_ttl_s"], 86_400, "the code default");
    let (st, v) = get(&c, "/lookup-providers/q9/resolved").await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(
        v["stored"]["cache"],
        json!({"clean_ttl_s": 60}),
        "only the overrides are stored: {v}"
    );
    assert_eq!(
        v["stored"]["config"],
        json!({"servers": {"group": "q9"}}),
        "the preset's config isn't copied"
    );
    assert_eq!(v["stored"]["preset"]["id"], "quad9");
    let prov = &v["provenance"];
    assert_eq!(prov["config.rules"]["source"], "preset");
    assert_eq!(prov["config.rules"]["preset"], "quad9");
    assert_eq!(prov["config.servers.group"]["source"], "override");
    assert_eq!(prov["cache.block_ttl_s"]["source"], "default");
    assert_eq!(
        prov["cache.clean_ttl_s"],
        json!({"source": "override", "inherited": 21_600, "inherited_from": "default"})
    );
    let layers: Vec<&str> = v["chain"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l["layer"].as_str().unwrap())
        .collect();
    assert_eq!(layers, ["defaults", "preset", "provider"]);
    assert_eq!(v["chain"][1]["title"], "Quad9");

    // A sparse save of other fields keeps the overrides it sends and inherits the rest; an
    // explicit value equal to the inherited one stays an override; `null` is a value.
    let mut edit = quad9();
    edit["name"] = json!("Quad9 (filtering)");
    edit["cache"] = json!({"block_ttl_s": 86_400});
    edit["recheck"] = json!({"max_per_day": null});
    edit["config"]["self_test"] = Value::Null;
    ok(&c, Method::PUT, "/lookup-providers/q9", edit).await;
    let (_, v) = get(&c, "/lookup-providers/q9/resolved").await;
    assert_eq!(v["effective"]["name"], "Quad9 (filtering)");
    assert_eq!(
        v["effective"]["cache"]["clean_ttl_s"], 21_600,
        "left out: inherited again (reset)"
    );
    assert_eq!(v["provenance"]["cache.clean_ttl_s"]["source"], "default");
    assert_eq!(
        v["provenance"]["cache.block_ttl_s"]["source"], "override",
        "equal, but set here"
    );
    assert_eq!(v["effective"]["recheck"]["max_per_day"], Value::Null);
    assert_eq!(v["provenance"]["recheck.max_per_day"]["source"], "override");
    assert_eq!(
        v["effective"]["config"]["self_test"],
        Value::Null,
        "the preset's self-test is turned off"
    );
    assert_eq!(
        v["provenance"]["config.self_test"]["inherited"]["name"],
        "isitblocked.org"
    );

    // Swapping the preset swaps what is inherited; the overrides stay.
    let mut nx = quad9();
    nx["preset"] = json!({"id": "nextdns", "params": {"self_test": "denied.example"}});
    nx["cache"] = json!({"block_ttl_s": 86_400});
    ok(&c, Method::PUT, "/lookup-providers/q9", nx).await;
    let (_, v) = get(&c, "/lookup-providers/q9/resolved").await;
    assert_eq!(v["effective"]["category"], "mixed");
    assert_eq!(v["effective"]["config"]["self_test"]["name"], "denied.example");
    assert_eq!(v["effective"]["config"]["rules"].as_array().unwrap().len(), 2);
    assert_eq!(v["provenance"]["cache.block_ttl_s"]["source"], "override");

    // Defaults → provider, no preset.
    ok(
        &c,
        Method::POST,
        "/lookup-providers",
        json!({"id": "own", "name": "Own", "module": "dns", "config": {"servers": {"group": "cloudflare"}}}),
    )
    .await;
    let (_, v) = get(&c, "/lookup-providers/own/resolved").await;
    assert_eq!(v["chain"].as_array().unwrap().len(), 2, "{v}");
    assert_eq!(v["provenance"]["config.servers.group"]["source"], "override");
    assert_eq!(v["provenance"]["fail_mode"]["source"], "default");
    // The module's own defaults are resolved on core: the effective config (and so the edge's)
    // holds them, as defaults; the transport is the group's.
    assert_eq!(v["effective"]["config"]["qtype"], "A");
    assert!(v["effective"]["config"].get("transport").is_none(), "{v}");
    assert_eq!(v["provenance"]["config.qtype"]["source"], "default");
    // An unknown setting is refused at any depth, never stored unread.
    let (st, v) = send(
        &c,
        Method::PUT,
        "/lookup-providers/own",
        json!({"id": "own", "name": "Own", "module": "dns",
        "config": {"servers": {"group": "cloudflare"}}, "cache": {"api_key": "x"}}),
    )
    .await;
    assert!(
        st.is_client_error() && v.to_string().contains("cache.api_key"),
        "{st} {v}"
    );
    // A server list of its own, or a transport, is refused: a provider names a group (#11).
    for config in [
        json!({"servers": [{"ip": "192.0.2.53", "tls_host": "dns.example"}]}),
        json!({"servers": {"group": "cloudflare"}, "transport": "dot"}),
    ] {
        let (st, v) = send(
            &c,
            Method::PUT,
            "/lookup-providers/own",
            json!({"id": "own", "name": "Own", "module": "dns", "config": config}),
        )
        .await;
        assert!(st.is_client_error(), "{st} {v}");
        assert!(
            v.to_string().contains("servers_group_only") || v.to_string().contains("transport_from_group"),
            "{v}"
        );
    }

    // Cloudflare's malware-blocking resolver: its preset says what the answers mean, and the
    // system group of the same id gives the servers.
    ok(
        &c,
        Method::POST,
        "/lookup-providers",
        json!({"id": "cfs", "name": "Cloudflare Security", "module": "dns",
        "preset": {"id": "cloudflare-security", "params": {}},
        "config": {"servers": {"group": "cloudflare-security"}}}),
    )
    .await;
    let (_, v) = get(&c, "/lookup-providers/cfs/resolved").await;
    assert_eq!(v["effective"]["category"], "security", "{v}");
    assert_eq!(
        v["effective"]["config"]["rules"],
        json!([{
            "id": picket_lookup_dns::presets::CLOUDFLARE_SECURITY_BLOCKED_RULE_ID,
            "reason": "Blocked (EDE 15, 16, or 17)",
            "when": {"ede": [15, 16, 17]},
            "verdict": "block"
        }])
    );
    assert_eq!(
        v["effective"]["config"]["self_test"]["name"],
        "malware.testcategory.com"
    );
    assert_eq!(v["chain"][1]["title"], "Cloudflare Security");

    // A draft's view changes nothing.
    let (st, v) = send(
        &c,
        Method::POST,
        "/lookup-modules/dns/resolve",
        json!({"preset": {"id": "nextdns", "params": {"self_test": "x.example"}}}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["effective"]["config"]["self_test"]["name"], "x.example");
    assert_eq!(v["effective"]["category"], "mixed");
    let (st, v) = send(
        &c,
        Method::POST,
        "/lookup-modules/dns/resolve",
        json!({"preset": {"id": "nope"}}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(v["preset_problem"].as_str().unwrap().contains("no preset"), "{v}");
    // A provider may be called `resolve`: the draft view lives outside the providers' ids.
    ok(
        &c,
        Method::POST,
        "/lookup-providers",
        json!({"id": "resolve", "name": "R", "module": "dns", "config": {"servers": {"group": "q9"}}}),
    )
    .await;
    let (st, _) = get(&c, "/lookup-providers/resolve").await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = send(&c, Method::POST, "/lookup-modules/nope/resolve", json!({})).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    // A preset that doesn't exist or doesn't build is refused on save.
    let (st, v) = send(
        &c,
        Method::POST,
        "/lookup-providers",
        json!({"id": "bad", "name": "Bad", "module": "dns", "preset": {"id": "nope"},
        "config": {"servers": {"group": "q9"}}}),
    )
    .await;
    assert!(st.is_client_error(), "{v}");
    assert!(v.to_string().contains("bad_preset"), "{v}");
    // Only inheritable fields are stored: an unknown one is refused, never kept unread.
    let mut extra = quad9();
    extra["$overrides"] = json!(["cache"]);
    let (st, v) = send(&c, Method::PUT, "/lookup-providers/q9", extra).await;
    assert!(
        st.is_client_error() && v.to_string().contains("unknown field"),
        "{st} {v}"
    );
    let (_, v) = get(&c, "/lookup-providers/q9/resolved").await;
    assert_eq!(
        v["provenance"]["cache.block_ttl_s"]["inherited_from"], "default",
        "{v}"
    );
}

/// Upstreams and groups (#12, `config::net_live`): an upstream preset sets the endpoint, a group
/// preset gives the group its members, which the group owns; overrides, excluded slots and the
/// group's own upstreams stay the admin's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upstreams_and_groups_inherit_from_presets() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    let (_, presets) = get(&c, "/upstream-group-presets").await;
    let ids: Vec<&str> = presets
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["cloudflare", "cloudflare-security", "quad9", "nextdns"]);
    let (_, presets) = get(&c, "/upstream-presets").await;
    assert_eq!(presets.as_array().unwrap().len(), 4);
    // A standalone upstream from a preset, with an override.
    ok(
        &c,
        Method::POST,
        "/upstreams",
        json!({"id": "nx", "name": "NextDNS 2", "port": 8853,
        "preset": {"id": "nextdns", "params": {"profile": "abc123", "address": "v4b"}}}),
    )
    .await;
    let (_, u) = get(&c, "/upstreams/nx").await;
    assert_eq!(
        (u["ip"].as_str(), u["tls_host"].as_str(), u["operator"].as_str()),
        (Some("45.90.30.0"), Some("abc123.dns.nextdns.io"), Some("nextdns")),
        "{u}"
    );
    assert_eq!(u["port"], 8853);
    let (_, v) = get(&c, "/upstreams/nx/resolved").await;
    assert_eq!(v["provenance"]["port"]["source"], "override");
    assert_eq!(v["provenance"]["port"]["inherited"], 853);
    assert_eq!(v["provenance"]["ip"]["source"], "preset");
    assert_eq!(
        v["stored"],
        json!({"id": "nx", "name": "NextDNS 2", "port": 8853, "preset": {"id": "nextdns", "params": {"profile": "abc123", "address": "v4b"}}})
    );
    assert_eq!(v["provenance"]["block_page_ips"]["source"], "preset", "{v}");
    // An upstream's block page addresses are the cross-check's sinkhole addresses (core.md §8),
    // in place of the old setting.
    ok(
        &c,
        Method::PUT,
        "/upstreams/nx",
        json!({"id": "nx", "name": "NextDNS 2", "port": 8853, "block_page_ips": ["146.112.61.104"],
        "preset": {"id": "nextdns", "params": {"profile": "abc123", "address": "v4b"}}}),
    )
    .await;
    assert_eq!(
        c.state.config.refs().block_page_ips,
        vec!["146.112.61.104".parse::<std::net::IpAddr>().unwrap()]
    );
    // A group from a preset, leaving its IPv6 members out, with an upstream of its own.
    ok(&c, Method::POST, "/upstream-groups", json!({"id": "q9", "name": "Quad9", "strategy": "failover",
        "preset": {"id": "quad9", "params": {"transport": "dot"}}, "exclude": ["v6a", "v6b"], "upstreams": ["nx"]}))
    .await;
    let (_, g) = get(&c, "/upstream-groups/q9").await;
    assert_eq!(g["members"], json!(["q9--v4a", "q9--v4b"]), "{g}");
    assert_eq!(g["upstreams"], json!(["q9--v4a", "q9--v4b", "nx"]));
    assert_eq!(g["strategy"], "failover");
    let (_, v) = get(&c, "/upstream-groups/q9/resolved").await;
    assert_eq!(v["stored"]["upstreams"], json!(["nx"]), "its own only: {v}");
    assert_eq!(v["provenance"]["optimistic"]["source"], "preset");
    assert_eq!(v["provenance"]["strategy"]["source"], "override");
    assert_eq!(v["chain"][1]["id"], "quad9");
    // Its members are built from their presets and are the group's own.
    let (_, m) = get(&c, "/upstreams/q9--v4b").await;
    assert_eq!(
        (m["ip"].as_str(), m["owner"].as_str(), m["protocol"].as_str()),
        (Some("149.112.112.112"), Some("q9"), Some("dot")),
        "{m}"
    );
    let (st, v) = send(
        &c,
        Method::PUT,
        "/upstreams/q9--v4b",
        json!({"name": "mine", "port": 54}),
    )
    .await;
    assert!(st.is_client_error() && v.to_string().contains("q9"), "{st} {v}");
    let (st, _) = send(&c, Method::DELETE, "/upstreams/q9--v4b", Value::Null).await;
    assert!(st.is_client_error(), "{st}");
    // A preset reference is `{id, params}` only: a field beside them would be stored and
    // exported unread.
    let (st, v) = send(
        &c,
        Method::POST,
        "/upstreams",
        json!({"id": "extra", "name": "x",
        "preset": {"id": "quad9", "params": {}, "token": "s3cret"}}),
    )
    .await;
    assert!(
        st.is_client_error() && v.to_string().contains("bad_preset"),
        "{st} {v}"
    );
    // No other group names them, and `--` is kept for them.
    let (st, v) = send(
        &c,
        Method::POST,
        "/upstream-groups",
        json!({"id": "other", "name": "o", "upstreams": ["q9--v4a"]}),
    )
    .await;
    assert!(
        st.is_client_error() && v.to_string().contains("owned_member"),
        "{st} {v}"
    );
    let (st, v) = send(
        &c,
        Method::POST,
        "/upstreams",
        json!({"id": "a--b", "name": "x", "ip": "192.0.2.1", "tls_host": "a.example", "operator": "me"}),
    )
    .await;
    assert!(st.is_client_error() && v.to_string().contains("--"), "{st} {v}");
    // New preset parameters change the members; what the group set stays.
    ok(&c, Method::PUT, "/upstream-groups/q9", json!({"id": "q9", "name": "Quad9", "strategy": "failover",
        "preset": {"id": "quad9", "params": {"transport": "doh"}}, "exclude": ["v6a", "v6b"], "upstreams": ["nx"]}))
    .await;
    let (_, m) = get(&c, "/upstreams/q9--v4a").await;
    assert_eq!(
        (m["protocol"].as_str(), m["path"].as_str(), m["port"].as_u64()),
        (Some("doh"), Some("/dns-query"), Some(443)),
        "{m}"
    );
    // A provider asks the group's members.
    ok(&c, Method::POST, "/lookup-providers", quad9()).await;
    // They survive a restart (never stored: built from the group again).
    let c = restarted(c).await;
    let (_, g) = get(&c, "/upstream-groups/q9").await;
    assert_eq!(g["upstreams"], json!(["q9--v4a", "q9--v4b", "nx"]), "{g}");
    let (st, _) = get(&c, "/upstreams/q9--v4a").await;
    assert_eq!(st, StatusCode::OK);
    // A release that can't build the group's preset keeps the group serving its last members.
    c.state
        .db
        .write(|db| {
            db.execute(
                "UPDATE upstream_groups SET preset_json = '{\"id\": \"gone\"}' WHERE id = 'q9'",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let c = restarted(c).await;
    let (st, m) = get(&c, "/upstreams/q9--v4a").await;
    assert_eq!(st, StatusCode::OK, "{m}");
    assert_eq!(m["ip"], "9.9.9.9");
    let (_, v) = get(&c, "/upstream-groups/q9/resolved").await;
    assert!(v["preset_problem"].is_string(), "{v}");
    c.state
        .db
        .write(|db| {
            db.execute("UPDATE upstream_groups SET preset_json = '{\"id\": \"quad9\", \"params\": {\"transport\": \"doh\"}}' WHERE id = 'q9'", [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let c = restarted(c).await;
    // An intent that can't be read is kept as it is, and the upstream keeps its last definition.
    c.state
        .db
        .write(|db| {
            db.execute("UPDATE upstreams SET intent_json = '{broken' WHERE id = 'nx'", [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let c = restarted(c).await;
    let (_, u) = get(&c, "/upstreams/nx").await;
    assert_eq!(u["ip"], "45.90.30.0", "{u}");
    let kept: String = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT intent_json FROM upstreams WHERE id = 'nx'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(kept, "{broken", "never rewritten");
    // The system group names the `cloudflare` preset.
    let (_, g) = get(&c, "/upstream-groups/cloudflare").await;
    assert_eq!(g["preset"]["id"], "cloudflare");
    assert_eq!(g["members"].as_array().unwrap().len(), 5);
    // So does the system `cloudflare-security` group its own preset: Cloudflare's
    // malware-blocking resolvers, run by the same operator.
    let (_, g) = get(&c, "/upstream-groups/cloudflare-security").await;
    assert_eq!(g["preset"]["id"], "cloudflare-security");
    assert_eq!(g["members"].as_array().unwrap().len(), 5);
    let (_, u) = get(&c, "/upstreams/cloudflare-security--doh-v4a").await;
    assert_eq!(
        (
            u["ip"].as_str(),
            u["tls_host"].as_str(),
            u["path"].as_str(),
            u["operator"].as_str()
        ),
        (
            Some("1.1.1.2"),
            Some("security.cloudflare-dns.com"),
            Some("/dns-query"),
            Some("cloudflare")
        ),
        "{u}"
    );
    // Removing a group's preset removes its members: a provider left asking it is refused.
    let (st, v) = send(
        &c,
        Method::PUT,
        "/upstream-groups/q9",
        json!({"id": "q9", "name": "Quad9", "upstreams": []}),
    )
    .await;
    assert!(st.is_client_error(), "{st} {v}");
    // A draft's view shows the members a preset would give.
    let (st, v) = send(
        &c,
        Method::POST,
        "/upstream-group-drafts/resolve",
        json!({"id": "nd", "preset": {"id": "nextdns", "params": {"profile": "abc123"}}}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["effective"]["members"].as_array().unwrap().len(), 4);
    let (_, v) = send(
        &c,
        Method::POST,
        "/upstream-drafts/resolve",
        json!({"preset": {"id": "quad9", "params": {"transport": "doh"}}}),
    )
    .await;
    assert_eq!(v["effective"]["path"], "/dns-query");
}

/// A release that ships other defaults or presets changes inherited values at its first start,
/// with no save, and never an override: the effective rows (SQL readers included), the API and
/// core's lookup client follow.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_release_update_changes_inherited_values_only() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    quad9_group(&c, "q9", "dot").await;
    let mut body = quad9();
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
                    json!({"servers": {"group": "q9"}, "rules": []}).to_string(),
                ],
            )?;
            db.execute("UPDATE upstream_groups SET members_json = '[]' WHERE id = 'q9'", [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let c = restarted(c).await;
    let (_, p) = get(&c, "/lookup-providers/q9").await;
    assert_eq!(p["cache"]["block_ttl_s"], 86_400, "this release's default: {p}");
    assert_eq!(p["cache"]["clean_ttl_s"], 60, "the override stays");
    assert_eq!(
        p["config"]["rules"].as_array().unwrap().len(),
        4,
        "this release's preset"
    );
    let (_, g) = get(&c, "/upstream-groups/q9").await;
    assert_eq!(
        g["upstreams"].as_array().unwrap().len(),
        4,
        "this release's group preset: {g}"
    );
    let row: String = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT cache_json FROM lookup_providers WHERE id = 'q9'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    let row: Value = serde_json::from_str(&row).unwrap();
    assert_eq!(
        (row["block_ttl_s"].as_u64(), row["clean_ttl_s"].as_u64()),
        (Some(86_400), Some(60)),
        "the rows SQL readers use"
    );
    assert!(
        c.state
            .lookups
            .reloaded(&c.state, std::time::Duration::from_secs(10))
            .await
    );
    let client = c.state.lookups.client("q9").expect("core runs the provider");
    assert_eq!(client.settings().cache.block_ttl_s, 86_400);
    // A release without the preset keeps the last definition running, and the view shows it.
    c.state
        .db
        .write(|db| {
            db.execute(
                "UPDATE lookup_providers SET preset_json = '{\"id\": \"gone\"}' WHERE id = 'q9'",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let c = restarted(c).await;
    let (_, v) = get(&c, "/lookup-providers/q9/resolved").await;
    assert!(v["preset_problem"].is_string(), "{v}");
    assert_eq!(
        v["effective"]["config"]["rules"].as_array().unwrap().len(),
        4,
        "the definition core runs: {v}"
    );
}

/// #71: a profile whose stored intent can't be read gives no view, so no form, copy or trial
/// action starts from it and drops what it sets; it runs with its last definition, and a save of
/// a whole intent replaces the unreadable one. An edge draft's view has the installation's log
/// retention, as the renderer sends it.
#[tokio::test(flavor = "multi_thread")]
async fn an_unreadable_profile_intent_gives_no_view_and_edge_drafts_follow_core_s_retention() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    ok(
        &c,
        Method::POST,
        "/profiles",
        json!({"id": "kids", "name": "Kids", "query_log": "blocked_and_problems"}),
    )
    .await;
    c.state
        .db
        .write(|db| {
            db.execute(
                "UPDATE profiles SET intent_json = '{broken' WHERE id = 'kids'",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let (st, v) = send(&c, Method::GET, "/profiles/kids/resolved", Value::Null).await;
    assert_eq!(st, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["error"]["code"], "intent_unreadable", "{v}");
    let (_, p) = get(&c, "/profiles/kids").await;
    assert_eq!(
        p["query_log"], "blocked_and_problems",
        "it runs with its last definition: {p}"
    );
    // A save of a whole intent replaces it; the view is back, with what the save sets.
    ok(
        &c,
        Method::PUT,
        "/profiles/kids",
        json!({"id": "kids", "name": "Kids", "query_log": "blocked_and_problems"}),
    )
    .await;
    let (st, v) = send(&c, Method::GET, "/profiles/kids/resolved", Value::Null).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["provenance"]["query_log"]["source"], "override");

    ok(
        &c,
        Method::PUT,
        "/settings",
        json!({"retention": {"short_term": "2d"}}),
    )
    .await;
    let v = ok(
        &c,
        Method::POST,
        "/edge-drafts/resolve",
        json!({"logging": {"retention_h": 5}}),
    )
    .await;
    assert_eq!(v["effective"]["logging"]["retention_h"], 48, "{v}");
    assert_eq!(v["effective"]["overlay_budget_mib"], 16);
}

/// Settings that can't be read give no view for any other kind with live defaults either: what was written
/// there could be a credential, and a form that started without them would drop them. The record still runs with
/// its last definition, and a save of a whole one replaces them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unreadable_settings_give_no_view_and_a_whole_save_replaces_them() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    let kinds = [
        (
            "upstreams",
            "upstreams",
            json!({"id": "up", "name": "Up", "protocol": "dot", "ip": "192.0.2.53", "port": 853, "tls_host": "dns.example", "operator": "own"}),
        ),
        (
            "upstream-groups",
            "upstream_groups",
            json!({"id": "up-group", "name": "Group", "upstreams": ["up"]}),
        ),
        (
            "lookup-providers",
            "lookup_providers",
            json!({"id": "look", "name": "Look", "module": "http_json", "config": {"url": "https://intel.example/{domain}", "verdict": {"path": "$.risk", "block_if": ">= 7"}}}),
        ),
        (
            "feed-providers",
            "feed_providers",
            json!({"id": "lists", "name": "Lists", "module": "http", "config": {"url": "https://lists.example/a.txt"}}),
        ),
        (
            "feeds",
            "feeds",
            json!({"id": "own", "name": "Own", "format": "adblock", "modes": {"ip": {"mode": "drop"}}}),
        ),
    ];
    for (path, table, body) in &kinds {
        ok(&c, Method::POST, &format!("/{path}"), body.clone()).await;
        let id = body["id"].as_str().unwrap();
        let before = get(&c, &format!("/{path}/{id}")).await.1;
        for raw in [
            r#"{"config": {"api_key": "in-clear-7391""#,
            r#"["in-clear-7391"]"#,
            "null",
        ] {
            let sql = format!("UPDATE {table} SET intent_json = ?1 WHERE id = ?2");
            let (raw, of) = (raw.to_owned(), id.to_owned());
            c.state
                .db
                .write(move |db| Ok::<_, anyhow::Error>(db.execute(&sql, [raw, of])?))
                .await
                .unwrap();
            let (st, v) = get(&c, &format!("/{path}/{id}/resolved")).await;
            assert!(!v.to_string().contains("in-clear-7391"), "{path}: {v}");
            assert_eq!(st, StatusCode::CONFLICT, "{path}: {v}");
            assert_eq!(v["error"]["code"], "intent_unreadable", "{path}: {v}");
            assert_eq!(get(&c, &format!("/{path}/{id}")).await.1, before, "{path}");
            ok(&c, Method::PUT, &format!("/{path}/{id}"), body.clone()).await;
            let v = ok(&c, Method::GET, &format!("/{path}/{id}/resolved"), Value::Null).await;
            assert_eq!(v["stored"]["name"], body["name"], "{path}: {v}");
        }
    }
    // A start keeps both the definition and the text.
    let wanted = [
        ("upstreams", "up", "null"),
        ("upstream_groups", "up-group", "[1]"),
        ("lookup_providers", "look", "null"),
        ("feed_providers", "lists", "null"),
        ("feeds", "own", "{broken"),
    ];
    c.state
        .db
        .write(move |db| {
            for (table, id, raw) in wanted {
                let sql = format!("UPDATE {table} SET intent_json = ?1 WHERE id = ?2");
                db.execute(&sql, [raw, id])?;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let c = restarted(c).await;
    for ((path, _, body), (table, id, raw)) in kinds.iter().zip(wanted) {
        let (st, v) = get(&c, &format!("/{path}/{id}/resolved")).await;
        assert_eq!(st, StatusCode::CONFLICT, "{path}: {v}");
        assert_eq!(get(&c, &format!("/{path}/{id}")).await.1["name"], body["name"]);
        let sql = format!("SELECT intent_json FROM {table} WHERE id = ?1");
        let kept = c
            .state
            .db
            .read(move |db| Ok::<_, anyhow::Error>(db.query_row(&sql, [id], |r| r.get::<_, String>(0))?))
            .await
            .unwrap();
        assert_eq!(kept, raw, "{path}: never rewritten");
    }
}

/// #71 review: an edge whose `intent_json` is a JSON array gives no view (`409`), not a view of its
/// managed fields alone; it keeps its last settings through a restart; a save of a whole intent
/// repairs it.
#[tokio::test(flavor = "multi_thread")]
async fn an_edge_intent_that_isn_t_an_object_gives_no_view_and_survives_a_restart() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    let key = format!("SHA256:{}A", "C".repeat(42));
    let out = ok(
        &c,
        Method::POST,
        "/edges",
        json!({"name": "e1", "key": key, "cache": {"size_mib": 32}}),
    )
    .await;
    let id = out["id"].as_str().unwrap().to_string();
    for raw in ["[]", "null"] {
        let r = raw.to_string();
        c.state
            .db
            .write(move |db| {
                db.execute("UPDATE edges SET intent_json = ?1", [&r])?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        let (st, v) = send(&c, Method::GET, &format!("/edges/{id}/resolved"), Value::Null).await;
        assert_eq!(st, StatusCode::CONFLICT, "{raw}: {v}");
        assert_eq!(v["error"]["code"], "intent_unreadable");
        let (_, e) = get(&c, &format!("/edges/{id}")).await;
        assert_eq!(e["cache"]["size_mib"], 32, "{raw}: its last settings: {e}");
    }
    let c = restarted(c).await;
    let (_, e) = get(&c, &format!("/edges/{id}")).await;
    assert_eq!(e["cache"]["size_mib"], 32, "after a restart: {e}");
    let (st, _) = send(&c, Method::GET, &format!("/edges/{id}/resolved"), Value::Null).await;
    assert_eq!(st, StatusCode::CONFLICT);
    ok(
        &c,
        Method::PUT,
        &format!("/edges/{id}"),
        json!({"name": "e1", "key": key, "cache": {"size_mib": 32}}),
    )
    .await;
    let v = ok(&c, Method::GET, &format!("/edges/{id}/resolved"), Value::Null).await;
    assert_eq!(v["provenance"]["cache.size_mib"]["source"], "override", "{v}");
}

/// #71 review: a read-modify-write is conditional on the revision it read. A save sent with a
/// resolved view's `revision` is refused (`409 intent_changed`) once anything changed the profile
/// or edge since, one that only sets a value equal to its default included, and changes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_save_composed_from_a_read_is_refused_once_the_entity_changed() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    ok(
        &c,
        Method::POST,
        "/profiles",
        json!({"id": "kids", "name": "Kids"}),
    )
    .await;
    let read = ok(&c, Method::GET, "/profiles/kids/resolved", Value::Null).await;
    let rev = read["revision"].as_str().unwrap().to_string();
    assert_eq!(rev.len(), 32);
    // Another editor pins the query log at its default: nothing a read of the profile shows.
    ok(
        &c,
        Method::PUT,
        "/profiles/kids",
        json!({"id": "kids", "name": "Kids", "query_log": "all"}),
    )
    .await;
    let (st, v) = send(
        &c,
        Method::PUT,
        &format!("/profiles/kids?base_revision={rev}"),
        json!({"id": "kids", "name": "Renamed"}),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["error"]["code"], "intent_changed");
    let (_, p) = get(&c, "/profiles/kids").await;
    assert_eq!(p["name"], "Kids", "nothing changed: {p}");
    // The journal tells the pin from inheritance although what runs is the same.
    let (_, page) = get(&c, "/config-changes?entity=profile&entity_id=kids").await;
    let pin = &page["items"][0]["diff"]["changes"];
    assert_eq!(
        pin.as_object().unwrap().keys().collect::<Vec<_>>(),
        ["intent"],
        "{page}"
    );
    assert_eq!(pin["intent"]["after"]["query_log"], "all", "{page}");
    assert!(pin["intent"]["before"].get("query_log").is_none(), "{page}");
    // Composed again from what it holds now, it goes through.
    let now = ok(&c, Method::GET, "/profiles/kids/resolved", Value::Null).await;
    assert_ne!(now["revision"], read["revision"]);
    let rev = now["revision"].as_str().unwrap().to_string();
    ok(
        &c,
        Method::PUT,
        &format!("/profiles/kids?base_revision={rev}"),
        json!({"id": "kids", "name": "Renamed", "query_log": "all"}),
    )
    .await;
    let (st, _) = send(
        &c,
        Method::PUT,
        "/profiles/kids?base_revision=nope",
        json!({"id": "kids", "name": "Renamed"}),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let key = format!("SHA256:{}A", "D".repeat(42));
    let out = ok(&c, Method::POST, "/edges", json!({"name": "e1", "key": key})).await;
    let id = out["id"].as_str().unwrap().to_string();
    let rev = ok(&c, Method::GET, &format!("/edges/{id}/resolved"), Value::Null).await["revision"]
        .as_str()
        .unwrap()
        .to_string();
    ok(
        &c,
        Method::PUT,
        &format!("/edges/{id}"),
        json!({"name": "e1", "key": key, "cache": {"size_mib": 8}}),
    )
    .await;
    let (st, v) = send(
        &c,
        Method::PUT,
        &format!("/edges/{id}?base_revision={rev}"),
        json!({"name": "e2", "key": key}),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["error"]["code"], "intent_changed");
    let (_, e) = get(&c, &format!("/edges/{id}")).await;
    assert_eq!(e["name"], "e1");
}

/// Conditional saves (`base_revision`) for feeds and feed providers: resolved views expose a
/// 32-hex revision that changes when stored intent or definition changes (including pinning a
/// default value), stale `base_revision` returns `409 intent_changed` without mutating state,
/// malformed `base_revision` returns `400`, and current `base_revision` succeeds.
#[tokio::test(flavor = "multi_thread")]
async fn feed_and_provider_conditional_saves_reject_stale_base_revision() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;

    // 1. Feed conditional save.
    ok(
        &c,
        Method::POST,
        "/feeds",
        json!({
            "id": "manual-rev",
            "name": "Manual Rev",
            "format": "plain",
            "category": "mixed",
            "enabled": true
        }),
    )
    .await;
    let feed_read = ok(&c, Method::GET, "/feeds/manual-rev/resolved", Value::Null).await;
    let feed_rev = feed_read["revision"].as_str().unwrap().to_string();
    assert_eq!(feed_rev.len(), 32);

    // Another writer pins `strict_hostnames: false` (equal to the default): revision must move.
    ok(
        &c,
        Method::PUT,
        "/feeds/manual-rev",
        json!({
            "id": "manual-rev",
            "name": "Manual Rev",
            "format": "plain",
            "category": "mixed",
            "enabled": true,
            "format_options": {"strict_hostnames": false}
        }),
    )
    .await;
    let (st, v) = send(
        &c,
        Method::PUT,
        &format!("/feeds/manual-rev?base_revision={feed_rev}"),
        json!({
            "id": "manual-rev",
            "name": "Stale Feed",
            "format": "plain",
            "category": "mixed",
            "enabled": true
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["error"]["code"], "intent_changed");
    let (_, feed_after) = get(&c, "/feeds/manual-rev").await;
    assert_eq!(
        feed_after["name"], "Manual Rev",
        "stale write must change nothing"
    );

    let (st, _) = send(
        &c,
        Method::PUT,
        "/feeds/manual-rev?base_revision=not-a-rev",
        json!({
            "id": "manual-rev",
            "name": "Manual Rev",
            "format": "plain",
            "category": "mixed",
            "enabled": true
        }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let feed_now = ok(&c, Method::GET, "/feeds/manual-rev/resolved", Value::Null).await;
    let feed_rev2 = feed_now["revision"].as_str().unwrap().to_string();
    assert_ne!(feed_rev2, feed_rev);
    ok(
        &c,
        Method::PUT,
        &format!("/feeds/manual-rev?base_revision={feed_rev2}"),
        json!({
            "id": "manual-rev",
            "name": "Fresh Feed",
            "format": "plain",
            "category": "mixed",
            "enabled": true,
            "format_options": {"strict_hostnames": false}
        }),
    )
    .await;
    let (_, feed_final) = get(&c, "/feeds/manual-rev").await;
    assert_eq!(feed_final["name"], "Fresh Feed");

    // 2. Feed provider conditional save.
    ok(
        &c,
        Method::POST,
        "/feed-providers",
        json!({
            "id": "http-rev",
            "name": "HTTP Rev",
            "module": "http",
            "enabled": true,
            "config": {"url": "https://lists.example/a.txt"}
        }),
    )
    .await;
    let prov_read = ok(&c, Method::GET, "/feed-providers/http-rev/resolved", Value::Null).await;
    let prov_rev = prov_read["revision"].as_str().unwrap().to_string();
    assert_eq!(prov_rev.len(), 32);

    // Another writer changes the URL.
    ok(
        &c,
        Method::PUT,
        "/feed-providers/http-rev",
        json!({
            "id": "http-rev",
            "name": "HTTP Rev",
            "module": "http",
            "enabled": true,
            "config": {"url": "https://lists.example/b.txt"}
        }),
    )
    .await;
    let (st, v) = send(
        &c,
        Method::PUT,
        &format!("/feed-providers/http-rev?base_revision={prov_rev}"),
        json!({
            "id": "http-rev",
            "name": "Stale Provider",
            "module": "http",
            "enabled": true,
            "config": {"url": "https://lists.example/c.txt"}
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["error"]["code"], "intent_changed");
    let (_, prov_after) = get(&c, "/feed-providers/http-rev").await;
    assert_eq!(prov_after["config"]["url"], "https://lists.example/b.txt");
    assert_eq!(prov_after["name"], "HTTP Rev");

    let (st, _) = send(
        &c,
        Method::PUT,
        "/feed-providers/http-rev?base_revision=bad",
        json!({
            "id": "http-rev",
            "name": "HTTP Rev",
            "module": "http",
            "enabled": true,
            "config": {"url": "https://lists.example/b.txt"}
        }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let prov_now = ok(&c, Method::GET, "/feed-providers/http-rev/resolved", Value::Null).await;
    let prov_rev2 = prov_now["revision"].as_str().unwrap().to_string();
    assert_ne!(prov_rev2, prov_rev);
    ok(
        &c,
        Method::PUT,
        &format!("/feed-providers/http-rev?base_revision={prov_rev2}"),
        json!({
            "id": "http-rev",
            "name": "Fresh Provider",
            "module": "http",
            "enabled": true,
            "config": {"url": "https://lists.example/b.txt"}
        }),
    )
    .await;
    let (_, prov_final) = get(&c, "/feed-providers/http-rev").await;
    assert_eq!(prov_final["name"], "Fresh Provider");
}

/// The same for lookup providers. Core changes the cache generation by itself, so a flush is no change here.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lookup_provider_conditional_saves_reject_a_stale_base_revision() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    quad9_group(&c, "q9", "dot").await;
    let named = |name: &str, preset: Value| {
        let mut provider = quad9();
        provider["name"] = name.into();
        provider["preset"] = preset;
        provider
    };
    let preset = || json!({"id": "quad9"});
    ok(&c, Method::POST, "/lookup-providers", named("Quad9", preset())).await;
    let revision = async || {
        let view = ok(&c, Method::GET, "/lookup-providers/q9/resolved", Value::Null).await;
        view["revision"].as_str().unwrap().to_owned()
    };
    let path = |revision: &str| format!("/lookup-providers/q9?base_revision={revision}");
    let first = revision().await;
    ok(&c, Method::POST, "/lookup-providers/q9/flush", json!({})).await;
    assert_eq!(revision().await, first);

    // Two people save what they read before.
    ok(&c, Method::PUT, &path(&first), named("Mine", preset())).await;
    let (status, v) = send(&c, Method::PUT, &path(&first), named("Theirs", preset())).await;
    assert_eq!(status, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["error"]["code"], "intent_changed");
    assert_eq!(get(&c, "/lookup-providers/q9").await.1["name"], "Mine");

    // One without its preset is another one too.
    let second = revision().await;
    ok(
        &c,
        Method::PUT,
        "/lookup-providers/q9",
        named("Mine", Value::Null),
    )
    .await;
    let (status, v) = send(&c, Method::PUT, &path(&second), named("Theirs", preset())).await;
    assert_eq!(status, StatusCode::CONFLICT, "{v}");
    let (status, _) = send(&c, Method::PUT, &path("bad"), named("Theirs", preset())).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    ok(
        &c,
        Method::PUT,
        &path(&revision().await),
        named("Theirs", preset()),
    )
    .await;
}

/// #66: a group's route is an override no preset sets, with provenance: left out it inherits
/// direct, a stored `null` is an explicit direct route, and a proxy id names one. A release that
/// can't build the group's preset keeps the group with its last members and its route, never
/// direct.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_groups_route_has_provenance_and_survives_a_preset_the_release_cant_build() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    ok(
        &c,
        Method::POST,
        "/proxies",
        json!({"id": "relay", "name": "Relay", "protocol": "socks5",
        "address": "192.0.2.10:1080"}),
    )
    .await;
    let group = json!({"id": "q9", "name": "Quad9", "strategy": "failover",
        "preset": {"id": "quad9", "params": {"transport": "dot"}}, "exclude": ["v6a", "v6b"]});
    ok(&c, Method::POST, "/upstream-groups", group.clone()).await;
    let (_, v) = get(&c, "/upstream-groups/q9/resolved").await;
    assert_eq!(v["effective"]["proxy"], Value::Null, "{v}");
    assert_eq!(v["provenance"]["proxy"]["source"], "default", "inherited: {v}");
    let mut direct = group.clone();
    direct["proxy"] = Value::Null;
    ok(&c, Method::PUT, "/upstream-groups/q9", direct).await;
    let (_, v) = get(&c, "/upstream-groups/q9/resolved").await;
    assert_eq!(v["effective"]["proxy"], Value::Null, "{v}");
    assert_eq!(
        v["provenance"]["proxy"]["source"], "override",
        "explicit direct: {v}"
    );
    let mut routed = group;
    routed["proxy"] = json!("relay");
    ok(&c, Method::PUT, "/upstream-groups/q9", routed).await;
    let (_, v) = get(&c, "/upstream-groups/q9/resolved").await;
    assert_eq!(v["effective"]["proxy"], "relay", "{v}");
    assert_eq!(v["provenance"]["proxy"]["source"], "override", "{v}");
    c.state
        .db
        .write(|db| {
            db.execute(
                "UPDATE upstream_groups SET preset_json = '{\"id\": \"gone\"}' WHERE id = 'q9'",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let c = restarted(c).await;
    let (_, v) = get(&c, "/upstream-groups/q9/resolved").await;
    assert!(v["preset_problem"].is_string(), "{v}");
    let m = c.state.config.model().await.unwrap();
    let g = &m.upstream_groups["q9"];
    assert_eq!(g.proxy.as_deref(), Some("relay"), "the last route, never direct");
    assert_eq!(g.upstreams.len(), 2, "its last members");
}
