//! Rollout status (#119; UI need A-3): for each version core names for an edge, whether the
//! edge runs it and why not yet, in the edge's status and for the fleet in `GET rollout`. Core
//! derives it from what it named and from the edge's reports; nothing an edge sends about its
//! activation ends the session.

use crate::common;

use common::edge::{FakeEdge, eventually, heartbeat, hello, send};
use common::{Core, client};
use jiff::Timestamp;
use serde_json::{Value, json};

fn plain() -> Option<Value> {
    Some(json!({"web": {"tls": "off"}}))
}

async fn get(c: &Core, path: &str) -> Value {
    let r = client()
        .get(format!("{}/api/ui/v1/{path}", c.base("http")))
        .header("cookie", c.cookie())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200, "{path}");
    r.json().await.unwrap()
}

/// `GET edges/{id}/status`, as the UI reads it.
async fn status(c: &Core, edge: &str) -> Value {
    get(c, &format!("edges/{edge}/status")).await
}

/// The fleet view's entry for the edge named `name`.
async fn fleet(c: &Core, name: &str) -> Value {
    let v = get(c, "rollout").await;
    v["edges"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"] == name)
        .cloned()
        .unwrap_or_else(|| panic!("no {name} in {v}"))
}

/// The item of `kind` and `target` in a rollout block.
fn item(rollout: &Value, kind: &str, target: &str) -> Value {
    let list = |key: &str| {
        rollout[key]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["target"] == target)
            .cloned()
    };
    let found = match kind {
        "config" => Some(rollout["config"].clone()).filter(Value::is_object),
        "bundle" => list("bundles"),
        _ => list("verdict_sets"),
    };
    found.unwrap_or_else(|| panic!("no {kind} {target:?} in {rollout}"))
}

fn now() -> String {
    picket_api::time::format_micros(&Timestamp::now())
}

/// A heartbeat reporting the config `cfg` running, with `versions` bundles and an activation
/// status.
fn report(n: u64, cfg: &str, bundles: Value, not_loaded: Value, activation: Value) -> Value {
    let mut hb = heartbeat("b1", Timestamp::now(), 1000 * n, n);
    hb["have"] = json!({"config": [cfg], "fetched": cfg, "activation": activation});
    hb["versions"] =
        json!({"config": picket_api::ids::short_id(cfg), "bundles": bundles, "not_loaded": not_loaded});
    json!({"type": "heartbeat", "data": hb})
}

/// What core names for `edge` once its startup work has settled (the first builds published,
/// the publisher idle): the config and each bundle's head.
async fn named(c: &Core, edge: &str) -> (String, Vec<(String, String)>) {
    common::wait::settled(c).await;
    let v = status(c, edge).await;
    assert_eq!(v["missing_heads"], json!([]), "{v}");
    let cfg = v["rollout"]["config"]["published"]
        .as_str()
        .unwrap_or_else(|| panic!("core names no config: {v}"))
        .to_owned();
    let bundles: Vec<(String, String)> = v["rollout"]["bundles"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| {
            (
                b["target"].as_str().unwrap().to_owned(),
                b["published"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert!(bundles.len() >= 2, "{v}");
    (cfg, bundles)
}

#[tokio::test(flavor = "multi_thread")]
async fn rollout_shows_what_core_names_against_what_each_edge_runs() {
    let c = common::start_core(plain()).await;
    c.state
        .edges
        .hub
        .set_heartbeat_interval(std::time::Duration::ZERO);
    let a = FakeEdge::registered(&c, "edge-a").await;
    let b = FakeEdge::registered(&c, "edge-b").await;
    assert!(a.config(None).await.1.is_some() && b.config(None).await.1.is_some());
    let (cfg, bundles) = named(&c, &a.id).await;
    named(&c, &b.id).await;
    let ((b1, h1), (b2, h2)) = (bundles[0].clone(), bundles[1].clone());
    let short = picket_api::ids::short_id;

    // Core names a config and bundle heads for each edge and has heard from neither:
    // unconfirmed. It says what it knows, not that the edges are behind.
    for name in ["edge-a", "edge-b"] {
        let e = fleet(&c, name).await;
        assert_eq!(
            (e["online"].as_bool(), e["state"].as_str()),
            (Some(false), Some("unconfirmed")),
            "{e}"
        );
        for i in [item(&e, "config", ""), item(&e, "bundle", &b1)] {
            assert_eq!(
                (i["state"].as_str(), i["reason"].as_str()),
                (Some("unconfirmed"), Some("offline")),
                "{i}"
            );
            assert!(i["published"].is_string() && i["published_at"].is_string());
            assert_eq!(i["applied"], Value::Null);
            assert_eq!(i["pending_since"], i["published_at"]);
        }
        assert_eq!(e["activation"], Value::Null);
    }

    // Edge a reports the config running and works on the object's bundles: the config is
    // applied, with when core first saw it; the bundles are pending, activating.
    let (mut ws, _) = a.session(hello("b1")).await;
    let since = now();
    let activating =
        json!({"target": cfg, "state": "activating", "since": since, "steps": {"done": 0, "total": 2}});
    send(&mut ws, report(1, &cfg, json!({}), json!({}), activating)).await;
    assert!(
        eventually(|| async {
            item(&status(&c, &a.id).await["rollout"], "config", "")["state"] == "applied"
        })
        .await
    );
    let v = status(&c, &a.id).await;
    let i = item(&v["rollout"], "config", "");
    assert_eq!(i["applied"], short(&cfg));
    assert!(i["applied_at"].is_string(), "{i}");
    assert_eq!((&i["pending_since"], &i["reason"]), (&Value::Null, &Value::Null));
    let i = item(&v["rollout"], "bundle", &b1);
    assert_eq!(
        (i["state"].as_str(), i["reason"].as_str()),
        (Some("pending"), Some("activating")),
        "{i}"
    );
    assert_eq!(v["rollout"]["state"], "pending");
    assert_eq!(v["activation"]["state"], "activating");
    assert_eq!(v["activation"]["target"], cfg.as_str());
    assert_eq!(v["activation"]["steps"], json!({"done": 0, "total": 2}));
    // The fleet view says the same for a; b is still unconfirmed.
    let e = fleet(&c, "edge-a").await;
    assert_eq!(
        (e["online"].as_bool(), e["state"].as_str()),
        (Some(true), Some("pending"))
    );
    assert_eq!(e["config"], v["rollout"]["config"]);
    assert_eq!(e["bundles"], v["rollout"]["bundles"]);
    assert_eq!(fleet(&c, "edge-b").await["state"], "unconfirmed");

    // The edge says why a bundle isn't running: a file it can't fetch yet, retried. The other
    // bundle waits behind it.
    let stuck = json!({"target": cfg, "state": "retrying", "since": since, "steps": {"done": 0, "total": 2},
        "failure": {"component": "bundle", "id": b1, "head": h1, "part": "head", "stage": "fetch",
                    "reason": "no route to core", "attempts": 3, "since": since, "at": since, "retry_at": since}});
    send(&mut ws, report(2, &cfg, json!({}), json!({}), stuck)).await;
    assert!(
        eventually(|| async {
            item(&status(&c, &a.id).await["rollout"], "bundle", &b1)["reason"] == "waiting_for_download"
        })
        .await
    );
    let v = status(&c, &a.id).await;
    let i = item(&v["rollout"], "bundle", &b1);
    assert_eq!(
        (i["state"].as_str(), i["detail"].as_str()),
        (Some("pending"), Some("no route to core")),
        "{i}"
    );
    assert_eq!(
        (i["published"].as_str(), i["applied"].as_str()),
        (Some(h1.as_str()), None)
    );
    assert_eq!(i["pending_since"], i["published_at"]);
    let i = item(&v["rollout"], "bundle", &b2);
    assert_eq!(
        (i["state"].as_str(), i["reason"].as_str()),
        (Some("pending"), Some("behind_failure")),
        "{i}"
    );
    assert_eq!(i["detail"], "bundle Common allows: no route to core");
    // Its name as it is now, without another report.
    common::bundles::rename(&c, "bundles", &b1, "Ads & trackers").await;
    let named = "bundle Ads & trackers: no route to core";
    let waiting = item(&status(&c, &a.id).await["rollout"], "bundle", &b2);
    assert_eq!(waiting["detail"], named);
    assert_eq!(item(&fleet(&c, "edge-a").await, "bundle", &b2)["detail"], named);
    assert_eq!(item(&v["rollout"], "config", "")["state"], "applied");
    assert_eq!(v["activation"]["failure"]["attempts"], 3);

    // Refused for good because it doesn't fit: failed, over budget.
    let refused = json!({"target": cfg, "state": "blocked", "since": since,
        "failure": {"component": "bundle", "id": b1, "head": h1, "stage": "budget",
                    "reason": "would take 500 MiB", "attempts": 1, "since": since, "at": since}});
    send(&mut ws, report(3, &cfg, json!({}), json!({}), refused)).await;
    assert!(eventually(|| async { status(&c, &a.id).await["rollout"]["state"] == "failed" }).await);
    let i = item(&status(&c, &a.id).await["rollout"], "bundle", &b1);
    assert_eq!(
        (i["state"].as_str(), i["reason"].as_str()),
        (Some("failed"), Some("over_budget")),
        "{i}"
    );
    assert_eq!(fleet(&c, "edge-a").await["state"], "failed");

    // Both heads run, but one's cold part isn't loaded (no usable SSD): pending, not applied.
    let running = json!({b1.as_str(): short(&h1), b2.as_str(): short(&h2)});
    let partly = json!({"target": cfg, "state": "applied", "since": since,
        "not_loaded": [{"component": "bundle", "id": b1, "reason": "storage_unavailable"}]});
    send(
        &mut ws,
        report(4, &cfg, running.clone(), json!({"cold": [b1]}), partly),
    )
    .await;
    assert!(
        eventually(|| async {
            item(&status(&c, &a.id).await["rollout"], "bundle", &b1)["reason"] == "storage_unavailable"
        })
        .await
    );
    let v = status(&c, &a.id).await;
    let i = item(&v["rollout"], "bundle", &b1);
    assert_eq!(
        (i["state"].as_str(), i["applied"].as_str()),
        (Some("pending"), Some(short(&h1))),
        "{i}"
    );
    assert_eq!(item(&v["rollout"], "bundle", &b2)["state"], "applied");
    assert_eq!(v["rollout"]["state"], "pending");

    // All of it loaded: applied.
    let applied = json!({"target": cfg, "state": "applied", "since": now()});
    send(&mut ws, report(5, &cfg, running, json!({}), applied)).await;
    assert!(eventually(|| async { status(&c, &a.id).await["rollout"]["state"] == "applied" }).await);
    let i = item(&status(&c, &a.id).await["rollout"], "bundle", &b1);
    assert!(i["applied_at"].is_string(), "{i}");
    assert_eq!(i["pending_since"], Value::Null);
    assert_eq!(fleet(&c, "edge-b").await["state"], "unconfirmed");
}

/// The warning about a version that failed resolves once the edge fully runs the version core names
/// instead. It stays while the edge runs the version before, while the replacement fails or is
/// only partly active. The same goes for a bundle core
/// no longer names for the edge, once the edge runs the config without it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_versions_warning_ends_when_the_edge_runs_its_replacement() {
    use common::bundles::{build, manual_feed, put_entity, save};
    let mut settings = plain().unwrap();
    settings["alerts"] = json!({"delays": {"edge_activation_failed": "0s"}});
    let c = common::start_core(Some(settings)).await;
    c.state
        .edges
        .hub
        .set_heartbeat_interval(std::time::Duration::ZERO);
    let a = FakeEdge::registered(&c, "edge-a").await;
    manual_feed(&c, "rf", json!({})).await;
    save(&c, "rf", "||one.example^\n").await;
    put_entity(
        &c,
        "bundles",
        "rb",
        json!({"id": "rb", "name": "rb", "feeds": [{"feed": "rf"}]}),
    )
    .await;
    build(&c, "rb").await.unwrap();
    let mut profile = get(&c, "profiles/default").await;
    let without = profile.clone();
    profile["block"].as_array_mut().unwrap().push(json!("rb"));
    put_entity(&c, "profiles", "default", profile).await;
    // What core names: the config, and the bundle's head while it names one.
    let names = || async {
        let (cfg, bundles) = named(&c, &a.id).await;
        let head = bundles.into_iter().find(|(b, _)| b == "rb").map(|(_, h)| h);
        (cfg, head)
    };
    let publish = |text: &'static str| {
        let (c, names) = (&c, &names);
        async move {
            save(c, "rf", text).await;
            let head = build(c, "rb").await.unwrap();
            assert_eq!(names().await.1.as_ref(), Some(&head));
            head
        }
    };
    let (cfg1, h1) = names().await;
    let h1 = h1.unwrap();
    let (mut ws, _) = a.session(hello("b1")).await;
    let seq = std::cell::Cell::new(0u64);
    let next = || {
        seq.set(seq.get() + 1);
        seq.get()
    };
    // What the next report says failed.
    let failing = std::cell::RefCell::new(json!(null));
    let fail = |component: &str, id: Value, head: &str| {
        let at = now();
        *failing.borrow_mut() = json!({"state": "retrying", "since": at, "failure": {
            "component": component, "id": id, "head": head, "stage": "fetch",
            "reason": "core doesn't have it (404)", "attempts": 1, "since": at, "at": at}});
    };
    let failed_head = |h: &str| fail("bundle", json!("rb"), h);
    let open = |target: String| {
        let (c, a) = (&c, &a);
        async move {
            let key = format!("edge_activation_failed:{}:{target}", a.id);
            let alert = c.state.alerts.get_by_key(&key).await.unwrap().expect("raised");
            alert.state == picket_core::alerts::AlertState::Open
        }
    };
    // Sends a report and waits until core has stored it: its alert changes commit with it.
    macro_rules! reports {
        ($cfg:expr, $rb:expr, $not_loaded:expr, $at:expr) => {{
            let n = next();
            let bundles: Value = $rb.map_or(json!({}), |v: Value| json!({"rb": v}));
            let mut hb = report(n, $cfg, bundles, $not_loaded, failing.take());
            hb["data"]["ts"] = json!($at);
            send(&mut ws, hb).await;
            let stored = || async {
                let (id, up) = (a.id.clone(), i64::try_from(1000 * n).unwrap());
                c.state
                    .db
                    .read(move |db| {
                        Ok::<_, anyhow::Error>(db.query_row(
                            "SELECT json_extract(heartbeat_json, '$.up_ms') = ?2 FROM edge_status WHERE edge_id = ?1",
                            rusqlite::params![id, up],
                            |r| r.get::<_, Option<bool>>(0),
                        )?)
                    })
                    .await
                    .unwrap()
                    .unwrap_or(false)
            };
            assert!(eventually(stored).await, "report {n} stored");
        }};
    }
    let short = |h: &str| json!(picket_api::ids::short_id(h));
    reports!(&cfg1, Some(short(&h1)), json!({}), now());

    // The new version fails and the edge goes back to the one before.
    let h2 = publish("||two.example^\n").await;
    failed_head(&h2);
    let two = format!("bundle:rb:{h2}");
    reports!(&cfg1, Some(short(&h1)), json!({}), now());
    assert!(open(two.clone()).await, "the edge runs the version before");
    // Its replacement: named, then failing too, then partly active, then without its cold part.
    let h3 = publish("||three.example^\n").await;
    reports!(&cfg1, Some(short(&h1)), json!({}), now());
    assert!(open(two.clone()).await, "the replacement isn't running yet");
    failed_head(&h3);
    let three = format!("bundle:rb:{h3}");
    let parts = json!({"head": short(&h3), "shards": {"0": short(&h3)}, "ip_shards": {}, "segments": {}});
    reports!(&cfg1, Some(parts), json!({}), now());
    assert!(
        open(two.clone()).await && open(three.clone()).await,
        "partly active"
    );
    reports!(&cfg1, Some(short(&h3)), json!({"cold": ["rb"]}), now());
    assert!(open(two.clone()).await, "its cold part isn't loaded");
    reports!(&cfg1, Some(short(&h3)), json!({}), now());
    assert!(!open(two).await && !open(three).await, "the replacement runs");

    // A failed version of a bundle core stops naming, and a failed config core replaces.
    let h4 = publish("||four.example^\n").await;
    failed_head(&h4);
    reports!(&cfg1, Some(short(&h3)), json!({}), now());
    let four = format!("bundle:rb:{h4}");
    put_entity(&c, "profiles", "default", without.clone()).await;
    let (cfg2, gone) = names().await;
    assert_eq!(gone, None);
    fail("config", json!(null), &cfg2);
    let config = format!("config:{cfg2}");
    reports!(&cfg1, Some(short(&h3)), json!({}), now());
    assert!(
        open(four.clone()).await,
        "the edge still runs the config with the bundle"
    );
    let mut renamed = without;
    renamed["block_response"] = json!({"type": "nxdomain", "ttl": 77});
    put_entity(&c, "profiles", "default", renamed).await;
    let (cfg3, _) = names().await;
    assert_ne!(cfg3, cfg2);
    reports!(&cfg1, Some(short(&h3)), json!({}), now());
    assert!(open(four.clone()).await && open(config.clone()).await);
    reports!(&cfg3, None::<Value>, json!({}), now());
    assert!(
        !open(four).await && !open(config).await,
        "the edge runs the config without it"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_activation_status_is_bounded_and_never_ends_the_session() {
    let c = common::start_core(plain()).await;
    c.state
        .edges
        .hub
        .set_heartbeat_interval(std::time::Duration::ZERO);
    let a = FakeEdge::registered(&c, "edge-a").await;
    let (_, Some(cfg), _) = a.config(None).await else {
        panic!()
    };
    let (mut ws, _) = a.session(hello("b1")).await;
    let far = "2999-01-01T00:00:00.000000Z";
    let wild = json!({"target": "not-an-id", "state": "blocked", "since": far,
        "failure": {"component": "nonsense", "id": "x y", "head": "short", "part": "p q", "stage": "Stage!",
                    "reason": "r".repeat(50_000), "attempts": 4_000_000_000u64, "since": far, "at": far},
        "not_loaded": (0..200).map(|i| json!({"component": "bundle", "id": format!("b{i}"),
                                              "reason": "x".repeat(1000)})).collect::<Vec<_>>()});
    send(&mut ws, report(1, &cfg, json!({}), json!({}), wild)).await;
    assert!(eventually(|| async { status(&c, &a.id).await["activation"]["state"] == "blocked" }).await);
    let v = status(&c, &a.id).await;
    let act = &v["activation"];
    assert_eq!(act["target"], Value::Null);
    let f = &act["failure"];
    assert_eq!(
        (f["component"].as_str(), f["stage"].as_str()),
        (Some("config"), Some("unknown")),
        "{f}"
    );
    assert_eq!(
        (&f["id"], &f["head"], &f["part"]),
        (&Value::Null, &Value::Null, &Value::Null)
    );
    assert_eq!(f["reason"].as_str().unwrap().len(), 512);
    assert_eq!(act["not_loaded"].as_array().unwrap().len(), 64);
    // Times from an edge's clock in the future are shown as now, so an age is never negative.
    let shown: Timestamp = act["since"].as_str().unwrap().parse().unwrap();
    assert!(shown <= Timestamp::now(), "{shown}");
    // The session goes on: the next report shows.
    let applied = json!({"target": cfg, "state": "applied", "since": now()});
    send(&mut ws, report(2, &cfg, json!({}), json!({}), applied)).await;
    assert!(eventually(|| async { status(&c, &a.id).await["activation"]["state"] == "applied" }).await);
}

/// A config an edge had before, named again after another one, has been waiting since then: its id
/// is the same, but the edge was asked to leave it in between. A new manifest naming the same config
/// moves nothing, and the configuration view keeps the date it was first published.
#[tokio::test(flavor = "multi_thread")]
async fn a_config_named_again_has_waited_since_then() {
    use picket_core::config::model::EntityKind;
    use picket_core::config::{Actor, Op};
    use picket_core::edges::requests;

    let time = picket_core::clock::ManualTime::starting_at("2030-06-01T12:00:00Z".parse().unwrap());
    let c = common::start_core_at(plain(), &time).await;
    let edge = FakeEdge::registered(&c, "edge-a").await;
    let publish = || async {
        common::settled(&c).await;
        c.state.edges.publisher.render(&c.state, None).await.unwrap();
        let config = item(&fleet(&c, "edge-a").await, "config", "");
        (config["published"].clone(), config["pending_since"].clone())
    };
    let hour = std::time::Duration::from_secs(3600);

    let (a, first) = publish().await;
    time.advance(hour);
    let profile = json!({"id": "kids", "name": "Kids"});
    c.state
        .config
        .apply(EntityKind::Profile, Op::Create(profile), Actor::cli(), None)
        .await
        .unwrap();
    let (b, second) = publish().await;
    assert!(a != b && first != second, "{a} {b} {first} {second}");
    time.advance(hour);
    c.state
        .config
        .apply(EntityKind::Profile, Op::Delete("kids".into()), Actor::cli(), None)
        .await
        .unwrap();
    let undone = c.state.clock.now_ts();
    let (again, third) = publish().await;
    assert_eq!((&again, &third), (&a, &json!(undone)));

    time.advance(hour);
    let tag = edge.manifest(None).await.1;
    requests::flush(&c.state, &edge.id, None).await.unwrap();
    assert_eq!(publish().await, (a, third), "the same config");
    assert_ne!(edge.manifest(None).await.1, tag, "a new manifest");
    let view = get(&c, &format!("edges/{}/config", edge.id)).await;
    assert_eq!(view["published_at"], first, "{view}");
}
