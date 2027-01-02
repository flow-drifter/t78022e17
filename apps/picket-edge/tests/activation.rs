//! Bundle and verdict-set activation end to end (edge.md §3, §10, §13, §17; bundles.md §4–§7;
//! build-and-test.md §5 "Convergence", "Bundles", "Hot and cold parts", "Verdict caches"): a real
//! edge against an in-process mock core whose objects bucket serves bundles and verdict sets
//! built with picket-bundle's writer.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::disallowed_methods,
    reason = "integration test code: a failed unwrap or expect is the test's report, and it may cast freely"
)]

mod bundlekit;
mod dnsh;
mod helperkit;
mod support;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};

use bundlekit::*;
use dnsh::*;
use picket_api::logs::BundleVersion;
use picket_api::time::Timestamp;
use picket_bundle::verdict::VerdictKind;
use picket_edge::service::{self, Options, Running, Tuning};
use std::sync::PoisonError;
use support::{MockCore, wait_until, write_edge_json};

/// How long a wait lasts. A busy machine can keep these tests short of CPU, but not of disk
/// ([`dirs`]): under the load of `scripts/activation-under-load.py` the slowest wait took 8.5 s.
const T: Duration = Duration::from_secs(30);

struct Dirs {
    _tmp: tempfile::TempDir,
    config: PathBuf,
    data: PathBuf,
    run: PathBuf,
}

/// The edge's directories, in memory: it fsyncs its state at every activation step (an object
/// gate makes over 5,000), so on a disk the waits measure how busy the machine's other writers
/// keep it, and ran out of [`T`] with every state on its way (#209).
fn dirs() -> Dirs {
    let tmp = tempfile::tempdir_in("/dev/shm").unwrap();
    let root = tmp.path().to_path_buf();
    Dirs {
        config: root.join("dev/edge.json"),
        data: root.join("dev/edge"),
        run: root.join("dev/run"),
        _tmp: tmp,
    }
}

fn tuning(d: &Dirs, synced: bool) -> Tuning {
    let mut t = support::simulated_tuning(&d.data);
    t.clock = Some(picket_edge::clock::Clock::fixed(synced));
    t.bundles.start_retry = Duration::from_millis(200);
    t.bundles.follow_every = Duration::from_millis(500);
    // The tests of single steps see each step's publication (0180); the object-level ones
    // (the object gate, the executed-plan checks) run the batches as planned.
    t.bundles.step_by_step = true;
    t.bundles.refetch_backoff = (Duration::from_millis(100), Duration::from_millis(500));
    // Every delta of a chain on its own (a run per delta), as a big chain would go in runs.
    t.bundles.chain_run = 1;
    t.firewall.socket = d.run.join("no-helper.sock");
    t
}

async fn start(d: &Dirs, t: Tuning) -> Running {
    service::start(
        Options {
            config: Some(d.config.clone()),
            data_dir: Some(d.data.clone()),
            runtime_dir: d.run.clone(),
        },
        t,
        |_| {},
    )
    .await
    .unwrap()
}

fn ok_upstream() -> impl Fn(&Msg, &[u8]) -> Act + Send + Sync + 'static {
    |m: &Msg, _q: &[u8]| match m.qtype {
        1 => Act::Answer(Ans::records(vec![a(&m.qname, "93.184.216.34", 300)])),
        _ => Act::Answer(Ans::records(vec![])),
    }
}

fn config(up: &FakeUpstream, bundles: Value) -> Value {
    json!({
        "edge": {"id": "e-01", "name": "test-edge"},
        "listeners": [{"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"}],
        "lan": "default",
        "profiles": {"default": {"upstream_group": "g", "block": ["b"], "block_response": {"type": "nxdomain", "ttl": 10}}},
        "upstreams": {"up1": plain_upstream(up, "udp")},
        "upstream_groups": {"g": {"upstreams": ["up1"], "strategy": "failover"}},
        "bundles": bundles,
        "logging": {"spool_after_s": 1},
    })
}

/// True when `name` is blocked: NXDOMAIN with EDE 15.
async fn blocked(r: &Running, name: &str) -> bool {
    let (rcode, ede) = reply_to(r, name).await;
    rcode == 3 && ede.contains(&15)
}

/// The DNS listener's address. It binds after each activation, so a restarted edge can be live from
/// disk before.
async fn dns_addr(r: &Running) -> std::net::SocketAddr {
    let listeners = &r.edge.dns.listeners;
    assert!(
        wait_until(T, || !listeners.local_addrs("lan-dns").is_empty()).await,
        "listener bound"
    );
    listeners.local_addrs("lan-dns")[0]
}

/// The response code and EDE codes for an A query from the default client.
async fn reply_to(r: &Running, name: &str) -> (u16, Vec<u16>) {
    let m = udp_q(dns_addr(r).await, &Q::new(name, 1)).await;
    (m.rcode, m.ede_codes())
}

/// The name couldn't be checked: SERVFAIL and *Not Ready*.
async fn refused(r: &Running, name: &str) -> bool {
    let (rcode, ede) = reply_to(r, name).await;
    rcode == 2 && ede == [14]
}

/// [`refused`] for a query of another type.
async fn refused_type(r: &Running, name: &str, qtype: u16) -> bool {
    let m = udp_q(dns_addr(r).await, &Q::new(name, qtype)).await;
    m.rcode == 2 && m.ede_codes() == [14]
}

async fn answered(r: &Running, name: &str) -> bool {
    reply_to(r, name).await.0 == 0
}

async fn wait_live(r: &Running, id: &str) {
    let edge = Arc::clone(&r.edge);
    assert!(
        wait_until(T, || crate::support::live(&edge, id)
            && !edge.dns.listeners.local_addrs("lan-dns").is_empty())
        .await,
        "object {id} live; convergence {:?}",
        edge.convergence.load()
    );
}

/// Waits until bundle `b` runs head `id` complete (a plain `versions` entry).
async fn wait_head(r: &Running, b: &str, id: &str) {
    let edge = Arc::clone(&r.edge);
    let short = picket_api::ids::short_id(id).to_owned();
    assert!(
        wait_until(T, || {
            let rec = edge.bundles.record();
            rec.heads.get(b).is_some_and(|h| h.active == id && h.complete)
                && edge
                    .active()
                    .versions
                    .as_ref()
                    .is_some_and(|v| v.bundles.get(b) == Some(&BundleVersion::Plain(short.clone())))
        })
        .await,
        "bundle {b} at head {short}: versions {:?}, record {:?}",
        edge.active().versions,
        edge.bundles.record().heads.get(b)
    );
}

/// Waits until every part of bundle `b` serves head `id` (a plain `versions` entry), whether or
/// not its activation has completed.
async fn wait_serving(r: &Running, b: &str, id: &str) {
    let edge = Arc::clone(&r.edge);
    let short = picket_api::ids::short_id(id).to_owned();
    assert!(
        wait_until(T, || edge
            .active()
            .versions
            .as_ref()
            .is_some_and(
                |v| v.bundles.get(b) == Some(&BundleVersion::Plain(short.clone()))
            ))
        .await,
        "bundle {b} serving head {short}: versions {:?}",
        edge.active().versions
    );
}

fn events(core: &MockCore, kind: &str) -> Vec<Value> {
    let mut found: Vec<Value> = core.with(|s| {
        s.logs
            .iter()
            .filter(|l| l["t"] == "event" && l["kind"] == kind)
            .cloned()
            .collect()
    });
    // As text: a reason with a resource in it is sent as its parts.
    for e in &mut found {
        if let Ok(r) = serde_json::from_value::<picket_api::reason::Reason>(e["reason"].clone()) {
            e["reason"] = r.to_string().into();
        }
    }
    found
}

/// How a reason names the file `blobs/<id>`.
fn file_of(key: &str) -> String {
    let id = key.strip_prefix("blobs/").unwrap_or(key);
    format!("file {}", picket_api::ids::short_id(id))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_empty_cold_shard_loads_alongside_active_hot_rules() {
    use picket_bundle::head::{COLD_IDX, COLD_PAGES};
    use picket_bundle::matcher::Cold;
    use picket_bundle::writer::ColdBaseWriter;

    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let mut fixture = build_bundle(
        "b",
        &["||hot.example^", "||cold.example^"],
        Some(&cold_if(&["cold"])),
    );
    let cold = &mut fixture.head.cold_shards[0];
    let empty = ColdBaseWriter::new("b", cold.shard, fixture.head.hash_seed)
        .finish()
        .unwrap();
    assert!(empty.file(COLD_IDX).unwrap().bytes.is_empty());
    assert_eq!(
        empty.file(COLD_PAGES).unwrap().bytes.len(),
        picket_bundle::page::PAGE_SIZE
    );
    cold.base = empty.id().to_owned();
    cold.checksum = empty.checksum;
    for blob in empty.files.into_iter().map(|(_, b)| b).chain([empty.manifest]) {
        fixture.blobs.insert(blob.id, blob.bytes);
    }
    let head = publish(&core, &fixture.head, &fixture.blobs);
    let config_id = core.set_config(&config(&up, json!({"b": head})));
    let r = start(&d, tuning(&d, true)).await;
    wait_live(&r, &config_id).await;
    wait_head(&r, "b", &head).await;
    let active = r.edge.active();
    assert!(matches!(active.bundles.get("b").unwrap().cold(), Cold::Loaded(c) if c.shards().len() == 1));
    assert!(blocked(&r, "hot.example").await);
    assert!(!blocked(&r, "cold.example").await);
    drop(active);
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn base_deltas_hot_cold_moves_and_a_head_without_a_cold_part() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    // v1: one hot key, two cold.
    let p1 = cold_if(&["cold1", "moveme"]);
    let lines1 = ["||hot.example^", "||cold1.example^", "||moveme.example^"];
    let b1 = build_bundle("b", &lines1, Some(&p1));
    assert!(!b1.cold_keys.is_empty(), "a cold part");
    let id1 = publish(&core, &b1.head, &b1.blobs);
    assert_eq!(id1, b1.head_blob.id);
    let cfg_id = core.set_config(&config(&up, json!({"b": id1})));
    let r = start(&d, tuning(&d, true)).await;
    wait_live(&r, &cfg_id).await;
    wait_head(&r, "b", &id1).await;
    for n in [
        "hot.example",
        "cold1.example",
        "moveme.example",
        "x.moveme.example",
    ] {
        assert!(blocked(&r, n).await, "{n} blocked by v1");
    }
    assert!(!blocked(&r, "other.example").await);
    assert!(
        r.edge
            .metrics
            .snapshot()
            .cold
            .get("b")
            .is_some_and(|c| c.page_reads > 0),
        "cold keys were read from the page file"
    );
    // The files are on disk (without an SSD data_dir holds hot and cold parts), with active.json.
    assert!(d.data.join("bundles/active.json").exists());
    assert!(d.data.join(format!("bundles/b/heads/{id1}.json")).exists());
    for f in page_files(&b1.head, &b1.blobs) {
        assert!(
            d.data.join(format!("bundles/b/cold/{f}")).exists(),
            "page file on disk"
        );
    }

    // v2 as deltas: `moveme` moves cold → hot, `hot` goes, `new` arrives (hot).
    let p2 = cold_if(&["cold1"]);
    let lines2 = ["||cold1.example^", "||moveme.example^", "||new.example^"];
    let (h2, s2, _hot2, _cold2) = incremental(
        &b1.head,
        &b1.blobs,
        &b1.hot_keys,
        &b1.cold_keys,
        &lines2,
        Some(&p2),
        1,
    );
    assert!(h2.shards.iter().any(|s| !s.deltas.is_empty()), "hot deltas");
    assert!(h2.cold_shards.iter().any(|s| !s.deltas.is_empty()), "cold deltas");
    let id2 = publish(&core, &h2, &s2);
    let cfg2 = core.set_config(&config(&up, json!({"b": id2})));
    core.changed(&cfg2);
    wait_live(&r, &cfg2).await;
    wait_head(&r, "b", &id2).await;
    for n in ["cold1.example", "moveme.example", "new.example"] {
        assert!(blocked(&r, n).await, "{n} blocked by v2");
    }
    // The first cold delta on a cold base frees nothing at its step (the base's overlay is
    // empty), but it still installs a previous half, which the settle drops: planned without
    // one, the head would only complete on a retry, after an `activation_failed`.
    assert!(
        events(&core, "activation_failed").is_empty(),
        "{:#?}",
        events(&core, "activation_failed")
    );
    assert!(!blocked(&r, "hot.example").await, "removed by v2");
    // Each step logged `activated` with its part, then the completion without one.
    let short2 = picket_api::ids::short_id(&id2).to_owned();
    assert!(
        wait_until(T, || {
            let ev = events(&core, "activated");
            let of2: Vec<&Value> = ev
                .iter()
                .filter(|e| e["bundle"] == "b" && e["head"] == short2.as_str())
                .collect();
            of2.iter().any(|e| e["part"] == "head")
                && of2
                    .iter()
                    .any(|e| e["part"].as_str().is_some_and(|p| p.starts_with("shards/")))
                && of2
                    .iter()
                    .any(|e| e["part"].as_str().is_some_and(|p| p.starts_with("cold_shards/")))
                && of2.iter().any(|e| e.get("part").is_none())
        })
        .await,
        "{:#?}",
        events(&core, "activated")
    );
    // `have` lists the active head first, then the previous one (api.md §3).
    let have = picket_edge::report::have(&r.edge);
    assert_eq!(have.bundles["b"], vec![id2.clone(), id1.clone()]);

    // v3: a full rebuild without a cold part. The previous cold part stays until the hot swaps
    // are done, then goes; every key it held is hot now.
    let b3 = build_bundle("b", &lines2, None);
    assert!(b3.head.cold_shards.is_empty());
    let id3 = publish(&core, &b3.head, &b3.blobs);
    let cfg3 = core.set_config(&config(&up, json!({"b": id3})));
    core.changed(&cfg3);
    wait_live(&r, &cfg3).await;
    wait_head(&r, "b", &id3).await;
    let b = r.edge.active().bundles.get("b").cloned().unwrap();
    assert!(
        matches!(b.cold(), picket_bundle::matcher::Cold::None),
        "the previous cold part is gone"
    );
    for n in ["cold1.example", "moveme.example", "new.example"] {
        assert!(blocked(&r, n).await, "{n} blocked by v3");
    }
    assert!(
        events(&core, "activation_failed").is_empty(),
        "{:#?}",
        events(&core, "activation_failed")
    );
    // Garbage: v1 is neither active nor previous any more; its head file goes.
    assert!(
        wait_until(T, || !d.data.join(format!("bundles/b/heads/{id1}.json")).exists()).await,
        "v1's head deleted"
    );
    assert!(
        d.data.join(format!("bundles/b/heads/{id2}.json")).exists(),
        "previous head kept"
    );
    r.shutdown().await;
}

/// IP shards swap one by one: one takes a delta, one arrives and one goes. An attempt that fails
/// after such swaps puts each of them back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ip_shards_change_arrive_go_and_come_back_with_a_revert() {
    // `192-0-2-1.example` has the address 192.0.2.1.
    let up = FakeUpstream::plain(|m: &Msg, _q: &[u8]| {
        let ip = m.qname.trim_end_matches(".example").replace('-', ".");
        Act::Answer(Ans::records(vec![a(&m.qname, &ip, 300)]))
    })
    .await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let v1 = build_bundle("b", &["||192.0.2.1^", "||198.51.100.1^"], None);
    let c1 = core.set_config(&config(&up, json!({"b": publish(&core, &v1.head, &v1.blobs)})));
    let mut t = tuning(&d, true);
    t.bundles.revert = true;
    // The failed attempt below isn't tried again within this test.
    t.convergence.retry_min = Duration::from_secs(600);
    t.convergence.retry_max = Duration::from_secs(600);
    let r = start(&d, t).await;
    wait_live(&r, &c1).await;
    assert!(blocked(&r, "192-0-2-1.example").await);

    let v2 = build_bundle("b", &["||192.0.2.2^", "||203.0.113.1^"], None);
    let (h2, blobs2) = with_ip_deltas(&v1, &v2, 1);
    let id2 = publish(&core, &h2, &blobs2);
    let c2 = core.set_config(&config(&up, json!({"b": id2})));
    core.changed(&c2);
    wait_live(&r, &c2).await;
    wait_head(&r, "b", &id2).await;
    let runs_v2 = async |when: &str| {
        for (name, want) in [
            ("192-0-2-1", false),
            ("192-0-2-2", true),
            ("192-0-2-3", false),
            ("198-51-100-1", false),
            ("198-51-100-2", false),
            ("203-0-113-1", true),
        ] {
            let m = udp_q(dns_addr(&r).await, &Q::new(&format!("{name}.example"), 1)).await;
            let answer: Vec<std::net::IpAddr> = vec![name.replace('-', ".").parse().unwrap()];
            assert_eq!(m.ips(), if want { vec![] } else { answer }, "{name} {when}");
            assert_eq!(m.ede_codes().contains(&15), want, "{name} {when}");
        }
    };
    runs_v2("after the update").await;
    let base = format!("blobs/{}", v1.head.ip_shards[0].base);
    assert_eq!(
        core.with(|s| s.object_gets[&base]),
        1,
        "the delta went onto the shard held"
    );

    // v3 changes the same three shards, then stops at its patterns.
    let v3 = build_bundle("b", &["||192.0.2.3^", "||198.51.100.2^", "/^x[0-9]+y$/"], None);
    let patterns = v3.head.segment(picket_bundle::head::PATTERNS).unwrap();
    core.with(|s| s.unavailable.insert(format!("blobs/{patterns}")));
    let id3 = publish(&core, &v3.head, &v3.blobs);
    core.changed(&core.set_config(&config(&up, json!({"b": id3}))));
    assert!(wait_until(T, || !events(&core, "activation_reverted").is_empty()).await);
    let swapped: Vec<Value> = events(&core, "activated")
        .iter()
        .filter(|e| e["head"] == picket_api::ids::short_id(&id3))
        .map(|e| e["part"].clone())
        .collect();
    for part in ["ip_shards/v4/192", "ip_shards/v4/198", "ip_shards/v4/203"] {
        assert!(swapped.contains(&part.into()), "{part}: {swapped:?}");
    }
    runs_v2("after the revert").await;
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_page_failing_its_checksum_fails_open_and_is_refetched() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let (r, pf, path) = cold_edge(&d, &core, &up, |_| {}).await;
    // Corrupt the record page on disk.
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[4096 + 40] ^= 0xff;
    std::fs::write(&path, &bytes).unwrap();
    // The cold lookup fails open (unchecked), and the file is fetched again.
    assert!(
        !blocked(&r, "cold.example").await,
        "fails open while the page can't be read"
    );
    assert!(
        wait_until(T, || !events(&core, "page_file_refetched").is_empty()).await,
        "page_file_refetched logged"
    );
    assert_eq!(events(&core, "page_file_refetched")[0]["bundle"], "b");
    assert!(
        wait_until(T, || r
            .edge
            .metrics
            .snapshot()
            .cold
            .get("b")
            .is_some_and(|c| c.unchecked > 0))
        .await
    );
    assert!(
        wait_until(T, || std::fs::read(&path)
            .is_ok_and(|b| picket_api::ids::object_id(&b) == pf))
        .await,
        "the page file is back"
    );
    let mut ok = false;
    for _ in 0..50 {
        if blocked(&r, "cold.example").await {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ok, "checked again once the file is back");
    // The query that couldn't be checked says so in its record (api.md §5 `cold_unchecked`).
    assert!(
        wait_until(T, || core.with(|s| s.logs.iter().any(|l| l["t"] == "q"
            && l["qname"] == "cold.example"
            && l["cold_unchecked"]
                .as_array()
                .is_some_and(|a| a.contains(&json!("b"))))))
        .await
    );
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_head_over_the_budget_is_held_and_the_running_one_stays() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let b1 = build_bundle("b", &["||one.example^"], None);
    let id1 = publish(&core, &b1.head, &b1.blobs);
    let cfg1 = core.set_config(&config(&up, json!({"b": id1})));
    let r = start(&d, tuning(&d, true)).await;
    wait_live(&r, &cfg1).await;
    wait_head(&r, "b", &id1).await;
    // The next head would push the edge past `bundle_budget_mib` 0.
    let b2 = build_bundle("b", &["||one.example^", "||two.example^"], None);
    let id2 = publish(&core, &b2.head, &b2.blobs);
    let mut c2 = config(&up, json!({"b": id2}));
    c2["memory"] = json!({"bundle_budget_mib": 0, "overlay_budget_mib": 4});
    let cfg2 = core.set_config(&c2);
    core.changed(&cfg2);
    assert!(
        wait_until(T, || events(&core, "activation_failed")
            .iter()
            .any(|e| e["bundle"] == "b" && e["stage"] == "budget"))
        .await,
        "{:#?}",
        events(&core, "activation_failed")
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        r.edge.active().object_id.as_deref(),
        Some(cfg1.as_str()),
        "the running object stays"
    );
    assert!(blocked(&r, "one.example").await);
    assert!(!blocked(&r, "two.example").await);
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restart_mid_activation_then_an_offline_start_from_disk() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let p1 = cold_if(&["cold"]);
    let lines1 = ["||hot.example^", "||cold.example^"];
    let b1 = build_bundle("b", &lines1, Some(&p1));
    let id1 = publish(&core, &b1.head, &b1.blobs);
    let cfg1 = core.set_config(&config(&up, json!({"b": id1})));
    let mut t = tuning(&d, true);
    // The revert off holds the step state a failed attempt leaves (a leftover, #153 §3.7) to check it.
    t.bundles.revert = false;
    let r = start(&d, t).await;
    wait_live(&r, &cfg1).await;
    wait_head(&r, "b", &id1).await;
    // v2 can't finish: one of its deltas isn't served yet.
    let lines2 = [
        "||hot.example^",
        "||cold.example^",
        "||new.example^",
        "||colder.example^",
    ];
    let (h2, s2, _, _) = incremental(
        &b1.head,
        &b1.blobs,
        &b1.hot_keys,
        &b1.cold_keys,
        &lines2,
        Some(&p1),
        1,
    );
    let id2 = publish(&core, &h2, &s2);
    let withheld = h2.shards[0].deltas[0].blake3.clone();
    let withheld_bytes = core.with(|s| s.objects.remove(&format!("blobs/{withheld}")).unwrap());
    let cfg2 = core.set_config(&config(&up, json!({"b": id2})));
    core.changed(&cfg2);
    assert!(
        wait_until(T, || events(&core, "activation_failed").iter().any(
            |e| e["bundle"] == "b" && e["head"] == picket_api::ids::short_id(&id2)
        ))
        .await
    );
    let rec = r.edge.bundles.record();
    assert_eq!(rec.heads["b"].active, id2);
    assert!(!rec.heads["b"].complete, "recorded part-way");
    assert_eq!(rec.heads["b"].previous.as_deref(), Some(id1.as_str()));
    assert!(
        blocked(&r, "hot.example").await,
        "the parts already active keep deciding"
    );
    r.shutdown().await;

    // A restart with core up and the delta now served: the edge carries on to v2.
    core.with(|s| s.objects.insert(format!("blobs/{withheld}"), withheld_bytes));
    let mut t = tuning(&d, true);
    // The revert off holds the step state a failed attempt leaves (a leftover, #153 §3.7) to check it.
    t.bundles.revert = false;
    let r = start(&d, t).await;
    wait_live(&r, &cfg2).await;
    wait_head(&r, "b", &id2).await;
    assert!(blocked(&r, "new.example").await);
    assert!(blocked(&r, "colder.example").await);
    // Else its last write of the record could replace the one that is changed below.
    activation_ended(&r).await;
    r.shutdown().await;

    // Core down for good: the edge starts from what is on disk (active.json and the files).
    drop(core);
    let mut t = tuning(&d, true);
    // The revert off holds the step state a failed attempt leaves (a leftover, #153 §3.7) to check it.
    t.bundles.revert = false;
    let r = start(&d, t).await;
    let edge = Arc::clone(&r.edge);
    assert!(
        wait_until(T, || edge.active().config.is_some()
            && !edge.dns.listeners.local_addrs("lan-dns").is_empty())
        .await,
        "serves from disk without core"
    );
    wait_head(&r, "b", &id2).await;
    for n in ["hot.example", "cold.example", "new.example", "colder.example"] {
        assert!(blocked(&r, n).await, "{n} from disk");
    }
    r.shutdown().await;

    // The stored config's head recorded part-way, its files gone and core down: the record's
    // head is that same head, so the bundle is left out (#153 §3.7 Restart; the previous head
    // isn't a fallback any more). The stored config's maps and the bundle's record stay.
    let mut rec = picket_edge::bundles::record::Record::load(&d.data.join("bundles")).unwrap();
    let e = rec.heads.get_mut("b").unwrap();
    e.active = id2.clone();
    e.previous = Some(id1.clone());
    e.complete = false;
    rec.save(&d.data.join("bundles")).unwrap();
    std::fs::remove_file(d.data.join(format!("bundles/b/blobs/{withheld}"))).unwrap();
    let mut t = tuning(&d, true);
    // The revert off holds the step state a failed attempt leaves (a leftover, #153 §3.7) to check it.
    t.bundles.revert = false;
    let r = start(&d, t).await;
    let edge = Arc::clone(&r.edge);
    assert!(
        wait_until(T, || edge.active().config.is_some()).await,
        "starts without the bundle"
    );
    let v = edge.active().versions.clone().unwrap();
    assert_eq!(v.bundles.get("b"), None, "{v:?}");
    assert!(!blocked(&r, "hot.example").await);
    let x = edge.bundles.executed();
    assert!(
        x.divergences
            .iter()
            .any(|d| d.contains("start from disk: bundle b")
                && d.contains(picket_api::ids::short_id(&id2))
                && d.ends_with("left out")),
        "{x:#?}"
    );
    let rec = edge.bundles.record();
    assert_eq!(rec.heads["b"].active, id2);
    assert_eq!(
        rec.bundles.get("b"),
        Some(&id2),
        "the stored config's maps are kept"
    );
    r.shutdown().await;
}

/// #153 §3.7 Restart: a start from disk whose stored head of a bundle loads from neither the store
/// nor core serves the record's head, whole from the store, and says so (`activation_unstaged`,
/// `start_from_disk`); the next attempt runs from that leftover (`after_degraded`) and its config
/// swap ends it. With the record's head lost too, the bundle is left out. Either way the record
/// keeps the stored config's maps, so a later start tries its heads again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_from_disk_serves_the_records_head_or_leaves_the_bundle_out() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let b1 = build_bundle("b", &["||one.example^"], None);
    let id1 = publish(&core, &b1.head, &b1.blobs);
    let b2 = build_bundle("b", &["||one.example^", "||two.example^"], None);
    let id2 = publish(&core, &b2.head, &b2.blobs);
    let cfg1 = core.set_config(&config(&up, json!({"b": id1})));
    let r = start(&d, tuning(&d, true)).await;
    wait_live(&r, &cfg1).await;
    wait_head(&r, "b", &id1).await;
    let cfg2 = core.set_config(&config(&up, json!({"b": id2})));
    core.changed(&cfg2);
    wait_live(&r, &cfg2).await;
    wait_head(&r, "b", &id2).await;
    // The activation writes the record until it ends, and goes on past `shutdown`.
    activation_ended(&r).await;
    r.shutdown().await;
    // A start from disk runs the stored config by its id (`state.json`'s object).
    let hash2 = picket_edge::bundles::record::Record::load(&d.data.join("bundles"))
        .unwrap()
        .configs
        .iter()
        .find(|c| c.object == cfg2)
        .unwrap()
        .hash
        .clone();
    let started = |r: &Running| {
        let edge = Arc::clone(&r.edge);
        let hash = hash2.clone();
        async move {
            assert!(
                wait_until(T, || edge.active().config_hash.as_deref() == Some(hash.as_str())
                    && !edge.dns.listeners.local_addrs("lan-dns").is_empty())
                .await,
                "started from disk"
            );
        }
    };
    // The stored config runs b at id1, while the record's head is id2 (as a later attempt left
    // it); id1 is gone from the store and from core.
    let lose = |id: &str| {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort test setup; head file may already be absent"
        )]
        let _ = std::fs::remove_file(d.data.join(format!("bundles/b/heads/{id}.json")));
        core.with(|s| s.objects.remove(&format!("bundles/b/heads/{id}.json")));
    };
    let stored_at = |head: &str| {
        let mut rec = picket_edge::bundles::record::Record::load(&d.data.join("bundles")).unwrap();
        let c = rec.configs.iter_mut().find(|c| c.hash == hash2).unwrap();
        c.bundles.insert("b".into(), head.to_owned());
        let e = rec.heads.get_mut("b").unwrap();
        e.active = id2.clone();
        e.complete = true;
        rec.save(&d.data.join("bundles")).unwrap();
    };
    stored_at(&id1);
    lose(&id1);
    // Core keeps its config to itself until the start's state is checked.
    core.with(|s| s.forbid_config = true);
    let unstaged = |reason: &str| -> Vec<Value> {
        events(&core, "activation_unstaged")
            .into_iter()
            .filter(|e| e["reason"] == reason)
            .collect()
    };
    let r = start(&d, tuning(&d, true)).await;
    started(&r).await;
    let v = r.edge.active().versions.clone().unwrap();
    assert_eq!(
        v.bundles.get("b"),
        Some(&BundleVersion::Plain(picket_api::ids::short_id(&id2).to_owned())),
        "the record's head serves"
    );
    assert!(blocked(&r, "two.example").await);
    // Its queries carry a window's id, but nothing will undo what it serves.
    assert!(r.edge.active().attempt_id.is_some());
    assert!(!picket_edge::report::have(&r.edge).unfinished_attempt);
    assert!(
        wait_until(T, || !unstaged("start_from_disk").is_empty()).await,
        "{:#?}",
        events(&core, "activation_unstaged")
    );
    let e = &unstaged("start_from_disk")[0];
    assert_eq!(e["target"], hash2.as_str());
    assert_eq!(e["bundles"]["b"]["head"], picket_api::ids::short_id(&id1));
    assert_eq!(e["bundles"]["b"]["serves"], picket_api::ids::short_id(&id2));
    // The window core judges the leftover in: against the stored config's object, its queries
    // carrying the window's id.
    assert_eq!(e["previous_object"], cfg2.as_str(), "{e}");
    assert!(e["leftover_objects"].is_array(), "{e}");
    let window = e["attempt_id"].as_str().expect("a window id").to_owned();
    assert_eq!(r.edge.active().attempt_id.as_deref(), Some(window.as_str()));
    let q = |name: &str| -> Option<Value> {
        core.with(|s| {
            s.logs
                .iter()
                .rev()
                .find(|l| l["t"] == "q" && l["qname"] == name)
                .cloned()
        })
    };
    assert!(wait_until(T, || q("two.example").is_some()).await);
    assert_eq!(q("two.example").unwrap()["attempt_id"], window.as_str());
    assert!(
        events(&core, "activation_failed").is_empty(),
        "the fallback is the unstaged event's: {:#?}",
        events(&core, "activation_failed")
    );
    let rec = r.edge.bundles.record();
    assert_eq!(
        rec.bundles.get("b"),
        Some(&id1),
        "the stored config's maps are kept"
    );
    // The next attempt runs from the leftover, and its config swap ends it.
    core.with(|s| s.forbid_config = false);
    assert!(
        wait_until(T, || !unstaged("after_degraded").is_empty()).await,
        "{:#?}",
        events(&core, "activation_unstaged")
    );
    let e = &unstaged("after_degraded")[0];
    assert_eq!(e["target"], cfg2.as_str());
    assert!(e["leftover_of"].is_null(), "{e}");
    assert!(
        events(&core, "activation_started")
            .iter()
            .any(|e| e["target_object"] == cfg2 && e["mode"] == "after_degraded"),
        "{:#?}",
        events(&core, "activation_started")
    );
    assert!(
        wait_until(T, || r.edge.bundles.record().bundles.get("b") == Some(&id2)).await,
        "the config swap records core's heads"
    );
    // Else a write after the swap lands on the record edited below.
    activation_ended(&r).await;
    r.shutdown().await;

    // The record's head lost too: the bundle is left out.
    stored_at(&id1);
    lose(&id2);
    core.with(|s| {
        s.forbid_config = true;
        s.logs.clear();
    });
    let r = start(&d, tuning(&d, true)).await;
    started(&r).await;
    let v = r.edge.active().versions.clone().unwrap();
    assert_eq!(v.bundles.get("b"), None, "{v:?}");
    assert!(!blocked(&r, "one.example").await);
    assert!(
        wait_until(T, || !unstaged("start_from_disk").is_empty()).await,
        "{:#?}",
        events(&core, "activation_unstaged")
    );
    let e = &unstaged("start_from_disk")[0];
    assert_eq!(e["bundles"]["b"]["head"], picket_api::ids::short_id(&id1));
    assert!(e["bundles"]["b"]["serves"].is_null(), "{e}");
    // `status` counts this boot's under its reason, once (#153 §7).
    let counts = r.edge.bundles.counts();
    assert_eq!(counts.unstaged.get("start_from_disk"), Some(&1), "{counts:?}");
    let rec = r.edge.bundles.record();
    assert_eq!(rec.bundles.get("b"), Some(&id1));
    assert_eq!(rec.heads["b"].active, id2);
    r.shutdown().await;
}

/// Waits for the activation under way to end (`convergence.in_progress` empty): it persists the
/// record after the config swap, up to its garbage collection, and a test that edits the record
/// once the edge is shut down must not race it (`shutdown` stops neither).
async fn activation_ended(r: &Running) {
    assert!(
        wait_until(T, || r.edge.convergence.load().in_progress.is_none()).await,
        "the activation ends"
    );
}

/// While new configs can't be stored, a restart still runs the one `state.json` names: its bundle
/// and verdict set stay on disk however many configs go live meanwhile, whose own files go with
/// each. Once the write works, or after a restart on the old config, nothing unused is left.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_stored_configs_files_stay_until_another_is_stored() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let s = ssd(&d);
    write_edge_json(&d.config, Some(&core), json!({"ssd_dir": s.root}));
    let tuned = || {
        let mut t = tuning(&d, true);
        t.lookup_registry = Some(scripted().1);
        // How often a failed write is retried.
        t.convergence.every = Duration::from_millis(300);
        s.tune(&mut t);
        t
    };
    let with_bundle = |mut cfg: Value, name: &str, rule: &str| {
        let b = build_bundle(name, &[rule], None);
        cfg["bundles"] = json!({name: publish(&core, &b.head, &b.blobs)});
        cfg["profiles"]["default"]["block"] = json!([name]);
        cfg
    };
    let (vh, vs) = verdict_set(
        "vp",
        "0123456789abcdef",
        &[("listed.example", VerdictKind::Block)],
    );
    let sets = json!({"vp": publish_set(&core, &vh, &vs)});
    let cfg = with_bundle(lookup_config(&up, sets), "old", "||old.example^");
    let m = core.set_config(&cfg);
    let old = core.config_id();
    let stored = |r: &Running| r.edge.state.get().configs.first().map(|c| c.hash.clone());
    let r = start(&d, tuned()).await;
    wait_live(&r, &m).await;
    assert!(wait_until(T, || stored(&r).as_ref() == Some(&old)).await);
    // The files under the SSD's `bundles` or `verdicts` for one bundle or provider.
    let held = |tree: &str, scope: &str| {
        let mut n = 0;
        for sub in ["heads", "blobs"] {
            n += std::fs::read_dir(s.root.join(tree).join(scope).join(sub)).map_or(0, Iterator::count);
        }
        n
    };
    assert!(held("bundles", "old") > 1 && held("verdicts", "vp") > 1);

    // Directories where the next configs' files go: storing them fails, now and at every retry.
    let mut taken = Vec::new();
    for i in 0..4 {
        let name = format!("new{i}");
        let cfg = with_bundle(config(&up, json!({})), &name, &format!("||{name}.example^"));
        // Not served before its place is taken.
        core.with(|s| s.config_unavailable = true);
        let m = core.set_config(&cfg);
        let at = d.data.join(format!("config/{}.json", core.config_id()));
        std::fs::create_dir(&at).unwrap();
        taken.push(at);
        core.with(|s| s.config_unavailable = false);
        core.changed(&m);
        wait_live(&r, &m).await;
        activation_ended(&r).await;
        assert_eq!(stored(&r).as_ref(), Some(&old));
        assert!(held("bundles", &name) > 1);
        if i > 0 {
            assert_eq!(held("bundles", &format!("new{}", i - 1)), 0, "the last one's go");
        }
    }
    r.shutdown().await;

    // Without core, the old config runs from disk with all its files; the last one's go.
    let objects = core.with(|s| {
        s.forbid_config = true;
        std::mem::take(&mut s.objects)
    });
    let r = start(&d, tuned()).await;
    let edge = Arc::clone(&r.edge);
    assert!(
        wait_until(T, || {
            let a = edge.active();
            a.config_hash.as_ref() == Some(&old)
                && a.versions
                    .as_ref()
                    .is_some_and(|v| v.not_loaded.is_empty() && v.bundles.contains_key("old"))
        })
        .await,
        "the stored config runs whole: {:?}",
        edge.convergence.load()
    );
    assert!(
        wait_until(T, || held("bundles", "new3") == 0).await,
        "a restart cleans up"
    );

    // Core is back and the write still fails; once a retry succeeds, the old config's files go.
    core.with(|s| {
        s.forbid_config = false;
        s.objects = objects;
    });
    let last = core.config_id();
    assert!(wait_until(T, || edge.active().config_version.as_ref() == Some(&last)).await);
    activation_ended(&r).await;
    assert!(held("bundles", "old") > 1 && held("verdicts", "vp") > 1);
    for at in &taken {
        std::fs::remove_dir(at).unwrap();
    }
    assert!(
        wait_until(T, || stored(&r).as_ref() == Some(&last)).await,
        "a retry stores it"
    );
    assert!(
        wait_until(T, || held("bundles", "old") == 0 && held("verdicts", "vp") == 0).await,
        "the old config's files go"
    );
    assert!(held("bundles", "new3") > 1);
    r.shutdown().await;
}

fn lookup_config(up: &FakeUpstream, sets: Value) -> Value {
    let mut c = config(up, json!({}));
    c["profiles"]["default"]["block"] = json!([]);
    c["profiles"]["default"]["lookup_providers"] = json!([{"provider": "vp", "timing": "before_answer"}]);
    c["profiles"]["default"]["before_answer_budget_ms"] = 500.into();
    c["lookup_providers"] = json!({"vp": {"module": "scripted", "config": {}, "cache_generation": "0123456789abcdef",
        "before_answer_timeout_ms": 500, "after_answer_timeout_ms": 2000, "fail_mode": "open",
        "scope": {"exclude_bundles": [], "qtypes": ["A", "AAAA"]}}});
    c["verdict_sets"] = sets;
    c
}

fn scripted() -> (
    Arc<picket_lookup::testkit::ScriptedModule>,
    Arc<picket_lookup::Registry>,
) {
    use picket_lookup::{Answer, Verdict};
    let module = picket_lookup::testkit::ScriptedModule::new("scripted", |_cfg, _name, _n| {
        Box::pin(async move {
            Ok(Answer {
                verdict: Verdict::Clean,
                detail: None,
            })
        })
    });
    let mut reg = picket_lookup::Registry::empty();
    reg.insert(module.clone());
    (module, Arc::new(reg))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verdict_sets_answer_before_the_provider_base_and_delta() {
    check_verdict_base_and_delta(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verdict_delta_repairs_a_page_that_denies_access() {
    check_verdict_base_and_delta(Some(rustix::io::Errno::ACCESS)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verdict_delta_repairs_a_page_returning_device_io_errors() {
    check_verdict_base_and_delta(Some(rustix::io::Errno::IO)).await;
}

async fn check_verdict_base_and_delta(read_fault: Option<rustix::io::Errno>) {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    // `testkit::force` overrides hashes process-wide for a given `verdict_hash_seed`. Give the
    // forced-collision case its own generation so it never perturbs concurrent verdict tests in
    // this binary that share the default generation.
    let generation = if read_fault.is_none() {
        "fedcba9876543210"
    } else {
        "0123456789abcdef"
    };
    let make_config = |sets| {
        let mut c = lookup_config(&up, sets);
        c["lookup_providers"]["vp"]["cache_generation"] = json!(generation);
        c
    };
    let _collision = read_fault.is_none().then(|| {
        picket_bundle::hash::testkit::force(
            picket_bundle::hash::verdict_hash_seed("vp", generation),
            &[
                b"listed.example",
                b"fine.example",
                b"unknown.example",
                b"later.example",
            ],
            picket_bundle::KeyHash(37),
        )
    });
    let (vh, vs) = verdict_set(
        "vp",
        generation,
        &[
            ("listed.example", VerdictKind::Block),
            ("fine.example", VerdictKind::Clean),
        ],
    );
    let vid = publish_set(&core, &vh, &vs);
    let cfg = core.set_config(&make_config(json!({"vp": vid})));
    let (module, reg) = scripted();
    let mut t = tuning(&d, true);
    t.lookup_registry = Some(reg);
    let r = start(&d, t).await;
    wait_live(&r, &cfg).await;
    assert!(
        wait_until(T, || r
            .edge
            .active()
            .versions
            .as_ref()
            .is_some_and(|v| v.not_loaded.is_empty()))
        .await,
        "the verdict set is loaded"
    );
    let addr = *r.edge.dns.listeners.local_addrs("lan-dns").first().unwrap();
    let m = udp_q(addr, &Q::new("listed.example", 1)).await;
    assert!(
        m.ede()
            .first()
            .is_some_and(|e| e.1.starts_with("lookup=vp verdict=block")),
        "{:?}",
        m.ede()
    );
    let m = udp_q(addr, &Q::new("fine.example", 1)).await;
    assert_eq!(m.rcode, 0);
    assert_eq!(module.calls(), 0, "the verdict set answered both");
    let _ = udp_q(addr, &Q::new("unknown.example", 1)).await;
    assert_eq!(module.calls(), 1, "a name the set lacks calls the provider");
    assert!(
        d.data.join(format!("verdicts/vp/blobs/{}", vh.base)).exists(),
        "the base page file on disk"
    );

    // A delta head: the same base plus one delta adding a Block.
    let rec = picket_bundle::verdict::VerdictRecord {
        verdict: VerdictKind::Block,
        obtained_at: Timestamp::now(),
        score: None,
        reason: Some("later".into()),
    };
    // A cached base can become unreadable while its directory remains writable. Model
    // the access error until the cached copy is replaced, independently of the test UID.
    let base_path = d.data.join(format!("verdicts/vp/blobs/{}", vh.base));
    let denied = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let index = &vh.manifest.base_idx.blake3;
    let index_path = d.data.join(format!("verdicts/vp/blobs/{index}"));
    std::fs::remove_file(&index_path).unwrap();
    if let Some(error) = read_fault {
        std::fs::write(&base_path, []).unwrap();
        let damaged = base_path.clone();
        let seen = Arc::clone(&denied);
        r.edge
            .bundles
            .pages
            .set_read_hook(Some(Arc::new(move |path, read| {
                if path == damaged && std::fs::metadata(path)?.len() == 0 {
                    seen.store(true, std::sync::atomic::Ordering::Relaxed);
                    return Err(error.into());
                }
                read()
            })));
    }
    let (blob, hdr) = picket_bundle::verdict::write_delta(
        "vp",
        generation,
        &vh.base,
        1,
        vh.checksum,
        &[picket_bundle::verdict::VerdictChange {
            name: "later.example".to_string(),
            old: None,
            new: Some(rec),
        }],
        CREATED,
    )
    .unwrap();
    let mut vh2 = vh.clone();
    vh2.deltas.push(blob.delta_ref(hdr.seq, hdr.ops, hdr.raw));
    vh2.seq = 1;
    vh2.checksum = hdr.new_checksum;
    let mut vs2 = Store::new();
    vs2.insert(blob.id.clone(), blob.bytes.clone());
    if read_fault.is_none() {
        for page_mismatch in [true, false] {
            let mut inconsistent = vh2.clone();
            if page_mismatch {
                inconsistent.manifest.base_pages.size += picket_bundle::page::PAGE_SIZE as u64;
            } else {
                inconsistent.manifest.base_idx.size += 1;
            }
            let bad = publish_set(&core, &inconsistent, &vs2);
            let target = core.set_config(&make_config(json!({"vp": bad})));
            core.changed(&target);
            assert!(
                wait_until(T, || r.edge.convergence.load().activation.as_ref().is_some_and(
                    |a| a.target.as_deref() == Some(&target)
                        && a.failure
                            .as_ref()
                            .is_some_and(|f| f.stage == "verify" && f.retry_at.is_none())
                ))
                .await
            );
            assert_eq!(r.edge.active().object_id.as_deref(), Some(cfg.as_str()));
        }
    }
    let vid2 = publish_set(&core, &vh2, &vs2);
    let cfg2 = core.set_config(&make_config(json!({"vp": vid2})));
    core.changed(&cfg2);
    wait_live(&r, &cfg2).await;
    assert_eq!(std::fs::read(&index_path).unwrap(), vs[index]);
    if read_fault.is_some() {
        assert!(denied.load(std::sync::atomic::Ordering::Relaxed));
        assert_eq!(std::fs::read(base_path).unwrap(), vs[&vh.base]);
    }
    let client = r.edge.dns.lookups.get("vp").unwrap();
    assert!(
        matches!(
            client
                .lookup_queued_for_generation("unknown.example", false, &client.generation())
                .await
                .result,
            picket_lookup::AsyncResult::Cached {
                verdict: picket_lookup::StoredVerdict::Clean,
                source: picket_lookup::Source::Ram,
                ..
            }
        ),
        "the other full name kept its newer clean RAM verdict during activation"
    );
    let before = module.calls();
    let m = udp_q(addr, &Q::new("later.example", 1)).await;
    assert!(
        m.ede()
            .first()
            .is_some_and(|e| e.1.starts_with("lookup=vp verdict=block")),
        "{:?}",
        m.ede()
    );
    assert_eq!(module.calls(), before, "answered by the delta");
    assert_eq!(
        picket_edge::report::have(&r.edge).verdict_sets["vp"],
        vec![vid2.clone(), vid.clone()]
    );
    assert!(
        wait_until(T, || {
            events(&core, "activated")
                .iter()
                .any(|e| e["verdict_set"] == "vp" && e["part"] == "set")
        })
        .await,
        "{:#?}",
        events(&core, "activated")
    );
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shared_verdict_directory_is_repaired_on_disk_before_offline_restart() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let generation = "0123456789abcdef";
    let (head, blobs) = verdict_set("vp", generation, &[("listed.example", VerdictKind::Block)]);
    let mut id = publish_set(&core, &head, &blobs);
    let mut cfg = core.set_config(&lookup_config(&up, json!({"vp": id})));
    let settings = || {
        let mut t = tuning(&d, true);
        t.lookup_registry = Some(scripted().1);
        t
    };
    let r = start(&d, settings()).await;
    wait_live(&r, &cfg).await;
    // A head-only update reuses this stored configuration and replaces its runtime maps. It is
    // stored by the config's id, not the manifest's (decision record 0131).
    assert!(
        wait_until(T, || r
            .edge
            .state
            .get()
            .configs
            .first()
            .is_some_and(|c| c.hash == core.config_id()))
        .await
    );
    let idx = &head.manifest.base_idx.blake3;
    let path = d.data.join(format!("verdicts/vp/blobs/{idx}"));
    for (remove, kind) in [(true, VerdictKind::Clean), (false, VerdictKind::Block)] {
        if remove {
            std::fs::remove_file(&path).unwrap();
        } else {
            std::fs::write(&path, b"damaged").unwrap();
        }
        let (next, store) = verdict_set("vp", generation, &[("listed.example", kind)]);
        assert_eq!(&next.manifest.base_idx.blake3, idx);
        id = publish_set(&core, &next, &store);
        cfg = core.set_config(&lookup_config(&up, json!({"vp": id})));
        core.changed(&cfg);
        wait_live(&r, &cfg).await;
        assert_eq!(std::fs::read(&path).unwrap(), blobs[idx]);
    }
    let mut lowered = lookup_config(&up, json!({"vp": id}));
    lowered["memory"] = json!({"bundle_budget_mib": 0, "overlay_budget_mib": 4});
    let refused = core.set_config(&lowered);
    core.changed(&refused);
    assert!(
        wait_until(T, || r
            .edge
            .convergence
            .load()
            .activation
            .as_ref()
            .and_then(|a| a.failure.as_ref())
            .is_some_and(|f| f.stage == "budget"))
        .await
    );
    assert_eq!(r.edge.active().object_id.as_deref(), Some(cfg.as_str()));
    r.shutdown().await;
    drop(core);
    let r = start(&d, settings()).await;
    assert!(
        wait_until(T, || r
            .edge
            .active()
            .config
            .as_ref()
            .is_some_and(|c| c.verdict_sets.get("vp") == Some(&id))
            && !r.edge.dns.listeners.local_addrs("lan-dns").is_empty())
        .await
    );
    let addr = r.edge.dns.listeners.local_addrs("lan-dns")[0];
    let answer = udp_q(addr, &Q::new("listed.example", 1)).await;
    assert!(
        answer
            .ede()
            .iter()
            .any(|(_, reason)| reason.starts_with("lookup=vp verdict=block"))
    );
    r.shutdown().await;
}

/// The providers whose verdict set the edge says isn't loaded.
fn sets_not_loaded(r: &Running) -> Vec<String> {
    let active = r.edge.active();
    active.versions.as_ref().unwrap().not_loaded.verdict_sets.clone()
}

/// A start from disk goes on without a verdict set whose files are gone: the provider is asked
/// instead, about its own query types, and the set is loaded once core can give the files.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_without_core_answers_dns_though_a_verdict_sets_files_are_gone() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let b = build_bundle("b", &["||onlist.example^"], None);
    let (head, blobs) = verdict_set(
        "vp",
        "0123456789abcdef",
        &[("listed.example", VerdictKind::Block)],
    );
    for (gone, core_returns) in [
        ("heads", false),
        ("blobs", false),
        ("heads", true),
        ("blobs", true),
    ] {
        let what = format!("{gone}, core returns: {core_returns}");
        let core = MockCore::start().await;
        let d = dirs();
        write_edge_json(&d.config, Some(&core), json!({}));
        let mut c = lookup_config(&up, json!({"vp": publish_set(&core, &head, &blobs)}));
        c["bundles"] = json!({"b": publish(&core, &b.head, &b.blobs)});
        c["profiles"]["default"]["block"] = json!(["b"]);
        if !core_returns {
            c["lookup_providers"]["vp"]["fail_mode"] = "closed".into();
        }
        let cfg = core.set_config(&c);
        let settings = |reg| {
            let mut t = tuning(&d, true);
            t.lookup_registry = Some(reg);
            t
        };
        let r = start(&d, settings(scripted().1)).await;
        wait_live(&r, &cfg).await;
        let stored = || r.edge.state.get().configs.first().map(|c| c.hash.clone());
        assert!(wait_until(T, || stored().as_ref() == Some(&core.config_id())).await);
        r.shutdown().await;

        core.with(|s| {
            s.config_unavailable = true;
            s.unavailable = s.objects.keys().cloned().collect();
        });
        let core = core_returns.then_some(core);
        std::fs::remove_dir_all(d.data.join("verdicts/vp").join(gone)).unwrap();
        let (module, reg) = scripted();
        let r = start(&d, settings(reg)).await;
        let live = || r.edge.active().config.is_some();
        assert!(
            wait_until(T, live).await,
            "{what}: {:?}",
            r.edge.convergence.load().activation
        );
        let addr = dns_addr(&r).await;
        let m = udp_q(addr, &Q::new("other.example", 1)).await;
        assert_eq!(m.ips(), ["93.184.216.34".parse::<std::net::IpAddr>().unwrap()]);
        assert!(blocked(&r, "onlist.example").await, "{what}");
        let root = udp_q(addr, &Q::new(".", 2)).await;
        assert_eq!((root.rcode, root.ede()), (0, vec![]), "{what}: the root's NS");
        let before = module.calls();
        udp_q(addr, &Q::new("text.example", 16)).await;
        assert_eq!(module.calls(), before, "{what}: not a type of the provider's");
        udp_q(addr, &Q::new("another.example", 1)).await;
        assert_eq!(module.calls(), before + 1, "{what}");
        let missing = || sets_not_loaded(&r);
        assert_eq!(missing(), ["vp"], "{what}");
        let have = picket_edge::report::have(&r.edge).activation.unwrap();
        let part = have.not_loaded.first().unwrap();
        assert_eq!((&*part.component, &*part.id), ("verdict_set", "vp"));
        assert!(
            !["pending", "storage_unavailable"].contains(&part.reason.to_string().as_str()),
            "{}",
            part.reason
        );

        // The files alone come back: no new object loads the set, the follower does.
        if let Some(core) = core {
            core.with(|s| s.unavailable.clear());
            assert!(wait_until(T, || missing().is_empty()).await, "{what}: loaded");
            let active = r.edge.active();
            assert!(active.services.lookup("vp").unwrap().has_set(), "{what}");
        }
        r.shutdown().await;
    }
}

/// A provider can't be asked about the root or an odd name, nor would its verdict set hold one:
/// `fail_mode: closed` blocks these only for the provider's own types, also while the set isn't loaded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_closed_provider_without_its_set_blocks_the_root_for_its_own_types_only() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let s = ssd(&d);
    s.set(false);
    write_edge_json(&d.config, Some(&core), json!({"ssd_dir": s.root}));
    let (head, blobs) = verdict_set(
        "vp",
        "0123456789abcdef",
        &[("listed.example", VerdictKind::Block)],
    );
    let mut c = lookup_config(&up, json!({"vp": publish_set(&core, &head, &blobs)}));
    c["lookup_providers"]["vp"]["fail_mode"] = "closed".into();
    let cfg = core.set_config(&c);
    let (module, reg) = scripted();
    let mut t = tuning(&d, true);
    t.lookup_registry = Some(reg);
    s.tune(&mut t);
    let r = start(&d, t).await;
    wait_live(&r, &cfg).await;
    assert_eq!(sets_not_loaded(&r), ["vp"]);
    let addr = dns_addr(&r).await;
    for name in [".", "x!y.example"] {
        for (qtype, answered) in [(2, true), (48, true), (1, false)] {
            let m = udp_q(addr, &Q::new(name, qtype)).await;
            let asked = up
                .seen()
                .iter()
                .any(|q| q.msg.qname == name.trim_end_matches('.') && q.msg.qtype == qtype);
            assert_eq!(m.ede().is_empty(), answered, "{name} {qtype}: {:?}", m.ede());
            assert!(asked || !answered, "{name} {qtype}");
        }
    }
    assert_eq!(module.calls(), 0);
    r.shutdown().await;
}

/// [`scripted`] with a Block for the names below `bad.example`.
fn scripted_blocks() -> (
    Arc<picket_lookup::testkit::ScriptedModule>,
    Arc<picket_lookup::Registry>,
) {
    use picket_lookup::{Answer, Verdict};
    let module = picket_lookup::testkit::ScriptedModule::new("scripted", |_cfg, name, _n| {
        let verdict = if name.ends_with(".bad.example") {
            Verdict::Block {
                score: None,
                reason: "bad".into(),
            }
        } else {
            Verdict::Clean
        };
        Box::pin(async move {
            Ok(Answer {
                verdict,
                detail: None,
            })
        })
    });
    let mut reg = picket_lookup::Registry::empty();
    reg.insert(module.clone());
    (module, Arc::new(reg))
}

/// A provider is asked about its own query types only, and about nothing if none is chosen: also without its
/// verdict set, as on a gateway that has no SSD or whose SSD fails. Other types are answered, whatever the fail
/// mode, unless a Block for the name is known already.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_provider_without_its_verdict_set_is_asked_about_its_own_types_only() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let (head, blobs) = verdict_set(
        "vp",
        "0123456789abcdef",
        &[("listed.example", VerdictKind::Block)],
    );
    let own = || json!(["A", "AAAA"]);
    for (has_ssd, types, fail_mode) in [
        (false, own(), "open"),
        (false, own(), "closed"),
        (false, json!([]), "closed"),
        (true, own(), "open"),
        (true, own(), "closed"),
        (true, json!([]), "open"),
    ] {
        let what = format!("SSD: {has_ssd}, types: {types}, {fail_mode}");
        let chosen = types != json!([]);
        let core = MockCore::start().await;
        let d = dirs();
        let s = ssd(&d);
        s.set(false);
        write_edge_json(
            &d.config,
            Some(&core),
            if has_ssd {
                json!({"ssd_dir": s.root})
            } else {
                json!({})
            },
        );
        let mut c = lookup_config(&up, json!({"vp": publish_set(&core, &head, &blobs)}));
        c["lookup_providers"]["vp"]["scope"]["qtypes"] = types;
        c["lookup_providers"]["vp"]["fail_mode"] = fail_mode.into();
        let cfg = core.set_config(&c);
        let (module, reg) = scripted_blocks();
        let mut t = tuning(&d, true);
        t.lookup_registry = Some(reg);
        t.storage.verdicts_in_data_dir = false;
        s.tune(&mut t);
        let r = start(&d, t).await;
        wait_live(&r, &cfg).await;
        assert_eq!(sets_not_loaded(&r), ["vp"], "{what}");
        let addr = dns_addr(&r).await;
        for (name, qtype, asked, blocked) in [
            ("a.example", 1, chosen, false),
            ("text.example", 16, false, false),
            ("https.example", 65, false, false),
            // First of another type, then of one that is looked up, then from the cache.
            ("x.bad.example", 16, false, false),
            ("x.bad.example", 1, chosen, chosen),
            ("x.bad.example", 16, false, chosen),
        ] {
            let before = module.calls();
            let m = udp_q(addr, &Q::new(name, qtype)).await;
            let by_lookup = m
                .ede()
                .iter()
                .any(|(_, why)| why.starts_with("lookup=vp verdict=block"));
            assert_eq!(by_lookup, blocked, "{what}: {name} {qtype}: {:?}", m.ede());
            assert_eq!(m.rcode == 0, !blocked, "{what}: {name} {qtype}");
            assert_eq!(
                module.calls() - before,
                u64::from(asked),
                "{what}: {name} {qtype}"
            );
        }
        r.shutdown().await;
    }
}

/// So is one whose verdict set is loaded, but has a page that can't be read. While it can be, a Block in it
/// counts for every type.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_verdict_set_with_an_unreadable_page_sends_no_other_types_to_the_provider() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    for fail_mode in ["open", "closed"] {
        let core = MockCore::start().await;
        let d = dirs();
        write_edge_json(&d.config, Some(&core), json!({}));
        let (head, blobs) = verdict_set(
            "vp",
            "0123456789abcdef",
            &[
                ("one.listed.example", VerdictKind::Block),
                ("two.listed.example", VerdictKind::Block),
            ],
        );
        let mut c = lookup_config(&up, json!({"vp": publish_set(&core, &head, &blobs)}));
        c["lookup_providers"]["vp"]["fail_mode"] = fail_mode.into();
        let cfg = core.set_config(&c);
        let (module, reg) = scripted();
        let mut t = tuning(&d, true);
        t.lookup_registry = Some(reg);
        let r = start(&d, t).await;
        wait_live(&r, &cfg).await;
        assert!(wait_until(T, || sets_not_loaded(&r).is_empty()).await, "loaded");
        let pages = &r.edge.bundles.pages;
        let unreadable = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let reads = Arc::clone(&unreadable);
        pages.set_read_hook(Some(Arc::new(move |_, _| {
            reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(rustix::io::Errno::IO.into())
        })));
        let addr = dns_addr(&r).await;
        let m = udp_q(addr, &Q::new("one.listed.example", 16)).await;
        assert_eq!((m.rcode, m.ede()), (0, vec![]), "{fail_mode}");
        assert_eq!(
            unreadable.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "{fail_mode}: the set was asked"
        );
        assert_eq!(module.calls(), 0, "{fail_mode}");
        udp_q(addr, &Q::new("one.listed.example", 1)).await;
        assert_eq!(module.calls(), 1, "{fail_mode}: its own type");
        pages.set_read_hook(None);
        let m = udp_q(addr, &Q::new("two.listed.example", 16)).await;
        assert!(
            m.ede()
                .iter()
                .any(|(_, why)| why.starts_with("lookup=vp verdict=block")),
            "{fail_mode}: {:?}",
            m.ede()
        );
        assert_eq!(module.calls(), 1, "{fail_mode}");
        r.shutdown().await;
    }
}

/// The bytes a head's parts hold on the edge, from its hints (#153 §5.1): what the edge counts.
fn hinted_bytes(h: &picket_bundle::head::Head) -> u64 {
    h.shards.iter().map(|r| r.ram).sum::<u64>()
        + h.cold_shards.iter().map(|r| r.ram).sum::<u64>()
        + h.ip_shards.iter().map(|r| r.ram).sum::<u64>()
        + h.segment_hints.values().map(|x| x.ram).sum::<u64>()
}

/// The CodeRabbit #234 case (9 MiB running directory, a distinct 9 MiB replacement, a 16 MiB
/// budget), at test scale (#153 §5.2, §3.9): a directory that fits only once the running one it
/// replaces is released isn't refused for good. The running set is detached first, lookups go to
/// the provider until the new set is live, and `activation_unstaged` reports the peak.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_verdict_directory_that_fits_only_without_the_running_one_is_replaced_degraded() {
    degraded_replacement(false).await;
}

/// The same with a reader holding the detached directory past `wait_freed` (review of step 4a,
/// 3): the directory counts once, as retired, never again as a lingering part, so the new one
/// waits for the reader instead of being refused for good; released, it goes live.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_detached_directory_held_past_its_deadline_is_waited_for_not_refused() {
    degraded_replacement(true).await;
}

async fn degraded_replacement(held_reader: bool) {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let generation = "0123456789abcdef";
    // Names behind one fixed 192-byte prefix, so every page separator repeats it and the
    // directory is large (decision 0140's deliberate shared prefix).
    let set = |tag: u64| {
        let mut x = tag;
        let mut hex = || {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            format!("{:016x}", x)
        };
        let fixed = ["c".repeat(63), "c".repeat(63), "c".repeat(63)].join(".");
        let names: Vec<String> = (0..60_000)
            .map(|_| format!("{fixed}.{}{}.example", hex(), hex()))
            .collect();
        let records: Vec<(&str, VerdictKind)> =
            names.iter().map(|n| (n.as_str(), VerdictKind::Clean)).collect();
        verdict_set("vp", generation, &records)
    };
    let (v1h, v1s) = set(1);
    let (v2h, v2s) = set(2);
    let (d1, d2) = (v1h.manifest.base_idx.size, v2h.manifest.base_idx.size);
    // Large enough that the bundle's own load (its largest scratch and verify tolerance) fits
    // beside the room left for one directory.
    assert!(
        d1 > 160 << 10 && d2 > 160 << 10,
        "directories of {d1} and {d2} bytes"
    );
    // A bundle that leaves room for either directory but not both: budget - d1 - d2 < bundle and
    // bundle + max(d1, d2) <= budget.
    let budget: u64 = 1 << 20;
    let (lo, hi) = (budget - d1 - d2, budget - d1.max(d2));
    let target = lo + (hi - lo) / 2;
    // Names that share little, so the bundle is mostly its names, not the filter its load copies.
    let lines = |n: usize| -> Vec<String> {
        let mut x: u64 = 99;
        (0..n)
            .map(|i| {
                x = x
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                format!("||filler{i}-{:012x}.example^", x >> 16)
            })
            .collect()
    };
    let mut n = 20_000usize;
    let mut built = None;
    for _ in 0..8 {
        let l = lines(n);
        // One shard: the whole-head load's verify tolerance stays small.
        let b = build_sharded(
            "b",
            &l.iter().map(String::as_str).collect::<Vec<_>>(),
            None,
            1 << 20,
        );
        let m = hinted_bytes(&b.head);
        if m > lo && m <= hi {
            built = Some(b);
            break;
        }
        n = usize::try_from(u64::try_from(n).unwrap() * target / m.max(1))
            .unwrap()
            .max(1);
    }
    let b = built.expect("a bundle between the two bounds");
    let (ram, scratch, margin) = picket_edge::bundles::plan::whole_cost(&b.head, true);
    assert!(
        ram + scratch + margin <= budget,
        "the bundle loads alone: {ram} + {scratch} + {margin} bytes"
    );
    let bid = publish(&core, &b.head, &b.blobs);
    let cfg = |vid: &str| {
        let mut c = lookup_config(&up, json!({"vp": vid}));
        c["bundles"] = json!({"b": bid});
        c["profiles"]["default"]["block"] = json!(["b"]);
        c["memory"] = json!({"bundle_budget_mib": 1, "overlay_budget_mib": 4});
        c
    };
    let v1 = publish_set(&core, &v1h, &v1s);
    let cfg1 = core.set_config(&cfg(&v1));
    let (_module, reg) = scripted();
    let mut t = tuning(&d, true);
    t.lookup_registry = Some(reg);
    if held_reader {
        t.bundles.wait_freed = Duration::from_millis(300);
    }
    let r = start(&d, t).await;
    wait_live(&r, &cfg1).await;
    let edge = Arc::clone(&r.edge);
    let set_head = |id: &str| {
        let id = id.to_owned();
        let e = Arc::clone(&edge);
        move || {
            e.bundles.record().sets.get("vp").is_some_and(|s| s.active == id)
                && e.active()
                    .versions
                    .as_ref()
                    .is_some_and(|v| v.not_loaded.is_empty())
        }
    };
    assert!(wait_until(T, set_head(&v1)).await, "v1 loads beside the bundle");

    // A query still holding v1 in its snapshot, past the deadline the detach waits for.
    let reader = held_reader.then(|| Arc::clone(&r.edge.active().services));
    let v2 = publish_set(&core, &v2h, &v2s);
    let cfg2 = core.set_config(&cfg(&v2));
    core.changed(&cfg2);
    if let Some(reader) = reader {
        // v2 can't sit beside the directory the reader still holds: retried, not refused.
        let waiting = || {
            events(&core, "activation_failed").iter().any(|e| {
                e["verdict_set"] == "vp"
                    && e["stage"] == "budget"
                    && e["reason"].as_str().is_some_and(|r| r.contains("readers"))
            })
        };
        assert!(
            wait_until(T, waiting).await,
            "waiting for the reader: {:#?}",
            events(&core, "activation_failed")
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(
            r.edge.active().object_id.as_deref(),
            Some(cfg1.as_str()),
            "the running config stays"
        );
        // Detached, v1 keeps its page file while the reader holds it (#153 §3.6).
        assert!(
            r.edge.bundles.pages.get(&v1h.base).is_some(),
            "the detached set a reader holds keeps its page file"
        );
        drop(reader);
    }
    wait_live(&r, &cfg2).await;
    assert!(wait_until(T, set_head(&v2)).await, "v2 replaces it");
    // The attempt that went live ran exactly what its plan approved. Without the reader, that
    // plan detached v1 before its staged step, which swapped v2 in with the config (#153 §3.9);
    // with it, v1 was detached by an earlier attempt and stays so until the swap.
    let x = r.edge.bundles.executed();
    assert_eq!(x.object, cfg2, "{x:#?}");
    assert_eq!(x.ran, x.approved, "{x:#?}");
    assert!(x.divergences.is_empty(), "{x:#?}");
    if !held_reader {
        assert!(x.outcome.starts_with("degraded: Headroom"), "{x:#?}");
        assert_eq!(
            x.ran.last().map(Vec::as_slice),
            Some(["staged detach=vp".to_owned()].as_slice()),
            "{x:#?}"
        );
    }
    if !held_reader {
        assert!(
            !events(&core, "activation_failed")
                .iter()
                .any(|e| e["stage"] == "budget"),
            "not refused: {:#?}",
            events(&core, "activation_failed")
        );
    }
    let unstaged = events_soon(&core, "activation_unstaged").await;
    let e = unstaged
        .iter()
        .find(|e| e["verdict_set"] == "vp")
        .unwrap_or_else(|| panic!("reported: {unstaged:#?}"));
    assert_eq!(e["reason"], "headroom");
    assert!(e["peak_bytes"].as_u64().unwrap() > budget, "{e}");
    let one = lines(2)[1]
        .trim_start_matches("||")
        .trim_end_matches('^')
        .to_owned();
    assert!(blocked(&r, &one).await, "the bundle serves throughout");
    assert!(
        wait_until(T, || r.edge.bundles.pages.get(&v1h.base).is_none()).await,
        "v1's page file is released once nothing holds the set"
    );
    r.shutdown().await;
}

/// A verdict set replaced by a new base keeps its page file registered through the swap's
/// garbage collection while a reader still holds it (#153 §3.6): a query whose snapshot took the
/// old set reads it to the end. The first collection after the reader lets go releases it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replaced_verdict_set_keeps_its_page_file_while_a_reader_holds_it() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let generation = "0123456789abcdef";
    let (v1h, v1s) = verdict_set("vp", generation, &[("one.example", VerdictKind::Block)]);
    let (v2h, v2s) = verdict_set("vp", generation, &[("two.example", VerdictKind::Block)]);
    assert_ne!(v1h.base, v2h.base, "a new base");
    // Each config after the first changes only a block TTL: it collects garbage as it ends.
    let cfg = |vid: &str, ttl: u64| {
        let mut c = lookup_config(&up, json!({"vp": vid}));
        c["profiles"]["default"]["block_response"]["ttl"] = json!(ttl);
        c
    };
    let v1 = publish_set(&core, &v1h, &v1s);
    let cfg1 = core.set_config(&cfg(&v1, 20));
    let (_module, reg) = scripted();
    let mut t = tuning(&d, true);
    t.lookup_registry = Some(reg);
    let r = start(&d, t).await;
    wait_live(&r, &cfg1).await;
    let edge = Arc::clone(&r.edge);
    let set_head = |id: &str| {
        let id = id.to_owned();
        let e = Arc::clone(&edge);
        move || {
            e.bundles.record().sets.get("vp").is_some_and(|s| s.active == id)
                && e.active()
                    .versions
                    .as_ref()
                    .is_some_and(|v| v.not_loaded.is_empty())
        }
    };
    assert!(wait_until(T, set_head(&v1)).await, "v1 loads");
    assert!(
        r.edge.bundles.pages.get(&v1h.base).is_some(),
        "v1's page file is registered"
    );

    // A lookup holding v1, as a query's snapshot does, while v2 replaces it.
    let reader = Arc::clone(&r.edge.active().services);
    let v2 = publish_set(&core, &v2h, &v2s);
    let cfg2 = core.set_config(&cfg(&v2, 20));
    core.changed(&cfg2);
    wait_live(&r, &cfg2).await;
    assert!(wait_until(T, set_head(&v2)).await, "v2 replaces it");
    // A later activation starts only once the one before it ended, its garbage collection
    // included: past cfg3, cfg2's collection has run.
    let cfg3 = core.set_config(&cfg(&v2, 21));
    core.changed(&cfg3);
    wait_live(&r, &cfg3).await;
    let held = r.edge.bundles.pages.get(&v1h.base);
    assert!(
        held.as_ref().is_some_and(|f| f.path.exists()),
        "the replaced set a reader holds keeps its page file, registered and on disk: {held:?}"
    );

    drop(reader);
    let cfg4 = core.set_config(&cfg(&v2, 22));
    core.changed(&cfg4);
    wait_live(&r, &cfg4).await;
    assert!(
        wait_until(T, || r.edge.bundles.pages.get(&v1h.base).is_none()).await,
        "released by the first collection after the reader let go"
    );
    assert!(r.edge.bundles.pages.get(&v2h.base).is_some(), "v2's stays");
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verdict_sets_wait_for_a_synchronised_clock() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let (vh, vs) = verdict_set(
        "vp",
        "0123456789abcdef",
        &[("listed.example", VerdictKind::Block)],
    );
    let vid = publish_set(&core, &vh, &vs);
    let cfg = core.set_config(&lookup_config(&up, json!({"vp": vid})));
    let (module, reg) = scripted();
    let mut t = tuning(&d, false);
    t.lookup_registry = Some(reg);
    let r = start(&d, t).await;
    wait_live(&r, &cfg).await;
    let addr = *r.edge.dns.listeners.local_addrs("lan-dns").first().unwrap();
    let m = udp_q(addr, &Q::new("listed.example", 1)).await;
    assert_eq!(
        m.rcode, 5,
        "the assignment's lease can't be judged yet: every query is refused"
    );
    assert_eq!(module.calls(), 0);
    r.shutdown().await;
}

// ---------------------------------------------------------------------------------------------
// The SSD (edge-unifi.md §1), with its checks stood in for: the real ones need a second
// filesystem. Its files are hidden (renamed away) while it counts as unmounted.

struct Ssd {
    ok: Arc<std::sync::atomic::AtomicBool>,
    vol: PathBuf,
    root: PathBuf,
    own: PathBuf,
}

fn ssd(d: &Dirs) -> Ssd {
    let vol = d._tmp.path().join("volume1");
    let root = vol.join(".picket");
    for sub in ["bundles", "spool", "verdicts"] {
        std::fs::create_dir_all(root.join(sub)).unwrap();
    }
    let own = d._tmp.path().join("own-mountinfo");
    std::fs::write(&own, "0").unwrap();
    Ssd {
        ok: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        vol,
        root,
        own,
    }
}

impl Ssd {
    fn tune(&self, t: &mut Tuning) {
        t.mounts = picket_edge::storage::MountTables {
            host: self.own.clone(),
            own: self.own.clone(),
        };
        t.storage.place.back_after = Duration::ZERO;
        let ok = Arc::clone(&self.ok);
        t.storage.ssd_check = Some(Arc::new(move || {
            if ok.load(std::sync::atomic::Ordering::SeqCst) {
                Ok(())
            } else {
                Err(picket_edge::storage::SsdFailure::Unmounted)
            }
        }));
    }
    /// Mounts or unmounts it (the edge notices the mount table change within a second).
    fn set(&self, on: bool) {
        self.ok.store(on, std::sync::atomic::Ordering::SeqCst);
        let n: u64 = std::fs::read_to_string(&self.own).unwrap().parse().unwrap();
        std::fs::write(&self.own, (n + 1).to_string()).unwrap();
    }
    fn hide(&self) {
        std::fs::rename(&self.vol, self.vol.with_file_name("volume1-away")).unwrap();
    }
    fn unhide(&self) {
        std::fs::rename(self.vol.with_file_name("volume1-away"), &self.vol).unwrap();
    }
}

/// A local copy that can't be read isn't corrupt: it stays and the next copy is used, or, with no
/// core to ask, the failure says why. One whose bytes were read and are wrong is removed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_a_copy_with_wrong_bytes_is_removed() {
    use picket_edge::bundles::store::{self, Local, Tree};
    use std::os::unix::fs::PermissionsExt;

    let d = dirs();
    write_edge_json(&d.config, None, json!({}));
    let r = start(&d, tuning(&d, true)).await;
    let bytes = b"a delta";
    let id = picket_api::ids::object_id(bytes);
    let roots = [d.data.join("one"), d.data.join("two")];
    let copies = roots
        .each_ref()
        .map(|root| store::blob_path(root, Tree::Hot, "b", &id));
    for c in &copies {
        std::fs::create_dir_all(c.parent().unwrap()).unwrap();
        std::fs::write(c, bytes).unwrap();
    }
    let key = store::blob_key(&id);
    let fetch = || store::fetch_local(&r.edge, &roots, None, Tree::Hot, "b", &id, &key, 1024);
    let deny = |p: &Path| std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o000)).unwrap();

    deny(&copies[0]);
    if std::fs::File::open(&copies[0]).is_ok() {
        return; // a privileged runner reads it all the same
    }
    assert!(matches!(fetch().await.unwrap(), Local::Path(p) if p == copies[1]));
    deny(&copies[1]);
    let e = fetch().await.unwrap_err();
    assert!(!e.permanent, "{e}");
    for c in &copies {
        assert!(c.exists());
    }
    assert_eq!(
        e.reason.to_string().matches("Permission denied").count(),
        1,
        "{e}"
    );
    assert!(
        !e.reason.contains(copies[0].to_str().unwrap()),
        "no path, which has the ID: {e}"
    );

    std::fs::set_permissions(&copies[0], std::fs::Permissions::from_mode(0o640)).unwrap();
    std::fs::write(&copies[0], b"a dolta").unwrap();
    fetch().await.unwrap_err();
    assert!(!copies[0].exists(), "corrupt");
    assert!(copies[1].exists());
    r.shutdown().await;
}

/// A head whose bytes from core don't match its id is refused before it is used or written, both
/// for an activation and for a move between locations.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_head_with_wrong_bytes_is_neither_used_nor_written() {
    use picket_edge::bundles::store::{self, Tree};

    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let r = start(&d, tuning(&d, true)).await;
    assert!(wait_until(T, || r.edge.core.load_full().is_some()).await);
    let bytes = b"a head";
    let id = picket_api::ids::object_id(bytes);
    let key = picket_api::edge_api::keys::bundle_head("b", &id);
    let roots = [d.data.join("one"), d.data.join("two")];
    let kept = roots.each_ref().map(|root| store::head_path(root, "b", &id));
    let fetch = |root| store::fetch_bytes(&r.edge, &[], root, Tree::Hot, "b", &id, &key, 1024);
    let place = || store::place(&r.edge, &[], &kept[1], &id, &key, 1024, true);

    core.with(|s| s.objects.insert(key.clone(), b"a heap".to_vec()));
    for e in [
        fetch(None).await.unwrap_err(),
        fetch(Some(&roots[0])).await.unwrap_err(),
        place().await.unwrap_err(),
    ] {
        assert_eq!((e.stage, e.permanent), ("verify", false), "{e}");
        assert_eq!(
            e.reason.to_string(),
            format!(
                "version {} of bundle b: blake3 mismatch",
                picket_api::ids::short_id(&id)
            )
        );
    }
    assert!(kept.iter().all(|p| !p.exists()));

    core.with(|s| s.objects.insert(key.clone(), bytes.to_vec()));
    assert_eq!(fetch(None).await.unwrap(), bytes);
    assert_eq!(fetch(Some(&roots[0])).await.unwrap(), bytes);
    place().await.unwrap();
    for p in &kept {
        assert_eq!(std::fs::read(p).unwrap(), bytes);
    }
    r.shutdown().await;
}

/// The next head needs a delta that is on disk but can't be read while core can't give it: the
/// running head goes on, the status and the event say why, and the same file is used once it can
/// be read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreadable_delta_leaves_the_running_bundle_and_is_used_later() {
    unreadable_delta(false).await;
}

/// The same when core has lost the delta (404): the local copy may be the only one left.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreadable_delta_core_has_lost_is_used_later() {
    unreadable_delta(true).await;
}

async fn unreadable_delta(lost: bool) {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let b1 = build_bundle("b", &["||one.example^"], None);
    let id1 = publish(&core, &b1.head, &b1.blobs);
    let cfg1 = core.set_config(&config(&up, json!({"b": id1})));
    let r = start(&d, tuning(&d, true)).await;
    wait_live(&r, &cfg1).await;
    wait_head(&r, "b", &id1).await;
    // Its garbage collection would remove a file no head names yet.
    activation_ended(&r).await;

    let (h2, s2, _, _) = incremental(
        &b1.head,
        &b1.blobs,
        &b1.hot_keys,
        &b1.cold_keys,
        &["||one.example^", "||two.example^"],
        None,
        1,
    );
    let delta = h2
        .shards
        .iter()
        .find_map(|s| s.deltas.last())
        .unwrap()
        .blake3
        .clone();
    let id2 = publish(&core, &h2, &s2);
    let key = format!("blobs/{delta}");
    core.with(|s| {
        if lost {
            s.objects.remove(&key);
        } else {
            s.unavailable.insert(key);
        }
    });
    let path = d.data.join(format!("bundles/b/blobs/{delta}"));
    std::fs::write(&path, &s2[&delta]).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::File::open(&path).is_ok() {
        return; // a privileged runner reads it all the same
    }
    let inode = std::fs::metadata(&path).unwrap().ino();

    let cfg2 = core.set_config(&config(&up, json!({"b": id2})));
    core.changed(&cfg2);
    let why = |reason: &str| reason.contains("can't read the local copy: Permission denied");
    assert!(
        wait_until(T, || events(&core, "activation_failed")
            .iter()
            .any(|e| e["reason"].as_str().is_some_and(why)))
        .await,
        "{:#?}",
        events(&core, "activation_failed")
    );
    assert!(
        wait_until(T, || r.edge.convergence.load().activation.as_ref().is_some_and(
            |a| a.target.as_deref() == Some(&cfg2)
                && a.failure
                    .as_ref()
                    .is_some_and(|f| why(&f.reason.to_string()) && f.retry_at.is_some())
        ))
        .await,
        "{:?}",
        r.edge.convergence.load()
    );
    assert_eq!(r.edge.active().object_id.as_deref(), Some(cfg1.as_str()));
    assert!(blocked(&r, "one.example").await);
    assert!(!blocked(&r, "two.example").await);

    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
    wait_live(&r, &cfg2).await;
    wait_head(&r, "b", &id2).await;
    assert!(blocked(&r, "two.example").await);
    assert_eq!(std::fs::metadata(&path).unwrap().ino(), inode, "never replaced");
    r.shutdown().await;
}

/// The clean-up after an activation can't read a shard manifest of the previous head: the files the
/// manifest lists can't be told from unused ones, so they stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn files_of_a_previous_head_with_an_unreadable_manifest_stay() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let b1 = build_bundle("b", &["||one.example^"], None);
    let id1 = publish(&core, &b1.head, &b1.blobs);
    let cfg1 = core.set_config(&config(&up, json!({"b": id1})));
    let r = start(&d, tuning(&d, true)).await;
    wait_live(&r, &cfg1).await;
    wait_head(&r, "b", &id1).await;
    activation_ended(&r).await;

    let blobs = d.data.join("bundles/b/blobs");
    let base = &b1.head.shards[0].base;
    let manifest = picket_bundle::head::Manifest::from_bytes(&b1.blobs[base]).unwrap();
    assert!(manifest.files.values().all(|f| blobs.join(&f.blake3).exists()));
    std::fs::write(blobs.join(base), b"{").unwrap();

    let b2 = build_bundle("b", &["||two.example^"], None);
    let id2 = publish(&core, &b2.head, &b2.blobs);
    let cfg2 = core.set_config(&config(&up, json!({"b": id2})));
    core.changed(&cfg2);
    wait_live(&r, &cfg2).await;
    wait_head(&r, "b", &id2).await;
    activation_ended(&r).await;
    assert_eq!(
        r.edge.bundles.record().heads["b"].previous.as_deref(),
        Some(id1.as_str())
    );
    for (name, f) in &manifest.files {
        assert!(blobs.join(&f.blake3).exists(), "{name} is gone");
    }
    r.shutdown().await;
}

/// The SSD fails its checks and passes them again while a file is being downloaded to it: the
/// download keeps its temporary file and finishes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_download_survives_the_ssd_passing_again() {
    use picket_edge::bundles::store::{self, Tree};

    let core = MockCore::start().await;
    let d = dirs();
    let s = ssd(&d);
    write_edge_json(&d.config, Some(&core), json!({"ssd_dir": s.root}));
    let mut t = tuning(&d, true);
    s.tune(&mut t);
    let bytes = vec![7u8; 8192];
    let id = picket_api::ids::object_id(&bytes);
    let key = store::blob_key(&id);
    let rest = Arc::new(tokio::sync::Notify::new());
    core.with(|st| {
        st.objects.insert(key.clone(), bytes.clone());
        st.object_stalls.insert(key.clone(), Arc::clone(&rest));
    });
    let r = start(&d, t).await;
    assert!(
        wait_until(T, || r.edge.storage.ssd_passing()
            && r.edge.core.load_full().is_some())
        .await
    );

    let root = s.root.join("bundles");
    let path = store::blob_path(&root, Tree::Hot, "b", &id);
    let download = tokio::spawn({
        let (edge, id, key) = (Arc::clone(&r.edge), id.clone(), key.clone());
        async move { store::fetch_bytes(&edge, &[], Some(&root), Tree::Hot, "b", &id, &key, 1 << 20).await }
    });
    let unfinished = || {
        std::fs::read_dir(path.parent().unwrap()).is_ok_and(|mut dir| {
            dir.any(|e| picket_edge::fsutil::is_tmp_name(e.unwrap().file_name().to_str().unwrap()))
        })
    };
    assert!(wait_until(T, unfinished).await);
    s.set(false);
    assert!(wait_until(T, || !r.edge.storage.ssd_passing()).await);
    s.set(true);
    assert!(wait_until(T, || r.edge.storage.ssd_passing()).await);
    assert!(unfinished());
    rest.notify_one();
    assert_eq!(download.await.unwrap().unwrap(), bytes);
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    assert_eq!(core.with(|st| st.object_gets[&key]), 1);
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_local_bundle_copy_rechecks_the_ssd_and_keeps_the_bytes() {
    use picket_edge::bundles::store::{self, Tree};

    let d = dirs();
    let s = ssd(&d);
    write_edge_json(&d.config, None, json!({"ssd_dir": s.root}));
    let mut t = tuning(&d, true);
    s.tune(&mut t);
    let r = start(&d, t).await;
    assert!(wait_until(T, || r.edge.storage.ssd_passing()).await);

    let bytes = b"local object";
    let id = picket_api::ids::object_id(bytes);
    let src = d.data.join("source");
    let path = store::blob_path(&src, Tree::Hot, "b", &id);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, bytes).unwrap();
    let dst = s.root.join("bundles");
    std::fs::write(dst.join("b"), "obstruction").unwrap();
    // Leave the mount table unchanged so only a requested check notices the failure
    // before the periodic check in a minute.
    s.ok.store(false, std::sync::atomic::Ordering::SeqCst);
    let fetched = store::fetch_bytes(
        &r.edge,
        &[src],
        Some(&dst),
        Tree::Hot,
        "b",
        &id,
        &store::blob_key(&id),
        1024,
    )
    .await
    .unwrap();
    assert_eq!(fetched, bytes);
    assert!(wait_until(T, || !r.edge.storage.ssd_passing()).await);
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_a_reboot_with_core_down_the_edge_starts_once_the_ssd_mounts() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let s = ssd(&d);
    write_edge_json(&d.config, Some(&core), json!({"ssd_dir": s.root}));
    let b1 = build_bundle("b", &["||one.example^"], None);
    let id1 = publish(&core, &b1.head, &b1.blobs);
    let cfg1 = core.set_config(&config(&up, json!({"b": id1})));
    let mut t = tuning(&d, true);
    s.tune(&mut t);
    let r = start(&d, t).await;
    wait_live(&r, &cfg1).await;
    wait_head(&r, "b", &id1).await;
    assert!(
        s.root.join("bundles/active.json").exists(),
        "the record is on the SSD"
    );
    assert!(!d.data.join("bundles/active.json").exists(), "no eMMC copy");
    assert!(
        wait_until(T, || r
            .edge
            .state
            .get()
            .configs
            .first()
            .is_some_and(|c| c.hash == core.config_id()))
        .await,
        "the config is stored"
    );
    r.shutdown().await;

    // Simulate a reboot with core down and the SSD mounted after the edge starts.
    drop(core);
    s.hide();
    s.set(false);
    let mut t = tuning(&d, true);
    s.tune(&mut t);
    let r = start(&d, t).await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(
        r.edge.dns.listeners.local_addrs("lan-dns").is_empty(),
        "no bundles yet: nothing bound (edge.md §3)"
    );
    s.unhide();
    s.set(true);
    let edge = Arc::clone(&r.edge);
    assert!(
        wait_until(T, || edge.active().config.is_some()
            && !edge.dns.listeners.local_addrs("lan-dns").is_empty())
        .await,
        "serves from the SSD once it mounts; record {:?}",
        edge.bundles.record()
    );
    assert!(blocked(&r, "one.example").await);
    r.shutdown().await;
}

/// An edge whose stored config needs a bundle on the SSD, and nothing on internal storage. Core serves
/// `cfg1` with it. Returns its config's id.
async fn stored_on_the_ssd(core: &MockCore, up: &FakeUpstream, d: &Dirs, s: &Ssd) -> String {
    write_edge_json(&d.config, Some(core), json!({"ssd_dir": s.root}));
    let b = build_bundle("b", &["||one.example^"], None);
    let id = publish(core, &b.head, &b.blobs);
    let cfg = core.set_config(&config(up, json!({"b": id})));
    let r = start(d, ssd_tuning(d, s, |_| {})).await;
    wait_live(&r, &cfg).await;
    wait_head(&r, "b", &id).await;
    let stored = || r.edge.state.get().configs.first().map(|c| c.hash.clone());
    assert!(
        wait_until(T, || stored() == Some(core.config_id())).await,
        "the config is stored"
    );
    // Its last write of the record can go on after a stop, and change what a test finds on the SSD.
    activation_ended(&r).await;
    r.shutdown().await;
    assert!(
        s.root.join("bundles/active.json").exists(),
        "the record is on the SSD"
    );
    assert!(!d.data.join("bundles/active.json").exists(), "and nowhere else");
    core.config_id()
}

/// The record on the SSD isn't read before the drive passes its first check: one that hangs would hold the
/// start, and with it DNS and core. Without a copy on internal storage the stored config waits for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_leaves_the_record_on_an_ssd_that_was_not_checked() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let s = ssd(&d);
    let config = stored_on_the_ssd(&core, &up, &d, &s).await;
    write_edge_json(&d.config, None, json!({"ssd_dir": s.root}));
    drop(core);

    let (release, hung) = std::sync::mpsc::channel::<()>();
    let hung = std::sync::Mutex::new(hung);
    let t = ssd_tuning(&d, &s, |t| {
        t.storage.ssd_check = Some(Arc::new(move || {
            // The sender is never used, only dropped: from then on checks pass at once.
            assert!(hung.lock().unwrap().recv().is_err());
            Ok(())
        }));
    });
    let r = tokio::time::timeout(T, start(&d, t))
        .await
        .expect("the start doesn't wait for the drive");
    assert!(r.edge.bundles.record().configs.is_empty(), "nothing was read");
    assert!(r.edge.active().config.is_none());
    drop(release);
    let running = || r.edge.active().config_hash.clone();
    assert!(wait_until(T, || running() == Some(config.clone())).await);
    dns_addr(&r).await;
    assert!(blocked(&r, "one.example").await);
    r.shutdown().await;
}

/// Counts as many crashed starts as close the edge.
fn close_next_start(d: &Dirs) {
    let state = picket_edge::state::StateStore::load(&d.data.join("state.json")).unwrap();
    state
        .update(|s| {
            for _ in 0..3 {
                picket_edge::starts::count(s, "signal", Timestamp::now());
            }
        })
        .unwrap();
}

/// A closed edge reads the record of what it ran once the SSD has passed: the list version before
/// core's config stays its fallback, as for any other edge.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_closed_edges_first_config_keeps_the_version_before_it() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let s = ssd(&d);
    stored_on_the_ssd(&core, &up, &d, &s).await;
    close_next_start(&d);

    core.with(|s| s.config = None);
    let r = start(&d, ssd_tuning(&d, &s, |_| {})).await;
    assert!(r.edge.closed);
    assert!(wait_until(T, || r.edge.storage.ssd_passing()).await);
    let before = build_bundle("b", &["||one.example^"], None).head_blob.id;
    let b = build_bundle("b", &["||two.example^"], None);
    let next = publish(&core, &b.head, &b.blobs);
    let cfg = core.set_config(&config(&up, json!({"b": next})));
    core.changed(&cfg);
    wait_live(&r, &cfg).await;
    wait_head(&r, "b", &next).await;
    let heads = r.edge.bundles.record().heads;
    assert_eq!(heads["b"].previous.as_ref(), Some(&before), "{heads:?}");
    r.shutdown().await;
}

/// A closed edge doesn't start what it has stored, so core's config is the first it runs. Saving that
/// one's heads keeps the stored one's: until the new config is stored too, a start without core runs the
/// old one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_closed_edges_first_config_keeps_the_record_of_the_stored_one() {
    begin_another_config_when_closed(Drive::Passes).await;
}

/// The same when the SSD passes its first check only once that activation is under way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ssd_that_passes_during_the_first_activation_keeps_its_record() {
    begin_another_config_when_closed(Drive::PassesLate).await;
}

/// The same when the SSD is away meanwhile: the record begun on internal storage, which names no config
/// yet, doesn't hide the SSD's once that is back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_config_begun_without_the_ssd_leaves_the_stored_one_to_start() {
    begin_another_config_when_closed(Drive::Away).await;
}

/// The SSD during a closed edge's first activation.
#[derive(Clone, Copy, PartialEq)]
enum Drive {
    Passes,
    /// Its first check ends while core still holds back the new config's first head.
    PassesLate,
    Away,
}

async fn begin_another_config_when_closed(drive: Drive) {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let s = ssd(&d);
    let old = stored_on_the_ssd(&core, &up, &d, &s).await;
    close_next_start(&d);

    // The new config gets as far as its first bundle: the second one's files are missing.
    let b = build_bundle("b", &["||two.example^"], None);
    let next = publish(&core, &b.head, &b.blobs);
    let c = build_bundle("c", &["||three.example^"], None);
    let stuck = publish(&core, &c.head, &Store::default());
    core.set_config(&config(&up, json!({"b": next, "c": stuck})));
    let head = core.with(|s| s.objects.keys().find(|k| k.contains(&next)).cloned().unwrap());
    let gate = Arc::new(tokio::sync::Notify::new());
    let (release, hung) = std::sync::mpsc::channel::<()>();
    let hung = std::sync::Mutex::new(hung);
    let mut t = ssd_tuning(&d, &s, |_| {});
    if drive == Drive::PassesLate {
        core.with(|s| s.object_gates.insert(head.clone(), Arc::clone(&gate)));
        t.storage.ssd_check = Some(Arc::new(move || {
            // The sender is never used, only dropped: from then on checks pass at once.
            assert!(hung.lock().unwrap().recv().is_err());
            Ok(())
        }));
    }
    if drive == Drive::Away {
        // Its place is internal storage at once (`down_after` in `ssd_tuning`).
        s.hide();
        s.set(false);
    }
    let r = start(&d, t).await;
    assert!(r.edge.closed);
    if drive == Drive::PassesLate {
        assert!(wait_until(T, || core.with(|s| s.object_gets.contains_key(&head))).await);
        assert!(!r.edge.storage.ssd_passing());
        drop(release);
        assert!(wait_until(T, || r.edge.storage.ssd_passing()).await);
        core.with(|s| s.object_gates.remove(&head));
        // One request waits; its permit is kept should it not have got there yet.
        gate.notify_one();
    }
    let away = drive == Drive::Away;
    let root = if away { &d.data } else { &s.root }.join("bundles");
    let record = || picket_edge::bundles::record::Record::load(&root).unwrap_or_default();
    let begun = || {
        let r = if drive == Drive::PassesLate {
            // Its head came while the SSD wasn't there: the record on the drive stays as it is.
            r.edge.bundles.record()
        } else {
            record()
        };
        r.heads.get("b").is_some_and(|h| h.active == next)
    };
    assert!(wait_until(T, begun).await, "{:?}", r.edge.convergence.load());
    assert_eq!(record().maps_for(&old).is_some(), !away, "{:?}", record().configs);
    assert!(r.edge.active().config.is_none());
    r.shutdown().await;
    if away {
        s.unhide();
        s.set(true);
    }

    // Without core the stored config runs again.
    write_edge_json(&d.config, None, json!({"ssd_dir": s.root}));
    drop(core);
    let r = start(&d, ssd_tuning(&d, &s, |_| {})).await;
    let running = || r.edge.active().config_hash.clone();
    assert!(wait_until(T, || running() == Some(old.clone())).await);
    dns_addr(&r).await;
    assert!(blocked(&r, "one.example").await);
    r.shutdown().await;
}

/// Every file under `dir` with its bytes.
fn all_files(dir: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    let mut found = std::collections::BTreeMap::new();
    let mut dirs = vec![dir.to_owned()];
    while let Some(dir) = dirs.pop() {
        for e in std::fs::read_dir(dir).unwrap() {
            let path = e.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
            } else {
                found.insert(path.clone(), std::fs::read(path).unwrap());
            }
        }
    }
    found
}

/// A drive that is full, or can only be read, still has the lists: a start without core runs them and
/// makes the copy on internal storage from them. A damaged file isn't used. Nothing on the drive
/// changes. With core, its newer lists run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_reads_the_lists_from_a_full_or_read_only_drive() {
    use picket_edge::storage::SsdFailure;

    for failure in [SsdFailure::LowSpace, SsdFailure::NotWritable] {
        let up = FakeUpstream::plain(ok_upstream()).await;
        let core = MockCore::start().await;
        let d = dirs();
        let s = ssd(&d);
        let stored = stored_on_the_ssd(&core, &up, &d, &s).await;
        let tuned = || {
            ssd_tuning(&d, &s, |t| {
                t.storage.ssd_check = Some(Arc::new(move || Err(failure)));
                t.bundles.start_grace = Duration::ZERO;
            })
        };
        let lists = s.root.join("bundles");
        let before = all_files(&lists);

        write_edge_json(&d.config, None, json!({"ssd_dir": s.root}));
        let r = start(&d, tuned()).await;
        let runs = || r.edge.active().config_hash.as_ref() == Some(&stored);
        assert!(wait_until(T, runs).await, "{failure:?}");
        assert!(blocked(&r, "one.example").await);
        let copy = d.data.join("bundles");
        let copied = || off_ssd(&r, "copy")["state"] == "in_use";
        assert!(wait_until(T, copied).await);
        r.shutdown().await;
        assert!(all_files(&lists) == before, "{failure:?}");
        // The copy has all of it.
        s.hide();
        let r = start(&d, tuned()).await;
        assert!(wait_until(T, || r.edge.active().config.is_some()).await);
        assert!(blocked(&r, "one.example").await);
        r.shutdown().await;
        s.unhide();

        // The same start with one damaged file and no copy.
        std::fs::remove_dir_all(&copy).unwrap();
        let blob = before
            .keys()
            .find(|p| p.parent().unwrap().ends_with("blobs"))
            .unwrap();
        std::fs::write(blob, b"damaged").unwrap();
        let r = start(&d, tuned()).await;
        let refused = || r.edge.conditions.is_set("start_fallback", None);
        assert!(wait_until(T, refused).await, "{failure:?}");
        assert!(r.edge.active().config.is_none());
        r.shutdown().await;
        assert_eq!(std::fs::read(blob).unwrap(), b"damaged");
        std::fs::write(blob, &before[blob]).unwrap();

        // Core has a newer version.
        write_edge_json(&d.config, Some(&core), json!({"ssd_dir": s.root}));
        let b = build_bundle("b", &["||two.example^"], None);
        let cfg = core.set_config(&config(&up, json!({"b": publish(&core, &b.head, &b.blobs)})));
        let r = start(&d, tuned()).await;
        wait_live(&r, &cfg).await;
        assert!(blocked(&r, "two.example").await);
        assert!(!blocked(&r, "one.example").await);
        activation_ended(&r).await;
        r.shutdown().await;
        assert!(all_files(&lists) == before, "{failure:?}");
    }
}

/// The same start without a place for the lists yet, then core sends another configuration: nothing of it
/// can be stored, so a second start without core still runs the first one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_config_after_a_start_from_a_full_drive_keeps_the_stored_one() {
    use picket_edge::storage::SsdFailure;

    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let s = ssd(&d);
    let stored = stored_on_the_ssd(&core, &up, &d, &s).await;
    let tuned = || {
        ssd_tuning(&d, &s, |t| {
            t.storage.ssd_check = Some(Arc::new(|| Err(SsdFailure::LowSpace)));
            t.storage.place.down_after = Duration::from_secs(3600);
        })
    };
    // Core is there, but holds back what it has.
    core.with(|c| c.forbid_config = true);
    let r = start(&d, tuned()).await;
    let runs = |r: &Running| r.edge.active().config_hash.as_ref() == Some(&stored);
    assert!(wait_until(T, || runs(&r)).await);
    let b = build_bundle("b", &["||two.example^"], None);
    let mut c = config(&up, json!({"b": publish(&core, &b.head, &b.blobs)}));
    c["logging"]["spool_after_s"] = json!(2);
    let cfg = core.set_config(&c);
    core.with(|c| c.forbid_config = false);
    core.changed(&cfg);
    wait_live(&r, &cfg).await;
    activation_ended(&r).await;
    r.shutdown().await;

    write_edge_json(&d.config, None, json!({"ssd_dir": s.root}));
    let r = start(&d, tuned()).await;
    assert!(wait_until(T, || runs(&r)).await);
    assert!(blocked(&r, "one.example").await);
    r.shutdown().await;
}

/// While the lists are on internal storage, a change finds one of its files on the full drive. It is copied
/// too, as a start may have to do without the drive.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_found_on_a_full_drive_is_copied_too() {
    use picket_edge::storage::SsdFailure;

    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let s = ssd(&d);
    write_edge_json(&d.config, Some(&core), json!({"ssd_dir": s.root}));
    let t = ssd_tuning(&d, &s, |t| {
        t.storage.ssd_check = Some(Arc::new(|| Err(SsdFailure::LowSpace)));
    });
    let r = start(&d, t).await;
    let b1 = build_bundle("b", &["||one.example^"], None);
    let cfg = core.set_config(&config(&up, json!({"b": publish(&core, &b1.head, &b1.blobs)})));
    core.changed(&cfg);
    wait_live(&r, &cfg).await;
    activation_ended(&r).await;
    assert!(wait_until(T, || off_ssd(&r, "copy")["state"] == "in_use").await);

    let lines = ["||one.example^", "||two.example^"];
    let (h2, blobs, _, _) = incremental(&b1.head, &b1.blobs, &b1.hot_keys, &b1.cold_keys, &lines, None, 1);
    let delta = &h2.shards[0].deltas[0].blake3;
    let on_drive = s.root.join("bundles/b/blobs");
    std::fs::create_dir_all(&on_drive).unwrap();
    std::fs::write(on_drive.join(delta), &blobs[delta]).unwrap();
    let cfg = core.set_config(&config(&up, json!({"b": publish(&core, &h2, &blobs)})));
    core.changed(&cfg);
    wait_live(&r, &cfg).await;
    assert!(blocked(&r, "two.example").await);
    let copy = d.data.join("bundles/b/blobs").join(delta);
    assert!(wait_until(T, || copy.is_file()).await);
    assert_eq!(gets(&core, delta), 0, "from the drive");
    r.shutdown().await;
}

/// `check`, taking a moment, as on a real drive. The edge runs it on a blocking thread.
fn slow_check(check: picket_edge::storage::SsdCheckFn) -> picket_edge::storage::SsdCheckFn {
    Arc::new(move || {
        std::thread::sleep(Duration::from_millis(300));
        check()
    })
}

/// #525: a start from disk waits for the SSD's first check, so the first activation has the cold
/// parts and verdict sets and no `cold_unchecked` comes and goes. A check that hangs holds the
/// start up only so long: it runs core's config without them, says so, and loads them once the SSD
/// passes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_from_disk_waits_a_bounded_time_for_the_first_ssd_check() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let s = ssd(&d);
    write_edge_json(&d.config, Some(&core), json!({"ssd_dir": s.root}));
    let b1 = build_bundle(
        "b",
        &["||hot.example^", "||cold.example^"],
        Some(&cold_if(&["cold"])),
    );
    let id1 = publish(&core, &b1.head, &b1.blobs);
    let (vh, vs) = verdict_set(
        "vp",
        "0123456789abcdef",
        &[("listed.example", VerdictKind::Block)],
    );
    let vid = publish_set(&core, &vh, &vs);
    let mut cfg = lookup_config(&up, json!({"vp": vid}));
    let with_b = config(&up, json!({"b": id1}));
    cfg["bundles"] = with_b["bundles"].clone();
    cfg["profiles"]["default"]["block"] = with_b["profiles"]["default"]["block"].clone();
    let cfg1 = core.set_config(&cfg);
    let tuned = || {
        let mut t = tuning(&d, true);
        t.lookup_registry = Some(scripted().1);
        // The follower starts from disk too, before startup does or with it.
        t.bundles.start_retry = Duration::from_millis(1);
        s.tune(&mut t);
        t
    };
    let all_loaded = |r: &Running| {
        let active = r.edge.active();
        active.versions.as_ref().is_some_and(|v| v.not_loaded.is_empty())
    };
    let r = start(&d, tuned()).await;
    wait_live(&r, &cfg1).await;
    assert!(
        wait_until(T, || r
            .edge
            .state
            .get()
            .configs
            .first()
            .is_some_and(|c| c.hash == core.config_id()))
        .await,
        "the config is stored"
    );
    r.shutdown().await;

    // A check that takes a moment.
    let mut t = tuned();
    t.storage.ssd_check = t.storage.ssd_check.map(slow_check);
    let r = start(&d, t).await;
    assert!(r.edge.active().config.is_some(), "runs once started");
    assert_eq!(cold_reason(&r, "b"), None);
    assert!(all_loaded(&r), "{:?}", r.edge.active().versions);
    r.shutdown().await;

    // One that hangs until the test lets it go. The hot files come from core meanwhile.
    let (release, hung) = std::sync::mpsc::channel::<()>();
    let hung = std::sync::Mutex::new(hung);
    let mut t = tuned();
    t.storage.ssd_check = Some(Arc::new(move || {
        // The sender is never used, only dropped: from then on checks pass at once.
        assert!(hung.lock().unwrap().recv().is_err());
        Ok(())
    }));
    let r = tokio::time::timeout(T, start(&d, t))
        .await
        .expect("the wait is bounded");
    // Which files it needs is only on the SSD too, so its config comes from core.
    wait_live(&r, &cfg1).await;
    assert_eq!(cold_reason(&r, "b").as_deref(), Some("storage_unavailable"));
    assert!(!all_loaded(&r));
    drop(release);
    assert!(wait_until(T, || all_loaded(&r) && cold_reason(&r, "b").is_none()).await);
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_emmc_copy_is_kept_until_the_ssd_holds_everything_and_a_failed_move_is_retried() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let s = ssd(&d);
    write_edge_json(&d.config, Some(&core), json!({"ssd_dir": s.root}));
    let b1 = build_bundle("b", &["||one.example^"], None);
    let id1 = publish(&core, &b1.head, &b1.blobs);
    let cfg1 = core.set_config(&config(&up, json!({"b": id1})));
    // The SSD fails from the start, and counts as down at once: the hot files go to an eMMC copy.
    s.set(false);
    let mut t = tuning(&d, true);
    s.tune(&mut t);
    t.storage.place.down_after = Duration::ZERO;
    let r = start(&d, t).await;
    wait_live(&r, &cfg1).await;
    wait_head(&r, "b", &id1).await;
    let emmc = d.data.join("bundles");
    assert!(
        wait_until(T, || emmc.join("active.json").exists()).await,
        "the eMMC copy"
    );
    // The drive returns, but writes there fail between checks (UniFi pulling it, say).
    std::fs::write(s.root.join("bundles/b"), "in the way").unwrap();
    s.set(true);
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert!(
        emmc.join("active.json").exists() && emmc.join(format!("b/heads/{id1}.json")).exists(),
        "the eMMC copy stays while the SSD lacks its files"
    );
    assert!(blocked(&r, "one.example").await);
    // Once writes work again, the move is retried without another state change.
    std::fs::remove_file(s.root.join("bundles/b")).unwrap();
    assert!(
        wait_until(T, || !emmc.join("active.json").exists()
            && s.root.join("bundles/active.json").exists()
            && s.root.join(format!("bundles/b/heads/{id1}.json")).exists())
        .await,
        "moved to the SSD"
    );
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_emmc_cleanup_retries_after_active_json_is_removed() {
    use std::os::unix::fs::PermissionsExt;

    struct RestorePerms {
        path: PathBuf,
        perms: std::fs::Permissions,
    }
    impl Drop for RestorePerms {
        fn drop(&mut self) {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort permission restoration during test Drop cleanup"
            )]
            let _ = std::fs::set_permissions(&self.path, self.perms.clone());
        }
    }

    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let s = ssd(&d);
    write_edge_json(&d.config, Some(&core), json!({"ssd_dir": s.root}));
    let b1 = build_bundle("b", &["||one.example^"], None);
    let id1 = publish(&core, &b1.head, &b1.blobs);
    let cfg1 = core.set_config(&config(&up, json!({"b": id1})));

    // Start with SSD failing so hot files are persisted to the eMMC copy.
    s.set(false);
    let mut t = tuning(&d, true);
    s.tune(&mut t);
    t.storage.place.down_after = Duration::ZERO;
    let r = start(&d, t).await;
    wait_live(&r, &cfg1).await;
    wait_head(&r, "b", &id1).await;

    let emmc = d.data.join("bundles");
    let emmc_record = emmc.join("active.json");
    let emmc_heads = emmc.join("b/heads");
    assert!(
        wait_until(T, || emmc_record.exists()
            && emmc_heads.join(format!("{id1}.json")).exists())
        .await,
        "the eMMC copy is written first"
    );

    // Prevent unlinking inside emmc/b/heads while keeping it readable so SSD placement succeeds
    // and recursive removal of the eMMC directory fails.
    let probe = emmc_heads.join("probe-ro");
    std::fs::write(&probe, b"probe").unwrap();
    let orig_perms = std::fs::metadata(&emmc_heads).unwrap().permissions();
    let restore = RestorePerms {
        path: emmc_heads.clone(),
        perms: orig_perms,
    };
    std::fs::set_permissions(&emmc_heads, std::fs::Permissions::from_mode(0o555)).unwrap();
    if std::fs::remove_file(&probe).is_ok() {
        // Root bypasses directory mode bits; skip mode-based cleanup failure injection.
        drop(restore);
        r.shutdown().await;
        return;
    }

    s.set(true);
    assert!(
        wait_until(T, || !emmc_record.exists()
            && r.edge.storage.bundles_root() == Some(s.root.join("bundles")))
        .await,
        "the SSD is the place though the copy can't be removed"
    );

    assert!(emmc_heads.exists());
    // Restore write permission and confirm a subsequent round retries and removes the leftover copy.
    drop(restore);
    assert!(
        wait_until(T, || !emmc.exists()).await,
        "pending eMMC cleanup must retry and delete leftover files once writable again"
    );
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replacement_that_fits_only_alone_waits_for_a_budget_that_fits_both() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    // Names that don't share structure, so the table of names can't fold them away.
    let lines = |p: &str| {
        let mut x: u64 = if p == "x" { 7 } else { 11 };
        (0..45_000)
            .map(|i| {
                x = x
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                block_rule(x, &format!("{p}{i}"))
            })
            .collect::<Vec<_>>()
    };
    let (lx, ly) = (lines("x"), lines("y"));
    let bx = build_bundle("x", &lx.iter().map(String::as_str).collect::<Vec<_>>(), None);
    let by = build_bundle("y", &ly.iter().map(String::as_str).collect::<Vec<_>>(), None);
    let idx = publish(&core, &bx.head, &bx.blobs);
    let idy = publish(&core, &by.head, &by.blobs);
    let mem = json!({"bundle_budget_mib": 1, "overlay_budget_mib": 4});
    let mut c1 = config(&up, json!({"x": idx}));
    c1["profiles"]["default"]["block"] = json!(["x"]);
    c1["memory"] = mem.clone();
    let cfg1 = core.set_config(&c1);
    let r = start(&d, tuning(&d, true)).await;
    wait_live(&r, &cfg1).await;
    let mx = r.edge.active().bundles.get("x").unwrap().memory_usage();
    assert!(
        mx <= 1 << 20 && 2 * mx > 1 << 20,
        "x takes {mx} bytes: each bundle fits 1 MiB alone, both don't"
    );
    // Replace x with y: y alone fits, but the running config keeps using x until the new one is
    // live (#70), so the activation is refused with a budget reason and x stays.
    let mut c2 = config(&up, json!({"y": idy}));
    c2["profiles"]["default"]["block"] = json!(["y"]);
    c2["memory"] = mem;
    let cfg2 = core.set_config(&c2);
    core.changed(&cfg2);
    assert!(
        wait_until(T, || events(&core, "activation_failed")
            .iter()
            .any(|e| e["bundle"] == "y" && e["stage"] == "budget"))
        .await,
        "refused at stage budget; convergence {:?}",
        r.edge.convergence.load()
    );
    let reason = events(&core, "activation_failed")
        .into_iter()
        .find(|e| e["bundle"] == "y" && e["stage"] == "budget")
        .map(|e| e["reason"].as_str().unwrap_or_default().to_owned())
        .unwrap_or_default();
    assert!(
        reason.contains("keeps using x (") && reason.contains("bundle_budget_mib"),
        "an actionable reason: {reason}"
    );
    let sent = core.with(|s| {
        let mut events = s.logs.iter().filter(|l| l["kind"] == "activation_failed");
        events.find(|e| e["bundle"] == "y").unwrap()["reason"].clone()
    });
    let x = json!({"kind": "bundle", "id": "x"});
    assert!(
        sent.as_array().unwrap().contains(&x),
        "core can write its name: {sent}"
    );
    let name = |l: &str| l.trim_start_matches("||").trim_end_matches('^').to_owned();
    assert_eq!(r.edge.active().object_id.as_deref(), Some(cfg1.as_str()));
    assert!(blocked(&r, &name(&lx[7])).await, "x still blocks");
    // A budget that fits both: the swap goes through and x is unloaded.
    let mut c3 = c2.clone();
    c3["memory"]["bundle_budget_mib"] = json!(4);
    let cfg3 = core.set_config(&c3);
    core.changed(&cfg3);
    wait_live(&r, &cfg3).await;
    assert!(blocked(&r, &name(&ly[7])).await);
    assert!(!blocked(&r, &name(&lx[7])).await);
    assert!(
        r.edge.active().bundles.get("x").is_none(),
        "x unloaded after the swap"
    );
    r.shutdown().await;
}

/// x runs; the next config names y1 (small) and y2 (as large as x) instead, with x kept for
/// the running config until it is live (#70).
struct Refusal {
    up: FakeUpstream,
    core: MockCore,
    d: Dirs,
    cfg1: String,
    idy1: String,
    idy2: String,
    by1: picket_bundle::compile::BuiltBundle,
    by2: picket_bundle::compile::BuiltBundle,
}

impl Refusal {
    async fn start(budget_mib: u32) -> (Self, Running) {
        let up = FakeUpstream::plain(ok_upstream()).await;
        let core = MockCore::start().await;
        let d = dirs();
        write_edge_json(&d.config, Some(&core), json!({}));
        let lines = |p: &str, n: usize| {
            let mut x: u64 = if p == "x" { 7 } else { 13 };
            (0..n)
                .map(|i| {
                    x = x
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    block_rule(x, &format!("{p}{i}"))
                })
                .collect::<Vec<_>>()
        };
        fn refs(l: &[String]) -> Vec<&str> {
            l.iter().map(String::as_str).collect()
        }
        let (lx, ly1, ly2) = (lines("x", 45_000), lines("y1", 20), lines("y2", 45_000));
        let bx = build_bundle("x", &refs(&lx), None);
        let by1 = build_bundle("y1", &refs(&ly1), None);
        let by2 = build_bundle("y2", &refs(&ly2), None);
        let idx = publish(&core, &bx.head, &bx.blobs);
        let idy1 = publish(&core, &by1.head, &by1.blobs);
        let idy2 = publish(&core, &by2.head, &by2.blobs);
        let mut c1 = config(&up, json!({"x": idx}));
        c1["profiles"]["default"]["block"] = json!(["x"]);
        c1["memory"] = json!({"bundle_budget_mib": budget_mib, "overlay_budget_mib": 4});
        let cfg1 = core.set_config(&c1);
        let r = start(&d, tuning(&d, true)).await;
        wait_live(&r, &cfg1).await;
        (
            Self {
                up,
                core,
                d,
                cfg1,
                idy1,
                idy2,
                by1,
                by2,
            },
            r,
        )
    }

    fn offer(&self, budget_mib: u32) -> String {
        let mut c2 = config(&self.up, json!({"y1": self.idy1, "y2": self.idy2}));
        c2["profiles"]["default"]["block"] = json!(["y1", "y2"]);
        c2["memory"] = json!({"bundle_budget_mib": budget_mib, "overlay_budget_mib": 4});
        let cfg2 = self.core.set_config(&c2);
        self.core.changed(&cfg2);
        cfg2
    }

    /// Payload fetches (blobs, not heads) of y1 and y2.
    fn payload_gets(&self) -> u32 {
        self.core.with(|s| {
            self.by1
                .blobs
                .keys()
                .chain(self.by2.blobs.keys())
                .map(|k| s.object_gets.get(&format!("blobs/{k}")).copied().unwrap_or(0))
                .sum()
        })
    }

    async fn after_refusal(&self, r: &Running) {
        let edge = Arc::clone(&r.edge);
        assert!(
            wait_until(T, || edge.active().bundles.get("y1").is_none()).await,
            "y1, loaded only for the refused config, is unloaded"
        );
        assert_eq!(edge.active().object_id.as_deref(), Some(self.cfg1.as_str()));
        assert!(edge.active().bundles.get("x").is_some());
        let n = self.core.with(|s| s.heartbeats.len());
        assert!(
            wait_until(T, || self.core.with(|s| s.heartbeats.len() > n + 1)).await,
            "heartbeats go on"
        );
        let hb = self.core.with(|s| s.heartbeats.last().cloned().unwrap());
        assert!(
            hb.have.in_progress.bundles.is_empty(),
            "nothing reported in progress after the refusal: {:?}",
            hb.have.in_progress
        );
        let _ = &self.d;
    }
}

/// #153 §5.3, §5.5: a config whose heads show it can't fit is refused at stage `budget` before
/// any payload is fetched (the preflight plans every bundle from its hints), naming the bundle
/// and step that would pass the budget; nothing loads, and the running config stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_config_its_heads_show_cant_fit_is_refused_with_nothing_fetched() {
    let (t, r) = Refusal::start(1).await;
    // Empty segments are the same blobs in every bundle: x fetched those.
    let before = t.payload_gets();
    t.offer(1);
    let refused = || {
        events(&t.core, "activation_failed")
            .iter()
            .any(|e| e["bundle"] == "y2" && e["stage"] == "budget")
    };
    assert!(
        wait_until(T, refused).await,
        "y2 refused at stage budget; {:#?}",
        events(&t.core, "activation_failed")
    );
    let f = events(&t.core, "activation_failed");
    let reason = f.iter().find(|e| e["bundle"] == "y2").unwrap()["reason"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(
        reason.contains("bundle y2") && reason.contains("would peak at") && reason.contains("x"),
        "names the step, the peak and what the running config keeps: {reason}"
    );
    // The object's plan refused it (#153 §5.3): nothing approved, nothing ran.
    let x = r.edge.bundles.executed();
    assert!(x.outcome.starts_with("refused: "), "{x:#?}");
    assert!(x.approved.is_empty() && x.ran.is_empty(), "{x:#?}");
    assert_eq!(
        t.payload_gets(),
        before,
        "no payload fetched for a refused config"
    );
    assert!(
        !events(&t.core, "activated").iter().any(|e| e["bundle"] == "y1"),
        "y1 never loaded"
    );
    t.after_refusal(&r).await;
    r.shutdown().await;
}

/// #153 §5.3, §5.5: a head whose `ram` hints understate its parts. Under an ample budget the
/// built part is refused at stage `verify` (over its hint past the tolerance); under a tight one
/// the build stops within its allowance, at stage `verify` too, before the budget is passed. The
/// running config stays either way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn understated_ram_hints_fail_verify_within_the_budget() {
    let (t, r) = Refusal::start(64).await;
    let offer = |b: &picket_bundle::compile::BuiltBundle, budget_mib: u32, f: &dyn Fn(u64) -> u64| {
        let mut head = b.head.clone();
        for s in &mut head.shards {
            s.ram = f(s.ram);
        }
        let id = publish(&t.core, &head, &b.blobs);
        let mut c = config(&t.up, json!({"y2": id}));
        c["profiles"]["default"]["block"] = json!(["y2"]);
        c["memory"] = json!({"bundle_budget_mib": budget_mib, "overlay_budget_mib": 64});
        let cfg = t.core.set_config(&c);
        t.core.changed(&cfg);
        id
    };
    let failed = |id: &str| {
        let short = picket_api::ids::short_id(id).to_owned();
        events(&t.core, "activation_failed")
            .into_iter()
            .filter(|e| e["bundle"] == "y2" && e["head"] == short.as_str())
            .collect::<Vec<_>>()
    };
    // Ample budget: the part builds, then fails its hint.
    let half = offer(&t.by2, 64, &|ram| ram / 2);
    assert!(wait_until(T, || !failed(&half).is_empty()).await, "refused");
    let f = failed(&half);
    assert_eq!(f[0]["stage"], "verify", "{f:#?}");
    assert!(
        f[0]["reason"].as_str().unwrap().contains("its head claims"),
        "{f:#?}"
    );
    // A tight budget: the head claims almost nothing, so the plan admits it; the build stops at
    // the allowance (the budget less what is resident) instead of passing the budget.
    let tiny = offer(&t.by2, 1, &|_| 1);
    assert!(wait_until(T, || !failed(&tiny).is_empty()).await, "refused");
    let f = failed(&tiny);
    assert_eq!(f[0]["stage"], "verify", "{f:#?}");
    assert!(f[0]["reason"].as_str().unwrap().contains("allowance"), "{f:#?}");
    assert_eq!(r.edge.active().object_id.as_deref(), Some(t.cfg1.as_str()));
    assert!(r.edge.active().bundles.get("y2").is_none());
    r.shutdown().await;
}

/// A config refused for good after a bundle it added loaded (a blob core doesn't have: 404 is
/// a lost blob, not a fault to retry, #153 §5.3) gives back what it loaded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_activation_gives_back_the_bundles_it_loaded() {
    let (t, r) = Refusal::start(64).await;
    let lost = t.by2.head.shards[0].base.clone();
    t.core.with(|s| s.objects.remove(&format!("blobs/{lost}")));
    t.offer(64);
    let refused = || {
        events(&t.core, "activation_failed")
            .iter()
            .any(|e| e["bundle"] == "y2" && e["stage"] == "fetch")
    };
    assert!(
        wait_until(T, refused).await,
        "y2 refused at stage fetch; convergence {:?}",
        r.edge.convergence.load()
    );
    assert!(
        events(&t.core, "activated").iter().any(|e| e["bundle"] == "y1"),
        "y1 loaded first"
    );
    // The activator's event goes out before the loop takes its outcome: the status follows.
    let edge = Arc::clone(&r.edge);
    assert!(
        wait_until(T, || edge
            .convergence
            .load()
            .activation
            .as_ref()
            .is_some_and(|a| a.state == ActivationState::Blocked))
        .await,
        "{:?}",
        edge.convergence.load()
    );
    t.after_refusal(&r).await;
    r.shutdown().await;
}

/// A bundle file core lost blocks the version that needs it, and the edge goes on asking core for
/// that file alone: nothing else is fetched, loaded or published again while it is missing. Once it
/// is back the edge takes the version by itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_edge_takes_a_version_by_itself_once_the_file_core_lost_is_back() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let v1: Vec<String> = (0..32).map(|i| format!("||o{i}.demo^")).collect();
    let v2: Vec<String> = (0..32).map(|i| format!("||n{i}.demo^")).collect();
    let b1 = build_sharded("b", &str_refs(&v1), None, 8);
    let b2 = build_sharded("b", &str_refs(&v2), None, 8);
    let id1 = publish(&core, &b1.head, &b1.blobs);
    let cfg1 = core.set_config(&config(&up, json!({"b": id1})));
    let mut t = tuning(&d, true);
    t.convergence.retry_min = Duration::from_millis(1);
    t.convergence.retry_max = Duration::from_millis(100);
    let r = start(&d, t).await;
    wait_live(&r, &cfg1).await;
    wait_head(&r, "b", &id1).await;

    let id2 = publish(&core, &b2.head, &b2.blobs);
    let last = &b2.head.shards.last().unwrap().base;
    let m = picket_bundle::head::Manifest::from_bytes(&b2.blobs[last]).unwrap();
    let lost = format!("blobs/{}", m.files[picket_bundle::head::DOMAINS_NAMES].blake3);
    let bytes = core
        .with(|s| s.objects.remove(&lost))
        .expect("only the new head's");
    let cfg2 = core.set_config(&config(&up, json!({"b": id2})));
    core.changed(&cfg2);
    let status = || r.edge.convergence.load().activation.clone().unwrap();
    let blocked_on = |s: &picket_api::session::ActivationStatus| {
        s.state == ActivationState::Blocked && s.target.as_deref() == Some(cfg2.as_str())
    };
    let announced = |s: &picket_api::session::ActivationStatus| {
        blocked_on(s) && s.failure.as_ref().is_some_and(|f| f.retry_at.is_some())
    };
    assert!(
        wait_until(T, || announced(&status())).await,
        "blocked, with the next check announced: {:?}",
        status()
    );
    let failure = status().failure.unwrap();
    assert_eq!(failure.stage, "fetch");
    assert!(failure.reason.contains("404"), "{failure:?}");
    let wait = failure.retry_at.unwrap().duration_since(failure.at);
    assert!(
        wait >= jiff::SignedDuration::from_millis(100),
        "the longest wait from the first check on: {wait:?}"
    );
    assert_eq!(events_soon(&core, "activation_failed").await.len(), 1);

    // Several checks later: only the lost file was asked for, and no attempt was made.
    let gets = || core.with(|s| s.object_gets.clone());
    let checks = || core.with(|s| s.object_heads.get(&lost).copied().unwrap_or(0));
    let before = gets();
    let first = checks();
    assert!(
        wait_until(T, || checks() >= first + 3).await,
        "asked for again: {:?}",
        status()
    );
    // The first request was the attempt's download; every later one only asks.
    assert!(gets()[&lost] <= checks() + 1, "never downloaded again");
    let blobs = |g: &std::collections::HashMap<String, u32>| -> std::collections::BTreeMap<String, u32> {
        g.iter()
            .filter(|(k, _)| **k != lost && (k.starts_with("blobs/") || k.starts_with("bundles/")))
            .map(|(k, n)| (k.clone(), *n))
            .collect()
    };
    assert_eq!(blobs(&gets()), blobs(&before), "nothing else is fetched again");
    let now = status();
    assert!(blocked_on(&now), "{now:?}");
    assert_eq!(now.failure.unwrap().attempts, 1);
    assert_eq!(events(&core, "activation_failed").len(), 1);
    assert_eq!(r.edge.active().object_id.as_deref(), Some(cfg1.as_str()));
    assert!(blocked(&r, "o3.demo").await && !blocked(&r, "n3.demo").await);

    core.with(|s| s.objects.insert(lost, bytes));
    wait_live(&r, &cfg2).await;
    wait_head(&r, "b", &id2).await;
    assert!(
        wait_until(T, || status().state == ActivationState::Applied).await,
        "{:?}",
        status()
    );
    assert!(blocked(&r, "n3.demo").await && !blocked(&r, "o3.demo").await);
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_firewall_changes_only_when_the_config_goes_live() {
    let h = helperkit::start();
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let b1 = build_bundle("b", &["||one.example^"], None);
    let id1 = publish(&core, &b1.head, &b1.blobs);
    let mut c1 = config(&up, json!({"b": id1}));
    c1["unifi"] = json!({"networks": [{"network": picket_edge::testkit::NETWORK, "destination": "enforce"}]});
    c1["firewall"] = json!({"ack_wait_ms": 1000});
    let cfg1 = core.set_config(&c1);
    let mut t = tuning(&d, true);
    // Name the simulated LAN link `br0`, which the helper's UniFi filter fixture routes into
    // `UBIOS_LAN_WAN_USER`.
    t.interfaces = Some(picket_edge::dns::interfaces::Interfaces::simulated(
        picket_edge::testkit::link_table("br0"),
    ));
    t.firewall.socket = h.path.clone();
    t.firewall.seed_wait = Duration::from_millis(500);
    let r = start(&d, t).await;
    wait_live(&r, &cfg1).await;
    let edge = Arc::clone(&r.edge);
    let jumped = || {
        h.rules("UBIOS_LAN_WAN_USER")
            .iter()
            .any(|x| x.contains("PICKET-FWD"))
    };
    assert!(wait_until(T, jumped).await, "the jump is in");
    // A config without the helper whose bundle can't be fetched: it never goes live.
    let b2 = build_bundle("b2", &["||two.example^"], None);
    let id2 = publish(&core, &b2.head, &b2.blobs);
    core.with(|s| {
        let k = b2.blobs.keys().next().unwrap();
        s.objects.remove(&format!("blobs/{k}"));
    });
    let mut c2 = config(&up, json!({"b2": id2}));
    c2["profiles"]["default"]["block"] = json!(["b2"]);
    let cfg2 = core.set_config(&c2);
    core.changed(&cfg2);
    assert!(
        wait_until(T, || events(&core, "activation_failed")
            .iter()
            .any(|e| e["bundle"] == "b2"))
        .await
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(edge.active().object_id.as_deref(), Some(cfg1.as_str()));
    assert!(edge.fw.needed(), "the running config still uses the helper");
    assert!(
        jumped(),
        "its jump is still in: {:?}",
        h.rules("UBIOS_LAN_WAN_USER")
    );
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_manifest_for_another_shard_is_refused() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let lines: Vec<String> = (0..40).map(|i| format!("||n{i}.example^")).collect();
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    let c = compile(&refs);
    let mut o = picket_bundle::compile::BuildOptions::new("b", picket_rules::matcher::BundlePurpose::Block);
    o.max_shard_keys = 16;
    let b1 = picket_bundle::compile::build(&c, &o).unwrap();
    assert!(b1.head.shards.len() >= 2, "{} shards", b1.head.shards.len());
    let id1 = publish(&core, &b1.head, &b1.blobs);
    let cfg1 = core.set_config(&config(&up, json!({"b": id1})));
    let r = start(&d, tuning(&d, true)).await;
    wait_live(&r, &cfg1).await;
    wait_head(&r, "b", &id1).await;
    // The next head names shard 1's base for shard 0 (with its seq and checksum).
    let mut h2 = b1.head.clone();
    let s1 = h2.shards[1].clone();
    h2.shards[0].base = s1.base.clone();
    h2.shards[0].base_seq = s1.base_seq;
    h2.shards[0].seq = s1.seq;
    h2.shards[0].checksum = s1.checksum;
    h2.shards[0].deltas = s1.deltas.clone();
    h2.issued_at = "2026-11-21T02:00:00Z".into();
    let id2 = publish(&core, &h2, &b1.blobs);
    let cfg2 = core.set_config(&config(&up, json!({"b": id2})));
    core.changed(&cfg2);
    assert!(
        wait_until(T, || events(&core, "activation_failed")
            .iter()
            .any(|e| e["bundle"] == "b" && e["stage"] == "verify"))
        .await,
        "{:#?}",
        events(&core, "activation_failed")
    );
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delta_bigger_than_the_budget_is_refused_before_it_is_fetched() {
    // The head says the delta is 100 MiB: more than this edge's overlays could ever hold.
    delta_refused_before_fetch(|d| d.size = 100 << 20).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delta_that_decompresses_past_the_budget_is_refused_before_it_is_fetched() {
    // Small on the wire, but its head lists 60 MiB decompressed (within the reader's 64 MiB):
    // past what 4 MiB of overlays could take.
    delta_refused_before_fetch(|d| d.raw = 60 << 20).await;
}

/// A head whose first delta `edit` makes too large for the edge's budgets fails `verify`
/// without fetching it.
async fn delta_refused_before_fetch(edit: fn(&mut picket_bundle::head::DeltaRef)) {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let lines1 = ["||one.example^"];
    let b1 = build_bundle("b", &lines1, None);
    let id1 = publish(&core, &b1.head, &b1.blobs);
    let cfg1 = core.set_config(&config(&up, json!({"b": id1})));
    let r = start(&d, tuning(&d, true)).await;
    wait_live(&r, &cfg1).await;
    wait_head(&r, "b", &id1).await;
    let (mut h2, s2, _, _) = incremental(
        &b1.head,
        &b1.blobs,
        &b1.hot_keys,
        &b1.cold_keys,
        &["||one.example^", "||two.example^"],
        None,
        1,
    );
    let dk = h2.shards[0].deltas[0].blake3.clone();
    edit(&mut h2.shards[0].deltas[0]);
    let id2 = publish(&core, &h2, &s2);
    let mut c2 = config(&up, json!({"b": id2}));
    c2["memory"] = json!({"bundle_budget_mib": 64, "overlay_budget_mib": 4});
    let cfg2 = core.set_config(&c2);
    core.changed(&cfg2);
    assert!(
        wait_until(T, || events(&core, "activation_failed")
            .iter()
            .any(|e| e["bundle"] == "b" && e["stage"] == "verify"))
        .await,
        "{:#?}",
        events(&core, "activation_failed")
    );
    assert_eq!(
        core.with(|s| s.object_gets.get(&format!("blobs/{dk}")).copied().unwrap_or(0)),
        0,
        "never fetched"
    );
    r.shutdown().await;
}

/// A part whose changes don't give the checksum its head names isn't used, whichever part it is: the one
/// that runs stays, and the new config doesn't go live.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn changes_that_miss_the_heads_checksum_leave_the_running_part() {
    let cold = cold_if(&["cold"]);
    let v1 = build_bundle(
        "b",
        &["||one.example^", "||cold1.example^", "||192.0.2.1^"],
        Some(&cold),
    );
    let next = [
        "||one.example^",
        "||two.example^",
        "||cold1.example^",
        "||cold2.example^",
        "||192.0.2.1^",
    ];
    for (part, blocks) in [
        ("shards/0", "one.example"),
        ("cold_shards/0", "cold1.example"),
        ("ip_shards/v4/192", "192-0-2-1.example"),
    ] {
        // `192-0-2-1.example` has the address 192.0.2.1, and other names one that no rule holds.
        let up = FakeUpstream::plain(|m: &Msg, _q: &[u8]| {
            let ip = m.qname.trim_end_matches(".example").replace('-', ".");
            let ip = if ip.starts_with("192.") {
                &ip
            } else {
                "198.51.100.1"
            };
            Act::Answer(Ans::records(vec![a(&m.qname, ip, 300)]))
        })
        .await;
        let core = MockCore::start().await;
        let d = dirs();
        write_edge_json(&d.config, Some(&core), json!({}));
        let id1 = publish(&core, &v1.head, &v1.blobs);
        let cfg1 = core.set_config(&config(&up, json!({"b": id1})));
        let r = start(&d, tuning(&d, true)).await;
        wait_live(&r, &cfg1).await;
        wait_head(&r, "b", &id1).await;
        let (h2, blobs) = if part.starts_with("ip") {
            let v2 = build_bundle(
                "b",
                &["||one.example^", "||cold1.example^", "||192.0.2.2^"],
                Some(&cold),
            );
            let (mut h, blobs) = with_ip_deltas(&v1, &v2, 1);
            assert_eq!(h.ip_shards[0].deltas.len(), 1);
            h.ip_shards[0].checksum.0 ^= 1;
            (h, blobs)
        } else {
            let (mut h, blobs, _, _) = incremental(
                &v1.head,
                &v1.blobs,
                &v1.hot_keys,
                &v1.cold_keys,
                &next,
                Some(&cold),
                1,
            );
            let shards = if part.starts_with("shards") {
                &mut h.shards
            } else {
                &mut h.cold_shards
            };
            assert_eq!(shards[0].deltas.len(), 1, "{part}");
            shards[0].checksum.0 ^= 1;
            (h, blobs)
        };
        let id2 = publish(&core, &h2, &blobs);
        core.changed(&core.set_config(&config(&up, json!({"b": id2}))));
        assert!(
            wait_until(T, || events(&core, "activation_failed").iter().any(|e| e["part"]
                == part
                && e["reason"]
                    .as_str()
                    .is_some_and(|r| r.contains("checksum after the chain"))))
            .await,
            "{part}: {:?}",
            events(&core, "activation_failed")
        );
        assert_eq!(
            r.edge.active().object_id.as_deref(),
            Some(cfg1.as_str()),
            "{part}"
        );
        // Its other parts may be live for a moment, until the attempt is withdrawn.
        assert!(
            !events(&core, "activated")
                .iter()
                .any(|e| e["part"] == part && e["head"].as_str().is_some_and(|h| id2.starts_with(h))),
            "{part}"
        );
        assert!(blocked(&r, blocks).await, "{part}");
        r.shutdown().await;
    }
}

/// 96 names in at least five hot shards.
fn many_shards() -> picket_bundle::compile::BuiltBundle {
    let names: Vec<String> = (0..96).map(|i| format!("||k{i}.demo^")).collect();
    let b = build_sharded("b", &str_refs(&names), None, 16);
    assert!(b.head.shards.len() >= 5, "{} hot shards", b.head.shards.len());
    b
}

/// A start loads several shards at once where it has the cores (one stays free), and still ends
/// as if it had loaded them one by one: of two damaged shards the first is named, although the
/// other one doesn't wait for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_loads_shards_at_once_and_names_the_first_that_fails() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let b = many_shards();
    let id = publish(&core, &b.head, &b.blobs);
    let key = |i: usize| format!("blobs/{}", b.head.shards[i].base);
    let good = core.with(|s| s.objects[&key(0)].clone());
    let gate = Arc::new(tokio::sync::Notify::new());
    core.with(|s| {
        for i in [0, 1] {
            s.objects.insert(key(i), b"damaged".to_vec());
        }
        s.object_gates.insert(key(0), Arc::clone(&gate));
    });
    let cfg = core.set_config(&config(&up, json!({"b": id})));
    let r = start(&d, tuning(&d, true)).await;
    let asked = |i: usize| core.with(|s| s.object_gets.get(&key(i)).copied().unwrap_or(0));
    assert!(wait_until(T, || asked(0) > 0).await);
    let cores = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    if cores > 2 {
        assert!(
            wait_until(T, || asked(1) > 0).await,
            "the second shard doesn't wait for the first"
        );
    }
    assert_eq!(asked(3), 0, "at most three at a time");
    core.with(|s| s.object_gates.remove(&key(0)));
    // One request waits; its permit is kept should it not have got there yet.
    gate.notify_one();
    let failed = events_soon(&core, "activation_failed").await;
    assert_eq!(failed[0]["stage"], "verify", "{failed:#?}");
    let reason = failed[0]["reason"].as_str().unwrap();
    assert!(reason.contains(&file_of(&key(0))), "{failed:#?}");
    // Both files whole again: a retry loads everything.
    core.with(|s| {
        s.objects.insert(key(0), good);
        s.objects.insert(key(1), b.blobs[&b.head.shards[1].base].clone());
    });
    wait_live(&r, &cfg).await;
    for i in [0, 40, 95] {
        assert!(blocked(&r, &format!("k{i}.demo")).await);
    }
    r.shutdown().await;
}

/// A shard that needs more scratch space than its head says loads within a start all the same
/// when the budget has the room, as it does alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_loads_a_shard_whose_scratch_hint_is_too_low() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    // Filters of more than the 4 KiB tolerance.
    let names: Vec<String> = (0..60_000).map(|i| format!("||k{i}.demo^")).collect();
    let mut b = build_sharded("b", &str_refs(&names), None, 10_000);
    assert!(b.head.shards.len() >= 5, "{} hot shards", b.head.shards.len());
    b.head.shards[1].scratch = 0;
    let id = publish(&core, &b.head, &b.blobs);
    let cfg = core.set_config(&config(&up, json!({"b": id})));
    let r = start(&d, tuning(&d, true)).await;
    wait_live(&r, &cfg).await;
    assert!(
        events(&core, "activation_failed").is_empty(),
        "{:#?}",
        events(&core, "activation_failed")
    );
    let loaded = r.edge.active().bundles.get("b").unwrap().memory_usage();
    let want: u64 = b.head.shards.iter().map(|s| s.ram).sum();
    assert!(loaded as u64 >= want, "{loaded} of {want} bytes");
    r.shutdown().await;
}

/// A whole head is checked against the overlay budget as each part is built: the hints don't
/// split a part's `ram` into base and overlay, so admission can't, but a head whose overlays pass
/// the budget stops at the part that passes it, before the parts after it are fetched.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_whole_head_past_the_overlay_budget_stops_at_the_part_that_passes_it() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let v1: Vec<String> = (0..64).map(|i| format!("||k{i}.demo^")).collect();
    let b1 = build_sharded("b", &str_refs(&v1), None, 16);
    assert!(b1.head.shards.len() >= 2, "several hot shards");
    let v2: Vec<String> = (0..256).map(|i| format!("||k{i}.demo^")).collect();
    let (h2, s2, _, _) = incremental(
        &b1.head,
        &b1.blobs,
        &b1.hot_keys,
        &b1.cold_keys,
        &str_refs(&v2),
        None,
        1,
    );
    assert!(
        h2.shards.iter().all(|s| !s.deltas.is_empty()),
        "every shard has a delta"
    );
    let last = h2.shards.last().unwrap().base.clone();
    let id2 = publish(&core, &h2, &s2);
    let mut c = config(&up, json!({"b": id2}));
    c["memory"] = json!({"bundle_budget_mib": 64, "overlay_budget_mib": 0});
    let cfg = core.set_config(&c);
    let r = start(&d, tuning(&d, true)).await;
    assert!(
        wait_until(T, || events(&core, "activation_failed").iter().any(|e| {
            e["bundle"] == "b"
                && e["stage"] == "budget"
                && e["reason"].as_str().is_some_and(|r| r.contains("overlays take"))
        }))
        .await,
        "{:#?}",
        events(&core, "activation_failed")
    );
    assert_eq!(
        core.with(|s| s.object_gets.get(&format!("blobs/{last}")).copied().unwrap_or(0)),
        0,
        "the last shard was never fetched"
    );
    assert_ne!(r.edge.active().object_id.as_deref(), Some(cfg.as_str()));
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_verdict_delta_that_decompresses_past_the_budget_is_refused_before_it_is_fetched() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let generation = "0123456789abcdef";
    let (vh, vs) = verdict_set("vp", generation, &[("listed.example", VerdictKind::Block)]);
    let vid = publish_set(&core, &vh, &vs);
    let cfg1 = core.set_config(&lookup_config(&up, json!({"vp": vid})));
    let (_module, reg) = scripted();
    let mut t = tuning(&d, true);
    t.lookup_registry = Some(reg);
    let r = start(&d, t).await;
    wait_live(&r, &cfg1).await;
    let (blob, hdr) = picket_bundle::verdict::write_delta(
        "vp",
        generation,
        &vh.base,
        1,
        vh.checksum,
        &[picket_bundle::verdict::VerdictChange {
            name: "later.example".to_string(),
            old: None,
            new: Some(picket_bundle::verdict::VerdictRecord {
                verdict: VerdictKind::Block,
                obtained_at: Timestamp::now(),
                score: None,
                reason: None,
            }),
        }],
        CREATED,
    )
    .unwrap();
    let mut vh2 = vh.clone();
    // Small on the wire, but listed at 60 MiB decompressed: past what 4 MiB of overlays take.
    let mut listed = blob.delta_ref(hdr.seq, hdr.ops, hdr.raw);
    listed.raw = 60 << 20;
    vh2.deltas.push(listed);
    vh2.seq = 1;
    vh2.checksum = hdr.new_checksum;
    let mut vs2 = Store::new();
    vs2.insert(blob.id.clone(), blob.bytes.clone());
    let vid2 = publish_set(&core, &vh2, &vs2);
    let mut c2 = lookup_config(&up, json!({"vp": vid2}));
    c2["memory"] = json!({"bundle_budget_mib": 64, "overlay_budget_mib": 4});
    let cfg2 = core.set_config(&c2);
    core.changed(&cfg2);
    assert!(
        wait_until(T, || events(&core, "activation_failed").iter().any(|e| {
            e["verdict_set"] == "vp"
                && e["stage"] == "verify"
                && e["reason"].as_str().is_some_and(|r| r.contains("decompressed"))
        }))
        .await,
        "{:#?}",
        events(&core, "activation_failed")
    );
    assert_eq!(
        core.with(|s| s
            .object_gets
            .get(&format!("blobs/{}", blob.id))
            .copied()
            .unwrap_or(0)),
        0,
        "never fetched"
    );
    assert_eq!(r.edge.active().object_id.as_deref(), Some(cfg1.as_str()));
    r.shutdown().await;
}

/// A verdict set whose changes don't give the checksum its head names isn't used.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verdict_changes_that_miss_the_heads_checksum_leave_the_running_set() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let generation = "0123456789abcdef";
    let (vh, vs) = verdict_set("vp", generation, &[("listed.example", VerdictKind::Block)]);
    let vid = publish_set(&core, &vh, &vs);
    let cfg1 = core.set_config(&lookup_config(&up, json!({"vp": vid})));
    let (_module, reg) = scripted();
    let mut t = tuning(&d, true);
    t.lookup_registry = Some(reg);
    let r = start(&d, t).await;
    wait_live(&r, &cfg1).await;
    let (blob, hdr) = picket_bundle::verdict::write_delta(
        "vp",
        generation,
        &vh.base,
        1,
        vh.checksum,
        &[picket_bundle::verdict::VerdictChange {
            name: "later.example".to_string(),
            old: None,
            new: Some(picket_bundle::verdict::VerdictRecord {
                verdict: VerdictKind::Block,
                obtained_at: Timestamp::from_microsecond(1_790_000_000_000_000).unwrap(),
                score: None,
                reason: None,
            }),
        }],
        CREATED,
    )
    .unwrap();
    let mut vh2 = vh.clone();
    vh2.deltas.push(blob.delta_ref(hdr.seq, hdr.ops, hdr.raw));
    vh2.seq = 1;
    vh2.checksum = hdr.new_checksum;
    vh2.checksum.0 ^= 1;
    let mut vs2 = Store::new();
    vs2.insert(blob.id.clone(), blob.bytes.clone());
    let vid2 = publish_set(&core, &vh2, &vs2);
    core.changed(&core.set_config(&lookup_config(&up, json!({"vp": vid2}))));
    assert!(
        wait_until(T, || events(&core, "activation_failed").iter().any(|e| {
            e["verdict_set"] == "vp"
                && e["reason"]
                    .as_str()
                    .is_some_and(|r| r.contains("checksum after the chain"))
        }))
        .await,
        "{:#?}",
        events(&core, "activation_failed")
    );
    assert_eq!(r.edge.active().object_id.as_deref(), Some(cfg1.as_str()));
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_verdict_set_head_that_fails_leaves_the_running_configs_versions_alone() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let generation = "0123456789abcdef";
    let (vh, vs) = verdict_set("vp", generation, &[("listed.example", VerdictKind::Block)]);
    let vid = publish_set(&core, &vh, &vs);
    let cfg1 = core.set_config(&lookup_config(&up, json!({"vp": vid})));
    let (_module, reg) = scripted();
    let mut t = tuning(&d, true);
    t.lookup_registry = Some(reg);
    let r = start(&d, t).await;
    wait_live(&r, &cfg1).await;
    let edge = Arc::clone(&r.edge);
    let loaded = || {
        edge.active()
            .versions
            .as_ref()
            .is_some_and(|v| v.not_loaded.is_empty())
    };
    assert!(wait_until(T, loaded).await);
    // The next config adds provider vq, whose set can't be fetched: it never goes live.
    let (qh, qs) = verdict_set("vq", generation, &[("other.example", VerdictKind::Block)]);
    let qid = publish_set(&core, &qh, &qs);
    core.with(|s| s.objects.remove(&format!("blobs/{}", qh.base)));
    let mut c2 = lookup_config(&up, json!({"vp": vid, "vq": qid}));
    c2["lookup_providers"]["vq"] = c2["lookup_providers"]["vp"].clone();
    c2["profiles"]["default"]["lookup_providers"] =
        json!([{"provider": "vp", "timing": "before_answer"}, {"provider": "vq", "timing": "before_answer"}]);
    let cfg2 = core.set_config(&c2);
    core.changed(&cfg2);
    assert!(
        wait_until(T, || events(&core, "activation_failed")
            .iter()
            .any(|e| e["verdict_set"] == "vq"))
        .await
    );
    // A few follower rounds later, the running config's versions still say all is loaded.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(edge.active().object_id.as_deref(), Some(cfg1.as_str()));
    assert!(loaded(), "{:?}", edge.active().versions);
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_page_file_still_bad_after_its_refetch_backs_off() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let p1 = cold_if(&["cold"]);
    let b1 = build_bundle("b", &["||hot.example^", "||cold.example^"], Some(&p1));
    // Core itself serves a page file with a broken page (its BLAKE3 matches what it names).
    let mut head = b1.head.clone();
    let mut blobs = b1.blobs.clone();
    let base = head.cold_shards[0].base.clone();
    let mut m = picket_bundle::head::Manifest::from_bytes(&blobs[&base]).unwrap();
    let pf = m.files[picket_bundle::head::COLD_PAGES].blake3.clone();
    let mut bad = blobs[&pf].clone();
    bad[4096 + 40] ^= 0xff;
    let bad_id = picket_api::ids::object_id(&bad);
    blobs.insert(bad_id.clone(), bad);
    m.files.get_mut(picket_bundle::head::COLD_PAGES).unwrap().blake3 = bad_id.clone();
    let (mb, mid) = m.to_blob();
    blobs.insert(mid.clone(), mb);
    head.cold_shards[0].base = mid;
    let id1 = publish(&core, &head, &blobs);
    let cfg = core.set_config(&config(&up, json!({"b": id1})));
    let mut t = tuning(&d, true);
    t.bundles.refetch_backoff = (Duration::from_millis(300), Duration::from_secs(30));
    let r = start(&d, t).await;
    wait_live(&r, &cfg).await;
    wait_head(&r, "b", &id1).await;
    let gets = || {
        core.with(|s| {
            s.object_gets
                .get(&format!("blobs/{bad_id}"))
                .copied()
                .unwrap_or(0)
        })
    };
    let first = gets();
    let on_disk = d.data.join(format!("bundles/b/cold/{bad_id}"));
    let written = std::fs::metadata(&on_disk).unwrap().modified().unwrap();
    // The file on disk is the one core names: fetching it again would bring the same bytes, so
    // it is neither deleted nor downloaded, however many reads fail. Reads that go on failing
    // are reported once, as `still_bad`.
    let mut told = false;
    for _ in 0..40 {
        assert!(!blocked(&r, "cold.example").await, "fails open");
        told = events(&core, "page_file_refetched")
            .iter()
            .any(|e| e["still_bad"] == true);
        if told {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(told, "{:#?}", events(&core, "page_file_refetched"));
    for _ in 0..10 {
        assert!(!blocked(&r, "cold.example").await, "fails open");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(gets(), first, "nothing downloaded again");
    assert_eq!(
        std::fs::metadata(&on_disk).unwrap().modified().unwrap(),
        written,
        "the file was left as it is"
    );
    let evs = events(&core, "page_file_refetched");
    assert_eq!(evs.len(), 1, "{evs:#?}");
    assert_eq!(cold_reason(&r, "b").as_deref(), Some("page_file_bad"));
    r.shutdown().await;
}

/// A config that moves an existing provider to a new set head and then fails leaves the running
/// config's set as it was: no head flips back and forth between the follower and the retries
/// (edge.md §13).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_config_never_swaps_a_running_providers_set() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let generation = "0123456789abcdef";
    let (vh, vs) = verdict_set("vp", generation, &[("listed.example", VerdictKind::Block)]);
    let vid = publish_set(&core, &vh, &vs);
    let cfg1 = core.set_config(&lookup_config(&up, json!({"vp": vid})));
    let (_module, reg) = scripted();
    let mut t = tuning(&d, true);
    t.lookup_registry = Some(reg);
    let r = start(&d, t).await;
    wait_live(&r, &cfg1).await;
    let edge = Arc::clone(&r.edge);
    let loaded = || {
        edge.active()
            .versions
            .as_ref()
            .is_some_and(|v| v.not_loaded.is_empty())
    };
    assert!(wait_until(T, loaded).await);
    // The next config moves vp to a new head and adds vq, whose set can't be fetched.
    let (vh2, vs2) = verdict_set("vp", generation, &[("listed2.example", VerdictKind::Block)]);
    let vid2 = publish_set(&core, &vh2, &vs2);
    let (qh, qs) = verdict_set("vq", generation, &[("other.example", VerdictKind::Block)]);
    let qid = publish_set(&core, &qh, &qs);
    core.with(|s| s.objects.remove(&format!("blobs/{}", qh.base)));
    let mut c2 = lookup_config(&up, json!({"vp": vid2, "vq": qid}));
    c2["lookup_providers"]["vq"] = c2["lookup_providers"]["vp"].clone();
    c2["profiles"]["default"]["lookup_providers"] =
        json!([{"provider": "vp", "timing": "before_answer"}, {"provider": "vq", "timing": "before_answer"}]);
    let cfg2 = core.set_config(&c2);
    core.changed(&cfg2);
    assert!(
        wait_until(T, || events(&core, "activation_failed")
            .iter()
            .any(|e| e["verdict_set"] == "vq"))
        .await
    );
    let mut heads = Vec::new();
    let mut not_loaded = 0;
    for _ in 0..40 {
        if let Some(s) = edge.bundles.record().sets.get("vp")
            && heads.last() != Some(&s.active)
        {
            heads.push(s.active.clone());
        }
        if !loaded() {
            not_loaded += 1;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let acts = events(&core, "activated")
        .iter()
        .filter(|e| e["verdict_set"] == "vp" && e.get("part").is_none())
        .count();
    assert_eq!(edge.active().object_id.as_deref(), Some(cfg1.as_str()));
    assert_eq!(heads, vec![vid.clone()], "the running config's head throughout");
    assert_eq!((acts, not_loaded), (1, 0), "no flip-flop");
    r.shutdown().await;
}

/// The eMMC copy's fill is tracked as such: an activation step writing the copy's `active.json`
/// doesn't make a fill that failed count as done (edge-unifi.md §1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_emmc_fill_is_retried_after_an_activation_writes_the_record() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let s = ssd(&d);
    write_edge_json(&d.config, Some(&core), json!({"ssd_dir": s.root}));
    let ba = build_bundle("a", &["||one.example^"], None);
    let ida = publish(&core, &ba.head, &ba.blobs);
    let bb1 = build_bundle("b", &["||two.example^"], None);
    let idb1 = publish(&core, &bb1.head, &bb1.blobs);
    let mut c1 = config(&up, json!({"a": ida, "b": idb1}));
    c1["profiles"]["default"]["block"] = json!(["a", "b"]);
    let cfg1 = core.set_config(&c1);
    let mut t = tuning(&d, true);
    s.tune(&mut t);
    t.storage.place.down_after = Duration::ZERO;
    let r = start(&d, t).await;
    wait_live(&r, &cfg1).await;
    wait_head(&r, "a", &ida).await;
    wait_head(&r, "b", &idb1).await;
    // Core loses bundle a's files for a while, then the SSD fails: the fill fails.
    let saved: Vec<(String, Vec<u8>)> = core.with(|st| {
        let keys: Vec<String> = st
            .objects
            .keys()
            .filter(|k| k.starts_with("bundles/a/") || ba.blobs.keys().any(|b| **k == format!("blobs/{b}")))
            .cloned()
            .collect();
        keys.into_iter()
            .map(|k| {
                let v = st.objects.remove(&k).unwrap();
                (k, v)
            })
            .collect()
    });
    s.set(false);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    // A new head of b goes live: its steps write active.json into the eMMC copy.
    let bb2 = build_bundle("b", &["||three.example^"], None);
    let idb2 = publish(&core, &bb2.head, &bb2.blobs);
    let mut c2 = config(&up, json!({"a": ida, "b": idb2}));
    c2["profiles"]["default"]["block"] = json!(["a", "b"]);
    let cfg2 = core.set_config(&c2);
    core.changed(&cfg2);
    wait_live(&r, &cfg2).await;
    // Core has a's files again: a later follower round completes the fill.
    core.with(|st| {
        for (k, v) in saved {
            st.objects.insert(k, v);
        }
    });
    let emmc = d.data.join("bundles");
    assert!(
        wait_until(T, || emmc.join(format!("a/heads/{ida}.json")).exists()).await,
        "the eMMC copy lacks bundle a: a restart with core down couldn't start"
    );
    r.shutdown().await;
}

/// A path that can't be written, even by root: a directory with something in it, as a full or
/// failing disk refuses the write.
struct Unwritable(PathBuf);

impl Unwritable {
    fn put(path: PathBuf) -> Self {
        if path.is_file() {
            std::fs::remove_file(&path).unwrap();
        }
        std::fs::create_dir_all(path.join("in-the-way")).unwrap();
        Self(path)
    }
    fn end(self) {
        std::fs::remove_dir_all(self.0).unwrap();
    }
}

/// A write of a new version's filter file, or of only the record, fails after the hot files were
/// all in place. Filtering goes on from memory, and once the disk takes writes again both are
/// written without another version, so a restart without core serves the version that ran.
async fn a_failed_write_is_made_good(with_ssd: bool, only_the_record: bool) {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let s = with_ssd.then(|| ssd(&d));
    let local = |s: &Option<Ssd>| s.as_ref().map_or(json!({}), |s| json!({"ssd_dir": s.root}));
    let tuned = || {
        let mut t = tuning(&d, true);
        if let Some(s) = &s {
            s.tune(&mut t);
        }
        t
    };
    write_edge_json(&d.config, Some(&core), local(&s));
    let store = s.as_ref().map_or(&d.data, |s| &s.root).join("bundles");
    let b1 = build_bundle("b", &["||one.example^"], None);
    let id1 = publish(&core, &b1.head, &b1.blobs);
    let cfg1 = core.set_config(&config(&up, json!({"b": id1})));
    let r = start(&d, tuned()).await;
    wait_live(&r, &cfg1).await;
    wait_head(&r, "b", &id1).await;
    r.edge.bundles.follow_locations(&r.edge).await;
    assert!(store.join("active.json").is_file(), "placed");

    let b2 = build_bundle("b", &["||one.example^", "||two.example^"], None);
    let new_file = b2.blobs.keys().find(|id| !b1.blobs.contains_key(*id)).unwrap();
    let path = if only_the_record {
        store.join("active.json")
    } else {
        store.join("b/blobs").join(new_file)
    };
    let fault = Unwritable::put(path.clone());
    let id2 = publish(&core, &b2.head, &b2.blobs);
    let cfg2 = core.set_config(&config(&up, json!({"b": id2})));
    core.changed(&cfg2);
    wait_live(&r, &cfg2).await;
    wait_head(&r, "b", &id2).await;
    // A retry while the fault lasts changes nothing for clients.
    r.edge.bundles.follow_locations(&r.edge).await;
    assert!(path.is_dir(), "still in the way");
    assert!(blocked(&r, "two.example").await, "served from memory");
    let state = if with_ssd { "ssd_incomplete" } else { "incomplete" };
    assert_eq!(off_ssd(&r, "copy")["state"], state);

    fault.end();
    assert!(
        wait_until(T, || path.is_file()).await,
        "written again without a new version"
    );
    // The round that wrote it may still be fetching the files it lists, which the clean-up after
    // the activation couldn't tell were in use: the next round waits for that one to end.
    r.edge.bundles.follow_locations(&r.edge).await;
    assert!(blocked(&r, "two.example").await);
    assert!(wait_until(T, || off_ssd(&r, "copy").is_null()).await);
    // The state names the config a restart runs.
    assert!(
        wait_until(T, || r
            .edge
            .state
            .get()
            .configs
            .first()
            .is_some_and(|c| c.hash == core.config_id()))
        .await
    );
    r.shutdown().await;

    write_edge_json(&d.config, None, local(&s));
    let r = start(&d, tuned()).await;
    let edge = Arc::clone(&r.edge);
    assert!(
        wait_until(T, || edge.active().config.is_some()
            && !edge.dns.listeners.local_addrs("lan-dns").is_empty())
        .await,
        "serves from disk without core"
    );
    wait_head(&r, "b", &id2).await;
    assert!(blocked(&r, "two.example").await);
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_filter_file_is_written_again_without_an_ssd() {
    a_failed_write_is_made_good(false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_record_is_written_again_without_an_ssd() {
    a_failed_write_is_made_good(false, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_filter_file_is_written_again_on_the_ssd() {
    a_failed_write_is_made_good(true, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_record_is_written_again_on_the_ssd() {
    a_failed_write_is_made_good(true, true).await;
}

/// The power goes now: a start without core from a copy of `d`'s storage, and of `s`'s.
async fn start_after_a_power_cut(d: &Dirs, s: Option<&Ssd>) -> (Dirs, Running) {
    let cut = dirs();
    let to = s.map(|_| ssd(&cut));
    std::fs::create_dir_all(cut.data.parent().unwrap()).unwrap();
    let mut copies = vec![(&d.data, &cut.data)];
    if let (Some(s), Some(to)) = (s, &to) {
        std::fs::remove_dir_all(&to.vol).unwrap();
        copies.push((&s.vol, &to.vol));
    }
    for (from, to) in copies {
        let cp = tokio::process::Command::new("cp")
            .arg("-a")
            .args([from, to])
            .status()
            .await;
        assert!(cp.unwrap().success());
    }
    let mut t = tuning(&cut, true);
    let mut local = json!({});
    if let Some(to) = &to {
        to.tune(&mut t);
        local = json!({"ssd_dir": to.root});
    }
    write_edge_json(&cut.config, None, local);
    let r = start(&cut, t).await;
    assert!(
        wait_until(T, || r.edge.active().config.is_some()).await,
        "something to start from"
    );
    (cut, r)
}

/// #2756: two versions' heads can't be written, one after the other, and are only in memory when the
/// power goes. A start without core runs the version before them, whose files are still there, while older
/// ones go to make room. Once the disk takes writes, it runs the newest.
async fn a_power_cut_before_a_file_is_written(another_config: bool) {
    use std::os::unix::fs::PermissionsExt;

    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let ids = [
        "||zero.example^",
        "||two.example^",
        "||three.example^",
        "||four.example^",
    ]
    .map(|line| {
        let b = build_bundle("b", &["||one.example^", line], None);
        publish(&core, &b.head, &b.blobs)
    });
    let at = |i: usize| {
        let mut c = config(&up, json!({"b": ids[i]}));
        if another_config {
            c["logging"]["spool_after_s"] = json!(i + 1);
        }
        c
    };
    let run = async |r: &Running, i: usize| {
        let cfg = core.set_config(&at(i));
        core.changed(&cfg);
        wait_live(r, &cfg).await;
        activation_ended(r).await;
    };
    let r = start(&d, tuning(&d, true)).await;
    run(&r, 0).await;
    run(&r, 1).await;
    r.shutdown().await;
    // The follower has no round of its own before the next change ends.
    let mut t = tuning(&d, true);
    t.bundles.start_retry = Duration::from_secs(3600);
    let r = start(&d, t).await;
    assert!(wait_until(T, || r.edge.active().config.is_some()).await);

    let head = |i: usize| d.data.join(format!("bundles/b/heads/{}.json", ids[i]));
    let faults = [2, 3].map(|i| Unwritable::put(head(i)));
    run(&r, 2).await;
    assert!(!head(0).exists(), "makes room");
    // A clean-up that can't read the record deletes nothing.
    let record = d.data.join("bundles/active.json");
    let mode = |m| std::fs::set_permissions(&record, std::fs::Permissions::from_mode(m)).unwrap();
    mode(0o000);
    run(&r, 3).await;
    mode(0o640);
    assert!(blocked(&r, "four.example").await, "served from memory");
    let (_cut, after) = start_after_a_power_cut(&d, None).await;
    assert!(blocked(&after, "one.example").await);
    assert!(blocked(&after, "two.example").await, "the version before");
    let older = |r: &Running| {
        let hash = r.edge.active().config_hash.clone().unwrap();
        picket_edge::convergence::runs_older_lists(&r.edge, &hash)
    };
    assert!(older(&after));
    after.shutdown().await;

    faults.into_iter().for_each(Unwritable::end);
    let stored = || {
        let rec = picket_edge::bundles::record::Record::load(&d.data.join("bundles")).unwrap();
        let state = r.edge.state.get();
        let maps = state.configs.first().and_then(|c| rec.maps_for(&c.hash).cloned());
        maps.is_some_and(|m| m.bundles.get("b") == Some(&ids[3]))
    };
    assert!(wait_until(T, stored).await, "saved");
    let (_cut, after) = start_after_a_power_cut(&d, None).await;
    assert!(blocked(&after, "four.example").await);
    assert!(!older(&after));
    after.shutdown().await;
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_power_cut_before_a_list_is_written_starts_the_one_before() {
    a_power_cut_before_a_file_is_written(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_power_cut_before_a_configs_list_is_written_starts_the_config_before() {
    a_power_cut_before_a_file_is_written(true).await;
}

/// #2756: the first list can't be written, so there is nothing older to keep: a later config is stored all
/// the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_config_is_stored_when_no_list_ever_was() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let b = build_bundle("b", &["||one.example^"], None);
    let id = publish(&core, &b.head, &b.blobs);
    let _fault = Unwritable::put(d.data.join(format!("bundles/b/heads/{id}.json")));
    let r = start(&d, tuning(&d, true)).await;
    for spool_after in [1, 2] {
        let mut c = config(&up, json!({"b": id}));
        c["logging"]["spool_after_s"] = json!(spool_after);
        let cfg = core.set_config(&c);
        core.changed(&cfg);
        wait_live(&r, &cfg).await;
        activation_ended(&r).await;
        let state = r.edge.state.get();
        assert_eq!(state.configs[0].hash, core.config_id());
    }
    r.shutdown().await;
}

/// #2756: the SSD goes away between two files of a change, and is back before it goes live. No write
/// failed, but the second list's files are only in memory: they are written as well.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_fetched_while_the_ssd_was_away_is_written() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let s = ssd(&d);
    write_edge_json(&d.config, Some(&core), json!({"ssd_dir": s.root}));
    let mut t = tuning(&d, true);
    s.tune(&mut t);
    t.bundles.wait_freed = T;
    let r = start(&d, t).await;
    let built = |name: &str, lines: &[&str]| {
        let b = build_bundle(name, lines, None);
        (publish(&core, &b.head, &b.blobs), b.blobs)
    };
    let both = |a: &str, b: &str| {
        let mut c = config(&up, json!({"a": a, "b": b}));
        c["profiles"]["default"]["block"] = json!(["a", "b"]);
        c
    };
    let ((a1, _), (b1, before)) = (built("a", &["||a1.example^"]), built("b", &["||b1.example^"]));
    let cfg = core.set_config(&both(&a1, &b1));
    core.changed(&cfg);
    wait_live(&r, &cfg).await;
    activation_ended(&r).await;
    r.edge.bundles.follow_locations(&r.edge).await;

    let (a2, _) = built("a", &["||a1.example^", "||a2.example^"]);
    let (b2, after) = built("b", &["||b1.example^", "||b2.example^"]);
    let new: Vec<_> = after.into_keys().filter(|id| !before.contains_key(id)).collect();
    let rest = Arc::new(tokio::sync::Notify::new());
    core.with(|c| {
        for id in &new {
            c.object_stalls.insert(format!("blobs/{id}"), Arc::clone(&rest));
        }
    });
    // As a query would, so that the change waits after its first step.
    let held = r.edge.active();
    let cfg = core.set_config(&both(&a2, &b2));
    core.changed(&cfg);
    assert!(
        wait_until(T, || r
            .edge
            .active()
            .bundles
            .get("a")
            .is_some_and(|a| a.head() == a2))
        .await
    );
    s.set(false);
    assert!(wait_until(T, || !r.edge.storage.ssd_passing()).await);
    drop(held);
    assert!(wait_until(T, || new.iter().any(|id| gets(&core, id) > 0)).await);
    s.set(true);
    assert!(wait_until(T, || r.edge.storage.ssd_passing()).await);
    core.with(|c| c.object_stalls.clear());
    rest.notify_waiters();
    wait_live(&r, &cfg).await;
    activation_ended(&r).await;
    let there = |id: &String| s.root.join("bundles/b/blobs").join(id).is_file();
    assert!(wait_until(T, || new.iter().all(there)).await, "written");
    r.shutdown().await;
}

/// The head file of a new version can't be written, and core then fails the rest of the attempt.
/// The next attempt has that head in memory and doesn't fetch it: once its config runs, the file
/// is written all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_a_failed_attempt_could_not_keep_is_written_once_its_config_runs() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let publish_built = |lines: &[&str], name: &str| {
        let b = build_bundle(name, lines, None);
        publish(&core, &b.head, &b.blobs)
    };
    let both = |a: &str, b: &str| {
        let mut c = config(&up, json!({"a": a, "b": b}));
        c["profiles"]["default"]["block"] = json!(["a", "b"]);
        c
    };
    let (a1, b1) = (
        publish_built(&["||one.example^"], "a"),
        publish_built(&["||two.example^"], "b"),
    );
    let cfg1 = core.set_config(&both(&a1, &b1));
    let r = start(&d, tuning(&d, true)).await;
    wait_live(&r, &cfg1).await;
    wait_head(&r, "a", &a1).await;
    wait_head(&r, "b", &b1).await;

    let (a2, b2) = (
        publish_built(&["||three.example^"], "a"),
        publish_built(&["||four.example^"], "b"),
    );
    let path = d.data.join(format!("bundles/a/heads/{a2}.json"));
    let fault = Unwritable::put(path.clone());
    let b2_key = picket_api::edge_api::keys::bundle_head("b", &b2);
    core.with(|s| s.unavailable.insert(b2_key.clone()));
    let cfg2 = core.set_config(&both(&a2, &b2));
    core.changed(&cfg2);
    assert!(
        wait_until(T, || events(&core, "activation_failed")
            .iter()
            .any(|e| e["bundle"] == "b"))
        .await,
        "the attempt fails after a's head was fetched"
    );
    fault.end();
    // The running config lacks nothing, so a round ends with the new head still not on disk.
    r.edge.bundles.follow_locations(&r.edge).await;
    assert!(!path.exists(), "not a file the running config needs");

    core.with(|s| s.unavailable.remove(&b2_key));
    wait_live(&r, &cfg2).await;
    assert!(
        wait_until(T, || path.is_file()).await,
        "written once its config runs"
    );
    r.shutdown().await;
}

/// The same for a version replaced before its head file was written, while core couldn't give the
/// file: going back to it runs the head kept in memory, and writes the file.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_a_replaced_version_could_not_keep_is_written_once_it_runs_again() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let ids = ["||one.example^", "||two.example^", "||three.example^"].map(|line| {
        let b = build_bundle("b", &[line], None);
        publish(&core, &b.head, &b.blobs)
    });
    let cfg1 = core.set_config(&config(&up, json!({"b": ids[0]})));
    let mut t = tuning(&d, true);
    // Only the rounds this test runs: the follower's first wait, before a config runs, is
    // `start_retry`.
    t.bundles.start_retry = Duration::from_secs(3600);
    t.bundles.follow_every = Duration::from_secs(3600);
    let r = start(&d, t).await;
    wait_live(&r, &cfg1).await;
    wait_head(&r, "b", &ids[0]).await;

    let path = d.data.join(format!("bundles/b/heads/{}.json", ids[1]));
    let fault = Unwritable::put(path.clone());
    let cfg2 = core.set_config(&config(&up, json!({"b": ids[1]})));
    core.changed(&cfg2);
    wait_live(&r, &cfg2).await;
    wait_head(&r, "b", &ids[1]).await;
    let key = picket_api::edge_api::keys::bundle_head("b", &ids[1]);
    core.with(|s| s.unavailable.insert(key.clone()));
    let cfg3 = core.set_config(&config(&up, json!({"b": ids[2]})));
    core.changed(&cfg3);
    wait_live(&r, &cfg3).await;
    wait_head(&r, "b", &ids[2]).await;
    fault.end();
    r.edge.bundles.follow_locations(&r.edge).await;
    assert!(!path.exists(), "core can't give it");

    core.with(|s| s.unavailable.remove(&key));
    core.set_config(&config(&up, json!({"b": ids[1]})));
    core.changed(&cfg2);
    wait_live(&r, &cfg2).await;
    activation_ended(&r).await;
    r.edge.bundles.follow_locations(&r.edge).await;
    assert!(path.is_file(), "written once it runs again");
    r.shutdown().await;
}

/// A bundle's own copy of a shared rich.json that couldn't be written is made from another
/// bundle's once the disk takes writes, without core.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_copy_of_a_shared_rich_json_is_written_again_without_core() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let (ida, idb, rich) = shared_rich_bundles(&core);
    let cfg1 = core.set_config(&blocking_with(&up, json!({"a": ida}), None));
    let r = start(&d, tuning(&d, true)).await;
    wait_live(&r, &cfg1).await;
    wait_head(&r, "a", &ida).await;
    // Its clean-up would remove what is put under a bundle it doesn't know.
    activation_ended(&r).await;
    let path = d.data.join("bundles/b/blobs").join(&rich);
    let fault = Unwritable::put(path.clone());
    core.with(|s| s.unavailable.insert(format!("blobs/{rich}")));
    let cfg2 = core.set_config(&blocking_with(&up, json!({"a": ida, "b": idb}), None));
    core.changed(&cfg2);
    wait_live(&r, &cfg2).await;
    wait_head(&r, "b", &idb).await;
    drop(core);
    fault.end();
    assert!(
        wait_until(T, || path.is_file()).await,
        "copied from the other bundle"
    );
    r.shutdown().await;
}

/// Moving to the SSD copies every head a restart may load, not just each bundle's newest: while
/// a config that moved a bundle to a new head hasn't gone live, the running config still needs
/// the old head's files (edge-unifi.md §1; edge.md §3).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn moving_to_the_ssd_keeps_the_running_configs_heads() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let s = ssd(&d);
    write_edge_json(&d.config, Some(&core), json!({"ssd_dir": s.root}));
    let b1 = build_bundle("b", &["||one.example^"], None);
    let id1 = publish(&core, &b1.head, &b1.blobs);
    let bc1 = build_bundle("c", &["||three.example^"], None);
    let idc1 = publish(&core, &bc1.head, &bc1.blobs);
    let mut c1 = config(&up, json!({"b": id1, "c": idc1}));
    c1["profiles"]["default"]["block"] = json!(["b", "c"]);
    let cfg1 = core.set_config(&c1);
    // The SSD fails from the start, and counts as down at once: the hot files go to an eMMC copy.
    s.set(false);
    let mut t = tuning(&d, true);
    // The revert off holds the step state a failed attempt leaves (a leftover, #153 §3.7) to check it.
    t.bundles.revert = false;
    s.tune(&mut t);
    t.storage.place.down_after = Duration::ZERO;
    let r = start(&d, t).await;
    wait_live(&r, &cfg1).await;
    wait_head(&r, "b", &id1).await;
    wait_head(&r, "c", &idc1).await;
    let emmc = d.data.join("bundles");
    assert!(wait_until(T, || emmc.join("active.json").exists()).await);
    // The next config moves b to a new head (complete) and c to one whose files can't be
    // fetched (its head can: the preflight passes): it never goes live, so the running config
    // still names b's first head.
    let b2 = build_bundle("b", &["||two.example^"], None);
    let id2 = publish(&core, &b2.head, &b2.blobs);
    let bc = build_bundle("c", &["||three.example^", "||four.example^"], None);
    let idc = publish(&core, &bc.head, &bc.blobs);
    core.with(|st| {
        for k in bc
            .blobs
            .keys()
            .filter(|k| !bc1.blobs.contains_key(*k) && !b2.blobs.contains_key(*k))
        {
            st.objects.remove(&format!("blobs/{k}"));
        }
    });
    let mut c2 = config(&up, json!({"b": id2, "c": idc}));
    c2["profiles"]["default"]["block"] = json!(["b", "c"]);
    let cfg2 = core.set_config(&c2);
    core.changed(&cfg2);
    assert!(
        wait_until(T, || events(&core, "activation_failed")
            .iter()
            .any(|e| e["bundle"] == "c"))
        .await
    );
    assert!(
        wait_until(T, || r
            .edge
            .active()
            .bundles
            .get("b")
            .is_some_and(|x| x.head() == id2))
        .await
    );
    assert_eq!(r.edge.active().object_id.as_deref(), Some(cfg1.as_str()));
    // The SSD returns: the move copies what a restart needs, then deletes the eMMC copy.
    s.set(true);
    assert!(
        wait_until(T, || !emmc.join("active.json").exists()).await,
        "moved to the SSD"
    );
    let dir = s.root.join("bundles/b");
    assert!(
        dir.join(format!("heads/{id1}.json")).exists(),
        "the running config's head"
    );
    for id in b1.blobs.keys() {
        assert!(
            dir.join(format!("blobs/{id}")).exists(),
            "blob {id} of the running head"
        );
    }
    r.shutdown().await;
}

/// Bundles `a` and `b` of plain domain rules, which name one and the same rich.json, and that
/// file's id.
fn shared_rich_bundles(core: &MockCore) -> (String, String, String) {
    let ba = build_bundle("a", &["||one.example^"], None);
    let bb = build_bundle("b", &["||two.example^"], None);
    let rich = ba.head.segment(picket_bundle::head::RICH).unwrap().to_owned();
    assert_eq!(bb.head.segment(picket_bundle::head::RICH), Some(rich.as_str()));
    (
        publish(core, &ba.head, &ba.blobs),
        publish(core, &bb.head, &bb.blobs),
        rich,
    )
}

/// A config blocking with every bundle in `bundles`, within `budget_mib` when given.
fn blocking_with(up: &FakeUpstream, bundles: Value, budget_mib: Option<u64>) -> Value {
    let names: Vec<String> = bundles.as_object().unwrap().keys().cloned().collect();
    let mut c = config(up, bundles);
    c["profiles"]["default"]["block"] = json!(names);
    if let Some(mib) = budget_mib {
        c["memory"] = json!({"bundle_budget_mib": mib, "overlay_budget_mib": 4});
    }
    c
}

/// Two bundles naming the same rich.json: the one that loads it second may take it from the
/// shared in-memory cache, and still keeps a copy under its own directory. Garbage collection
/// keeps a bundle's files only for that bundle's own heads, so once the other bundle is removed
/// and collected, that copy is the only one a start with core down can load.
async fn shared_rich_json_outlives_the_other_bundle(together: bool, budget_mib: Option<u64>) {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let (ida, idb, rich) = shared_rich_bundles(&core);
    let first = if together {
        json!({"a": ida, "b": idb})
    } else {
        json!({"a": ida})
    };
    let cfg1 = core.set_config(&blocking_with(&up, first, budget_mib));
    let r = start(&d, tuning(&d, true)).await;
    wait_live(&r, &cfg1).await;
    if !together {
        // b activates on its own, after a loaded the shared file: a cache hit.
        let cfg2 = core.set_config(&blocking_with(&up, json!({"a": ida, "b": idb}), budget_mib));
        core.changed(&cfg2);
        wait_live(&r, &cfg2).await;
    }
    wait_head(&r, "a", &ida).await;
    wait_head(&r, "b", &idb).await;
    let root = d.data.join("bundles");
    let copy = |bundle: &str| root.join(bundle).join("blobs").join(&rich);
    assert!(
        copy("a").exists() && copy("b").exists(),
        "a copy under each bundle"
    );

    // a goes: its files are collected, b's copy stays.
    let cfg3 = core.set_config(&blocking_with(&up, json!({"b": idb}), budget_mib));
    core.changed(&cfg3);
    wait_live(&r, &cfg3).await;
    assert!(wait_until(T, || !copy("a").exists()).await, "a's files collected");
    assert!(copy("b").exists(), "b keeps its own copy");
    assert!(blocked(&r, "two.example").await);
    assert!(
        wait_until(T, || r
            .edge
            .state
            .get()
            .configs
            .first()
            .is_some_and(|c| c.hash == core.config_id()))
        .await,
        "the config is stored"
    );
    r.shutdown().await;

    // Core down: b starts from its own copy.
    drop(core);
    let r = start(&d, tuning(&d, true)).await;
    let edge = Arc::clone(&r.edge);
    assert!(
        wait_until(T, || edge.active().config.is_some()
            && !edge.dns.listeners.local_addrs("lan-dns").is_empty())
        .await,
        "serves from disk without core"
    );
    wait_head(&r, "b", &idb).await;
    assert!(blocked(&r, "two.example").await, "b from disk");
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shared_rich_json_activated_separately_outlives_the_other_bundle() {
    shared_rich_json_outlives_the_other_bundle(false, None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shared_rich_json_activated_together_outlives_the_other_bundle() {
    shared_rich_json_outlives_the_other_bundle(true, None).await;
}

/// The same under a 1 MiB bundle budget: the copy a cache hit keeps is streamed disk to disk, so
/// the step needs no allowance for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shared_rich_json_outlives_the_other_bundle_under_a_tight_budget() {
    shared_rich_json_outlives_the_other_bundle(false, Some(1)).await;
    shared_rich_json_outlives_the_other_bundle(true, Some(1)).await;
}

/// A move to the SSD with core down finds the shared rich.json under the bundle it moves, after
/// the bundle that first loaded it has been removed and collected.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn moving_to_the_ssd_with_core_down_finds_a_shared_rich_json_of_a_removed_bundle() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let s = ssd(&d);
    write_edge_json(&d.config, Some(&core), json!({"ssd_dir": s.root}));
    let (ida, idb, rich) = shared_rich_bundles(&core);
    let cfg1 = core.set_config(&blocking_with(&up, json!({"a": ida}), None));
    // The SSD fails from the start, and counts as down at once: the hot files go to an eMMC copy.
    s.set(false);
    let mut t = tuning(&d, true);
    s.tune(&mut t);
    t.storage.place.down_after = Duration::ZERO;
    let r = start(&d, t).await;
    wait_live(&r, &cfg1).await;
    wait_head(&r, "a", &ida).await;
    let cfg2 = core.set_config(&blocking_with(&up, json!({"a": ida, "b": idb}), None));
    core.changed(&cfg2);
    wait_live(&r, &cfg2).await;
    wait_head(&r, "b", &idb).await;
    let cfg3 = core.set_config(&blocking_with(&up, json!({"b": idb}), None));
    core.changed(&cfg3);
    wait_live(&r, &cfg3).await;
    let emmc = d.data.join("bundles");
    assert!(
        wait_until(T, || emmc.join("active.json").exists()
            && !emmc.join("a/blobs").join(&rich).exists())
        .await,
        "the eMMC copy, a's files collected"
    );
    assert!(emmc.join("b/blobs").join(&rich).exists());

    drop(core);
    s.set(true);
    assert!(
        wait_until(T, || !emmc.join("active.json").exists()
            && s.root.join("bundles/active.json").exists())
        .await,
        "moved to the SSD with core down"
    );
    assert!(s.root.join("bundles/b/blobs").join(&rich).exists());
    assert!(blocked(&r, "two.example").await);
    r.shutdown().await;
}

/// Once the hot files are on the SSD, a follower round with nothing to move rewrites nothing
/// (here every round runs: a verdict set waits for a blob core lacks).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_follower_round_with_nothing_to_move_writes_nothing() {
    use std::os::unix::fs::MetadataExt;
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let s = ssd(&d);
    write_edge_json(&d.config, Some(&core), json!({"ssd_dir": s.root}));
    let generation = "0123456789abcdef";
    let (vh, vs) = verdict_set("vp", generation, &[("listed.example", VerdictKind::Block)]);
    let vid = publish_set(&core, &vh, &vs);
    core.with(|st| st.objects.remove(&format!("blobs/{}", vh.base)));
    let b1 = build_bundle("b", &["||one.example^"], None);
    let id1 = publish(&core, &b1.head, &b1.blobs);
    let mut c1 = lookup_config(&up, json!({"vp": vid}));
    c1["bundles"] = json!({"b": id1});
    c1["profiles"]["default"]["block"] = json!(["b"]);
    let cfg1 = core.set_config(&c1);
    // The config goes live while the SSD fails (verdict sets don't hold it up), then it passes.
    s.set(false);
    let (module, reg) = scripted();
    let mut t = tuning(&d, true);
    s.tune(&mut t);
    t.lookup_registry = Some(reg);
    let r = start(&d, t).await;
    wait_live(&r, &cfg1).await;
    s.set(true);
    let rec = s.root.join("bundles/active.json");
    assert!(wait_until(T, || rec.exists()).await);
    tokio::time::sleep(Duration::from_millis(1000)).await;
    let ino = std::fs::metadata(&rec).unwrap().ino();
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert!(
        !r.edge
            .active()
            .versions
            .as_ref()
            .unwrap()
            .not_loaded
            .verdict_sets
            .is_empty(),
        "the set still waits"
    );
    // Meanwhile the provider is asked, about its own query types.
    let addr = r.edge.dns.listeners.local_addrs("lan-dns")[0];
    let calls = module.calls();
    udp_q(addr, &Q::new("https.example", 65)).await;
    assert_eq!(module.calls(), calls);
    udp_q(addr, &Q::new("address.example", 1)).await;
    assert_eq!(module.calls(), calls + 1);
    assert_eq!(
        std::fs::metadata(&rec).unwrap().ino(),
        ino,
        "active.json rewritten with nothing to move"
    );
    r.shutdown().await;
}

/// A page file still bad after its refetch isn't downloaded again when the failing reads come
/// further apart than the backoff (bundles.md §4 "Reading").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_page_file_still_bad_is_not_downloaded_again_by_rare_reads() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let p1 = cold_if(&["cold"]);
    let b1 = build_bundle("b", &["||hot.example^", "||cold.example^"], Some(&p1));
    // Core itself serves a page file with a broken page (its BLAKE3 matches what it names).
    let mut head = b1.head.clone();
    let mut blobs = b1.blobs.clone();
    let base = head.cold_shards[0].base.clone();
    let mut m = picket_bundle::head::Manifest::from_bytes(&blobs[&base]).unwrap();
    let pf = m.files[picket_bundle::head::COLD_PAGES].blake3.clone();
    let mut bad = blobs[&pf].clone();
    bad[4096 + 40] ^= 0xff;
    let bad_id = picket_api::ids::object_id(&bad);
    blobs.insert(bad_id.clone(), bad);
    m.files.get_mut(picket_bundle::head::COLD_PAGES).unwrap().blake3 = bad_id.clone();
    let (mb, mid) = m.to_blob();
    blobs.insert(mid.clone(), mb);
    head.cold_shards[0].base = mid;
    let id1 = publish(&core, &head, &blobs);
    let cfg = core.set_config(&config(&up, json!({"b": id1})));
    let mut t = tuning(&d, true);
    t.bundles.refetch_backoff = (Duration::from_millis(100), Duration::from_millis(300));
    let r = start(&d, t).await;
    wait_live(&r, &cfg).await;
    wait_head(&r, "b", &id1).await;
    let gets = || {
        core.with(|s| {
            s.object_gets
                .get(&format!("blobs/{bad_id}"))
                .copied()
                .unwrap_or(0)
        })
    };
    let first = gets();
    for _ in 0..6 {
        assert!(!blocked(&r, "cold.example").await, "fails open");
        tokio::time::sleep(Duration::from_millis(700)).await;
    }
    assert_eq!(gets(), first, "the file core names is never downloaded again");
    assert!(
        events(&core, "page_file_refetched")
            .iter()
            .any(|e| e["still_bad"] == true),
        "{:#?}",
        events(&core, "page_file_refetched")
    );
    r.shutdown().await;
}

/// A bundle built with `action`: its rules compiled for it, hot shards of at most `max_keys`.
fn built(
    name: &str,
    action: picket_rules::matcher::BundlePurpose,
    lines: &[String],
    max_keys: u64,
) -> picket_bundle::compile::BuiltBundle {
    use picket_bundle::compile::{BuildOptions, CompileOptions, build, compile_rules};
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    let mut o = BuildOptions::new(name, action);
    o.max_shard_keys = max_keys;
    build(
        &compile_rules(&parse_rules(&refs), &CompileOptions::new(action, None)),
        &o,
    )
    .unwrap()
}

/// `n` names that share no structure, as block rules. They start differently, so they spread over
/// the shards.
fn spread(p: &str, seed: u64, n: usize) -> Vec<String> {
    let mut x = seed;
    (0..n)
        .map(|i| {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            block_rule(x, &format!("{p}{i}"))
        })
        .collect()
}

/// A block of a name that ends in `end`, unique for a random `x`: 28 random digits, which take room in
/// a table of names.
fn block_rule(x: u64, end: &str) -> String {
    let more = x.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    format!("||{:012x}{more:016x}-{end}.example^", x >> 16)
}

/// #70: the running config's block (x), allow (a) and scope (s) bundles, and a config dropping
/// all three for a new block bundle (y) whose load is watched.
struct Coverage {
    up: FakeUpstream,
    core: MockCore,
    d: Dirs,
    r: Running,
    cfg1: String,
    lx: Vec<String>,
    by: picket_bundle::compile::BuiltBundle,
    gone: Arc<std::sync::Mutex<Vec<String>>>,
    watch: tokio::task::JoinHandle<()>,
}

impl Coverage {
    async fn start(budget_mib: u32) -> Self {
        use picket_rules::matcher::BundlePurpose;
        let up = FakeUpstream::plain(ok_upstream()).await;
        let core = MockCore::start().await;
        let d = dirs();
        write_edge_json(&d.config, Some(&core), json!({}));
        let (lx, ly) = (spread("x", 7, 45_000), spread("y", 11, 45_000));
        let bx = built("x", BundlePurpose::Block, &lx, 6_000);
        let ba = built("a", BundlePurpose::Allow, &["||ok.example^".to_owned()], 6_000);
        let bs = built(
            "s",
            BundlePurpose::LookupScope,
            &["||scoped.example^".to_owned()],
            6_000,
        );
        let by = built("y", BundlePurpose::Block, &ly, 6_000);
        assert!(by.head.shards.len() >= 4, "{} shards", by.head.shards.len());
        let (idx, ida, ids) = (
            publish(&core, &bx.head, &bx.blobs),
            publish(&core, &ba.head, &ba.blobs),
            publish(&core, &bs.head, &bs.blobs),
        );
        let mut c1 = config(&up, json!({"x": idx, "a": ida, "s": ids}));
        c1["profiles"]["default"]["block"] = json!(["x"]);
        c1["profiles"]["default"]["allow"] = json!(["a"]);
        c1["memory"] = json!({"bundle_budget_mib": budget_mib, "overlay_budget_mib": 4});
        let cfg1 = core.set_config(&c1);
        let r = start(&d, tuning(&d, true)).await;
        wait_live(&r, &cfg1).await;
        let gone = Arc::new(std::sync::Mutex::new(Vec::new()));
        let watch = {
            let (edge, gone) = (Arc::clone(&r.edge), Arc::clone(&gone));
            tokio::spawn(async move {
                loop {
                    let ab = edge.active().bundles.clone();
                    for k in ["x", "a", "s"] {
                        if ab.get(k).is_none() {
                            let mut g = gone.lock().unwrap();
                            if !g.iter().any(|x| x == k) {
                                g.push(k.to_owned());
                            }
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
        };
        Self {
            up,
            core,
            d,
            r,
            cfg1,
            lx,
            by,
            gone,
            watch,
        }
    }

    /// The config dropping x, a and s for y, under `budget_mib`.
    fn target(&self, budget_mib: u32) -> String {
        self.target_then(budget_mib, |_| {})
    }

    /// [`Self::target`], `before` changing core's objects once y is published.
    fn target_then(&self, budget_mib: u32, before: impl FnOnce(&MockCore)) -> String {
        let idy = publish(&self.core, &self.by.head, &self.by.blobs);
        before(&self.core);
        let mut c = config(&self.up, json!({"y": idy}));
        c["profiles"]["default"]["block"] = json!(["y"]);
        c["memory"] = json!({"bundle_budget_mib": budget_mib, "overlay_budget_mib": 4});
        let id = self.core.set_config(&c);
        self.core.changed(&id);
        id
    }

    fn y_failures(&self) -> Vec<Value> {
        events(&self.core, "activation_failed")
            .into_iter()
            .filter(|e| e["bundle"] == "y")
            .collect()
    }

    /// The running config still runs, with all three bundles and x blocking.
    async fn running_intact(&self) {
        let edge = &self.r.edge;
        assert_eq!(edge.active().object_id.as_deref(), Some(self.cfg1.as_str()));
        for k in ["x", "a", "s"] {
            assert!(edge.active().bundles.get(k).is_some(), "{k} loaded");
        }
        let name = self.lx[7].trim_start_matches("||").trim_end_matches('^');
        assert!(blocked(&self.r, name).await, "the running config blocks with x");
        assert!(edge.active().bundles.get("y").is_none(), "y isn't held unused");
        assert!(
            self.gone.lock().unwrap().is_empty(),
            "unloaded meanwhile: {:?}",
            self.gone.lock().unwrap()
        );
    }
}

/// #70 (bundles.md §6 "if memory is short"): a config whose activation peak doesn't fit unless
/// the running config's bundles go first is refused at stage `budget` with what would make it
/// fit. The running block, allow and scope bundles stay loaded throughout (the target drops all
/// three), the failure isn't retried (no load-and-unload cycle), and a budget that fits the peak
/// lets the same change through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_running_configs_bundles_stay_loaded_when_the_activation_peak_doesnt_fit() {
    let c = Coverage::start(1).await;
    let mx = c.r.edge.active().bundles.get("x").unwrap().memory_usage();
    assert!(mx <= 1 << 20 && 2 * mx > 1 << 20, "x takes {mx} bytes");
    let _ = c.target(1);
    assert!(wait_until(T, || !c.y_failures().is_empty()).await);
    let f = c.y_failures();
    assert_eq!(f[0]["stage"], "budget", "{f:#?}");
    let reason = f[0]["reason"].as_str().unwrap();
    assert!(
        reason.contains("keeps using a, s, x")
            && reason.contains("under Memory, raise Bundles (MiB) to at least")
            && reason.contains("two configs"),
        "{reason}"
    );
    c.running_intact().await;
    // Refused for good: the same object isn't tried again.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(c.y_failures().len(), 1, "{:#?}", c.y_failures());
    c.running_intact().await;
    // A budget that fits the peak: the change goes through, the old bundles unloaded once it's live.
    c.watch.abort();
    let cfg3 = c.target(8);
    wait_live(&c.r, &cfg3).await;
    let name = |l: &str| l.trim_start_matches("||").trim_end_matches('^').to_owned();
    let ly0 = name(&spread("y", 11, 8)[7]);
    assert!(blocked(&c.r, &ly0).await);
    assert!(
        wait_until(T, || c.r.edge.active().bundles.get("x").is_none()).await,
        "x goes once the new config is live"
    );
    c.r.shutdown().await;
    drop(c.d);
}

/// #70: a fetch failure after the activation began (y's last shard can't be fetched) leaves the
/// running config's bundles loaded; the retry, once the blob is back, goes through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fetch_failure_mid_activation_leaves_the_running_bundles_loaded() {
    let c = Coverage::start(64).await;
    let last = c.by.head.shards.iter().max_by_key(|s| s.shard).unwrap();
    let m = picket_bundle::head::Manifest::from_bytes(&c.by.blobs[&last.base]).unwrap();
    let names = m.files[picket_bundle::head::DOMAINS_NAMES].blake3.clone();
    let key = format!("blobs/{names}");
    let mut blob = None;
    let cfg2 = c.target_then(64, |core| {
        blob = core.with(|st| {
            st.unavailable.insert(key.clone());
            st.objects.get(&key).cloned()
        })
    });
    let blob = blob.expect("the blob was published");
    assert!(wait_until(T, || !c.y_failures().is_empty()).await);
    assert_ne!(c.y_failures()[0]["stage"], "budget", "{:#?}", c.y_failures());
    assert!(
        c.core.with(|st| st.object_gets.get(&key).copied().unwrap_or(0)) > 0,
        "the failure came from asking for the missing blob"
    );
    c.running_intact().await;
    assert!(!blob.is_empty());
    c.core.with(|st| st.unavailable.remove(&key));
    wait_live(&c.r, &cfg2).await;
    c.watch.abort();
    c.r.shutdown().await;
}

/// The X1 pair (#153 step 0, plan §3.1): a block and the exception that overrides it below it.
const X1_RULES: [&str; 2] = ["||exc.demo^", "@@||safe.exc.demo^"];

/// The X1 pair, `n` unrelated blocks whose names start with `fill`, and `||added.demo^` when `added`.
fn x1_rules(fill: char, n: usize, added: bool) -> Vec<String> {
    let mut v: Vec<String> = X1_RULES.iter().map(|r| (*r).to_owned()).collect();
    v.extend((0..n).map(|i| format!("||{fill}{i}.demo^")));
    if added {
        v.push("||added.demo^".to_owned());
    }
    v
}

fn str_refs(v: &[String]) -> Vec<&str> {
    v.iter().map(String::as_str).collect()
}

/// #153 step 0 (X1): the first layout, in a fixed search order, where bundle `b` runs revision
/// `old` in the directory a build of `first` planned (deltas over that build), and the next head
/// is a build of `new` from scratch, numbering its shards from 1 as a head built without the
/// previous one's numbering does. The block and the exception sit in different shards of both
/// directories, the new directory numbers a shard the old one doesn't (so some shards swap at
/// once), and a shard number the new directory gives another range hides the exception: at the
/// end of the per-shard swaps, were the shards paired by number under the old directory,
/// `demo.exc.safe` would be missing while `demo.exc` still serves. Returns `first`, `old`,
/// `new` and the shard cap.
fn x1_layout(added: bool) -> (Vec<String>, Vec<String>, Vec<String>, u64) {
    use picket_bundle::shard_dir::ShardDir;
    let seed = picket_bundle::hash::bundle_hash_seed("b");
    let at = |k: &str| picket_bundle::hash::KeyHash::of(seed, k.as_bytes());
    let dir = |rules: &[String], cap: u64| {
        picket_bundle::compile::shard_dir_for(compile(&str_refs(rules)).keys.keys(), seed, cap).0
    };
    // `exc` is short enough that its child's name starts differently, so the two can part.
    let (block, exception) = ("demo.exc", "demo.exc.safe");
    // Names lie elsewhere under each bundle format.
    for (cap, fill) in (2..=4).flat_map(|cap| ('f'..='z').map(move |fill| (cap, fill))) {
        for (na, nb) in (1..32).flat_map(|a| (1..32).map(move |b| (a, b))) {
            let rules = |n, added| x1_rules(fill, n, added);
            let (first, old, new) = (rules(na, false), rules(nb, false), rules(nb, added));
            let (d1, d2) = (dir(&first, cap), dir(&new, cap));
            // A number both directories name holds the new shard, which holds a key only when
            // its new range does; any other number still holds the old shard.
            let found = |k: &str| {
                let n = d1.shard_of(at(k));
                d2.entry(n).is_none() || d2.shard_of(at(k)) == n
            };
            let apart = |d: &ShardDir| d.shard_of(at(block)) != d.shard_of(at(exception));
            let numbered = d2.entries().iter().any(|e| d1.entry(e.shard).is_none());
            if apart(&d1) && apart(&d2) && numbered && found(block) && !found(exception) {
                return (first, old, new, cap);
            }
        }
    }
    panic!("no layout gives a shard number another range");
}

/// #153 step 0 (X1; plan §3.1, §3.11): a head built without the previous head's shard numbering
/// (a lost head blob, a bundle recreated under its id) gives a shard number another hash range.
/// Paired by number and swapped alone under the running directory, that shard would serve its
/// number's old range: `@@||safe.exc.demo^` unreachable while `||exc.demo^` (another shard)
/// still serves, so `safe.exc.demo` answered Block though neither revision blocks it. A shard
/// swaps alone only while its directory entry is unchanged; the renumbered ones swap at once with
/// the new directory. Both a fresh build of the same revision and of a changed one: the shards
/// swapped at once are held (their new files withheld), so the state every per-shard swap left
/// is served, and must leave `safe.exc.demo` unblocked; released, the head completes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shard_number_naming_another_range_swaps_with_the_new_directory() {
    for added in [false, true] {
        renumbered_head_activates(added).await;
    }
}

async fn renumbered_head_activates(added: bool) {
    let (first, old, new, cap) = x1_layout(added);
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let b0 = build_sharded("b", &str_refs(&first), None, cap);
    let (h1, s1, _, _) = incremental(
        &b0.head,
        &b0.blobs,
        &b0.hot_keys,
        &b0.cold_keys,
        &str_refs(&old),
        None,
        1,
    );
    let b2 = build_sharded("b", &str_refs(&new), None, cap);
    let id1 = publish(&core, &h1, &s1);
    let cfg1 = core.set_config(&config(&up, json!({"b": id1})));
    let mut t = tuning(&d, true);
    // The revert off holds the step state a failed attempt leaves (a leftover, #153 §3.7) to check it.
    t.bundles.revert = false;
    let r = start(&d, t).await;
    wait_live(&r, &cfg1).await;
    wait_head(&r, "b", &id1).await;
    assert!(blocked(&r, "exc.demo").await);
    assert!(!blocked(&r, "safe.exc.demo").await);

    // The new head, with the domains.names of every shard whose number the running directory
    // doesn't name withheld: those shards swap at once, after every shard that swaps alone.
    let d1 = h1.dir().unwrap();
    let held: Vec<String> = b2
        .head
        .shards
        .iter()
        .filter(|s| d1.entry(s.shard).is_none())
        .map(|s| {
            let m = picket_bundle::head::Manifest::from_bytes(&b2.blobs[&s.base]).unwrap();
            format!("blobs/{}", m.files[picket_bundle::head::DOMAINS_NAMES].blake3)
        })
        .collect();
    assert!(!held.is_empty());
    let id2 = publish(&core, &b2.head, &b2.blobs);
    let saved: Vec<String> = core.with(|s| {
        held.iter()
            .filter(|k| s.objects.contains_key(*k))
            .inspect(|k| {
                s.unavailable.insert((*k).clone());
            })
            .cloned()
            .collect()
    });
    assert_eq!(saved.len(), held.len(), "only the new head names them");
    let cfg2 = core.set_config(&config(&up, json!({"b": id2})));
    core.changed(&cfg2);
    let stuck = || {
        events(&core, "activation_failed").iter().any(|e| {
            e["bundle"] == "b"
                && e["part"]
                    .as_str()
                    .and_then(|p| p.strip_prefix("shards/"))
                    .and_then(|n| n.parse::<u32>().ok())
                    .is_some_and(|n| d1.entry(n).is_none())
        })
    };
    assert!(
        wait_until(T, stuck).await,
        "held at the shards swapped at once: {:#?}",
        events(&core, "activation_failed")
    );
    let served = r.edge.active().bundles.get("b").cloned().unwrap();
    assert_eq!(served.head(), id2, "the head step is done");
    assert_eq!(served.hot_dir(), &d1, "the running directory still serves");
    let unfinished = || picket_edge::report::have(&r.edge).unfinished_attempt;
    assert!(unfinished(), "what is served can still be undone");
    // Held, it would hold the shards the group replaces, which the next step waits for.
    drop(served);
    assert!(
        !blocked(&r, "safe.exc.demo").await,
        "an exception both revisions keep is still reachable after the per-shard swaps (added: {added})"
    );
    assert!(blocked(&r, "exc.demo").await);

    // Released: the head completes, in the new directory.
    core.with(|s| s.unavailable.retain(|k| !saved.contains(k)));
    wait_live(&r, &cfg2).await;
    wait_head(&r, "b", &id2).await;
    assert!(!unfinished(), "the config swap completed it");
    let served = r.edge.active().bundles.get("b").cloned().unwrap();
    assert_eq!(served.hot_dir().entries(), b2.head.shard_dir.as_slice());
    assert!(!blocked(&r, "safe.exc.demo").await);
    assert!(blocked(&r, "exc.demo").await);
    assert!(blocked(&r, "x.exc.demo").await);
    assert_eq!(blocked(&r, "added.demo").await, added);
    r.shutdown().await;
}

/// `b` with cold shard `n` split in two new shards (numbered after every shard it has) and every
/// other cold shard unchanged, as an incremental build that splits one full shard writes it.
fn split_cold(b: &picket_bundle::compile::BuiltBundle, n: u32) -> (picket_bundle::head::Head, Store) {
    let d1 = picket_bundle::shard_dir::ShardDir::new(b.head.cold_shard_dir.clone()).unwrap();
    let mut next = b.head.next_cold_shard;
    let (d2, _) = d1.split(n, &mut next).unwrap();
    resharded_cold(&b.head, &b.blobs, &b.cold_keys, &d2, next)
}

/// `head` with its cold part under directory `dir`: each shard it adds written as a base of
/// `cold_keys`, every other one as it is.
fn resharded_cold(
    head: &picket_bundle::head::Head,
    store: &Store,
    cold_keys: &std::collections::BTreeMap<String, picket_bundle::value::Value>,
    dir: &picket_bundle::shard_dir::ShardDir,
    next: u32,
) -> (picket_bundle::head::Head, Store) {
    use picket_bundle::hash::KeyHash;
    use picket_bundle::writer::ColdBaseWriter;
    let (mut head, mut store) = (head.clone(), store.clone());
    let seed = head.hash_seed;
    head.cold_shard_dir = dir.entries().to_vec();
    head.next_cold_shard = next;
    head.cold_shards.retain(|r| dir.entry(r.shard).is_some());
    for e in dir.entries() {
        if head.cold_shard(e.shard).is_some() {
            continue;
        }
        let mut w = ColdBaseWriter::new(&head.bundle, e.shard, seed);
        for (k, v) in cold_keys {
            if dir.shard_of(KeyHash::of(seed, k.as_bytes())) == e.shard {
                w.insert(k.as_bytes(), *v).unwrap();
            }
        }
        let base = w.finish().unwrap();
        for (_, f) in &base.files {
            store.insert(f.id.clone(), f.bytes.clone());
        }
        store.insert(base.manifest.id.clone(), base.manifest.bytes.clone());
        head.cold_shards.push(picket_bundle::head::ShardRef {
            shard: e.shard,
            base: base.id().to_owned(),
            seq: 0,
            checksum: base.checksum,
            deltas: Vec::new(),
            base_seq: 0,
            ram: 0,
            scratch: 0,
        });
    }
    head.cold_shards.sort_by_key(|r| r.shard);
    picket_bundle::alloc::rehint(&mut head, &|id| store.get(id).cloned()).unwrap();
    (head, store)
}

/// Cold rules `c{i}.cold` for `range`, which start differently and spread over the shards, and one
/// hot rule.
fn cold_lines(range: std::ops::Range<usize>) -> Vec<String> {
    let mut v: Vec<String> = range.map(|i| format!("||c{i}.cold^")).collect();
    v.push("||hot.example^".into());
    v
}

/// How many previous halves bundle `b`'s cold part keeps, one inside the other.
fn cold_depth(r: &Running, b: &str) -> usize {
    use picket_bundle::matcher::Cold;
    let served = r.edge.active().bundles.get(b).cloned().unwrap();
    match served.cold() {
        Cold::Loaded(c) => std::iter::successors(c.previous(), |p| p.previous()).count(),
        _ => 0,
    }
}

/// #153 §5.4 (review of step 4a, B1): a cold split while the other cold shards stay unchanged
/// completes. The unchanged shards move to the new head at the settle; left under the old head, the
/// head never counted as complete and every retry planned nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cold_split_beside_unchanged_cold_shards_completes() {
    use picket_bundle::matcher::Cold;
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let lines = cold_lines(0..48);
    let p = cold_if(&["cold"]);
    let b1 = build_sharded("b", &str_refs(&lines), Some(&p), 8);
    assert!(b1.head.cold_shard_dir.len() >= 3, "{:?}", b1.head.cold_shard_dir);
    let n = b1.head.cold_shards[0].shard;
    let (h2, s2) = split_cold(&b1, n);
    // A name of the shard that splits.
    let dir = picket_bundle::shard_dir::ShardDir::new(b1.head.cold_shard_dir.clone()).unwrap();
    let moved = (0..48)
        .find(|i| {
            let key = picket_rules::name::reverse_dotted(&format!("c{i}.cold"));
            dir.shard_of(picket_bundle::hash::KeyHash::of(
                b1.head.hash_seed,
                key.as_bytes(),
            )) == n
        })
        .expect("a name in the shard");
    let kept = h2
        .cold_shards
        .iter()
        .filter(|r| b1.head.cold_shard(r.shard).is_some())
        .count();
    assert_eq!(kept, b1.head.cold_shards.len() - 1, "only shard {n} changes");
    let id1 = publish(&core, &b1.head, &b1.blobs);
    let cfg1 = core.set_config(&config(&up, json!({"b": id1})));
    let r = start(&d, tuning(&d, true)).await;
    wait_live(&r, &cfg1).await;
    wait_head(&r, "b", &id1).await;

    let id2 = publish(&core, &h2, &s2);
    let cfg2 = core.set_config(&config(&up, json!({"b": id2})));
    core.changed(&cfg2);
    wait_live(&r, &cfg2).await;
    wait_head(&r, "b", &id2).await;
    let served = r.edge.active().bundles.get("b").cloned().unwrap();
    let Cold::Loaded(c) = served.cold() else {
        panic!("the cold part is loaded")
    };
    assert_eq!(c.dir().entries(), h2.cold_shard_dir.as_slice());
    assert!(c.previous().is_none(), "settled");
    assert!(
        c.shards().iter().all(|s| *s.head == *id2),
        "every shard under the new head"
    );
    drop(served);
    for i in [0, 17, 47, moved] {
        assert!(blocked(&r, &format!("c{i}.cold")).await, "c{i}.cold");
    }
    assert!(blocked(&r, "hot.example").await);
    r.shutdown().await;
}

/// #153 §5.4 (review of step 4a, 5): a cold phase that starts while an earlier one stopped
/// part-way keeps the older half that one left (the last complete version) instead of nesting
/// another: the union holds at most one previous, however many phases stop part-way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interrupted_cold_phases_keep_one_previous_half() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let p = cold_if(&["cold"]);
    let b1 = build_sharded("b", &str_refs(&cold_lines(0..48)), Some(&p), 8);
    let (h2, s2, hot2, cold2) = incremental(
        &b1.head,
        &b1.blobs,
        &b1.hot_keys,
        &b1.cold_keys,
        &str_refs(&cold_lines(0..64)),
        Some(&p),
        1,
    );
    let (h3, s3, _, _) = incremental(
        &h2,
        &s2,
        &hot2,
        &cold2,
        &str_refs(&cold_lines(0..80)),
        Some(&p),
        2,
    );
    // The shards each version changes, in the order their steps run.
    let changed = |h: &picket_bundle::head::Head, seq: u64| -> Vec<u32> {
        h.cold_shards
            .iter()
            .filter(|r| r.seq == seq)
            .map(|r| r.shard)
            .collect()
    };
    let (c2, c3) = (changed(&h2, 1), changed(&h3, 2));
    assert!(c2.len() >= 2 && c3.len() >= 2, "{c2:?} {c3:?}");
    // The last shard each phase changes stays withheld: each phase stops part-way.
    let last_delta = |h: &picket_bundle::head::Head, n: u32| {
        format!("blobs/{}", h.cold_shard(n).unwrap().deltas.last().unwrap().blake3)
    };
    let held2 = last_delta(&h2, *c2.last().unwrap());
    let held3 = last_delta(&h3, *c3.last().unwrap());
    let id1 = publish(&core, &b1.head, &b1.blobs);
    let cfg1 = core.set_config(&config(&up, json!({"b": id1})));
    let mut t = tuning(&d, true);
    // The revert off holds the step state a failed attempt leaves (a leftover, #153 §3.7) to check it.
    t.bundles.revert = false;
    let r = start(&d, t).await;
    wait_live(&r, &cfg1).await;
    wait_head(&r, "b", &id1).await;
    assert_eq!(cold_depth(&r, "b"), 0);

    let stuck_at = |id: &str, n: u32| {
        let (id, part) = (
            picket_api::ids::short_id(id).to_owned(),
            format!("cold_shards/{n}"),
        );
        let core = &core;
        move || {
            events(core, "activation_failed")
                .iter()
                .any(|e| e["bundle"] == "b" && e["head"] == id.as_str() && e["part"] == part.as_str())
        }
    };
    let id2 = publish(&core, &h2, &s2);
    core.with(|s| s.unavailable.insert(held2.clone()));
    let cfg2 = core.set_config(&config(&up, json!({"b": id2})));
    core.changed(&cfg2);
    assert!(
        wait_until(T, stuck_at(&id2, *c2.last().unwrap())).await,
        "the first phase stops part-way: {:#?}",
        events(&core, "activation_failed")
    );
    assert_eq!(
        cold_depth(&r, "b"),
        1,
        "the first phase keeps the version it started from"
    );

    let id3 = publish(&core, &h3, &s3);
    core.with(|s| {
        s.unavailable.remove(&held2);
        s.unavailable.insert(held3.clone());
    });
    let cfg3 = core.set_config(&config(&up, json!({"b": id3})));
    core.changed(&cfg3);
    assert!(
        wait_until(T, stuck_at(&id3, *c3.last().unwrap())).await,
        "the second phase stops part-way: {:#?}",
        events(&core, "activation_failed")
    );
    {
        use picket_bundle::matcher::Cold;
        let b = r.edge.active().bundles.get("b").cloned().unwrap();
        let Cold::Loaded(c) = b.cold() else {
            panic!("the cold part is loaded")
        };
        assert!(
            c.shards()
                .iter()
                .any(|s| s.number == c3[0] && *s.head == *id3 && s.seq() == 2),
            "the second phase swapped shard {} before it stopped",
            c3[0]
        );
    }
    assert_eq!(cold_depth(&r, "b"), 1, "one previous half, not one per phase");
    for i in [0, 30] {
        assert!(blocked(&r, &format!("c{i}.cold")).await, "c{i}.cold");
    }

    core.with(|s| s.unavailable.remove(&held3));
    wait_live(&r, &cfg3).await;
    wait_head(&r, "b", &id3).await;
    assert_eq!(cold_depth(&r, "b"), 0, "settled");
    for i in [0, 30, 50, 63, 79] {
        assert!(blocked(&r, &format!("c{i}.cold")).await, "c{i}.cold");
    }
    r.shutdown().await;
}

/// A merge after an activation that stopped part-way: a record names the version whose half still
/// blocks a dropped name, not the one the interrupted activation moved the other shard to.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cold_merge_after_an_interrupted_activation_names_the_version_still_serving() {
    use picket_api::logs::ColdShardVersion;
    use picket_bundle::hash::KeyHash;
    use picket_bundle::shard_dir::ShardDir;
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let p = cold_if(&["cold"]);
    let lines = cold_lines(0..48);
    let b1 = build_sharded("b", &str_refs(&lines), Some(&p), 8);
    let dir = ShardDir::new(b1.head.cold_shard_dir.clone()).unwrap();
    let (lo, hi) = dir
        .entries()
        .windows(2)
        .map(|w| (w[0], w[1]))
        .find(|(a, b)| a.prefix_bits == b.prefix_bits && a.sibling_prefix() == Some(b.prefix))
        .expect("two siblings");
    // The second version drops a name of the upper sibling; that shard's delta stays withheld.
    let gone = (0..48)
        .find(|i| {
            let key = picket_rules::name::reverse_dotted(&format!("c{i}.cold"));
            dir.shard_of(KeyHash::of(b1.head.hash_seed, key.as_bytes())) == hi.shard
        })
        .expect("a name in the shard");
    let mut kept = lines.clone();
    kept.remove(gone);
    let (h2, s2, hot2, cold2) = incremental(
        &b1.head,
        &b1.blobs,
        &b1.hot_keys,
        &b1.cold_keys,
        &str_refs(&kept),
        Some(&p),
        1,
    );
    let changed: Vec<u32> = h2
        .cold_shards
        .iter()
        .filter(|r| r.seq == 1)
        .map(|r| r.shard)
        .collect();
    assert_eq!(changed, [hi.shard]);
    // The third merges the siblings and adds a hot name, whose delta stays withheld.
    kept.push("||added.example^".into());
    let (h3, s3, _, cold3) = incremental(&h2, &s2, &hot2, &cold2, &str_refs(&kept), Some(&p), 2);
    let mut next = h3.next_cold_shard;
    let (merged, into) = dir.merge(lo.shard, hi.shard, &mut next).unwrap();
    let (h3, s3) = resharded_cold(&h3, &s3, &cold3, &merged, next);
    let cold_delta = &h2.cold_shard(hi.shard).unwrap().deltas.last().unwrap().blake3;
    let hot = h3
        .shards
        .iter()
        .find(|r| r.seq == 2)
        .expect("a changed hot shard");
    let held2 = format!("blobs/{cold_delta}");
    let held3 = format!("blobs/{}", hot.deltas.last().unwrap().blake3);

    let id1 = publish(&core, &b1.head, &b1.blobs);
    let cfg1 = core.set_config(&config(&up, json!({"b": id1})));
    let mut t = tuning(&d, true);
    // The revert off holds the step state a failed attempt leaves, to check it.
    t.bundles.revert = false;
    let r = start(&d, t).await;
    wait_live(&r, &cfg1).await;
    wait_head(&r, "b", &id1).await;
    let stuck_at = |id: &str, part: String| {
        let (id, core) = (picket_api::ids::short_id(id).to_owned(), &core);
        move || {
            events(core, "activation_failed")
                .iter()
                .any(|e| e["bundle"] == "b" && e["head"] == id.as_str() && e["part"] == part.as_str())
        }
    };
    let id2 = publish(&core, &h2, &s2);
    core.with(|s| s.unavailable.insert(held2.clone()));
    let cfg2 = core.set_config(&config(&up, json!({"b": id2})));
    core.changed(&cfg2);
    assert!(
        wait_until(T, stuck_at(&id2, format!("cold_shards/{}", hi.shard))).await,
        "the second version stops part-way: {:#?}",
        events(&core, "activation_failed")
    );
    let id3 = publish(&core, &h3, &s3);
    core.with(|s| s.unavailable.insert(held3.clone()));
    let cfg3 = core.set_config(&config(&up, json!({"b": id3})));
    core.changed(&cfg3);
    assert!(
        wait_until(T, stuck_at(&id3, format!("shards/{}", hot.shard))).await,
        "the third stops after its cold merge: {:#?}",
        events(&core, "activation_failed")
    );
    let name = format!("c{gone}.cold");
    assert!(
        blocked(&r, &name).await,
        "the first version's half still blocks it"
    );
    let short = |id: &str| picket_api::ids::short_id(id).to_owned();
    match r.edge.active().bundles.get("b").unwrap().versions() {
        BundleVersion::Parts(p) => assert_eq!(
            p.cold_shards[&into.shard.to_string()],
            ColdShardVersion::Moving([short(&id1), short(&id3)])
        ),
        v => panic!("a union lists its parts: {v:?}"),
    }

    core.with(|s| s.unavailable.remove(&held3));
    wait_live(&r, &cfg3).await;
    wait_head(&r, "b", &id3).await;
    let served = r.edge.active().bundles.get("b").unwrap().versions();
    assert_eq!(served, BundleVersion::Plain(short(&id3)), "settled");
    assert!(!blocked(&r, &name).await);
    r.shutdown().await;
}

/// #153 §5.3 (review of step 4a, 6): an edge that keeps no files (the memory-only window after a
/// start with the SSD not passing) applies a long chain in runs, each delta in memory. The
/// allowance holds the deltas fetched into memory, and one overlay of the chain: each run's new
/// overlay replaces the one the run before built. Charged once per run, the overlays of a
/// 30-delta chain would pass the budget many times over, though the shard it builds fits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_long_chain_on_a_memory_only_edge_holds_one_overlay() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let s = ssd(&d);
    write_edge_json(&d.config, Some(&core), json!({"ssd_dir": s.root}));
    s.set(false);
    let names = |n: usize| -> Vec<String> {
        let mut x: u64 = 7;
        (0..n)
            .map(|i| {
                x = x
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                format!("||k{i}-{:012x}.chain.demo^", x >> 16)
            })
            .collect()
    };
    const DELTAS: usize = 30;
    const PER: usize = 100;
    let b0 = build_sharded("b", &str_refs(&names(10)), None, 1 << 20);
    let mut versions = vec![(b0.head.clone(), b0.blobs.clone(), b0.hot_keys.clone())];
    for i in 1..=DELTAS {
        let (h, st, hot, _) = {
            let (ph, ps, phot) = versions.last().unwrap();
            incremental(
                ph,
                ps,
                phot,
                &std::collections::BTreeMap::new(),
                &str_refs(&names(10 + i * PER)),
                None,
                i as u64,
            )
        };
        versions.push((h, st, hot));
    }
    let base_ram = b0.head.shards[0].ram;
    let overlay = |h: &picket_bundle::head::Head| h.shards[0].ram - base_ram;
    let (last, store, _) = versions.last().unwrap();
    assert_eq!(last.shards.len(), 1);
    assert_eq!(last.shards[0].deltas.len(), DELTAS);
    let budget: u64 = 1 << 20;
    let room = budget - hinted_bytes(&b0.head);
    let every_run: u64 = versions.iter().skip(1).map(|(h, _, _)| overlay(h)).sum();
    let r0 = &last.shards[0];
    assert!(
        every_run > room,
        "the overlays of every run ({every_run} bytes) pass the room ({room})"
    );
    assert!(
        overlay(last) + r0.scratch + picket_bundle::alloc::tolerance(r0.ram) + 64 * 1024 < room,
        "the shard fits: {} + {} bytes",
        overlay(last),
        r0.scratch
    );

    let cfg = |id: &str| {
        let mut c = config(&up, json!({"b": id}));
        c["memory"] = json!({"bundle_budget_mib": 1, "overlay_budget_mib": 4});
        c
    };
    let id0 = publish(&core, &b0.head, &b0.blobs);
    let cfg0 = core.set_config(&cfg(&id0));
    let mut t = tuning(&d, true);
    s.tune(&mut t);
    let r = start(&d, t).await;
    wait_live(&r, &cfg0).await;
    wait_head(&r, "b", &id0).await;
    assert_eq!(r.edge.storage.bundles_root(), None);

    let id = publish(&core, last, store);
    let cfg1 = core.set_config(&cfg(&id));
    core.changed(&cfg1);
    wait_live(&r, &cfg1).await;
    wait_head(&r, "b", &id).await;
    assert!(
        !events(&core, "activation_failed")
            .iter()
            .any(|e| e["bundle"] == "b"),
        "{:#?}",
        events(&core, "activation_failed")
    );
    let one = names(10 + DELTAS * PER)[10 + DELTAS * PER - 1]
        .trim_start_matches("||")
        .trim_end_matches('^')
        .to_owned();
    assert!(blocked(&r, &one).await);
    r.shutdown().await;
}

/// A running edge with bundle `b` (one name), and a second head of it with a wildcard: published,
/// and not yet configured. With that head's id and its `patterns.bin` id.
async fn before_a_pattern_change(core: &MockCore, up: &FakeUpstream, d: &Dirs, t: Tuning) -> PatternChange {
    let b1 = build_bundle("b", &["||one.example^"], None);
    let id1 = publish(core, &b1.head, &b1.blobs);
    let cfg1 = core.set_config(&config(up, json!({"b": id1})));
    let r = start(d, t).await;
    wait_live(&r, &cfg1).await;
    wait_head(&r, "b", &id1).await;
    // Its garbage collection would remove a `patterns.bin` a test puts there, and so would the first round
    // that finds all files on the SSD: it clears the copy on the eMMC.
    activation_ended(&r).await;
    r.edge.bundles.follow_locations(&r.edge).await;
    let next = build_bundle("b", &["||one.example^", "||ads*.example^"], None);
    let head = publish(core, &next.head, &next.blobs);
    let patterns = next
        .head
        .segment(picket_bundle::head::PATTERNS)
        .unwrap()
        .to_owned();
    assert!(!blocked(&r, "ads7.example").await);
    PatternChange {
        r,
        bytes: next.blobs[&patterns].clone(),
        head,
        patterns,
    }
}

struct PatternChange {
    r: Running,
    head: String,
    patterns: String,
    bytes: Vec<u8>,
}

impl PatternChange {
    /// Moves the edge to the second head, whose wildcard then blocks.
    async fn activate(&self, core: &MockCore, up: &FakeUpstream) {
        let cfg = core.set_config(&config(up, json!({"b": self.head})));
        core.changed(&cfg);
        wait_live(&self.r, &cfg).await;
        wait_head(&self.r, "b", &self.head).await;
        assert!(blocked(&self.r, "ads7.example").await);
        assert!(blocked(&self.r, "one.example").await);
    }

    fn downloads(&self, core: &MockCore) -> u32 {
        let key = format!("blobs/{}", self.patterns);
        core.with(|s| s.object_gets.get(&key).copied().unwrap_or(0))
    }
}

/// A local `patterns.bin` that can't be read (here a symlink, which is refused) or isn't the right
/// file is fetched from core again and replaced.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bad_local_patterns_file_is_fetched_again_and_replaced() {
    for corrupt in [false, true] {
        let up = FakeUpstream::plain(ok_upstream()).await;
        let core = MockCore::start().await;
        let d = dirs();
        write_edge_json(&d.config, Some(&core), json!({}));
        let c = before_a_pattern_change(&core, &up, &d, tuning(&d, true)).await;
        let blob = d.data.join(format!("bundles/b/blobs/{}", c.patterns));
        if corrupt {
            // Cut short: it fails to parse before its hash is known.
            std::fs::write(&blob, &c.bytes[..c.bytes.len() / 2]).unwrap();
        } else {
            let elsewhere = d.data.join("elsewhere");
            std::fs::write(&elsewhere, &c.bytes).unwrap();
            std::os::unix::fs::symlink(&elsewhere, &blob).unwrap();
        }
        c.activate(&core, &up).await;
        assert_eq!(c.downloads(&core), 1);
        assert!(std::fs::symlink_metadata(&blob).unwrap().is_file());
        assert_eq!(std::fs::read(&blob).unwrap(), c.bytes);
        c.r.shutdown().await;
    }
}

/// The regex that takes its compiler the most stack of those found within Go's limits, on threads with
/// half the usual stack: loaded into a running edge, and again when it starts from disk.
#[test]
fn the_deepest_regex_loads_with_half_the_stack() {
    let regex = format!("/{}a{}[ab][^x]{{20}}c/", "(?:$b".repeat(332), "|$c)?".repeat(332));
    let hit = "a01234567890123456789c.example";
    let b = build_bundle("b", &[&regex], None);
    let test = async move {
        let up = FakeUpstream::plain(ok_upstream()).await;
        let core = MockCore::start().await;
        let d = dirs();
        write_edge_json(&d.config, Some(&core), json!({}));
        let id = publish(&core, &b.head, &b.blobs);
        let cfg = core.set_config(&config(&up, json!({"b": id})));
        for _ in 0..2 {
            let r = start(&d, tuning(&d, true)).await;
            wait_live(&r, &cfg).await;
            wait_head(&r, "b", &id).await;
            assert!(blocked(&r, hit).await);
            assert!(!blocked(&r, "one.example").await);
            r.shutdown().await;
        }
        // The second start read its own copy.
        let patterns = format!("blobs/{}", b.head.segment(picket_bundle::head::PATTERNS).unwrap());
        assert_eq!(core.with(|s| s.object_gets.get(&patterns).copied()), Some(1));
    };
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .thread_stack_size(1 << 20)
        .enable_all()
        .build()
        .unwrap()
        .block_on(async { tokio::spawn(test).await.unwrap() });
}

/// With core unable to give it, a `patterns.bin` that can't be read on the eMMC is loaded from the
/// SSD's copy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreadable_patterns_file_on_the_emmc_leaves_the_ssd_copy() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let s = ssd(&d);
    write_edge_json(&d.config, Some(&core), json!({"ssd_dir": s.root}));
    let mut t = tuning(&d, true);
    s.tune(&mut t);
    let c = before_a_pattern_change(&core, &up, &d, t).await;
    core.with(|s| s.objects.remove(&format!("blobs/{}", c.patterns)));
    let blob = format!("bundles/b/blobs/{}", c.patterns);
    let emmc = d.data.join(&blob);
    std::fs::create_dir_all(emmc.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink("/dev/zero", &emmc).unwrap();
    std::fs::write(s.root.join(&blob), &c.bytes).unwrap();
    c.activate(&core, &up).await;
    c.r.shutdown().await;
}

/// A `patterns.bin` found only on the eMMC is loaded from there and also kept on the SSD, where
/// the bundle's other files are.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn patterns_found_on_the_emmc_are_kept_on_the_ssd() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let s = ssd(&d);
    write_edge_json(&d.config, Some(&core), json!({"ssd_dir": s.root}));
    let mut t = tuning(&d, true);
    s.tune(&mut t);
    let c = before_a_pattern_change(&core, &up, &d, t).await;
    let blob = format!("bundles/b/blobs/{}", c.patterns);
    let emmc = d.data.join(&blob);
    std::fs::create_dir_all(emmc.parent().unwrap()).unwrap();
    std::fs::write(&emmc, &c.bytes).unwrap();
    c.activate(&core, &up).await;
    assert_eq!(c.downloads(&core), 0);
    assert_eq!(std::fs::read(s.root.join(&blob)).unwrap(), c.bytes);
    c.r.shutdown().await;
}

/// An edge that keeps no files (the start window, with the SSD not passing) loads patterns from
/// memory.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn patterns_load_on_a_memory_only_edge() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let s = ssd(&d);
    write_edge_json(&d.config, Some(&core), json!({"ssd_dir": s.root}));
    s.set(false);
    let mut t = tuning(&d, true);
    s.tune(&mut t);
    let c = before_a_pattern_change(&core, &up, &d, t).await;
    c.activate(&core, &up).await;
    assert_eq!(c.r.edge.storage.bundles_root(), None);
    c.r.shutdown().await;
}

/// #153 step 0 with bundles.md §6 "Activation" and edge.md §17: the shards a step swaps at once
/// (here nearly the whole hot part: the same rules split finer and numbered from 1 again) are
/// resident beside the shards they replace until those are freed. The budget check counts both:
/// under a `bundle_budget_mib` that holds either hot part but not the two, the step fails at
/// stage `budget` naming the peak, and the running shards keep serving under their directory; a
/// budget that holds the peak lets the same head through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shards_swapped_at_once_count_the_shards_they_replace() {
    use picket_rules::matcher::BundlePurpose;
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let rules = spread("g", 7, 45_000);
    let b1 = built("b", BundlePurpose::Block, &rules, 6_000);
    let b2 = built("b", BundlePurpose::Block, &rules, 3_000);
    let (d1, d2) = (b1.head.dir().unwrap(), b2.head.dir().unwrap());
    let kept = d2.entries().iter().filter(|e| d1.entries().contains(e)).count();
    assert!(
        kept * 4 < d2.entries().len(),
        "nearly every shard swaps at once: {kept} of {} entries kept",
        d2.entries().len()
    );
    let cfg = |id: &str, budget_mib: u32| {
        let mut c = config(&up, json!({"b": id}));
        c["memory"] = json!({"bundle_budget_mib": budget_mib, "overlay_budget_mib": 4});
        c
    };
    let name = rules[7].trim_start_matches("||").trim_end_matches('^').to_owned();
    let id1 = publish(&core, &b1.head, &b1.blobs);
    let cfg1 = core.set_config(&cfg(&id1, 1));
    let r = start(&d, tuning(&d, true)).await;
    wait_live(&r, &cfg1).await;
    wait_head(&r, "b", &id1).await;
    let m1 = r.edge.active().bundles.get("b").unwrap().memory_usage();
    assert!(blocked(&r, &name).await);

    let id2 = publish(&core, &b2.head, &b2.blobs);
    let cfg2 = core.set_config(&cfg(&id2, 1));
    core.changed(&cfg2);
    let failures = || {
        events(&core, "activation_failed")
            .into_iter()
            .filter(|e| e["bundle"] == "b")
            .collect::<Vec<_>>()
    };
    assert!(
        wait_until(T, || !failures().is_empty()).await,
        "the group is refused"
    );
    let f = failures();
    assert_eq!(f[0]["stage"], "budget", "{f:#?}");
    let reason = f[0]["reason"].as_str().unwrap();
    assert!(
        reason.contains("would peak at") && reason.contains("under Memory, raise Bundles (MiB) to at least"),
        "{reason}"
    );
    let served = r.edge.active().bundles.get("b").cloned().unwrap();
    assert_eq!(
        served.hot_dir(),
        &d1,
        "the running shards serve, under their directory"
    );
    drop(served);
    assert_eq!(r.edge.active().object_id.as_deref(), Some(cfg1.as_str()));
    assert!(blocked(&r, &name).await);

    // A budget that holds both hot parts.
    let cfg3 = core.set_config(&cfg(&id2, 8));
    core.changed(&cfg3);
    wait_live(&r, &cfg3).await;
    wait_head(&r, "b", &id2).await;
    let served = r.edge.active().bundles.get("b").cloned().unwrap();
    assert_eq!(served.hot_dir().entries(), b2.head.shard_dir.as_slice());
    let m2 = served.memory_usage();
    drop(served);
    // Either hot part alone fits the budget the step was refused under.
    assert!(
        m1 <= 1 << 20 && m2 <= 1 << 20 && m1 + m2 > 1 << 20,
        "{m1} and {m2} bytes"
    );
    assert!(blocked(&r, &name).await);
    r.shutdown().await;
}

/// build-and-test.md §5 "queries held across back-to-back swaps" (bundles.md §6 Activation: the
/// old part is freed when the last in-flight query drops it, and the next swap waits until it is
/// freed). A query held in a slow lookup keeps the state it loaded, hence the replaced shard,
/// alive; the second of two back-to-back hot swaps waits for it however long it takes (well past
/// the 2 s the edge used to wait), queries keep being answered meanwhile, and the held query
/// answers from the versions it started with.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn queries_held_across_back_to_back_swaps() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    // A lookup that holds `held.example` until the test lets it go.
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let entered = Arc::new(AtomicBool::new(false));
    let (g, en) = (Arc::clone(&gate), Arc::clone(&entered));
    let module = picket_lookup::testkit::ScriptedModule::new("scripted", move |_cfg, name, _n| {
        let (g, en) = (Arc::clone(&g), Arc::clone(&en));
        Box::pin(async move {
            if name == "held.example" {
                en.store(true, Ordering::SeqCst);
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "test synchronization channel where peer may already have exited"
                )]
                let _ = g.acquire().await;
            }
            Ok(picket_lookup::Answer {
                verdict: picket_lookup::Verdict::Clean,
                detail: None,
            })
        })
    });
    let mut reg = picket_lookup::Registry::empty();
    reg.insert(module);
    // v1: several hot shards; v2 adds keys to at least two of them, rebuilt (two hot swaps).
    let v1: Vec<String> = (0..20).map(|i| format!("||k{i}.example^")).collect();
    let v1: Vec<&str> = v1.iter().map(String::as_str).collect();
    let b1 = build_sharded("b", &v1, None, 16);
    assert!(b1.head.shards.len() >= 2, "several hot shards");
    let id1 = publish(&core, &b1.head, &b1.blobs);
    let mut v2: Vec<String> = v1.iter().map(ToString::to_string).collect();
    v2.extend((0..8).map(|i| format!("||n{i}.example^")));
    let v2: Vec<&str> = v2.iter().map(String::as_str).collect();
    let b2 = build_sharded("b", &v2, None, 16);
    assert_eq!(b2.head.shard_dir, b1.head.shard_dir, "each shard swaps alone");
    let (h2, s2) = (b2.head, b2.blobs);
    let bases = b1.head.shards.iter().zip(&h2.shards);
    let changed: Vec<u32> = bases
        .filter(|(o, n)| o.base != n.base)
        .map(|(_, n)| n.shard)
        .collect();
    assert!(changed.len() >= 2, "two hot swaps: {changed:?}");
    let id2 = publish(&core, &h2, &s2);
    let cfg = |bundle: &str| {
        let mut c = config(&up, json!({"b": bundle}));
        c["profiles"]["default"]["lookup_providers"] = json!([{"provider": "vp", "timing": "before_answer"}]);
        c["profiles"]["default"]["before_answer_budget_ms"] = 30_000.into();
        c["lookup_providers"] = json!({"vp": {"module": "scripted", "config": {},
            "cache_generation": "0123456789abcdef", "before_answer_timeout_ms": 30_000,
            "after_answer_timeout_ms": 30_000, "fail_mode": "open",
            "scope": {"exclude_bundles": [], "qtypes": ["A", "AAAA"]}}});
        c
    };
    let cfg1 = core.set_config(&cfg(&id1));
    let mut t = tuning(&d, true);
    t.lookup_registry = Some(Arc::new(reg));
    let r = start(&d, t).await;
    wait_live(&r, &cfg1).await;
    wait_head(&r, "b", &id1).await;
    let addr = r.edge.dns.listeners.local_addrs("lan-dns")[0];
    // The held query: in flight, holding the active state it loaded (pipeline.rs).
    let held = tokio::spawn(async move {
        let reply = udp_within(addr, &Q::new("held.example", 1).bytes(), Duration::from_secs(60)).await;
        parse(&reply.expect("the held query is answered"))
    });
    assert!(wait_until(T, || entered.load(Ordering::SeqCst)).await);
    // Back-to-back swaps: the first goes through, the second waits for the held query.
    let edge = Arc::clone(&r.edge);
    let on_v1 = move || {
        let b = edge.active().bundles.get("b").cloned().unwrap();
        b.hot_shards()
            .iter()
            .filter(|s| changed.contains(&s.number) && *s.head == *id1)
            .count()
    };
    let n = on_v1();
    let cfg2 = core.set_config(&cfg(&id2));
    core.changed(&cfg2);
    assert!(wait_until(T, || on_v1() == n - 1).await, "the first hot swap");
    let first = std::time::Instant::now();
    while first.elapsed() < Duration::from_secs(4) {
        assert_eq!(
            on_v1(),
            n - 1,
            "the next swap waits until the replaced shard is freed"
        );
        assert!(blocked(&r, "k1.example").await, "queries are answered meanwhile");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    gate.add_permits(1);
    let m = held.await.unwrap();
    assert_eq!(m.rcode, 0);
    assert_eq!(m.answers.len(), 1, "the held query answers");
    wait_head(&r, "b", &id2).await;
    assert!(blocked(&r, "n7.example").await, "v2 is live");
    // The held query logged the versions it loaded: v1 whole.
    let short1 = picket_api::ids::short_id(&b1.head_blob.id).to_owned();
    assert!(
        wait_until(T, || core.with(|s| s.logs.iter().any(|l| l["t"] == "q"
            && l["qname"] == "held.example"
            && l["versions"]["bundles"]["b"] == short1.as_str())))
        .await,
        "{:?}",
        core.with(|s| s
            .logs
            .iter()
            .filter(|l| l["qname"] == "held.example")
            .cloned()
            .collect::<Vec<_>>())
    );
    r.shutdown().await;
}

/// One snapshot per query (#153 §3.6): a query whose sync lookup is in flight when a config with
/// a new provider definition (another `cache_generation` and config) goes live decides with the
/// provider as its snapshot held it: the old definition's call answers it (a Block), with no
/// restart under the new one, and isn't stored. The next query runs under the new definition.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_query_held_across_a_config_swap_decides_with_its_snapshots_provider() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    // Answers by its config's `verdict`, holding `held.example` until the test lets it go.
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let entered = Arc::new(AtomicBool::new(false));
    let (g, en) = (Arc::clone(&gate), Arc::clone(&entered));
    let module = picket_lookup::testkit::ScriptedModule::new("scripted", move |cfg, name, _n| {
        let (g, en) = (Arc::clone(&g), Arc::clone(&en));
        Box::pin(async move {
            if name == "held.example" && !en.swap(true, Ordering::SeqCst) {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "test gate barrier; semaphore drop releases waiter on shutdown"
                )]
                let _ = g.acquire().await;
            }
            Ok(picket_lookup::Answer {
                verdict: if cfg["verdict"] == "block" {
                    picket_lookup::Verdict::Block {
                        score: None,
                        reason: "listed".into(),
                    }
                } else {
                    picket_lookup::Verdict::Clean
                },
                detail: None,
            })
        })
    });
    let mut reg = picket_lookup::Registry::empty();
    reg.insert(module.clone());
    let cfg = |verdict: &str, generation: &str| {
        let mut c = lookup_config(&up, json!({}));
        c["profiles"]["default"]["before_answer_budget_ms"] = 30_000.into();
        c["lookup_providers"]["vp"]["config"] = json!({"verdict": verdict});
        c["lookup_providers"]["vp"]["cache_generation"] = generation.into();
        c["lookup_providers"]["vp"]["before_answer_timeout_ms"] = 30_000.into();
        c["lookup_providers"]["vp"]["after_answer_timeout_ms"] = 30_000.into();
        c
    };
    let cfg1 = core.set_config(&cfg("block", "0123456789abcdef"));
    let mut t = tuning(&d, true);
    t.lookup_registry = Some(Arc::new(reg));
    let r = start(&d, t).await;
    wait_live(&r, &cfg1).await;
    let addr = r.edge.dns.listeners.local_addrs("lan-dns")[0];
    let held = tokio::spawn(async move {
        let reply = udp_within(addr, &Q::new("held.example", 1).bytes(), Duration::from_secs(60)).await;
        parse(&reply.expect("the held query is answered"))
    });
    assert!(wait_until(T, || entered.load(Ordering::SeqCst)).await);
    let cfg2 = core.set_config(&cfg("clean", "fedcba9876543210"));
    core.changed(&cfg2);
    wait_live(&r, &cfg2).await;
    gate.add_permits(1);
    let m = held.await.unwrap();
    assert!(
        m.rcode == 3 && m.ede_codes().contains(&15),
        "blocked by the call its snapshot's provider made: {m:?}"
    );
    assert_eq!(module.calls(), 1, "no restart under the new definition");
    assert!(
        !blocked(&r, "held.example").await,
        "the new definition's call, the old one not stored"
    );
    assert_eq!(module.calls(), 2);
    r.shutdown().await;
}

/// #44: only providers a profile attaches `before_answer` get a client and a verdict set, whatever else
/// the config lists; providers of one module share its instance, and the last one to go
/// releases it, its client and its set; attaching a provider again builds them anew.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_sync_attached_providers_run_and_the_last_one_releases_its_module() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let generation = "0123456789abcdef";
    let mut sets = serde_json::Map::new();
    for p in ["vp", "vq", "spare", "later"] {
        let (h, s) = verdict_set(p, generation, &[(&format!("{p}.example"), VerdictKind::Block)]);
        sets.insert(p.to_owned(), publish_set(&core, &h, &s).into());
    }
    // Every provider listed with its verdict set; `attach` names the ones attached sync, and
    // `later` is attached async only.
    let cfg_with = |attach: &[&str]| {
        let mut c = lookup_config(&up, Value::Object(sets.clone()));
        let def = c["lookup_providers"]["vp"].clone();
        for p in ["vq", "spare", "later"] {
            c["lookup_providers"][p] = def.clone();
        }
        let mut atts: Vec<Value> = attach
            .iter()
            .map(|p| json!({"provider": p, "timing": "before_answer"}))
            .collect();
        atts.push(json!({"provider": "later", "timing": "after_answer"}));
        c["profiles"]["default"]["lookup_providers"] = atts.into();
        for p in ["vp", "vq", "spare", "later"] {
            c["lookup_providers"][p]["module"] = "counted".into();
        }
        c
    };
    let counters = Arc::new(picket_lookup::testkit::ModuleCounters::default());
    let mut reg = picket_lookup::Registry::empty();
    reg.insert_factory(
        "counted",
        picket_lookup::testkit::CountedModule::factory(1 << 20, Arc::clone(&counters)),
    );
    let reg = Arc::new(reg);
    let mut t = tuning(&d, true);
    t.lookup_registry = Some(Arc::clone(&reg));
    let r = start(&d, t).await;
    let edge = Arc::clone(&r.edge);
    let sets_held = || {
        let mut v: Vec<String> = picket_edge::report::have(&edge)
            .verdict_sets
            .into_keys()
            .collect();
        v.sort();
        v
    };
    let addr = || *edge.dns.listeners.local_addrs("lan-dns").first().unwrap();
    let blocked_by = async |p: &str| {
        udp_q(addr(), &Q::new(&format!("{p}.example"), 1))
            .await
            .ede()
            .first()
            .is_some_and(|e| e.1.starts_with(&format!("lookup={p} verdict=block")))
    };
    let goes_live = async |c: Value| {
        let id = core.set_config(&c);
        core.changed(&id);
        wait_live(&r, &id).await;
        assert!(
            wait_until(T, || edge
                .active()
                .versions
                .as_ref()
                .is_some_and(|v| v.not_loaded.is_empty()))
            .await,
            "{:?}",
            edge.active().versions
        );
    };

    // vp attached: one client, one module, one set; `spare` and `later` (async) get nothing.
    goes_live(cfg_with(&["vp"])).await;
    assert_eq!(edge.dns.lookups.ids(), ["vp"]);
    assert_eq!(counters.get(), (1, 0));
    assert_eq!(sets_held(), ["vp"]);
    assert!(blocked_by("vp").await, "vp's set answers");
    for p in ["spare", "later"] {
        assert_eq!(
            core.with(|s| s
                .object_gets
                .keys()
                .filter(|k| k.contains(&format!("verdict-sets/{p}/")))
                .count()),
            0,
            "{p}'s set fetched"
        );
        assert!(
            !d.data.join(format!("verdicts/{p}")).exists(),
            "{p}'s set on disk"
        );
    }

    // vq joins: it shares vp's module.
    goes_live(cfg_with(&["vp", "vq"])).await;
    assert_eq!(edge.dns.lookups.ids(), ["vp", "vq"]);
    assert_eq!(counters.get(), (1, 0), "one shared instance");
    assert_eq!(sets_held(), ["vp", "vq"]);
    assert!(blocked_by("vq").await);

    // vp goes async: vq keeps the module; vp's client and set go.
    goes_live(cfg_with(&["vq"])).await;
    assert_eq!(edge.dns.lookups.ids(), ["vq"]);
    assert_eq!(counters.get(), (1, 0));
    assert!(wait_until(T, || sets_held() == ["vq"]).await, "{:?}", sets_held());

    // None attached: the module is dropped once nothing holds it, and the sets go.
    goes_live(cfg_with(&[])).await;
    assert!(edge.dns.lookups.ids().is_empty());
    assert!(
        wait_until(T, || counters.get() == (1, 1)).await,
        "module released"
    );
    assert!(!reg.is_live("counted"));
    assert!(
        wait_until(T, || sets_held().is_empty()).await,
        "{:?}",
        sets_held()
    );
    assert!(!blocked_by("vq").await);
    let totals = edge.dns.lookups.metrics();
    assert!(
        totals.contains_key("vp") && totals.contains_key("vq"),
        "running totals kept"
    );

    // vp again: a new instance, client and set.
    goes_live(cfg_with(&["vp"])).await;
    assert_eq!(counters.get(), (2, 1));
    assert_eq!(edge.dns.lookups.ids(), ["vp"]);
    assert!(blocked_by("vp").await);

    // An activation under way has moved the client on, but queries still run the old publication:
    // the heartbeat names the generation they run, so core doesn't take a flush as confirmed yet.
    let mut flushed = cfg_with(&["vp"]);
    flushed["lookup_providers"]["vp"]["cache_generation"] = "fedcba9876543210".into();
    edge.dns
        .lookups
        .configure(&serde_json::from_value(flushed).unwrap());
    let client = edge.dns.lookups.get("vp").unwrap();
    assert_eq!(&*client.generation(), "fedcba9876543210");
    // The follower may publish once more after the config is live, which takes this new state along (an
    // activation holds the lock it needs, this test doesn't): then queries run the new generation.
    let queries_run = || {
        let active = edge.active();
        active.services.lookup("vp").unwrap().generation().to_string()
    };
    let before = queries_run();
    let beat = picket_edge::report::heartbeat(&edge, &mut Default::default()).await;
    let reported = beat.metrics.lookups["vp"].cache_generation.clone().unwrap();
    assert!(
        [before.clone(), queries_run()].contains(&reported),
        "reported {reported}, queries ran {before}"
    );
    r.shutdown().await;
}

// ---------------------------------------------------------------------------------------------
// Cold reads under a failing drive (#120)

/// The reason of bundle `b`'s `cold_unchecked` condition, if it holds.
fn cold_reason(r: &Running, b: &str) -> Option<String> {
    r.edge
        .conditions
        .snapshot()
        .into_iter()
        .find(|c| c.kind == "cold_unchecked" && c.key.as_deref() == Some(b))
        .and_then(|c| c.detail)
        .and_then(|d| d["reason"].as_str().map(str::to_owned))
}

/// An edge running bundle `b` with `cold.example` (and its subdomains) in the cold part.
/// Returns it with the cold page file's id and path.
async fn cold_edge(
    d: &Dirs,
    core: &MockCore,
    up: &FakeUpstream,
    tune: impl FnOnce(&mut Tuning),
) -> (Running, String, PathBuf) {
    write_edge_json(&d.config, Some(core), json!({}));
    let p1 = cold_if(&["cold"]);
    let b1 = build_bundle("b", &["||hot.example^", "||cold.example^"], Some(&p1));
    let id1 = publish(core, &b1.head, &b1.blobs);
    let cfg_id = core.set_config(&config(up, json!({"b": id1})));
    let mut t = tuning(d, true);
    t.dns.cold_hold = Duration::from_millis(1500);
    // A lookup that runs out of time under load can't check its name either, but asks for no repair.
    t.dns.cold_budget = T;
    tune(&mut t);
    let r = start(d, t).await;
    wait_live(&r, &cfg_id).await;
    wait_head(&r, "b", &id1).await;
    // The activation has ended, its garbage collection included: page files a test registers
    // from here on aren't forgotten by it.
    assert!(wait_until(T, || r.edge.convergence.load().in_progress.is_none()).await);
    // Finish the follower's first placement before a test damages the file. The lookup
    // must find the damage itself for the test to exercise read-triggered recovery.
    r.edge.bundles.follow_locations(&r.edge).await;
    assert!(blocked(&r, "cold.example").await);
    assert_eq!(cold_reason(&r, "b"), None);
    let pf = page_files(&b1.head, &b1.blobs).remove(0);
    let path = d.data.join(format!("bundles/b/cold/{pf}"));
    (r, pf, path)
}

async fn blocked_again(r: &Running, name: &str) -> bool {
    for _ in 0..100 {
        if blocked(r, name).await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

/// The `kind` events, once at least one has reached core.
async fn events_soon(core: &MockCore, kind: &str) -> Vec<Value> {
    assert!(
        wait_until(T, || !events(core, kind).is_empty()).await,
        "a {kind} event"
    );
    events(core, kind)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_page_file_gone_or_cut_short_is_fetched_again_under_the_same_head() {
    for cut_short in [false, true] {
        let up = FakeUpstream::plain(ok_upstream()).await;
        let core = MockCore::start().await;
        let d = dirs();
        let (r, pf, path) = cold_edge(&d, &core, &up, |_| {}).await;
        let gets = || core.with(|s| s.object_gets.get(&format!("blobs/{pf}")).copied().unwrap_or(0));
        assert_eq!(gets(), 1);
        if cut_short {
            let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
            f.set_len(4096).unwrap();
        } else {
            std::fs::remove_file(&path).unwrap();
        }
        // The lookup fails open, visibly: the query's record and the bundle's condition say so.
        assert!(
            !blocked(&r, "cold.example").await,
            "cut_short {cut_short}: fails open"
        );
        assert!(
            wait_until(T, || cold_reason(&r, "b").as_deref() == Some("page_file_bad")).await,
            "cut_short {cut_short}: {:?}",
            cold_reason(&r, "b")
        );
        // Core sees it in the edge's reports.
        assert!(
            wait_until(T, || core.with(|s| s
                .heartbeats
                .iter()
                .any(|h| h.conditions.iter().any(
                    |c| c.kind == "cold_unchecked" && c.key.as_deref() == Some("b")
                ))))
            .await
        );
        // The head didn't change, and the file comes back all the same: one download.
        assert!(
            wait_until(T, || std::fs::read(&path)
                .is_ok_and(|b| picket_api::ids::object_id(&b) == pf))
            .await,
            "cut_short {cut_short}: the page file is back"
        );
        assert!(blocked_again(&r, "cold.example").await, "cut_short {cut_short}");
        assert_eq!(gets(), 2, "cut_short {cut_short}");
        let evs = events_soon(&core, "page_file_refetched").await;
        assert_eq!(evs.len(), 1, "{evs:?}");
        assert_eq!(evs[0]["bundle"], "b");
        assert_eq!(evs[0]["missing"], true);
        // Once lookups are checked again the condition ends.
        assert!(wait_until(T, || cold_reason(&r, "b").is_none()).await);
        r.shutdown().await;
    }
}

/// The directory a page file was placed in is gone while the storage passes its checks (wiped,
/// or a drive replaced). The refetch makes no directory; the bundle's cold part is unloaded and
/// placed again by the follower, the way it was first placed, and lookups are checked again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_page_file_whose_directory_is_gone_is_placed_again_by_the_follower() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let (r, pf, path) = cold_edge(&d, &core, &up, |t| {
        t.bundles.refetch_backoff = (Duration::from_millis(50), Duration::from_millis(100));
    })
    .await;
    let dir = path.parent().unwrap().to_path_buf();
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(!blocked(&r, "cold.example").await, "fails open");
    // The cold part is back, loaded from files fetched anew.
    assert!(
        wait_until(T, || std::fs::read(&path)
            .is_ok_and(|b| picket_api::ids::object_id(&b) == pf))
        .await,
        "the page file is back in its directory"
    );
    assert!(blocked_again(&r, "cold.example").await);
    assert_eq!(
        core.with(|s| s.object_gets.get(&format!("blobs/{pf}")).copied().unwrap_or(0)),
        2,
        "fetched once more, by the placement"
    );
    // Not a refetch into the old place: none was logged.
    assert!(events(&core, "page_file_refetched").is_empty());
    let edge = Arc::clone(&r.edge);
    assert!(
        wait_until(T, || edge
            .active()
            .versions
            .as_ref()
            .is_some_and(|v| v.not_loaded.cold.is_empty()))
        .await,
        "{:?}",
        edge.active().versions
    );
    assert!(wait_until(T, || cold_reason(&r, "b").is_none()).await);
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_inaccessible_directory_keeps_its_cold_bundle_loaded() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let (r, id, path) = cold_edge(&d, &core, &up, |t| {
        t.bundles.refetch_backoff = (Duration::from_secs(60), Duration::from_secs(60));
    })
    .await;
    let cold = path.parent().unwrap();
    let bundle = cold.parent().unwrap();
    let original = std::fs::metadata(bundle).unwrap().permissions();
    std::fs::set_permissions(bundle, std::fs::Permissions::from_mode(0o000)).unwrap();
    let parked = bundle.with_extension("parked");
    if std::fs::metadata(cold).is_ok() {
        // Root bypasses mode bits. Make the directory inaccessible even to root and trigger
        // the same DNS refetch signal while the worker examines the real filesystem.
        std::fs::rename(bundle, &parked).unwrap();
        symlink(bundle, bundle).unwrap();
        let target = path.clone();
        r.edge.bundles.pages.set_read_hook(Some(Arc::new(move |p, read| {
            if p == target {
                Err(std::io::ErrorKind::PermissionDenied.into())
            } else {
                read()
            }
        })));
    }
    assert!(!blocked(&r, "cold.example").await);
    let events = events_soon(&core, "page_file_refetched").await;
    assert_eq!(events[0]["bundle"], "b");
    assert!(wait_until(T, || r.edge.bundles.pages.get(&id).is_some_and(|f| !f.refetching)).await);

    if parked.exists() {
        std::fs::remove_file(bundle).unwrap();
        std::fs::rename(&parked, bundle).unwrap();
        r.edge.bundles.pages.set_read_hook(None);
    }
    std::fs::set_permissions(bundle, original).unwrap();
    assert!(blocked_again(&r, "cold.example").await);
    assert_eq!(core.with(|s| s.object_gets[&format!("blobs/{id}")]), 1);
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inaccessible_shards_leave_refetch_slots_for_other_bundles() {
    check_unrelated_page_repair(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn missing_core_blobs_leave_refetch_slots_for_other_bundles() {
    check_unrelated_page_repair(false).await;
}

async fn check_unrelated_page_repair(inaccessible_directory: bool) {
    use picket_edge::bundles::pages::{MAX_REFETCH_QUEUE, Owner};

    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let (r, id, path) = cold_edge(&d, &core, &up, |t| {
        t.bundles.refetch_backoff = (Duration::from_secs(300), Duration::from_secs(300));
    })
    .await;
    let denied = d.data.join("bundles/denied");
    if inaccessible_directory {
        // Even a privileged runner cannot stat this directory.
        std::os::unix::fs::symlink(&denied, &denied).unwrap();
    } else {
        // The directory is writable, but each requested blob returns 404 from core.
        std::fs::create_dir_all(denied.join("cold")).unwrap();
    }
    let shards: Vec<_> = (0..=MAX_REFETCH_QUEUE)
        .map(|i| picket_api::ids::object_id(&i.to_le_bytes()))
        .collect();
    let manager = &r.edge.bundles;
    for shard in &shards {
        manager.pages.register(
            shard,
            denied.join("cold").join(shard),
            Owner::Bundle("denied".into()),
            Some(8192),
        );
    }
    let attempts = || {
        events(&core, "page_file_refetched")
            .into_iter()
            .filter(|e| e["bundle"] == "denied")
            .count()
    };
    for shard in &shards[..MAX_REFETCH_QUEUE] {
        manager.request_refetch(shard);
    }
    assert!(
        wait_until(T, || attempts() == MAX_REFETCH_QUEUE).await,
        "first 64 shards reached the worker"
    );
    manager.request_refetch(&shards[MAX_REFETCH_QUEUE]);
    let good = std::fs::read(&path).unwrap();
    std::fs::write(&path, vec![0; good.len()]).unwrap();
    assert!(!blocked(&r, "cold.example").await);
    assert!(
        wait_until(T, || std::fs::read(&path).is_ok_and(|bytes| bytes == good)).await,
        "another bundle was repaired during backoff"
    );
    assert!(
        wait_until(T, || {
            attempts() == shards.len()
                && manager
                    .pages
                    .get(&shards[MAX_REFETCH_QUEUE])
                    .is_some_and(|f| !f.refetching)
        })
        .await,
        "the 65th shard also got a slot"
    );
    let attempted_downloads = core.with(|s| {
        shards
            .iter()
            .filter(|shard| s.object_gets.contains_key(&format!("blobs/{shard}")))
            .count()
    });
    assert_eq!(
        attempted_downloads,
        if inaccessible_directory { 0 } else { shards.len() }
    );
    assert!(blocked_again(&r, "cold.example").await);
    assert_eq!(core.with(|s| s.object_gets[&format!("blobs/{id}")]), 2);
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_download_recovers_without_another_read() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let (r, id, path) = cold_edge(&d, &core, &up, |_| {}).await;
    let key = format!("blobs/{id}");
    let good = core.with(|s| s.objects.remove(&key).unwrap());
    std::fs::remove_file(&path).unwrap();
    assert!(!blocked(&r, "cold.example").await);
    assert!(wait_until(T, || core.with(|s| s.object_gets[&key] >= 2)).await);
    core.with(|s| s.objects.insert(key, good.clone()));
    assert!(wait_until(T, || std::fs::read(&path).is_ok_and(|bytes| bytes == good)).await);
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_inaccessible_directory_is_reported_after_a_fetch_deferral() {
    use picket_edge::bundles::pages::Owner;
    use std::os::unix::fs::symlink;

    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let (r, _, _) = cold_edge(&d, &core, &up, |_| {}).await;
    let id = picket_api::ids::object_id(b"absent from core");
    let alias = d.data.join("episode");
    symlink(&d.data, &alias).unwrap();
    r.edge
        .bundles
        .pages
        .register(&id, alias.join(&id), Owner::Bundle("episode".into()), Some(8192));
    r.edge.bundles.request_refetch(&id);
    assert!(
        wait_until(T, || core
            .with(|s| s.object_gets.contains_key(&format!("blobs/{id}"))))
        .await
    );

    // Atomically make the directory unreadable even to root before the next retry.
    let replacement = d.data.join("unreadable");
    symlink(&alias, &replacement).unwrap();
    std::fs::rename(replacement, alias).unwrap();
    // The first (404) attempt reported a missing file. The separate directory failure also
    // needs a warning, even though this same file already had a fetch backoff.
    assert!(
        wait_until(T, || events(&core, "page_file_refetched")
            .iter()
            .any(|e| e["bundle"] == "episode" && e.get("missing").is_none()))
        .await
    );
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreadable_page_survives_a_failed_replacement() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let (r, id, path) = cold_edge(&d, &core, &up, |t| {
        t.bundles.refetch_backoff = (Duration::from_millis(500), Duration::from_secs(1));
    })
    .await;
    let key = format!("blobs/{id}");
    // Establish a successful refetch before access fails, so the worker remembers Done.
    std::fs::remove_file(&path).unwrap();
    assert!(!blocked(&r, "cold.example").await);
    assert!(blocked_again(&r, "cold.example").await);
    core.with(|s| s.objects.remove(&key));
    let original = std::fs::metadata(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
    let parked = path.with_extension("parked");
    if std::fs::File::open(&path).is_ok() {
        // Privileged test runners bypass mode bits. Keep a directory entry that cannot be
        // hashed and inject the same access error on the DNS read.
        std::fs::rename(&path, &parked).unwrap();
        symlink(&path, &path).unwrap();
        let target = path.clone();
        r.edge.bundles.pages.set_read_hook(Some(Arc::new(move |p, read| {
            if p == target {
                Err(std::io::ErrorKind::PermissionDenied.into())
            } else {
                read()
            }
        })));
    }
    let entry = std::fs::symlink_metadata(&path).unwrap().ino();
    let gets = || core.with(|s| s.object_gets.get(&key).copied().unwrap_or(0));
    let before = gets();
    // A request is dropped while the worker still ends the first repair, and ignored for the backoff
    // after one that came late from a read during it. The next lookup asks again.
    let requested = async {
        loop {
            assert!(!blocked(&r, "cold.example").await);
            if wait_until(Duration::from_millis(100), || gets() > before).await {
                break;
            }
        }
    };
    assert!(
        tokio::time::timeout(T, requested).await.is_ok(),
        "the worker requested the unavailable blob"
    );
    assert_eq!(std::fs::symlink_metadata(&path).unwrap().ino(), entry);
    let fetch =
        picket_edge::bundles::store::ensure_page_file(&r.edge, &path, &id, &key, Some(original.len()), false)
            .await;
    assert!(fetch.is_err());
    assert_eq!(std::fs::symlink_metadata(&path).unwrap().ino(), entry);
    if parked.exists() {
        std::fs::rename(&parked, &path).unwrap();
        r.edge.bundles.pages.set_read_hook(None);
    }
    std::fs::set_permissions(&path, original.permissions()).unwrap();
    assert!(blocked_again(&r, "cold.example").await);
    assert_eq!(std::fs::metadata(&path).unwrap().ino(), original.ino());
    // After the failed replacement, the retry sees intact bytes. A later request beyond
    // its first intact backoff reports still_bad exactly once, on that second intact check.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        events(&core, "page_file_refetched")
            .iter()
            .all(|e| e["still_bad"] != true)
    );
    r.edge.bundles.request_refetch(&id);
    assert!(
        wait_until(T, || events(&core, "page_file_refetched")
            .iter()
            .any(|e| e["still_bad"] == true))
        .await
    );
    r.shutdown().await;
}

/// A lookup that failed during a repair may ask for one only after it. The file is whole by then, and
/// isn't called bad before a second look.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_request_after_a_repair_does_not_call_the_file_bad() {
    use picket_edge::bundles::pages::Owner;

    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let (r, id, path) = cold_edge(&d, &core, &up, |_| {}).await;
    let refetched = |bundle: &str| {
        events(&core, "page_file_refetched")
            .into_iter()
            .filter(|e| e["bundle"] == bundle)
            .collect::<Vec<_>>()
    };
    // The worker takes one request after the other and reports a file that core lacks: once such a
    // report is in, the requests before it are done, and so are their events.
    let done_before = async |name: &str| {
        let absent = picket_api::ids::object_id(name.as_bytes());
        let at = path.with_file_name(&absent);
        let pages = &r.edge.bundles.pages;
        pages.register(&absent, at, Owner::Bundle(name.into()), Some(8192));
        r.edge.bundles.request_refetch(&absent);
        assert!(wait_until(T, || !refetched(name).is_empty()).await, "{name}");
    };
    let still_bad = || refetched("b").iter().any(|e| e["still_bad"] == true);
    // The test asks in place of the lookups: one of them could ask late too, and so make the first look.
    std::fs::remove_file(&path).unwrap();
    r.edge.bundles.request_refetch(&id);
    done_before("the-repair").await;
    assert!(path.exists(), "repaired");

    r.edge.bundles.request_refetch(&id);
    done_before("the-late-request").await;
    assert!(!still_bad(), "nothing is said at the first look");

    // Requests that go on mean that the file is bad as core serves it.
    assert!(
        wait_until(T, || {
            r.edge.bundles.request_refetch(&id);
            still_bad()
        })
        .await,
        "reported at the second look"
    );
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_page_replacements_download_and_charge_the_file_once() {
    use std::os::unix::fs::PermissionsExt;

    use picket_edge::logs::spool::Loc;

    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let (r, id, path) = cold_edge(&d, &core, &up, |_| {}).await;
    // Keep the core client, but stop the shipper and background writers so disk use is stable.
    let edge = Arc::clone(&r.edge);
    r.shutdown().await;
    let key = format!("blobs/{id}");
    let gets = || core.with(|s| s.object_gets.get(&key).copied().unwrap_or(0));
    let before = gets();
    let good = tokio::fs::read(&path).await.unwrap();
    tokio::fs::write(&path, vec![0xa5; good.len() + 65536])
        .await
        .unwrap();
    tokio::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000))
        .await
        .unwrap();
    edge.storage.recount(edge.storage.ssd_passing());
    let before_bytes = edge.storage.disk.get(Loc::DataDir);
    let repair = || {
        picket_edge::bundles::store::ensure_page_file(&edge, &path, &id, &key, Some(good.len() as u64), false)
    };
    // The storage follower can also discover the damage while a repair is in flight.
    let placement =
        picket_edge::bundles::store::place(&edge, &[], &path, &id, &key, good.len() as u64, false);
    let (first, second, placed) = tokio::join!(repair(), repair(), placement);
    placed.unwrap();
    first.unwrap();
    second.unwrap();
    assert_eq!(gets(), before + 1);
    assert_eq!(tokio::fs::read(&path).await.unwrap(), good);
    let charged = edge.storage.disk.get(Loc::DataDir);
    assert!(charged < before_bytes, "the larger, damaged file released blocks");
    edge.storage.recount(edge.storage.ssd_passing());
    assert_eq!(charged, edge.storage.disk.get(Loc::DataDir));
}

/// A drive that went away for a moment: a read fails as "not there", and by the time the edge
/// looks, the file is back and is the one core names. It is left alone: nothing is deleted and
/// nothing is downloaded, with or without a core to download from.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_that_is_intact_when_looked_at_is_never_deleted() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let (r, pf, path) = cold_edge(&d, &core, &up, |_| {}).await;
    let written = std::fs::metadata(&path).unwrap().modified().unwrap();
    // One read fails as if the file weren't there; the file itself is untouched.
    let fail = Arc::new(std::sync::atomic::AtomicBool::new(true));
    {
        let fail = Arc::clone(&fail);
        r.edge.bundles.pages.set_read_hook(Some(Arc::new(move |_, read| {
            if fail.swap(false, std::sync::atomic::Ordering::SeqCst) {
                Err(std::io::Error::from(std::io::ErrorKind::NotFound))
            } else {
                read()
            }
        })));
    }
    assert!(!blocked(&r, "cold.example").await, "the failed read fails open");
    assert!(blocked_again(&r, "cold.example").await, "the next reads work");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        std::fs::metadata(&path).unwrap().modified().unwrap(),
        written,
        "the file was neither deleted nor written again"
    );
    assert_eq!(
        core.with(|s| s.object_gets.get(&format!("blobs/{pf}")).copied().unwrap_or(0)),
        1,
        "nothing downloaded"
    );
    assert!(events(&core, "page_file_refetched").is_empty());
    r.shutdown().await;
}

/// The bundles query `name` couldn't be checked against, once its record has reached core.
async fn unchecked_in_log(core: &MockCore, name: &str) -> Value {
    let find = || {
        core.with(|s| {
            s.logs
                .iter()
                .find(|l| l["t"] == "q" && l["qname"] == name)
                .cloned()
        })
    };
    assert!(wait_until(T, || find().is_some()).await, "{name} is logged");
    find().unwrap()["cold_unchecked"].clone()
}

/// An edge with an SSD running bundle `b1`, for which the SSD is down at once when it fails.
async fn ssd_edge(
    d: &Dirs,
    core: &MockCore,
    up: &FakeUpstream,
    b1: &picket_bundle::compile::BuiltBundle,
    tune: impl FnOnce(&mut Tuning),
) -> (Running, Ssd) {
    let s = ssd(d);
    write_edge_json(&d.config, Some(core), json!({"ssd_dir": s.root}));
    let id1 = publish(core, &b1.head, &b1.blobs);
    let cfg1 = core.set_config(&config(up, json!({"b": id1})));
    let r = start(d, ssd_tuning(d, &s, tune)).await;
    wait_live(&r, &cfg1).await;
    wait_head(&r, "b", &id1).await;
    assert!(blocked(&r, "cold.example").await);
    (r, s)
}

fn ssd_tuning(d: &Dirs, s: &Ssd, tune: impl FnOnce(&mut Tuning)) -> Tuning {
    let mut t = tuning(d, true);
    s.tune(&mut t);
    t.storage.place.down_after = Duration::ZERO;
    t.bundles.follow_every = Duration::from_millis(100);
    tune(&mut t);
    t
}

/// The drive goes, or comes back, and the edge has noticed.
async fn turn_ssd(r: &Running, s: &Ssd, on: bool) {
    if on {
        s.unhide();
    }
    s.set(on);
    assert!(wait_until(T, || r.edge.storage.ssd_passing() == on).await);
    // Once nothing writes there any more.
    if !on {
        s.hide();
    }
}

fn hot_and_cold_bundle(hot: &str, cold: &str) -> picket_bundle::compile::BuiltBundle {
    let lines = [format!("||{hot}.example^"), format!("||{cold}.example^")];
    build_bundle("b", &[&lines[0], &lines[1]], Some(&cold_if(&["cold"])))
}

/// The `bundles_off_ssd` condition's detail under `key`.
fn off_ssd(r: &Running, key: &str) -> Value {
    let held = r.edge.conditions.snapshot();
    let mut held = held.into_iter();
    let c = held.find(|c| c.kind == "bundles_off_ssd" && c.key.as_deref() == Some(key));
    c.and_then(|c| c.detail).unwrap_or(Value::Null)
}

fn gets(core: &MockCore, id: &str) -> u32 {
    core.with(|c| c.object_gets.get(&format!("blobs/{id}")).copied().unwrap_or(0))
}

/// Core has none of `b`'s files, or has them again.
fn withhold(core: &MockCore, b: &picket_bundle::compile::BuiltBundle, on: bool) {
    let files = b.blobs.keys().map(|id| format!("blobs/{id}"));
    core.with(|c| {
        c.unavailable.clear();
        c.unavailable.extend(files.filter(|_| on));
    });
}

/// #2722: the drive stops answering while a new list is loaded from it. That work is given up, and the
/// list goes live from core and internal storage. The drive is used again once it answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_drive_that_hangs_while_a_list_loads_holds_up_no_change() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let (r, s) = ssd_edge(&d, &core, &up, &hot_and_cold_bundle("hot", "cold"), |t| {
        t.storage.place.back_after = Duration::from_secs(600);
    })
    .await;
    let (release, hung) = std::sync::mpsc::channel::<()>();
    let hung = Arc::new(std::sync::Mutex::new(hung));
    let hangs = Arc::new(std::sync::atomic::AtomicBool::new(false));
    // Until `release` goes, the checks and every read of a page on the SSD wait.
    let (on, root) = (Arc::clone(&hangs), s.root.clone());
    let waits = Arc::clone(&hung);
    r.edge.bundles.pages.set_read_hook(Some(Arc::new(move |p, read| {
        if p.starts_with(&root) {
            on.store(true, std::sync::atomic::Ordering::SeqCst);
            assert!(waits.lock().unwrap().recv().is_err());
        }
        read()
    })));
    let on = Arc::clone(&hangs);
    let check: picket_edge::storage::SsdCheckFn = Arc::new(move || {
        if on.load(std::sync::atomic::Ordering::SeqCst) {
            assert!(hung.lock().unwrap().recv().is_err());
        }
        Ok(())
    });
    let within = |limit| picket_edge::storage::StorageTuning {
        place: picket_edge::place::Limits {
            down_after: Duration::ZERO,
            back_after: Duration::from_secs(600),
            reserve: 0,
            ..Default::default()
        },
        check_limit: limit,
        ssd_check: Some(Arc::clone(&check)),
        ..Default::default()
    };
    r.edge.storage.tune(&within(T));
    let b2 = hot_and_cold_bundle("next", "cold2");
    let id2 = publish(&core, &b2.head, &b2.blobs);
    let cfg2 = core.set_config(&config(&up, json!({"b": id2})));
    core.changed(&cfg2);
    assert!(wait_until(T, || hangs.load(std::sync::atomic::Ordering::SeqCst)).await);
    // Short only now: a check that is late before would move the files to internal storage.
    r.edge.storage.tune(&within(Duration::from_millis(500)));
    s.set(true);
    wait_live(&r, &cfg2).await;
    assert!(blocked_again(&r, "cold2.example").await);
    assert!(blocked(&r, "next.example").await);
    assert!(!r.edge.storage.ssd_passing());
    drop(release);
    assert!(wait_until(T, || r.edge.storage.ssd_passing()).await);
    r.shutdown().await;
}

/// #2722: work that was given up deletes a file late, which a newer change needs again, and puts an old
/// record in place. The SSD takes nothing until then, so the follower finds both and makes them good.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_ends_late_on_the_drive_is_made_good_before_it_is_used() {
    use picket_edge::storage::{SsdFailure, StorageTuning};

    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let one = hot_and_cold_bundle("hot", "cold");
    let (r, s) = ssd_edge(&d, &core, &up, &one, |_| {}).await;
    let two = hot_and_cold_bundle("next", "cold2");
    let id = publish(&core, &two.head, &two.blobs);
    let cfg = core.set_config(&config(&up, json!({"b": id})));
    core.changed(&cfg);
    wait_live(&r, &cfg).await;

    // The clean-up has seen that nobody gave it up, and hangs at the delete itself.
    let file = page_files(&one.head, &one.blobs).remove(0);
    let file = s.root.join("bundles/b/cold").join(file);
    assert!(file.exists(), "the head before stays as the fallback");
    let (release, hung) = std::sync::mpsc::channel::<()>();
    let (edge, gone) = (Arc::clone(&r.edge), file.clone());
    let record = s.root.join("bundles/active.json");
    let old = std::fs::read(&record).unwrap();
    let (began, begins) = tokio::sync::oneshot::channel();
    let sweep = tokio::spawn(async move {
        let delete = move |_: &picket_edge::ssd_jobs::Turn| {
            began.send(()).unwrap();
            assert!(hung.recv().is_err());
            std::fs::remove_file(gone).unwrap();
            std::fs::write(record, old).unwrap();
        };
        let paths = [edge.storage.ssd.as_ref().unwrap().root.as_path()];
        edge.storage.on_disk(&paths, (), delete).await
    });
    let check = |r: Result<(), SsdFailure>| StorageTuning {
        place: picket_edge::place::Limits {
            down_after: Duration::ZERO,
            back_after: Duration::ZERO,
            reserve: 0,
            ..Default::default()
        },
        ssd_check: Some(Arc::new(move || r)),
        ..Default::default()
    };
    begins.await.unwrap();
    r.edge.storage.tune(&check(Err(SsdFailure::Stalled)));
    s.set(true);
    assert!(sweep.await.unwrap().is_err(), "given up");

    // The first list again, from core and internal storage. The drive could pass, but isn't used yet.
    r.edge.storage.tune(&check(Ok(())));
    let cfg = core.set_config(&config(&up, json!({"b": one.head_blob.id})));
    core.changed(&cfg);
    wait_live(&r, &cfg).await;
    s.set(true);
    assert!(blocked_again(&r, "cold.example").await);
    assert!(!r.edge.storage.ssd_passing());
    drop(release);
    assert!(wait_until(T, || r.edge.storage.ssd_passing()).await);
    assert!(
        wait_until(T, || !d.data.join("bundles").exists()).await,
        "all is on the SSD"
    );
    assert!(file.exists());
    let saved = picket_edge::bundles::record::Record::load(&s.root.join("bundles")).unwrap();
    assert_eq!(saved, r.edge.bundles.record());
    r.shutdown().await;

    write_edge_json(&d.config, None, json!({"ssd_dir": s.root}));
    drop(core);
    let r = start(&d, ssd_tuning(&d, &s, |_| {})).await;
    assert!(blocked_again(&r, "cold.example").await);
    r.shutdown().await;
}

/// Work on `file` on the SSD is given up twice, and the drive passes its checks again after each time.
async fn hang_twice(r: &Running, s: &Ssd, file: &Path) {
    use picket_edge::storage::{SsdFailure, StorageTuning};

    let checks = async |answer: Result<(), SsdFailure>| {
        r.edge.storage.tune(&StorageTuning {
            ssd_check: Some(Arc::new(move || answer)),
            ..Default::default()
        });
        s.set(true);
        assert!(wait_until(T, || r.edge.storage.ssd_passing() == answer.is_ok()).await);
    };
    for _ in 0..2 {
        let (release, hung) = std::sync::mpsc::channel::<()>();
        let (began, begins) = tokio::sync::oneshot::channel();
        let (edge, path) = (Arc::clone(&r.edge), file.to_owned());
        let read = tokio::spawn(async move {
            let read = move |_: &picket_edge::ssd_jobs::Turn| {
                began.send(()).unwrap();
                assert!(hung.recv().is_err());
            };
            edge.storage.on_disk(&[&path], (), read).await
        });
        begins.await.unwrap();
        checks(Err(SsdFailure::Stalled)).await;
        assert!(read.await.unwrap().is_err());
        drop(release);
        checks(Ok(())).await;
    }
}

/// #2722: a file whose reading was given up twice comes from core. If core doesn't have it, the next try
/// reads the drive's again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_that_was_given_up_twice_comes_from_core() {
    use std::os::unix::fs::MetadataExt;

    use picket_edge::bundles::store;

    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let (r, s) = ssd_edge(&d, &core, &up, &hot_and_cold_bundle("hot", "cold"), |_| {}).await;
    // A file that no list names, so that the follower doesn't read it meanwhile.
    let stored = || !r.edge.state.get().configs.is_empty();
    assert!(wait_until(T, || stored() && r.edge.convergence.load().in_progress.is_none()).await);
    let bytes = vec![7u8; 4096];
    let id = picket_api::ids::object_id(&bytes);
    let (key, file) = (format!("blobs/{id}"), s.root.join("bundles/b/cold").join(&id));
    std::fs::write(&file, &bytes).unwrap();
    core.with(|c| c.objects.insert(key.clone(), bytes));
    let state = || r.edge.session.load().state;
    assert!(wait_until(T, || state() == picket_edge::edge::CoreState::Connected).await);
    let place = async || store::place(&r.edge, &[], &file, &id, &key, 1 << 20, false).await;
    let inode = || std::fs::metadata(&file).unwrap().ino();

    let before = (gets(&core, &id), inode());
    place().await.unwrap();
    assert_eq!((gets(&core, &id), inode()), before, "it verifies");
    hang_twice(&r, &s, &file).await;
    place().await.unwrap();
    assert_eq!(gets(&core, &id), before.0 + 1);
    assert_ne!(inode(), before.1, "a new copy");
    place().await.unwrap();
    assert_eq!(gets(&core, &id), before.0 + 1, "once");

    hang_twice(&r, &s, &file).await;
    core.with(|c| c.objects.remove(&key));
    let e = place().await.unwrap_err();
    assert!(!e.permanent, "{e}");
    place().await.unwrap();
    r.shutdown().await;
}

/// #2722: so does a `patterns.bin`, which is read as it streams.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn patterns_that_were_given_up_twice_come_from_core() {
    use std::os::unix::fs::MetadataExt;

    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let s = ssd(&d);
    write_edge_json(&d.config, Some(&core), json!({"ssd_dir": s.root}));
    let mut t = tuning(&d, true);
    s.tune(&mut t);
    let c = before_a_pattern_change(&core, &up, &d, t).await;
    let file = s.root.join(format!("bundles/b/blobs/{}", c.patterns));
    std::fs::write(&file, &c.bytes).unwrap();
    let before = std::fs::metadata(&file).unwrap().ino();
    hang_twice(&c.r, &s, &file).await;
    c.activate(&core, &up).await;
    assert_eq!(c.downloads(&core), 1);
    assert_ne!(std::fs::metadata(&file).unwrap().ino(), before, "a new copy");
    c.r.shutdown().await;
}

/// #2722: a download to the SSD is given up while core still sends it, and one that core sends wrong
/// fails. Neither leaves a file, and the drive passes again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_download_that_ends_early_leaves_no_file() {
    use picket_edge::bundles::store;
    use picket_edge::storage::{SsdFailure, SsdState};

    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let (r, s) = ssd_edge(&d, &core, &up, &hot_and_cold_bundle("hot", "cold"), |t| {
        t.storage.check_limit = Duration::from_secs(4);
    })
    .await;
    let bytes = vec![7u8; 1 << 20];
    let id = picket_api::ids::object_id(&bytes);
    let key = format!("blobs/{id}");
    // The clean-ups after the first activation are over: they take files that no list names.
    let stored = || !r.edge.state.get().configs.is_empty();
    assert!(wait_until(T, || stored() && r.edge.convergence.load().in_progress.is_none()).await);
    let dir = s.root.join("bundles/b/blobs");
    let fetch = || {
        let (edge, dest, id, key) = (Arc::clone(&r.edge), dir.join(&id), id.clone(), key.clone());
        tokio::spawn(async move { store::place(&edge, &[], &dest, &id, &key, 1 << 20, false).await })
    };
    let files = || {
        let names = std::fs::read_dir(&dir).into_iter().flatten().flatten();
        names
            .filter(|f| f.file_name().to_string_lossy().contains(&id))
            .count()
    };

    core.with(|c| c.objects.insert(key.clone(), vec![8u8; 1 << 20]));
    assert!(fetch().await.unwrap().is_err());
    assert!(wait_until(T, || files() == 0).await);

    let rest = Arc::new(tokio::sync::Notify::new());
    core.with(|c| {
        c.objects.insert(key.clone(), bytes.clone());
        c.object_stalls.insert(key.clone(), Arc::clone(&rest));
    });
    let half = fetch();
    assert!(wait_until(T, || files() == 1).await, "it has begun");
    s.set(false);
    assert!(half.await.unwrap().is_err());
    assert_eq!(
        r.edge.storage.ssd_state(),
        SsdState::Failing(SsdFailure::Unmounted)
    );
    assert!(wait_until(T, || files() == 0).await);

    core.with(|c| c.object_stalls.clear());
    s.set(true);
    assert!(wait_until(T, || r.edge.storage.ssd_passing()).await);
    fetch().await.unwrap().unwrap();
    assert_eq!(std::fs::read(dir.join(&id)).unwrap(), bytes);
    r.shutdown().await;
}

/// #2337: before the SSD counts as down, nothing is written to internal storage. Only the names the
/// cold filter passes go unchecked; a configuration with other cold files waits, and the one that
/// runs goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_short_failure_writes_nothing_and_leaves_only_the_filters_names_unchecked() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let b1 = hot_and_cold_bundle("hot", "cold");
    let (r, s) = ssd_edge(&d, &core, &up, &b1, |t| {
        t.storage.place.down_after = Duration::from_secs(600);
    })
    .await;
    turn_ssd(&r, &s, false).await;
    assert!(blocked(&r, "hot.example").await);
    assert!(answered(&r, "other.example").await);
    assert!(refused(&r, "lost.cold.example").await);
    assert_eq!(unchecked_in_log(&core, "lost.cold.example").await, json!(["b"]));
    assert_eq!(unchecked_in_log(&core, "other.example").await, Value::Null);

    let b2 = hot_and_cold_bundle("next", "cold2");
    let id2 = publish(&core, &b2.head, &b2.blobs);
    let cfg2 = core.set_config(&config(&up, json!({"b": id2})));
    core.changed(&cfg2);
    events_soon(&core, "activation_failed").await;
    assert!(blocked(&r, "hot.example").await);
    assert!(!d.data.join("bundles").exists() && !s.vol.exists());

    turn_ssd(&r, &s, true).await;
    wait_live(&r, &cfg2).await;
    wait_head(&r, "b", &id2).await;
    assert!(blocked(&r, "cold2.example").await);
    assert!(!d.data.join("bundles").exists());
    r.shutdown().await;
}

/// A settings change goes live while the SSD is down for a moment, and the gateway restarts with
/// the drive back and Core away. The edge answers DNS with the config before: the new one is stored only
/// together with the record of its lists.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_config_that_went_live_while_the_ssd_was_down_runs_after_a_restart_without_core() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let b1 = hot_and_cold_bundle("hot", "cold");
    let (r, s) = ssd_edge(&d, &core, &up, &b1, |t| {
        t.storage.place.down_after = Duration::from_secs(600);
    })
    .await;
    r.edge.bundles.follow_locations(&r.edge).await;
    assert!(
        s.root.join("bundles/active.json").is_file(),
        "the first config's record"
    );
    let before = r.edge.state.get().configs[0].hash.clone();
    turn_ssd(&r, &s, false).await;

    // The same bundle, another setting.
    let id1 = publish(&core, &b1.head, &b1.blobs);
    let mut c2 = config(&up, json!({"b": id1}));
    c2["profiles"]["default"]["block_response"]["ttl"] = 20.into();
    let cfg2 = core.set_config(&c2);
    core.changed(&cfg2);
    wait_live(&r, &cfg2).await;
    activation_ended(&r).await;
    assert_ne!(
        r.edge.state.get().configs[0].hash,
        core.config_id(),
        "it waits for the record of its lists"
    );
    assert!(!d.data.join("bundles").exists(), "nothing was moved off the SSD");
    r.shutdown().await;

    drop(core);
    s.unhide();
    s.set(true);
    let r = start(&d, ssd_tuning(&d, &s, |_| {})).await;
    assert!(
        wait_until(T, || r.edge.active().config.is_some()
            && !r.edge.dns.listeners.local_addrs("lan-dns").is_empty())
        .await,
        "no DNS after the restart"
    );
    assert_eq!(
        r.edge.active().config_hash.as_ref(),
        Some(&before),
        "the config before"
    );
    assert!(blocked(&r, "hot.example").await);
    r.shutdown().await;
}

/// #2337, from a client's side: the SSD is down for long. A listed name on it is refused until the copy
/// is there, and every other name is answered as ever. The copy serves after a restart with core
/// away, a drive that comes and goes costs no other, and it goes once the drive is back for good.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_files_of_a_lost_drive_are_copied_once_and_go_back_when_it_is_back() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let b1 = hot_and_cold_bundle("hot", "cold");
    let (r, s) = ssd_edge(&d, &core, &up, &b1, |t| {
        t.storage.place.back_after = Duration::from_secs(600);
    })
    .await;
    let pages = page_files(&b1.head, &b1.blobs).remove(0);
    let copy = d.data.join("bundles");
    withhold(&core, &b1, true);
    turn_ssd(&r, &s, false).await;
    assert!(wait_until(T, || off_ssd(&r, "copy")["state"] == "incomplete").await);
    assert!(blocked(&r, "hot.example").await);
    assert!(refused(&r, "cold.example").await);
    assert!(answered(&r, "other.example").await);
    withhold(&core, &b1, false);
    assert!(blocked_again(&r, "cold.example").await);
    assert!(wait_until(T, || off_ssd(&r, "copy")["state"] == "in_use").await);
    assert!(copy.join("b/cold").join(&pages).exists() && !s.vol.exists());
    let all: Vec<u32> = b1.blobs.keys().map(|id| gets(&core, id)).collect();
    for _ in 0..2 {
        turn_ssd(&r, &s, true).await;
        assert!(blocked(&r, "cold.example").await);
        turn_ssd(&r, &s, false).await;
        assert!(blocked(&r, "cold.example").await);
    }
    assert!(copy.join("active.json").exists());
    assert_eq!(all, b1.blobs.keys().map(|id| gets(&core, id)).collect::<Vec<_>>());
    r.shutdown().await;

    drop(core);
    let r = start(&d, ssd_tuning(&d, &s, |_| {})).await;
    assert!(wait_until(T, || r.edge.active().config.is_some()).await);
    assert!(blocked(&r, "cold.example").await && blocked(&r, "hot.example").await);
    turn_ssd(&r, &s, true).await;
    assert!(wait_until(T, || !copy.exists()).await);
    assert!(blocked(&r, "cold.example").await);
    assert!(wait_until(T, || off_ssd(&r, "copy") == Value::Null).await);
    r.shutdown().await;
}

/// #2337: a restart that finds a bundle's files nowhere refuses what nothing else decides. An allow
/// works, and it ends once core has the files again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bundle_that_loads_from_nowhere_closes_only_what_it_protects() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let b = build_bundle("b", &["||listed.example^"], None);
    let id = publish(&core, &b.head, &b.blobs);
    let mut c = config(&up, json!({"b": id}));
    let allow = built(
        "ok",
        picket_rules::matcher::BundlePurpose::Allow,
        &["||fine.example^".to_owned()],
        1_000,
    );
    let allow_id = publish(&core, &allow.head, &allow.blobs);
    c["bundles"]["ok"] = json!(allow_id);
    c["profiles"]["default"]["allow"] = json!(["ok"]);
    // An allowed name's addresses are checked too, and can't be: the allow counts.
    c["profiles"]["default"]["response_checks"] = json!("all");
    let cfg = core.set_config(&c);
    let r = start(&d, tuning(&d, true)).await;
    wait_live(&r, &cfg).await;
    assert!(answered(&r, "other.example").await && blocked(&r, "listed.example").await);
    r.shutdown().await;

    std::fs::remove_dir_all(d.data.join("bundles/b")).unwrap();
    withhold(&core, &b, true);
    let r = start(&d, tuning(&d, true)).await;
    assert!(wait_until(T, || r.edge.active().config.is_some()).await);
    assert!(refused(&r, "other.example").await && refused(&r, "listed.example").await);
    assert!(answered(&r, "fine.example").await);
    assert_eq!(unchecked_in_log(&core, "fine.example").await, json!(["b"]));
    assert_eq!(cold_reason(&r, "b").as_deref(), Some("storage_unavailable"));
    for (name, decision) in [("other.example", "servfail"), ("fine.example", "allow")] {
        let e = picket_edge::dns::explain::explain(Arc::clone(&r.edge), json!({"name": name})).await;
        assert_eq!(e.unwrap()["decision"], decision, "{name}");
    }
    withhold(&core, &b, false);
    let open = async || answered(&r, "other.example").await;
    for _ in 0..200 {
        if open().await {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await; // flaky-ok: asks again until it is open
    }
    assert!(open().await && blocked(&r, "listed.example").await);
    r.shutdown().await;
}

/// #2337: a provider that must not see the names of a bundle is asked nothing while that bundle can't
/// be loaded. No profile blocks with the bundle, so its names are answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_exclusion_list_keeps_every_name_from_the_provider() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let b = build_bundle("b", &["||private.example^"], None);
    let mut c = lookup_config(&up, json!({}));
    c["bundles"]["b"] = publish(&core, &b.head, &b.blobs).into();
    c["lookup_providers"]["vp"]["scope"]["exclude_bundles"] = json!(["b"]);
    let cfg = core.set_config(&c);
    let (module, reg) = scripted();
    let tuned = || {
        let mut t = tuning(&d, true);
        t.lookup_registry = Some(Arc::clone(&reg));
        t
    };
    let r = start(&d, tuned()).await;
    wait_live(&r, &cfg).await;
    assert!(answered(&r, "private.example").await);
    assert_eq!(module.calls(), 0);
    assert!(answered(&r, "other.example").await);
    assert_eq!(module.calls(), 1);
    r.shutdown().await;

    std::fs::remove_dir_all(d.data.join("bundles/b")).unwrap();
    withhold(&core, &b, true);
    let r = start(&d, tuned()).await;
    assert!(wait_until(T, || r.edge.active().config.is_some()).await);
    assert!(answered(&r, "private.example").await && answered(&r, "more.example").await);
    assert_eq!(module.calls(), 1);
    r.shutdown().await;
}

async fn explained(r: &Running, name: &str) -> Value {
    picket_edge::dns::explain::explain(Arc::clone(&r.edge), json!({"name": name}))
        .await
        .unwrap()
}

/// An edge whose only provider looks up the names of an include bundle, which a restart can't load.
/// It returns the provider, which was asked about one name before the restart if any of `types` is chosen.
async fn lost_include(
    fail_mode: &str,
    include: Value,
    types: Value,
) -> (
    Dirs,
    MockCore,
    FakeUpstream,
    Running,
    Arc<picket_lookup::testkit::ScriptedModule>,
) {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let s = build_bundle("s", &["||in.example^"], None);
    let other = build_bundle("other", &["||held.example^"], None);
    let mut c = lookup_config(&up, json!({}));
    c["bundles"] = json!({"s": publish(&core, &s.head, &s.blobs),
        "other": publish(&core, &other.head, &other.blobs)});
    let asked = u64::from(types != json!([]));
    c["lookup_providers"]["vp"]["scope"]["include_bundles"] = include;
    c["lookup_providers"]["vp"]["scope"]["qtypes"] = types;
    c["lookup_providers"]["vp"]["fail_mode"] = fail_mode.into();
    let cfg = core.set_config(&c);
    let (module, reg) = scripted();
    let tuned = || {
        let mut t = tuning(&d, true);
        t.lookup_registry = Some(Arc::clone(&reg));
        t
    };
    let r = start(&d, tuned()).await;
    wait_live(&r, &cfg).await;
    assert!(answered(&r, "a.in.example").await && answered(&r, "out.example").await);
    assert_eq!(module.calls(), asked);
    r.shutdown().await;

    std::fs::remove_dir_all(d.data.join("bundles/s")).unwrap();
    withhold(&core, &s, true);
    let r = start(&d, tuned()).await;
    assert!(wait_until(T, || r.edge.active().config.is_some()).await);
    (d, core, up, r, module)
}

/// #2478: while an include bundle can't be loaded, nothing tells which names the provider may see. It is
/// asked about none, and with `fail_mode: closed` they are refused for the query types it is asked about, unless
/// another bundle of the list has the name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_include_list_refuses_what_a_closed_lookup_would_have_judged() {
    let (_d, core, _up, r, module) =
        lost_include("closed", json!(["s", "other"]), json!(["A", "AAAA", "ANY"])).await;
    assert!(refused(&r, "b.in.example").await && refused(&r, "out.example").await);
    assert!(refused_type(&r, "b.in.example", 28).await, "AAAA");
    assert!(!refused_type(&r, "b.in.example", 16).await && !refused_type(&r, "b.in.example", 255).await);
    assert_eq!(module.calls(), 1);
    assert!(answered(&r, "held.example").await);
    assert_eq!(module.calls(), 2);
    assert_eq!(cold_reason(&r, "s").as_deref(), Some("storage_unavailable"));
    assert_eq!(unchecked_in_log(&core, "b.in.example").await, json!(["s"]));
    let e = explained(&r, "b.in.example").await;
    assert_eq!(
        (&e["decision"], &e["unchecked"]),
        (&json!("servfail"), &json!(["s"]))
    );
    assert_eq!(e["lookups"][0]["in_scope"], false, "{e}");
    let e = explained(&r, "held.example").await;
    assert_eq!((&e["decision"], &e["unchecked"]), (&json!("resolve"), &json!([])));
    assert_eq!(e["lookups"][0]["in_scope"], true, "{e}");
    // ANY can be chosen, but is never looked up.
    let any = json!({"name": "b.in.example", "type": "ANY"});
    let e = picket_edge::dns::explain::explain(Arc::clone(&r.edge), any)
        .await
        .unwrap();
    assert_eq!((&e["decision"], &e["unchecked"]), (&json!("resolve"), &json!([])));
    r.shutdown().await;
}

/// A provider with no query types chosen looks nothing up, so nothing is refused for want of its include list.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_include_list_refuses_nothing_for_a_provider_without_query_types() {
    let (_d, _core, _up, r, module) = lost_include("closed", json!(["s"]), json!([])).await;
    for qtype in [1, 28, 16] {
        assert!(!refused_type(&r, "b.in.example", qtype).await, "{qtype}");
    }
    assert!(answered(&r, "b.in.example").await);
    let e = explained(&r, "b.in.example").await;
    assert_eq!((&e["decision"], &e["unchecked"]), (&json!("resolve"), &json!([])));
    assert_eq!(module.calls(), 0);
    r.shutdown().await;
}

/// #2478: with `fail_mode: open` the names are answered, and the edge reports the bundle.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_include_list_is_reported_by_an_open_lookup() {
    let (_d, core, _up, r, module) = lost_include("open", json!(["s"]), json!(["A", "AAAA"])).await;
    assert_eq!(cold_reason(&r, "s").as_deref(), Some("storage_unavailable"));
    assert!(answered(&r, "b.in.example").await);
    assert_eq!(module.calls(), 1);
    // Core would count a name in the record's list as a missed block.
    assert_eq!(unchecked_in_log(&core, "b.in.example").await, Value::Null);
    let e = explained(&r, "b.in.example").await;
    assert_eq!((&e["decision"], &e["unchecked"]), (&json!("resolve"), &json!([])));
    assert_eq!(e["lookups"][0]["unchecked"], json!(["s"]), "{e}");
    r.shutdown().await;
}

/// #2496: core sends a new edge its first configuration though a bundle in a lookup's scope has no build
/// yet. Until it has one, the edge treats it as a bundle it couldn't load, and says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_scope_bundle_without_a_build_keeps_names_from_the_provider() {
    for (list, fail_mode) in [
        ("exclude_bundles", "closed"),
        ("include_bundles", "closed"),
        ("include_bundles", "open"),
    ] {
        let up = FakeUpstream::plain(ok_upstream()).await;
        let core = MockCore::start().await;
        let d = dirs();
        write_edge_json(&d.config, Some(&core), json!({}));
        let mut c = lookup_config(&up, json!({}));
        c["lookup_providers"]["vp"]["scope"][list] = json!(["s"]);
        c["lookup_providers"]["vp"]["fail_mode"] = fail_mode.into();
        let cfg = core.set_config(&c);
        let (module, reg) = scripted();
        let mut t = tuning(&d, true);
        t.lookup_registry = Some(reg);
        let r = start(&d, t).await;
        wait_live(&r, &cfg).await;
        let what = format!("{list} {fail_mode}");
        if (list, fail_mode) == ("include_bundles", "closed") {
            assert!(refused(&r, "a.in.example").await, "{what}");
        } else {
            assert!(answered(&r, "a.in.example").await, "{what}");
        }
        assert_eq!(module.calls(), 0, "{what}");
        let reason = || cold_reason(&r, "s");
        assert!(
            wait_until(T, || reason().as_deref() == Some("storage_unavailable")).await,
            "{what}"
        );

        let s = build_bundle("s", &["||in.example^"], None);
        c["bundles"] = json!({"s": publish(&core, &s.head, &s.blobs)});
        let cfg = core.set_config(&c);
        core.changed(&cfg);
        wait_live(&r, &cfg).await;
        assert!(answered(&r, "b.in.example").await && answered(&r, "out.example").await);
        assert_eq!(module.calls(), 1, "{what}");
        assert!(wait_until(T, || reason().is_none()).await, "{what}");
        r.shutdown().await;
    }
}

/// #2475: a scope reads its bundles' cold parts. A name that such a part may hold, and that can't be read,
/// is kept from the provider.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lookup_scope_reads_the_cold_parts_of_its_bundles() {
    for list in ["exclude_bundles", "include_bundles"] {
        let include = list == "include_bundles";
        let up = FakeUpstream::plain(ok_upstream()).await;
        let core = MockCore::start().await;
        let d = dirs();
        write_edge_json(&d.config, Some(&core), json!({}));
        let b = hot_and_cold_bundle("hot", "cold");
        let mut c = lookup_config(&up, json!({}));
        c["bundles"]["b"] = publish(&core, &b.head, &b.blobs).into();
        c["lookup_providers"]["vp"]["scope"][list] = json!(["b"]);
        c["lookup_providers"]["vp"]["fail_mode"] = "closed".into();
        let cfg = core.set_config(&c);
        let (module, reg) = scripted();
        let mut t = tuning(&d, true);
        t.lookup_registry = Some(reg);
        t.dns.cold_budget = T;
        let r = start(&d, t).await;
        wait_live(&r, &cfg).await;
        let loaded = || {
            let active = r.edge.active();
            active.bundles.get("b").is_some_and(|b| !b.cold_not_loaded())
        };
        assert!(wait_until(T, loaded).await);
        assert!(wait_until(T, || r.edge.convergence.load().in_progress.is_none()).await);
        r.edge.bundles.follow_locations(&r.edge).await;
        for name in ["hot.example", "a.cold.example"] {
            let before = module.calls();
            assert!(answered(&r, name).await, "{list} {name}");
            assert_eq!(module.calls() - before, u64::from(include), "{list} {name}");
            assert_eq!(explained(&r, name).await["lookups"][0]["in_scope"], include);
        }
        let before = module.calls();
        assert!(answered(&r, "other.example").await);
        assert_eq!(module.calls() - before, u64::from(!include), "{list}");

        withhold(&core, &b, true);
        let page = page_files(&b.head, &b.blobs).remove(0);
        std::fs::remove_file(d.data.join("bundles/b/cold").join(page)).unwrap();
        let before = module.calls();
        let decision = if include {
            assert!(refused(&r, "b.cold.example").await);
            "servfail"
        } else {
            assert!(answered(&r, "b.cold.example").await);
            "resolve"
        };
        assert_eq!(module.calls(), before, "{list}");
        assert_eq!(explained(&r, "b.cold.example").await["decision"], decision);
        assert!(wait_until(T, || cold_reason(&r, "b").is_some()).await, "{list}");
        r.shutdown().await;
    }
}

/// #2337: a restart in the middle of the copy goes on with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_in_the_middle_of_the_copy_finishes_it() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let b1 = hot_and_cold_bundle("hot", "cold");
    let (r, s) = ssd_edge(&d, &core, &up, &b1, |_| {}).await;
    let pages = page_files(&b1.head, &b1.blobs).remove(0);
    let base = &b1.head.cold_shards[0].base;
    core.with(|c| c.unavailable.insert(format!("blobs/{pages}")));
    turn_ssd(&r, &s, false).await;
    let copied = d.data.join("bundles/b/cold").join(base);
    assert!(
        wait_until(T, || copied.exists()
            && off_ssd(&r, "copy")["state"] == "incomplete")
        .await
    );
    r.shutdown().await;

    core.with(|c| c.unavailable.clear());
    let r = start(&d, ssd_tuning(&d, &s, |_| {})).await;
    assert!(blocked_again(&r, "cold.example").await);
    assert!(blocked(&r, "hot.example").await);
    assert_eq!(gets(&core, base), 2, "what was copied is kept");
    r.shutdown().await;
}

/// #2337: an edge without an SSD keeps all bundle files on internal storage, within the day's
/// writes. A configuration that doesn't fit waits and says so; one without the bundle gets through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_update_past_the_days_writes_waits_and_a_config_without_the_bundle_gets_through() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let b1 = hot_and_cold_bundle("hot", "cold");
    let id1 = publish(&core, &b1.head, &b1.blobs);
    let cfg1 = core.set_config(&config(&up, json!({"b": id1})));
    let mut t = tuning(&d, true);
    let bytes: usize = b1.blobs.values().map(|b| b.len()).sum();
    // The first bundle, its head and a few more.
    t.storage.place.per_day = 4 * u64::try_from(bytes).unwrap();
    let r = start(&d, t).await;
    wait_live(&r, &cfg1).await;
    assert!(blocked_again(&r, "cold.example").await);
    assert_eq!(off_ssd(&r, "copy"), Value::Null, "this is how the edge runs");
    let mut waits = false;
    let mut runs = config(&up, json!({"b": id1}));
    let mut waiting = Value::Null;
    for i in 0..20u32 {
        let b = hot_and_cold_bundle(&format!("next{i}"), &format!("cold{i}"));
        let id = publish(&core, &b.head, &b.blobs);
        waiting = config(&up, json!({"b": id}));
        let cfg = core.set_config(&waiting);
        core.changed(&cfg);
        let live = || crate::support::live(&r.edge, &cfg);
        let held = || off_ssd(&r, "update") == json!({"reason": "write_limit"});
        assert!(wait_until(T, || live() || held()).await);
        waits = !live();
        if waits {
            // The one before goes on.
            let before = i.checked_sub(1).map_or("hot".into(), |i| format!("next{i}"));
            assert!(blocked(&r, &format!("{before}.example")).await);
            assert!(!blocked(&r, &format!("next{i}.example")).await);
            break;
        }
        runs = waiting.clone();
    }
    assert!(waits, "the day's writes were never spent");
    // Core takes it back, and sends it again.
    let held = core.config_id();
    core.changed(&core.set_config(&runs));
    assert!(wait_until(T, || off_ssd(&r, "update") == Value::Null).await);
    core.changed(&core.set_config(&waiting));
    assert_eq!(core.config_id(), held);
    assert!(wait_until(T, || off_ssd(&r, "update") != Value::Null).await);
    let mut empty = config(&up, json!({}));
    empty["profiles"]["default"]["block"] = json!([]);
    let without = core.set_config(&empty);
    core.changed(&without);
    wait_live(&r, &without).await;
    assert!(!blocked(&r, "cold0.example").await);
    assert!(wait_until(T, || off_ssd(&r, "update") == Value::Null).await);
    r.shutdown().await;
}

/// #2337: an edge that runs nothing yet starts without cold files it can't have, reports the names
/// they hold as unchecked, and loads them once it can.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_first_configuration_starts_without_cold_files_it_cant_have() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let b1 = hot_and_cold_bundle("hot", "cold");
    let id1 = publish(&core, &b1.head, &b1.blobs);
    let pages = page_files(&b1.head, &b1.blobs).remove(0);
    core.with(|c| c.unavailable.insert(format!("blobs/{pages}")));
    let cfg = core.set_config(&config(&up, json!({"b": id1})));
    let mut t = tuning(&d, true);
    t.bundles.follow_every = Duration::from_millis(100);
    let r = start(&d, t).await;
    wait_live(&r, &cfg).await;
    assert!(blocked(&r, "hot.example").await);
    assert!(refused(&r, "lost.cold.example").await);
    assert_eq!(unchecked_in_log(&core, "lost.cold.example").await, json!(["b"]));

    core.with(|c| c.unavailable.clear());
    assert!(blocked_again(&r, "cold.example").await);
    r.shutdown().await;
}

/// #2337: a copy never takes the room internal storage needs, and the names in memory go on. An
/// edge that runs nothing yet starts from memory.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_room_no_copy_is_made_and_the_names_in_memory_go_on() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let b1 = hot_and_cold_bundle("hot", "cold");
    let full = |t: &mut Tuning| t.storage.place.reserve = u64::MAX;
    let (r, s) = ssd_edge(&d, &core, &up, &b1, full).await;
    turn_ssd(&r, &s, false).await;
    let no_room = json!({"state": "incomplete", "reason": "no_room"});
    assert!(wait_until(T, || off_ssd(&r, "copy") == no_room).await);
    assert!(blocked(&r, "hot.example").await);
    let holds_files = || d.data.join("bundles/b").exists();
    assert!(!holds_files());
    turn_ssd(&r, &s, true).await;
    assert!(blocked_again(&r, "cold.example").await);
    assert!(wait_until(T, || off_ssd(&r, "copy") == Value::Null).await);
    let cfg = r.edge.active().object_id.clone().unwrap();
    r.shutdown().await;

    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let mut t = tuning(&d, true);
    full(&mut t);
    let r = start(&d, t).await;
    wait_live(&r, &cfg).await;
    assert!(blocked(&r, "hot.example").await);
    assert!(wait_until(T, || off_ssd(&r, "copy") == no_room).await);
    assert!(!blocked(&r, "cold.example").await);
    let blobs = std::fs::read_dir(d.data.join("bundles/b/blobs"));
    assert!(blobs.is_ok_and(|mut b| b.next().is_none()), "no file is kept");
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_drive_returning_errors_fails_open_and_nothing_is_fetched() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let (r, pf, _path) = cold_edge(&d, &core, &up, |_| {}).await;
    // EIO from every read: the file may be fine, so it is neither deleted nor fetched again.
    r.edge
        .bundles
        .pages
        .set_read_hook(Some(Arc::new(|_, _| Err(std::io::Error::from_raw_os_error(5)))));
    for _ in 0..5 {
        assert!(!blocked(&r, "cold.example").await, "fails open");
    }
    assert_eq!(cold_reason(&r, "b").as_deref(), Some("read_error"));
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(events(&core, "page_file_refetched").is_empty());
    assert_eq!(
        core.with(|s| s.object_gets.get(&format!("blobs/{pf}")).copied().unwrap_or(0)),
        1
    );
    // The drive reads again: lookups are checked, and the condition ends.
    r.edge.bundles.pages.set_read_hook(None);
    assert!(blocked(&r, "cold.example").await);
    assert!(wait_until(T, || cold_reason(&r, "b").is_none()).await);
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_stalled_drive_delays_no_query_beyond_its_budget_and_starts_no_more_reads_than_slots() {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let (r, _pf, _path) = cold_edge(&d, &core, &up, |t| {
        t.dns.cold_budget = Duration::from_millis(300);
        t.dns.cold_stall_floor = Duration::from_millis(100);
    })
    .await;
    // Every read blocks until released, as on a drive that stopped answering.
    let gate = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    let started = Arc::new(AtomicUsize::new(0));
    {
        let (gate, started) = (Arc::clone(&gate), Arc::clone(&started));
        r.edge.bundles.pages.set_read_hook(Some(Arc::new(move |_, read| {
            started.fetch_add(1, SeqCst);
            let (lock, cv) = &*gate;
            let mut open = lock.lock().unwrap();
            while !*open {
                open = cv.wait(open).unwrap();
            }
            drop(open);
            read()
        })));
    }
    // One query: refused after its budget, and counted as one slow wait.
    let t0 = std::time::Instant::now();
    assert!(refused(&r, "one.cold.example").await);
    assert_eq!(r.edge.metrics.cold.get("b").slow.load(SeqCst), 1);
    assert!(t0.elapsed() < Duration::from_millis(1500), "{:?}", t0.elapsed());
    assert_eq!(cold_reason(&r, "b").as_deref(), Some("slow"));
    // Many at once: each still refused in time, and the reads in flight stay within the slots,
    // however many queries arrive.
    let t0 = std::time::Instant::now();
    let mut qs = Vec::new();
    for i in 0..80 {
        let r = &r;
        qs.push(async move { reply_to(r, &format!("q{i}.cold.example")).await });
    }
    let out = futures_util::future::join_all(qs).await;
    // REFUSED is the limit on the queries one device has open.
    let closed = |r: &(u16, Vec<u16>)| *r == (2, vec![14]) || *r == (5, vec![]);
    assert!(out.iter().all(closed), "{out:?}");
    assert!(t0.elapsed() < Duration::from_millis(3000), "{:?}", t0.elapsed());
    let slots = picket_edge::dns::cold::COLD_SLOTS;
    assert_eq!(r.edge.dns.cold.gate.in_flight(), slots);
    assert_eq!(started.load(SeqCst), slots);
    // With the slots held by reads that never returned, later queries don't wait at all.
    let t0 = std::time::Instant::now();
    for i in 0..20 {
        assert!(refused(&r, &format!("later{i}.cold.example")).await);
    }
    assert!(t0.elapsed() < Duration::from_millis(1500), "{:?}", t0.elapsed());
    assert_eq!(started.load(SeqCst), slots);
    // A name the filter clears needs no slot: it is checked as ever.
    assert!(!blocked(&r, "other.example").await);
    assert_eq!(unchecked_in_log(&core, "other.example").await, Value::Null);
    // The record of an unchecked query names the bundle.
    assert!(
        wait_until(T, || core.with(|s| s.logs.iter().any(|l| l["t"] == "q"
            && l["qname"] == "one.cold.example"
            && l["cold_unchecked"] == json!(["b"]))))
        .await
    );
    // The drive answers again: the slots come back and lookups are checked.
    {
        let (lock, cv) = &*gate;
        *lock.lock().unwrap() = true;
        cv.notify_all();
    }
    let edge = Arc::clone(&r.edge);
    assert!(wait_until(T, || edge.dns.cold.gate.in_flight() == 0).await);
    assert!(blocked_again(&r, "one.cold.example").await);
    assert!(wait_until(T, || cold_reason(&r, "b").is_none()).await);
    r.shutdown().await;
}

// ---------------------------------------------------------------------------------------------
// The preflight and the activation status (#119), as core sees them in heartbeats

use picket_api::session::{ActivationState, ActivationStatus, Heartbeat};

/// The newest heartbeat core received.
fn last_heartbeat(core: &MockCore) -> Option<Heartbeat> {
    core.with(|s| s.heartbeats.last().cloned())
}

/// Waits for a heartbeat whose `have.activation` passes `f`, and returns the heartbeat.
async fn heartbeat_when(core: &MockCore, what: &str, f: impl Fn(&ActivationStatus) -> bool) -> Heartbeat {
    let pass = |h: &Heartbeat| h.have.activation.as_ref().is_some_and(&f);
    assert!(
        wait_until(T, || last_heartbeat(core).is_some_and(|h| pass(&h))).await,
        "{what}: {:#?}",
        last_heartbeat(core).map(|h| h.have)
    );
    last_heartbeat(core).unwrap()
}

/// A config with the block bundles `a` and `z`.
fn two_bundles(up: &FakeUpstream, a: &str, z: &str) -> Value {
    let mut c = config(up, json!({"a": a, "z": z}));
    c["profiles"]["default"]["block"] = json!(["a", "z"]);
    c
}

fn plain(id: &str) -> BundleVersion {
    BundleVersion::Plain(picket_api::ids::short_id(id).to_owned())
}

/// An edge running `a` and `z` at their first heads, and the next head of each, published.
struct TwoBundles {
    up: FakeUpstream,
    core: MockCore,
    _d: Dirs,
    r: Running,
    cfg1: String,
    a1: String,
    z1: String,
    a2: String,
    z2: String,
    /// The blobs only `z`'s second head names.
    z2_only: Vec<String>,
}

impl TwoBundles {
    async fn start() -> Self {
        let up = FakeUpstream::plain(ok_upstream()).await;
        let core = MockCore::start().await;
        let d = dirs();
        write_edge_json(&d.config, Some(&core), json!({}));
        let ba1 = build_bundle("a", &["||a-one.example^"], None);
        let bz1 = build_bundle("z", &["||z-one.example^"], None);
        let a1 = publish(&core, &ba1.head, &ba1.blobs);
        let z1 = publish(&core, &bz1.head, &bz1.blobs);
        let cfg1 = core.set_config(&two_bundles(&up, &a1, &z1));
        let r = start(&d, tuning(&d, true)).await;
        wait_live(&r, &cfg1).await;
        wait_head(&r, "a", &a1).await;
        wait_head(&r, "z", &z1).await;
        let ba2 = build_bundle("a", &["||a-one.example^", "||a-two.example^"], None);
        let bz2 = build_bundle("z", &["||z-one.example^", "||z-two.example^"], None);
        let a2 = publish(&core, &ba2.head, &ba2.blobs);
        let z2 = publish(&core, &bz2.head, &bz2.blobs);
        let z2_only = bz2
            .blobs
            .keys()
            .filter(|k| {
                !bz1.blobs.contains_key(*k) && !ba2.blobs.contains_key(*k) && !ba1.blobs.contains_key(*k)
            })
            .map(|k| format!("blobs/{k}"))
            .collect();
        Self {
            up,
            core,
            _d: d,
            r,
            cfg1,
            a1,
            z1,
            a2,
            z2,
            z2_only,
        }
    }

    /// Makes core answer `keys` with 503 (a fault it recovers from) until [`Self::restore`].
    fn withhold(&self, keys: &[String]) -> Vec<String> {
        self.core.with(|s| {
            keys.iter()
                .filter(|k| s.objects.contains_key(*k))
                .inspect(|k| {
                    s.unavailable.insert((*k).clone());
                })
                .cloned()
                .collect()
        })
    }

    fn restore(&self, saved: Vec<String>) {
        self.core.with(|s| s.unavailable.retain(|k| !saved.contains(k)));
    }

    /// Serves the object naming both second heads, with `extra` merged in; returns its id.
    fn offer(&self, extra: Value) -> String {
        let mut c = two_bundles(&self.up, &self.a2, &self.z2);
        for (k, v) in extra.as_object().unwrap() {
            c[k] = v.clone();
        }
        let id = self.core.set_config(&c);
        self.core.changed(&id);
        id
    }
}

/// A head that can't be fetched ends the attempt before any bundle is changed: the bundle
/// before it in the object keeps its running head whole. Core sees the object in progress
/// although its config didn't change, which part it is stuck on, and for how long: a fetch that
/// only confirms the object changes none of that, and neither does a new object that names
/// the same heads.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_head_that_cant_be_fetched_stops_the_object_before_any_bundle_changes() {
    let t = TwoBundles::start().await;
    let head_key = format!("bundles/z/heads/{}.json", t.z2);
    let saved = t.withhold(std::slice::from_ref(&head_key));
    assert_eq!(saved.len(), 1);
    let cfg2 = t.offer(json!({}));

    let stuck = |a: &ActivationStatus| a.state == ActivationState::Retrying && a.failure.is_some();
    let h = heartbeat_when(&t.core, "retrying on z's head", stuck).await;
    let a = h.have.activation.clone().unwrap();
    assert_eq!(a.target.as_deref(), Some(cfg2.as_str()));
    let f = a.failure.clone().unwrap();
    assert_eq!(
        (
            f.component.as_str(),
            f.id.as_deref(),
            f.head.as_deref(),
            f.part.as_deref()
        ),
        ("bundle", Some("z"), Some(t.z2.as_str()), Some("head"))
    );
    assert_eq!(f.stage, "fetch");
    assert!(f.retry_at.is_some(), "{f:?}");
    let steps = a.steps.expect("the attempt's steps");
    assert_eq!((steps.done, steps.total), (0, 2), "nothing was swapped");
    // In progress, although only bundle heads changed.
    assert_eq!(h.have.in_progress.config.as_deref(), Some(cfg2.as_str()));
    assert!(h.have.in_progress.bundles.contains_key("a") && h.have.in_progress.bundles.contains_key("z"));
    // Bundle a wasn't touched: its running head, whole.
    let v = h.versions.clone().expect("versions");
    assert_eq!(v.bundles.get("a"), Some(&plain(&t.a1)));
    assert_eq!(v.bundles.get("z"), Some(&plain(&t.z1)));
    assert_eq!(t.r.edge.active().object_id.as_deref(), Some(t.cfg1.as_str()));
    assert!(!blocked(&t.r, "a-two.example").await);
    // The heartbeat and the shipped event travel separately: the event can reach core after the
    // heartbeat that reports the failure.
    assert!(
        wait_until(T, || events(&t.core, "activation_failed")
            .iter()
            .any(|e| e["bundle"] == "z" && e["part"] == "head"))
        .await,
        "{:#?}",
        events(&t.core, "activation_failed")
    );

    // Later rounds (fetches answered 304 among them): still stuck, the same failure, older.
    let fetches = t.core.with(|s| s.fetches.len());
    t.core.changed(&cfg2);
    assert!(wait_until(T, || t.core.with(|s| s.fetches.len()) > fetches).await);
    let h = heartbeat_when(&t.core, "more attempts", |a| {
        a.failure.as_ref().is_some_and(|x| x.attempts > f.attempts + 1)
    })
    .await;
    let a = h.have.activation.unwrap();
    assert_eq!(a.state, ActivationState::Retrying);
    assert_eq!(a.failure.as_ref().unwrap().since, f.since);
    assert_eq!(h.have.in_progress.config.as_deref(), Some(cfg2.as_str()));

    // A new object (a flush request) names the same heads: the failure keeps its age.
    let before = a.failure.unwrap();
    let cfg3 = t.offer(json!({"flush": {"dns": "1111111111111111"}}));
    assert_ne!(cfg3, cfg2);
    let h = heartbeat_when(&t.core, "the new object fails on the same head", |a| {
        a.target.as_deref() == Some(cfg3.as_str())
            && a.state == ActivationState::Retrying
            && a.failure.as_ref().is_some_and(|x| x.attempts > before.attempts)
    })
    .await;
    let f3 = h.have.activation.unwrap().failure.unwrap();
    assert_eq!(f3.since, f.since, "the same stuck head, not a new failure");
    assert_eq!(f3.head.as_deref(), Some(t.z2.as_str()));

    // The head arrives: the object runs and the failure is gone.
    t.restore(saved);
    wait_live(&t.r, &cfg3).await;
    wait_head(&t.r, "a", &t.a2).await;
    wait_head(&t.r, "z", &t.z2).await;
    let h = heartbeat_when(&t.core, "applied", |a| {
        a.state == ActivationState::Applied && a.target.as_deref() == Some(cfg3.as_str())
    })
    .await;
    let a = h.have.activation.unwrap();
    assert_eq!(a.failure, None);
    assert_eq!(a.steps, None);
    assert_eq!(h.have.in_progress.config, None);
    assert!(blocked(&t.r, "z-two.example").await);
    t.r.shutdown().await;
}

/// What the preflight can't know: a file of the second bundle that fails after the first bundle
/// was swapped. The attempt goes back to the old object (#153 §3.7, `activation_reverted`), the
/// failure naming the second bundle, and is retried until the file comes back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failure_after_the_preflight_reverts_the_swaps_made_and_names_the_stuck_bundle() {
    let t = TwoBundles::start().await;
    assert!(!t.z2_only.is_empty());
    let saved = t.withhold(&t.z2_only);
    let cfg2 = t.offer(json!({}));

    let h = heartbeat_when(&t.core, "retrying on z", |a| {
        a.state == ActivationState::Retrying && a.failure.as_ref().is_some_and(|f| f.attempts > 1)
    })
    .await;
    let a = h.have.activation.clone().unwrap();
    let f = a.failure.clone().unwrap();
    assert_eq!(
        (f.component.as_str(), f.id.as_deref(), f.head.as_deref()),
        ("bundle", Some("z"), Some(t.z2.as_str()))
    );
    assert_ne!(f.stage, "budget", "{f:?}");
    // Each failed attempt went back to the old object, which still runs; z never moved. The
    // event ships on the log shipper's tick, not with the heartbeat, so it can arrive later.
    assert!(
        wait_until(T, || !events(&t.core, "activation_reverted").is_empty()).await,
        "the swap of a is undone"
    );
    let v = h.versions.clone().expect("versions");
    assert_ne!(v.bundles.get("z"), Some(&plain(&t.z2)));
    assert_eq!(t.r.edge.active().object_id.as_deref(), Some(t.cfg1.as_str()));
    assert_eq!(h.have.in_progress.config.as_deref(), Some(cfg2.as_str()));
    assert!(blocked(&t.r, "z-one.example").await, "z still blocks what it did");

    t.restore(saved);
    wait_live(&t.r, &cfg2).await;
    wait_head(&t.r, "z", &t.z2).await;
    heartbeat_when(&t.core, "applied", |a| {
        a.state == ActivationState::Applied && a.failure.is_none()
    })
    .await;
    t.r.shutdown().await;
}

/// A head whose bytes are the ones its id names but that can't be read as a head is refused
/// until core names another: fetching it again would return the same bytes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_head_that_verifies_but_cant_be_read_blocks_until_core_names_another() {
    let t = TwoBundles::start().await;
    let bytes = b"this is not a head".to_vec();
    let bad = picket_api::ids::object_id(&bytes);
    let key = format!("bundles/z/heads/{bad}.json");
    t.core.with(|s| s.objects.insert(key.clone(), bytes));
    let c = two_bundles(&t.up, &t.a2, &bad);
    let cfg2 = t.core.set_config(&c);
    t.core.changed(&cfg2);

    let h = heartbeat_when(&t.core, "blocked", |a| a.state == ActivationState::Blocked).await;
    let a = h.have.activation.clone().unwrap();
    assert_eq!(a.target.as_deref(), Some(cfg2.as_str()));
    let f = a.failure.unwrap();
    assert_eq!(
        (
            f.component.as_str(),
            f.id.as_deref(),
            f.head.as_deref(),
            f.stage.as_str()
        ),
        ("bundle", Some("z"), Some(bad.as_str()), "parse")
    );
    assert_eq!(f.retry_at, None);
    assert_eq!(h.have.in_progress.config, None, "refused: no longer in progress");
    // Not asked for again, and nothing changed (bundle a kept its head too: the preflight
    // ended the attempt).
    let gets = t.core.with(|s| s.object_gets.get(&key).copied().unwrap_or(0));
    assert!(gets >= 1);
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(
        t.core.with(|s| s.object_gets.get(&key).copied().unwrap_or(0)),
        gets
    );
    let v = last_heartbeat(&t.core).unwrap().versions.unwrap();
    assert_eq!(v.bundles.get("a"), Some(&plain(&t.a1)));
    assert_eq!(t.r.edge.active().object_id.as_deref(), Some(t.cfg1.as_str()));

    // Core names a head that reads: the object runs.
    let cfg3 = t.offer(json!({}));
    wait_live(&t.r, &cfg3).await;
    heartbeat_when(&t.core, "applied", |a| {
        a.state == ActivationState::Applied
            && a.target.as_deref() == Some(cfg3.as_str())
            && a.failure.is_none()
    })
    .await;
    t.r.shutdown().await;
}

/// An object the edge refuses when it fetches it (not a config object at all, here) never
/// becomes its target; without a report the edge would call the old object applied for good.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_object_refused_at_fetch_is_reported_as_blocked() {
    let t = TwoBundles::start().await;
    heartbeat_when(&t.core, "applied", |a| {
        a.state == ActivationState::Applied && a.target.as_deref() == Some(t.cfg1.as_str())
    })
    .await;
    let bytes = b"[1, 2, 3]".to_vec();
    let bad = picket_api::ids::object_id(&bytes);
    t.core.with(|s| s.config = Some(bytes));
    t.core.changed(&bad);

    let h = heartbeat_when(&t.core, "blocked at fetch", |a| {
        a.state == ActivationState::Blocked
    })
    .await;
    let a = h.have.activation.unwrap();
    assert_eq!(a.target.as_deref(), Some(bad.as_str()));
    let f = a.failure.unwrap();
    assert_eq!((f.component.as_str(), f.stage.as_str()), ("config", "fetch"));
    assert_eq!(t.r.edge.active().object_id.as_deref(), Some(t.cfg1.as_str()));
    assert!(
        blocked(&t.r, "a-one.example").await,
        "the running object keeps serving"
    );

    // Core serves an object the edge can take: it becomes the target and runs.
    let cfg2 = t.offer(json!({}));
    wait_live(&t.r, &cfg2).await;
    heartbeat_when(&t.core, "applied", |a| {
        a.state == ActivationState::Applied
            && a.target.as_deref() == Some(cfg2.as_str())
            && a.failure.is_none()
    })
    .await;
    t.r.shutdown().await;
}

/// The refusal stays the status while an older object is still being tried, and when that older
/// object goes live: neither says anything about core's newest object.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_object_stays_reported_while_an_older_one_is_tried_and_goes_live() {
    let t = TwoBundles::start().await;
    let head_key = format!("bundles/z/heads/{}.json", t.z2);
    let saved = t.withhold(std::slice::from_ref(&head_key));
    let cfg2 = t.offer(json!({}));
    heartbeat_when(&t.core, "retrying the older object", |a| {
        a.state == ActivationState::Retrying && a.target.as_deref() == Some(cfg2.as_str())
    })
    .await;

    let bytes = b"[1, 2, 3]".to_vec();
    let bad = picket_api::ids::object_id(&bytes);
    t.core.with(|s| s.config = Some(bytes));
    t.core.changed(&bad);
    let refused = |a: &ActivationStatus| {
        a.state == ActivationState::Blocked
            && a.target.as_deref() == Some(bad.as_str())
            && a.failure
                .as_ref()
                .is_some_and(|f| f.component == "config" && f.stage == "fetch")
    };
    heartbeat_when(&t.core, "blocked at fetch", refused).await;
    // The older object keeps failing meanwhile: the status doesn't go back to it.
    let seen = t.core.with(|s| s.heartbeats.len());
    assert!(wait_until(T, || t.core.with(|s| s.heartbeats.len()) >= seen + 3).await);
    assert!(
        t.core.with(|s| s.heartbeats[seen..]
            .iter()
            .all(|h| h.have.activation.as_ref().is_some_and(refused))),
        "{:#?}",
        last_heartbeat(&t.core).map(|h| h.have)
    );
    // The older object's head arrives and it goes live: the newest is still the refused one.
    t.restore(saved);
    wait_live(&t.r, &cfg2).await;
    let seen = t.core.with(|s| s.heartbeats.len());
    assert!(wait_until(T, || t.core.with(|s| s.heartbeats.len()) >= seen + 2).await);
    let h = last_heartbeat(&t.core).unwrap();
    assert!(h.have.activation.as_ref().is_some_and(refused), "{:#?}", h.have);
    assert_eq!(h.have.in_progress.config, None);

    // Core serves the object again in a form the edge can take: applied.
    let c = two_bundles(&t.up, &t.a2, &t.z2);
    assert_eq!(t.core.set_config(&c), cfg2);
    t.core.changed(&cfg2);
    heartbeat_when(&t.core, "applied", |a| {
        a.state == ActivationState::Applied
            && a.target.as_deref() == Some(cfg2.as_str())
            && a.failure.is_none()
    })
    .await;
    t.r.shutdown().await;
}

/// "Applied" isn't "all loaded": an object goes live without its bundle's cold part while
/// there is no usable SSD, and the status says which part isn't loaded and why, until the drive
/// is back and the follower loads it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_applied_object_lists_the_parts_it_runs_without() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    let s = ssd(&d);
    write_edge_json(&d.config, Some(&core), json!({"ssd_dir": s.root}));
    let p1 = cold_if(&["cold"]);
    let b1 = build_bundle("b", &["||hot.example^", "||cold.example^"], Some(&p1));
    assert!(!b1.cold_keys.is_empty());
    let id1 = publish(&core, &b1.head, &b1.blobs);
    let cfg1 = core.set_config(&config(&up, json!({"b": id1})));
    s.set(false);
    let mut t = tuning(&d, true);
    s.tune(&mut t);
    let r = start(&d, t).await;
    wait_live(&r, &cfg1).await;

    let h = heartbeat_when(&core, "applied without the cold part", |a| {
        a.state == ActivationState::Applied && !a.not_loaded.is_empty()
    })
    .await;
    let a = h.have.activation.unwrap();
    assert_eq!(a.target.as_deref(), Some(cfg1.as_str()));
    assert_eq!(a.not_loaded.len(), 1, "{:?}", a.not_loaded);
    let p = &a.not_loaded[0];
    assert_eq!(
        (p.component.as_str(), p.id.as_str(), p.reason.to_string().as_str()),
        ("bundle", "b", "storage_unavailable")
    );
    assert_eq!(h.versions.unwrap().not_loaded.cold, ["b"]);
    assert!(blocked(&r, "hot.example").await);

    // The drive is back: the follower loads the cold part, and nothing is listed any more.
    s.set(true);
    heartbeat_when(&core, "all loaded", |a| {
        a.state == ActivationState::Applied && a.not_loaded.is_empty()
    })
    .await;
    assert!(blocked_again(&r, "cold.example").await);
    r.shutdown().await;
}

#[test]
fn cancelled_activation_keeps_its_record_write_in_order() {
    use picket_edge::bundles::{PublicationObserver, record::Record};
    use picket_edge::edge::{ActiveState, Edge};
    use picket_edge::hooks::{Activation, ActivationTarget};

    // Queue work ahead of the first record write on the only blocking thread.
    #[derive(Debug)]
    struct HoldWrite {
        release: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
        published: tokio::sync::Notify,
    }
    impl PublicationObserver for HoldWrite {
        fn published(&self, _: &Edge, state: &ActiveState) {
            if state.object_id.is_some()
                && let Some(rx) = self.release.lock().unwrap().take()
            {
                tokio::task::spawn_blocking(move || rx.recv_timeout(T));
                self.published.notify_one();
            }
        }
    }

    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap()
        .block_on(async {
            let d = dirs();
            let s = ssd(&d);
            write_edge_json(&d.config, None, json!({"ssd_dir": s.root}));
            let (release, rx) = std::sync::mpsc::channel();
            let hold = Arc::new(HoldWrite {
                release: std::sync::Mutex::new(Some(rx)),
                published: tokio::sync::Notify::new(),
            });
            let mut t = tuning(&d, true);
            s.tune(&mut t);
            t.bundles.observe = Some(hold.clone());
            let r = start(&d, t).await;
            let edge = &r.edge;
            assert!(wait_until(T, || edge.storage.ssd_passing()).await);
            let dir = d.data.join("bundles");
            let target = |n: u8| ActivationTarget {
                object_id: format!("{n:064x}"),
                config_version: format!("{n:064x}"),
                config_hash: format!("{n:064x}"),
                config: Arc::default(),
                config_changed: true,
                from_disk: false,
                attempt_id: None,
                cautious: false,
                canonical: None,
                assignment: None,
            };
            let first = target(1);
            tokio::select! {
                result = edge.bundles.activate(edge, &first) => panic!("finished early: {result:?}"),
                () = hold.published.notified() => {}
            }
            // The async worker regained control while the write was queued.
            assert_eq!(edge.bundles.record().object, Some(first.object_id.clone()));
            let ssd_record = s.root.join("bundles/active.json");
            assert!(!ssd_record.exists());
            // Storage can fail independently of the activation lock.
            s.set(false);
            edge.storage.check_now();
            assert!(!edge.storage.ssd_passing());

            // A disk start with a running config immediately returns Retry once
            // it acquires the lock. It must still wait for the cancelled write.
            let restart = ActivationTarget {
                from_disk: true,
                ..first.clone()
            };
            let mut retry = Box::pin(edge.bundles.activate(edge, &restart));
            assert!(futures_util::poll!(&mut retry).is_pending());
            release.send(()).unwrap();
            assert!(matches!(retry.await, Activation::Retry { .. }));
            assert!(!ssd_record.exists() && !dir.exists(), "the SSD may be back soon");

            s.set(true);
            edge.storage.check_now();
            let next = target(2);
            assert_eq!(edge.bundles.activate(edge, &next).await, Activation::Active);
            let disk = Record::load(&s.root.join("bundles")).unwrap();
            assert_eq!(disk.object, Some(next.object_id));
            assert_eq!(disk, edge.bundles.record());
            r.shutdown().await;
        });
}

#[tokio::test]
async fn unavailable_sync_module_preserves_the_active_dns_configuration() {
    use picket_edge::hooks::{Activation, ActivationTarget, Activator};
    let d = dirs();
    write_edge_json(&d.config, None, json!({}));
    let r = start(&d, tuning(&d, true)).await;
    let mut cfg = json!({"lan":"main","profiles":{"main":{"upstream_group":"g"}},
        "upstreams":{"u":{"protocol":"udp","ip":"127.0.0.1","port":9}},"upstream_groups":{"g":{"upstreams":["u"]}}});
    let target = |v, n: u8| ActivationTarget {
        object_id: format!("{n:064x}"),
        config_version: format!("{n:064x}"),
        config_hash: format!("{n:064x}"),
        config: Arc::new(picket_edge::desired::Desired::from_policy(
            serde_json::from_value(v).unwrap(),
        )),
        config_changed: true,
        from_disk: false,
        attempt_id: None,
        cautious: false,
        canonical: None,
        assignment: None,
    };
    let activator = picket_edge::dns::activation::DnsActivator;
    assert_eq!(
        activator.activate(&r.edge, &target(cfg.clone(), 1)).await,
        Activation::Active
    );
    let before = r.edge.active();
    cfg["profiles"]["main"]["lookup_providers"] = json!([{"provider":"custom","timing":"before_answer"}]);
    cfg["lookup_providers"] =
        json!({"custom":{"module":"fixture","config":{},"cache_generation":"0123456789abcdef"}});
    let candidate = target(cfg, 2);
    for result in [
        activator.activate(&r.edge, &candidate).await,
        r.edge.bundles.activate(&r.edge, &candidate).await,
    ] {
        assert!(
            matches!(result,Activation::Failed {ref reason,..} if reason.contains("fixture") && reason.contains("custom")),
            "{result:?}"
        );
        assert!(Arc::ptr_eq(&before, &r.edge.active()));
    }
    r.shutdown().await;
}

#[path = "support/publications.rs"]
mod publications;

/// Check each actual publisher snapshot, including cold upserts before deletes settle. The
/// config publication signals completion, so a fast intermediate swap cannot escape sampling.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn block_transitions_match_the_reference_at_every_publication() {
    let count = if std::env::var_os("PICKET_PARITY_LIVE").is_some_and(|v| v == "1") {
        200
    } else {
        12
    };
    let mut coverage = TransitionCoverage::default();
    for seed in 0..count {
        check_block_transition(seed, &mut coverage).await;
    }
    assert!(coverage.hot_removed && coverage.cold_removed, "{coverage:?}");
    assert!(
        coverage.to_hot && coverage.to_cold && coverage.flipped,
        "{coverage:?}"
    );
    assert!(
        coverage.hot_delta && coverage.cold_delta && coverage.settling,
        "{coverage:?}"
    );
    assert!(
        coverage.single_hot_shard && coverage.multiple_hot_shards,
        "{coverage:?}"
    );
    assert!(
        coverage.hot_renumbered && coverage.cold_renumbered,
        "{coverage:?}"
    );
}

/// A name that both versions block stays blocked at every publication, also when the rule that blocks it moves
/// to another shard: a block of a name gives way to one of a name below it, or the other way round.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_block_holds_while_its_rule_moves_to_another_shard() {
    use picket_rules::matcher::{BundleMatcher, BundlePurpose, Outcome};
    use publications::query::Query;
    use publications::{Observer, transition::Queries, until_config};

    let wide = ["||m.example^", "||t.example^"];
    let narrow = ["||shop.m.example^", "||a.t.example^"];
    // One name's rule narrows while the other's widens: no order of the shards is right for both.
    let (one, other) = ([wide[0], narrow[1]], [narrow[0], wide[1]]);
    let queries = Arc::new(Queries::new(
        ["shop.m.example", "www.shop.m.example", "a.t.example"].map(Query::name),
    ));
    let reference = |l: &[&str]| queries.reference(&BundleMatcher::new(BundlePurpose::Block, parse_rules(l)));
    for (way, old, new) in [
        ("narrower", wide, narrow),
        ("wider", narrow, wide),
        ("both at once", one, other),
    ] {
        let (old_ref, new_ref) = (reference(&old), reference(&new));
        assert!(old_ref.iter().chain(&new_ref).all(|o| *o == Outcome::Block));
        // One key in each shard.
        let base = build_sharded("moves", &old, None, 1);
        let next = build_sharded("moves", &new, None, 1);
        let up = FakeUpstream::plain(ok_upstream()).await;
        let core = MockCore::start().await;
        let d = dirs();
        write_edge_json(&d.config, Some(&core), json!({}));
        let first = core.set_config(&layer_config(
            &up,
            "moves",
            &publish(&core, &base.head, &base.blobs),
        ));
        let (send, mut recv) = tokio::sync::mpsc::unbounded_channel();
        let mut t = tuning(&d, true);
        t.bundles.observe = Some(Arc::new(Observer {
            bundle: "moves".into(),
            queries: Arc::clone(&queries),
            send,
        }));
        let r = start(&d, t).await;
        let empty = vec![Outcome::None; old_ref.len()];
        until_config(
            &mut recv,
            &queries,
            &first,
            &[&empty, &old_ref],
            &old_ref,
            "initial",
        )
        .await;
        let second = core.set_config(&layer_config(
            &up,
            "moves",
            &publish(&core, &next.head, &next.blobs),
        ));
        core.changed(&second);
        until_config(&mut recv, &queries, &second, &[&old_ref, &new_ref], &new_ref, way).await;
        r.shutdown().await;
    }
}

/// Notes at each publication whether some bundle blocks `name`, and whether one keeps the version it ran.
#[derive(Debug)]
struct Blocked {
    name: Vec<&'static [u8]>,
    seen: std::sync::Mutex<Vec<(bool, bool)>>,
}

impl Blocked {
    fn new(name: &'static str) -> Arc<Self> {
        Arc::new(Blocked {
            name: name.split('.').map(str::as_bytes).collect(),
            seen: std::sync::Mutex::default(),
        })
    }

    fn take(&self) -> Vec<(bool, bool)> {
        std::mem::take(&mut *self.seen.lock().unwrap())
    }
}

impl picket_edge::bundles::PublicationObserver for Blocked {
    fn published(&self, _: &picket_edge::edge::Edge, state: &picket_edge::edge::ActiveState) {
        let ctx = picket_rules::QueryCtx {
            qtype: 1,
            client_ip: None,
            client_names: &[],
            client_tags: &[],
        };
        let bundles = || state.bundles.bundles.values();
        let blocks = bundles()
            .any(|b| b.lookup_labels(&self.name, &ctx).outcome == picket_rules::matcher::Outcome::Block);
        self.seen
            .lock()
            .unwrap()
            .push((blocks, bundles().any(|b| b.keeps())));
    }
}

/// The rule that blocks a name moves from one bundle to the other, each a publication of its own: the first
/// keeps it until the config swap. Then the same with a second bundle that fails to load: the undo keeps it
/// too. In one publication, no version is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_block_holds_while_its_rule_moves_to_another_bundle() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let has = |b: &str, moved: bool| {
        let mut lines = vec!["||anchor.example^"];
        lines.extend(moved.then_some("||moved.example^"));
        build_bundle(b, &lines, None)
    };
    let two = |a: &str, b: &str| {
        let mut c = config(&up, json!({"a": a, "b": b}));
        c["profiles"]["default"]["block"] = json!(["a", "b"]);
        c
    };
    for (what, steps, fails) in [
        ("step by step", true, false),
        ("undone", true, true),
        ("at once", false, false),
    ] {
        let core = MockCore::start().await;
        let d = dirs();
        write_edge_json(&d.config, Some(&core), json!({}));
        let put = |b: &picket_bundle::compile::BuiltBundle| publish(&core, &b.head, &b.blobs);
        let seen = Blocked::new("moved.example");
        let mut t = tuning(&d, true);
        t.bundles.step_by_step = steps;
        // A failed attempt isn't tried again while the test looks.
        t.convergence.retry_min = Duration::from_secs(600);
        t.convergence.retry_max = Duration::from_secs(600);
        t.bundles.observe = Some(Arc::clone(&seen) as Arc<dyn picket_edge::bundles::PublicationObserver>);
        let first = core.set_config(&two(&put(&has("a", true)), &put(&has("b", false))));
        let r = start(&d, t).await;
        wait_live(&r, &first).await;
        assert!(wait_until(T, || r.edge.convergence.load().in_progress.is_none()).await);
        seen.take();

        let (a, b) = (has("a", false), has("b", true));
        let next = two(&put(&a), &put(&b));
        if fails {
            let shard = format!("blobs/{}", b.head.shards[0].base);
            core.with(|s| s.unavailable.insert(shard));
        }
        let second = core.set_config(&next);
        core.changed(&second);
        if fails {
            assert!(
                wait_until(T, || !events(&core, "activation_reverted").is_empty()).await,
                "{what}: {:#?}",
                r.edge.bundles.executed()
            );
        } else {
            wait_live(&r, &second).await;
            // The config is live a moment before `seen` has its publication.
            activation_ended(&r).await;
        }
        let seen = seen.take();
        assert!(seen.iter().all(|(blocks, _)| *blocks), "{what}: {seen:?}");
        assert_eq!(seen.iter().any(|(_, keeps)| *keeps), steps, "{what}: {seen:?}");
        assert!(
            !seen.last().unwrap().1,
            "{what}: the config swap drops it: {seen:?}"
        );
        // By the record: the edge's check of its storage can add a publication of the same versions.
        let x = r.edge.bundles.executed();
        assert_eq!(x.ran.len() > 1, steps, "{what}: {x:#?}");
        r.shutdown().await;
    }
}

#[derive(Default, Debug)]
struct TransitionCoverage {
    hot_removed: bool,
    cold_removed: bool,
    to_hot: bool,
    to_cold: bool,
    flipped: bool,
    hot_delta: bool,
    cold_delta: bool,
    settling: bool,
    single_hot_shard: bool,
    multiple_hot_shards: bool,
    /// The fresh phase's head gives a running shard number another range.
    hot_renumbered: bool,
    cold_renumbered: bool,
}

async fn check_block_transition(seed: u64, coverage: &mut TransitionCoverage) {
    use picket_bundle::shard_dir::ShardEntry;
    use picket_rules::Flags;
    use picket_rules::matcher::{BundleMatcher, BundlePurpose, Outcome};
    use publications::{Observer, transition::Transition, until_config};

    let name = "transition";
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let bundle_config = |head: &str| {
        let mut c = config(&up, json!({(name): head}));
        c["profiles"]["default"]["block"] = json!([name]);
        c
    };
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let corpus = Transition::new(seed);
    let queries = Arc::new(corpus.queries);
    let old: Vec<_> = corpus.old.rules.iter().map(String::as_str).collect();
    let new: Vec<_> = corpus.new.rules.iter().map(String::as_str).collect();
    let reference = |lines| queries.reference(&BundleMatcher::new(BundlePurpose::Block, parse_rules(lines)));
    let old_ref = reference(&old);
    let new_ref = reference(&new);
    let empty = vec![Outcome::None; old_ref.len()];
    assert_ne!(old_ref, new_ref, "seed {seed}");
    let old_place = |k: &str, flags| corpus.old.part(k, flags);
    let new_place = |k: &str, flags| corpus.new.part(k, flags);
    let base = build_sharded(name, &old, Some(&old_place), corpus.cap);
    coverage.single_hot_shard |= base.head.shards.len() == 1;
    coverage.multiple_hot_shards |= base.head.shards.len() > 1;
    let old_id = publish(&core, &base.head, &base.blobs);
    let cfg_id = core.set_config(&bundle_config(&old_id));
    let observe = || {
        let (send, recv) = tokio::sync::mpsc::unbounded_channel();
        let mut t = tuning(&d, true);
        t.bundles.observe = Some(Arc::new(Observer {
            bundle: name.into(),
            queries: Arc::clone(&queries),
            send,
        }));
        (t, recv)
    };
    let (t, mut recv) = observe();
    let r = start(&d, t).await;
    until_config(
        &mut recv,
        &queries,
        &cfg_id,
        &[&empty, &old_ref],
        &old_ref,
        &format!("seed {seed} initial"),
    )
    .await;

    let (head, store, hot, cold) = incremental(
        &base.head,
        &base.blobs,
        &base.hot_keys,
        &base.cold_keys,
        &new,
        Some(&new_place),
        1,
    );
    coverage.hot_delta |= head.shards.iter().any(|s| !s.deltas.is_empty());
    coverage.cold_delta |= head.cold_shards.iter().any(|s| !s.deltas.is_empty());
    let removed = |k: &String| !hot.contains_key(k) && !cold.contains_key(k);
    coverage.hot_removed |= base.hot_keys.keys().any(removed);
    coverage.cold_removed |= base.cold_keys.keys().any(removed);
    coverage.to_hot |= base.cold_keys.keys().any(|k| hot.contains_key(k));
    coverage.to_cold |= base.hot_keys.keys().any(|k| cold.contains_key(k));
    coverage.flipped |= base.hot_keys.iter().chain(&base.cold_keys).any(|(k, v)| {
        hot.get(k).or_else(|| cold.get(k)).is_some_and(|n| {
            v.is_plain_block()
                && n.is_plain_block()
                && v.flags().contains(Flags::B_SUBS) != n.flags().contains(Flags::B_SUBS)
        })
    });
    let delta_id = publish(&core, &head, &store);
    let cfg_delta = core.set_config(&bundle_config(&delta_id));
    core.changed(&cfg_delta);
    coverage.settling |= until_config(
        &mut recv,
        &queries,
        &cfg_delta,
        &[&old_ref, &new_ref],
        &new_ref,
        &format!("seed {seed} delta"),
    )
    .await;
    // Convergence persists the config and active maps after the observer sees the store.
    assert!(wait_until(T, || r.edge.convergence.load().in_progress.is_none()).await);
    // Bundle-only updates keep the stored config's version; active.json names its new heads.
    let disk_config = r.edge.active().config_version.clone().unwrap();
    r.shutdown().await;

    // Withhold both the config and its objects: the restarted edge must replay the stored chain.
    core.with(|s| {
        s.config = None;
        s.objects.clear();
    });
    let (t, mut recv) = observe();
    let r = start(&d, t).await;
    until_config(
        &mut recv,
        &queries,
        &disk_config,
        &[&empty, &new_ref],
        &new_ref,
        &format!("seed {seed} disk"),
    )
    .await;

    wait_head(&r, name, &delta_id).await;

    // A build from scratch numbers its shards from 1, as a head built without the running
    // one's numbering does (a lost head blob, a bundle recreated under its id): a number can name
    // another hash range than it does in the running head, and those shards swap at once with
    // the new directory (#153 step 0, X1).
    let full = build_sharded(name, &new, Some(&new_place), corpus.cap);
    let renumbered = |new: &[ShardEntry], old: &[ShardEntry]| {
        new.iter()
            .any(|e| old.iter().any(|o| o.shard == e.shard && o != e))
    };
    coverage.hot_renumbered |= renumbered(&full.head.shard_dir, &head.shard_dir);
    coverage.cold_renumbered |= renumbered(&full.head.cold_shard_dir, &head.cold_shard_dir);
    let full_id = publish(&core, &full.head, &full.blobs);
    let cfg_full = core.set_config(&bundle_config(&full_id));
    core.changed(&cfg_full);
    until_config(
        &mut recv,
        &queries,
        &cfg_full,
        &[&new_ref],
        &new_ref,
        &format!("seed {seed} fresh"),
    )
    .await;
    r.shutdown().await;
}

// ------------------------------------------------------------------------------------------------
// #153 step 5: the layer within a bundle (§3.2; §3.11 "within-bundle cases")

/// One within-bundle transition: two revisions of block bundle `layered`, the names its cold
/// part holds (forward), and its hot shards' cap.
struct LayerCase {
    label: &'static str,
    old: Vec<String>,
    new: Vec<String>,
    cold: Vec<String>,
    cap: u64,
    /// The new revision built from scratch with this cap (a split or merge of the hot shards),
    /// instead of as deltas over the old one.
    fresh_cap: Option<u64>,
    /// Held to the intermediate assertion (false for a case step 5 leaves without a layer).
    intermediate: bool,
    /// A lookup provider's scope excludes the bundle ([`excluding_config`]).
    exclude: bool,
}

fn lines(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

impl LayerCase {
    fn new(label: &'static str, old: &[&str], new: &[&str], cold: &[&str], cap: u64) -> Self {
        Self {
            label,
            old: lines(old),
            new: lines(new),
            cold: lines(cold),
            cap,
            fresh_cap: None,
            intermediate: true,
            exclude: false,
        }
    }

    /// The same case the other way round (the addition direction of a removal).
    fn reversed(&self) -> Self {
        Self {
            label: self.label,
            old: self.new.clone(),
            new: self.old.clone(),
            cold: self.cold.clone(),
            cap: self.fresh_cap.unwrap_or(self.cap),
            fresh_cap: self.fresh_cap.map(|_| self.cap),
            intermediate: self.intermediate,
            exclude: self.exclude,
        }
    }
}

/// The names `||name^`, `|name^`, `/regex/` and `@@…` rules in `revisions` name, each with a
/// subdomain, a near miss and its parent: the corpus a case is checked on.
fn layer_probes(revisions: &[&[String]]) -> Vec<String> {
    let mut out = std::collections::BTreeSet::new();
    for l in revisions.iter().flat_map(|r| r.iter()) {
        let body = l.trim_start_matches("@@");
        // A regex pattern names the text it matches, its dots escaped.
        let name = match body.strip_prefix('/').and_then(|b| b.split_once('/')) {
            Some((re, _)) => re.trim_start_matches('^').trim_end_matches('$').replace('\\', ""),
            None => {
                let body = body.trim_start_matches('|');
                let Some(end) = body.find(['^', '$']) else {
                    continue;
                };
                body[..end].to_owned()
            }
        };
        let name = name.as_str();
        if name.parse::<std::net::IpAddr>().is_ok() {
            continue;
        }
        out.insert(name.to_owned());
        out.insert(format!("sub.{name}"));
        out.insert(format!("near{name}"));
        if let Some((_, parent)) = name.split_once('.') {
            out.insert(parent.to_owned());
        }
    }
    out.into_iter().collect()
}

fn layer_config(up: &FakeUpstream, name: &str, head: &str) -> Value {
    let mut c = config(up, json!({(name): head}));
    c["profiles"]["default"]["block"] = json!([name]);
    c
}

/// [`layer_config`] with a lookup provider (the scripted module, [`scripted`]) attached to the
/// profile, whose scope excludes bundle `name`.
fn excluding_config(up: &FakeUpstream, name: &str, head: &str) -> Value {
    let mut c = layer_config(up, name, head);
    c["profiles"]["default"]["lookup_providers"] = json!([{"provider": "vp", "timing": "before_answer"}]);
    c["profiles"]["default"]["before_answer_budget_ms"] = 500.into();
    c["lookup_providers"] = json!({"vp": {"module": "scripted", "config": {}, "cache_generation": "0123456789abcdef",
        "before_answer_timeout_ms": 500, "after_answer_timeout_ms": 2000, "fail_mode": "open",
        "scope": {"exclude_bundles": [name], "qtypes": ["A", "AAAA"]}}});
    c
}

/// Runs `c` on a fresh edge: the old revision loaded whole, then the new one activated part by
/// part, every publication checked ([`run_layer`]).
async fn layer_transition(c: &LayerCase, way: &str) -> publications::Seen {
    use picket_rules::compile::Part;
    use picket_rules::name::reverse_dotted;
    let old = str_refs(&c.old);
    let new = str_refs(&c.new);
    let cold: std::collections::BTreeSet<String> = c.cold.iter().map(|n| reverse_dotted(n)).collect();
    let place = |k: &str, _: picket_rules::Flags| if cold.contains(k) { Part::Cold } else { Part::Hot };
    let base = build_sharded(LAYERED, &old, Some(&place), c.cap);
    let (head, store) = match c.fresh_cap {
        Some(cap) => {
            let b = build_sharded(LAYERED, &new, Some(&place), cap);
            (b.head, b.blobs)
        }
        None => {
            let (h, s, _, _) = incremental(
                &base.head,
                &base.blobs,
                &base.hot_keys,
                &base.cold_keys,
                &new,
                Some(&place),
                1,
            );
            (h, s)
        }
    };
    run_layer(
        &format!("{} ({way})", c.label),
        (&c.old, &base.head, &base.blobs),
        (&c.new, &head, &store),
        c.intermediate,
        c.exclude,
    )
    .await
}

const LAYERED: &str = "layered";

/// One revision: its rules, its head and the blobs it names.
type Rev<'a> = (&'a [String], &'a picket_bundle::head::Head, &'a Store);

/// Loads `old` whole on a fresh edge, then activates `new` part by part, every publication
/// checked ([`publications::until_layered`]). Returns what it saw. `exclude`: a lookup
/// provider's scope excludes the bundle ([`excluding_config`]).
async fn run_layer(
    label: &str,
    old: Rev<'_>,
    new: Rev<'_>,
    intermediate: bool,
    exclude: bool,
) -> publications::Seen {
    use picket_rules::matcher::{BundleMatcher, BundlePurpose, Outcome};
    use publications::query::Query;
    use publications::transition::Queries;
    use publications::{Observer, until_layered};

    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let queries = Arc::new(Queries::new(
        layer_probes(&[old.0, new.0]).iter().map(|n| Query::name(n)),
    ));
    let reference = |l: &[String]| {
        queries.reference(&BundleMatcher::new(
            BundlePurpose::Block,
            parse_rules(&str_refs(l)),
        ))
    };
    let (old_ref, new_ref) = (reference(old.0), reference(new.0));
    let empty = vec![Outcome::None; old_ref.len()];
    let cfg_of = |id: &str| {
        if exclude {
            excluding_config(&up, LAYERED, id)
        } else {
            layer_config(&up, LAYERED, id)
        }
    };
    let old_id = publish(&core, old.1, old.2);
    let cfg_old = core.set_config(&cfg_of(&old_id));
    let (send, mut recv) = tokio::sync::mpsc::unbounded_channel();
    let mut t = tuning(&d, true);
    if exclude {
        t.lookup_registry = Some(scripted().1);
    }
    t.bundles.observe = Some(Arc::new(Observer {
        bundle: LAYERED.into(),
        queries: Arc::clone(&queries),
        send,
    }));
    let r = start(&d, t).await;
    until_layered(
        &mut recv,
        &queries,
        &cfg_old,
        &[&empty, &old_ref],
        &old_ref,
        &format!("{label} initial"),
        true,
    )
    .await;
    let new_id = publish(&core, new.1, new.2);
    let cfg_new = core.set_config(&cfg_of(&new_id));
    core.changed(&cfg_new);
    let seen = until_layered(
        &mut recv,
        &queries,
        &cfg_new,
        &[&old_ref, &new_ref],
        &new_ref,
        label,
        intermediate,
    )
    .await;
    wait_head(&r, LAYERED, &new_id).await;
    assert!(
        r.edge
            .active()
            .bundles
            .get(LAYERED)
            .is_some_and(|b| b.layer().is_empty()),
        "{label}: no layer once the config is live"
    );
    // Each head's overrides.bin is kept for a later layer (§3.8), through the GC after the swap.
    let kept = |h: &picket_bundle::head::Head| {
        let blob = &h.overrides.as_ref().unwrap().blob;
        d.data.join(format!("bundles/{LAYERED}/blobs/{blob}")).exists()
    };
    assert!(
        wait_until(T, || kept(new.1) && kept(old.1)).await,
        "{label}: overrides.bin kept"
    );
    r.shutdown().await;
    seen
}

/// Runs `c` both ways, each on its own edge, asserting a layer was attached each way.
async fn layered_both_ways(c: &LayerCase) {
    for (case, way) in [(c, "forward"), (&c.reversed(), "reverse")] {
        let seen = layer_transition(case, way).await;
        assert!(seen.layer > 0, "{} ({way}): a layer attached: {seen:?}", c.label);
        assert!(
            seen.publications > 2,
            "{} ({way}): published step by step: {seen:?}",
            c.label
        );
    }
}

/// The owner's reported case (a92d0bd `wire-publications.json`), both ways: a cold `||parent^`
/// and a hot `@@||shop.parent^` removed (the old cold block survives the hot swap through the
/// cold union until the settle), and added (the cold upsert comes before the hot swap). The
/// layer keeps `shop.parent` unblocked at every publication.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_reported_cold_block_and_hot_exception_stay_unblocked_both_ways() {
    let c = LayerCase::new(
        "reported",
        &[
            "||parent.demo^",
            "@@||shop.parent.demo^",
            "||anchor.demo^",
            "||keep.demo^",
        ],
        &["||anchor.demo^", "||keep.demo^"],
        &["parent.demo", "anchor.demo"],
        8,
    );
    layered_both_ways(&c).await;
}

/// Hot–hot: the parent's block and the child's exception in different hot shards, both removed
/// (and added). The names' labels are short, so they start differently.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_block_and_its_exception_in_two_hot_shards_stay_unblocked_both_ways() {
    let c = LayerCase::new(
        "hot-hot",
        &[
            "||k49.demo^",
            "@@||shop.k49.demo^",
            "||a.fil.demo^",
            "||b.fil.demo^",
            "||anchor.demo^",
        ],
        &["||a.fil.demo^", "||b.fil.demo^", "||anchor.demo^"],
        &["anchor.demo"],
        1,
    );
    // Whichever revision's directory runs, the two are apart.
    for revision in [&c.old, &c.new] {
        let place = cold_if(&["demo.anchor"]);
        let head = build_sharded(LAYERED, &str_refs(revision), Some(&place), c.cap).head;
        let dir = head.dir().unwrap();
        let shard =
            |key: &str| dir.shard_of(picket_bundle::hash::KeyHash::of(head.hash_seed, key.as_bytes()));
        assert_ne!(shard("demo.k49"), shard("demo.k49.shop"), "{revision:?}");
    }
    layered_both_ways(&c).await;
}

/// Hot–patterns: a key's block with a pattern's exception, and a pattern's block with a key's
/// exception, each removed and added: the patterns step runs after the hot steps.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_and_a_pattern_overriding_each_other_stay_unblocked_both_ways() {
    for (label, pair) in [
        (
            "hot-patterns (key block)",
            ["||parent.demo^", "@@/shop\\.parent\\.demo/"],
        ),
        (
            "hot-patterns (pattern block)",
            ["/parent\\.demo/", "@@||shop.parent.demo^"],
        ),
    ] {
        let c = LayerCase::new(
            label,
            &[pair[0], pair[1], "||filler.demo^", "||anchor.demo^"],
            &["||filler.demo^", "||anchor.demo^"],
            &["anchor.demo"],
            8,
        );
        layered_both_ways(&c).await;
    }
}

/// Names for the cycle: parents `px`, `py` hashing to one hot shard of a head capped at two keys
/// per shard, their children `c.px`, `c.py` to another, with a filler on each side so the
/// directory splits there. The parents' labels are short, so a child starts differently from its
/// parent and can go to another shard.
fn cycle_names() -> [String; 6] {
    use picket_bundle::hash::KeyHash;
    use picket_rules::name::reverse_dotted;
    for i in 0..100u32 {
        let px = format!("x{i}.demo");
        let py = format!("y{i}.demo");
        let (cx, cy) = (format!("c.{px}"), format!("c.{py}"));
        for j in 0..64u32 {
            let (f0, f1) = (format!("a{j}.demo"), format!("b{j}.demo"));
            let old = [
                format!("||{px}^"),
                format!("@@||{cx}^"),
                format!("||{f0}^"),
                format!("||{f1}^"),
            ];
            let b = build_sharded("layered", &str_refs(&old), None, 2);
            let dir = b.head.dir().unwrap();
            let shard = |n: &str| dir.shard_of(KeyHash::of(b.head.hash_seed, reverse_dotted(n).as_bytes()));
            if dir.entries().len() == 2
                && shard(&px) == shard(&py)
                && shard(&px) == shard(&f0)
                && shard(&cx) == shard(&cy)
                && shard(&cx) == shard(&f1)
                && shard(&px) != shard(&cx)
            {
                return [px, py, cx, cy, f0, f1];
            }
            if j > 8 {
                break;
            }
        }
    }
    panic!("no names for the cycle");
}

/// The cycle (§3.1): shard 1 drops the block of `px` and adds that of `py`; shard 2 drops the
/// exception for `c.px` and adds one for `c.py`. Every order of the two swaps exposes a name
/// without the layer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cycle_between_two_shards_stays_unblocked_both_ways() {
    let [px, py, cx, cy, f0, f1] = cycle_names();
    let fill = [format!("||{f0}^"), format!("||{f1}^")];
    let old = [
        format!("||{px}^"),
        format!("@@||{cx}^"),
        fill[0].clone(),
        fill[1].clone(),
    ];
    let new = [
        format!("||{py}^"),
        format!("@@||{cy}^"),
        fill[0].clone(),
        fill[1].clone(),
    ];
    let c = LayerCase::new("cycle", &str_refs(&old), &str_refs(&new), &[], 2);
    layered_both_ways(&c).await;
}

/// `head` (whose hot keys are `hot`) with hot shard `n` split by the next hash bit into two new
/// shards numbered on from the head's, each a new base: the split core makes when a shard passes
/// its cap.
fn split_hot(
    head: &picket_bundle::head::Head,
    store: &Store,
    hot: &std::collections::BTreeMap<String, picket_bundle::Value>,
    n: u32,
) -> (picket_bundle::head::Head, Store) {
    use picket_bundle::hash::KeyHash;
    use picket_bundle::writer::HotBaseWriter;
    let seed = head.hash_seed;
    let mut next = head.next_shard;
    let (d2, pair) = head.dir().unwrap().split(n, &mut next).unwrap();
    let mut h = head.clone();
    let mut store = store.clone();
    h.shard_dir = d2.entries().to_vec();
    h.next_shard = next;
    h.shards.retain(|r| r.shard != n);
    for e in pair {
        let mut w = HotBaseWriter::new(&h.bundle, e.shard, seed);
        for (k, v) in hot {
            if d2.shard_of(KeyHash::of(seed, k.as_bytes())) == e.shard {
                w.insert(k.as_bytes(), *v).unwrap();
            }
        }
        let base = w.finish().unwrap();
        for (_, f) in &base.files {
            store.insert(f.id.clone(), f.bytes.clone());
        }
        store.insert(base.manifest.id.clone(), base.manifest.bytes.clone());
        h.shards.push(picket_bundle::head::ShardRef {
            shard: e.shard,
            base: base.id().to_owned(),
            seq: 0,
            checksum: base.checksum,
            deltas: Vec::new(),
            base_seq: 0,
            ram: 0,
            scratch: 0,
        });
    }
    h.shards.sort_by_key(|r| r.shard);
    picket_bundle::alloc::rehint(&mut h, &|id| store.get(id).cloned()).unwrap();
    (h, store)
}

/// A hot split carrying an exception's shard, and the merge back (§3.11): the parent's block
/// and the child's exception sit in two hot shards; the next revision drops both while the
/// exception's shard splits (a group under an intermediate directory, after the shard swapped
/// alone), and the way back merges it while both come back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_split_and_a_merge_carrying_an_exception_stay_unblocked() {
    use picket_bundle::hash::KeyHash;
    use picket_rules::name::reverse_dotted;
    let place = cold_if(&["anchor.demo"]);
    let found = (0..512u32).find_map(|i| {
        let (p, e) = (format!("p{i}.split.demo"), format!("shop.p{i}.split.demo"));
        let a = lines(&[
            &format!("||{p}^"),
            &format!("@@||{e}^"),
            &format!("||g{i}a.split.demo^"),
            &format!("||g{i}b.split.demo^"),
            "||anchor.demo^",
        ]);
        let base = build_sharded(LAYERED, &str_refs(&a), Some(&place), 2);
        let dir = base.head.dir().unwrap();
        let seed = base.head.hash_seed;
        let shard = |n: &str| dir.shard_of(KeyHash::of(seed, reverse_dotted(n).as_bytes()));
        let (sp, se) = (shard(&p), shard(&e));
        (sp != se).then_some((i, a, base, se))
    });
    let (i, a, base, n) = found.expect("a layout with the block and its exception apart");
    let b = lines(&[
        &format!("||g{i}a.split.demo^"),
        &format!("||g{i}b.split.demo^"),
        &format!("||h{i}a.split.demo^"),
        &format!("||h{i}b.split.demo^"),
        "||anchor.demo^",
    ]);
    let (h0, s0, hot, _) = incremental(
        &base.head,
        &base.blobs,
        &base.hot_keys,
        &base.cold_keys,
        &str_refs(&b),
        Some(&place),
        1,
    );
    let (split, store) = split_hot(&h0, &s0, &hot, n);
    assert!(split.shard_dir.len() > base.head.shard_dir.len());
    for (label, old, new) in [
        (
            "split",
            (&a[..], &base.head, &base.blobs),
            (&b[..], &split, &store),
        ),
        (
            "merge",
            (&b[..], &split, &store),
            (&a[..], &base.head, &base.blobs),
        ),
    ] {
        let seen = run_layer(label, old, new, true, false).await;
        assert!(seen.layer > 0, "{label}: a layer attached: {seen:?}");
    }
}

/// A rewrite and a self-CNAME rewrite of `q` in two parts (a key and a pattern) beside `||q^`,
/// with block lines added above the first, then removed: block-only edits keep the overrides
/// and the answers digest, so the fast path takes them with no layer, and every publication
/// answers `q` as both revisions do (§3.1 "rewrite order"; §3.2: orders stored as ranks).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rewrite_order_holds_on_the_fast_path_both_ways() {
    let rewrites = [
        "||q.demo^",
        "||q.demo^$dnsrewrite=a.example",
        "/^q\\.demo$/$dnsrewrite=q.demo",
        "||anchor.demo^",
    ];
    let mut above = vec!["||b1.demo^", "||b2.demo^", "||b3.demo^"];
    above.extend(rewrites);
    let c = LayerCase::new("rewrite order", &rewrites, &above, &["anchor.demo"], 1);
    for (case, way) in [(&c, "forward"), (&c.reversed(), "reverse")] {
        let seen = layer_transition(case, way).await;
        assert_eq!(
            seen.layer, 0,
            "rewrite order ({way}): the fast path attaches no layer"
        );
    }
}

/// §3.2's response-stage case, in step 5: a bundle whose heads hold answers (a host mapping and
/// a rewrite) attaches no layer, so it activates as before; the intermediate assertion comes
/// with step 6's answer rule.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bundle_holding_answers_attaches_no_layer() {
    let c = LayerCase {
        intermediate: false,
        ..LayerCase::new(
            "has_answers",
            &[
                "||parent.demo^",
                "@@||shop.parent.demo^",
                "||t.demo^",
                "||mapped.demo^$dnsrewrite=192.0.2.7",
                "||anchor.demo^",
            ],
            &["||mapped.demo^$dnsrewrite=192.0.2.7", "||anchor.demo^"],
            &["parent.demo", "anchor.demo"],
            8,
        )
    };
    for (case, way) in [(&c, "forward"), (&c.reversed(), "reverse")] {
        let seen = layer_transition(case, way).await;
        assert_eq!(seen.layer, 0, "has_answers ({way}): no layer: {seen:?}");
    }
}

/// #153 step 5 review, 4: a bundle a lookup provider's scope excludes takes no layer. Its old
/// `||n^$important` with `@@||n^` and its new `||n^` both keep `n` in the bundle, so out of the
/// provider's scope. A layer holding the old exception would take `n` out of the exclusion once
/// the new part swaps in, until the config swap, but for the version the bundle keeps: the run without
/// the exclusion has both.
/// The object's plan alone keeps it off (step 6): the exclusion beside the block role stages
/// the bundle (`TwoRoles`), and a staged bundle takes no layer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_excluded_bundle_attaches_no_layer_and_keeps_its_names_excluded() {
    let c = LayerCase::new(
        "excluded",
        &["||n.demo^$important", "@@||n.demo^", "||anchor.demo^"],
        &["||n.demo^", "||anchor.demo^"],
        &[],
        8,
    );
    let control = layer_transition(&c, "not excluded").await;
    assert!(control.layer > 0, "not excluded: a layer attached: {control:?}");
    assert!(
        control.left_scope.is_empty(),
        "not excluded: the version kept holds the block: {control:?}"
    );
    let excluded = LayerCase { exclude: true, ..c };
    for (case, way) in [(&excluded, "forward"), (&excluded.reversed(), "reverse")] {
        let seen = layer_transition(case, way).await;
        assert_eq!(seen.layer, 0, "excluded ({way}): no layer: {seen:?}");
        assert!(
            seen.left_scope.is_empty(),
            "excluded ({way}): every name both revisions exclude stays excluded: {seen:?}"
        );
    }
}

/// #153 step 5 review, 8: a layer file that can't be had for now (core answers 503) fails the
/// attempt at phase 1, which attaches the layers (step 6; the bundle's `overrides`), so it is
/// retried with its layer rather than going on without one; nothing was published, and the head
/// step never ran without it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_layer_file_unavailable_for_now_fails_phase_1_for_a_retry_with_it() {
    use picket_rules::matcher::{BundleMatcher, BundlePurpose};
    use publications::query::Query;
    use publications::transition::Queries;
    use publications::{Observer, until_layered};

    let old = lines(&["||parent.demo^", "@@||shop.parent.demo^", "||anchor.demo^"]);
    let new = lines(&["||parent.demo^", "||anchor.demo^", "||more.demo^"]);
    let b1 = build_sharded(LAYERED, &str_refs(&old), None, 8);
    let (h2, s2, _, _) = incremental(
        &b1.head,
        &b1.blobs,
        &b1.hot_keys,
        &b1.cold_keys,
        &str_refs(&new),
        None,
        1,
    );
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let queries = Arc::new(Queries::new(
        layer_probes(&[&old, &new]).iter().map(|n| Query::name(n)),
    ));
    let reference = |l: &[String]| {
        queries.reference(&BundleMatcher::new(
            BundlePurpose::Block,
            parse_rules(&str_refs(l)),
        ))
    };
    let (old_ref, new_ref) = (reference(&old), reference(&new));
    let empty = vec![picket_rules::matcher::Outcome::None; old_ref.len()];
    let id1 = publish(&core, &b1.head, &b1.blobs);
    let cfg1 = core.set_config(&layer_config(&up, LAYERED, &id1));
    let (send, mut recv) = tokio::sync::mpsc::unbounded_channel();
    let mut t = tuning(&d, true);
    t.bundles.observe = Some(Arc::new(Observer {
        bundle: LAYERED.into(),
        queries: Arc::clone(&queries),
        send,
    }));
    let r = start(&d, t).await;
    until_layered(
        &mut recv,
        &queries,
        &cfg1,
        &[&empty, &old_ref],
        &old_ref,
        "initial",
        true,
    )
    .await;
    // The new head's overrides.bin is unavailable for now.
    let key = format!("blobs/{}", h2.overrides.as_ref().unwrap().blob);
    core.with(|s| {
        s.unavailable.insert(key.clone());
    });
    let id2 = publish(&core, &h2, &s2);
    let cfg2 = core.set_config(&layer_config(&up, LAYERED, &id2));
    core.changed(&cfg2);
    let failed = || {
        events(&core, "activation_failed")
            .into_iter()
            .filter(|e| e["bundle"] == LAYERED && e["part"] == "overrides")
            .collect::<Vec<_>>()
    };
    assert!(
        wait_until(T, || !failed().is_empty()).await,
        "phase 1 fails while the file is unavailable: {:#?}",
        events(&core, "activation_failed")
    );
    assert!(
        failed()[0]["reason"].as_str().unwrap().contains(&file_of(&key)),
        "{:#?}",
        failed()
    );
    let b = r.edge.active().bundles.get(LAYERED).cloned().unwrap();
    assert_eq!(
        b.head(),
        id1.as_str(),
        "the head step didn't run without its layer"
    );
    assert!(b.layer().is_empty(), "phase 1 published nothing");
    drop(b);
    core.with(|s| {
        s.unavailable.remove(&key);
    });
    let seen = until_layered(
        &mut recv,
        &queries,
        &cfg2,
        &[&old_ref, &new_ref],
        &new_ref,
        "retried",
        true,
    )
    .await;
    assert!(seen.layer > 0, "the retry attaches the layer: {seen:?}");
    wait_head(&r, LAYERED, &id2).await;
    let head_events: Vec<Value> = events(&core, "activated")
        .into_iter()
        .filter(|e| {
            e["bundle"] == LAYERED && e["part"] == "head" && e["head"] == picket_api::ids::short_id(&id2)
        })
        .collect();
    assert!(
        head_events.iter().all(|e| e.get("no_layer").is_none()),
        "{head_events:#?}"
    );
    r.shutdown().await;
}

/// #153 step 5 review, 3: the activation layers count against the budget of the whole config.
/// Bundle `la` (many exceptions, one dropped) needs a layer of both its files, which its own plan
/// holds; but the layer stays resident until the config swap, and with it bundle `lb`'s next step
/// (its hot part split finer, every shard swapping at once) would peak over the budget. Without
/// the layer everything fits: the object's plan leaves the layer off, `la`'s head step runs
/// without one (`no_layer` on its `activated` event), and the config goes live.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_layer_that_would_push_a_later_bundle_over_the_budget_is_left_off() {
    use picket_bundle::head::{PATTERNS, RICH};
    use picket_edge::bundles::plan::{Current, Layer, plan};
    use picket_rules::matcher::BundlePurpose;
    const MIB: u64 = 1 << 20;
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let mut a_old = vec!["||la.demo^".to_owned()];
    a_old.extend((0..22_000).map(|i| format!("@@||e{i}.la.demo^")));
    let a_new: Vec<String> = a_old
        .iter()
        .filter(|l| *l != "@@||e7.la.demo^")
        .cloned()
        .collect();
    let a1 = built("la", BundlePurpose::Block, &a_old, 1_000_000);
    let a2 = built("la", BundlePurpose::Block, &a_new, 1_000_000);
    assert_ne!(a1.head.overrides, a2.head.overrides);
    let b_rules = spread("lb", 5, 100_000);
    let b1 = built("lb", BundlePurpose::Block, &b_rules, 12_000);
    let b2 = built("lb", BundlePurpose::Block, &b_rules, 6_000);
    let cfg = |a: &str, b: &str, budget_mib: u64| {
        let mut c = config(&up, json!({"la": a, "lb": b}));
        c["profiles"]["default"]["block"] = json!(["la", "lb"]);
        c["memory"] = json!({"bundle_budget_mib": budget_mib, "overlay_budget_mib": 64});
        c
    };
    let (ida1, idb1) = (
        publish(&core, &a1.head, &a1.blobs),
        publish(&core, &b1.head, &b1.blobs),
    );
    let cfg1 = core.set_config(&cfg(&ida1, &idb1, 256));
    let r = start(&d, tuning(&d, true)).await;
    wait_live(&r, &cfg1).await;
    wait_head(&r, "la", &ida1).await;
    wait_head(&r, "lb", &idb1).await;
    // Each bundle's plan from what is resident: `la` then `lb` (both running, in name order),
    // with and without `la`'s layer.
    let (ida2, idb2) = (a2.head.to_blob().1, b2.head.to_blob().1);
    let (pa, pa_without, pb, pb_without) = {
        let active = r.edge.active();
        let (ba, bb) = (
            active.bundles.get("la").unwrap(),
            active.bundles.get("lb").unwrap(),
        );
        let start = picket_bundle::matcher::Bundle::memory_of([&**ba, &**bb]) as u64;
        fn current<'a>(
            b: &'a picket_bundle::matcher::Bundle,
            h: &'a picket_bundle::head::Head,
        ) -> Current<'a> {
            Current {
                bundle: Some(b),
                rich_id: h.segment(RICH),
                patterns_id: h.segment(PATTERNS),
            }
        }
        let ca = current(ba, &a1.head);
        let cb = current(bb, &b1.head);
        let pa = plan(&ca, &a2.head, &ida2, true, start, u64::MAX);
        // Under a budget its layer passes, the plan leaves the layer off.
        let pa_without = plan(&ca, &a2.head, &ida2, true, start, pa.peak - 1);
        let pb = plan(&cb, &b2.head, &idb2, true, pa.end, u64::MAX);
        let pb_without = plan(&cb, &b2.head, &idb2, true, pa_without.end, u64::MAX);
        (pa, pa_without, pb, pb_without)
    };
    assert!(matches!(pa.layer, Layer::Attach(_)), "{:?}", pa.layer);
    assert!(
        matches!(pa_without.layer, Layer::Refused(..)),
        "{:?}",
        pa_without.layer
    );
    // The smallest budget that holds every step without the layer, and `la`'s own plan with it.
    let fits = pa.peak.max(pa_without.peak).max(pb_without.peak);
    let budget_mib = fits.div_ceil(MIB);
    assert!(
        pb.peak > budget_mib * MIB,
        "with the layer `lb` would peak over {budget_mib} MiB: la {} / {}, lb {} / {} bytes \
         (with / without the layer)",
        pa.peak,
        pa_without.peak,
        pb.peak,
        pb_without.peak
    );
    let idb2 = publish(&core, &b2.head, &b2.blobs);
    let ida2 = publish(&core, &a2.head, &a2.blobs);
    let cfg2 = core.set_config(&cfg(&ida2, &idb2, budget_mib));
    core.changed(&cfg2);
    wait_live(&r, &cfg2).await;
    wait_head(&r, "la", &ida2).await;
    wait_head(&r, "lb", &idb2).await;
    assert!(
        events(&core, "activation_failed").is_empty(),
        "{:#?}",
        events(&core, "activation_failed")
    );
    let head_event = || {
        events(&core, "activated").into_iter().find(|e| {
            e["bundle"] == "la" && e["part"] == "head" && e["head"] == picket_api::ids::short_id(&ida2)
        })
    };
    assert!(
        wait_until(T, || head_event().is_some()).await,
        "la's head step is reported"
    );
    let ev = head_event().unwrap();
    // The object's plan leaves the layer off (step 6): its degraded re-plan drops each layer
    // that doesn't fit beside the later steps (#153 §3.9).
    assert!(
        ev["no_layer"]
            .as_str()
            .is_some_and(|w| w.contains("its layer doesn't fit the budget")),
        "{ev:#}"
    );
    r.shutdown().await;
}

/// An edge running block bundle `layered` at revision O, observed, for the cases that stop an
/// activation part-way.
struct Stuck {
    up: FakeUpstream,
    core: MockCore,
    _d: Dirs,
    r: Running,
    recv: tokio::sync::mpsc::UnboundedReceiver<publications::Publication>,
    queries: Arc<publications::transition::Queries>,
}

/// Where the stuck cases' keys go: `parent.demo` and `anchor.demo` cold, the rest hot.
fn stuck_part(k: &str, _: picket_rules::Flags) -> picket_rules::compile::Part {
    if ["parent.demo", "anchor.demo"]
        .iter()
        .any(|n| picket_rules::name::reverse_dotted(n) == k)
    {
        picket_rules::compile::Part::Cold
    } else {
        picket_rules::compile::Part::Hot
    }
}

const STUCK_O: &[&str] = &[
    "||parent.demo^",
    "@@||shop.parent.demo^",
    "||x.demo^",
    "||w.demo^",
    "||anchor.demo^",
];
const STUCK_T1: &[&str] = &["||x.demo^", "||w.demo^", "||y.demo^", "||anchor.demo^"];
const STUCK_T2: &[&str] = &[
    "||parent.demo^",
    "@@||shop.parent.demo^",
    "@@||w.demo^",
    "||w.demo^",
    "||anchor.demo^",
];

impl Stuck {
    async fn start(o: &picket_bundle::compile::BuiltBundle) -> Self {
        Self::start_with(o, true).await
    }

    /// `revert`: a failed attempt goes back to O ([`BundleTuning::revert`]); off, it stays
    /// part-way, the leftover a revert that can't run leaves.
    async fn start_with(o: &picket_bundle::compile::BuiltBundle, revert: bool) -> Self {
        use publications::query::Query;
        use publications::transition::Queries;
        let up = FakeUpstream::plain(ok_upstream()).await;
        let core = MockCore::start().await;
        let d = dirs();
        write_edge_json(&d.config, Some(&core), json!({}));
        let all: Vec<String> = [STUCK_O, STUCK_T1, STUCK_T2]
            .concat()
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        let queries = Arc::new(Queries::new(layer_probes(&[&all]).iter().map(|n| Query::name(n))));
        let o_id = publish(&core, &o.head, &o.blobs);
        let cfg = core.set_config(&layer_config(&up, "layered", &o_id));
        let (send, mut recv) = tokio::sync::mpsc::unbounded_channel();
        let mut t = tuning(&d, true);
        t.bundles.revert = revert;
        t.bundles.observe = Some(Arc::new(publications::Observer {
            bundle: "layered".into(),
            queries: Arc::clone(&queries),
            send,
        }));
        let r = start(&d, t).await;
        let o_ref = Self::reference_of(&queries, STUCK_O);
        let empty = vec![picket_rules::matcher::Outcome::None; o_ref.len()];
        publications::until_layered(&mut recv, &queries, &cfg, &[&empty, &o_ref], &o_ref, "O", true).await;
        Self {
            up,
            core,
            _d: d,
            r,
            recv,
            queries,
        }
    }

    fn reference_of(
        queries: &publications::transition::Queries,
        l: &[&str],
    ) -> Vec<picket_rules::matcher::Outcome> {
        use picket_rules::matcher::{BundleMatcher, BundlePurpose};
        queries.reference(&BundleMatcher::new(BundlePurpose::Block, parse_rules(l)))
    }

    /// Offers `head`; returns the config id.
    fn offer(&self, head: &str) -> String {
        let id = self.core.set_config(&layer_config(&self.up, "layered", head));
        self.core.changed(&id);
        id
    }

    /// Waits for an attempt that failed on a hot shard after phase 1 attached the layer: with the
    /// revert on, until it went back to O (no layer, O's versions); off, with the layer still
    /// attached. Checks every publication so far against `revisions`, the revert's included;
    /// with the revert on, the revert's last publication (the live bundle can already be the
    /// retry's, whose phase 1 attaches the layer again), else the live bundle.
    async fn until_stuck(&mut self, revisions: &[&[picket_rules::matcher::Outcome]], phase: &str) {
        let core = &self.core;
        if self.r.edge.bundles.tuning.revert {
            assert!(
                wait_until(T, || !events(core, "activation_reverted").is_empty()).await,
                "{phase}: the failed attempt goes back to O: {:#?}",
                events(core, "activation_failed")
            );
            // Every publication of the revert went out before its event: after the attempt's
            // layered ones, one with no layer and O whole is the revert's last.
            let (mut layered, mut back) = (false, None);
            while let Ok(p) = self.recv.try_recv() {
                self.queries.check_unblocked(revisions, &p.outcomes, phase);
                if p.layer > 0 {
                    layered = true;
                } else if layered && back.is_none() {
                    back = Some(p.versions);
                }
            }
            assert!(layered, "{phase}: the attempt attached the layer");
            assert!(
                matches!(back, Some(Some(BundleVersion::Plain(_)))),
                "{phase}: the revert drops the layer, O whole again: {back:?}"
            );
            return;
        }
        assert!(
            wait_until(T, || events(core, "activation_failed")
                .iter()
                .any(|e| e["bundle"] == "layered"
                    && e["part"].as_str().is_some_and(|p| p.starts_with("shards/"))))
            .await,
            "{phase}: an attempt failed on a hot shard: {:#?}",
            events(core, "activation_failed")
        );
        while let Ok(p) = self.recv.try_recv() {
            self.queries.check_unblocked(revisions, &p.outcomes, phase);
        }
        let b = self.r.edge.active().bundles.get("layered").cloned().unwrap();
        assert_eq!(
            b.layer().len(),
            2,
            "{phase}: O's and T1's overrides stay attached"
        );
        assert!(
            matches!(b.versions(), BundleVersion::Parts(ref p) if p.transition.len() == 2),
            "{phase}: versions name the layer's heads: {:?}",
            b.versions()
        );
        let active = self.r.edge.active();
        let empty = picket_bundle::page::MemPages::default();
        let pages = active.bundles.pages.as_deref().unwrap_or(&empty);
        self.queries
            .check_unblocked(revisions, &self.queries.published(Some(&b), pages), phase);
    }
}

/// The hot shards' delta files `head` names that `before` doesn't.
fn hot_delta_keys(head: &picket_bundle::head::Head, before: &picket_bundle::head::Head) -> Vec<String> {
    head.shards
        .iter()
        .flat_map(|s| s.deltas.iter())
        .filter(|d| {
            !before
                .shards
                .iter()
                .flat_map(|s| s.deltas.iter())
                .any(|x| x.blake3 == d.blake3)
        })
        .map(|d| format!("blobs/{}", d.blake3))
        .collect()
}

/// A start state left mixed by a stuck activation (§3.11), a leftover (the revert off stands in for
/// one that can't run, §3.7): O → T1 stops at a hot shard whose delta core can't serve now, after
/// its head step attached O's and T1's overrides and the cold part moved; the layer stays while
/// it retries. Then T2, built over T1, arrives and stops on the
/// same files; once they are back its head step has added T2's overrides to the layer, and no
/// publication blocks what O, T1 and T2 all leave unblocked. The config swap drops the layer, and
/// the bundle runs T2 whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_left_mixed_by_a_stuck_activation_keeps_its_layer_into_the_next() {
    let o = build_sharded(LAYERED, STUCK_O, Some(&stuck_part), 1);
    assert!(o.head.has_cold());
    // The revert off: the attempt stays part-way, the leftover a revert that can't run leaves.
    let mut s = Stuck::start_with(&o, false).await;
    let (t1, t1_store, t1_hot, t1_cold) = incremental(
        &o.head,
        &o.blobs,
        &o.hot_keys,
        &o.cold_keys,
        STUCK_T1,
        Some(&stuck_part),
        1,
    );
    let (t2, t2_store, _, _) = incremental(&t1, &t1_store, &t1_hot, &t1_cold, STUCK_T2, Some(&stuck_part), 2);
    let t1_id = publish(&s.core, &t1, &t1_store);
    let held = hot_delta_keys(&t1, &o.head);
    assert!(!held.is_empty());
    s.core.with(|st| st.unavailable.extend(held.iter().cloned()));
    s.offer(&t1_id);
    let o_ref = Stuck::reference_of(&s.queries, STUCK_O);
    let t1_ref = Stuck::reference_of(&s.queries, STUCK_T1);
    let t2_ref = Stuck::reference_of(&s.queries, STUCK_T2);
    s.until_stuck(&[&o_ref, &t1_ref], "O → T1, stuck").await;

    let t2_id = publish(&s.core, &t2, &t2_store);
    let cfg = s.offer(&t2_id);
    // The files come back only once T2's own attempt has stopped on them too: T1, still stuck,
    // can then never complete before T2 runs (its retry would leave T2 two layer files).
    let t2_short = picket_api::ids::short_id(&t2_id).to_owned();
    assert!(
        wait_until(T, || events(&s.core, "activation_failed")
            .iter()
            .any(|e| e["bundle"] == "layered" && e["head"] == t2_short.as_str()))
        .await,
        "T2's attempt stops on the files T1 is stuck on: {:#?}",
        events(&s.core, "activation_failed")
    );
    s.core.with(|st| st.unavailable.retain(|k| !held.contains(k)));
    let seen = publications::until_layered(
        &mut s.recv,
        &s.queries,
        &cfg,
        &[&o_ref, &t1_ref, &t2_ref],
        &t2_ref,
        "T1 → T2",
        true,
    )
    .await;
    assert_eq!(seen.layer, 3, "O's, T1's and T2's overrides: {seen:?}");
    wait_head(&s.r, "layered", &t2_id).await;
    s.r.shutdown().await;
}

/// A corrupt replacement after an earlier swap (§3.11): a hot shard's delta fails its checks
/// after the head step and the cold swap; the attempt goes back to O (step 6's revert), every
/// publication meanwhile leaves unblocked what O and T leave unblocked, and once core serves the
/// right file the retry completes with T's head ids and no layer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_corrupt_replacement_keeps_the_layer_until_a_valid_retry_completes() {
    let o = build_sharded(LAYERED, STUCK_O, Some(&stuck_part), 1);
    let mut s = Stuck::start(&o).await;
    let (t, t_store, _, _) = incremental(
        &o.head,
        &o.blobs,
        &o.hot_keys,
        &o.cold_keys,
        STUCK_T1,
        Some(&stuck_part),
        1,
    );
    let t_id = publish(&s.core, &t, &t_store);
    let bad = hot_delta_keys(&t, &o.head);
    let good: Vec<(String, Vec<u8>)> = s.core.with(|st| {
        bad.iter()
            .map(|k| {
                let v = st.objects.get(k).cloned().unwrap();
                let mut x = v.clone();
                let n = x.len() / 2;
                x[n] ^= 0x5a;
                st.objects.insert(k.clone(), x);
                (k.clone(), v)
            })
            .collect()
    });
    let cfg = s.offer(&t_id);
    let o_ref = Stuck::reference_of(&s.queries, STUCK_O);
    let t_ref = Stuck::reference_of(&s.queries, STUCK_T1);
    s.until_stuck(&[&o_ref, &t_ref], "O → T, corrupt").await;

    s.core.with(|st| {
        for (k, v) in &good {
            st.objects.insert(k.clone(), v.clone());
        }
    });
    s.core.changed(&cfg);
    publications::until_layered(
        &mut s.recv,
        &s.queries,
        &cfg,
        &[&o_ref, &t_ref],
        &t_ref,
        "the retry",
        true,
    )
    .await;
    wait_head(&s.r, "layered", &t_id).await;
    let v = s.r.edge.active().versions.clone().unwrap();
    assert_eq!(v.bundles.get("layered"), Some(&plain(&t_id)));
    s.r.shutdown().await;
}

/// The parity gate over transitions whose exceptions change (#153 step 5): random old and new
/// rule sets with `@@` rules, `$important` and modifiers, random shard caps and hot/cold
/// placement; no publication blocks what both revisions leave unblocked, and each complete
/// revision equals its reference. Then a fresh build of the old revision (another numbering),
/// the same way back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exception_transitions_never_block_what_both_revisions_allow() {
    let count = if std::env::var_os("PICKET_PARITY_LIVE").is_some_and(|v| v == "1") {
        100
    } else {
        8
    };
    let mut layered = 0;
    for seed in 0..count {
        layered += usize::from(check_exception_transition(seed).await);
    }
    assert!(layered > 0, "a layer attached in some seed");
}

async fn check_exception_transition(seed: u64) -> bool {
    use picket_rules::matcher::{BundleMatcher, BundlePurpose, Outcome};
    use publications::{Observer, transition::Transition, until_layered};

    let name = "transition";
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let corpus = Transition::with_exceptions(seed);
    let queries = Arc::new(corpus.queries);
    let old: Vec<_> = corpus.old.rules.iter().map(String::as_str).collect();
    let new: Vec<_> = corpus.new.rules.iter().map(String::as_str).collect();
    let reference = |l| queries.reference(&BundleMatcher::new(BundlePurpose::Block, parse_rules(l)));
    let (old_ref, new_ref) = (reference(&old), reference(&new));
    let empty = vec![Outcome::None; old_ref.len()];
    let old_place = |k: &str, flags| corpus.old.part(k, flags);
    let new_place = |k: &str, flags| corpus.new.part(k, flags);
    let base = build_sharded(name, &old, Some(&old_place), corpus.cap);
    let old_id = publish(&core, &base.head, &base.blobs);
    let cfg_old = core.set_config(&layer_config(&up, name, &old_id));
    let (send, mut recv) = tokio::sync::mpsc::unbounded_channel();
    let mut t = tuning(&d, true);
    t.bundles.observe = Some(Arc::new(Observer {
        bundle: name.into(),
        queries: Arc::clone(&queries),
        send,
    }));
    let r = start(&d, t).await;
    let phase = |p: &str| format!("seed {seed} {p}");
    until_layered(
        &mut recv,
        &queries,
        &cfg_old,
        &[&empty, &old_ref],
        &old_ref,
        &phase("initial"),
        true,
    )
    .await;
    let (head, store, _, _) = incremental(
        &base.head,
        &base.blobs,
        &base.hot_keys,
        &base.cold_keys,
        &new,
        Some(&new_place),
        1,
    );
    let delta_id = publish(&core, &head, &store);
    let cfg_delta = core.set_config(&layer_config(&up, name, &delta_id));
    core.changed(&cfg_delta);
    let seen = until_layered(
        &mut recv,
        &queries,
        &cfg_delta,
        &[&old_ref, &new_ref],
        &new_ref,
        &phase("delta"),
        true,
    )
    .await;
    wait_head(&r, name, &delta_id).await;
    let back = build_sharded(name, &old, Some(&old_place), 1 + (corpus.cap + seed) % 64);
    let back_id = publish(&core, &back.head, &back.blobs);
    let cfg_back = core.set_config(&layer_config(&up, name, &back_id));
    core.changed(&cfg_back);
    let seen_back = until_layered(
        &mut recv,
        &queries,
        &cfg_back,
        &[&new_ref, &old_ref],
        &old_ref,
        &phase("fresh back"),
        true,
    )
    .await;
    wait_head(&r, name, &back_id).await;
    r.shutdown().await;
    seen.layer > 0 || seen_back.layer > 0
}

/// The lines of a bundle's feeds, each with its feed's index.
type FeedLines = [(usize, &'static str)];

/// Exceptions of one feed among several travel on the blocks they narrow
/// (`docs/decisions/0310-feed-local-exceptions.md`), so a bundle's parts swap without a layer: a
/// block carries its own revision's exclusions, and no publication blocks a name both revisions
/// leave unblocked. Feed 0 exempts `shop.parent.demo` from its block of the parent, feed 1 may
/// block it. Each case runs both ways, the way back a rollback, hot and with the parent cold.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn feed_local_exceptions_change_without_a_layer_or_a_false_block() {
    const PARENT: (usize, &str) = (0, "||parent.demo^");
    const EXEMPT: (usize, &str) = (0, "@@||shop.parent.demo^");
    const CHILD: (usize, &str) = (1, "||shop.parent.demo^");
    let cases: [(&str, &FeedLines, &FeedLines); 5] = [
        // Feed 1 drops its block as feed 0 drops its exception: both revisions block the name.
        ("handover", &[PARENT, EXEMPT, CHILD], &[PARENT]),
        (
            "the other feed's block goes",
            &[PARENT, EXEMPT, CHILD],
            &[PARENT, EXEMPT],
        ),
        ("exception and block together", &[PARENT, EXEMPT], &[]),
        (
            "the exempting block moves up",
            &[PARENT, EXEMPT],
            &[(0, "||demo^"), EXEMPT, (1, "||x.shop.parent.demo^")],
        ),
        (
            "another scope",
            &[PARENT, EXEMPT],
            &[
                PARENT,
                (0, "@@|shop.parent.demo^"),
                (0, "@@||a*.shop.parent.demo^|"),
            ],
        ),
    ];
    // One after the other each takes a while, mostly waiting: together they don't.
    let runs = cases.iter().flat_map(|(label, a, b)| {
        [&["anchor.demo"][..], &["anchor.demo", "parent.demo"]]
            .into_iter()
            .map(move |cold| feed_local_transition(label, a, b, cold))
    });
    futures_util::future::join_all(runs).await;
}

/// Activates `old`, `new` and `old` again, each step of a plan its own publication.
async fn feed_local_transition(label: &str, old: &FeedLines, new: &FeedLines, cold: &[&str]) {
    use picket_rules::compile::Part;
    use picket_rules::matcher::{BundleMatcher, BundlePurpose, Outcome};
    use picket_rules::name::reverse_dotted;
    use publications::query::Query;
    use publications::transition::Queries;
    use publications::{Observer, until_layered};

    let fill = [
        (1, "||anchor.demo^"),
        (1, "||a.filler.demo^"),
        (1, "||b.filler.demo^"),
    ];
    let [old, new] = [old, new].map(|l| [l, &fill].concat());
    let cold: Vec<String> = cold.iter().map(|n| reverse_dotted(n)).collect();
    // Only a plain block can be cold: the parent is while it carries no exclusion.
    let place = |k: &str, f: picket_rules::Flags| {
        if f.is_plain_block() && cold.iter().any(|c| c == k) {
            Part::Cold
        } else {
            Part::Hot
        }
    };
    let queries = Arc::new(Queries::new(
        [
            "demo",
            "parent.demo",
            "www.parent.demo",
            "shop.parent.demo",
            "x.shop.parent.demo",
            "a1.shop.parent.demo",
            "a.filler.demo",
            "other.test",
        ]
        .iter()
        .map(|n| Query::name(n)),
    ));
    // The bundle holds no exception: a name one exempts is one no rule matches.
    let reference = |l: &[(usize, &str)]| -> Vec<Outcome> {
        let (feeds, rules) = parse_feeds(l);
        queries
            .reference(&BundleMatcher::by_feed(BundlePurpose::Block, rules, &feeds))
            .into_iter()
            .map(|o| if o == Outcome::Exception { Outcome::None } else { o })
            .collect()
    };
    let (old_ref, new_ref) = (reference(&old), reference(&new));
    let empty = vec![Outcome::None; old_ref.len()];

    // One key a shard: a block and the block below it swap apart.
    let base = build_compiled(LAYERED, &compile_feeds(&old), Some(&place), 1);
    let mut versions = vec![(base.head.clone(), base.blobs.clone())];
    let (mut head, mut store) = (base.head.clone(), base.blobs.clone());
    let (mut hot, mut cold_keys) = (base.hot_keys.clone(), base.cold_keys.clone());
    for (i, l) in [&new, &old].into_iter().enumerate() {
        let seq = i as u64 + 1;
        (head, store, hot, cold_keys) = incremental_to(
            &head,
            &store,
            &hot,
            &cold_keys,
            &compile_feeds(l),
            Some(&place),
            seq,
        );
        versions.push((head.clone(), store.clone()));
    }

    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let (send, mut recv) = tokio::sync::mpsc::unbounded_channel();
    let mut t = tuning(&d, true);
    t.bundles.observe = Some(Arc::new(Observer {
        bundle: LAYERED.into(),
        queries: Arc::clone(&queries),
        send,
    }));
    let mut tuned = Some(t);
    let mut r: Option<Running> = None;
    // The rollback is to the first head itself, which an edge still holds.
    let steps = [
        (0, &empty, &old_ref, "initial"),
        (1, &old_ref, &new_ref, "forward"),
        (2, &new_ref, &old_ref, "back"),
        (1, &old_ref, &new_ref, "forward again"),
        (0, &new_ref, &old_ref, "rollback"),
    ];
    for (v, was, is, step) in steps {
        let (head, store) = &versions[v];
        let id = publish(&core, head, store);
        let cfg = core.set_config(&layer_config(&up, LAYERED, &id));
        match tuned.take() {
            Some(t) => r = Some(start(&d, t).await),
            None => core.changed(&cfg),
        }
        let phase = format!("{label}, cold {cold:?}, {step}");
        let seen = until_layered(&mut recv, &queries, &cfg, &[was, is], is, &phase, true).await;
        assert_eq!(seen.layer, 0, "{phase}: {seen:?}");
        assert!(was == is || seen.publications > 1, "{phase}: {seen:?}");
        wait_head(r.as_ref().unwrap(), LAYERED, &id).await;
    }
    if let Some(r) = r {
        r.shutdown().await;
    }
}

/// A version of a bundle whose hot shards carry overlays: a delta over a from-scratch build.
struct Overlaid {
    head: picket_bundle::head::Head,
    store: Store,
    hot: std::collections::BTreeMap<String, picket_bundle::value::Value>,
    cold: std::collections::BTreeMap<String, picket_bundle::value::Value>,
    lines: Vec<String>,
    /// The overlay bytes the edge holds for it.
    overlay: usize,
}

/// The edge's bundle for `head` loaded whole from `store`, as a start does.
fn loaded(head: &picket_bundle::head::Head, store: &Store) -> picket_bundle::matcher::Bundle {
    let (bytes, _) = head.to_blob();
    picket_bundle::compile::load_bundle(&bytes, store, None, picket_bundle::patterns::DEFAULT_BUDGET).unwrap()
}

/// A delta (seq 1) over `b1` (built from `lines1`) adding keys under `p` until the edge holds
/// about `target` bytes of overlays for it (within a tenth).
fn overlaid(b1: &picket_bundle::compile::BuiltBundle, lines1: &[String], p: &str, target: usize) -> Overlaid {
    let mut n = 2_000usize;
    for _ in 0..6 {
        let mut lines = lines1.to_vec();
        lines.extend((0..n).map(|i| format!("||{p}{i}.demo^")));
        let (head, store, hot, cold) = incremental(
            &b1.head,
            &b1.blobs,
            &b1.hot_keys,
            &b1.cold_keys,
            &str_refs(&lines),
            None,
            1,
        );
        let overlay = loaded(&head, &store).overlay_bytes();
        if overlay.abs_diff(target) * 10 <= target {
            return Overlaid {
                head,
                store,
                hot,
                cold,
                lines,
                overlay,
            };
        }
        n = (n * target / overlay.max(1)).max(1);
    }
    panic!("no delta near {target} bytes of overlays");
}

/// #153 §5.5 (4b, on a synthetic state): an edge at 60% of `overlay_budget_mib` plans a routine
/// delta touching most shards as a normal activation. The budget holds the target's overlays
/// (§5.2), each continuation's the overlay it rebuilds, never the old one beside it.
#[test]
fn an_edge_at_60_percent_of_its_overlay_budget_plans_a_routine_delta_as_normal() {
    use picket_edge::bundles::plan::object::{Outcome, Start, plan_object};
    use picket_edge::desired::Desired;
    use picket_edge::hooks::ActivationTarget;
    use std::collections::{BTreeMap, HashMap};

    let budget = 1usize << 20;
    let base: Vec<String> = (0..64).map(|i| format!("||k{i}.demo^")).collect();
    let b1 = build_sharded("b", &str_refs(&base), None, 8);
    assert!(b1.head.shards.len() >= 6, "several hot shards");
    let o = overlaid(&b1, &base, "n", budget * 6 / 10);
    // The routine delta: a key or two more in most shards.
    let mut lines = o.lines.clone();
    lines.extend((0..64).map(|i| format!("||r{i}.demo^")));
    let (t, ts, _, _) = incremental(&o.head, &o.store, &o.hot, &o.cold, &str_refs(&lines), None, 2);
    let touched = t.shards.iter().filter(|s| s.seq == 2).count();
    assert!(
        touched * 4 >= t.shards.len() * 3,
        "most shards: {touched} of {}",
        t.shards.len()
    );
    let o_id = o.head.to_blob().1;
    let t_id = t.to_blob().1;
    let running: HashMap<Arc<str>, Arc<picket_bundle::matcher::Bundle>> =
        HashMap::from([(Arc::<str>::from("b"), Arc::new(loaded(&o.head, &o.store)))]);
    let heads: HashMap<String, picket_bundle::head::Head> =
        HashMap::from([(o_id.clone(), o.head.clone()), (t_id.clone(), t.clone())]);
    let mut policy: picket_api::edge_config::EdgeConfig = serde_json::from_value(config_policy()).unwrap();
    policy.memory.bundle_budget_mib = 64;
    policy.memory.overlay_budget_mib = 1;
    let desired = |id: &str| Desired {
        policy: Arc::new(policy.clone()),
        bundles: BTreeMap::from([("b".to_owned(), id.to_owned())]),
        ..Desired::default()
    };
    let old = desired(&o_id);
    let target = ActivationTarget {
        object_id: "object".into(),
        config_version: "config".into(),
        config_hash: "config".into(),
        config: Arc::new(desired(&t_id)),
        config_changed: false,
        from_disk: false,
        attempt_id: None,
        cautious: false,
        canonical: None,
        assignment: None,
    };
    let p = plan_object(&Start {
        target: &target,
        old: Some(&old),
        active: &running,
        heads: &heads,
        sets: &BTreeMap::new(),
        set_heads: &BTreeMap::new(),
        cold_ok: false,
        outside: 0,
        waitable: 0,
        pinned: &std::collections::HashMap::new(),
        leftover: false,
        step_by_step: false,
        split_staged: false,
    });
    assert_eq!(p.outcome, Outcome::Normal, "{p:#?}");
    assert!(p.tainted.profiles.is_empty(), "{:?}", p.tainted);
    let o_overlay = u64::try_from(o.overlay).unwrap();
    assert!(
        p.overlays >= o_overlay && p.overlays <= p.overlay_budget,
        "{} bytes of the target's overlays",
        p.overlays
    );
    assert!(
        p.overlays + o_overlay > p.overlay_budget,
        "counting the old overlays beside the new would pass the budget"
    );
    // What the edge holds once it is live is within the floor's reach.
    let live = loaded(&t, &ts).overlay_bytes();
    assert!(u64::try_from(live).unwrap() >= p.overlays, "{live} bytes live");
}

/// The policy of [`config`] without its upstream (the planner reads no upstream).
fn config_policy() -> Value {
    json!({
        "edge": {"id": "e-01", "name": "test-edge"},
        "lan": "default",
        "profiles": {"default": {"upstream_group": "g", "block": ["b"], "block_response": {"type": "nxdomain", "ttl": 10}}},
        "upstream_groups": {"g": {"upstreams": [], "strategy": "failover"}},
    })
}

/// Record 0150's step 4b carry: a config that adds bundle `a` while compacting `b` checks a's
/// overlays against b's compacted overlay, not the one b holds until its own step. Before, the
/// adds-first order loaded `a` beside b's old overlay and failed it for good.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bundle_added_while_another_compacts_fits_beside_the_compacted_overlay() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let budget = 1usize << 20;
    let base_b: Vec<String> = (0..64).map(|i| format!("||k{i}.b.demo^")).collect();
    let b1 = build_sharded("b", &str_refs(&base_b), None, 1 << 20);
    let b2 = overlaid(&b1, &base_b, "b", budget * 8 / 10);
    // b compacted: its lines in a fresh base, no overlay.
    let b3 = build_sharded("b", &str_refs(&b2.lines), None, 1 << 20);
    let base_a: Vec<String> = (0..64).map(|i| format!("||k{i}.a.demo^")).collect();
    let a1 = build_sharded("a", &str_refs(&base_a), None, 1 << 20);
    let a2 = overlaid(&a1, &base_a, "a", budget * 3 / 10);
    assert!(
        b2.overlay + a2.overlay > budget,
        "a doesn't fit beside b's running overlay: {} + {}",
        b2.overlay,
        a2.overlay
    );
    let cfg = |bundles: Value| {
        let mut c = config(&up, bundles);
        c["profiles"]["default"]["block"] = json!(["a", "b"]);
        c["memory"] = json!({"bundle_budget_mib": 64, "overlay_budget_mib": 1});
        c
    };
    let b2_id = publish(&core, &b2.head, &b2.store);
    let cfg1 = core.set_config(&cfg(json!({"b": b2_id})));
    let r = start(&d, tuning(&d, true)).await;
    wait_live(&r, &cfg1).await;
    wait_head(&r, "b", &b2_id).await;
    assert_eq!(
        r.edge.active().bundles.get("b").unwrap().overlay_bytes(),
        b2.overlay
    );

    let a2_id = publish(&core, &a2.head, &a2.store);
    let b3_id = publish(&core, &b3.head, &b3.blobs);
    let cfg2 = core.set_config(&cfg(json!({"a": a2_id, "b": b3_id})));
    core.changed(&cfg2);
    wait_live(&r, &cfg2).await;
    wait_head(&r, "a", &a2_id).await;
    wait_head(&r, "b", &b3_id).await;
    assert!(
        !events(&core, "activation_failed")
            .iter()
            .any(|e| e["stage"] == "budget"),
        "{:#?}",
        events(&core, "activation_failed")
    );
    assert!(blocked(&r, "a5.demo").await);
    assert!(blocked(&r, "b5.demo").await);
    r.shutdown().await;
}

/// #2518: core lowers `overlay_budget_mib` together with the compaction that makes it fit. The
/// overlays held to it are the ones the config leaves, not those of the versions it replaces.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lower_overlay_budget_goes_live_with_the_compaction_that_fits_it() {
    lowered_overlay_budget(1 << 20, 1 << 20, true).await;
}

/// #2518: the same with every hot shard split. The first split starts a batch, beside shards whose
/// overlays the later ones drop.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lower_overlay_budget_goes_live_with_the_split_that_fits_it() {
    lowered_overlay_budget(16, 4, false).await;
}

/// A verdict set of `n` names for provider `p`: in a delta over an almost empty base, so in its
/// overlay, or compacted into the base.
fn names_set(p: &str, n: usize, compacted: bool) -> (picket_bundle::verdict::VerdictHead, Store) {
    use picket_bundle::verdict::{VerdictChange, VerdictRecord, write_delta};
    let generation = "0123456789abcdef";
    let names: Vec<String> = (0..n).map(|i| format!("n{i}.{p}.example")).collect();
    if compacted {
        let all: Vec<_> = names.iter().map(|n| (n.as_str(), VerdictKind::Clean)).collect();
        return verdict_set(p, generation, &all);
    }
    let (mut head, mut store) = verdict_set(p, generation, &[("first.example", VerdictKind::Clean)]);
    let new = VerdictRecord {
        verdict: VerdictKind::Clean,
        obtained_at: Timestamp::now(),
        score: None,
        reason: None,
    };
    let change = |name| VerdictChange {
        name,
        old: None,
        new: Some(new.clone()),
    };
    let changes: Vec<_> = names.into_iter().map(change).collect();
    let (blob, hdr) = write_delta(p, generation, &head.base, 1, head.checksum, &changes, CREATED).unwrap();
    head.deltas.push(blob.delta_ref(hdr.seq, hdr.ops, hdr.raw));
    head.seq = 1;
    head.checksum = hdr.new_checksum;
    store.insert(blob.id.clone(), blob.bytes.clone());
    (head, store)
}

/// #2564: a verdict set that the config replaces with a compacted one counts no more against
/// `overlay_budget_mib`, whatever grows or shrinks with it. What goes live is held to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_compacted_verdict_set_makes_room_in_the_overlay_budget() {
    let base: Vec<String> = (0..64).map(|i| format!("||k{i}.b.demo^")).collect();
    let b1 = build_sharded("b", &str_refs(&base), None, 1 << 20);
    let grown = overlaid(&b1, &base, "b", 3 << 20);
    // About 3 MiB of overlay each. Built once, so that a set that stays keeps its head.
    let sets = ["vp", "vq"].map(|p| [false, true].map(|overlay| names_set(p, 30_000, !overlay)));
    // Whether bundle b, set vp and set vq have their overlays, before and after, and the limits.
    for (before, after, limits) in [
        ([false, true, false], [true, false, false], (5, 5)),
        // Sets are loaded in order: the one that grows comes first, and b's growth below adds to it.
        ([false, false, true], [false, true, false], (5, 5)),
        ([true, true, false], [false, false, false], (8, 1)),
        ([false, true, true], [false, false, false], (8, 1)),
    ] {
        let up = FakeUpstream::plain(ok_upstream()).await;
        let core = MockCore::start().await;
        let d = dirs();
        write_edge_json(&d.config, Some(&core), json!({}));
        let compacted = build_sharded("b", &str_refs(&grown.lines), None, 1 << 20);
        let cfg = |[b, vp, vq]: [bool; 3], limit: u32| {
            let b = if b {
                publish(&core, &grown.head, &grown.store)
            } else {
                publish(&core, &compacted.head, &compacted.blobs)
            };
            let set = |i: usize, overlay: bool| {
                let (head, store) = &sets[i][usize::from(overlay)];
                publish_set(&core, head, store)
            };
            let mut c = lookup_config(&up, json!({"vp": set(0, vp), "vq": set(1, vq)}));
            c["lookup_providers"]["vq"] = c["lookup_providers"]["vp"].clone();
            c["profiles"]["default"]["lookup_providers"] = json!([
                {"provider": "vp", "timing": "before_answer"},
                {"provider": "vq", "timing": "before_answer"},
            ]);
            c["profiles"]["default"]["block"] = json!(["b"]);
            c["bundles"] = json!({"b": b});
            c["memory"] = json!({"bundle_budget_mib": 64, "overlay_budget_mib": limit});
            core.set_config(&c)
        };
        let case = format!("{before:?} -> {after:?}");
        let refused = || {
            let failed = events(&core, "activation_failed");
            failed.into_iter().find(|e| e["stage"] == "budget")
        };
        let first = cfg(before, limits.0);
        let mut t = tuning(&d, true);
        t.lookup_registry = Some(scripted().1);
        let r = start(&d, t).await;
        let live = |id: &str| r.edge.active().object_id.as_deref() == Some(id);
        assert!(
            wait_until(T, || live(&first) || refused().is_some()).await,
            "{case}"
        );
        assert_eq!(refused(), None, "{case}");
        let next = cfg(after, limits.1);
        core.changed(&next);
        assert!(
            wait_until(T, || live(&next) || refused().is_some()).await,
            "{case}"
        );
        assert_eq!(refused(), None, "{case}");
        // More than the limit allows to be live at once.
        let over = cfg([true, true, false], limits.1);
        core.changed(&over);
        assert!(
            wait_until(T, || refused().is_some()).await,
            "{case}: over the limit"
        );
        assert!(!live(&over), "{case}");
        r.shutdown().await;
    }
}

/// #2575: two bundles that one config moves to new bases, each with overlays that fit alone, are held
/// to `overlay_budget_mib` together. The profile changes as well, so both go live only with the config.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bundles_that_grow_together_share_the_overlay_budget() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let [small, grown] = [false, true].map(|grown| {
        ["a", "b"].map(|name| {
            let names = if grown { 0..64 } else { 0..8 };
            let base: Vec<String> = names.map(|i| format!("||k{i}.{name}.demo^")).collect();
            let built = build_sharded(name, &str_refs(&base), None, 1 << 20);
            if !grown {
                return publish(&core, &built.head, &built.blobs);
            }
            let o = overlaid(&built, &base, name, 3 << 20);
            publish(&core, &o.head, &o.store)
        })
    });
    let more = build_bundle("c", &["||one.example^"], None);
    let more = publish(&core, &more.head, &more.blobs);
    let cfg = |[a, b]: [&String; 2], limit: u32| {
        let mut c = config(&up, json!({"a": a, "b": b}));
        c["profiles"]["default"]["block"] = json!(["a", "b"]);
        if *a != small[0] {
            c["bundles"]["c"] = json!(more);
            c["profiles"]["default"]["block"] = json!(["a", "b", "c"]);
        }
        c["memory"] = json!({"bundle_budget_mib": 64, "overlay_budget_mib": limit});
        core.set_config(&c)
    };
    let first = cfg([&small[0], &small[1]], 5);
    let r = start(&d, tuning(&d, true)).await;
    wait_live(&r, &first).await;
    let refused = || {
        let failed = events(&core, "activation_failed");
        failed.into_iter().any(|e| e["stage"] == "budget")
    };
    let live = |id: &str| r.edge.active().object_id.as_deref() == Some(id);
    let both = cfg([&grown[0], &grown[1]], 5);
    core.changed(&both);
    assert!(wait_until(T, || refused() || live(&both)).await);
    assert!(refused() && !live(&both));
    for (heads, limit) in [([&grown[0], &small[1]], 5), ([&grown[0], &grown[1]], 8)] {
        let next = cfg(heads, limit);
        core.changed(&next);
        wait_live(&r, &next).await;
    }
    r.shutdown().await;
}

/// `staged`: the profile changes too, so the new version goes live only with the config.
async fn lowered_overlay_budget(shard: u64, next_shard: u64, staged: bool) {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let base: Vec<String> = (0..64).map(|i| format!("||k{i}.b.demo^")).collect();
    let b1 = build_sharded("b", &str_refs(&base), None, shard);
    let b2 = overlaid(&b1, &base, "b", 3 << 20);
    let b3 = build_sharded("b", &str_refs(&b2.lines), None, next_shard);
    let cfg = |id: &str, overlays: u32| {
        let mut c = config(&up, json!({"b": id}));
        c["memory"] = json!({"bundle_budget_mib": 64, "overlay_budget_mib": overlays});
        c
    };
    let b2_id = publish(&core, &b2.head, &b2.store);
    let cfg1 = core.set_config(&cfg(&b2_id, 4));
    let r = start(&d, tuning(&d, true)).await;
    wait_live(&r, &cfg1).await;
    wait_head(&r, "b", &b2_id).await;

    let b3_id = publish(&core, &b3.head, &b3.blobs);
    let mut c2 = cfg(&b3_id, 1);
    if staged {
        let a = build_bundle("a", &["||one.example^"], None);
        c2["bundles"]["a"] = json!(publish(&core, &a.head, &a.blobs));
        c2["profiles"]["default"]["block"] = json!(["a", "b"]);
    }
    let cfg2 = core.set_config(&c2);
    core.changed(&cfg2);
    let refused = || {
        let failed = events(&core, "activation_failed");
        failed.into_iter().find(|e| e["stage"] == "budget")
    };
    let live = |r: &Running| r.edge.active().object_id.as_deref() == Some(cfg2.as_str());
    assert!(wait_until(T, || live(&r) || refused().is_some()).await);
    assert_eq!(refused(), None);
    assert_eq!(r.edge.active().bundles.get("b").unwrap().overlay_bytes(), 0);
    assert!(blocked(&r, "b5.demo").await);

    // The limit itself holds: the version with the overlays is refused under it.
    let cfg3 = core.set_config(&cfg(&b2_id, 1));
    core.changed(&cfg3);
    assert!(wait_until(T, || refused().is_some()).await);
    assert!(live(&r));
    r.shutdown().await;
}

/// #153 §5.5: a reader holding the state (as a query in flight does) keeps the replaced shard
/// through a one-to-eight split, and the eight through the merge back. Each replaced part held
/// past `wait_freed` stays counted, every shared allocation once, until the reader lets go, and
/// the edge's accounted memory stays within the budget the plan holds it to throughout. (The
/// fits-alone refusal is `shards_swapped_at_once_count_the_shards_they_replace`.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_reader_keeps_replaced_shards_through_a_split_and_a_merge() {
    use picket_bundle::matcher::Bundle;
    use picket_rules::matcher::BundlePurpose;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let rules = spread("h", 11, 3_000);
    let one = built("b", BundlePurpose::Block, &rules, 1 << 20);
    let eight = built("b", BundlePurpose::Block, &rules, 400);
    let mut more = rules.clone();
    more.push("||merged.example^".to_owned());
    let back = built("b", BundlePurpose::Block, &more, 1 << 20);
    assert_eq!(one.head.shards.len(), 1);
    assert!(eight.head.shards.len() >= 8, "{} shards", eight.head.shards.len());
    assert_eq!(back.head.shards.len(), 1);
    let budget = 1usize << 20;
    for (a, b) in [(&one, &eight), (&eight, &back)] {
        let (ram, scratch, margin) = picket_edge::bundles::plan::whole_cost(&b.head, false);
        assert!(
            hinted_bytes(&a.head) + ram + scratch + margin < budget as u64,
            "both versions fit the budget at once"
        );
    }
    let cfg = |id: &str| {
        let mut c = config(&up, json!({"b": id}));
        c["memory"] = json!({"bundle_budget_mib": 1, "overlay_budget_mib": 4});
        c
    };
    let mut t = tuning(&d, true);
    t.bundles.wait_freed = Duration::from_millis(300);
    let id1 = publish(&core, &one.head, &one.blobs);
    let cfg1 = core.set_config(&cfg(&id1));
    let r = start(&d, t).await;
    wait_live(&r, &cfg1).await;
    wait_head(&r, "b", &id1).await;
    let name = rules[3].trim_start_matches("||").trim_end_matches('^').to_owned();
    // The edge's accounted memory, sampled throughout.
    let stop = Arc::new(AtomicBool::new(false));
    let most = Arc::new(AtomicUsize::new(0));
    let sampler = {
        let (edge, stop, most) = (Arc::clone(&r.edge), Arc::clone(&stop), Arc::clone(&most));
        tokio::spawn(async move {
            while !stop.load(Ordering::SeqCst) {
                most.fetch_max(edge.bundles.accounted(&edge).0, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
    };
    let lingering = |r: &Running| r.edge.bundles.accounted(&r.edge).1;

    for (next, label) in [(&eight, "split"), (&back, "merge")] {
        // A reader holding what serves now.
        let held = r.edge.active().bundles.get("b").cloned().unwrap();
        let id = publish(&core, &next.head, &next.blobs);
        let c = core.set_config(&cfg(&id));
        core.changed(&c);
        wait_live(&r, &c).await;
        wait_head(&r, "b", &id).await;
        let live = r.edge.active().bundles.get("b").cloned().unwrap();
        assert_eq!(
            live.hot_dir().entries(),
            next.head.shard_dir.as_slice(),
            "{label}"
        );
        let (resident, held_bytes) = r.edge.bundles.accounted(&r.edge);
        assert!(
            held_bytes > 0,
            "{label}: the replaced shards are held past the deadline"
        );
        assert_eq!(
            resident,
            Bundle::memory_of([&*held, &*live]),
            "{label}: counted once beside what serves"
        );
        assert!(blocked(&r, &name).await, "{label}");
        drop(held);
        assert!(
            wait_until(T, || lingering(&r) == 0).await,
            "{label}: freed once let go"
        );
        assert_eq!(r.edge.bundles.accounted(&r.edge).0, live.memory_usage());
    }
    stop.store(true, Ordering::SeqCst);
    sampler.await.unwrap();
    assert!(
        most.load(Ordering::SeqCst) <= budget,
        "{} bytes at most",
        most.load(Ordering::SeqCst)
    );
    assert!(
        !events(&core, "activation_failed")
            .iter()
            .any(|e| e["stage"] == "budget"),
        "{:#?}",
        events(&core, "activation_failed")
    );
    assert!(blocked(&r, "merged.example").await);
    r.shutdown().await;
}

/// A one-shard block bundle `name` of `n` spread rules.
fn one_shard(name: &str, seed: u64, n: usize) -> picket_bundle::compile::BuiltBundle {
    let b = built(
        name,
        picket_rules::matcher::BundlePurpose::Block,
        &spread(name, seed, n),
        1 << 20,
    );
    assert_eq!(b.head.shards.len(), 1);
    b
}

/// The peak of `b`'s hot step by its hints: its `ram`, `scratch` and verify tolerance.
fn hot_step_cost(b: &picket_bundle::compile::BuiltBundle) -> u64 {
    let r = &b.head.shards[0];
    r.ram + r.scratch + (r.ram / 100).max(4096)
}

/// #153 §5.5: retained bundle snapshots are counted, and a `wait_freed` past its deadline
/// re-plans what comes next with the part retained. A reader holds the serving state while `a`
/// and then `z` replace their shard (#119's order): a's replaced shard outlives the deadline and
/// stays counted, so z's step, which fits beside a's new shard, no longer fits beside the old
/// one too. The attempt stops there at stage `budget` (step 6 reverts it), retried while only
/// the reader is in the way; let go, the part is freed and z swaps.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_part_held_past_its_deadline_is_counted_and_the_next_step_planned_with_it() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let budget = 1u64 << 20;
    // Sized so that three shards and a step fit the budget and four don't.
    let mut n = 6_000usize;
    let mut sized = None;
    for _ in 0..6 {
        let (a1, z1, a2, z2) = (
            one_shard("a", 1, n),
            one_shard("z", 2, n),
            one_shard("a", 3, n),
            one_shard("z", 4, n),
        );
        let (sa1, sz1, sa2) = (
            hinted_bytes(&a1.head),
            hinted_bytes(&z1.head),
            hinted_bytes(&a2.head),
        );
        let a_step = sa1 + sz1 + hot_step_cost(&a2);
        let z_step = sa2 + sz1 + hot_step_cost(&z2);
        let held = a1.head.shards[0].ram;
        if a_step <= budget * 95 / 100 && z_step <= budget * 95 / 100 && z_step + held >= budget * 105 / 100 {
            sized = Some((a1, z1, a2, z2));
            break;
        }
        // Aim between the two bounds.
        let aim = budget - held / 2;
        n = usize::try_from(u64::try_from(n).unwrap() * aim / z_step.max(1)).unwrap();
    }
    let (a1, z1, a2, z2) = sized.expect("bundles between the bounds");
    let cfg = |a: &str, z: &str| {
        let mut c = config(&up, json!({"a": a, "z": z}));
        c["profiles"]["default"]["block"] = json!(["a", "z"]);
        c["memory"] = json!({"bundle_budget_mib": 1, "overlay_budget_mib": 4});
        c
    };
    let mut t = tuning(&d, true);
    // The revert off holds the step state a failed attempt leaves (a leftover, #153 §3.7) to check it.
    t.bundles.revert = false;
    t.bundles.wait_freed = Duration::from_millis(300);
    let (ia1, z_head1) = (
        publish(&core, &a1.head, &a1.blobs),
        publish(&core, &z1.head, &z1.blobs),
    );
    let cfg1 = core.set_config(&cfg(&ia1, &z_head1));
    let r = start(&d, t).await;
    wait_live(&r, &cfg1).await;
    wait_head(&r, "z", &z_head1).await;
    assert_eq!(r.edge.bundles.accounted(&r.edge).1, 0);

    // A query's snapshot of the serving state, held.
    let reader = r.edge.active();
    let (ia2, z_head2) = (
        publish(&core, &a2.head, &a2.blobs),
        publish(&core, &z2.head, &z2.blobs),
    );
    let cfg2 = core.set_config(&cfg(&ia2, &z_head2));
    core.changed(&cfg2);
    let stopped = || {
        events(&core, "activation_failed")
            .iter()
            .any(|e| e["bundle"] == "z" && e["stage"] == "budget")
    };
    assert!(
        wait_until(T, stopped).await,
        "z's step no longer fits: {:#?}",
        events(&core, "activation_failed")
    );
    // Every part of a's head serves; `complete` waits for the config swap (#153 §3.7).
    wait_serving(&r, "a", &ia2).await;
    let (resident, held) = r.edge.bundles.accounted(&r.edge);
    let serving = r.edge.active().bundles.clone();
    let a_now = serving.get("a").cloned().unwrap();
    let z_now = serving.get("z").cloned().unwrap();
    assert_eq!(*z_now.hot_shards()[0].head, *z_head1, "z keeps its shard");
    assert!(held > 0, "a's replaced shard is held past the deadline");
    let old_a = reader.bundles.get("a").cloned().unwrap();
    assert_eq!(
        resident,
        picket_bundle::matcher::Bundle::memory_of([&*a_now, &*z_now, &*old_a]),
        "the retained snapshot counts, each allocation once"
    );
    assert_ne!(r.edge.active().object_id.as_deref(), Some(cfg2.as_str()));
    drop((old_a, a_now, z_now, serving));
    drop(reader);
    wait_live(&r, &cfg2).await;
    wait_head(&r, "z", &z_head2).await;
    assert_eq!(r.edge.bundles.accounted(&r.edge).1, 0);
    let z_name = spread("z", 4, n)[5]
        .trim_start_matches("||")
        .trim_end_matches('^')
        .to_owned();
    assert!(blocked(&r, &z_name).await);
    r.shutdown().await;
}

/// Block bundle `a`, and `b` too when given (a cold block bundle the next config drops).
fn kept_and_dropped(up: &FakeUpstream, a: &str, b: Option<&str>) -> Value {
    let mut bundles = json!({"a": a});
    let mut block = vec!["a"];
    if let Some(b) = b {
        bundles["b"] = json!(b);
        block.push("b");
    }
    let mut c = config(up, bundles);
    c["profiles"]["default"]["block"] = json!(block);
    c
}

/// A hot block bundle `a` and a block bundle `b` holding `cold1.example` in its cold part.
fn hot_and_cold() -> (
    picket_bundle::compile::BuiltBundle,
    picket_bundle::compile::BuiltBundle,
) {
    let a = build_bundle("a", &["||kept.example^"], None);
    let b = build_bundle(
        "b",
        &["||hot.example^", "||cold1.example^"],
        Some(&cold_if(&["cold1"])),
    );
    assert!(!b.cold_keys.is_empty(), "a cold part");
    (a, b)
}

/// The cold stage of `b` for `cold1.example`, through the page reader of the snapshot `held`.
fn cold_read(
    held: &picket_edge::edge::ActiveState,
    b: &picket_bundle::matcher::Bundle,
) -> picket_bundle::matcher::ColdResult {
    cold_lookup(held, b, "cold1")
}

/// The cold stage of `b` for `<label>.example`, through the page reader of the snapshot `held`.
fn cold_lookup(
    held: &picket_edge::edge::ActiveState,
    b: &picket_bundle::matcher::Bundle,
    label: &str,
) -> picket_bundle::matcher::ColdResult {
    let pages = held.bundles.pages.as_deref().expect("a page reader");
    b.lookup_cold_labels(&[label.as_bytes(), b"example".as_slice()], pages)
}

/// A query holding a cold block bundle the next config drops keeps reading its page files: the
/// config swap waits for it, as it waits for a version it replaces, before the garbage goes.
/// (The dropped bundle's files were unregistered and deleted at once, so the query's cold reads
/// failed as "page file not held".)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dropped_cold_bundle_stays_readable_while_a_query_holds_it() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let (a, b) = hot_and_cold();
    let (ia, ib) = (
        publish(&core, &a.head, &a.blobs),
        publish(&core, &b.head, &b.blobs),
    );
    let mut t = tuning(&d, true);
    // Longer than the test: only the reader letting go ends the wait.
    t.bundles.wait_freed = Duration::from_secs(600);
    let cfg1 = core.set_config(&kept_and_dropped(&up, &ia, Some(&ib)));
    let r = start(&d, t).await;
    wait_live(&r, &cfg1).await;
    wait_head(&r, "b", &ib).await;
    let files: Vec<PathBuf> = page_files(&b.head, &b.blobs)
        .iter()
        .map(|f| d.data.join(format!("bundles/b/cold/{f}")))
        .collect();
    assert!(
        !files.is_empty() && files.iter().all(|f| f.exists()),
        "page files on disk"
    );

    // A query's snapshot, holding `b`.
    let held = r.edge.active();
    let hb = held.bundles.get("b").cloned().unwrap();
    assert!(matches!(hb.cold(), picket_bundle::matcher::Cold::Loaded(_)));
    assert!(cold_read(&held, &hb).matched.is_some(), "read before the swap");
    let cfg2 = core.set_config(&kept_and_dropped(&up, &ia, None));
    core.changed(&cfg2);
    wait_live(&r, &cfg2).await;
    assert!(r.edge.active().bundles.get("b").is_none(), "b left");
    let lost = || {
        let x = cold_read(&held, &hb);
        x.failed || x.matched.is_none() || files.iter().any(|f| !f.exists())
    };
    assert!(
        !wait_until(Duration::from_millis(500), lost).await,
        "the held bundle's cold reads go on: {:?}",
        cold_read(&held, &hb)
    );
    assert!(cold_read(&held, &hb).matched.is_some());

    // Let go: the swap's wait ends and its garbage goes.
    drop(hb);
    drop(held);
    assert!(
        wait_until(T, || files.iter().all(|f| !f.exists())).await,
        "collected once freed"
    );
    assert_eq!(r.edge.bundles.accounted(&r.edge).1, 0);
    assert!(blocked(&r, "kept.example").await);
    assert!(!blocked(&r, "cold1.example").await);
    r.shutdown().await;
}

/// A query holding a dropped bundle past `wait_freed` keeps it counted as lingering, beside what
/// serves (each allocation once), until it lets go. (A dropped bundle never counted.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dropped_bundle_held_past_its_deadline_counts_until_freed() {
    use picket_bundle::matcher::Bundle;
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let (a, b) = hot_and_cold();
    let (ia, ib) = (
        publish(&core, &a.head, &a.blobs),
        publish(&core, &b.head, &b.blobs),
    );
    let mut t = tuning(&d, true);
    t.bundles.wait_freed = Duration::from_millis(300);
    let cfg1 = core.set_config(&kept_and_dropped(&up, &ia, Some(&ib)));
    let r = start(&d, t).await;
    wait_live(&r, &cfg1).await;
    wait_head(&r, "b", &ib).await;
    let lingering = |r: &Running| r.edge.bundles.accounted(&r.edge).1;
    assert_eq!(lingering(&r), 0);

    let held = r.edge.active().bundles.get("b").cloned().unwrap();
    let cfg2 = core.set_config(&kept_and_dropped(&up, &ia, None));
    core.changed(&cfg2);
    wait_live(&r, &cfg2).await;
    assert!(
        wait_until(T, || lingering(&r) > 0).await,
        "the dropped bundle is held past the deadline"
    );
    let live = r.edge.active().bundles.get("a").cloned().unwrap();
    assert!(r.edge.active().bundles.get("b").is_none());
    assert_eq!(
        r.edge.bundles.accounted(&r.edge).0,
        Bundle::memory_of([&*live, &*held]),
        "counted once beside what serves"
    );
    drop(held);
    assert!(wait_until(T, || lingering(&r) == 0).await, "freed once let go");
    assert_eq!(r.edge.bundles.accounted(&r.edge).0, live.memory_usage());
    r.shutdown().await;
}

/// A cold phase that stopped part-way leaves its base (the union's older half) for its bundle's
/// retry. A config that drops the bundle drops that base too: nothing keeps it once the bundle
/// is gone. (The base stayed until restart, pinning its cold part and head.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dropped_bundle_leaves_no_cold_phase_base() {
    use picket_bundle::matcher::Cold;
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let a = build_bundle("a", &["||kept.example^"], None);
    let p = cold_if(&["cold"]);
    let b1 = build_sharded("b", &str_refs(&cold_lines(0..48)), Some(&p), 8);
    let (h2, s2, _, _) = incremental(
        &b1.head,
        &b1.blobs,
        &b1.hot_keys,
        &b1.cold_keys,
        &str_refs(&cold_lines(0..64)),
        Some(&p),
        1,
    );
    let changed: Vec<u32> = h2
        .cold_shards
        .iter()
        .filter(|r| r.seq == 1)
        .map(|r| r.shard)
        .collect();
    assert!(changed.len() >= 2, "{changed:?}");
    // The last shard the phase changes stays withheld: the phase stops part-way.
    let last = *changed.last().unwrap();
    let withheld = format!(
        "blobs/{}",
        h2.cold_shard(last).unwrap().deltas.last().unwrap().blake3
    );
    let ia = publish(&core, &a.head, &a.blobs);
    let id1 = publish(&core, &b1.head, &b1.blobs);
    let cfg1 = core.set_config(&kept_and_dropped(&up, &ia, Some(&id1)));
    let mut t = tuning(&d, true);
    // The revert off holds the step state a failed attempt leaves (a leftover) to check it.
    t.bundles.revert = false;
    let r = start(&d, t).await;
    wait_live(&r, &cfg1).await;
    wait_head(&r, "b", &id1).await;

    let id2 = publish(&core, &h2, &s2);
    core.with(|s| s.unavailable.insert(withheld.clone()));
    let cfg2 = core.set_config(&kept_and_dropped(&up, &ia, Some(&id2)));
    core.changed(&cfg2);
    let short2 = picket_api::ids::short_id(&id2).to_owned();
    let part = format!("cold_shards/{last}");
    assert!(
        wait_until(T, || events(&core, "activation_failed").iter().any(
            |e| e["bundle"] == "b" && e["head"] == short2.as_str() && e["part"] == part.as_str()
        ))
        .await,
        "the cold phase stops part-way: {:#?}",
        events(&core, "activation_failed")
    );
    assert_eq!(
        cold_depth(&r, "b"),
        1,
        "the phase keeps the version it started from"
    );
    let base = {
        let b = r.edge.active().bundles.get("b").cloned().unwrap();
        let Cold::Loaded(c) = b.cold() else {
            panic!("the cold part is loaded")
        };
        Arc::downgrade(c.previous().expect("the phase's base"))
    };

    let cfg3 = core.set_config(&kept_and_dropped(&up, &ia, None));
    core.changed(&cfg3);
    wait_live(&r, &cfg3).await;
    assert!(r.edge.active().bundles.get("b").is_none(), "b left");
    assert!(
        wait_until(T, || base.strong_count() == 0).await,
        "nothing keeps the dropped bundle's cold phase base"
    );
    assert!(blocked(&r, "kept.example").await);
    r.shutdown().await;
}

/// The page files bundle `b`'s cold part reads, its previous halves included.
fn cold_pages(b: &picket_bundle::matcher::Bundle) -> std::collections::BTreeSet<String> {
    use picket_bundle::matcher::Cold;
    match b.cold() {
        Cold::Loaded(c) => std::iter::successors(Some(c), |p| p.previous())
            .flat_map(|p| p.shards())
            .map(|s| s.pages_file().to_owned())
            .collect(),
        _ => std::collections::BTreeSet::new(),
    }
}

/// Holds, as a query in flight would, the first publication where bundle `b` is in union mode
/// and its retained version's cold part reads page files the version serving doesn't; with
/// whether the retained version's cold stage found `cold1.example` then.
#[derive(Debug, Default)]
struct HoldUnionCold {
    held: std::sync::Mutex<Option<(Arc<picket_edge::edge::ActiveState>, bool)>>,
}

impl picket_edge::bundles::PublicationObserver for HoldUnionCold {
    fn published(&self, edge: &picket_edge::edge::Edge, state: &picket_edge::edge::ActiveState) {
        let Some(b) = state.bundles.get("b") else {
            return;
        };
        let Some(p) = b.previous() else { return };
        if cold_pages(p).is_subset(&cold_pages(b)) {
            return;
        }
        let mut g = self.held.lock().unwrap();
        if g.is_none() {
            *g = Some((edge.active(), cold_read(state, p).matched.is_some()));
        }
    }
}

/// A query holding a union's retained version keeps reading the page files only that version's
/// cold part reads: cold block bundle `b`, which a lookup provider's scope also excludes, swaps
/// part by part in union mode (the degraded split), its new version reading other page files.
/// The config swap waits for the query before the garbage unregisters them, and counts the
/// retained version as lingering meanwhile. (It unregistered them at once, so the query's cold
/// reads failed as "page file not held".)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_union_cold_blocks_retained_version_stays_readable_while_a_query_holds_it() {
    use picket_bundle::matcher::Cold;
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    // `cold1.example` in the old version's cold part only, `cold2.example` in the new one's.
    let b1 = build_bundle(
        "b",
        &["||hot.example^", "||cold1.example^"],
        Some(&cold_if(&["cold"])),
    );
    let b2 = build_bundle(
        "b",
        &["||hot.example^", "||cold2.example^"],
        Some(&cold_if(&["cold"])),
    );
    assert!(!b1.cold_keys.is_empty() && !b2.cold_keys.is_empty(), "cold parts");
    let watch = Arc::new(HoldUnionCold::default());
    let mut t = tuning(&d, true);
    t.lookup_registry = Some(scripted().1);
    // The exclusion beside the block role stages `b` (`TwoRoles`); split, it swaps part by part
    // in union mode.
    t.bundles.split_staged = true;
    // Longer than the test: only the reader letting go ends the wait.
    t.bundles.wait_freed = Duration::from_secs(600);
    t.bundles.observe = Some(Arc::clone(&watch) as Arc<dyn picket_edge::bundles::PublicationObserver>);
    let id1 = publish(&core, &b1.head, &b1.blobs);
    let cfg1 = core.set_config(&excluding_config(&up, "b", &id1));
    let r = start(&d, t).await;
    wait_live(&r, &cfg1).await;
    wait_head(&r, "b", &id1).await;
    assert!(watch.held.lock().unwrap().is_none(), "no union yet");

    let id2 = publish(&core, &b2.head, &b2.blobs);
    let cfg2 = core.set_config(&excluding_config(&up, "b", &id2));
    core.changed(&cfg2);
    wait_live(&r, &cfg2).await;
    wait_head(&r, "b", &id2).await;
    let x = r.edge.bundles.executed();
    assert_eq!(x.modes.get("b").map(String::as_str), Some("Union"), "{x:#?}");
    assert!(
        r.edge
            .active()
            .bundles
            .get("b")
            .is_some_and(|b| b.previous().is_none()),
        "out of union mode once the config is live"
    );

    // The query's snapshot: `b` in union mode, its cold part swapped and settled.
    let (held, read_before) = watch
        .held
        .lock()
        .unwrap()
        .take()
        .expect("a publication with b's retained version reading other page files");
    assert!(read_before, "the retained version's cold read before the swap");
    let hb = held.bundles.get("b").cloned().unwrap();
    let prev = hb.previous().cloned().expect("the retained version");
    assert!(matches!(prev.cold(), Cold::Loaded(_)), "its cold part loaded");
    let (old, new) = (cold_pages(&prev), cold_pages(&hb));
    assert!(
        !old.is_empty() && !new.is_empty() && old.is_disjoint(&new),
        "only the retained version reads {old:?}, the version serving {new:?}"
    );
    let lost = || {
        let x = cold_read(&held, &prev);
        x.failed || x.matched.is_none()
    };
    assert!(
        !wait_until(Duration::from_millis(500), lost).await,
        "the retained version's cold reads go on: {:?}",
        cold_read(&held, &prev)
    );
    assert!(
        old.iter().all(|f| r.edge.bundles.pages.get(f).is_some()),
        "its page files still registered"
    );
    let lingering = |r: &Running| r.edge.bundles.accounted(&r.edge).1;
    assert!(
        wait_until(T, || lingering(&r) > 0).await,
        "the retained version counts as lingering while held"
    );

    // Let go: the swap's wait ends and its garbage goes.
    drop(prev);
    drop(hb);
    drop(held);
    assert!(
        wait_until(T, || old.iter().all(|f| r.edge.bundles.pages.get(f).is_none())).await,
        "unregistered once freed"
    );
    assert!(wait_until(T, || lingering(&r) == 0).await, "no longer lingering");
    assert!(blocked(&r, "cold2.example").await);
    r.shutdown().await;
}

/// The leftover of a degraded attempt whose revert can't finish, for a rollback of its cold block
/// bundle. T moves `b` (cold, and excluded by a lookup scope, so it swaps part by part in union
/// mode) and `s` to new heads, then fails at `z`'s hot shard. The revert undoes `z`'s step and
/// stops for good at `s`'s: O's shard is gone from the store and from core. So `b` keeps serving
/// T's settled cold part, with O's version retained.
struct ColdLeftover {
    up: FakeUpstream,
    core: MockCore,
    r: Running,
    _d: Dirs,
    /// `b`'s and `z`'s heads in O, `s`'s in T.
    ids: [String; 3],
    /// The page files only T's version of `b` reads.
    new_pages: std::collections::BTreeSet<String>,
    /// O's file of `s` the revert needs, and its bytes.
    gone: (String, Vec<u8>),
}

impl ColdLeftover {
    fn config(up: &FakeUpstream, [b, z, s]: [&str; 3]) -> Value {
        let mut c = excluding_config(up, "b", b);
        c["bundles"] = json!({"b": b, "s": s, "z": z});
        c["profiles"]["default"]["block"] = json!(["b", "s", "z"]);
        c
    }

    /// Runs until `recovery_unavailable`: from then on a new target activates from the leftover.
    async fn start(wait_freed: Duration) -> Self {
        let up = FakeUpstream::plain(ok_upstream()).await;
        let core = MockCore::start().await;
        let d = dirs();
        write_edge_json(&d.config, Some(&core), json!({}));
        let cold = |name: &str| {
            build_bundle(
                "b",
                &["||hot.example^", &format!("||{name}.example^")],
                Some(&cold_if(&["cold"])),
            )
        };
        let hot = |b: &str, name: &str| build_bundle(b, &[&format!("||{name}.example^")], None);
        let (b1, b2) = (cold("cold1"), cold("cold2"));
        let (s1, s2) = (hot("s", "s1"), hot("s", "s2"));
        let (z1, z2) = (hot("z", "z1"), hot("z", "z2"));
        let put = |b: &picket_bundle::compile::BuiltBundle| publish(&core, &b.head, &b.blobs);
        let (b1_id, s1_id, z1_id) = (put(&b1), put(&s1), put(&z1));
        let mut t = tuning(&d, true);
        t.lookup_registry = Some(scripted().1);
        t.bundles.split_staged = true;
        t.bundles.wait_freed = wait_freed;
        // T isn't tried again by itself: only the next config runs the revert again.
        t.convergence.retry_min = Duration::from_secs(600);
        t.convergence.retry_max = Duration::from_secs(600);
        let c1 = core.set_config(&Self::config(&up, [&b1_id, &z1_id, &s1_id]));
        let r = start(&d, t).await;
        wait_live(&r, &c1).await;
        for (b, id) in [("b", &b1_id), ("s", &s1_id), ("z", &z1_id)] {
            wait_head(&r, b, id).await;
        }

        let (b2_id, s2_id, z2_id) = (put(&b2), put(&s2), put(&z2));
        let m = picket_bundle::head::Manifest::from_bytes(&s1.blobs[&s1.head.shards[0].base]).unwrap();
        let file = m.files[picket_bundle::head::DOMAINS_NAMES].blake3.clone();
        assert!(remove_named(&d.data, std::slice::from_ref(&file)) > 0);
        let gone = format!("blobs/{file}");
        let bytes = core.with(|c| {
            c.unavailable.insert(format!("blobs/{}", z2.head.shards[0].base));
            c.objects.remove(&gone).unwrap()
        });
        let c2 = core.set_config(&Self::config(&up, [&b2_id, &z2_id, &s2_id]));
        core.changed(&c2);
        assert!(
            wait_until(T, || !events(&core, "recovery_unavailable").is_empty()).await,
            "the revert stops: {:#?}",
            r.edge.bundles.executed()
        );
        ColdLeftover {
            up,
            core,
            r,
            _d: d,
            ids: [b1_id, z1_id, s2_id],
            new_pages: page_files(&b2.head, &b2.blobs).into_iter().collect(),
            gone: (gone, bytes),
        }
    }

    /// A query's snapshot of the leftover: `b` serves T's cold part, settled, and retains O's.
    fn hold(&self) -> Arc<picket_edge::edge::ActiveState> {
        let held = self.r.edge.active();
        let b = &held.bundles.bundles["b"];
        assert_eq!(cold_pages(b), self.new_pages, "T's cold part, settled");
        let prev = b.previous().expect("O's version retained");
        assert!(cold_pages(prev).is_disjoint(&self.new_pages), "O's page files");
        assert!(self.readable(&held), "read before the rollback");
        held
    }

    /// The cold stage of the leftover's `b` finds the name only T's page file holds.
    fn readable(&self, held: &picket_edge::edge::ActiveState) -> bool {
        let pages = held.bundles.pages.as_deref().expect("a page reader");
        let x = held.bundles.bundles["b"]
            .lookup_cold_labels(&[b"cold2".as_slice(), b"example".as_slice()], pages);
        x.matched.is_some() && !x.failed
    }

    fn registered(&self) -> bool {
        self.new_pages
            .iter()
            .any(|f| self.r.edge.bundles.pages.get(f).is_some())
    }

    /// Offers the rollback with O's file of `s` back in core, while a query holds only the
    /// leftover's `b`, until the revert's undo has replaced that version of it.
    async fn undone_under_a_query(&self) -> (String, picket_edge::edge::ActiveState) {
        let mut held = picket_edge::edge::ActiveState::clone(&self.hold());
        Arc::make_mut(&mut held.bundles)
            .bundles
            .retain(|k, _| &**k == "b");
        self.core
            .with(|c| c.objects.insert(self.gone.0.clone(), self.gone.1.clone()));
        let c = self.roll_back();
        let edge = &self.r.edge;
        assert!(
            wait_until(T, || !Arc::ptr_eq(
                &edge.active().bundles.bundles["b"],
                &held.bundles.bundles["b"]
            ))
            .await,
            "b is undone: {:#?}",
            edge.bundles.executed()
        );
        (c, held)
    }

    /// The rollback is live, after the pending revert completed.
    async fn assert_reverted_first(&self, c: &str) {
        wait_live(&self.r, c).await;
        wait_head(&self.r, "b", &self.ids[0]).await;
        let counts = self.r.edge.bundles.counts();
        assert_eq!(
            (counts.reverts.failed, counts.reverts.completed),
            (1, 1),
            "{counts:?}"
        );
    }

    /// Offers a config with `b` back at O's head, and `s` and `z` as the leftover serves them.
    fn roll_back(&self) -> String {
        let [b, z, s] = &self.ids;
        let c = self.core.set_config(&Self::config(&self.up, [b, z, s]));
        self.core.changed(&c);
        c
    }

    /// The rollback is live, from the leftover: the pending revert was tried again and failed, and
    /// `b`'s cold part went back in publications before the config swap's.
    async fn assert_rolled_back(&self, c: &str) {
        wait_live(&self.r, c).await;
        wait_head(&self.r, "b", &self.ids[0]).await;
        let x = self.r.edge.bundles.executed();
        assert!(x.outcome.starts_with("degraded"), "{x:#?}");
        assert_eq!(x.modes.get("b").map(String::as_str), Some("Union"), "{x:#?}");
        let (swap, before) = x.ran.split_last().unwrap();
        assert!(!swap.iter().any(|s| s.starts_with("tier2 b")), "{x:#?}");
        assert!(
            before.iter().flatten().any(|s| s == "tier2 b cold settle"),
            "{x:#?}"
        );
        let counts = self.r.edge.bundles.counts();
        assert_eq!(
            (counts.reverts.failed, counts.reverts.completed),
            (2, 0),
            "{counts:?}"
        );
        assert!(events(&self.core, "activation_reverted").is_empty());
    }
}

/// A query holding the version a stopped revert left serving keeps reading its cold page file
/// through a rollback from it: the rollback's steps replace the leftover's cold part
/// before the config swap, whose own version and retained version read only O's files. The swap
/// waits for the query before the garbage unregisters the leftover's. (It unregistered them at
/// once, so the query's cold reads failed as "page file not held".)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cold_leftover_stays_readable_through_a_rollback_while_a_query_holds_it() {
    // Longer than the test: only the reader letting go ends the wait.
    let l = ColdLeftover::start(Duration::from_secs(600)).await;
    let held = l.hold();
    let c = l.roll_back();
    l.assert_rolled_back(&c).await;
    assert!(
        !wait_until(Duration::from_millis(500), || !l.readable(&held)).await,
        "the leftover's cold reads go on"
    );
    drop(held);
    assert!(wait_until(T, || !l.registered()).await, "unregistered once freed");
    assert!(
        wait_until(T, || l.r.edge.bundles.accounted(&l.r.edge).1 == 0).await,
        "nothing lingers"
    );
    assert!(blocked(&l.r, "cold1.example").await);
    assert!(!blocked(&l.r, "cold2.example").await);
    l.r.shutdown().await;
}

/// As in [`a_cold_leftover_stays_readable_through_a_rollback_while_a_query_holds_it`], with a query
/// that outlasts `wait_freed`: it is taken to be stuck, so the garbage goes, and what it holds
/// counts as lingering, each allocation once, until it lets go.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cold_leftover_held_past_its_deadline_counts_until_freed() {
    use picket_bundle::matcher::Bundle;
    let l = ColdLeftover::start(Duration::from_millis(300)).await;
    let held = l.hold();
    let c = l.roll_back();
    l.assert_rolled_back(&c).await;
    assert!(
        wait_until(T, || !l.registered()).await,
        "the garbage goes past the deadline"
    );
    let serving = l.r.edge.active();
    let now = || serving.bundles.bundles.values().map(|b| &**b);
    let live = Bundle::memory_of(now());
    let with_held = Bundle::memory_of(now().chain(held.bundles.bundles.values().map(|b| &**b)));
    assert!(with_held > live, "the query holds parts nothing else does");
    assert_eq!(
        l.r.edge.bundles.accounted(&l.r.edge),
        (with_held, with_held - live),
        "counted once beside what serves"
    );
    drop(held);
    assert!(
        wait_until(T, || l.r.edge.bundles.accounted(&l.r.edge) == (live, 0)).await,
        "freed once let go"
    );
    drop(serving);
    l.r.shutdown().await;
}

/// The control for
/// [`a_cold_leftover_stays_readable_through_a_rollback_while_a_query_holds_it`]: core serves O's
/// file again, so the revert the rollback's config tries first completes. The undo that replaces
/// the leftover's `b` waits for the query holding it before it goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cold_leftover_stays_readable_through_a_revert_that_completes() {
    let l = ColdLeftover::start(Duration::from_secs(600)).await;
    let (c, held) = l.undone_under_a_query().await;
    assert!(
        !wait_until(Duration::from_millis(500), || !l.readable(&held)).await,
        "the leftover's cold reads go on"
    );
    assert_ne!(
        l.r.edge.active().object_id.as_deref(),
        Some(c.as_str()),
        "it waits"
    );
    drop(held);
    l.assert_reverted_first(&c).await;
    assert!(wait_until(T, || !l.registered()).await, "unregistered once freed");
    assert!(blocked(&l.r, "cold1.example").await);
    l.r.shutdown().await;
}

/// As in [`a_cold_leftover_stays_readable_through_a_revert_that_completes`], with a query that
/// outlasts the undo's wait: it is taken to be stuck, and the config swap after the revert doesn't
/// wait for it a second time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cold_leftover_a_revert_waited_for_is_not_waited_for_again() {
    let l = ColdLeftover::start(STUCK_WAIT).await;
    let (c, held) = l.undone_under_a_query().await;
    l.assert_reverted_first(&c).await;
    assert!(
        wait_until(STUCK_WAIT / 2, || !l.registered()).await,
        "the garbage goes without another deadline"
    );
    assert!(
        l.r.edge.bundles.accounted(&l.r.edge).1 > 0,
        "lingering while held"
    );
    drop(held);
    assert!(
        wait_until(T, || l.r.edge.bundles.accounted(&l.r.edge).1 == 0).await,
        "freed once let go"
    );
    l.r.shutdown().await;
}

/// A query holding the version a cold step replaces outlasts the wait for the cold part it reads, which
/// the bundle keeps until the config swap: it is taken to be stuck after one deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cold_part_the_settle_waited_for_is_not_waited_for_again() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let cold = |name: &str| {
        build_bundle(
            "b",
            &["||hot.example^", &format!("||{name}.example^")],
            Some(&cold_if(&["cold"])),
        )
    };
    let (b1, b2) = (cold("cold1"), cold("cold2"));
    let mut t = tuning(&d, true);
    t.bundles.wait_freed = STUCK_WAIT;
    let id1 = publish(&core, &b1.head, &b1.blobs);
    let c1 = core.set_config(&config(&up, json!({"b": id1})));
    let r = start(&d, t).await;
    wait_live(&r, &c1).await;
    wait_head(&r, "b", &id1).await;
    let held = r.edge.active();
    let old = cold_pages(&held.bundles.bundles["b"]);
    assert_eq!(old.len(), 1, "one cold shard: {old:?}");

    let id2 = publish(&core, &b2.head, &b2.blobs);
    let c2 = core.set_config(&config(&up, json!({"b": id2})));
    let offered = std::time::Instant::now();
    core.changed(&c2);
    wait_live(&r, &c2).await;
    assert!(
        wait_until((STUCK_WAIT * 2).saturating_sub(offered.elapsed()), || old
            .iter()
            .all(|f| r.edge.bundles.pages.get(f).is_none()))
        .await,
        "the garbage goes without another deadline"
    );
    assert!(r.edge.bundles.accounted(&r.edge).1 > 0, "lingering while held");
    drop(held);
    assert!(
        wait_until(T, || r.edge.bundles.accounted(&r.edge).1 == 0).await,
        "freed once let go"
    );
    r.shutdown().await;
}

/// A query holding the version a head's first step replaces keeps reading a cold shard a later
/// step of the same attempt splits: the config swap waits for every version its publications
/// replaced whose page files go, not only the last. (The head step gives the bundle a cold part of
/// its own, which is all the settle waited for.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_split_cold_shard_stays_readable_while_a_query_holds_the_version_before_its_head() {
    use picket_bundle::hash::KeyHash;
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let lines = cold_lines(0..48);
    let b1 = build_sharded("b", &str_refs(&lines), Some(&cold_if(&["cold"])), 8);
    assert!(b1.head.cold_shards.len() >= 3, "{:?}", b1.head.cold_shard_dir);
    let n = b1.head.cold_shards[0].shard;
    let (h2, s2) = split_cold(&b1, n);
    let dir = picket_bundle::shard_dir::ShardDir::new(b1.head.cold_shard_dir.clone()).unwrap();
    // A name of the shard that splits.
    let label = (0..48)
        .map(|i| format!("c{i}"))
        .find(|c| {
            let key = picket_rules::name::reverse_dotted(&format!("{c}.cold"));
            dir.shard_of(KeyHash::of(b1.head.hash_seed, key.as_bytes())) == n
        })
        .expect("a key in the shard");
    let mut t = tuning(&d, true);
    // Longer than the test: only the reader letting go ends the wait.
    t.bundles.wait_freed = Duration::from_secs(600);
    let id1 = publish(&core, &b1.head, &b1.blobs);
    let c1 = core.set_config(&config(&up, json!({"b": id1})));
    let r = start(&d, t).await;
    wait_live(&r, &c1).await;
    wait_head(&r, "b", &id1).await;

    let held = r.edge.active();
    let old: Vec<String> = cold_pages(&held.bundles.bundles["b"])
        .difference(&page_files(&h2, &s2).into_iter().collect())
        .cloned()
        .collect();
    assert_eq!(old.len(), 1, "only the split shard's page file goes: {old:?}");
    let readable = || {
        let pages = held.bundles.pages.as_deref().expect("a page reader");
        let x = held.bundles.bundles["b"].lookup_cold_labels(&[label.as_bytes(), b"cold".as_slice()], pages);
        x.matched.is_some() && !x.failed
    };
    assert!(readable(), "read before the split");
    let id2 = publish(&core, &h2, &s2);
    let c2 = core.set_config(&config(&up, json!({"b": id2})));
    core.changed(&c2);
    wait_live(&r, &c2).await;
    wait_head(&r, "b", &id2).await;
    let x = r.edge.bundles.executed();
    assert!(x.ran.len() > 2, "part by part: {x:#?}");
    assert!(
        !wait_until(Duration::from_millis(500), || !readable()).await,
        "the held version's cold reads go on"
    );
    drop(held);
    assert!(
        wait_until(T, || r.edge.bundles.pages.get(&old[0]).is_none()).await,
        "unregistered once freed"
    );
    assert!(blocked(&r, &format!("{label}.cold")).await);
    r.shutdown().await;
}

/// Holds, as a query in flight would, a publication whose bundle `b` is `wanted`: the first one,
/// or with `last` each until the next, so the last one; with whether its cold stage found
/// `cold2.example` then.
#[derive(Debug)]
struct HoldB {
    wanted: fn(&picket_bundle::matcher::Bundle) -> bool,
    last: bool,
    held: std::sync::Mutex<Option<(Arc<picket_edge::edge::ActiveState>, bool)>>,
}

impl HoldB {
    fn new(wanted: fn(&picket_bundle::matcher::Bundle) -> bool, last: bool) -> Arc<Self> {
        Arc::new(HoldB {
            wanted,
            last,
            held: std::sync::Mutex::default(),
        })
    }

    fn take(&self) -> Arc<picket_edge::edge::ActiveState> {
        let (held, readable) = self.held.lock().unwrap().take().expect("a publication held");
        assert!(readable, "its cold read as it was published");
        held
    }
}

impl picket_edge::bundles::PublicationObserver for HoldB {
    fn published(&self, edge: &picket_edge::edge::Edge, state: &picket_edge::edge::ActiveState) {
        if !state.bundles.get("b").is_some_and(|b| (self.wanted)(b)) {
            return;
        }
        let mut g = self.held.lock().unwrap();
        if self.last || g.is_none() {
            *g = Some((edge.active(), cold2_readable(state)));
        }
    }
}

/// The cold stage of `b` in `held` finds `cold2.example`, through the page reader held with it.
fn cold2_readable(held: &picket_edge::edge::ActiveState) -> bool {
    let x = cold_lookup(held, &held.bundles.bundles["b"], "cold2");
    x.matched.is_some() && !x.failed
}

fn any_registered(r: &Running, pages: &std::collections::BTreeSet<String>) -> bool {
    pages.iter().any(|f| r.edge.bundles.pages.get(f).is_some())
}

/// `held` keeps its cold reads until the query lets go; then the page files `pages` only it reads
/// are collected, and nothing lingers.
async fn assert_readable_until_freed(
    r: &Running,
    held: Arc<picket_edge::edge::ActiveState>,
    pages: &std::collections::BTreeSet<String>,
) {
    assert!(
        !wait_until(Duration::from_millis(500), || !cold2_readable(&held)).await,
        "the held version's cold reads go on"
    );
    assert!(any_registered(r, pages), "its page files still registered");
    drop(held);
    assert!(
        wait_until(T, || !any_registered(r, pages)).await,
        "unregistered once freed"
    );
    assert!(
        wait_until(T, || r.edge.bundles.accounted(&r.edge).1 == 0).await,
        "nothing lingers"
    );
}

/// What `b` in `held` keeps in memory is counted once beside what serves, until the query lets go.
async fn assert_counted_until_freed(r: &Running, held: Arc<picket_edge::edge::ActiveState>) {
    use picket_bundle::matcher::Bundle;
    let serving = r.edge.active();
    let now = || serving.bundles.bundles.values().map(|b| &**b);
    let live = Bundle::memory_of(now());
    let with_held = Bundle::memory_of(now().chain(held.bundles.bundles.values().map(|b| &**b)));
    assert!(with_held > live, "the query holds parts nothing else does");
    assert_eq!(
        r.edge.bundles.accounted(&r.edge),
        (with_held, with_held - live),
        "counted once beside what serves"
    );
    drop(held);
    assert!(
        wait_until(T, || r.edge.bundles.accounted(&r.edge) == (live, 0)).await,
        "freed once let go"
    );
}

/// An attempt refused for good after it published, with all of it undone. T moves cold block
/// bundle `b` (excluded by a lookup scope too, so it swaps part by part in union mode) from
/// `cold1.example` to `cold2.example`, then fails at `z`'s hot shard, which core doesn't have
/// (404).
struct ColdRefusal {
    r: Running,
    /// The page files only T's version of `b` reads.
    new_pages: std::collections::BTreeSet<String>,
    _d: Dirs,
    _up: FakeUpstream,
    core: MockCore,
}

impl ColdRefusal {
    fn config(up: &FakeUpstream, b: &str, z: &str) -> Value {
        let mut c = excluding_config(up, "b", b);
        c["bundles"] = json!({"b": b, "z": z});
        c["profiles"]["default"]["block"] = json!(["b", "z"]);
        c
    }

    /// Runs T until its revert completes; with the first publication whose `b` is `wanted`, held.
    async fn start(
        wait_freed: Duration,
        wanted: fn(&picket_bundle::matcher::Bundle) -> bool,
    ) -> (Self, Arc<picket_edge::edge::ActiveState>) {
        let up = FakeUpstream::plain(ok_upstream()).await;
        let core = MockCore::start().await;
        let d = dirs();
        write_edge_json(&d.config, Some(&core), json!({}));
        let cold = |name: &str| {
            build_bundle(
                "b",
                &["||hot.example^", &format!("||{name}.example^")],
                Some(&cold_if(&["cold"])),
            )
        };
        let hot = |name: &str| build_bundle("z", &[&format!("||{name}.example^")], None);
        let (b1, b2, z1, z2) = (cold("cold1"), cold("cold2"), hot("z1"), hot("z2"));
        let put = |b: &picket_bundle::compile::BuiltBundle| publish(&core, &b.head, &b.blobs);
        let watch = HoldB::new(wanted, false);
        let mut t = tuning(&d, true);
        t.lookup_registry = Some(scripted().1);
        t.bundles.split_staged = true;
        t.bundles.wait_freed = wait_freed;
        t.bundles.observe = Some(Arc::clone(&watch) as Arc<dyn picket_edge::bundles::PublicationObserver>);
        let (b1_id, z1_id) = (put(&b1), put(&z1));
        let c1 = core.set_config(&Self::config(&up, &b1_id, &z1_id));
        let r = start(&d, t).await;
        wait_live(&r, &c1).await;
        wait_head(&r, "b", &b1_id).await;
        wait_head(&r, "z", &z1_id).await;

        let (b2_id, z2_id) = (put(&b2), put(&z2));
        core.with(|c| c.objects.remove(&format!("blobs/{}", z2.head.shards[0].base)))
            .expect("z's hot shard");
        let c2 = core.set_config(&Self::config(&up, &b2_id, &z2_id));
        core.changed(&c2);
        assert!(
            wait_until(T, || r.edge.bundles.counts().reverts.completed == 1).await,
            "the attempt is undone: {:#?}",
            r.edge.bundles.executed()
        );
        let x = r.edge.bundles.executed();
        assert_eq!(x.modes.get("b").map(String::as_str), Some("Union"), "{x:#?}");
        assert!(
            x.ran.iter().flatten().any(|s| s == "tier2 b cold settle"),
            "b's cold part swapped and settled: {x:#?}"
        );
        assert_eq!(r.edge.bundles.counts().reverts.failed, 0, "no journal is left");
        let held = watch.take();
        let new_pages = page_files(&b2.head, &b2.blobs).into_iter().collect();
        let serving = r.edge.active();
        assert_eq!(serving.object_id.as_deref(), Some(c1.as_str()), "back at O");
        let b = &serving.bundles.bundles["b"];
        assert!(b.head() == b1_id && b.previous().is_none(), "{:?}", b.versions());
        assert!(cold_pages(b).is_disjoint(&new_pages), "O reads other page files");
        assert!(cold_pages(&held.bundles.bundles["b"]).is_superset(&new_pages));
        let x = ColdRefusal {
            r,
            new_pages,
            _d: d,
            _up: up,
            core,
        };
        (x, held)
    }

    /// The refusal is out within `within`, for `z`'s shard: what the attempt waits for has ended and
    /// its garbage has gone.
    async fn assert_refused(&self, within: Duration) {
        let state = || {
            picket_edge::report::have(&self.r.edge)
                .activation
                .map(|a| a.state)
        };
        assert!(
            wait_until(within, || state() == Some(ActivationState::Blocked)).await,
            "refused for good within {within:?}: {:?}",
            state()
        );
        let failed = events_soon(&self.core, "activation_failed").await;
        assert!(
            failed.iter().any(|e| e["bundle"] == "z" && e["stage"] == "fetch"),
            "{failed:#?}"
        );
    }
}

/// The version of `b` between its cold step and its settle: it reads both page files.
fn mid_cold_phase(b: &picket_bundle::matcher::Bundle) -> bool {
    matches!(b.cold(), picket_bundle::matcher::Cold::Loaded(c) if c.previous().is_some())
}

/// The version of `b` its settle leaves in union mode: only the version it retains reads the old
/// page file.
fn settled_union(b: &picket_bundle::matcher::Bundle) -> bool {
    b.previous()
        .is_some_and(|p| cold_pages(p).is_disjoint(&cold_pages(b)))
}

/// A query holding a version that a later publication of its attempt replaced keeps reading its
/// cold page file when the attempt is refused for good and undone. No step waits for that version
/// in union mode, and the undo waits only for the versions it replaces itself, so the refusal
/// waits for the query before its garbage goes. (It unregistered the file at once, so the query's
/// cold reads failed as "page file not held".)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replaced_cold_version_stays_readable_through_a_refusal_while_a_query_holds_it() {
    // Longer than the test: only the reader letting go ends the wait.
    let (x, held) = ColdRefusal::start(Duration::from_secs(600), mid_cold_phase).await;
    assert_readable_until_freed(&x.r, held, &x.new_pages).await;
    x.assert_refused(T).await;
    assert!(blocked(&x.r, "cold1.example").await);
    x.r.shutdown().await;
}

/// As in [`a_replaced_cold_version_stays_readable_through_a_refusal_while_a_query_holds_it`], with
/// a query that outlasts `wait_freed`: it is taken to be stuck, so the refusal goes on, and what it
/// holds counts as lingering, each allocation once, until it lets go.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replaced_cold_version_held_past_a_refusals_deadline_counts_until_freed() {
    let (x, held) = ColdRefusal::start(Duration::from_millis(300), mid_cold_phase).await;
    x.assert_refused(T).await;
    assert!(
        !any_registered(&x.r, &x.new_pages),
        "the garbage goes past the deadline"
    );
    assert_counted_until_freed(&x.r, held).await;
    x.r.shutdown().await;
}

/// A query holding the version the undo replaces outlasts the undo's wait: it is taken to be stuck,
/// and the refusal doesn't wait for it a second time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cold_version_an_undo_waited_for_is_not_waited_for_again_by_the_refusal() {
    let (x, held) = ColdRefusal::start(STUCK_WAIT, settled_union).await;
    // Without another deadline.
    x.assert_refused(STUCK_WAIT / 2).await;
    let reverting_ms = x.r.edge.bundles.counts().reverts.reverting_ms;
    assert!(
        u128::from(reverting_ms) >= STUCK_WAIT.as_millis(),
        "the undo waited its deadline: {reverting_ms} ms"
    );
    assert!(!any_registered(&x.r, &x.new_pages), "the garbage went");
    assert_counted_until_freed(&x.r, held).await;
    x.r.shutdown().await;
}

/// Cold block bundle `b` after a config swap that published a copy of it without its layer, or
/// without the version its union retained. The copy reads the same cold page file as the version
/// before, which a query took last.
struct StrippedCold {
    up: FakeUpstream,
    core: MockCore,
    r: Running,
    _d: Dirs,
    /// The head of the hot block bundle `a` beside it.
    a_id: String,
    /// The page files `b` reads.
    pages: std::collections::BTreeSet<String>,
}

impl StrippedCold {
    /// `a`, and `b` when given; `excluded`: a lookup scope excludes `b` too.
    fn config(up: &FakeUpstream, a: &str, b: Option<&str>, excluded: bool) -> Value {
        let mut c = kept_and_dropped(up, a, b);
        if excluded {
            let x = excluding_config(up, "b", b.expect("b is named"));
            c["lookup_providers"] = x["lookup_providers"].clone();
            c["profiles"]["default"] = x["profiles"]["default"].clone();
            c["profiles"]["default"]["block"] = json!(["a", "b"]);
        }
        c
    }

    /// Runs the first swap: `b` moves to its second head under a layer (its exceptions change),
    /// keeping its first, or with `union` in union mode, its cold part unchanged. With the last version of `b` before
    /// the swap, held.
    async fn start(wait_freed: Duration, union: bool) -> (Self, Arc<picket_edge::edge::ActiveState>) {
        let up = FakeUpstream::plain(ok_upstream()).await;
        let core = MockCore::start().await;
        let d = dirs();
        write_edge_json(&d.config, Some(&core), json!({}));
        let cold = cold_if(&["cold"]);
        let b = |lines: &[&str]| build_bundle("b", lines, Some(&cold));
        let (b1, b2) = if union {
            (
                b(&["||hot1.example^", "||cold2.example^"]),
                b(&["||hot2.example^", "||cold2.example^"]),
            )
        } else {
            (
                b(&[
                    "||hot.example^",
                    "||parent.example^",
                    "@@||shop.parent.example^",
                    "||cold2.example^",
                ]),
                b(&["||hot.example^", "||parent.example^", "||cold2.example^"]),
            )
        };
        let a = build_bundle("a", &["||kept.example^"], None);
        let put = |b: &picket_bundle::compile::BuiltBundle| publish(&core, &b.head, &b.blobs);
        let (a_id, b1_id) = (put(&a), put(&b1));
        let unstripped: fn(&picket_bundle::matcher::Bundle) -> bool = if union {
            |b| b.previous().is_some()
        } else {
            |b| !b.layer().is_empty()
        };
        let watch = HoldB::new(unstripped, true);
        let mut t = tuning(&d, true);
        t.lookup_registry = Some(scripted().1);
        t.bundles.split_staged = union;
        t.bundles.wait_freed = wait_freed;
        t.bundles.observe = Some(Arc::clone(&watch) as Arc<dyn picket_edge::bundles::PublicationObserver>);
        let c1 = core.set_config(&Self::config(&up, &a_id, Some(&b1_id), union));
        let r = start(&d, t).await;
        wait_live(&r, &c1).await;
        wait_head(&r, "b", &b1_id).await;

        let b2_id = put(&b2);
        let c2 = core.set_config(&Self::config(&up, &a_id, Some(&b2_id), union));
        core.changed(&c2);
        wait_live(&r, &c2).await;
        wait_head(&r, "b", &b2_id).await;
        let held = watch.take();
        let pages: std::collections::BTreeSet<String> = page_files(&b2.head, &b2.blobs).into_iter().collect();
        {
            let serving = r.edge.active();
            let (was, now) = (&held.bundles.bundles["b"], &serving.bundles.bundles["b"]);
            assert!(!Arc::ptr_eq(was, now), "the swap published a copy");
            assert_eq!(
                (was.layer().is_empty(), was.previous().is_some()),
                (union, true),
                "what the swap took off"
            );
            assert!(now.layer().is_empty() && now.previous().is_none());
            assert_eq!((cold_pages(was), cold_pages(now)), (pages.clone(), pages.clone()));
        }
        assert!(cold2_readable(&held), "read after the first swap");
        let x = StrippedCold {
            up,
            core,
            r,
            _d: d,
            a_id,
            pages,
        };
        (x, held)
    }

    /// Offers a config with `b` at `b`, or without it.
    fn offer(&self, b: Option<&str>, excluded: bool) -> String {
        let c = self
            .core
            .set_config(&Self::config(&self.up, &self.a_id, b, excluded));
        self.core.changed(&c);
        c
    }

    /// Publishes a head of `b` with another cold rule, and the same exceptions.
    fn publish_next(&self) -> String {
        let b = build_bundle(
            "b",
            &["||hot.example^", "||parent.example^", "||cold3.example^"],
            Some(&cold_if(&["cold"])),
        );
        publish(&self.core, &b.head, &b.blobs)
    }

    /// Drops `b` under the query `held` until its page files go past `wait_freed`, then checks what
    /// is counted.
    async fn drop_past_the_deadline(self, held: Arc<picket_edge::edge::ActiveState>, within: Duration) {
        let c = self.offer(None, false);
        wait_live(&self.r, &c).await;
        assert!(
            wait_until(within, || !any_registered(&self.r, &self.pages)).await,
            "the garbage goes"
        );
        assert_counted_until_freed(&self.r, held).await;
        self.r.shutdown().await;
    }
}

/// A query holding a layered bundle's last version before a config swap keeps reading its cold page
/// file when the next config drops the bundle. The first swap published a copy without the layer, so
/// the second replaces only the copy, and waits for the version before it too. (It unregistered the
/// file at once, so the query's cold reads failed as "page file not held".)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cold_version_a_swap_took_the_layer_off_stays_readable_when_the_next_drops_it() {
    // Longer than the test: only the reader letting go ends the wait.
    let (x, held) = StrippedCold::start(Duration::from_secs(600), false).await;
    let c = x.offer(None, false);
    wait_live(&x.r, &c).await;
    assert_readable_until_freed(&x.r, held, &x.pages).await;
    x.r.shutdown().await;
}

/// As in [`a_cold_version_a_swap_took_the_layer_off_stays_readable_when_the_next_drops_it`], with a
/// next config that replaces the bundle in one staged step.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cold_version_a_swap_took_the_layer_off_stays_readable_when_the_next_stages_it() {
    let (x, held) = StrippedCold::start(Duration::from_secs(600), false).await;
    let id = x.publish_next();
    let c = x.offer(Some(&id), true);
    wait_live(&x.r, &c).await;
    let ran = x.r.edge.bundles.executed();
    assert!(
        ran.modes.get("b").is_some_and(|m| m.starts_with("Staged")),
        "{ran:#?}"
    );
    assert_readable_until_freed(&x.r, held, &x.pages).await;
    assert!(blocked(&x.r, "cold3.example").await);
    x.r.shutdown().await;
}

/// The control for [`a_cold_version_a_swap_took_the_layer_off_stays_readable_when_the_next_drops_it`]
/// with a union whose cold part didn't change, so the first swap doesn't wait for its retained
/// version: the query holds that version too, which reads the same page file and was noted as
/// replaced when the union began.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_unions_last_cold_version_stays_readable_when_the_next_swap_drops_it() {
    let (x, held) = StrippedCold::start(Duration::from_secs(600), true).await;
    let c = x.offer(None, false);
    wait_live(&x.r, &c).await;
    assert_readable_until_freed(&x.r, held, &x.pages).await;
    x.r.shutdown().await;
}

/// The control for [`a_cold_version_a_swap_took_the_layer_off_stays_readable_when_the_next_stages_it`]:
/// swapped part by part, the bundle keeps the copy, whose cold part the version before reads, until the
/// config swap, and the garbage then waits for the query.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cold_part_a_stripped_copy_shares_stays_readable_when_the_next_swaps_its_parts() {
    let (x, held) = StrippedCold::start(Duration::from_secs(600), false).await;
    let id = x.publish_next();
    let c = x.offer(Some(&id), false);
    wait_live(&x.r, &c).await;
    let ran = x.r.edge.bundles.executed();
    assert!(
        ran.ran.iter().flatten().any(|s| s == "tier2 b cold settle"),
        "{ran:#?}"
    );
    assert_readable_until_freed(&x.r, held, &x.pages).await;
    x.r.shutdown().await;
}

/// As in [`a_cold_version_a_swap_took_the_layer_off_stays_readable_when_the_next_drops_it`], with a
/// query that outlasts `wait_freed`: the garbage goes, and what the query holds counts as
/// lingering, each allocation once, until it lets go.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cold_version_a_swap_took_the_layer_off_held_past_the_deadline_counts_until_freed() {
    let (x, held) = StrippedCold::start(STUCK_WAIT, false).await;
    x.drop_past_the_deadline(held, T).await;
}

/// As in [`a_cold_version_a_swap_took_the_layer_off_held_past_the_deadline_counts_until_freed`],
/// with a query that has held the version for a whole `wait_freed` before the next swap: it is
/// taken to be stuck, so the swap doesn't wait for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cold_version_held_past_the_deadline_before_the_next_swap_is_not_waited_for() {
    let (x, held) = StrippedCold::start(STUCK_WAIT, false).await;
    tokio::time::sleep(STUCK_WAIT).await;
    x.drop_past_the_deadline(held, STUCK_WAIT / 2).await;
}

/// Boundary events (`activation_started`, `activation_completed`, `activation_failed` with window
/// fields), per-query snapshot ids (`attempt_id`, `publication_id`), fast-path config swaps,
/// failed-before-publish vs failed-after-publish retries, and `start_from_disk` emitting no
/// boundary events (#260 / #153 §4).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn boundary_events_snapshot_ids_and_failed_attempts() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));

    let p1 = cold_if(&["cold"]);
    let b1 = build_bundle("b", &["||hot.example^", "||cold.example^"], Some(&p1));
    let id1 = publish(&core, &b1.head, &b1.blobs);
    let cfg1 = core.set_config(&config(&up, json!({"b": id1})));

    let mut t = tuning(&d, true);
    // The revert off holds the post-swap partial state so mid-window queries can be checked.
    t.bundles.revert = false;
    type AttemptPubLog = Arc<std::sync::Mutex<Vec<(Option<String>, Option<String>, Option<u64>)>>>;
    #[derive(Debug)]
    struct AttemptPubs(AttemptPubLog);
    impl picket_edge::bundles::PublicationObserver for AttemptPubs {
        fn published(&self, _: &picket_edge::edge::Edge, state: &picket_edge::edge::ActiveState) {
            self.0.lock().unwrap().push((
                state.object_id.clone(),
                state.attempt_id.clone(),
                state.publication_id,
            ));
        }
    }
    let pubs = Arc::new(std::sync::Mutex::new(Vec::new()));
    t.bundles.observe = Some(Arc::new(AttemptPubs(Arc::clone(&pubs))));
    let r = start(&d, t).await;
    wait_live(&r, &cfg1).await;
    wait_head(&r, "b", &id1).await;

    // Initial activation emitted one activation_started and one activation_completed with matching
    // attempt_id, no previous_object, target_object == cfg1, and seq_start <= seq_end (with
    // `activation_completed` emitted after the target's `activated` events).
    assert!(
        wait_until(T, || {
            events(&core, "activation_completed")
                .iter()
                .any(|e| e["target_object"] == cfg1)
        })
        .await,
        "completed event for initial activation: {:?}",
        events(&core, "activation_completed")
    );
    let starts1: Vec<Value> = events(&core, "activation_started")
        .into_iter()
        .filter(|e| e["target_object"] == cfg1)
        .collect();
    let ends1: Vec<Value> = events(&core, "activation_completed")
        .into_iter()
        .filter(|e| e["target_object"] == cfg1)
        .collect();
    assert_eq!(starts1.len(), 1, "one start for cfg1: {starts1:?}");
    assert_eq!(ends1.len(), 1, "one completion for cfg1: {ends1:?}");
    assert_eq!(starts1[0]["attempt_id"], ends1[0]["attempt_id"]);
    assert!(starts1[0].get("previous_object").is_none());
    let s1 = starts1[0]["seq_start"].as_u64().unwrap();
    let e1 = ends1[0]["seq_end"].as_u64().unwrap();
    assert_eq!(ends1[0]["seq_start"].as_u64().unwrap(), s1);
    assert!(e1 >= s1);
    let max_act_seq_cfg1 = core.with(|s| {
        s.logs
            .iter()
            .filter(|l| l["t"] == "event" && l["kind"] == "activated" && l["bundle"] == "b")
            .filter_map(|l| l["seq"].as_u64())
            .max()
            .unwrap_or(0)
    });
    assert!(
        e1 > max_act_seq_cfg1,
        "activation_completed ({e1}) must follow complete_heads activated events ({max_act_seq_cfg1})"
    );

    // Config-only fast path (same bundle head, different block_response TTL): emits one
    // activation_started and one activation_completed with previous_object == cfg1, and publishes
    // an attempt-tagged ActiveState before mutating shared DNS settings and swapping to cfg2.
    pubs.lock().unwrap().clear();
    let mut c2 = config(&up, json!({"b": id1}));
    c2["profiles"]["default"]["block_response"]["ttl"] = json!(25);
    let cfg2 = core.set_config(&c2);
    core.changed(&cfg2);
    wait_live(&r, &cfg2).await;
    assert!(
        wait_until(T, || {
            events(&core, "activation_completed")
                .iter()
                .any(|e| e["target_object"] == cfg2)
        })
        .await
    );
    let starts2: Vec<Value> = events(&core, "activation_started")
        .into_iter()
        .filter(|e| e["target_object"] == cfg2)
        .collect();
    let ends2: Vec<Value> = events(&core, "activation_completed")
        .into_iter()
        .filter(|e| e["target_object"] == cfg2)
        .collect();
    assert_eq!(starts2.len(), 1, "one start for fast path cfg2: {starts2:?}");
    assert_eq!(ends2.len(), 1, "one end for fast path cfg2: {ends2:?}");
    assert_eq!(starts2[0]["attempt_id"], ends2[0]["attempt_id"]);
    assert_eq!(starts2[0]["previous_object"], cfg1);
    assert_eq!(ends2[0]["previous_object"], cfg1);
    let aid2 = starts2[0]["attempt_id"].as_str().unwrap().to_owned();
    let cfg2_pubs = pubs.lock().unwrap().clone();
    assert!(
        cfg2_pubs
            .iter()
            .any(|(obj, aid, _)| obj.as_deref() == Some(cfg1.as_str())
                && aid.as_deref() == Some(aid2.as_str())),
        "config-only transition must publish an attempt-tagged state before mutating live DNS state: {cfg2_pubs:?}"
    );
    assert!(
        cfg2_pubs
            .iter()
            .any(|(obj, aid, _)| obj.as_deref() == Some(cfg2.as_str()) && aid.is_none()),
        "final cfg2 publication must clear attempt_id: {cfg2_pubs:?}"
    );

    // Query outside any transition: no attempt_id, has a publication_id.
    assert!(blocked(&r, "hot.example").await);
    assert!(
        wait_until(T, || {
            core.with(|s| {
                s.logs
                    .iter()
                    .any(|l| l["t"] == "q" && l["qname"] == "hot.example")
            })
        })
        .await
    );
    let q_steady = core.with(|s| {
        s.logs
            .iter()
            .find(|l| l["t"] == "q" && l["qname"] == "hot.example")
            .cloned()
            .unwrap()
    });
    assert!(q_steady.get("attempt_id").is_none(), "{q_steady}");
    let pub_steady = q_steady["publication_id"]
        .as_u64()
        .expect("steady query carries publication_id");

    // Preflight failure (missing head blob): refused before `run_plan`, so NO `activation_started`
    // and NO window-tagged `activation_failed` events are emitted.
    let bad_head = "f".repeat(64);
    let bad_short = picket_api::ids::short_id(&bad_head).to_owned();
    let cfg_bad = core.set_config(&config(&up, json!({"b": bad_head})));
    core.changed(&cfg_bad);
    assert!(
        wait_until(T, || {
            events(&core, "activation_failed")
                .iter()
                .any(|e| e["head"].as_str() == Some(bad_short.as_str()))
        })
        .await,
        "preflight failure should emit untagged activation_failed: {:?}",
        events(&core, "activation_failed")
    );
    assert!(
        events(&core, "activation_started")
            .iter()
            .all(|e| e["target_object"] != cfg_bad),
        "preflight refusal must not open a window: {:?}",
        events(&core, "activation_started")
    );
    assert!(
        events(&core, "activation_failed")
            .iter()
            .filter(|e| e["head"].as_str() == Some(bad_short.as_str()))
            .all(|e| e.get("attempt_id").is_none()),
        "preflight refusal must not tag activation_failed with attempt_id: {:?}",
        events(&core, "activation_failed")
    );

    // Post-plan pre-publish failure (first blob withheld during `run_plan`): emits one
    // `activation_started` and exactly ONE `activation_failed { published: false }` per retry,
    // with fresh distinct `attempt_id`s and no duplicate from `Convergence::fail`.
    // Adding a host mapping gives `h_pre` a fresh `rich` segment (and `has_answers == true`, so
    // phase 1 attaches no layer); withholding `rich` fails the first (`head`) step before any
    // publication even with `step_by_step = true`.
    let (h_pre, s_pre, _, _) = incremental(
        &b1.head,
        &b1.blobs,
        &b1.hot_keys,
        &b1.cold_keys,
        &["||hot.example^", "||cold.example^", "1.2.3.4 prepub-host.example"],
        Some(&p1),
        1,
    );
    let pre_rich = h_pre
        .segment(picket_bundle::head::RICH)
        .expect("rich segment")
        .to_owned();
    assert_ne!(
        Some(pre_rich.as_str()),
        b1.head.segment(picket_bundle::head::RICH),
        "host mapping must produce a fresh rich blob"
    );
    let id_pre = publish(&core, &h_pre, &s_pre);
    let withheld_pre = format!("blobs/{pre_rich}");
    core.with(|s| s.unavailable.insert(withheld_pre.clone()));
    let mut c_pre = c2.clone();
    c_pre["bundles"] = json!({"b": id_pre});
    let cfg_pre = core.set_config(&c_pre);
    core.changed(&cfg_pre);
    assert!(
        wait_until(T, || {
            let ids: std::collections::HashSet<String> = events(&core, "activation_failed")
                .into_iter()
                .filter(|e| e["target_object"] == cfg_pre)
                .filter_map(|e| e["attempt_id"].as_str().map(str::to_owned))
                .collect();
            ids.len() >= 2
        })
        .await,
        "post-plan pre-publish retries should each emit activation_failed with a fresh attempt_id: {:?}",
        events(&core, "activation_failed")
    );
    let pre_fails: Vec<Value> = events(&core, "activation_failed")
        .into_iter()
        .filter(|e| e["target_object"] == cfg_pre)
        .collect();
    assert_eq!(pre_fails[0]["published"], false, "{pre_fails:?}");
    assert_eq!(pre_fails[0]["previous_object"], cfg2, "{pre_fails:?}");
    assert!(pre_fails[0]["seq_start"].is_u64());
    assert!(pre_fails[0]["seq_end"].is_u64());
    let mut pre_counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for ev in &pre_fails {
        let aid = ev["attempt_id"].as_str().unwrap().to_owned();
        *pre_counts.entry(aid).or_insert(0) += 1;
    }
    assert!(
        pre_counts.len() >= 2,
        "distinct attempt_ids per retry: {pre_counts:?}"
    );
    for (aid, count) in &pre_counts {
        assert_eq!(
            *count, 1,
            "exactly one activation_failed per attempt {aid}: {pre_fails:?}"
        );
    }

    // Post-swap failure: incremental update whose cold delta is withheld, so the hot shard swaps
    // first (`published == true`) and then the cold step fails. `cfg_pre`'s blob stays withheld
    // until `cfg3` has failed: released earlier, a retry of `cfg_pre` could go live before the
    // edge fetches `cfg3`, which would then start from `h_pre` rather than `cfg2`.
    let (h2, s2, _, _) = incremental(
        &b1.head,
        &b1.blobs,
        &b1.hot_keys,
        &b1.cold_keys,
        &[
            "||hot.example^",
            "||cold.example^",
            "||newhot.example^",
            "||newcold.example^",
        ],
        Some(&p1),
        1,
    );
    let id2 = publish(&core, &h2, &s2);
    let withheld = format!("blobs/{}", h2.cold_shards[0].deltas[0].blake3);
    core.with(|s| s.unavailable.insert(withheld.clone()));
    let mut c3 = c2.clone();
    c3["bundles"] = json!({"b": id2});
    let cfg3 = core.set_config(&c3);
    core.changed(&cfg3);
    assert!(
        wait_until(T, || {
            events(&core, "activation_failed")
                .iter()
                .any(|e| e["target_object"] == cfg3 && e["published"] == true)
        })
        .await,
        "post-swap failure should set published: true: {:?}",
        events(&core, "activation_failed")
    );
    let post_fail = events(&core, "activation_failed")
        .into_iter()
        .find(|e| e["target_object"] == cfg3 && e["published"] == true)
        .unwrap();
    let failed_aid = post_fail["attempt_id"].as_str().unwrap().to_owned();
    assert_eq!(post_fail["previous_object"], cfg2);
    // `cfg3` is the edge's target now, so `cfg_pre` is never tried again.
    core.with(|s| s.unavailable.remove(&withheld_pre));

    // Queries served while the partial swap is live carry the attempt's attempt_id and a newer
    // publication_id.
    assert!(!blocked(&r, "mid-window.example").await);
    assert!(
        wait_until(T, || {
            core.with(|s| {
                s.logs
                    .iter()
                    .any(|l| l["t"] == "q" && l["qname"] == "mid-window.example")
            })
        })
        .await
    );
    let q_mid = core.with(|s| {
        s.logs
            .iter()
            .find(|l| l["t"] == "q" && l["qname"] == "mid-window.example")
            .cloned()
            .unwrap()
    });
    let mid_aid = q_mid["attempt_id"]
        .as_str()
        .unwrap_or_else(|| panic!("mid-window query carries attempt_id: {q_mid}"));
    let cfg3_starts = events(&core, "activation_started");
    assert!(
        cfg3_starts.iter().any(|e| {
            e["attempt_id"].as_str() == Some(mid_aid)
                && e["target_object"].as_str() == Some(cfg3.as_str())
                && e["previous_object"].as_str() == Some(cfg2.as_str())
        }),
        "mid-window attempt_id {mid_aid} must match an activation_started for cfg3 from cfg2: {cfg3_starts:?}"
    );
    let pub_mid = q_mid["publication_id"].as_u64().unwrap();
    assert!(pub_mid > pub_steady, "{pub_mid} > {pub_steady}");
    let _ = failed_aid;

    // Restoring the withheld blob completes cfg3; queries afterward have no attempt_id and a
    // strictly higher publication_id.
    core.with(|s| s.unavailable.remove(&withheld));
    wait_live(&r, &cfg3).await;
    wait_head(&r, "b", &id2).await;
    assert!(
        wait_until(T, || {
            events(&core, "activation_completed")
                .iter()
                .any(|e| e["target_object"] == cfg3)
        })
        .await
    );
    assert!(blocked(&r, "newhot.example").await);
    assert!(blocked(&r, "newcold.example").await);
    assert!(
        wait_until(T, || {
            core.with(|s| {
                s.logs
                    .iter()
                    .any(|l| l["t"] == "q" && l["qname"] == "newcold.example")
            })
        })
        .await
    );
    let q_after = core.with(|s| {
        s.logs
            .iter()
            .find(|l| l["t"] == "q" && l["qname"] == "newcold.example")
            .cloned()
            .unwrap()
    });
    assert!(q_after.get("attempt_id").is_none(), "{q_after}");
    let pub_after = q_after["publication_id"].as_u64().unwrap();
    assert!(pub_after > pub_mid, "{pub_after} > {pub_mid}");
    r.shutdown().await;

    // Offline start_from_disk emits NO activation_started / activation_completed events.
    drop(core);
    let r = start(&d, tuning(&d, true)).await;
    let edge = Arc::clone(&r.edge);
    assert!(
        wait_until(T, || {
            edge.active().config.is_some() && !edge.dns.listeners.local_addrs("lan-dns").is_empty()
        })
        .await
    );
    wait_head(&r, "b", &id2).await;
    assert!(edge.active().attempt_id.is_none());
    assert!(blocked(&r, "newhot.example").await);
    r.shutdown().await;

    // Check every spooled line written during the offline boot: zero activation boundary events.
    let spool_dir = d.data.join("spool");
    if spool_dir.exists() {
        for entry in std::fs::read_dir(&spool_dir).unwrap() {
            let p = entry.unwrap().path();
            if p.is_file()
                && let Ok(text) = std::fs::read_to_string(&p)
            {
                for line in text.lines() {
                    if let Ok(v) = serde_json::from_str::<Value>(line)
                        && v["t"] == "event"
                    {
                        assert!(
                            !matches!(
                                v["kind"].as_str(),
                                Some("activation_started" | "activation_completed" | "activation_reverted")
                            ),
                            "start_from_disk must not emit boundary events: {v}"
                        );
                    }
                }
            }
        }
    }
}

/// An in-flight query that loaded steady `O` (`attempt_id == None`) before a config-only
/// transition drops lookup provider `vp`, and resumes into `run_lookups` only after `T` is
/// live, reads `vp`'s set from its snapshot (#153 §3.6): the dropped set's page file stays
/// registered while the snapshot holds the set, so the query blocks as `O` does, and its record
/// (no `attempt_id`, `O`'s versions) is judged against `O`. Steady-state queries before and
/// after stay untagged; the page file is released once the query lets go (#153 §4; 0180 records
/// why #262's tag for such a query is gone).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn in_flight_query_across_shared_lookup_reconfig_is_judged_against_o() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;

    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));

    // `b` holds an exact-only cold rule on `race.example`: querying `child.race.example` reads
    // `b`'s cold page file (giving a deterministic pause point before `run_lookups`), then does
    // not match because `0.0.0.0 race.example` is exact-only (`at_name == false`).
    let b = build_bundle(
        "b",
        &["||hot-only.example^", "0.0.0.0 race.example"],
        Some(&cold_if(&["race"])),
    );
    let b_id = publish(&core, &b.head, &b.blobs);
    // `b2` is already resident under `O` (not attached to the profile) and attached by `T`, so
    // `O -> T` is a config-only transition with no bundle swap.
    let b2 = build_bundle("b2", &["||child.race.example^"], None);
    let b2_id = publish(&core, &b2.head, &b2.blobs);

    // The provider itself answers clean (`scripted`): a block from `vp` is its set's.
    let (vh, vs) = verdict_set(
        "vp",
        "0123456789abcdef",
        &[("child.race.example", VerdictKind::Block)],
    );
    let vid = publish_set(&core, &vh, &vs);

    let mut o_cfg = lookup_config(&up, json!({"vp": vid}));
    o_cfg["bundles"] = json!({"b": b_id, "b2": b2_id});
    o_cfg["profiles"]["default"]["block"] = json!(["b"]);
    // The lookup's deadline runs from the query's start, and the in-flight query below waits in
    // its paused cold read for all of `O -> T`: give it the longest budget and timeout allowed,
    // so its set read is not cut off on a slow runner (a cut-off read misses and fails open).
    o_cfg["profiles"]["default"]["before_answer_budget_ms"] = 10_000.into();
    o_cfg["lookup_providers"]["vp"]["before_answer_timeout_ms"] = 10_000.into();
    let cfg_o = core.set_config(&o_cfg);

    let (_module, reg) = scripted();
    let mut t = tuning(&d, true);
    t.lookup_registry = Some(reg);
    // The in-flight query waits out its paused cold read, however long: it holds `O`'s snapshot
    // until the test lets the read go, after `T` dropped `vp`.
    t.dns.cold_budget = T;
    let r = start(&d, t).await;
    wait_live(&r, &cfg_o).await;
    wait_head(&r, "b", &b_id).await;
    wait_head(&r, "b2", &b2_id).await;
    assert!(
        wait_until(T, || {
            r.edge
                .active()
                .versions
                .as_ref()
                .is_some_and(|v| v.not_loaded.is_empty())
        })
        .await,
        "cold shard and verdict set loaded"
    );

    // Steady O blocks `child.race.example` via `vp` and logs with `attempt_id == None`.
    let addr = *r.edge.dns.listeners.local_addrs("lan-dns").first().unwrap();
    let by_vp = |a: &Msg| {
        a.ede()
            .first()
            .is_some_and(|e| e.1.starts_with("lookup=vp verdict=block"))
    };
    let steady_before = udp_q(addr, &Q::new("child.race.example", 1)).await;
    assert!(by_vp(&steady_before), "{:?}", steady_before.ede());
    assert!(
        wait_until(T, || {
            core.with(|s| {
                s.logs
                    .iter()
                    .any(|l| l["t"] == "q" && l["qname"] == "child.race.example")
            })
        })
        .await
    );
    let before_log = core.with(|s| {
        s.logs
            .iter()
            .find(|l| l["t"] == "q" && l["qname"] == "child.race.example")
            .cloned()
            .unwrap()
    });
    assert!(before_log.get("attempt_id").is_none(), "{before_log}");

    // Pause the next read of `b`'s cold page file so an in-flight `O` query waits in the cold
    // ladder while `O -> T` drops provider `vp`.
    let cold_manifest =
        picket_bundle::head::Manifest::from_bytes(&b.blobs[&b.head.cold_shards[0].base]).unwrap();
    let cold_pages = cold_manifest.files[picket_bundle::head::COLD_PAGES]
        .blake3
        .clone();
    let cold_path = r.edge.bundles.pages.get(&cold_pages).unwrap().path;
    let (entered_tx, entered_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let release_rx = Arc::new(std::sync::Mutex::new(release_rx));
    let armed = Arc::new(AtomicBool::new(true));
    let hook_path = cold_path.clone();
    r.edge
        .bundles
        .pages
        .set_read_hook(Some(Arc::new(move |path, read| {
            if path == hook_path && armed.swap(false, Ordering::SeqCst) {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "test barrier signal; receiver may already have exited"
                )]
                let _ = entered_tx.send(());
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "test barrier wait; timeout or disconnect ends the hook"
                )]
                let _ = release_rx
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .recv_timeout(T);
            }
            read()
        })));

    // Launch the in-flight query under steady `O` (`attempt_id == None`).
    let inflight = tokio::spawn(async move { udp_q(addr, &Q::new("child.race.example", 1)).await });
    tokio::task::spawn_blocking(move || entered_rx.recv_timeout(T))
        .await
        .unwrap()
        .expect("in-flight query reached cold shard read");

    // Apply config-only `T`: drops lookup provider `vp` and attaches already-resident `b2`.
    let mut t_cfg = config(&up, json!({"b": b_id, "b2": b2_id}));
    t_cfg["profiles"]["default"]["block"] = json!(["b", "b2"]);
    let cfg_t = core.set_config(&t_cfg);
    core.changed(&cfg_t);
    wait_live(&r, &cfg_t).await;
    // `vp`'s set is dropped (phase 3 then waits for its directory, which the in-flight query's
    // snapshot holds), but its page file stays registered for that snapshot.
    assert!(
        wait_until(T, || r.edge.active().services.lookup("vp").is_none()).await,
        "T drops vp's set"
    );
    assert!(
        r.edge.bundles.pages.get(&vh.base).is_some(),
        "the set a snapshot still holds keeps its page file"
    );

    // Release the in-flight `O` query: it reads `vp`'s set from its snapshot and blocks, as `O`.
    #[expect(
        clippy::let_underscore_must_use,
        reason = "test barrier release; hook may already have exited"
    )]
    let _ = release_tx.send(());
    let raced = inflight.await.unwrap();
    assert!(
        by_vp(&raced),
        "in-flight O query blocked by its snapshot's vp set: {:?}",
        raced.ede()
    );

    assert!(
        wait_until(T, || {
            events(&core, "activation_completed")
                .iter()
                .any(|e| e["target_object"] == cfg_t)
        })
        .await
    );
    // Its holder gone, the dropped set's page file is released (the swap's garbage collection).
    assert!(
        wait_until(T, || r.edge.bundles.pages.get(&vh.base).is_none()).await,
        "vp's page file released once no snapshot holds the set"
    );

    // Wait for the raced query's log record (the second `child.race.example` record).
    assert!(
        wait_until(T, || {
            core.with(|s| {
                s.logs
                    .iter()
                    .filter(|l| l["t"] == "q" && l["qname"] == "child.race.example")
                    .count()
                    >= 2
            })
        })
        .await
    );
    let q_logs: Vec<Value> = core.with(|s| {
        s.logs
            .iter()
            .filter(|l| l["t"] == "q" && l["qname"] == "child.race.example")
            .cloned()
            .collect()
    });
    let raced_log = &q_logs[1];
    // Judged against `O`: a steady `O` snapshot's record (no attempt, `O`'s versions).
    assert_eq!(raced_log["decision"], "block", "{raced_log}");
    assert!(raced_log.get("attempt_id").is_none(), "{raced_log}");
    assert_eq!(raced_log["versions"], before_log["versions"], "{raced_log}");

    // A steady-state query started after `T` is live is blocked by `b2` with `attempt_id == None`.
    assert!(blocked(&r, "child.race.example").await);
    assert!(
        wait_until(T, || {
            core.with(|s| {
                s.logs
                    .iter()
                    .filter(|l| l["t"] == "q" && l["qname"] == "child.race.example")
                    .count()
                    >= 3
            })
        })
        .await
    );
    let after_log = core.with(|s| {
        s.logs
            .iter()
            .filter(|l| l["t"] == "q" && l["qname"] == "child.race.example")
            .nth(2)
            .cloned()
            .unwrap()
    });
    assert_eq!(after_log["decision"], "block", "{after_log}");
    assert!(after_log.get("attempt_id").is_none(), "{after_log}");
    assert_ne!(after_log["versions"], before_log["versions"], "{after_log}");
    let pub_id = |l: &Value| l["publication_id"].as_u64().unwrap();
    assert!(
        pub_id(&before_log) <= pub_id(raced_log) && pub_id(raced_log) < pub_id(&after_log),
        "{before_log} {raced_log} {after_log}"
    );

    r.edge.bundles.pages.set_read_hook(None);
    r.shutdown().await;
}

/// A failed step-by-step attempt with `revert` enabled emits `activation_failed` (with attempt
/// window fields and `published == true`), reverts to O, emits `activation_reverted` carrying both
/// the revert and step-6b boundary fields (`attempt_id`, `previous_object`, `target_object`,
/// `seq_start`, `seq_end`), and clears `ActiveState.attempt_id` so post-revert queries carry no
/// `attempt_id`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reverted_attempt_emits_boundary_fields_and_clears_attempt_id() {
    let cfg = |up: &FakeUpstream, ids: &[(&str, String)]| plan_config(up, ids, &[], 256);
    let o = excepted("b", 1, 4_000, 6, 700);
    let t = excepted("b", 2, 4_000, 3, 700);
    let case = PlanCase::start(&[("b", &o)], &cfg, |tu| {
        tu.bundles.step_by_step = true;
        tu.bundles.revert = true;
        tu.convergence.retry_min = Duration::from_secs(10);
        tu.convergence.retry_max = Duration::from_secs(10);
    })
    .await;
    let prev_obj = case.r.edge.active().object_id.clone().unwrap();
    let pub_before = case.r.edge.active().publication_id.unwrap();

    let last = t
        .head
        .shards
        .iter()
        .rev()
        .find(|s| o.head.shard(s.shard).is_none_or(|x| x.base != s.base))
        .expect("a hot shard T changes");
    let held = format!("blobs/{}", last.base);
    case.core.with(|st| st.unavailable.insert(held.clone()));
    let t_id = publish(&case.core, &t.head, &t.blobs);
    let target_obj = case.core.set_config(&cfg(&case.up, &[("b", t_id.clone())]));
    case.core.changed(&target_obj);

    assert!(
        wait_until(T, || !events(&case.core, "activation_reverted").is_empty()).await,
        "failed attempt should revert"
    );
    let rev = events(&case.core, "activation_reverted").pop().unwrap();
    assert_eq!(rev["object"], prev_obj, "{rev}");
    assert_eq!(rev["target"], target_obj, "{rev}");
    assert_eq!(rev["previous_object"], prev_obj, "{rev}");
    assert_eq!(rev["target_object"], target_obj, "{rev}");
    let aid = rev["attempt_id"]
        .as_str()
        .expect("activation_reverted carries attempt_id")
        .to_owned();
    let rev_start = rev["seq_start"].as_u64().unwrap();
    let rev_end = rev["seq_end"].as_u64().unwrap();
    assert!(rev_end >= rev_start, "{rev}");

    // Matching activation_started and bundle-level activation_failed share attempt_id and
    // record published == true.
    let started = events(&case.core, "activation_started")
        .into_iter()
        .find(|e| e["attempt_id"] == aid)
        .expect("matching activation_started");
    assert_eq!(started["previous_object"], prev_obj, "{started}");
    assert_eq!(started["target_object"], target_obj, "{started}");
    assert_eq!(started["seq_start"].as_u64().unwrap(), rev_start);

    let fails_for_aid: Vec<Value> = events(&case.core, "activation_failed")
        .into_iter()
        .filter(|e| e["attempt_id"] == aid)
        .collect();
    assert_eq!(
        fails_for_aid.len(),
        1,
        "reverted attempt must emit exactly one activation_failed: {fails_for_aid:?}"
    );
    let bundle_fail = &fails_for_aid[0];
    assert_eq!(bundle_fail["bundle"], "b", "{bundle_fail}");
    assert_eq!(bundle_fail["published"], true, "{bundle_fail}");
    assert_eq!(bundle_fail["previous_object"], prev_obj, "{bundle_fail}");
    assert_eq!(bundle_fail["target_object"], target_obj, "{bundle_fail}");
    assert!(
        bundle_fail["seq_end"].as_u64().unwrap() <= rev_end,
        "activation_failed must precede activation_reverted: fail={bundle_fail} rev={rev}"
    );

    // Final revert publication cleared attempt_id and advanced publication_id.
    assert!(
        case.r.edge.active().attempt_id.is_none(),
        "post-revert ActiveState must clear attempt_id"
    );
    let pub_after = case.r.edge.active().publication_id.unwrap();
    assert!(pub_after > pub_before, "{pub_after} > {pub_before}");

    // A DNS query served after revert carries no attempt_id and the post-revert publication_id.
    let _ = blocked(&case.r, "post-revert.example").await;
    assert!(
        wait_until(T, || {
            case.core.with(|s| {
                s.logs
                    .iter()
                    .any(|l| l["t"] == "q" && l["qname"] == "post-revert.example")
            })
        })
        .await
    );
    let q_post = case.core.with(|s| {
        s.logs
            .iter()
            .find(|l| l["t"] == "q" && l["qname"] == "post-revert.example")
            .cloned()
            .unwrap()
    });
    assert!(q_post.get("attempt_id").is_none(), "{q_post}");
    // The follower, deferred while the journal was pending, may publish again once the revert
    // ends (a cold part loaded, say): the query is served by the revert's publication or a later
    // one, none after what is live once it was logged.
    let pub_now = case.r.edge.active().publication_id.unwrap();
    assert!(
        q_post["publication_id"]
            .as_u64()
            .is_some_and(|p| (pub_after..=pub_now).contains(&p)),
        "{pub_after}..={pub_now}: {q_post}"
    );
    case.r.shutdown().await;
}

/// When a prior revert is pending (`recovery_unavailable`), an `after_degraded` attempt on a new
/// target `T2` that publishes a step and rolls back to `T1`'s leftover must NOT clear
/// `ActiveState.attempt_id` or emit `activation_reverted` (since `O` is not yet restored). Once
/// `O`'s files return, `pending_revert` restores `O`, clears `attempt_id`, and emits
/// `activation_reverted` for the open `T2` attempt (not the already-superseded `T1` attempt).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_degraded_rollback_to_leftover_keeps_attempt_open_until_o_restored() {
    let cfg = |up: &FakeUpstream, ids: &[(&str, String)]| plan_config(up, ids, &[], 256);
    // One set of exceptions: were it to change, `b` would keep O's shards whole, and no undo needs a file.
    let o = excepted("b", 1, 4_000, 3, 700);
    let t1 = excepted("b", 2, 4_000, 3, 700);
    let t2 = excepted("b", 3, 4_000, 3, 700);
    let case = PlanCase::start(&[("b", &o)], &cfg, |tu| {
        tu.bundles.step_by_step = true;
        tu.convergence.retry_min = Duration::from_millis(120);
        tu.convergence.retry_max = Duration::from_millis(120);
    })
    .await;
    let prev_obj = case.r.edge.active().object_id.clone().unwrap();

    // 1. Fail O -> T1 mid-activation with O's files missing so `recovery_unavailable` fires.
    let t1_changed: Vec<&picket_bundle::head::ShardRef> = t1
        .head
        .shards
        .iter()
        .filter(|s| o.head.shard(s.shard).is_none_or(|x| x.base != s.base))
        .collect();
    assert!(t1_changed.len() > 1, "T1 swaps several hot shards");
    let held_t1 = format!("blobs/{}", t1_changed.last().unwrap().base);
    let o_files: Vec<String> = t1_changed
        .iter()
        .filter_map(|s| o.head.shard(s.shard))
        .map(|s| {
            let m = picket_bundle::head::Manifest::from_bytes(&o.blobs[&s.base]).unwrap();
            m.files[picket_bundle::head::DOMAINS_NAMES].blake3.clone()
        })
        .collect();
    assert!(remove_named(&case._d.data, &o_files) > 0);
    case.core.with(|st| {
        st.unavailable.insert(held_t1.clone());
        st.unavailable
            .extend(o_files.iter().map(|f| format!("blobs/{f}")));
    });
    let t1_id = publish(&case.core, &t1.head, &t1.blobs);
    let t1_obj = case.core.set_config(&cfg(&case.up, &[("b", t1_id)]));
    case.core.changed(&t1_obj);
    assert!(
        wait_until(T, || !events(&case.core, "recovery_unavailable").is_empty()).await,
        "failed revert should raise recovery_unavailable"
    );

    // 2. Push a new target T2 whose last hot shard is withheld while O's files remain missing.
    // T2 starts `after_degraded` carrying `leftover_objects = [T1]`, publishes batch 1, fails on
    // its last shard, and rolls back to T1's leftover without clearing `attempt_id` or emitting
    // `activation_reverted`.
    let t2_last = t2
        .head
        .shards
        .iter()
        .rev()
        .find(|s| t1.head.shard(s.shard).is_none_or(|x| x.base != s.base))
        .expect("a hot shard T2 changes");
    let held_t2 = format!("blobs/{}", t2_last.base);
    let t2_id = publish(&case.core, &t2.head, &t2.blobs);
    case.core.with(|st| st.unavailable.insert(held_t2.clone()));
    let t2_obj = case.core.set_config(&cfg(&case.up, &[("b", t2_id.clone())]));
    case.core.changed(&t2_obj);
    assert!(
        wait_until(T, || {
            events(&case.core, "activation_failed")
                .iter()
                .any(|e| e["target_object"] == t2_obj && e["published"] == true)
        })
        .await,
        "T2 should fail after publishing batch 1: {:?}",
        events(&case.core, "activation_failed")
    );
    let t2_starts: Vec<Value> = events(&case.core, "activation_started")
        .into_iter()
        .filter(|e| e["target_object"] == t2_obj)
        .collect();
    assert!(!t2_starts.is_empty(), "T2 emitted activation_started");
    assert_eq!(t2_starts[0]["mode"], "after_degraded", "{t2_starts:?}");
    assert_eq!(t2_starts[0]["leftover_objects"], json!([t1_obj]), "{t2_starts:?}");
    assert!(
        events(&case.core, "activation_reverted").is_empty(),
        "rolling back to T1's leftover must not emit activation_reverted before O is restored"
    );
    assert!(
        case.r.edge.active().attempt_id.is_some(),
        "ActiveState.attempt_id must stay set while serving T1's leftover"
    );

    // 3. Offer an uncached missing head T3, then restore O's files so the next activation runs
    // `pending_revert` (restoring O, closing T2's open attempt via `activation_reverted`, and
    // clearing `ActiveState.attempt_id`), and T3 then fails preflight before publishing anything.
    // The edge takes T3 up first: a retry of T2 that found O's files back would restore O, start
    // T2 again and revert that attempt too.
    let t3_bad = "e".repeat(64);
    let t3_obj = case.core.set_config(&cfg(&case.up, &[("b", t3_bad)]));
    case.core.changed(&t3_obj);
    assert!(
        wait_until(T, || {
            case.r.edge.convergence.load().in_progress.as_deref() == Some(t3_obj.as_str())
        })
        .await,
        "the edge should take T3 up: {:?}",
        case.r.edge.convergence.load()
    );
    case.core.with(|st| {
        for f in &o_files {
            st.unavailable.remove(&format!("blobs/{f}"));
        }
    });
    assert!(
        wait_until(T, || !events(&case.core, "activation_reverted").is_empty()).await,
        "pending_revert should restore O once O's files return"
    );
    let revs = events(&case.core, "activation_reverted");
    assert_eq!(
        revs.len(),
        1,
        "one activation_reverted once O is restored: {revs:?}"
    );
    let rev = &revs[0];
    assert_eq!(rev["object"], prev_obj, "{rev}");
    assert_eq!(rev["target"], t2_obj, "{rev}");
    assert_eq!(rev["target_object"], t2_obj, "{rev}");
    assert_eq!(rev["previous_object"], prev_obj, "{rev}");
    let rev_aid = rev["attempt_id"].as_str().expect("reverted attempt_id");
    let t2_aids: std::collections::HashSet<String> = events(&case.core, "activation_started")
        .into_iter()
        .filter(|e| e["target_object"] == t2_obj)
        .filter_map(|e| e["attempt_id"].as_str().map(str::to_owned))
        .collect();
    assert!(
        t2_aids.contains(rev_aid),
        "activation_reverted must close the open T2 attempt, not superseded T1: rev={rev} t2_aids={t2_aids:?}"
    );
    assert!(
        case.r.edge.active().attempt_id.is_none(),
        "restoring O via pending_revert must clear ActiveState.attempt_id"
    );
    case.r.shutdown().await;
}

// ------------------------------------------------------------------------------------------------
// #153 step 6: the object-level parity gate (§3.11)

#[path = "support/objects.rs"]
mod objects;

/// What the object-level gate's seeds exercised.
#[derive(Debug, Default)]
struct ObjectCoverage {
    seeds: usize,
    /// Some query's client-visible result differs between the revisions.
    differs: usize,
    profiles_changed: usize,
    /// An injected failure fired `activation_failed`.
    failed: usize,
    /// A failure injected after the attempt published a state of its own (not O exactly).
    reverted: usize,
    intermediate: usize,
    /// Publications with a bundle under its activation layer.
    layered: usize,
    /// Attempts that ran as degraded transitions.
    degraded: usize,
    /// Attempts that published the transitional runtime.
    transitional: usize,
    /// Of a degraded attempt's queries, those its split leaves alone, held to the assertion.
    untouched: usize,
    /// Attempts that ran at once: one batch, published with the config.
    at_once: usize,
    /// Attempts in several batches, no staged group split.
    several: usize,
    /// Attempts in several batches, a staged group split (degraded).
    several_degraded: usize,
    /// Reverts with a publication undoing several of the attempt's (#153 §3.7).
    merged: usize,
    /// Revert publications held to the state before the publications they undid (#261 item 19).
    undo_states: usize,
    /// Plans refused for a budget too small for one of their steps, offered again with more.
    refused: usize,
    /// Failed attempts after which core skipped their target for another (O, T never
    /// activated, T2).
    skipped: usize,
    /// Failed attempts whose target went live after all (the retry, the rollback first or not).
    retried: usize,
    /// Objects core superseded before the edge began them: it fetched once and saw T2 alone, so
    /// it never saw T (#54, the skipped object's second form).
    superseded: usize,
    /// Revisions the gate served that run a lookup provider with a verdict set of its own.
    verdict_sets: usize,
    /// Those whose provider scope, or an attachment's lists, name a bundle.
    provider_scoped: usize,
    /// Those where the verdict set blocked a query the profile's ladder writes no rule for: the
    /// lookup decided it at step 4, so the set was read and not shadowed.
    verdict_blocked: usize,
    /// Those blocking a CNAMED query although no bundle of the profile's ladder writes a rule for
    /// the queried name: the response stage decided it, on the alias the answer goes through.
    cname_blocked: usize,
    /// Those where one name answers two ways to two clients of one profile, which only a `$client`
    /// rule can do, and those where an answer turns on a `$ctag` rule.
    client_named: usize,
    client_tagged: usize,
    /// Publications with a bundle in union mode.
    union_publications: usize,
    /// The queries held at those publications that a split bundle in union mode decides (#86).
    union_held: usize,
    /// Queries the assertion held at a publication of the transitional runtime.
    transitional_held: usize,
    /// The queries held at those publications only because the transitional allow lists keep
    /// them unblocked (#120): an added allow bundle allows them, and every split bundle deciding
    /// them swaps under a layer or the fast path ([`objects::untouched`]).
    transitional_covered: usize,
    /// Of those, the ones the lists are what keeps unblocked at that publication, by the rules
    /// and the parts it serves: the running ladder reaches nothing that can decide the query
    /// before a split bundle that blocks it in its target version, and the publication serves
    /// that bundle at its target (`objects::Untouched::shielded`, [`at_head`]).
    transitional_shielded: usize,
}

/// True when `p`, a publication of a degraded attempt, served a profile's allow list as the
/// transitional runtime left it — old ∪ new — rather than the lists of `start`, the state the
/// attempt began from (#153 §3.9). The phase that publishes those lists is followed by the tier
/// publications that still serve them, so a record's own step names answer only for the first.
fn served_transitional(
    p: &objects::ObjectPublication,
    start: &objects::ObjectPublication,
    held: &Held,
) -> bool {
    held.degraded && p.allow != start.allow
}

impl ObjectCoverage {
    /// What one revision the gate served exercises beyond its bundles: the provider and its
    /// verdict set, the response stage's own name, and rules that decide by client (#54).
    /// `reference` is what an edge started fresh on it answered.
    fn revision(
        &mut self,
        rev: &objects::ObjectRevision,
        reference: &[objects::Seen],
        queries: &[objects::ObjectQuery],
    ) {
        // A provider no profile attaches is stripped from the config before a plan is made, so
        // only an attached one counts.
        self.verdict_sets += usize::from(rev.attaches());
        self.provider_scoped += usize::from(rev.attaches() && rev.scoped());
        self.cname_blocked += usize::from(objects::cname_stage_block(rev, reference, queries));
        self.verdict_blocked += usize::from(objects::verdict_set_blocked(rev, reference, queries));
        self.client_named += usize::from(objects::client_differs(reference, queries));
        self.client_tagged += usize::from(objects::tag_decides(rev, queries));
    }

    /// A publication the assertion held queries at, against `revisions`. `union_held` counts the
    /// queries it compared that a split bundle in union mode decides, at a publication with a
    /// bundle in union mode (#86): held, and unblocked in every revision, as the assertion takes
    /// them. Like `transitional_held`, that shows the assertion reached them, not that the
    /// retained parts are what keeps each one unblocked: some were published before the bundle
    /// swapped a part. `transitional_held` counts what a publication serving the transitional
    /// allow lists held, which shows the assertion reached those publications, not that the lists
    /// are what keeps those queries unblocked. `transitional_covered` counts the ones held there
    /// only because the lists allow them (#120), and `transitional_shielded` those of them the
    /// rules say the publication would block without the lists: the ladder's first terminal
    /// decision is a split bundle's target block, and the publication serves that bundle at the
    /// destination head in exactly the parts that head names ([`at_head`]). That is the rules' account; that the edge blocks them without the lists is
    /// what a mutation removing the runtime shows (record 0180).
    fn note(
        &mut self,
        p: &objects::ObjectPublication,
        held: &Held,
        transitional: bool,
        revisions: &[&[objects::Seen]],
    ) {
        if p.unions > 0 {
            self.union_publications += 1;
            self.union_held += held
                .unions
                .iter()
                .enumerate()
                .filter(|(i, u)| **u && revisions.iter().all(|r| r[*i] != objects::Seen::Blocked))
                .count();
        }
        if transitional {
            self.transitional_held += held.all.iter().filter(|h| **h).count();
            // Counted where the assertion bites: unblocked in every revision.
            let asserted = |of: &[bool]| {
                of.iter()
                    .enumerate()
                    .filter(|(i, h)| **h && revisions.iter().all(|r| r[*i] != objects::Seen::Blocked))
                    .count()
            };
            self.transitional_covered += asserted(&held.transitional);
            let served: Vec<bool> = held
                .shielded
                .iter()
                .map(|b| {
                    b.as_ref().is_some_and(|b| {
                        let (Some(v), Some(h)) = (p.versions.get(b), held.target.get(b)) else {
                            return false;
                        };
                        at_head(v, h)
                    })
                })
                .collect();
            self.transitional_shielded += asserted(&served);
        }
    }
}

/// A transition destination's head of one bundle, as a publication reports a bundle serving it:
/// the head's id and the parts it names (hot, cold and IP shard numbers), from the head itself.
#[derive(Clone, Debug)]
struct TargetParts {
    id: String,
    hot: std::collections::BTreeSet<String>,
    cold: std::collections::BTreeSet<String>,
    ip: std::collections::BTreeSet<String>,
}

/// The destination parts of every bundle of a transition whose destination heads are `heads`.
fn target_parts(
    heads: &[(picket_bundle::head::Head, Store)],
) -> std::collections::BTreeMap<String, TargetParts> {
    heads
        .iter()
        .map(|(h, _)| {
            let parts = TargetParts {
                id: h.to_blob().1,
                hot: h.shards.iter().map(|s| s.shard.to_string()).collect(),
                cold: h.cold_shards.iter().map(|s| s.shard.to_string()).collect(),
                ip: h.ip_shards.iter().map(|s| s.ip_shard.to_string()).collect(),
            };
            (h.bundle.clone(), parts)
        })
        .collect()
}

/// True when version `v` of a bundle serves the destination head `t` in every part, a layer
/// aside: a plain entry naming it, or parts naming exactly the head's hot, cold and IP shards
/// and the two segments a version reports (`patterns.bin`, `rich.json`), each at that head, no
/// cold shard mid-move and no retained version. A part the head names that isn't reported (a
/// cold part not loaded yet), one it doesn't name, or one at another head is not at the head.
fn at_head(v: &BundleVersion, t: &TargetParts) -> bool {
    use picket_api::logs::ColdShardVersion;
    let short = picket_api::ids::short_id(&t.id);
    let exact = |m: &std::collections::BTreeMap<String, String>,
                 keys: &std::collections::BTreeSet<String>| {
        m.len() == keys.len() && m.iter().all(|(k, h)| keys.contains(k) && h == short)
    };
    let segments: std::collections::BTreeSet<String> =
        [picket_bundle::head::PATTERNS, picket_bundle::head::RICH]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
    match v {
        BundleVersion::Plain(h) => h == short,
        BundleVersion::Parts(p) => {
            exact(&p.shards, &t.hot)
                && exact(&p.ip_shards, &t.ip)
                && exact(&p.segments, &segments)
                && p.cold_shards.len() == t.cold.len()
                && p.cold_shards
                    .iter()
                    .all(|(k, c)| t.cold.contains(k) && matches!(c, ColdShardVersion::One(h) if h == short))
                && p.previous.is_none()
        }
    }
}

/// Ordinary fixtures for [`at_head`] against heads built as the gate builds them: the running
/// version O of `a`, a target T adding `track.demo` only in a cold part (its first cold shard;
/// O has none), and T2 adding another hot name besides. Before T's cold part loads, a version
/// reports T's hot shards and segments and no cold shard, which T's head names: not at T. After,
/// it is. A plain entry, a missing, extra or stale part, a cold shard mid-move or a retained
/// version decide as the head says; a category the head names none of (O's cold part) needs
/// none. The destination is the one the transition goes to: forward T, superseded T2, and O on
/// the way back.
#[test]
fn a_destination_head_is_served_only_in_exactly_its_parts() {
    use picket_api::logs::{BundleParts, ColdShardVersion};
    use picket_rules::matcher::BundlePurpose;
    use picket_rules::name::reverse_dotted;
    let head = |rules: &[&str], cold: &[&str]| {
        let spec = objects::BundleSpec {
            purpose: BundlePurpose::Block,
            rules: rules.iter().map(|r| (*r).to_owned()).collect(),
            cold: cold.iter().map(|n| reverse_dotted(n)).collect(),
            cap: 4,
            decides: Default::default(),
        };
        let rev = objects::ObjectRevision {
            bundles: [("a".to_owned(), spec)].into(),
            profiles: Default::default(),
            provider: None,
        };
        let b = rev.build("a");
        let parts = target_parts(&[(b.head, b.blobs)]);
        parts["a"].clone()
    };
    let o = head(&["||filler-a.demo^", "||ads.demo^"], &[]);
    let t = head(
        &["||filler-a.demo^", "||ads.demo^", "||track.demo^"],
        &["track.demo"],
    );
    let t2 = head(
        &["||filler-a.demo^", "||ads.demo^", "||track.demo^", "||game.demo^"],
        &["track.demo"],
    );
    assert!(
        o.cold.is_empty() && !t.cold.is_empty() && o.hot == t.hot,
        "{o:?} {t:?}"
    );
    let short = |p: &TargetParts| picket_api::ids::short_id(&p.id).to_owned();
    // Every part `p` names, at `at`'s head, its cold part loaded or not.
    let parts = |p: &TargetParts, at: &TargetParts, cold: bool| {
        let h = short(at);
        let all =
            |keys: &std::collections::BTreeSet<String>| keys.iter().map(|k| (k.clone(), h.clone())).collect();
        BundleParts {
            head: h.clone(),
            shards: all(&p.hot),
            cold_shards: if cold {
                p.cold
                    .iter()
                    .map(|k| (k.clone(), ColdShardVersion::One(h.clone())))
                    .collect()
            } else {
                Default::default()
            },
            ip_shards: all(&p.ip),
            segments: [picket_bundle::head::PATTERNS, picket_bundle::head::RICH]
                .iter()
                .map(|s| ((*s).to_owned(), h.clone()))
                .collect(),
            ..BundleParts::default()
        }
    };
    let v = |p: BundleParts| BundleVersion::Parts(p);
    // Plain entries.
    assert!(at_head(&BundleVersion::Plain(short(&t)), &t));
    assert!(!at_head(&BundleVersion::Plain(short(&o)), &t));
    // Forward to T: before its cold part loads (no decision for the name), and after (a block).
    assert!(
        !at_head(&v(parts(&t, &t, false)), &t),
        "cold part not reported yet"
    );
    assert!(at_head(&v(parts(&t, &t, true)), &t));
    // Missing, extra and stale parts, a cold shard mid-move, a retained version.
    let mut missing = parts(&t, &t, true);
    let first = missing.shards.keys().next().unwrap().clone();
    missing.shards.remove(&first);
    assert!(!at_head(&v(missing), &t));
    let mut extra = parts(&t, &t, true);
    extra.shards.insert("99".to_owned(), short(&t));
    assert!(!at_head(&v(extra), &t));
    let mut stale = parts(&t, &t, true);
    stale.shards.insert(first.clone(), short(&o));
    assert!(!at_head(&v(stale), &t));
    let mut moving = parts(&t, &t, true);
    for c in moving.cold_shards.values_mut() {
        *c = ColdShardVersion::Moving([short(&o), short(&t)]);
    }
    assert!(!at_head(&v(moving), &t));
    let mut retained = parts(&t, &t, true);
    retained.previous = Some(Box::new(BundleVersion::Plain(short(&o))));
    assert!(!at_head(&v(retained), &t));
    let mut stray_cold = parts(&o, &o, false);
    stray_cold
        .cold_shards
        .insert("0".to_owned(), ColdShardVersion::One(short(&o)));
    assert!(!at_head(&v(stray_cold), &o), "a cold shard O's head doesn't name");
    // Superseded: the destination is T2, so T's parts are not at it, and T2's are.
    assert!(!at_head(&v(parts(&t, &t, true)), &t2));
    assert!(at_head(&v(parts(&t2, &t2, true)), &t2));
    // The way back to O, whose head names no cold part: none needed, and T's parts are not O's.
    assert!(at_head(&v(parts(&o, &o, false)), &o));
    assert!(!at_head(&v(parts(&t, &t, true)), &o));
}

/// The object gate's variants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Gate {
    /// The batches as planned: these objects fit at once.
    Plain,
    /// Every step its own batch (`step_by_step`).
    StepByStep,
    /// Every staged group split part by part, each step its own batch (`split_staged`).
    Degraded,
    /// The batches as planned, over block bundles padded to shards of 30 to 110 KiB, under a
    /// budget drawn per seed (random headroom, so random batches, a staged group split or not)
    /// and a revert budget drawn per seed (the testkit's `revert_budget_mib`, so reverts batched
    /// otherwise than the attempt).
    Headroom,
}

/// The parity gate over object-level transitions (#153 §3.11, step 6's first commit): random old
/// and new objects whose allow and block bundles and profile lists change, every
/// publication's client-visible result checked on the DNS pipeline. Forward, with a failure at a
/// random part reverting to O (then the retry, or the rollback first; or core skipping the failed
/// target for another, the edge going from O to that one), and the way back.
///
/// Passing since the object plan's executor (step 6): its objects fit at once, so each goes live
/// in the config's publication and an attempt that fails publishes nothing of its own, which the
/// coverage asserts. The batches that publish before the swap, and their revert, are the
/// `step_by_step` variant's ([`object_transitions_step_by_step_never_block_what_every_revision_allows`]).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn object_transitions_never_block_what_every_revision_allows() {
    object_gate(Gate::Plain).await;
}

/// The object gate with every step its own batch (`step_by_step`): each step state is published
/// before the config swap, and a failure lands after published batches, so the revert undoes
/// them from the journal, every state it publishes held to the same assertion, its last one O.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn object_transitions_step_by_step_never_block_what_every_revision_allows() {
    object_gate(Gate::StepByStep).await;
}

/// The object gate through degraded transitions (#153 §3.9): every staged group split part by
/// part (`split_staged`), each step its own batch. The split can block a name both revisions
/// allow (accepted, alerted), so the intermediate assertion holds the queries it leaves alone:
/// those no split bundle can decide, because no profile serving them reads it or it writes no
/// rule bearing on the name, and those only split bundles in union mode decide, in a role that
/// mode protects ([`objects::untouched`]; half the seeds keep one profile's lists out of the
/// split entirely), through the layers, unions and transitional runtime of the bundles around
/// them. The swap equals T's reference, and a failed
/// attempt's revert ends on O exactly: its versions, its answers and each profile's allow list
/// (the transitional runtime undone).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn object_transitions_degraded_never_block_what_the_split_leaves_alone() {
    object_gate(Gate::Degraded).await;
}

/// The object gate under random headroom (#153 §3.11): the block bundles `a` and `b` padded with
/// names no query asks ([`objects::ObjectRevision::pad`]), so a transition swaps up to about
/// 1.7 MiB in shards of 30 to 110 KiB, and `p`, whose sixteen shards of about 80 KiB each swap
/// on their own, under a `bundle_budget_mib` drawn per seed for each way, from what either
/// revision holds (a plan refused for it is offered again with 1 MiB more) to ample. Half the
/// seeds keep `a` and `b` as O has them, so the staged groups stay small. So
/// an attempt runs at once, in random batches as planned, or degraded where a staged group
/// doesn't fit. Every seed fails, at a padded bundle's last shard, and reverts under a revert
/// budget drawn per seed (its attempt's, or more), as the batches went out or several at once.
/// Every publication is held to the same assertions as the other variants'.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn object_transitions_under_random_headroom_never_block_what_every_revision_allows() {
    object_gate(Gate::Headroom).await;
}

/// Ordinary fixtures for the transitional runtime's candidates (#120, `objects::untouched`): the
/// target's `default` adds the allow bundle `x`, allowing the name, and the split block bundle
/// `a` of `default`'s running block list writes a rule for it only in the target. Every query
/// is held, as the lists allow it; whether `a` is what the lists keep from blocking it follows
/// the naming client (the most specific entry holding the address, with or without a profile,
/// supplies the `$client` name), their profile's `$ctag` and the
/// ladder's first terminal decision (an earlier rewrite answers before `a` is reached).
#[test]
fn transitional_candidates_follow_the_naming_client_and_the_ladders_first_decision() {
    use objects::{BundleSpec, ObjectQuery, ObjectRevision, ProfileSpec};
    use picket_rules::matcher::BundlePurpose;
    let n = objects::SHIELDED;
    let spec = |purpose, rules: &[String]| BundleSpec {
        purpose,
        rules: rules.to_vec(),
        cold: Default::default(),
        cap: 4,
        decides: rules
            .iter()
            .any(|r| r.contains(&format!("||{n}^")))
            .then(|| n.to_owned())
            .into_iter()
            .collect(),
    };
    let filler = |b: &str| format!("||filler-{b}.demo^");
    let revisions = |c: &[String], a: &[String]| {
        let mut block = vec!["a".to_owned()];
        let mut bundles = std::collections::BTreeMap::new();
        bundles.insert("a".to_owned(), spec(BundlePurpose::Block, &[filler("a")]));
        if !c.is_empty() {
            block.insert(0, "c".to_owned());
            bundles.insert("c".to_owned(), spec(BundlePurpose::Block, c));
        }
        let profile = |allow: &[&str]| ProfileSpec {
            allow: allow.iter().map(|b| (*b).to_owned()).collect(),
            block: block.clone(),
            ..ProfileSpec::default()
        };
        let old = ObjectRevision {
            bundles: bundles.clone(),
            profiles: [("default".to_owned(), profile(&[]))].into(),
            provider: None,
        };
        bundles.insert("a".to_owned(), spec(BundlePurpose::Block, a));
        bundles.insert("x".to_owned(), spec(BundlePurpose::Allow, &[format!("||{n}^")]));
        let new = ObjectRevision {
            bundles,
            profiles: [("default".to_owned(), profile(&["x"]))].into(),
            provider: None,
        };
        (old, new)
    };
    // All four on the network's profile.
    let sources = ["127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.5"];
    let queries: Vec<ObjectQuery> = sources
        .iter()
        .map(|s| ObjectQuery {
            client: s.parse().unwrap(),
            name: n.to_owned(),
        })
        .collect();
    let modes: std::collections::BTreeMap<String, String> =
        [("a", "FastPath"), ("c", "Unchanged"), ("x", "Added")]
            .iter()
            .map(|(b, m)| ((*b).to_owned(), (*m).to_owned()))
            .collect();
    let candidates = |c: &[String], a: &[String]| {
        let (old, new) = revisions(c, a);
        let u = objects::untouched(&old, &new, &["a".to_owned()], &modes, &queries);
        assert!(
            u.transitional.iter().all(|h| *h),
            "every query held by the lists: {u:?}"
        );
        u.shielded
            .iter()
            .map(|b| b.as_deref() == Some("a"))
            .collect::<Vec<bool>>()
    };
    let block = format!("||{n}^");
    // A target exception for the named client: the first gets it.
    let named = objects::CLIENT_NAMED;
    let excepted = [filler("a"), block.clone(), format!("@@||{n}^$client='{named}'")];
    assert_eq!(candidates(&[], &excepted), [false, true, true, true]);
    // A target block for a profile's tag: all of them are on `default`, none on `kids`.
    let tagged = |profile: &str| [filler("a"), format!("||{n}^$ctag=picket_{profile}")];
    assert_eq!(candidates(&[], &tagged("default")), [true; 4]);
    assert_eq!(candidates(&[], &tagged("kids")), [false; 4]);
    // An earlier rewrite in the running ladder answers before `a`: no candidate, and with it
    // gone, every client is one.
    let plain = [filler("a"), block.clone()];
    let rewrite = [filler("c"), format!("||{n}^$dnsrewrite=10.8.0.1")];
    assert_eq!(candidates(&rewrite, &plain), [false; 4]);
    assert_eq!(candidates(&[filler("c")], &plain), [true; 4]);
}

async fn object_gate(gate: Gate) {
    let count = if std::env::var_os("PICKET_PARITY_LIVE").is_some_and(|v| v == "1") {
        48
    } else {
        8
    };
    let mut violations = objects::Violations::default();
    let mut coverage = ObjectCoverage::default();
    for seed in 0..count {
        // One that hangs ends the test, so that it can say so before its own time is up.
        if !check_object_transition(seed, gate, &mut violations, &mut coverage).await {
            break;
        }
    }
    assert!(
        violations.0.is_empty(),
        "{} violations:\n{}\n{coverage:?}",
        violations.0.len(),
        violations.summary()
    );
    assert!(
        coverage.differs > 0 && coverage.profiles_changed > 0,
        "{coverage:?}"
    );
    assert!(
        coverage.failed > 0 && coverage.skipped > 0 && coverage.retried > 0,
        "{coverage:?}"
    );
    // The cases #54 added: the provider and its verdict set, the response stage's own name, rules
    // that decide by client, and an object superseded before its attempt started.
    assert!(
        coverage.verdict_sets > 0 && coverage.provider_scoped > 0,
        "{coverage:?}"
    );
    assert!(coverage.verdict_blocked > 0, "{coverage:?}");
    assert!(coverage.cname_blocked > 0, "{coverage:?}");
    if gate == Gate::Headroom {
        assert!(coverage.client_named + coverage.client_tagged > 0, "{coverage:?}");
    } else {
        assert!(
            coverage.client_named > 0 && coverage.client_tagged > 0,
            "{coverage:?}"
        );
    }
    // A superseded T never runs, so only a seed that doesn't fail can supersede one: under random
    // headroom every seed fails, for the batched reverts that variant is for.
    assert!(coverage.superseded > 0 || gate == Gate::Headroom, "{coverage:?}");
    match gate {
        // States published before the swap, and failures after them reverted.
        Gate::StepByStep | Gate::Degraded => {
            assert!(
                coverage.reverted > 0 && coverage.intermediate > 0 && coverage.undo_states > 0,
                "{coverage:?}"
            );
        }
        // Batches as planned: these objects fit at once, so an attempt goes live in the config's
        // publication, and one that fails has published nothing of its own to revert.
        Gate::Plain => assert!(coverage.at_once > 0 && coverage.reverted == 0, "{coverage:?}"),
        // Random batches, with and without a staged group split, and a revert undoing several
        // of them in one publication.
        Gate::Headroom => assert!(
            coverage.several > 0
                && coverage.several_degraded > 0
                && coverage.reverted > 0
                && coverage.merged > 0
                && coverage.undo_states > 0,
            "{coverage:?}"
        ),
    }
    if gate == Gate::Degraded {
        assert!(
            coverage.degraded > 0 && coverage.transitional > 0 && coverage.untouched > 0,
            "{coverage:?}"
        );
        // The split no longer drops every query of a profile that lists one, so the assertion
        // reaches the publications of a union and of the transitional runtime, and it holds the
        // queries a union decides: union mode itself is held, not just the bundles around it.
        assert!(
            coverage.union_publications > 0 && coverage.union_held > 0,
            "{coverage:?}"
        );
        assert!(coverage.transitional_held > 0, "{coverage:?}");
        // The transitional runtime held to the assertion (#120): queries only its allow lists
        // keep unblocked, at its publications, some of them blocked by a split bundle's target
        // version.
        assert!(
            coverage.transitional_covered > 0 && coverage.transitional_shielded > 0,
            "{coverage:?}"
        );
    }
}

/// The queries the gate's intermediate assertion holds for the attempt `x` recorded: all of
/// them, or, in a degraded transition, those its split leaves alone ([`objects::untouched`]).
/// `Held.unions` marks those held only because a split bundle in union mode protects them, the
/// ones that hold union mode itself to the assertion.
struct Held {
    all: Vec<bool>,
    unions: Vec<bool>,
    /// Held only because the transitional allow lists keep them unblocked (#120), and of those,
    /// the split bundle whose target version the rules say blocks them without the lists
    /// ([`objects::Untouched`]).
    transitional: Vec<bool>,
    shielded: Vec<Option<String>>,
    /// Each bundle's head at the transition's destination, for what a publication serves of it.
    target: std::collections::BTreeMap<String, TargetParts>,
    /// The attempt ran as a degraded transition, so a publication whose allow lists differ from
    /// O's is serving the transitional runtime's and not just a changed config's.
    degraded: bool,
}

fn held_queries(
    x: &Executed,
    old: &objects::ObjectRevision,
    new: &objects::ObjectRevision,
    target: &std::collections::BTreeMap<String, TargetParts>,
    queries: &[objects::ObjectQuery],
    cov: &mut ObjectCoverage,
) -> Held {
    cov.at_once += usize::from(x.outcome == "at once");
    let several = x.approved.len() > 1;
    if !x.outcome.starts_with("degraded") {
        cov.several += usize::from(several);
        return Held {
            all: vec![true; queries.len()],
            unions: vec![false; queries.len()],
            transitional: vec![false; queries.len()],
            shielded: vec![None; queries.len()],
            target: target.clone(),
            degraded: false,
        };
    }
    cov.several_degraded += usize::from(several);
    cov.degraded += 1;
    cov.transitional += usize::from(x.ran.iter().flatten().any(|s| s == "transitional"));
    let u = objects::untouched(old, new, &x.split, &x.modes, queries);
    cov.untouched += u.all.iter().filter(|h| **h).count();
    Held {
        all: u.all,
        unions: u.unions,
        transitional: u.transitional,
        shielded: u.shielded,
        target: target.clone(),
        degraded: true,
    }
}

/// The heads of every bundle of `rev`, built as core would, and their blobs. A bundle `prev`'s
/// revision holds the same is taken from `prev`'s heads instead of built again, and `p` (one of
/// [`objects::PAD_DRAWS`] draws) is built once a run (a build is deterministic).
fn object_heads(
    rev: &objects::ObjectRevision,
    prev: Option<(&objects::ObjectRevision, &[(picket_bundle::head::Head, Store)])>,
) -> Vec<(picket_bundle::head::Head, Store)> {
    type Built = (picket_bundle::head::Head, Store);
    static PAD: std::sync::Mutex<Vec<(objects::BundleSpec, Built)>> = std::sync::Mutex::new(Vec::new());
    let build = |name: &str| -> Built {
        let b = rev.build(name);
        (b.head, b.blobs)
    };
    rev.bundles
        .iter()
        .map(|(name, spec)| {
            let same = prev.and_then(|(pr, heads)| {
                (pr.bundles.get(name) == Some(spec))
                    .then(|| heads.iter().find(|(h, _)| h.bundle == *name))
                    .flatten()
            });
            match same {
                Some(built) => built.clone(),
                None if name == "p" => {
                    let mut pad = PAD.lock().unwrap();
                    if let Some((_, built)) = pad.iter().find(|(s, _)| s == spec) {
                        return built.clone();
                    }
                    let built = build(name);
                    pad.push((spec.clone(), built.clone()));
                    built
                }
                None => build(name),
            }
        })
        .collect()
}

/// The most time a whole transition of the object gate may take, every step of it: a limit for a hang.
const TRANSITION: Duration = Duration::from_secs(120);

/// Offers `cfg` until it goes live: its publications up to its swap go to `each`, and the swap's
/// comes back. With `bump`, a plan refused for the budget (random headroom too small for one of
/// its steps, #153 §5.3: nothing published) is offered again with 1 MiB more, as an admin would;
/// without, it is a plan that never goes live.
async fn offer_until_live(
    core: &MockCore,
    r: &Running,
    recv: &mut tokio::sync::mpsc::UnboundedReceiver<objects::ObjectPublication>,
    mut cfg: Value,
    bump: bool,
    refused: &mut usize,
    mut each: impl FnMut(objects::ObjectPublication),
) -> Option<objects::ObjectPublication> {
    let deadline = tokio::time::Instant::now() + TRANSITION;
    loop {
        let id = core.set_config(&cfg);
        core.changed(&id);
        let out = tokio::time::timeout_at(deadline, async {
            loop {
                tokio::select! {
                    p = recv.recv() => {
                        let p = p.expect("observer installed");
                        if p.object.as_deref() == Some(id.as_str()) {
                            return Some(p);
                        }
                        each(p);
                    }
                    _ = tokio::time::sleep(Duration::from_millis(20)) => {
                        let x = r.edge.bundles.executed();
                        if x.object == id && x.outcome.starts_with("refused") {
                            return None;
                        }
                    }
                }
            }
        })
        .await;
        match out {
            Ok(Some(p)) => return Some(p),
            Ok(None) if bump => {
                *refused += 1;
                let mib = cfg["memory"]["bundle_budget_mib"].as_u64().unwrap();
                cfg["memory"]["bundle_budget_mib"] = json!(mib + 1);
            }
            Ok(None) | Err(_) => return None,
        }
    }
}

fn publish_heads(
    core: &MockCore,
    heads: &[(picket_bundle::head::Head, Store)],
) -> std::collections::BTreeMap<String, String> {
    heads
        .iter()
        .map(|(h, s)| (h.bundle.clone(), publish(core, h, s)))
        .collect()
}

/// The publications up to `id`'s config swap, each given to `each`; the swap's own comes back.
async fn until_object(
    recv: &mut tokio::sync::mpsc::UnboundedReceiver<objects::ObjectPublication>,
    id: &str,
    mut each: impl FnMut(objects::ObjectPublication),
) -> Option<objects::ObjectPublication> {
    tokio::time::timeout(TRANSITION, async {
        loop {
            let p = recv.recv().await.expect("observer installed");
            if p.object.as_deref() == Some(id) {
                return p;
            }
            each(p);
        }
    })
    .await
    .ok()
}

/// The verdict set of `rev`'s provider, published at `core`: the config's `verdict_sets` (empty
/// when the revision runs no provider).
fn publish_sets(
    core: &MockCore,
    rev: &objects::ObjectRevision,
) -> std::collections::BTreeMap<String, String> {
    type Built = (picket_bundle::verdict::VerdictHead, Store);
    // One build per set of verdicts, as `object_heads` builds one head per bundle spec: a second
    // build stamps a second `obtained_at`, which the head id covers, so two revisions holding the
    // same verdicts would still swap the set. That would stage the provider unit for its set at
    // every transition and hide the staging a tainted profile causes on its own (§3.3).
    static SETS: std::sync::Mutex<Vec<(Vec<picket_bundle::verdict::VerdictKind>, Built)>> =
        std::sync::Mutex::new(Vec::new());
    let Some(p) = rev.provider.as_ref() else {
        return std::collections::BTreeMap::new();
    };
    let verdicts = p.verdicts.to_vec();
    let mut sets = SETS.lock().unwrap();
    let built = match sets.iter().find(|(v, _)| *v == verdicts) {
        Some((_, built)) => built.clone(),
        None => {
            let built = p.verdict_set();
            sets.push((verdicts, built.clone()));
            built
        }
    };
    drop(sets);
    let id = publish_set(core, &built.0, &built.1);
    std::collections::BTreeMap::from([(objects::PROVIDER.to_owned(), id)])
}

/// The gate's tuning: the scripted lookup module the revisions' provider runs, so its unit is
/// available and its verdict set decides the names it holds.
fn object_tuning(d: &Dirs) -> Tuning {
    let mut t = tuning(d, true);
    t.lookup_registry = Some(scripted().1);
    // A cold read that gives up on its budget fails open, and the gate holds two edges to the
    // same answers: on a loaded runner the budget, not the rules, would decide.
    t.dns.cold_budget = Duration::from_secs(5);
    t
}

/// What an edge started fresh on `rev` answers, and the bundle memory it holds.
async fn object_reference(
    up: &FakeUpstream,
    rev: &objects::ObjectRevision,
    heads: &[(picket_bundle::head::Head, Store)],
    queries: &[objects::ObjectQuery],
) -> (Vec<objects::Seen>, u64) {
    let core = MockCore::start().await;
    let ids = publish_heads(&core, heads);
    let sets = publish_sets(&core, rev);
    let id = core.set_config(&rev.config(up, &ids, &sets));
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let r = start(&d, object_tuning(&d)).await;
    wait_live(&r, &id).await;
    let seen = objects::evaluate(&r.edge, queries).await;
    let resident = r.edge.bundles.accounted(&r.edge).0 as u64;
    r.shutdown().await;
    (seen, resident)
}

/// The publication recorded last in `x` is a revert's.
fn reverts(x: &Executed) -> bool {
    x.ran
        .last()
        .is_some_and(|b| b.iter().any(|s| s.starts_with("revert ")))
}

/// Each publication of an attempt has its own entry in the attempt's record, made as it goes out
/// (#261 item 20, `Executed::ran`): from the attempt's first entry to its last publication, the
/// record grows by one at each publication, and by no more at any. Before the first (while the
/// record is an attempt's that has published nothing, or one's that ended), another publisher's
/// may come, such as the location follower's.
fn records(phase: &str, xs: &[&Executed], v: &mut objects::Violations) {
    let mut prev: Option<(&str, usize)> = None;
    let mut started = false;
    for (i, x) in xs.iter().enumerate() {
        let n = x.ran.len();
        match prev {
            Some((o, m)) if o == x.object && n >= m => {
                if n > m + 1 {
                    v.0.push(format!(
                        "{phase}: publication {i} brought {} entries to the record: {:?}",
                        n - m,
                        x.ran
                    ));
                } else if n == m && started {
                    v.0.push(format!(
                        "{phase}: publication {i} has no entry of its own in the record: {:?}",
                        x.ran
                    ));
                }
                started |= n > m;
            }
            // Another attempt's record: a new object's, or a retry's.
            Some(_) => {
                if n > 1 {
                    v.0.push(format!(
                        "{phase}: publication {i}, an attempt's first, brought {n} entries to the \
                         record: {:?}",
                        x.ran
                    ));
                }
                started = n == 1;
            }
            None => started = false,
        }
        prev = Some((x.object.as_str(), n));
    }
}

/// Each state a revert publishes is one its attempt published, or O (#153 §3.7, §3.11 "every
/// step state"; #261 item 19): an undo of whole batches lands on the state before the earliest of
/// them, its object, versions and allow lists alike. Only an undo that splits a batch lands on a
/// state the batch skipped, which nothing published. `chain`: the attempt's publications and its
/// revert's, in order; `o`: O's.
fn revert_states(
    phase: &str,
    chain: &[&objects::ObjectPublication],
    o: &objects::ObjectPublication,
    v: &mut objects::Violations,
    cov: &mut ObjectCoverage,
) {
    let keeps = |v: Option<&BundleVersion>| matches!(v, Some(BundleVersion::Parts(p)) if p.previous_blocks);
    // `b`, and without a version kept for its blocks that a publication `since` had given up: it stays away.
    let same = |a: &objects::ObjectPublication,
                b: &objects::ObjectPublication,
                since: &[&objects::ObjectPublication]| {
        let version = |(k, v): (&String, &BundleVersion)| {
            let mut v = v.clone();
            if keeps(Some(&v))
                && since.iter().any(|p| !keeps(p.versions.get(k)))
                && let BundleVersion::Parts(p) = &mut v
            {
                (p.previous, p.previous_blocks) = (None, false);
                // All of one version, it is that one.
                let parts = p
                    .shards
                    .values()
                    .chain(p.ip_shards.values())
                    .chain(p.segments.values());
                if p.cold_shards.is_empty()
                    && p.transition.is_empty()
                    && parts.into_iter().all(|h| *h == p.head)
                {
                    v = BundleVersion::Plain(p.head.clone());
                }
            }
            (k.clone(), v)
        };
        let versions: std::collections::BTreeMap<_, _> = b.versions.iter().map(version).collect();
        a.object == b.object && a.versions == versions && a.allow == b.allow
    };
    let mut forward: Vec<(&[String], &objects::ObjectPublication)> = Vec::new();
    let mut undone: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    for (i, p) in chain.iter().enumerate() {
        let names: &[String] = p.executed.ran.last().map_or(&[], Vec::as_slice);
        if !reverts(&p.executed) {
            forward.push((names, p));
            continue;
        }
        undone.extend(names.iter().filter_map(|s| s.strip_prefix("revert ")));
        // The publications undone so far, when they are whole: the attempt's last, from `k`.
        let whole = (0..forward.len()).find(|&k| {
            let tail: std::collections::BTreeSet<&str> = forward[k..]
                .iter()
                .flat_map(|(n, _)| n.iter().map(String::as_str))
                .collect();
            tail == undone
        });
        let Some(k) = whole else { continue };
        let want = if k == 0 { o } else { forward[k - 1].1 };
        cov.undo_states += 1;
        let after = chain
            .iter()
            .position(|c| std::ptr::eq(*c, want))
            .map_or(0, |n| n + 1);
        if !same(p, want, chain.get(after..i).unwrap_or_default()) {
            v.0.push(format!(
                "{phase}: revert publication {i} ({names:?}) isn't the state before publication \
                 {} of the attempt: {:?} / {:?}",
                k + 1,
                p.versions,
                want.versions
            ));
        }
    }
}

/// A revert publication of the attempt `x` recorded undoes several of its publications.
fn merged_undo(x: &Executed) -> bool {
    let k = x
        .ran
        .iter()
        .take_while(|b| !b.iter().any(|s| s.starts_with("revert ")))
        .count();
    let batch_of = |name: &str| x.ran[..k].iter().position(|b| b.iter().any(|s| s == name));
    x.ran[k..].iter().any(|b| {
        let mut of: Vec<usize> = b
            .iter()
            .filter_map(|s| s.strip_prefix("revert "))
            .filter_map(batch_of)
            .collect();
        of.sort_unstable();
        of.dedup();
        of.len() > 1
    })
}

/// Holds one seed's transitions to the gate. False once one didn't end in its time.
async fn check_object_transition(
    seed: u64,
    gate: Gate,
    v: &mut objects::Violations,
    cov: &mut ObjectCoverage,
) -> bool {
    use objects::{ObjectObserver, ObjectRevision, Rng, Seen};

    let step_by_step = matches!(gate, Gate::StepByStep | Gate::Degraded);
    let degraded = gate == Gate::Degraded;
    let headroom = gate == Gate::Headroom;
    let mut rng = Rng(seed ^ 0x6f62_6a65_6374);
    let mut old = ObjectRevision::random(&mut rng, None);
    if headroom {
        old.pad(&mut rng, &[]);
    }
    let mut new = ObjectRevision::random(&mut rng, Some(&old));
    while new == old {
        new = ObjectRevision::random(&mut rng, Some(&old));
    }
    // Under random headroom, half the seeds keep `a` and `b` as O has them. The staged
    // groups are then small, and `p`'s shards swap on their own, in batches as planned with no
    // group split.
    let keep = headroom && rng.below(2) == 0;
    fn kept(rev: &mut ObjectRevision, o: &ObjectRevision) {
        for name in ["a", "b"] {
            if let Some(spec) = o.bundles.get(name) {
                rev.bundles.insert(name.to_owned(), spec.clone());
            }
        }
    }
    if keep {
        kept(&mut new, &old);
    }
    if headroom {
        new.pad(&mut rng, &[&old]);
    }
    // Half the seeds fail, by index, and every one under random headroom: its reverts are
    // batched (#261 item 21). The draw that decided it stays, so the others are as they were.
    let _ = rng.below(2);
    let fail = headroom || seed.is_multiple_of(2);
    let rollback = rng.below(2) == 0;
    // Half the degraded seeds keep one profile out of the split: `kids` lists only the bundles the
    // transition leaves as they are or adds or drops whole (the same in both revisions, or in one
    // only), which one client is on. Its queries are those the split leaves alone.
    if degraded && rng.below(2) == 0 {
        let whole = |b: &String| match (old.bundles.get(b), new.bundles.get(b)) {
            (Some(o), Some(n)) => o == n,
            _ => true,
        };
        let (mut o, mut n) = (old.clone(), new.clone());
        for r in [&mut o, &mut n] {
            if let Some(s) = r.profiles.get_mut("kids") {
                s.allow.retain(whole);
                s.block.retain(whole);
                // Its lookup attachment too: a split scope bundle decides whether the provider
                // runs for a name (#153 §3.3).
                if let Some((include, exclude)) = s.attach.as_mut() {
                    include.retain(whole);
                    exclude.retain(whole);
                }
            }
            // The provider's own scope is a global field, so it shields `kids` only where
            // `kids` attaches the provider: a split bundle there would decide whether the
            // provider runs for its names too. Where it doesn't attach, the other profiles keep
            // their scope churn.
            if r.profiles.get("kids").is_some_and(|s| s.attach.is_some())
                && let Some(p) = r.provider.as_mut()
            {
                p.include.retain(whole);
                p.exclude.retain(whole);
            }
        }
        if o != n {
            (old, new) = (o, n);
        }
    }
    // A quarter of the degraded seeds, by index, keep every block bundle both revisions hold as O
    // has it, so what the split swaps is allow bundles, in union mode. Elsewhere a split block
    // bundle writes a rule for most of the names an allow bundle decides and drops them: left to
    // the draw, the queries that hold union mode itself (#86) came up in 12 of 48 seeds and none
    // of the first eight, which are all the test suite runs. Seeds 6 and 7 of every eight: one
    // that fails and reverts, one that doesn't (seed 2 would do, but its target holds the suite's
    // only `$client` rule a client sees differently). A block bundle only one revision holds stays
    // as drawn, added or dropped whole, so no list names a bundle its revision lacks.
    if degraded && matches!(seed % 8, 6 | 7) {
        let mut n = new.clone();
        for b in objects::BLOCK {
            if let (Some(spec), true) = (old.bundles.get(b), n.bundles.contains_key(b)) {
                n.bundles.insert(b.to_owned(), spec.clone());
            }
        }
        if n != old {
            new = n;
        }
    }
    // One degraded seed in eight, by index, holds the case only the transitional runtime keeps
    // unblocked (#120): the target's `default` adds an allow bundle allowing a name that a split
    // block bundle of `default`'s running list blocks in the target alone. Left to the draw, it
    // came up in 4 of the 42 seeds of 48 not built for it and none of the suite's first eight.
    // Seed 3 of every eight: neither failing nor superseded, so T runs forward and back; the case
    // takes no draw, so the others are as they were.
    if degraded && seed % 8 == 3 {
        objects::shield_by_transitional_lists(&mut old, &mut new);
    }
    // Half the failing seeds skip T (O, T never activated, T2), by index: once T's attempt
    // fails, core moves on to T2, drawn from T, and the edge goes from O to T2 and back. Drawn
    // apart, so the other draws stay as they were.
    let mut skip_rng = Rng(seed ^ 0x736b_6970_2074);
    if fail {
        let _ = skip_rng.below(2);
    }
    // A quarter of the seeds run no lookup provider at all, T2 included: a verdict set to install
    // is a step of its own, and an object holding one never goes live in the config's own
    // publication, which is what the plain variant holds (`at once`).
    if seed.is_multiple_of(4) {
        old.without_provider();
        new.without_provider();
    }
    let skip = fail && seed.is_multiple_of(if headroom { 2 } else { 4 });
    // Two of the eight seeds that don't fail supersede T before its attempt starts (#54): core
    // offers T and then T2 while the mock holds the edge's config fetch, so the edge fetches
    // once, sees T2 alone and never begins T. T2 is drawn as a skip's is, from the same stream:
    // only a failing seed takes the draw above it, so this case leaves their draws unchanged.
    let supersede = !fail && seed % 4 == 1;
    let t2 = (skip || supersede).then(|| {
        let mut t2 = ObjectRevision::random(&mut skip_rng, Some(&new));
        while t2 == new || t2 == old {
            t2 = ObjectRevision::random(&mut skip_rng, Some(&new));
        }
        if keep {
            kept(&mut t2, &old);
        }
        if headroom {
            t2.pad(&mut skip_rng, &[&old, &new]);
        }
        if seed.is_multiple_of(4) {
            t2.without_provider();
        }
        t2
    });
    let phase = |p: &str| {
        let variant = match gate {
            Gate::Plain => "",
            Gate::StepByStep => " step by step",
            Gate::Degraded => " degraded",
            Gate::Headroom => " headroom",
        };
        format!("seed {seed}{variant} {p}")
    };
    cov.seeds += 1;
    cov.profiles_changed += usize::from(old.profiles != new.profiles);

    let queries = Arc::new(objects::corpus());
    // A CNAMED name's answer goes through its alias, so the response stage has a name of its own.
    let up = FakeUpstream::plain(objects::upstream()).await;
    let upstream = Seen::Answer(vec!["93.184.216.34".parse().unwrap()]);
    let old_heads = object_heads(&old, None);
    let new_heads = object_heads(&new, Some((&old, &old_heads)));
    // T's reference: the publications of its attempt are held to it. A seed that supersedes T
    // never runs it, so it needs none, and `revisions` below is built where it is used.
    let (ref_new, new_resident) = if supersede {
        (Vec::new(), 0)
    } else {
        object_reference(&up, &new, &new_heads, &queries).await
    };
    // T2 ready before T is offered: its heads at core, its reference and its config.
    let t2 = match t2 {
        Some(rev) => {
            let heads = object_heads(&rev, Some((&new, &new_heads)));
            let (reference, resident) = object_reference(&up, &rev, &heads, &queries).await;
            Some((rev, heads, reference, resident))
        }
        None => None,
    };

    let core = MockCore::start().await;
    let old_ids = publish_heads(&core, &old_heads);
    let new_ids = publish_heads(&core, &new_heads);
    let old_cfg = old.config(&up, &old_ids, &publish_sets(&core, &old));
    let mut new_cfg = new.config(&up, &new_ids, &publish_sets(&core, &new));
    // T's own config, for the seeds that offer it and then T2's: the match below leaves
    // `new_cfg` holding T2's.
    let t_cfg = supersede.then(|| new_cfg.clone());
    let mut t2 = t2.map(|(rev, heads, reference, resident)| {
        let ids = publish_heads(&core, &heads);
        let cfg = rev.config(&up, &ids, &publish_sets(&core, &rev));
        (rev, reference, resident, cfg, target_parts(&heads))
    });
    // The way back: O again, under its own budget with random headroom.
    let mut back_cfg = old_cfg.clone();
    let cfg_old = core.set_config(&old_cfg);
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let (send, mut recv) = tokio::sync::mpsc::unbounded_channel();
    let mut t = object_tuning(&d);
    // The batches as planned, or each step its own.
    t.bundles.step_by_step = step_by_step;
    // Every staged group split, as when it doesn't fit (§3.9).
    t.bundles.split_staged = degraded;
    // A retry well after a revert, so the revert's last publication is seen before it. Under
    // random headroom, where every seed fails, a second: the gate reads the failed attempt's
    // record as soon as its revert ends. Past the seed's end on a seed that skips T: T is never
    // offered again, and its retry must not race T2 (a new object converges at once).
    let retry = Duration::from_secs(if skip {
        3600
    } else if headroom {
        1
    } else {
        2
    });
    t.convergence.retry_min = retry;
    t.convergence.retry_max = retry;
    let revert_budget = Arc::new(std::sync::atomic::AtomicU32::new(0));
    t.bundles.revert_budget_mib = Arc::clone(&revert_budget);
    t.bundles.observe = Some(Arc::new(ObjectObserver {
        queries: Arc::clone(&queries),
        send,
    }));
    let r = start(&d, t).await;
    wait_live(&r, &cfg_old).await;
    activation_ended(&r).await;
    let ref_old = objects::evaluate(&r.edge, &queries).await;
    let at_old = objects::ObjectPublication::of(&r.edge, &r.edge.active(), ref_old.clone());
    while recv.try_recv().is_ok() {}
    let old_versions = at_old.versions.clone();
    if headroom {
        // Each way's budget: from what either revision holds (less than a MiB of headroom, 1 MiB
        // more each time a plan is refused for it) to ample. The revert's: its attempt's, a
        // little more, or ample.
        let held = (r.edge.bundles.accounted(&r.edge).0 as u64)
            .max(new_resident)
            .max(t2.as_ref().map_or(0, |t| t.2));
        let budget = |rng: &mut Rng| held.div_ceil(1 << 20) + *rng.pick(&[0u64, 0, 0, 0, 0, 1, 64]);
        let (forward, back) = (budget(&mut rng), budget(&mut rng));
        new_cfg["memory"] = json!({"bundle_budget_mib": forward, "overlay_budget_mib": 4});
        back_cfg["memory"] = json!({"bundle_budget_mib": back, "overlay_budget_mib": 4});
        if let Some(t) = t2.as_mut() {
            t.3["memory"] = new_cfg["memory"].clone();
        }
        let revert = *rng.pick(&[0, forward + 2, 256]);
        revert_budget.store(
            u32::try_from(revert).unwrap(),
            std::sync::atomic::Ordering::SeqCst,
        );
    }
    // O exactly: its object, its versions, no layer and each profile's allow list.
    let is_o = |p: &objects::ObjectPublication| {
        p.object.as_deref() == Some(cfg_old.as_str())
            && p.versions == old_versions
            && p.layered == at_old.layered
            && p.allow == at_old.allow
    };
    cov.revision(&old, &ref_old, &queries);

    let mut t_failed = false;
    if fail {
        let revisions: [&[Seen]; 2] = [&ref_old, &ref_new];
        // A blob only the target holds answers 503: the attempt fails at that part. Page files
        // are read when a query needs them, not by the activation, and an `overrides.bin` the
        // activation can do without (it keeps a layer it can't attach off): neither is drawn
        // (#261 item 21).
        let old_blobs: std::collections::BTreeSet<&String> =
            old_heads.iter().flat_map(|(_, s)| s.keys()).collect();
        let pages: std::collections::BTreeSet<String> =
            new_heads.iter().flat_map(|(h, s)| page_files(h, s)).collect();
        let overrides: std::collections::BTreeSet<&String> = new_heads
            .iter()
            .filter_map(|(h, _)| h.overrides.as_ref().map(|o| &o.blob))
            .collect();
        let fresh: Vec<&String> = new_heads
            .iter()
            .flat_map(|(_, s)| s.keys())
            .filter(|k| !old_blobs.contains(k) && !pages.contains(*k) && !overrides.contains(k))
            .collect();
        if !fresh.is_empty() {
            // A late one: a shard base of the last changed bundle, so the failure comes after the
            // batches before it went out, and their revert is batched. Under random headroom that
            // means a padded bundle, whose shards are the ones that fill the batches. A verdict
            // set of its own makes an object's first steps the provider's, so a failure drawn
            // anywhere would often land before a bundle published at all.
            let late: Vec<&String> = new_heads
                .iter()
                .filter(|(h, _)| !headroom || ["a", "b", "p"].contains(&h.bundle.as_str()))
                .flat_map(|(h, _)| h.shards.iter().map(|s| &s.base))
                .filter(|k| fresh.contains(k))
                .collect();
            let blob = match late.last() {
                Some(l) => format!("blobs/{l}"),
                None => format!("blobs/{}", rng.pick(&fresh)),
            };
            let failed_before = events(&core, "activation_failed").len();
            let reverted_before = events(&core, "activation_reverted").len();
            core.with(|s| s.unavailable.insert(blob.clone()));
            let cfg_new = core.set_config(&new_cfg);
            core.changed(&cfg_new);
            let failed = wait_until(TRANSITION, || {
                events(&core, "activation_failed").len() > failed_before
            })
            .await;
            cov.failed += usize::from(failed);
            if !failed {
                v.0.push(phase(&format!("forward: the attempt didn't fail at {blob}")));
                r.shutdown().await;
                return false;
            }
            t_failed = true;
            let mut published = Vec::new();
            while let Ok(p) = recv.try_recv() {
                published.push(p);
            }
            if !published.iter().any(|p| !is_o(p)) {
                // Nothing of its own (an attempt at once publishes only with the config): a
                // publication under O exactly is another publisher's, such as the location
                // follower's republishing a bundle, and serves O's answers.
                for p in &published {
                    v.complete(&phase("forward, failing"), &queries, &ref_old, &p.seen);
                }
            } else {
                cov.reverted += 1;
                // Every publication up to O exactly, the revert's last, whether it came before
                // the failure was seen or after: once `activation_reverted` is out, all are in the
                // channel (the observer sends each as it is published).
                let reverted = wait_until(TRANSITION, || {
                    events(&core, "activation_reverted").len() > reverted_before
                })
                .await;
                if !reverted {
                    v.0.push(phase("the failed attempt's revert didn't end"));
                    r.shutdown().await;
                    return false;
                }
                let mut all = published;
                let start = all.iter().position(|p| !is_o(p)).unwrap_or(0);
                if !all[start..].iter().any(&is_o) {
                    while let Ok(p) = recv.try_recv() {
                        let o = is_o(&p);
                        all.push(p);
                        if o {
                            break;
                        }
                    }
                }
                let end = all[start..].iter().position(is_o).map(|i| start + i);
                let attempt = &all[start..end.unwrap_or(all.len())];
                let back = end.map(|e| &all[e]);
                // The failed attempt's record as its last publication saw it: the retry may have
                // replaced it since (#261 item 22).
                let x = back
                    .or(attempt.last())
                    .map(|p| p.executed.clone())
                    .unwrap_or_default();
                cov.merged += usize::from(merged_undo(&x));
                let held = held_queries(&x, &old, &new, &target_parts(&new_heads), &queries, cov);

                // Another publisher's under O before the attempt's first.
                for p in &all[..start] {
                    v.complete(&phase("forward, failing"), &queries, &ref_old, &p.seen);
                }
                for p in attempt {
                    let what = if reverts(&p.executed) {
                        "revert"
                    } else {
                        "forward, failing"
                    };
                    cov.note(p, &held, served_transitional(p, &at_old, &held), &revisions);
                    v.intermediate(&phase(what), &queries, &revisions, &p.seen, &upstream, &held.all);
                }
                let chain: Vec<&objects::ObjectPublication> = attempt.iter().chain(back).collect();
                let xs: Vec<&Executed> = chain.iter().map(|p| &p.executed).collect();
                records(&phase("failing"), &xs, v);
                revert_states(&phase("revert"), &chain, &at_old, v, cov);
                match back {
                    Some(p) => v.complete(&phase("revert"), &queries, &ref_old, &p.seen),
                    None => v.0.push(phase("the failed attempt didn't revert to O")),
                }
            }
            if rollback {
                let again = core.set_config(&old_cfg);
                core.changed(&again);
            }
            core.with(|s| s.unavailable.remove(&blob));
        }
    }

    // Core skipped T, which never went live, or superseded it before its attempt started: T2 is
    // the target from here on, the way there and back held to O's and T2's answers.
    // Each bundle's head where the forward transition ends: T's, or T2's.
    let (new, ref_new, new_cfg, new_parts, (to, from)) = match t2 {
        Some((rev, reference, _, cfg, parts)) if t_failed => {
            cov.skipped += 1;
            (rev, reference, cfg, parts, (" to T2", " from T2"))
        }
        Some((rev, reference, _, cfg, parts)) if supersede => {
            (rev, reference, cfg, parts, (" to T2", " from T2"))
        }
        _ => {
            cov.retried += usize::from(t_failed);
            (new, ref_new, new_cfg, target_parts(&new_heads), ("", ""))
        }
    };
    // The target the transition runs to, drawn or substituted: what it exercises counts here,
    // where a superseded T's properties would describe a revision that never ran.
    cov.revision(&new, &ref_new, &queries);
    if ref_old != ref_new {
        cov.differs += 1;
    }
    let revisions: [&[Seen]; 2] = [&ref_old, &ref_new];
    let mut seen: Vec<objects::ObjectPublication> = Vec::new();
    let mut xs = Vec::new();
    let mut refused = 0;
    let fwd = if supersede {
        // T offered and superseded while the mock holds the edge's config fetch (a deterministic
        // hold point, in the spirit of record 0004, which is what #54 asks for): the fetch is
        // answered with T2, which core set while it was
        // held, so the edge fetches once and never sees T. The edge has one config fetch in
        // flight at a time, and the hold is shut before T is offered, so no answer can carry T:
        // the mock decides each answer under the lock it checks the gate under, so a GET that
        // passed the gate before it was shut was answered with O, and any later one is held.
        // That covers the fetch the session's welcome wakes, whenever it runs. How many fetches
        // the edge made by now is not fixed: the welcome's wake-up is a stored `Notify` permit,
        // and when it is stored before the convergence loop first waits, that loop's first fetch
        // can take it, leaving no second fetch.
        activation_ended(&r).await;
        let mut steps = core.step_config_fetches();
        let t_id = core.set_config(t_cfg.as_ref().expect("T's config on a superseding seed"));
        core.changed(&t_id);
        let held_fetch = tokio::time::timeout(T, steps.recv()).await.ok().flatten();
        let t2_id = core.set_config(&new_cfg);
        core.resume_config_fetches();
        let Some((_, permit)) = held_fetch else {
            v.0.push(phase("supersede: the edge never fetched a config"));
            r.shutdown().await;
            return false;
        };
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the mock's held fetch may already have gone"
        )]
        let _ = permit.send(());
        // Nothing else waits on this gate: a GET that arrived while it was shut gets its permit
        // dropped here rather than when the receiver falls out of scope, well into the phase.
        drop(steps);
        core.changed(&t2_id);
        let out = until_object(&mut recv, &t2_id, |p| {
            cov.intermediate += 1;
            cov.layered += usize::from(p.layered > 0);
            xs.push(p.executed.clone());
            seen.push(p);
        })
        .await;
        // Events ship in order, so once T2's start is at core, T's would be there too had the
        // edge ever begun T.
        let started = |id: &str| {
            events(&core, "activation_started")
                .iter()
                .any(|e| e["target_object"] == id)
        };
        if !wait_until(T, || started(&t2_id)).await {
            v.0.push(phase("supersede: T2's activation never started"));
        } else if started(&t_id) {
            v.0.push(phase("supersede: the edge began T all the same"));
        } else {
            cov.superseded += 1;
        }
        out
    } else {
        offer_until_live(&core, &r, &mut recv, new_cfg, headroom, &mut refused, |p| {
            cov.intermediate += 1;
            cov.layered += usize::from(p.layered > 0);
            xs.push(p.executed.clone());
            seen.push(p);
        })
        .await
    };
    let forward = phase(&format!("forward{to}"));
    // The attempt's record as its swap saw it.
    let x = fwd
        .as_ref()
        .map_or_else(|| r.edge.bundles.executed(), |p| p.executed.clone());
    xs.extend(fwd.as_ref().map(|p| p.executed.clone()));
    records(&forward, &xs.iter().collect::<Vec<_>>(), v);
    let held = held_queries(&x, &old, &new, &new_parts, &queries, cov);
    for p in &seen {
        cov.note(p, &held, served_transitional(p, &at_old, &held), &revisions);
        v.intermediate(&forward, &queries, &revisions, &p.seen, &upstream, &held.all);
    }
    // The way back starts from the state the target went live in: its publications are compared
    // with that one's allow lists, not O's. Against O's, a list the way back shrinks would count
    // as transitional and one it grows wouldn't.
    let at_target = match fwd {
        Some(p) => {
            v.complete(&forward, &queries, &ref_new, &p.seen);
            p
        }
        None => {
            // The edge can still be on its way there: a way back from that shows nothing.
            v.0.push(format!("{forward}: the target never went live"));
            r.shutdown().await;
            return false;
        }
    };

    let back_revisions: [&[Seen]; 2] = [&ref_new, &ref_old];
    let mut seen: Vec<objects::ObjectPublication> = Vec::new();
    let mut xs = Vec::new();
    let back = offer_until_live(&core, &r, &mut recv, back_cfg, headroom, &mut refused, |p| {
        cov.intermediate += 1;
        cov.layered += usize::from(p.layered > 0);
        xs.push(p.executed.clone());
        seen.push(p);
    })
    .await;
    cov.refused += refused;
    let back_phase = phase(&format!("back{from}"));
    let x = back
        .as_ref()
        .map_or_else(|| r.edge.bundles.executed(), |p| p.executed.clone());
    xs.extend(back.as_ref().map(|p| p.executed.clone()));
    records(&back_phase, &xs.iter().collect::<Vec<_>>(), v);
    let held = held_queries(&x, &new, &old, &target_parts(&old_heads), &queries, cov);
    for p in &seen {
        cov.note(
            p,
            &held,
            served_transitional(p, &at_target, &held),
            &back_revisions,
        );
        v.intermediate(
            &back_phase,
            &queries,
            &back_revisions,
            &p.seen,
            &upstream,
            &held.all,
        );
    }
    let ended = back.is_some();
    match back {
        Some(p) => v.complete(&back_phase, &queries, &ref_old, &p.seen),
        None => v.0.push(format!("{back_phase}: O never went live again")),
    }
    r.shutdown().await;
    ended
}

// ---------------------------------------------------------------------------------------------
// Executed plan (#153 §3.5, step 6): live activation executes exactly the steps its preflight
// approved. The edge records the object plan's batches as their steps' names (each bundle step
// with its part, a head step with the layer it attaches), and each publication it made the same
// way (`BundleManager::executed`). A departure (a re-plan after a held reader, a layer whose file
// core no longer has) must be recorded with why, never silent.

/// What one attempt approved and ran.
type Executed = picket_edge::bundles::executed::Executed;

/// A config from the bundle heads: (bundle, head id).
type PlanConfig<'a> = dyn Fn(&FakeUpstream, &[(&str, String)]) -> Value + 'a;

/// The attempt ran exactly what its preflight approved, with nothing to explain.
fn assert_ran_as_approved(x: &Executed, scenario: &str) {
    assert!(!x.approved.is_empty(), "{scenario}: an object plan ran: {x:#?}");
    assert_eq!(
        x.ran, x.approved,
        "{scenario}: ran what the preflight approved: {x:#?}"
    );
    assert!(x.divergences.is_empty(), "{scenario}: nothing to explain: {x:#?}");
}

/// The attempt ran what it planned, each departure from what the preflight approved recorded
/// with why; `want`: a recorded departure starting so.
fn assert_ran_as_replanned(x: &Executed, scenario: &str, want: &str) {
    assert!(!x.approved.is_empty(), "{scenario}: an object plan ran: {x:#?}");
    assert_eq!(x.ran, x.planned, "{scenario}: ran what it planned: {x:#?}");
    assert!(
        x.divergences.iter().any(|d| d.starts_with(want)),
        "{scenario}: the departure is recorded ({want}): {x:#?}"
    );
    assert!(
        x.divergences.iter().all(|d| !d.starts_with("unexplained")),
        "{scenario}: every departure says why: {x:#?}"
    );
}

/// One edge running O, the config built by `cfg` from the bundle heads, and the core serving
/// both revisions' heads.
struct PlanCase {
    up: FakeUpstream,
    core: MockCore,
    r: Running,
    _d: Dirs,
}

impl PlanCase {
    /// Starts an edge running `o` (bundle id → its built bundle) under `cfg`, its batches as
    /// planned unless `tweak` sets `step_by_step` (every step its own batch and never everything
    /// at once, the tuning the tests of single steps run with).
    async fn start(
        o: &[(&str, &picket_bundle::compile::BuiltBundle)],
        cfg: &PlanConfig<'_>,
        tweak: impl FnOnce(&mut Tuning),
    ) -> Self {
        let up = FakeUpstream::plain(ok_upstream()).await;
        let core = MockCore::start().await;
        let d = dirs();
        write_edge_json(&d.config, Some(&core), json!({}));
        let ids: Vec<(&str, String)> = o
            .iter()
            .map(|(b, x)| (*b, publish(&core, &x.head, &x.blobs)))
            .collect();
        let c = core.set_config(&cfg(&up, &ids));
        let mut t = tuning(&d, true);
        t.bundles.step_by_step = false;
        tweak(&mut t);
        let r = start(&d, t).await;
        wait_live(&r, &c).await;
        for (b, id) in &ids {
            wait_head(&r, b, id).await;
        }
        PlanCase { up, core, r, _d: d }
    }

    /// Activates `t` under `cfg` and returns the attempt's record once it is live.
    async fn activate(
        &self,
        t: &[(&str, &picket_bundle::compile::BuiltBundle)],
        cfg: &PlanConfig<'_>,
    ) -> Executed {
        let ids: Vec<(&str, String)> = t
            .iter()
            .map(|(b, x)| (*b, publish(&self.core, &x.head, &x.blobs)))
            .collect();
        let c = self.core.set_config(&cfg(&self.up, &ids));
        self.core.changed(&c);
        wait_live(&self.r, &c).await;
        for (b, id) in &ids {
            wait_head(&self.r, b, id).await;
        }
        let x = self.r.edge.bundles.executed();
        assert_eq!(x.object, c, "the record is the live object's: {x:#?}");
        x
    }
}

/// The bundles each publication serves, with its object and the publications the attempt's
/// record holds then.
#[derive(Debug, Default)]
struct LiveBundles(std::sync::Mutex<Vec<Served>>);

/// A publication's object, its bundles, and the publications its attempt's record holds then.
type Served = (Option<String>, Vec<String>, usize);

impl picket_edge::bundles::PublicationObserver for LiveBundles {
    fn published(&self, edge: &picket_edge::edge::Edge, state: &picket_edge::edge::ActiveState) {
        let mut keys: Vec<String> = state.bundles.bundles.keys().map(|k| k.to_string()).collect();
        keys.sort();
        let ran = edge.bundles.executed().ran.len();
        self.0.lock().unwrap().push((state.object_id.clone(), keys, ran));
    }
}

/// The publication that makes the target live serves its bundles alone: one the running config
/// names and the target doesn't leaves with the config swap. (It left in a publication of its
/// own after the swap, so a query in between found the target live with it still loaded, as
/// `a_replacement_that_fits_only_alone_waits_for_a_budget_that_fits_both` did under load.) And
/// the attempt's record holds that publication before it is made. (It was recorded after, so a
/// test that saw the target live could read a record without it, as
/// `a_detached_directory_held_past_its_deadline_is_waited_for_not_refused` did under load.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_config_swap_serves_the_targets_bundles_alone() {
    use picket_rules::matcher::BundlePurpose;
    let x = built("x", BundlePurpose::Block, &spread("x", 1, 100), 1_000);
    let y = built("y", BundlePurpose::Block, &spread("y", 2, 100), 1_000);
    let cfg = |up: &FakeUpstream, ids: &[(&str, String)]| plan_config(up, ids, &[], 256);
    let watch = Arc::new(LiveBundles::default());
    let observer = Arc::clone(&watch) as Arc<dyn picket_edge::bundles::PublicationObserver>;
    let case = PlanCase::start(&[("x", &x)], &cfg, move |t| t.bundles.observe = Some(observer)).await;
    let ex = case.activate(&[("y", &y)], &cfg).await;
    let seen = watch.0.lock().unwrap().clone();
    let live: Vec<(&Vec<String>, usize)> = seen
        .iter()
        .filter(|(o, _, _)| o.as_deref() == Some(ex.object.as_str()))
        .map(|(_, b, n)| (b, *n))
        .collect();
    assert!(!live.is_empty(), "{seen:?}");
    assert!(live.iter().all(|(b, _)| **b == ["y"]), "{seen:?}");
    assert_eq!(live[0].1, ex.ran.len(), "{seen:?} {ex:#?}");
    case.r.shutdown().await;
}

/// Every step its own batch ([`PlanCase::start`]).
fn step_by_step(t: &mut Tuning) {
    t.bundles.step_by_step = true;
}

/// A config reading each bundle of `ids` as a block bundle of the default profile, except those
/// `unread` names (no role: staged), within `budget_mib`.
fn plan_config(up: &FakeUpstream, ids: &[(&str, String)], unread: &[&str], budget_mib: u64) -> Value {
    let bundles: serde_json::Map<String, Value> = ids
        .iter()
        .map(|(b, id)| ((*b).to_owned(), Value::String(id.clone())))
        .collect();
    let mut c = config(up, Value::Object(bundles));
    let block: Vec<&str> = ids
        .iter()
        .map(|(b, _)| *b)
        .filter(|b| !unread.contains(b))
        .collect();
    c["profiles"]["default"]["block"] = json!(block);
    c["memory"] = json!({"bundle_budget_mib": budget_mib, "overlay_budget_mib": 64});
    c
}

/// Block rules with exceptions: `n` blocked names and an exception under each of the first
/// `exceptions`, as a bundle of `name` split into shards of `max_keys`. 4,000 names at 700 a shard
/// are always eight shards of about 500: at 1,000 the hash seed would decide which ones split, and two
/// versions could have different shards.
fn excepted(
    name: &str,
    seed: u64,
    n: usize,
    exceptions: usize,
    max_keys: u64,
) -> picket_bundle::compile::BuiltBundle {
    let mut lines = spread(name, seed, n);
    lines.push(format!("||{name}.demo^"));
    lines.extend((0..exceptions).map(|i| format!("@@||x{i}.{name}.demo^")));
    built(
        name,
        picket_rules::matcher::BundlePurpose::Block,
        &lines,
        max_keys,
    )
}

/// The fast path: a small change that fits at once is one batch publishing only the target
/// with the config, no layer or union; and with each step its own batch, a block bundle whose
/// heads share one `overrides.bin` swaps part by part without a layer (`FastPath`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_fast_path_executes_what_the_preflight_approved() {
    let cfg = |up: &FakeUpstream, ids: &[(&str, String)]| plan_config(up, ids, &[], 256);
    let o = excepted("b", 1, 4_000, 4, 700);
    let t = excepted("b", 2, 4_000, 4, 700);
    assert_eq!(o.head.overrides, t.head.overrides, "one overrides.bin");
    let case = PlanCase::start(&[("b", &o)], &cfg, |_| {}).await;
    let x = case.activate(&[("b", &t)], &cfg).await;
    assert_eq!(x.outcome, "at once", "{x:#?}");
    assert_eq!(x.approved.len(), 1, "one batch: {x:#?}");
    assert_ran_as_approved(&x, "at once");
    let counts = case.r.edge.bundles.counts();
    assert_eq!(counts.by_mode.get("one_batch"), Some(&2), "{counts:?}");
    assert_eq!(counts.by_mode.get("several"), None, "{counts:?}");
    assert_eq!(counts.by_mode.get("staged"), None, "{counts:?}");
    case.r.shutdown().await;

    let case = PlanCase::start(&[("b", &o)], &cfg, step_by_step).await;
    let x = case.activate(&[("b", &t)], &cfg).await;
    assert_eq!(x.modes.get("b").map(String::as_str), Some("FastPath"), "{x:#?}");
    assert!(x.approved.len() > 3, "a batch per step: {x:#?}");
    assert_ran_as_approved(&x, "fast path");
    let counts = case.r.edge.bundles.counts();
    assert_eq!(counts.by_mode.get("several"), Some(&2), "{counts:?}");
    assert_eq!(counts.by_mode.get("staged"), None, "{counts:?}");
    case.r.shutdown().await;
}

/// A layered head step: the exceptions change, so phase 1 attaches the layer the plan gave the
/// bundle, of both heads' files, in its own publication before any part swaps, and the head
/// step keeps it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_layered_head_step_executes_what_the_preflight_approved() {
    let cfg = |up: &FakeUpstream, ids: &[(&str, String)]| plan_config(up, ids, &[], 256);
    let o = excepted("b", 1, 4_000, 6, 700);
    let t = excepted("b", 2, 4_000, 3, 700);
    assert_ne!(o.head.overrides, t.head.overrides, "the exceptions change");
    let (seen, observer) = LayerSeen::observer("b");
    let case = PlanCase::start(&[("b", &o)], &cfg, |t| {
        step_by_step(t);
        t.bundles.observe = Some(observer);
    })
    .await;
    let o_id = picket_api::ids::short_id(&o.head_blob.id).to_owned();
    let x = case.activate(&[("b", &t)], &cfg).await;
    assert!(
        x.modes.get("b").is_some_and(|m| m.starts_with("Layer(Attach")),
        "{x:#?}"
    );
    assert_eq!(
        x.ran.first().map(Vec::as_slice),
        Some(["begin unions=b layers=b".to_owned()].as_slice()),
        "phase 1 attaches the layer, in a publication of its own: {x:#?}"
    );
    assert!(
        x.ran.iter().flatten().any(|s| s == "tier2 b head layer=kept"),
        "the head step keeps it: {x:#?}"
    );
    assert_ran_as_approved(&x, "layered head step");
    // Phase 1's publication: O's head under the layer of O's and T's files.
    let t_id = picket_api::ids::short_id(&t.head_blob.id).to_owned();
    let seen = seen.lock().unwrap().clone();
    assert_eq!(
        seen.iter().find(|(_, layer)| !layer.is_empty()),
        Some(&(o_id.clone(), vec![o_id, t_id])),
        "phase 1 attaches both files while O's head serves: {seen:#?}"
    );
    let counts = case.r.edge.bundles.counts();
    assert_eq!(counts.by_mode.get("several"), Some(&2), "{counts:?}");
    assert_eq!(counts.by_mode.get("staged"), None, "{counts:?}");
    case.r.shutdown().await;
}

/// A bundle's head and its layer's heads (short ids), publication by publication, each change
/// once.
type HeadsSeen = Arc<std::sync::Mutex<Vec<(String, Vec<String>)>>>;

/// What each publication of bundle `bundle` was ([`HeadsSeen`]).
#[derive(Debug)]
struct LayerSeen {
    bundle: String,
    seen: HeadsSeen,
}

impl LayerSeen {
    fn observer(bundle: &str) -> (HeadsSeen, Arc<dyn picket_edge::bundles::PublicationObserver>) {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let o = LayerSeen {
            bundle: bundle.to_owned(),
            seen: Arc::clone(&seen),
        };
        (seen, Arc::new(o))
    }
}

impl picket_edge::bundles::PublicationObserver for LayerSeen {
    fn published(&self, _: &picket_edge::edge::Edge, state: &picket_edge::edge::ActiveState) {
        let Some(b) = state.bundles.get(&self.bundle) else {
            return;
        };
        let short = |h: &str| picket_api::ids::short_id(h).to_owned();
        let now = (
            short(b.head()),
            b.layer().iter().map(|o| short(&o.head)).collect::<Vec<_>>(),
        );
        let mut g = self.seen.lock().unwrap();
        if g.last() != Some(&now) {
            g.push(now);
        }
    }
}

/// A staged bundle: no profile reads it, so it is built beside the version serving and
/// published with the config by the staged step; the block bundle beside it swaps part by part
/// before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_staged_bundle_executes_what_the_preflight_approved() {
    let cfg = |up: &FakeUpstream, ids: &[(&str, String)]| plan_config(up, ids, &["s"], 256);
    let (bo, bt) = (
        excepted("b", 1, 3_000, 4, 1_000),
        excepted("b", 2, 3_000, 4, 1_000),
    );
    let (so, st) = (
        excepted("s", 3, 3_000, 2, 1_000),
        excepted("s", 4, 3_000, 2, 1_000),
    );
    let case = PlanCase::start(&[("b", &bo), ("s", &so)], &cfg, step_by_step).await;
    let x = case.activate(&[("b", &bt), ("s", &st)], &cfg).await;
    assert!(
        x.modes.get("s").is_some_and(|m| m.starts_with("Staged")),
        "{x:#?}"
    );
    assert_eq!(
        x.ran.last().map(Vec::as_slice),
        Some(["staged s".to_owned()].as_slice()),
        "the staged step goes out last, with the config: {x:#?}"
    );
    assert_ran_as_approved(&x, "staged");
    let counts = case.r.edge.bundles.counts();
    assert_eq!(counts.by_mode.get("several"), Some(&1), "{counts:?}");
    assert_eq!(counts.by_mode.get("staged"), Some(&1), "{counts:?}");
    case.r.shutdown().await;
}

/// A degraded re-plan: the staged group doesn't fit beside the version serving, so the plan
/// splits it part by part (#153 §3.9) and the attempt runs that split, step by step. It sends one
/// `activation_unstaged` (`headroom`): the split bundle, its parts, why it staged (no profile
/// reads it), the staged step's peak and the headroom it had.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_degraded_split_executes_what_the_preflight_approved() {
    const MIB: u64 = 1 << 20;
    // Big enough that the budget's MiB matter: the staged group holds two versions at once.
    let (so, st) = headroom_pair();
    let roomy = |up: &FakeUpstream, ids: &[(&str, String)]| plan_config(up, ids, &["s"], 256);
    let case = PlanCase::start(&[("s", &so)], &roomy, |_| {}).await;
    let resident = case.r.edge.bundles.accounted(&case.r.edge).0 as u64;
    // Room for the target beside a part of the old, not for both whole.
    let budget_mib = (resident + resident / 2).div_ceil(MIB);
    let tight = move |up: &FakeUpstream, ids: &[(&str, String)]| plan_config(up, ids, &["s"], budget_mib);
    let x = case.activate(&[("s", &st)], &tight).await;
    assert!(x.outcome.starts_with("degraded"), "{budget_mib} MiB: {x:#?}");
    assert!(x.approved.len() >= 2, "split into batches of its parts: {x:#?}");
    assert_ran_as_approved(&x, "degraded split");
    let ev = events_soon(&case.core, "activation_unstaged").await;
    assert_eq!(ev.len(), 1, "once for the attempt: {ev:#?}");
    let e = &ev[0];
    assert_eq!(
        (e["reason"].as_str(), e["target"].as_str()),
        (Some("headroom"), Some(x.object.as_str())),
        "{e}"
    );
    assert_eq!(e["bundles"], json!(["s"]), "{e}");
    assert_eq!(e["taint"], json!({"s": ["no_role"]}), "{e}");
    let parts = e["parts"]["s"].as_array().map_or(0, Vec::len);
    let swapped = x
        .ran
        .iter()
        .flatten()
        .filter(|s| s.starts_with("tier2 s "))
        .count();
    assert!(
        parts > 0 && parts == swapped,
        "a part for each step it swaps: {e} {x:#?}"
    );
    let budget = budget_mib * MIB;
    let (peak, headroom) = (
        e["peak_bytes"].as_u64().unwrap(),
        e["headroom_bytes"].as_u64().unwrap(),
    );
    assert!(peak > budget && headroom < budget, "{e}");
    case.r.shutdown().await;
}

/// Each publication's object, the default profile's allow list as it served, what each query
/// got through the DNS pipeline, and the `versions` its records carry ([`Watch`]).
type Watched = Arc<std::sync::Mutex<Vec<Sight>>>;
type Sight = (
    Option<String>,
    Vec<String>,
    Vec<objects::Seen>,
    Option<Arc<picket_api::logs::Versions>>,
);

/// Runs its queries through the DNS pipeline at every publication, on the publisher's thread
/// while the activation holds its lock ([`objects::evaluate`]).
#[derive(Debug)]
struct Watch {
    queries: Vec<objects::ObjectQuery>,
    seen: Watched,
}

impl Watch {
    /// The observer asking each of `names` from a client of the default profile, and what it
    /// sees.
    fn observer(names: &[String]) -> (Watched, Arc<dyn picket_edge::bundles::PublicationObserver>) {
        let seen: Watched = Arc::default();
        let queries = names
            .iter()
            .map(|n| objects::ObjectQuery {
                client: "127.0.0.1".parse().unwrap(),
                name: n.clone(),
            })
            .collect();
        let o = Watch {
            queries,
            seen: Arc::clone(&seen),
        };
        (seen, Arc::new(o))
    }
}

impl picket_edge::bundles::PublicationObserver for Watch {
    fn published(&self, edge: &picket_edge::edge::Edge, state: &picket_edge::edge::ActiveState) {
        let Some(rt) = state.dns.as_ref() else {
            return;
        };
        let allow = rt
            .profiles
            .get("default")
            .map(|p| p.cfg.allow.clone())
            .unwrap_or_default();
        let seen = tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(objects::evaluate(edge, &self.queries))
        });
        self.seen
            .lock()
            .unwrap()
            .push((state.object_id.clone(), allow, seen, state.versions.clone()));
    }
}

/// A config whose default profile blocks with `s` and allows with `allow` (`x`, when it names
/// it, read only there), within `budget_mib`.
fn allow_list_config(up: &FakeUpstream, ids: &[(&str, String)], allow: &[&str], budget_mib: u64) -> Value {
    let mut c = plan_config(up, ids, &["x"], budget_mib);
    c["profiles"]["default"]["allow"] = json!(allow);
    c
}

/// The degraded transition's transitional runtime (#153 §3.9): the target adds allow bundle `x`
/// to the default profile's allow list and blocks `n.demo` in `s`, where O leaves it unblocked.
/// The profile's change stages `s`, which the budget splits part by part. From the step after
/// `x` loads until the swap the profile allows with O's list and T's, so `n.demo`, which both
/// revisions leave unblocked, is never blocked while `s`'s parts swap. The attempt runs as
/// approved. A failure after the transitional runtime went out reverts it with the rest
/// (`revert transitional`), the last publication serving O's allow list again; the retry then
/// completes T. Each attempt sends one `activation_unstaged` (`headroom`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_degraded_transition_allows_by_both_allow_lists_until_the_swap() {
    use picket_rules::matcher::BundlePurpose;
    const MIB: u64 = 1 << 20;
    let so = built("s", BundlePurpose::Block, &spread("s", 5, 200_000), 20_000);
    let mut lines = spread("s", 6, 200_000);
    lines.push("||n.demo^".into());
    let st = built("s", BundlePurpose::Block, &lines, 20_000);
    let xa = built("x", BundlePurpose::Allow, &["||n.demo^".to_owned()], 1_000);
    let names = vec!["n.demo".to_owned()];
    for fail in [false, true] {
        let way = if fail { "failing" } else { "forward" };
        let (seen, observer) = Watch::observer(&names);
        let roomy = |up: &FakeUpstream, ids: &[(&str, String)]| allow_list_config(up, ids, &[], 256);
        let case = PlanCase::start(&[("s", &so)], &roomy, |t| {
            step_by_step(t);
            t.bundles.observe = Some(observer);
            t.bundles.revert = true;
            t.convergence.retry_min = Duration::from_secs(2);
            t.convergence.retry_max = Duration::from_secs(2);
        })
        .await;
        let o_object = case.r.edge.active().object_id.clone();
        let resident = case.r.edge.bundles.accounted(&case.r.edge).0 as u64;
        // Room for the target beside a part of the old, not for both whole.
        let budget_mib = (resident + resident / 2).div_ceil(MIB);
        let tight =
            move |up: &FakeUpstream, ids: &[(&str, String)]| allow_list_config(up, ids, &["x"], budget_mib);
        seen.lock().unwrap().clear();
        let x = if fail {
            let last = st
                .head
                .shards
                .iter()
                .rev()
                .find(|s| so.head.shard(s.shard).is_none_or(|o| o.base != s.base))
                .expect("a hot shard T changes");
            let held = format!("blobs/{}", last.base);
            case.core.with(|c| c.unavailable.insert(held.clone()));
            let ids = vec![
                ("s", publish(&case.core, &st.head, &st.blobs)),
                ("x", publish(&case.core, &xa.head, &xa.blobs)),
            ];
            let c = case.core.set_config(&tight(&case.up, &ids));
            case.core.changed(&c);
            assert!(
                wait_until(T, || !events(&case.core, "activation_reverted").is_empty()).await,
                "the failed attempt reverts"
            );
            let reverted = case.r.edge.bundles.executed();
            let undone: Vec<&String> = reverted
                .ran
                .iter()
                .flatten()
                .filter(|s| s.starts_with("revert"))
                .collect();
            assert!(
                undone.iter().any(|s| *s == "revert transitional"),
                "the revert undoes the transitional runtime: {reverted:#?}"
            );
            let active = case.r.edge.active();
            let allow = &active.dns.as_ref().unwrap().profiles["default"].cfg.allow;
            assert!(allow.is_empty(), "O's allow list serves again: {allow:?}");
            assert!(active.bundles.get("x").is_none(), "x leaves with the revert");
            assert_eq!(active.object_id, o_object);
            drop(active);
            case.core.with(|c| c.unavailable.remove(&held));
            wait_live(&case.r, &c).await;
            case.r.edge.bundles.executed()
        } else {
            case.activate(&[("s", &st), ("x", &xa)], &tight).await
        };
        let seen = seen.lock().unwrap().clone();
        for (o, allow, s, v) in &seen {
            assert_ne!(
                s[0],
                objects::Seen::Blocked,
                "{way}: n.demo, unblocked by both revisions, blocked at {o:?} under {allow:?}"
            );
            // The records say which allow list served (#153 §6.8): the transitional runtime's
            // under O's object, the published config's otherwise.
            let transitional = *o == o_object && !allow.is_empty();
            let want: std::collections::BTreeMap<String, Vec<String>> = if transitional {
                [("default".to_owned(), allow.clone())].into()
            } else {
                Default::default()
            };
            assert_eq!(
                v.as_ref().map(|v| &v.transitional),
                Some(&want),
                "{way}: versions.transitional at {o:?} under {allow:?}"
            );
        }
        assert!(
            seen.iter()
                .any(|(o, allow, _, _)| *o == o_object && allow.as_slice() == ["x".to_owned()]),
            "{way}: the transitional runtime served before the swap: {seen:#?}"
        );
        let after = case.r.edge.active();
        assert!(
            after.versions.as_ref().unwrap().transitional.is_empty(),
            "{way}: the swap ends it"
        );
        drop(after);
        assert!(
            x.outcome.starts_with("degraded"),
            "{way}, {budget_mib} MiB: {x:#?}"
        );
        let ran: Vec<&String> = x.ran.iter().flatten().collect();
        let at = |p: &dyn Fn(&str) -> bool| ran.iter().position(|s| p(s));
        let transitional = at(&|s| s == "transitional").unwrap_or_else(|| panic!("{way}: {x:#?}"));
        assert!(
            at(&|s| s.starts_with("add x")).is_some_and(|i| i < transitional),
            "{way}: after the target's new bundle loads: {x:#?}"
        );
        assert!(
            at(&|s| s.starts_with("tier2 s")).is_some_and(|i| i > transitional),
            "{way}: before the split bundle's parts swap: {x:#?}"
        );
        assert_ran_as_approved(&x, way);
        let attempts = 1 + events(&case.core, "activation_reverted").len();
        // (The old version of `s` doesn't fit beside the new one either, which has its own event.)
        let headroom = || {
            let mut ev = events(&case.core, "activation_unstaged");
            ev.retain(|e| e["reason"] != "kept_headroom");
            ev
        };
        assert!(
            wait_until(T, || headroom().len() >= attempts).await,
            "{way}: {:#?}",
            headroom()
        );
        let ev = headroom();
        assert_eq!(ev.len(), attempts, "{way}: one per attempt: {ev:#?}");
        for e in &ev {
            assert_eq!(e["reason"], "headroom", "{way}: {e}");
            assert_eq!(e["bundles"], json!(["s"]), "{way}: {e}");
            assert_eq!(e["taint"], json!({"s": ["profile: default"]}), "{way}: {e}");
        }
        // `status` counts each attempt degraded, its `activation_unstaged`, and the taints: O's
        // first activation (every profile new) and the profile whose allow list changes.
        let counts = case.r.edge.bundles.counts();
        let n = u64::try_from(attempts).unwrap();
        assert_eq!(counts.by_mode.get("degraded"), Some(&n), "{way}: {counts:?}");
        assert_eq!(counts.unstaged.get("headroom"), Some(&n), "{way}: {counts:?}");
        assert!(
            counts.taints.get("global_field").is_some_and(|c| *c >= 1)
                && counts.taints.get("profile_field").is_some_and(|c| *c >= n),
            "{way}: {counts:?}"
        );
        case.r.shutdown().await;
    }
}

/// A config reading `s` with no role (staged, and big enough that a budget of `budget_mib`
/// splits the staged group) and `e` only in the scope of a lookup provider, which excludes it;
/// the provider ([`blocking_lookups`]) blocks every name it is asked.
fn excluding_split_config(up: &FakeUpstream, ids: &[(&str, String)], budget_mib: u64) -> Value {
    let mut c = plan_config(up, ids, &["s", "e"], budget_mib);
    c["profiles"]["default"]["lookup_providers"] = json!([{"provider": "vp", "timing": "before_answer"}]);
    c["profiles"]["default"]["before_answer_budget_ms"] = 500.into();
    c["lookup_providers"] = json!({"vp": {"module": "scripted", "config": {}, "cache_generation": "0123456789abcdef",
        "before_answer_timeout_ms": 500, "after_answer_timeout_ms": 2000, "fail_mode": "open",
        "scope": {"exclude_bundles": ["e"], "qtypes": ["A", "AAAA"]}}});
    // Every publication asks every name from one client.
    c["limits"] = json!({"client_qps": 1_000_000, "client_inflight": 10_000});
    c
}

/// A lookup module (`scripted`) blocking every name.
fn blocking_lookups() -> Arc<picket_lookup::Registry> {
    use picket_lookup::{Answer, Verdict};
    let module = picket_lookup::testkit::ScriptedModule::new("scripted", |_cfg, _name, _n| {
        Box::pin(async move {
            Ok(Answer {
                verdict: Verdict::Block {
                    score: None,
                    reason: "every name".into(),
                },
                detail: None,
            })
        })
    });
    let mut reg = picket_lookup::Registry::empty();
    reg.insert(module);
    Arc::new(reg)
}

/// Union mode for an exclude-role bundle (#153 §3.9): `e`, in no ladder and excluded by a lookup
/// provider's scope, stages, and a budget too small for the staged group splits it, in union
/// mode. Its names move to other keys (`a<i>.p<i>.demo` from its own key to its parent's), so a
/// name both revisions exclude can be in neither part while the parts swap; the exclusion also
/// consults the version it ran before, so none of them is ever looked up (the provider would
/// block it). A name `e` never holds is looked up throughout. The attempt runs as approved.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_excluded_bundle_split_by_a_degraded_transition_keeps_its_names_excluded() {
    use picket_rules::matcher::BundlePurpose;
    const MIB: u64 = 1 << 20;
    const PAIRS: usize = 40;
    let so = built("s", BundlePurpose::Block, &spread("s", 5, 200_000), 20_000);
    let st = built("s", BundlePurpose::Block, &spread("s", 6, 200_000), 20_000);
    // T as deltas over O, its shard map O's: each changed shard is a step of its own.
    let eo: Vec<String> = (0..PAIRS).map(|i| format!("||a{i}.p{i}.demo^")).collect();
    let et: Vec<String> = (0..PAIRS).map(|i| format!("||p{i}.demo^")).collect();
    let eo = build_sharded("e", &str_refs(&eo), None, 4);
    let (et_head, et_blobs, _, _) = incremental(
        &eo.head,
        &eo.blobs,
        &eo.hot_keys,
        &eo.cold_keys,
        &str_refs(&et),
        None,
        1,
    );
    let mut names: Vec<String> = (0..PAIRS).map(|i| format!("a{i}.p{i}.demo")).collect();
    names.push("other.demo".into());
    let (seen, observer) = Watch::observer(&names);
    let roomy = |up: &FakeUpstream, ids: &[(&str, String)]| excluding_split_config(up, ids, 256);
    let case = PlanCase::start(&[("s", &so), ("e", &eo)], &roomy, |t| {
        step_by_step(t);
        t.lookup_registry = Some(blocking_lookups());
        t.bundles.observe = Some(observer);
    })
    .await;
    let resident = case.r.edge.bundles.accounted(&case.r.edge).0 as u64;
    let budget_mib = (resident + resident / 2).div_ceil(MIB);
    let tight = move |up: &FakeUpstream, ids: &[(&str, String)]| excluding_split_config(up, ids, budget_mib);
    let e_o = case.r.edge.active().bundles.get("e").unwrap().versions();
    seen.lock().unwrap().clear();
    let ids = vec![
        ("s", publish(&case.core, &st.head, &st.blobs)),
        ("e", publish(&case.core, &et_head, &et_blobs)),
    ];
    let c = case.core.set_config(&tight(&case.up, &ids));
    case.core.changed(&c);
    wait_live(&case.r, &c).await;
    for (b, id) in &ids {
        wait_head(&case.r, b, id).await;
    }
    let x = case.r.edge.bundles.executed();
    assert!(x.outcome.starts_with("degraded"), "{budget_mib} MiB: {x:#?}");
    assert_eq!(x.modes.get("e").map(String::as_str), Some("Union"), "{x:#?}");
    assert!(
        x.ran
            .iter()
            .flatten()
            .filter(|s| s.starts_with("tier2 e"))
            .count()
            > 1,
        "e swaps part by part: {x:#?}"
    );
    assert_ran_as_approved(&x, "excluded, split");
    let seen = seen.lock().unwrap().clone();
    assert!(seen.len() > 3, "{seen:#?}");
    // While `e` swaps in union mode its records name the retained version (#153 §6.8), O's.
    let retained = |v: &picket_api::logs::Versions| match v.bundles.get("e") {
        Some(BundleVersion::Parts(p)) => p.previous.as_deref().cloned(),
        _ => None,
    };
    assert!(
        seen.iter()
            .filter_map(|(.., v)| v.as_deref().and_then(retained))
            .any(|p| p == e_o),
        "e's retained version, O's {e_o:?}, is in the records' versions: {seen:#?}"
    );
    for (.., v) in &seen {
        let v = v.as_deref().unwrap();
        assert!(
            retained(v).is_none_or(|p| p == e_o),
            "only O's version is retained: {v:#?}"
        );
    }
    let after = case.r.edge.active();
    assert_eq!(
        retained(after.versions.as_deref().unwrap()),
        None,
        "the config swap drops the retained version"
    );
    drop(after);
    for (o, _, s, _) in &seen {
        let (control, excluded) = s.split_last().unwrap();
        assert_eq!(
            *control,
            objects::Seen::Blocked,
            "a name e never holds is looked up at {o:?}"
        );
        let left: Vec<&String> = excluded
            .iter()
            .zip(&names)
            .filter(|(s, _)| **s == objects::Seen::Blocked)
            .map(|(_, n)| n)
            .collect();
        assert!(
            left.is_empty(),
            "names both revisions exclude were looked up at {o:?}: {left:?}"
        );
    }
    case.r.shutdown().await;
}

/// A batch that waits on `wait_freed`: a reader holds the version serving past the deadline,
/// so the rest is planned again with what it holds, and the record says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_batch_held_past_wait_freed_records_its_replan() {
    let cfg = |up: &FakeUpstream, ids: &[(&str, String)]| plan_config(up, ids, &[], 256);
    let o = excepted("b", 1, 4_000, 4, 700);
    let t = excepted("b", 2, 4_000, 4, 700);
    let case = PlanCase::start(&[("b", &o)], &cfg, |t| {
        t.bundles.step_by_step = true;
        t.bundles.wait_freed = Duration::from_millis(300);
    })
    .await;
    // A query in flight holds the state it loaded, every part O's version shares with it.
    let reader = case.r.edge.active();
    let x = case.activate(&[("b", &t)], &cfg).await;
    drop(reader);
    assert_ran_as_replanned(&x, "held reader", "re-planned after batch");
    case.r.shutdown().await;
}

/// At each publication where allow bundle `w` is in union mode and its version serving no
/// longer allows `n.demo`, what `explain` decides for `n.demo`.
#[derive(Default)]
struct ExplainUnion {
    edge: std::sync::OnceLock<Arc<picket_edge::edge::Edge>>,
    decisions: std::sync::Mutex<Vec<Value>>,
}

impl std::fmt::Debug for ExplainUnion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExplainUnion")
            .field("decisions", &self.decisions)
            .finish_non_exhaustive()
    }
}

impl picket_edge::bundles::PublicationObserver for ExplainUnion {
    fn published(&self, _: &picket_edge::edge::Edge, state: &picket_edge::edge::ActiveState) {
        let Some(edge) = self.edge.get() else { return };
        let Some(w) = state.bundles.bundles.get("w") else {
            return;
        };
        let q = picket_rules::QueryCtx {
            qtype: 1,
            client_ip: None,
            client_names: &[],
            client_tags: &[],
        };
        let allows = |b: &picket_bundle::matcher::Bundle| {
            b.lookup_labels(&[b"n".as_slice(), b"demo".as_slice()], &q)
                .outcome
                == picket_rules::matcher::Outcome::Allow
        };
        if w.previous().is_none() || allows(w) {
            return;
        }
        let edge = Arc::clone(edge);
        let v = tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(picket_edge::dns::explain::explain(
                edge,
                json!({"name": "n.demo"}),
            ))
        });
        self.decisions
            .lock()
            .unwrap()
            .push(v.map_or_else(|e| json!(format!("{e:?}")), |v| v["decision"].clone()));
    }
}

/// `explain` asks a union's retained version, as the pipeline does (#153 §3.5, #261 item 15):
/// allow bundle `w` drops `n.demo`, which block bundle `b` blocks. While `w`'s parts swap in
/// union mode, the version it ran before still allows `n.demo`: at every publication where the
/// version serving no longer does, `explain` says `allow`. (It said `block`.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn explain_asks_a_unions_retained_version() {
    use picket_rules::matcher::BundlePurpose;
    let cfg = |up: &FakeUpstream, ids: &[(&str, String)]| {
        let mut c = plan_config(up, ids, &["w"], 256);
        c["profiles"]["default"]["allow"] = json!(["w"]);
        c
    };
    let b = built("b", BundlePurpose::Block, &["||n.demo^".to_owned()], 1_000);
    let mut lines = spread("w", 1, 4_000);
    lines.push("||n.demo^".into());
    let wo = built("w", BundlePurpose::Allow, &lines, 700);
    let wt = built("w", BundlePurpose::Allow, &spread("w", 2, 4_000), 700);
    let watch = Arc::new(ExplainUnion::default());
    let observer = Arc::clone(&watch) as Arc<dyn picket_edge::bundles::PublicationObserver>;
    let case = PlanCase::start(&[("b", &b), ("w", &wo)], &cfg, move |t| {
        step_by_step(t);
        t.bundles.observe = Some(observer);
    })
    .await;
    assert!(watch.edge.set(Arc::clone(&case.r.edge)).is_ok());
    let x = case.activate(&[("b", &b), ("w", &wt)], &cfg).await;
    assert_eq!(x.modes.get("w").map(String::as_str), Some("Union"), "{x:#?}");
    let seen = watch.decisions.lock().unwrap().clone();
    assert!(
        !seen.is_empty(),
        "w swapped n.demo's part before the swap: {x:#?}"
    );
    assert!(seen.iter().all(|d| d == "allow"), "{seen:?}");
    case.r.shutdown().await;
}

/// A failure before planning emits one `activation_failed` (#262): T's head is gone from core
/// (404), so the preflight fails before its attempt begins; the activator's event names the
/// bundle and head, and convergence emits none of its own. (It emitted a second, the config's.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failure_before_planning_emits_one_activation_failed() {
    let cfg = |up: &FakeUpstream, ids: &[(&str, String)]| plan_config(up, ids, &[], 256);
    let o = excepted("b", 1, 4_000, 4, 700);
    let t = excepted("b", 2, 4_000, 4, 700);
    // One attempt in the test's time: the retry is due in a minute.
    let case = PlanCase::start(&[("b", &o)], &cfg, |t| {
        t.convergence.retry_min = Duration::from_secs(60);
        t.convergence.retry_max = Duration::from_secs(60);
    })
    .await;
    let t_id = publish(&case.core, &t.head, &t.blobs);
    case.core
        .with(|st| st.objects.remove(&format!("bundles/b/heads/{t_id}.json")));
    let c = case.core.set_config(&cfg(&case.up, &[("b", t_id.clone())]));
    case.core.changed(&c);
    let edge = Arc::clone(&case.r.edge);
    // The status takes the failure after convergence emitted any event of its own.
    assert!(
        wait_until(T, || picket_edge::report::have(&edge)
            .activation
            .is_some_and(|a| a.state == ActivationState::Retrying))
        .await,
        "T failed: {:?}",
        picket_edge::report::have(&edge).activation
    );
    let short_t = picket_api::ids::short_id(&t_id).to_owned();
    let named = || {
        events(&case.core, "activation_failed")
            .iter()
            .any(|e| e["bundle"] == "b" && e["head"] == short_t.as_str())
    };
    assert!(
        wait_until(T, named).await,
        "{:#?}",
        events(&case.core, "activation_failed")
    );
    // Anything else the edge emits after it is shipped by now: one more event, its own.
    case.r.edge.logs.event(
        "test_marker",
        serde_json::Map::from_iter([("n".to_owned(), json!(1))]),
    );
    assert!(wait_until(T, || !events(&case.core, "test_marker").is_empty()).await);
    let failed = events(&case.core, "activation_failed");
    assert_eq!(failed.len(), 1, "one, the bundle's: {failed:#?}");
    case.r.shutdown().await;
}

/// Phase 3 writes `complete` from the heads its plan read (#261 item 10): with a head cache that
/// holds one head at most, both bundles' heads are still written complete, each with its partless
/// `activated`. (Phase 3 read the cache, and skipped a head no longer in it.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn phase_3_completes_a_head_the_cache_dropped_meanwhile() {
    let cfg = |up: &FakeUpstream, ids: &[(&str, String)]| plan_config(up, ids, &[], 256);
    let heads = |rev| {
        (
            excepted("a", rev, 4_000, 4, 700),
            excepted("b", rev, 4_000, 4, 700),
        )
    };
    let (ao, bo) = heads(1);
    let (at, bt) = heads(2);
    let case = PlanCase::start(&[("a", &ao), ("b", &bo)], &cfg, |t| {
        step_by_step(t);
        t.bundles.head_cache_bytes = 1;
    })
    .await;
    case.activate(&[("a", &at), ("b", &bt)], &cfg).await;
    for (b, t) in [("a", &at), ("b", &bt)] {
        let head = || case.r.edge.bundles.record().heads[b].clone();
        assert!(
            wait_until(T, || head().active == t.head_blob.id && head().complete).await,
            "{b}: {:?}",
            head()
        );
        let short_t = picket_api::ids::short_id(&t.head_blob.id);
        let partless = || {
            events(&case.core, "activated")
                .iter()
                .any(|e| e["bundle"] == b && e["head"] == short_t && e.get("part").is_none())
        };
        assert!(
            wait_until(T, partless).await,
            "{b}: the partless activated: {:#?}",
            events(&case.core, "activated")
        );
    }
    case.r.shutdown().await;
}

/// Phase 3 records, completes and reports before it frees (#153 §3.7): a query holding the
/// version the config swap replaces, past `wait_freed`, holds back neither `complete` nor
/// `activation_completed`; the version is freed once the query ends. (Phase 3 waited for it
/// first, up to `wait_freed`.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn phase_3_completes_before_it_frees_what_the_swap_replaced() {
    let cfg = |up: &FakeUpstream, ids: &[(&str, String)]| plan_config(up, ids, &[], 256);
    let o = excepted("b", 1, 4_000, 4, 700);
    let t = excepted("b", 2, 4_000, 4, 700);
    let case = PlanCase::start(&[("b", &o)], &cfg, |t| {
        t.bundles.wait_freed = Duration::from_secs(600);
    })
    .await;
    // A query in flight holds the version serving.
    let reader = case.r.edge.active().bundles.get("b").cloned();
    let weak = reader.as_ref().map(Arc::downgrade);
    let t_id = publish(&case.core, &t.head, &t.blobs);
    let c = case.core.set_config(&cfg(&case.up, &[("b", t_id.clone())]));
    case.core.changed(&c);
    let completed = || {
        events(&case.core, "activation_completed")
            .iter()
            .any(|e| e["target_object"] == c.as_str())
    };
    assert!(
        wait_until(T, completed).await,
        "completed with the swap: {:#?}",
        case.r.edge.bundles.executed()
    );
    let rec = case.r.edge.bundles.record();
    assert_eq!(
        (rec.heads["b"].active.as_str(), rec.heads["b"].complete),
        (t_id.as_str(), true),
        "{:?}",
        rec.heads["b"]
    );
    assert!(
        weak.as_ref().is_some_and(|w| w.strong_count() > 0),
        "the replaced version is still held"
    );
    drop(reader);
    assert!(
        wait_until(T, || weak.as_ref().is_some_and(|w| w.strong_count() == 0)).await,
        "freed once the query ends"
    );
    case.r.shutdown().await;
}

/// A batch of several steps short at a step's allowance (#153 §3.7): every bundle step after the
/// first of its batch is short beside the earlier ones (`short_beside`). Each such batch
/// publishes the steps before the short one, and the rest of it runs as single steps, recorded;
/// every approved step runs once, in order, and the attempt reaches T. (The short step failed
/// the attempt, every retry alike.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_batch_short_at_a_steps_allowance_runs_the_rest_as_single_steps() {
    let (so, st) = headroom_pair();
    let ao = excepted("a", 1, 4_000, 4, 700);
    let at = excepted("a", 2, 4_000, 4, 700);
    let roomy = |up: &FakeUpstream, ids: &[(&str, String)]| plan_config(up, ids, &[], 256);
    let case = PlanCase::start(&[("a", &ao), ("s", &so)], &roomy, |t| {
        t.bundles.short_beside = true;
        t.convergence.retry_min = Duration::from_millis(100);
        t.convergence.retry_max = Duration::from_millis(100);
    })
    .await;
    let resident = case.r.edge.bundles.accounted(&case.r.edge).0 as u64;
    let budget = resident.div_ceil(1 << 20) + 1;
    let tight = move |up: &FakeUpstream, ids: &[(&str, String)]| plan_config(up, ids, &[], budget);
    let x = case.activate(&[("a", &at), ("s", &st)], &tight).await;
    assert!(
        x.approved
            .iter()
            .any(|b| b.iter().filter(|s| s.starts_with("tier")).count() > 1),
        "a batch of several bundle steps: {x:#?}"
    );
    assert_ran_as_replanned(&x, "short beside", "re-planned batch");
    assert!(
        x.ran
            .iter()
            .all(|b| b.iter().filter(|s| s.starts_with("tier")).count() <= 1),
        "every bundle step after a batch's first ran alone: {x:#?}"
    );
    let steps = |b: &[Vec<String>]| -> Vec<String> { b.iter().flatten().cloned().collect() };
    assert_eq!(
        steps(&x.ran),
        steps(&x.approved),
        "each approved step ran once, in order: {x:#?}"
    );
    assert!(
        events(&case.core, "activation_failed").is_empty(),
        "no attempt failed: {:#?}",
        events(&case.core, "activation_failed")
    );
    case.r.shutdown().await;
}

/// A held reader with batches of several steps (the default): a query holding bundle `a`'s
/// version past `wait_freed` keeps the parts batch 1 replaced, so the rest is planned again from
/// the step after batch 1, from what is resident then. Every approved step runs once, in order,
/// and the attempt reaches T. (The re-plan took batch 1's last step index for a count of batches
/// done: it skipped steps, or ran batch 1 again.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_reader_replans_batches_of_several_steps_from_the_step_after() {
    let (so, st) = headroom_pair();
    let ao = excepted("a", 1, 4_000, 4, 700);
    let at = excepted("a", 2, 4_000, 4, 700);
    let roomy = |up: &FakeUpstream, ids: &[(&str, String)]| plan_config(up, ids, &[], 256);
    let case = PlanCase::start(&[("a", &ao), ("s", &so)], &roomy, |t| {
        t.bundles.wait_freed = Duration::from_millis(300);
    })
    .await;
    let resident = case.r.edge.bundles.accounted(&case.r.edge).0 as u64;
    let budget = resident.div_ceil(1 << 20) + 1;
    let tight = move |up: &FakeUpstream, ids: &[(&str, String)]| plan_config(up, ids, &[], budget);
    // A query in flight holds `a`'s version serving, every part of it.
    let reader = case.r.edge.active().bundles.get("a").cloned();
    let x = case.activate(&[("a", &at), ("s", &st)], &tight).await;
    drop(reader);
    assert!(
        x.approved.len() > 2 && x.approved[0].len() > 1,
        "batches of several steps: {x:#?}"
    );
    assert!(
        x.approved[0].iter().any(|s| s.split(' ').nth(1) == Some("a")),
        "batch 1 replaces parts of a: {x:#?}"
    );
    assert_ran_as_replanned(&x, "held reader, several steps", "re-planned after batch 1");
    let steps = |b: &[Vec<String>]| -> Vec<String> { b.iter().flatten().cloned().collect() };
    assert_eq!(
        steps(&x.ran),
        steps(&x.approved),
        "each approved step ran once, in order: {x:#?}"
    );
    case.r.shutdown().await;
}

/// Each publication's activation state as `have` reports it then ([`picket_edge::report::have`]).
#[derive(Debug, Default)]
struct StateWatch(std::sync::Mutex<Vec<Option<ActivationState>>>);

impl picket_edge::bundles::PublicationObserver for StateWatch {
    fn published(&self, edge: &picket_edge::edge::Edge, _: &picket_edge::edge::ActiveState) {
        let state = picket_edge::report::have(edge).activation.map(|a| a.state);
        self.0.lock().unwrap().push(state);
    }
}

/// A revert: a hot shard of T core can't serve fails the attempt after its first batches went
/// out; the edge undoes them from its journal, the last first, its last publication O exactly
/// (`activation_reverted`), and the record shows the batches approved up to the failure, then
/// each of them undone in reverse order. Once core serves the file, the retry completes T.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_attempt_reverts_what_it_published() {
    let cfg = |up: &FakeUpstream, ids: &[(&str, String)]| plan_config(up, ids, &[], 256);
    let o = excepted("b", 1, 4_000, 6, 700);
    let t = excepted("b", 2, 4_000, 3, 700);
    let watch = Arc::new(StateWatch::default());
    let observer = Arc::clone(&watch);
    let case = PlanCase::start(&[("b", &o)], &cfg, move |t| {
        t.bundles.step_by_step = true;
        t.bundles.revert = true;
        t.convergence.retry_min = Duration::from_secs(2);
        t.convergence.retry_max = Duration::from_secs(2);
        t.bundles.observe = Some(observer);
    })
    .await;
    let before = case.r.edge.active().bundles.get("b").unwrap().versions();
    let last = t
        .head
        .shards
        .iter()
        .rev()
        .find(|s| o.head.shard(s.shard).is_none_or(|x| x.base != s.base))
        .expect("a hot shard T changes");
    let held = format!("blobs/{}", last.base);
    case.core.with(|st| st.unavailable.insert(held.clone()));
    let t_id = publish(&case.core, &t.head, &t.blobs);
    let c = case.core.set_config(&cfg(&case.up, &[("b", t_id.clone())]));
    case.core.changed(&c);
    assert!(
        wait_until(T, || !events(&case.core, "activation_reverted").is_empty()).await,
        "the failed attempt reverts"
    );
    let x = case.r.edge.bundles.executed();
    let b = case.r.edge.active().bundles.get("b").cloned().unwrap();
    assert_o_exactly(
        &b,
        &before,
        &o.head_blob.id,
        &t_id,
        &format!("the revert's last publication: {x:#?}"),
    );
    drop(b);
    let k = x
        .ran
        .iter()
        .take_while(|b| !b.iter().any(|s| s.starts_with("revert")))
        .count();
    assert!(k > 1, "batches went out before the failure: {x:#?}");
    assert_eq!(
        x.ran[..k],
        x.approved[..k],
        "the batches approved, up to the failure: {x:#?}"
    );
    assert_eq!(
        x.ran[0],
        ["begin unions=b layers=b"],
        "phase 1 attached the layer: {x:#?}"
    );
    // The journal undone: each publication of the attempt, the last first, the state before it
    // republished, phase 1's layer taken back last.
    let undone: Vec<Vec<String>> = x.ran[..k]
        .iter()
        .rev()
        .map(|b| b.iter().map(|s| format!("revert {s}")).collect())
        .collect();
    assert_eq!(
        x.ran[k..],
        undone[..],
        "then the revert's publications, the attempt's undone in reverse: {x:#?}"
    );
    assert_eq!(
        x.ran.last().map(Vec::as_slice),
        Some(["revert begin unions=b layers=b".to_owned()].as_slice()),
        "{x:#?}"
    );
    assert!(x.divergences.is_empty(), "{x:#?}");
    // `have` reports `reverting` while the edge goes back (#153 §3.7): at each of the revert's
    // publications, at none before them, and no more once it is back.
    let seen = watch.0.lock().unwrap().clone();
    let is_reverting = |s: &Option<ActivationState>| *s == Some(ActivationState::Reverting);
    let first = seen.iter().position(is_reverting).expect("reverting reported");
    let last = seen.iter().rposition(is_reverting).unwrap();
    assert!(
        seen[first..=last].iter().all(is_reverting) && last + 1 - first >= x.ran.len() - k,
        "each undo's publication reports reverting: {seen:?}, {x:#?}"
    );
    let now = picket_edge::report::have(&case.r.edge).activation.unwrap();
    assert_ne!(now.state, ActivationState::Reverting, "back at O: {now:?}");
    case.core.with(|st| st.unavailable.remove(&held));
    wait_live(&case.r, &c).await;
    wait_head(&case.r, "b", &t_id).await;
    // `status` counts it all since the edge started (#153 §7): O's attempt and T's, the revert
    // (none stopped), and O's and T's completed activations (T's counted as its activation ends,
    // just after the swap).
    let completions = || case.r.edge.bundles.counts().batches.values().sum::<u64>();
    assert!(
        wait_until(T, || completions() == 2).await,
        "{:?}",
        case.r.edge.bundles.counts()
    );
    let counts = case.r.edge.bundles.counts();
    assert!(counts.reverts.completed >= 1, "{counts:?}");
    assert_eq!(counts.reverts.failed, 0, "{counts:?}");
    assert!(counts.by_mode.values().sum::<u64>() >= 3, "{counts:?}");
    let status = picket_edge::commands::status(&case.r.edge);
    assert_eq!(
        status["activations"]["reverts"]["completed"],
        json!(counts.reverts.completed),
        "{status}"
    );
    case.r.shutdown().await;
}

/// `b` runs O exactly (#153 §3.7): O's versions and head, every part O's, no layer, no retained
/// version, and no record of T's head `t_id` (phase 1's attachment taken back with its layer).
fn assert_o_exactly(
    b: &picket_bundle::matcher::Bundle,
    o: &BundleVersion,
    o_id: &str,
    t_id: &str,
    what: &str,
) {
    assert_eq!(b.versions(), *o, "{what}: O's versions");
    assert_eq!(b.head(), o_id, "{what}: O's head");
    assert_eq!(
        b.part_heads(),
        vec![Arc::<str>::from(o_id)],
        "{what}: every part O's"
    );
    assert!(b.layer().is_empty(), "{what}: no layer");
    assert!(b.previous().is_none(), "{what}: no retained version");
    assert!(b.head_meta(o_id).is_some(), "{what}: O's record");
    assert!(b.head_meta(t_id).is_none(), "{what}: no record of T's head");
}

/// T of [`excepted`]'s `b` with three exceptions and a `$dnstype` rule, so its `rich.json`
/// differs from O's (its head step reads it) while it holds no answer.
fn excepted_with_rich() -> picket_bundle::compile::BuiltBundle {
    let mut lines = spread("b", 2, 4_000);
    lines.push("||b.demo^".into());
    lines.extend((0..3).map(|i| format!("@@||x{i}.b.demo^")));
    lines.push("||r.b.demo^$dnstype=AAAA".into());
    built("b", picket_rules::matcher::BundlePurpose::Block, &lines, 700)
}

/// Phase 1 attaching the layer (#153 §3.5) when it can't for now, and an attempt failing right
/// after it. T's `overrides.bin` unavailable for now (503) fails the attempt at phase 1 (the
/// bundle's `overrides`) with nothing published, so nothing to revert. Once core serves it,
/// phase 1 attaches the layer in a publication of its own and the head step fails on T's
/// `rich.json` (still unavailable): the revert takes phase 1's attachment back, alone, to O
/// exactly. Once core serves that too, the retry completes T, the config swap dropping the layer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failure_after_phase_1_takes_its_layer_back_to_o_exactly() {
    use picket_bundle::head::RICH;
    let cfg = |up: &FakeUpstream, ids: &[(&str, String)]| plan_config(up, ids, &[], 256);
    let o = excepted("b", 1, 4_000, 6, 700);
    let t = excepted_with_rich();
    assert_ne!(o.head.overrides, t.head.overrides, "the exceptions change");
    assert_ne!(
        o.head.segment(RICH),
        t.head.segment(RICH),
        "T reads another rich.json"
    );
    assert!(!t.head.has_answers, "a layer may attach");
    let case = PlanCase::start(&[("b", &o)], &cfg, |t| {
        t.bundles.step_by_step = true;
        t.bundles.revert = true;
        t.convergence.retry_min = Duration::from_secs(2);
        t.convergence.retry_max = Duration::from_secs(2);
    })
    .await;
    let before = case.r.edge.active().bundles.get("b").unwrap().versions();
    let o_id = o.head_blob.id.clone();
    let overrides = format!("blobs/{}", t.head.overrides.as_ref().unwrap().blob);
    let rich = format!("blobs/{}", t.head.segment(RICH).unwrap());
    case.core.with(|st| {
        st.unavailable.insert(overrides.clone());
        st.unavailable.insert(rich.clone());
    });
    let t_id = publish(&case.core, &t.head, &t.blobs);
    let t_short = picket_api::ids::short_id(&t_id).to_owned();
    let c = case.core.set_config(&cfg(&case.up, &[("b", t_id.clone())]));
    case.core.changed(&c);
    let failed_at = |part: &str| {
        events(&case.core, "activation_failed")
            .into_iter()
            .filter(|e| e["bundle"] == "b" && e["head"] == t_short.as_str() && e["part"] == part)
            .collect::<Vec<_>>()
    };
    assert!(
        wait_until(T, || !failed_at("overrides").is_empty()).await,
        "phase 1 fails while T's file is unavailable: {:#?}",
        events(&case.core, "activation_failed")
    );
    assert!(
        failed_at("overrides")[0]["reason"]
            .as_str()
            .is_some_and(|r| r.contains(&file_of(&overrides))),
        "{:#?}",
        failed_at("overrides")
    );
    let x = case.r.edge.bundles.executed();
    assert_eq!(
        x.approved.first().map(Vec::as_slice),
        Some(["begin unions=b layers=b".to_owned()].as_slice()),
        "{x:#?}"
    );
    assert!(x.ran.is_empty(), "phase 1 published nothing: {x:#?}");
    assert!(x.divergences.is_empty(), "{x:#?}");
    let b = case.r.edge.active().bundles.get("b").cloned().unwrap();
    assert_o_exactly(&b, &before, &o_id, &t_id, "phase 1 failed");
    drop(b);
    assert!(
        events(&case.core, "activation_reverted").is_empty(),
        "nothing to revert"
    );

    case.core.with(|st| st.unavailable.remove(&overrides));
    assert!(
        wait_until(T, || !events(&case.core, "activation_reverted").is_empty()).await,
        "the attempt failing after phase 1 reverts: {:#?}",
        events(&case.core, "activation_failed")
    );
    assert!(
        !failed_at("head").is_empty(),
        "the head step failed on T's rich.json: {:#?}",
        events(&case.core, "activation_failed")
    );
    let x = case.r.edge.bundles.executed();
    assert_eq!(
        x.ran,
        vec![
            vec!["begin unions=b layers=b".to_owned()],
            vec!["revert begin unions=b layers=b".to_owned()]
        ],
        "phase 1, then its undo: {x:#?}"
    );
    assert_eq!(x.ran[0], x.approved[0], "{x:#?}");
    assert!(x.divergences.is_empty(), "{x:#?}");
    let b = case.r.edge.active().bundles.get("b").cloned().unwrap();
    assert_o_exactly(&b, &before, &o_id, &t_id, "phase 1 taken back");
    drop(b);

    case.core.with(|st| st.unavailable.remove(&rich));
    wait_live(&case.r, &c).await;
    wait_head(&case.r, "b", &t_id).await;
    let x = case.r.edge.bundles.executed();
    assert_ran_as_approved(&x, "the retry");
    let b = case.r.edge.active().bundles.get("b").cloned().unwrap();
    assert!(b.layer().is_empty(), "the config swap drops the layer");
    assert!(
        b.head_meta(&o_id).is_none(),
        "no record of O's head once T runs whole"
    );
    drop(b);
    case.r.shutdown().await;
}

/// A layer file core no longer has (404, and never kept here): phase 1 leaves the bundle
/// unlayered and records why; the head step runs without the layer, records that too, and its
/// `activated` event says why (`no_layer`); T completes. Every departure from the approved plan
/// is explained.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_layer_file_core_no_longer_has_leaves_the_bundle_unlayered_and_says_why() {
    let cfg = |up: &FakeUpstream, ids: &[(&str, String)]| plan_config(up, ids, &[], 256);
    let o = excepted("b", 1, 4_000, 6, 700);
    let t = excepted("b", 2, 4_000, 3, 700);
    let case = PlanCase::start(&[("b", &o)], &cfg, step_by_step).await;
    let t_id = publish(&case.core, &t.head, &t.blobs);
    let lost = format!("blobs/{}", t.head.overrides.as_ref().unwrap().blob);
    case.core.with(|st| st.objects.remove(&lost));
    let c = case.core.set_config(&cfg(&case.up, &[("b", t_id.clone())]));
    case.core.changed(&c);
    wait_live(&case.r, &c).await;
    wait_head(&case.r, "b", &t_id).await;
    let x = case.r.edge.bundles.executed();
    assert_eq!(x.object, c, "the record is the live object's: {x:#?}");
    assert_eq!(x.planned, x.approved, "nothing re-planned: {x:#?}");
    assert_eq!(x.approved[0], ["begin unions=b layers=b"], "{x:#?}");
    assert_eq!(x.ran[0], ["begin unions=b"], "only the version kept: {x:#?}");
    assert_eq!(x.ran.len(), x.approved.len(), "{x:#?}");
    for (ran, approved) in x.ran[1..].iter().zip(&x.approved[1..]) {
        let unlayered: Vec<String> = approved
            .iter()
            .map(|s| match s.as_str() {
                "tier2 b head layer=kept" => "tier2 b head no layer".to_owned(),
                s => s.to_owned(),
            })
            .collect();
        assert_eq!(*ran, unlayered, "the approved steps, unlayered: {x:#?}");
    }
    let why = |start: &str| {
        x.divergences
            .iter()
            .any(|d| d.starts_with(start) && d.contains(&file_of(&lost)))
    };
    assert!(
        why("bundle b: phase 1 attached no layer: "),
        "phase 1 says why: {x:#?}"
    );
    assert!(
        why("bundle b head: ran without its layer: "),
        "the head step says why: {x:#?}"
    );
    assert_eq!(x.divergences.len(), 2, "nothing else departs: {x:#?}");
    let t_short = picket_api::ids::short_id(&t_id);
    assert!(
        wait_until(T, || {
            events(&case.core, "activated")
                .iter()
                .any(|e| e["bundle"] == "b" && e["part"] == "head" && e["head"] == t_short)
        })
        .await,
        "activated event for unlayered head: {:#?}",
        events(&case.core, "activated")
    );
    let head_event = events(&case.core, "activated")
        .into_iter()
        .find(|e| e["bundle"] == "b" && e["part"] == "head" && e["head"] == t_short);
    assert!(
        head_event
            .as_ref()
            .and_then(|e| e["no_layer"].as_str())
            .is_some_and(|w| w.contains(&file_of(&lost))),
        "{head_event:#?}"
    );
    case.r.shutdown().await;
}

/// Removes every file under `root` named one of `names`; returns how many.
fn remove_named(root: &std::path::Path, names: &[String]) -> usize {
    let mut n = 0;
    let Ok(rd) = std::fs::read_dir(root) else { return 0 };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            n += remove_named(&p, names);
        } else if p
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .is_some_and(|f| names.iter().any(|x| x == f))
            && std::fs::remove_file(&p).is_ok()
        {
            n += 1;
        }
    }
    n
}

/// A revert that can't run (#153 §3.7): the attempt fails at T's last hot shard, and O's files
/// for the shards it swapped are gone from the store and from core. The revert stays pending,
/// tried first by each retry; the third failure raises `recovery_unavailable` once, and from
/// then on T resumes from the leftover. Once core serves T's file, T completes. A resume isn't
/// degraded: no `activation_unstaged`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revert_that_cant_run_raises_recovery_unavailable_and_the_target_resumes() {
    unrecoverable_revert(Then::Resume).await;
}

/// A newer target from the leftover a revert that can't run left (#153 §3.7): as in
/// [`a_revert_that_cant_run_raises_recovery_unavailable_and_the_target_resumes`], but T's file
/// stays unavailable and core sends T2 after `recovery_unavailable`. Its attempt runs from the
/// leftover, so it is degraded (`after_degraded`) even though it fits: one
/// `activation_unstaged` naming T2 and the object whose revert left the state, and T2 completes.
/// Every publication from T2's offer on is held to O, T and T2 at once (#121).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newer_target_from_a_leftover_runs_degraded_and_says_so() {
    unrecoverable_revert(Then::Newer).await;
}

/// The leftover's head stays held while a newer target fails from it (#153 §3.7, "Store
/// retention"): as in [`a_newer_target_from_a_leftover_runs_degraded_and_says_so`], but one of
/// T2's files is unavailable at first. T2's attempt replaces T's head in the record while T's
/// parts serve, so T moves to `held`; T2 fails, its revert undoes its batches and stops at T's
/// again. Meanwhile the record keeps O as `previous` and T held (on disk too), and `have` lists
/// T2, O and T. Once core serves the file T2 completes, and the config swap clears `held`. Every
/// publication from T2's offer on, its revert's included, is held to O, T and T2 at once (#121).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_head_a_newer_target_replaced_under_a_leftover_is_held_until_the_swap() {
    unrecoverable_revert(Then::NewerFailing).await;
}

/// A newer target that doesn't fit from the leftover waits (#153 §3.7): as in
/// [`a_newer_target_from_a_leftover_runs_degraded_and_says_so`], but T2's budget is too small for
/// it. Its admission refuses it, and it is retried on the backoff all the same, each retry trying
/// the revert first: once core serves O's files the revert completes, and T2, refused from O, is
/// refused for good. (A refusal used to stop every retry, so the revert never ran again.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newer_target_that_doesnt_fit_from_a_leftover_waits_for_the_revert() {
    unrecoverable_revert(Then::NewerTooBig).await;
}

/// A newer target whose resolver loops back to the edge, from the leftover, waits for the revert:
/// as in [`a_newer_target_that_doesnt_fit_from_a_leftover_waits_for_the_revert`], but T2's
/// upstream is one of its own listeners. Each retry tries the revert first, so once core serves
/// O's files the revert completes, and T2 is refused for good.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newer_target_that_loops_from_a_leftover_waits_for_the_revert() {
    unrecoverable_revert(Then::NewerLooping).await;
}

/// While a new UniFi assignment can't be fetched, nothing is activated, but the revert is tried again all the same
/// (#2870): once core serves O's files, the edge is back at O with O's assignment.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revert_goes_on_while_a_new_assignment_cant_be_fetched() {
    unrecoverable_revert(Then::Unassigned).await;
}

/// What runs after the leftover in [`unrecoverable_revert`].
#[derive(Clone, Copy, PartialEq)]
enum Then {
    /// T resumes.
    Resume,
    /// T2 runs from the leftover.
    Newer,
    /// T2 runs from the leftover and fails at first.
    NewerFailing,
    /// T2 doesn't fit.
    NewerTooBig,
    /// T2's upstream is its own listener.
    NewerLooping,
    /// T comes with another UniFi assignment that can't be fetched.
    Unassigned,
}

/// T fails and its revert can't run ([`a_revert_that_cant_run_raises_recovery_unavailable_and_the_target_resumes`]);
/// then what `then` says.
async fn unrecoverable_revert(then: Then) {
    let cfg = |up: &FakeUpstream, ids: &[(&str, String)]| {
        let mut c = plan_config(up, ids, &[], 256);
        // Every publication asks every name from one client.
        c["limits"] = json!({"client_qps": 1_000_000, "client_inflight": 10_000});
        c
    };
    // One set of exceptions: were it to change, `b` would keep O's shards whole, and no undo needs a file.
    let o = excepted("b", 1, 4_000, 3, 700);
    let t = excepted("b", 2, 4_000, 3, 700);
    let (watch, observer) = LeftoverAnswers::observer();
    let case = PlanCase::start(&[("b", &o)], &cfg, |t| {
        t.bundles.step_by_step = true;
        t.bundles.observe = Some(observer);
        t.convergence.retry_min = Duration::from_millis(100);
        t.convergence.retry_max = Duration::from_millis(100);
    })
    .await;
    watch.complete("O", &case.r.edge, 3).await;
    let o_id = case.r.edge.bundles.record().heads["b"].active.clone();
    let t_plan = {
        let active_o = case.r.edge.active().bundles.get("b").unwrap().clone();
        picket_edge::bundles::plan::plan(
            &picket_edge::bundles::plan::Current {
                bundle: Some(&active_o),
                ..Default::default()
            },
            &t.head,
            &t.head_blob.id,
            false,
            0,
            u64::MAX,
        )
    };
    let t_hot: Vec<&picket_edge::bundles::plan::StepKind> = t_plan
        .steps
        .iter()
        .map(|s| &s.kind)
        .filter(|k| match k {
            picket_edge::bundles::plan::StepKind::Hot(n) => t
                .head
                .shard(*n)
                .is_some_and(|s| o.head.shard(*n).is_none_or(|x| x.base != s.base)),
            picket_edge::bundles::plan::StepKind::HotGroup { .. } => true,
            _ => false,
        })
        .collect();
    assert!(t_hot.len() > 1, "T swaps several hot shards: {t_hot:?}");
    let (&last_step, earlier_steps) = t_hot.split_last().unwrap();
    let last_shard = match last_step {
        picket_edge::bundles::plan::StepKind::Hot(n) => *n,
        picket_edge::bundles::plan::StepKind::HotGroup { add, .. } => add[0],
        _ => unreachable!(),
    };
    let held = format!("blobs/{}", t.head.shard(last_shard).unwrap().base);
    // O's files for the shards T actually replaces before failing on `held`: gone from the store,
    // and core can't serve them. Any O shard left unreplaced stays part of T's leftover.
    let mut replaced_o_shards: Vec<u32> = Vec::new();
    for step in earlier_steps {
        match step {
            picket_edge::bundles::plan::StepKind::Hot(n) => replaced_o_shards.push(*n),
            picket_edge::bundles::plan::StepKind::HotGroup { replaces, .. } => {
                replaced_o_shards.extend_from_slice(replaces);
            }
            _ => {}
        }
    }
    let o_files: Vec<String> = replaced_o_shards
        .iter()
        .filter_map(|&n| o.head.shard(n))
        .map(|s| {
            let m = picket_bundle::head::Manifest::from_bytes(&o.blobs[&s.base]).unwrap();
            m.files[picket_bundle::head::DOMAINS_NAMES].blake3.clone()
        })
        .collect();
    assert!(
        remove_named(&case._d.data, &o_files) > 0,
        "O's files were in the store"
    );
    case.core.with(|st| {
        st.unavailable.insert(held.clone());
        st.unavailable
            .extend(o_files.iter().map(|f| format!("blobs/{f}")));
    });
    let t_id = publish(&case.core, &t.head, &t.blobs);
    let c = case.core.set_config(&cfg(&case.up, &[("b", t_id.clone())]));
    case.core.changed(&c);
    assert!(
        wait_until(T, || !events(&case.core, "recovery_unavailable").is_empty()).await,
        "the third failed revert raises recovery_unavailable: {:#?}",
        events(&case.core, "activation_failed")
    );
    assert!(
        events(&case.core, "activation_reverted").is_empty(),
        "nothing went back"
    );
    // The revert that stopped is pending: `have` reports `reverting` since it began (#153 §3.7),
    // through the tries that run it again, until a later attempt completes from the leftover.
    let reverting = |edge: &picket_edge::edge::Edge| {
        picket_edge::report::have(edge)
            .activation
            .filter(|a| a.state == ActivationState::Reverting)
            .map(|a| a.since)
    };
    let since = reverting(&case.r.edge).expect("reverting while the revert is pending");
    let counts = case.r.edge.bundles.counts();
    assert!(counts.reverts.failed >= 3, "{counts:?}");
    assert_eq!(
        (counts.reverts.completed, counts.recovery_unavailable),
        (0, 1),
        "{counts:?}"
    );
    // Every publication from here on, T2's attempts over the leftover and their reverts to it
    // included, is held to O, T and T2 at once.
    let t2_from = watch.seen.lock().unwrap().len();
    if then == Then::Unassigned {
        let edge = Arc::clone(&case.r.edge);
        let assigned = |edge: &picket_edge::edge::Edge| edge.assignment.held().map(|h| h.lease.id.clone());
        let first = assigned(&edge);
        assert!(first.is_some());
        let mut c2 = cfg(&case.up, &[("b", t_id.clone())]);
        c2["limits"]["client_inflight"] = 9_999.into();
        c2["lan"] = json!({"profile": "default", "clients": {"127.0.0.77": {"profiles": ["default"]}}});
        let (id, _) = crate::support::lan_assignment(&mut c2.clone()).unwrap();
        let key = format!("assignments/{}/{id}.json", edge.identity.fp_path());
        case.core.with(|st| st.unavailable.insert(key));
        let c2 = case.core.set_config(&c2);
        case.core.changed(&c2);
        let unassigned = || {
            let failure = picket_edge::report::have(&edge)
                .activation
                .and_then(|a| a.failure);
            failure.is_some_and(|f| f.component == "assignment")
        };
        assert!(wait_until(T, unassigned).await);
        assert_eq!(reverting(&edge), Some(since), "still going back to O");
        case.core.with(|st| {
            for f in &o_files {
                st.unavailable.remove(&format!("blobs/{f}"));
            }
        });
        assert!(
            wait_until(T, || !events(&case.core, "activation_reverted").is_empty()).await,
            "a retry finishes the revert: {:#?}",
            edge.bundles.executed()
        );
        assert!(
            edge.active().bundles.get("b").is_some_and(|b| b.head() == o_id),
            "back at O"
        );
        assert!(wait_until(T, || reverting(&edge).is_none() && unassigned()).await);
        assert_eq!(assigned(&edge), first);
        case.r.shutdown().await;
        return;
    }
    if matches!(then, Then::NewerTooBig | Then::NewerLooping) {
        let t2 = excepted("b", 3, 4_000, 3, 700);
        let t2_id = publish(&case.core, &t2.head, &t2.blobs);
        let (c2, stage) = if then == Then::NewerTooBig {
            (plan_config(&case.up, &[("b", t2_id.clone())], &[], 0), "budget")
        } else {
            let mut c2 = cfg(&case.up, &[("b", t2_id.clone())]);
            c2["listeners"]
                .as_array_mut()
                .unwrap()
                .push(json!({"id": "own", "proto": "dns", "bind": "127.0.0.1:5399"}));
            c2["upstreams"]["self"] = json!({"protocol": "udp", "ip": "127.0.0.1", "port": 5399});
            (c2, "resolver loop")
        };
        let c2 = case.core.set_config(&c2);
        case.core.changed(&c2);
        let edge = Arc::clone(&case.r.edge);
        let refused = || {
            events(&case.core, "activation_failed")
                .iter()
                .filter(|e| e["stage"] == stage)
                .count()
        };
        assert!(
            wait_until(T, || refused() > 0).await,
            "T2 is refused: {:#?}",
            events(&case.core, "activation_failed")
        );
        // Retried: the activator runs again (each time trying the revert first).
        let tries = edge.bundles.counts().reverts.failed;
        assert!(
            wait_until(T, || edge.bundles.counts().reverts.failed > tries).await,
            "T2 is retried, the revert first: {:?}",
            edge.bundles.counts()
        );
        assert_eq!(reverting(&edge), Some(since), "still going back to O");
        case.core.with(|st| {
            for f in &o_files {
                st.unavailable.remove(&format!("blobs/{f}"));
            }
        });
        assert!(
            wait_until(T, || !events(&case.core, "activation_reverted").is_empty()).await,
            "a retry finishes the revert: {:#?}",
            edge.bundles.executed()
        );
        assert!(
            wait_until(T, || picket_edge::report::have(&edge)
                .activation
                .is_some_and(|a| a.state == ActivationState::Blocked))
            .await,
            "T2 refused from O: {:?}",
            picket_edge::report::have(&edge).activation
        );
        assert!(
            edge.active().bundles.get("b").is_some_and(|b| b.head() == o_id),
            "back at O"
        );
        case.r.shutdown().await;
        return;
    }
    if then == Then::NewerFailing {
        let t2 = excepted("b", 3, 4_000, 3, 700);
        let t2_last_shard = {
            let leftover_b = case.r.edge.active().bundles.get("b").unwrap().clone();
            let t2_plan = picket_edge::bundles::plan::plan(
                &picket_edge::bundles::plan::Current {
                    bundle: Some(&leftover_b),
                    ..Default::default()
                },
                &t2.head,
                &t2.head_blob.id,
                false,
                0,
                u64::MAX,
            );
            t2_plan
                .steps
                .iter()
                .rev()
                .find_map(|s| match &s.kind {
                    picket_edge::bundles::plan::StepKind::Hot(n)
                        if t2.head.shard(*n).is_some_and(|r| {
                            leftover_b
                                .hot_shards()
                                .iter()
                                .find(|h| h.number == *n)
                                .is_none_or(|h| h.base_id() != r.base)
                        }) =>
                    {
                        Some(*n)
                    }
                    picket_edge::bundles::plan::StepKind::HotGroup { add, .. } => add.first().copied(),
                    _ => None,
                })
                .unwrap()
        };
        let t2_held = format!("blobs/{}", t2.head.shard(t2_last_shard).unwrap().base);
        case.core.with(|st| st.unavailable.insert(t2_held.clone()));
        let t2_id = publish(&case.core, &t2.head, &t2.blobs);
        let c2 = case.core.set_config(&cfg(&case.up, &[("b", t2_id.clone())]));
        case.core.changed(&c2);
        let edge = Arc::clone(&case.r.edge);
        let t2_short = picket_api::ids::short_id(&t2_id).to_owned();
        assert!(
            wait_until(T, || events(&case.core, "activation_failed")
                .iter()
                .any(|e| e["head"] == t2_short.as_str()))
            .await,
            "T2 fails from the leftover: {:#?}",
            events(&case.core, "activation_failed")
        );
        // Its revert undid its batches and stopped at T's leftover again.
        assert!(
            wait_until(T, || edge
                .active()
                .bundles
                .get("b")
                .is_some_and(|b| b.head() == t_id))
            .await,
            "back at T's leftover"
        );
        assert_eq!(reverting(&edge), Some(since), "still going back to O");
        let rec = edge.bundles.record();
        let e = &rec.heads["b"];
        assert_eq!(
            (e.active.as_str(), e.previous.as_deref(), e.complete),
            (t2_id.as_str(), Some(o_id.as_str()), false),
            "{e:?}"
        );
        assert_eq!(
            e.held,
            std::slice::from_ref(&t_id),
            "T's parts served when T2 replaced it"
        );
        let have = picket_edge::report::have(&edge).bundles["b"].clone();
        assert_eq!(
            have,
            [t2_id.clone(), o_id.clone(), t_id.clone()],
            "active, previous, held"
        );
        let on_disk = case._d.data.join("bundles/active.json");
        assert!(
            wait_until(T, || std::fs::read(&on_disk).ok().is_some_and(|b| {
                picket_edge::bundles::record::Record::parse(&b).is_ok_and(|r| {
                    r.heads
                        .get("b")
                        .is_some_and(|h| h.held == std::slice::from_ref(&t_id))
                })
            }))
            .await,
            "held on disk"
        );
        case.core.with(|st| st.unavailable.remove(&t2_held));
        wait_live(&case.r, &c2).await;
        wait_head(&case.r, "b", &t2_id).await;
        let rec = edge.bundles.record();
        let e = &rec.heads["b"];
        assert!(e.held.is_empty(), "the config swap clears held: {e:?}");
        assert_eq!(e.previous.as_deref(), Some(o_id.as_str()), "{e:?}");
        assert_eq!(
            picket_edge::report::have(&edge).bundles["b"],
            [t2_id.clone(), o_id.clone()]
        );
    } else if then == Then::Newer {
        let t2 = excepted("b", 3, 4_000, 3, 700);
        let t2_id = publish(&case.core, &t2.head, &t2.blobs);
        let c2 = case.core.set_config(&cfg(&case.up, &[("b", t2_id.clone())]));
        case.core.changed(&c2);
        wait_live(&case.r, &c2).await;
        wait_head(&case.r, "b", &t2_id).await;
        let ev = events_soon(&case.core, "activation_unstaged").await;
        assert_eq!(ev.len(), 1, "once, for T2's attempt: {ev:#?}");
        assert_eq!(
            (
                ev[0]["reason"].as_str(),
                ev[0]["target"].as_str(),
                ev[0]["leftover_of"].as_str()
            ),
            (Some("after_degraded"), Some(c2.as_str()), Some(c.as_str())),
            "{ev:#?}"
        );
    } else {
        case.core.with(|st| st.unavailable.remove(&held));
        wait_live(&case.r, &c).await;
        wait_head(&case.r, "b", &t_id).await;
        assert!(
            events(&case.core, "activation_unstaged").is_empty(),
            "a resume isn't degraded: {:#?}",
            events(&case.core, "activation_unstaged")
        );
    }
    assert_eq!(
        events(&case.core, "recovery_unavailable").len(),
        1,
        "raised once for the leftover"
    );
    let edge = Arc::clone(&case.r.edge);
    assert!(
        wait_until(T, || picket_edge::report::have(&edge)
            .activation
            .is_some_and(|a| a.state == ActivationState::Applied))
        .await,
        "the completed attempt ends the leftover, and with it `reverting`: {:?}",
        picket_edge::report::have(&edge).activation
    );
    let counts = edge.bundles.counts();
    let after_degraded = counts.unstaged.get("after_degraded").copied().unwrap_or(0);
    match then {
        Then::Resume => assert!(counts.resumes >= 1, "T resumed: {counts:?}"),
        Then::Newer => assert_eq!(after_degraded, 1, "T2 from the leftover: {counts:?}"),
        // T2's attempt that failed, and each after it, the last completing.
        Then::NewerFailing => assert!(after_degraded >= 2, "T2 from the leftover: {counts:?}"),
        Then::NewerTooBig | Then::NewerLooping | Then::Unassigned => unreachable!(),
    }
    assert_eq!(counts.recovery_unavailable, 1, "{counts:?}");
    if then != Then::Resume {
        watch.complete("T2", &edge, 3).await;
        watch.held_to_o_t_t2(t2_from);
    }
    case.r.shutdown().await;
}

/// The answers [`unrecoverable_revert`] holds its publications to (#121): O, T and T2 allow `x0` to
/// `x2.b.demo`; all three block `b.demo` and `x3` to `x5` below it, and leave the `u` names
/// alone. One block bundle, no split, union or transitional allow list: every query is held.
#[derive(Debug)]
struct LeftoverAnswers {
    queries: Vec<objects::ObjectQuery>,
    seen: Watched,
}

impl LeftoverAnswers {
    fn observer() -> (Self, Arc<dyn picket_edge::bundles::PublicationObserver>) {
        let mut names: Vec<String> = (0..6).map(|i| format!("x{i}.b.demo")).collect();
        names.push("b.demo".to_owned());
        names.extend(spread("u", 7, 40).iter().map(|l| l[2..l.len() - 1].to_owned()));
        let (seen, observer) = Watch::observer(&names);
        let queries = names
            .into_iter()
            .map(|name| objects::ObjectQuery {
                client: "127.0.0.1".parse().unwrap(),
                name,
            })
            .collect();
        (LeftoverAnswers { queries, seen }, observer)
    }

    /// The answers of a revision with `exceptions` of the `x` names.
    fn reference(&self, exceptions: usize) -> Vec<objects::Seen> {
        let upstream = objects::Seen::Answer(vec!["93.184.216.34".parse().unwrap()]);
        self.queries
            .iter()
            .map(
                |q| match q.name.strip_prefix('x').and_then(|x| x.split_once('.')) {
                    Some((i, _)) if i.parse::<usize>().unwrap() < exceptions => upstream.clone(),
                    Some(_) => objects::Seen::Blocked,
                    None if q.name == "b.demo" => objects::Seen::Blocked,
                    None => upstream.clone(),
                },
            )
            .collect()
    }

    /// The edge, at a complete revision, serves its reference.
    async fn complete(&self, what: &str, edge: &picket_edge::edge::Edge, exceptions: usize) {
        let mut v = objects::Violations::default();
        let seen = objects::evaluate(edge, &self.queries).await;
        v.complete(what, &self.queries, &self.reference(exceptions), &seen);
        assert!(v.0.is_empty(), "{}", v.summary());
    }

    /// Each publication from the `from`th on is held to O, T and T2 (#153 §3.11), and at least
    /// one served shards of all three heads at once.
    fn held_to_o_t_t2(&self, from: usize) {
        // Shards of their own, the same answers.
        let (o, t, t2) = (self.reference(3), self.reference(3), self.reference(3));
        let revisions: [&[objects::Seen]; 3] = [&o, &t, &t2];
        let upstream = objects::Seen::Answer(vec!["93.184.216.34".parse().unwrap()]);
        let held = vec![true; self.queries.len()];
        let seen = self.seen.lock().unwrap();
        let mut v = objects::Violations::default();
        let mut three_heads = 0;
        for (i, (object, _, s, versions)) in seen[from..].iter().enumerate() {
            let phase = format!("publication {i} at {object:?}");
            v.intermediate(&phase, &self.queries, &revisions, s, &upstream, &held);
            let heads = match versions.as_ref().and_then(|v| v.bundles.get("b")) {
                Some(BundleVersion::Parts(p)) => {
                    p.shards.values().collect::<std::collections::BTreeSet<_>>().len()
                }
                _ => 1,
            };
            three_heads += usize::from(heads == 3);
        }
        assert!(v.0.is_empty(), "{} violations:\n{}", v.0.len(), v.summary());
        assert!(
            three_heads > 0,
            "a publication mixing O's, T's and T2's shards: {:?}",
            &seen[from..]
        );
    }
}

/// A step whose undo doesn't fit is taken all the same (#153 §3.5), the attempt normal: O's hints
/// give every shard a scratch over the budget, so undoing any step that replaces one can't fit,
/// while each step fits going forward. One `activation_unstaged` (`revert_headroom`) for the
/// attempt names the first such step, both peaks and the headroom, and lists them all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_step_whose_undo_cant_fit_is_taken_and_reported_once() {
    const MIB: u64 = 1 << 20;
    let mut o = excepted("b", 1, 4_000, 6, 700);
    for s in &mut o.head.shards {
        s.scratch = 64 * MIB;
    }
    let t = excepted("b", 2, 4_000, 6, 700);
    let roomy = |up: &FakeUpstream, ids: &[(&str, String)]| plan_config(up, ids, &[], 256);
    let case = PlanCase::start(&[("b", &o)], &roomy, step_by_step).await;
    let tight = |up: &FakeUpstream, ids: &[(&str, String)]| plan_config(up, ids, &[], 32);
    let x = case.activate(&[("b", &t)], &tight).await;
    assert_eq!(x.outcome, "normal", "{x:#?}");
    assert_ran_as_approved(&x, "undo over the headroom");
    let ev = events_soon(&case.core, "activation_unstaged").await;
    assert_eq!(ev.len(), 1, "once for the attempt: {ev:#?}");
    let e = &ev[0];
    assert_eq!(
        (e["reason"].as_str(), e["target"].as_str()),
        (Some("revert_headroom"), Some(x.object.as_str())),
        "{e}"
    );
    let steps: Vec<&str> = e["steps"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        steps.len() > 1 && Some(steps[0]) == e["step"].as_str(),
        "each step replacing one of O's shards: {e}"
    );
    let budget = 32 * MIB;
    assert!(e["peak_bytes"].as_u64().unwrap() <= budget, "{e}");
    assert!(e["revert_peak_bytes"].as_u64().unwrap() > budget, "{e}");
    assert!(e["headroom_bytes"].as_u64().unwrap() < budget, "{e}");
    // `status` counts it under its reason (#153 §7).
    let counts = case.r.edge.bundles.counts();
    assert_eq!(counts.unstaged.get("revert_headroom"), Some(&1), "{counts:?}");
    case.r.shutdown().await;
}

// ------------------------------------------------------------------------------------------------
// #153 §3.7: the revert batched by headroom

/// O and T of a block bundle `s` whose sixteen hot shards all change, each about 240 KiB, so a
/// budget in whole MiB holds a few of them at a time.
fn headroom_pair() -> (
    picket_bundle::compile::BuiltBundle,
    picket_bundle::compile::BuiltBundle,
) {
    use picket_rules::matcher::BundlePurpose::Block;
    // Few names, in every shard: the version that `s` keeps meanwhile takes little room.
    let mut changed = spread("s", 5, 199_000);
    changed.extend(spread("s", 6, 1_000));
    (
        built("s", Block, &spread("s", 5, 200_000), 20_000),
        built("s", Block, &changed, 20_000),
    )
}

/// Three of ten names of `s` change, so what is left of the version it keeps grows with each shard. Where that
/// takes too much room beside the next one, it goes, for good, and the changeover completes. With room for
/// it, it stays until the config swap. Reported once each time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kept_version_that_takes_too_much_room_goes_and_the_changeover_completes() {
    use picket_rules::matcher::BundlePurpose::Block;
    let of = |seed| {
        let mut lines = spread("s", 5, 140_000);
        lines.extend(spread("s", seed, 60_000));
        built("s", Block, &lines, 20_000)
    };
    let (so, st) = (of(6), of(7));
    let seen = Blocked::new("none.example");
    let observer = Arc::clone(&seen);
    let cfg = |up: &FakeUpstream, ids: &[(&str, String)]| plan_config(up, ids, &[], 256);
    let case = PlanCase::start(&[("s", &so)], &cfg, move |t| t.bundles.observe = Some(observer)).await;
    let mib = |b: usize| (b as u64).div_ceil(1 << 20);
    let resident = mib(case.r.edge.bundles.accounted(&case.r.edge).0);
    let (mut dropped, mut stayed) = (0, 0);
    // Room for one shard at a time, for most of both versions, and for both.
    for (i, extra) in [1, resident - 1, resident + 1].into_iter().enumerate() {
        let tight =
            move |up: &FakeUpstream, ids: &[(&str, String)]| plan_config(up, ids, &[], resident + extra);
        let (now, next) = if i % 2 == 0 { (&so, &st) } else { (&st, &so) };
        // The budget first: a change of both would go live in one step with the config.
        case.activate(&[("s", now)], &tight).await;
        seen.take();
        let before = events(&case.core, "activation_unstaged").len();
        let x = case.activate(&[("s", next)], &tight).await;
        let keeps: Vec<bool> = seen.take().into_iter().map(|(_, keeps)| keeps).collect();
        if !keeps.contains(&true) {
            assert_eq!(x.outcome, "at once", "+{extra} MiB: {keeps:?} {x:#?}");
            continue;
        }
        let kept = keeps.iter().skip_while(|k| !**k).take_while(|k| **k).count();
        assert_eq!(
            keeps.iter().filter(|k| **k).count(),
            kept,
            "+{extra} MiB: once gone it doesn't come back: {keeps:?} {x:#?}"
        );
        assert_eq!(keeps.last(), Some(&false), "+{extra} MiB: {keeps:?}");
        // It stays through every batch but the last, which has the config. Publications aren't counted for that: the
        // edge's check of its storage can add one of the same versions after the changeover.
        let gone = kept + 1 < x.ran.len();
        let ev = || events(&case.core, "activation_unstaged").split_off(before);
        if gone {
            dropped += 1;
            assert!(wait_until(T, || !ev().is_empty()).await, "+{extra} MiB: {x:#?}");
            let ev = ev();
            assert_eq!(ev.len(), 1, "+{extra} MiB: {ev:#?}");
            assert_eq!(ev[0]["reason"], "kept_headroom");
            assert_eq!(ev[0]["bundles"], json!(["s"]));
        } else {
            stayed += 1;
        }
    }
    assert_eq!((dropped, stayed), (1, 1));
    case.r.shutdown().await;
}

/// Much is left of the version that a shrinking list keeps, and its last shards go live in one batch with the config
/// and a bundle that no profile reads. That never makes the last step fail: it goes out on its own, if need
/// be without the version kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kept_version_never_fails_the_step_with_the_config() {
    use picket_rules::matcher::BundlePurpose::Block;
    let all = spread("s", 5, 45_000);
    let (so, st) = (
        built("s", Block, &all, 10_000),
        built("s", Block, &all[..20_000], 10_000),
    );
    let of = |b: &str, seed, same, other| {
        let mut lines = spread(b, 5, same);
        lines.extend(spread(b, seed, other));
        built(b, Block, &lines, 1 << 20)
    };
    // Its one shard is too large for one publication with the rest.
    let (ao, at) = (of("a", 6, 196_000, 500), of("a", 7, 196_000, 500));
    let yo = of("y", 6, 0, 10_000);
    let roomy = |up: &FakeUpstream, ids: &[(&str, String)]| plan_config(up, ids, &["y"], 256);
    let old = [("a", &ao), ("s", &so), ("y", &yo)];
    let case = PlanCase::start(&old, &roomy, |_| {}).await;
    let budget = (case.r.edge.bundles.accounted(&case.r.edge).0 as u64).div_ceil(1 << 20) + 4;
    let tight = move |up: &FakeUpstream, ids: &[(&str, String)]| plan_config(up, ids, &["y"], budget);
    let mut departed = Vec::new();
    // The last step has room once the steps before it are out; then only without the version kept.
    for n in [194_000, 210_000] {
        case.activate(&old, &roomy).await;
        case.activate(&old, &tight).await;
        let x = case
            .activate(&[("a", &at), ("s", &st), ("y", &of("y", 7, 0, n))], &tight)
            .await;
        assert!(
            events(&case.core, "activation_failed").is_empty(),
            "{n} names: {x:#?}"
        );
        departed.push(x.divergences.join("; "));
    }
    assert!(
        departed[0].contains("no room beside the versions kept"),
        "{departed:#?}"
    );
    assert!(departed[1].contains("dropped the versions kept"), "{departed:#?}");
    case.r.shutdown().await;
}

/// An edge running O of [`headroom_pair`], about to be offered T.
struct Headroom {
    case: PlanCase,
    o: picket_bundle::compile::BuiltBundle,
    t: picket_bundle::compile::BuiltBundle,
    /// O's version of `s`.
    before: BundleVersion,
    /// T's config's budget: `extra_mib` over what O holds.
    budget_mib: u64,
}

impl Headroom {
    /// Starts the edge; `knob` is the revert's budget ([`picket_edge::bundles::BundleTuning`]'s
    /// `revert_budget_mib`), and `observe` watches every publication.
    async fn start(
        extra_mib: u64,
        knob: &Arc<std::sync::atomic::AtomicU32>,
        observe: Option<Arc<dyn picket_edge::bundles::PublicationObserver>>,
        retry: Duration,
    ) -> Self {
        Self::start_with(headroom_pair(), extra_mib, knob, observe, retry).await
    }

    /// [`Self::start`] with `(o, t)`.
    async fn start_with(
        (o, t): (
            picket_bundle::compile::BuiltBundle,
            picket_bundle::compile::BuiltBundle,
        ),
        extra_mib: u64,
        knob: &Arc<std::sync::atomic::AtomicU32>,
        observe: Option<Arc<dyn picket_edge::bundles::PublicationObserver>>,
        retry: Duration,
    ) -> Self {
        let roomy = |up: &FakeUpstream, ids: &[(&str, String)]| plan_config(up, ids, &[], 256);
        let knob = Arc::clone(knob);
        let case = PlanCase::start(&[("s", &o)], &roomy, move |tu| {
            tu.bundles.revert_budget_mib = knob;
            tu.bundles.observe = observe;
            tu.convergence.retry_min = retry;
            tu.convergence.retry_max = retry;
        })
        .await;
        let before = case.r.edge.active().bundles.get("s").unwrap().versions();
        let resident = case.r.edge.bundles.accounted(&case.r.edge).0 as u64;
        let budget_mib = resident.div_ceil(1 << 20) + extra_mib;
        Headroom {
            case,
            o,
            t,
            before,
            budget_mib,
        }
    }

    /// The hot shards T changes, in order.
    fn changed(&self) -> Vec<&picket_bundle::head::ShardRef> {
        self.t
            .head
            .shards
            .iter()
            .filter(|s| self.o.head.shard(s.shard).is_none_or(|x| x.base != s.base))
            .collect()
    }

    /// Offers T under its budget, its last hot shard unavailable, so the attempt fails after its
    /// first batches went out and reverts. Returns T's head and config.
    fn offer(&self) -> (String, String) {
        let changed = self.changed();
        assert!(changed.len() > 8, "T swaps its shards: {}", changed.len());
        let held = format!("blobs/{}", changed.last().unwrap().base);
        self.case.core.with(|st| st.unavailable.insert(held.clone()));
        let t_id = publish(&self.case.core, &self.t.head, &self.t.blobs);
        let c = self.case.core.set_config(&plan_config(
            &self.case.up,
            &[("s", t_id.clone())],
            &[],
            self.budget_mib,
        ));
        self.case.core.changed(&c);
        (t_id, c)
    }

    /// `s` runs O exactly.
    fn assert_o(&self, t_id: &str, what: &str) {
        let s = self.case.r.edge.active().bundles.get("s").cloned().unwrap();
        assert_o_exactly(&s, &self.before, &self.o.head_blob.id, t_id, what);
    }
}

/// The attempt's publications and the revert's, from the record of what ran.
fn forward_and_undone(x: &Executed) -> (Vec<Vec<String>>, Vec<Vec<String>>) {
    let k = x
        .ran
        .iter()
        .take_while(|b| !b.iter().any(|s| s.starts_with("revert")))
        .count();
    (x.ran[..k].to_vec(), x.ran[k..].to_vec())
}

/// Every step of `forward`, undone in reverse, as the revert names them.
fn undone_in_reverse(forward: &[Vec<String>]) -> Vec<String> {
    forward
        .iter()
        .flatten()
        .rev()
        .map(|s| format!("revert {s}"))
        .collect()
}

/// The batches of `forward` undone the last first, as the revert names them: each undone whole
/// keeps its publication's names.
fn batches_undone(forward: &[Vec<String>]) -> Vec<String> {
    forward
        .iter()
        .rev()
        .flatten()
        .map(|s| format!("revert {s}"))
        .collect()
}

/// Sets the revert's budget at each publication of the attempt (not the revert's) to what is
/// resident then plus `extra` bytes, in whole MiB: room to undo a step, not a batch of them, or less than
/// what is resident.
#[derive(Debug)]
struct RoomFor {
    knob: Arc<std::sync::atomic::AtomicU32>,
    extra: i64,
}

impl picket_edge::bundles::PublicationObserver for RoomFor {
    fn published(&self, edge: &picket_edge::edge::Edge, _: &picket_edge::edge::ActiveState) {
        let reverting = picket_edge::report::have(edge)
            .activation
            .is_some_and(|a| a.state == ActivationState::Reverting);
        if !reverting {
            let resident = edge.bundles.accounted(edge).0 as u64;
            let mib = resident.saturating_add_signed(self.extra).div_ceil(1 << 20);
            self.knob
                .store(u32::try_from(mib).unwrap(), std::sync::atomic::Ordering::SeqCst);
        }
    }
}

/// The revert batched by headroom (#153 §3.7): with room to undo the attempt's batches together,
/// it undoes them all in one publication, to O exactly.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revert_with_room_undoes_the_attempts_batches_in_one_publication() {
    let knob = Arc::new(std::sync::atomic::AtomicU32::new(256));
    let h = Headroom::start(1, &knob, None, Duration::from_secs(30)).await;
    let (t_id, _) = h.offer();
    assert!(
        wait_until(T, || !events(&h.case.core, "activation_reverted").is_empty()).await,
        "the failed attempt reverts"
    );
    let x = h.case.r.edge.bundles.executed();
    let (forward, undone) = forward_and_undone(&x);
    assert!(forward.len() >= 2, "batches went out before the failure: {x:#?}");
    assert_eq!(undone, [batches_undone(&forward)], "one publication: {x:#?}");
    h.assert_o(&t_id, &format!("the revert's publication: {x:#?}"));
    assert!(x.divergences.is_empty(), "{x:#?}");
    h.case.r.shutdown().await;
}

/// With room to undo a step but not a batch (the headroom shrank since the attempt's batches
/// were cut), the revert undoes a batch's steps over several publications (#153 §3.7), stopping
/// at step states the attempt never published, each step once, the last first, to O exactly.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revert_short_of_a_batchs_room_undoes_its_steps_over_several_publications() {
    let knob = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let room = Arc::new(RoomFor {
        knob: Arc::clone(&knob),
        extra: 400 << 10,
    });
    let h = Headroom::start(2, &knob, Some(room), Duration::from_secs(30)).await;
    let (t_id, _) = h.offer();
    assert!(
        wait_until(T, || !events(&h.case.core, "activation_reverted").is_empty()).await,
        "the failed attempt reverts"
    );
    let x = h.case.r.edge.bundles.executed();
    let (forward, undone) = forward_and_undone(&x);
    assert!(
        forward.iter().any(|b| b.len() > 2),
        "a batch of several steps went out: {x:#?}"
    );
    assert_eq!(
        undone.concat(),
        undone_in_reverse(&forward),
        "each step undone once, the last first: {x:#?}"
    );
    assert!(
        undone.len() > forward.len(),
        "a batch's steps undone over several publications: {x:#?}"
    );
    h.assert_o(&t_id, &format!("the revert's last publication: {x:#?}"));
    h.case.r.shutdown().await;
}

/// Two of five names of `s` change, so what is left of the version it keeps takes more and more room. When there is
/// no room to undo a step beside it, it goes, and the undo completes instead of getting stuck.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_undo_without_room_beside_the_kept_version_goes_on_without_it() {
    use picket_rules::matcher::BundlePurpose::Block;
    let of = |seed| {
        let mut lines = spread("s", 5, 120_000);
        lines.extend(spread("s", seed, 80_000));
        built("s", Block, &lines, 20_000)
    };
    let knob = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let room = Arc::new(RoomFor {
        knob: Arc::clone(&knob),
        extra: -(1 << 20),
    });
    let retry = Duration::from_secs(30);
    let h = Headroom::start_with((of(6), of(7)), 3, &knob, Some(room), retry).await;
    let (t_id, _) = h.offer();
    assert!(
        wait_until(T, || !events(&h.case.core, "activation_reverted").is_empty()).await,
        "the failed attempt reverts: {:#?}",
        h.case.r.edge.bundles.executed()
    );
    let x = h.case.r.edge.bundles.executed();
    let (forward, _) = forward_and_undone(&x);
    assert!(forward.len() >= 2, "batches went out before the failure: {x:#?}");
    // It goes right before the first step that is undone.
    let unkept = |b: &Vec<String>| b.iter().any(|s| s.starts_with("unkeep"));
    assert_eq!(
        x.ran.iter().position(unkept),
        Some(forward.len() - 1),
        "kept until the undo: {x:#?}"
    );
    let ev = events_soon(&h.case.core, "activation_unstaged").await;
    assert!(ev.iter().any(|e| e["reason"] == "kept_headroom"), "{ev:#?}");
    let s = h.case.r.edge.active().bundles.get("s").cloned().unwrap();
    assert!(!s.keeps());
    h.assert_o(&t_id, &format!("the revert's last publication: {x:#?}"));
    h.case.r.shutdown().await;
}

/// A publication undoing several batches that doesn't go through gives way to the last alone
/// (#153 §3.7): O's file for the shard T's first batch replaces first is gone from the store and
/// core can't serve it, so each undo reaching the first batch fails. The revert undoes the
/// batches after it one at a time, then stops at it, a leftover, still `reverting`. Once core
/// serves the file, the next config (O's head again, under another budget: a new object) finishes
/// the revert first, to O exactly.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revert_that_cant_undo_batches_together_undoes_them_one_at_a_time() {
    let knob = Arc::new(std::sync::atomic::AtomicU32::new(256));
    let h = Headroom::start(1, &knob, None, Duration::from_secs(30)).await;
    let first = h.changed()[0].shard;
    let base = &h.o.head.shard(first).unwrap().base;
    let m = picket_bundle::head::Manifest::from_bytes(&h.o.blobs[base]).unwrap();
    let file = m.files[picket_bundle::head::DOMAINS_NAMES].blake3.clone();
    assert!(
        remove_named(&h.case._d.data, std::slice::from_ref(&file)) > 0,
        "O's file was in the store"
    );
    let gone = format!("blobs/{file}");
    h.case.core.with(|st| st.unavailable.insert(gone.clone()));
    let (t_id, _) = h.offer();
    let edge = Arc::clone(&h.case.r.edge);
    let stopped = || {
        edge.bundles
            .executed()
            .divergences
            .iter()
            .any(|d| d.starts_with("the revert stopped"))
    };
    assert!(wait_until(T, stopped).await, "{:#?}", edge.bundles.executed());
    let x = edge.bundles.executed();
    let (forward, undone) = forward_and_undone(&x);
    assert!(forward.len() >= 3, "batches went out before the failure: {x:#?}");
    let after_first: Vec<Vec<String>> = forward[1..]
        .iter()
        .rev()
        .map(|b| batches_undone(std::slice::from_ref(b)))
        .collect();
    assert_eq!(undone, after_first, "one batch per publication: {x:#?}");
    assert_eq!(
        picket_edge::report::have(&edge).activation.map(|a| a.state),
        Some(ActivationState::Reverting),
        "a leftover"
    );
    assert!(events(&h.case.core, "activation_reverted").is_empty());
    h.case.core.with(|st| st.unavailable.remove(&gone));
    let next = plan_config(&h.case.up, &[("s", h.o.head_blob.id.clone())], &[], 255);
    let c = h.case.core.set_config(&next);
    h.case.core.changed(&c);
    assert!(
        wait_until(T, || !events(&h.case.core, "activation_reverted").is_empty()).await,
        "the next config finishes the revert first: {:#?}",
        edge.bundles.executed()
    );
    wait_live(&h.case.r, &c).await;
    h.assert_o(&t_id, "back at O");
    h.case.r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn release_only_finishes_the_revert_without_retrying_the_failed_policy() {
    let knob = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let h = Headroom::start(2, &knob, None, Duration::from_secs(1)).await;
    let core = &h.case.core;
    let edge = &h.case.r.edge;
    let original = edge.active().object_id.clone().unwrap();
    let first = h.changed()[0].shard;
    let base = &h.o.head.shard(first).unwrap().base;
    let m = picket_bundle::head::Manifest::from_bytes(&h.o.blobs[base]).unwrap();
    let file = m.files[picket_bundle::head::DOMAINS_NAMES].blake3.clone();
    assert!(remove_named(&h.case._d.data, std::slice::from_ref(&file)) > 0);
    core.with(|s| s.unavailable.insert(format!("blobs/{file}")));
    let (target, _) = h.offer();
    assert!(wait_until(T, || edge.bundles.counts().reverts.failed > 0).await);
    let attempts = edge.bundles.counts().reverts.failed;
    let notice = core.update_only(
        json!({"auto_update":false,"version":"9.9.9","blake3":"a".repeat(64)}),
        Value::Null,
    );
    assert!(
        wait_until(T, || edge.convergence.load().fetched.as_ref() == Some(&notice)
            && edge.bundles.counts().reverts.failed > attempts)
        .await
    );
    // Both revisions are available now. Only the original can run.
    core.with(|s| s.unavailable.clear());
    assert!(wait_until(T, || !events(core, "activation_reverted").is_empty()).await);
    assert_eq!(edge.active().object_id.as_ref(), Some(&original));
    assert_eq!(edge.convergence.load().fetched.as_ref(), Some(&notice));
    assert!(edge.active().attempt_id.is_none());
    h.assert_o(&target, "back to the running policy");
    h.case.r.shutdown().await;
}

/// Core going back to O itself while a revert is pending is that revert (#153 §3.7): the
/// revert stops at the first batch (O's file for the shard it replaces gone from the store and
/// core), a leftover. Core serves the file again and goes back to O, its own manifest, so the
/// object the edge last converged on, with no newer object and no retry due (its backoff is five
/// minutes). The revert goes on and completes, and that ends it: no attempt at O, the edge
/// applied at O exactly.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn core_going_back_to_o_finishes_a_pending_revert() {
    let knob = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let h = Headroom::start(2, &knob, None, Duration::from_secs(300)).await;
    let o_object = h.case.r.edge.active().object_id.clone().unwrap();
    let first = h.changed()[0].shard;
    let base = &h.o.head.shard(first).unwrap().base;
    let m = picket_bundle::head::Manifest::from_bytes(&h.o.blobs[base]).unwrap();
    let file = m.files[picket_bundle::head::DOMAINS_NAMES].blake3.clone();
    assert!(remove_named(&h.case._d.data, std::slice::from_ref(&file)) > 0);
    let gone = format!("blobs/{file}");
    h.case.core.with(|st| st.unavailable.insert(gone.clone()));
    let (t_id, _) = h.offer();
    let edge = Arc::clone(&h.case.r.edge);
    let stopped = || {
        edge.bundles
            .executed()
            .divergences
            .iter()
            .any(|d| d.starts_with("the revert stopped"))
    };
    assert!(wait_until(T, stopped).await, "{:#?}", edge.bundles.executed());
    let reverting = || picket_edge::report::have(&edge).activation.map(|a| a.state);
    assert_eq!(reverting(), Some(ActivationState::Reverting), "a leftover");
    let started_at_o = || {
        events(&h.case.core, "activation_started")
            .iter()
            .filter(|e| e["target_object"] == o_object.as_str())
            .count()
    };
    let before = started_at_o();
    h.case.core.with(|st| st.unavailable.remove(&gone));
    let back = h.case.core.set_config(&plan_config(
        &h.case.up,
        &[("s", h.o.head_blob.id.clone())],
        &[],
        256,
    ));
    assert_eq!(back, o_object, "O's own object");
    h.case.core.changed(&back);
    assert!(
        wait_until(T, || !events(&h.case.core, "activation_reverted").is_empty()).await,
        "core going back to O finishes the revert: {:#?}",
        edge.bundles.executed()
    );
    assert!(
        wait_until(T, || reverting() == Some(ActivationState::Applied)).await,
        "{:?}",
        picket_edge::report::have(&edge).activation
    );
    assert_eq!(events(&h.case.core, "activation_reverted").len(), 1);
    assert_eq!(started_at_o(), before, "no attempt at O: the revert was it");
    assert_eq!(edge.active().object_id.as_deref(), Some(o_object.as_str()));
    h.assert_o(&t_id, "back at O");
    h.case.r.shutdown().await;
}

/// A failure for good whose revert stops (#153 §3.7): T's last hot shard is gone from core (404),
/// so the attempt fails for good after its first batches went out, and its revert stops at the
/// first batch's undo (O's file for that shard gone from the store, core answering 503 for now).
/// The edge serves the leftover, `reverting`. The revert pending, the failure is retried on the
/// backoff all the same: once core serves O's file again, a retry finishes the revert, and the
/// edge is back at O exactly, T refused for good. (A failure for good used to stop every retry,
/// so the revert never ran again.) Nothing swept the store meanwhile: the revert read O's other
/// files from it, core asked for none of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failure_for_good_whose_revert_stops_is_retried_until_the_revert_completes() {
    let knob = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let h = Headroom::start(2, &knob, None, Duration::from_secs(1)).await;
    let changed = h.changed();
    let first = changed[0].shard;
    let base = &h.o.head.shard(first).unwrap().base;
    let m = picket_bundle::head::Manifest::from_bytes(&h.o.blobs[base]).unwrap();
    let file = m.files[picket_bundle::head::DOMAINS_NAMES].blake3.clone();
    assert!(remove_named(&h.case._d.data, std::slice::from_ref(&file)) > 0);
    let gone = format!("blobs/{file}");
    h.case.core.with(|st| st.unavailable.insert(gone.clone()));
    // O's other files, read from the store when the revert rebuilds O's parts.
    let others: Vec<String> = changed[1..]
        .iter()
        .filter_map(|s| h.o.head.shard(s.shard))
        .flat_map(|s| {
            let m = picket_bundle::head::Manifest::from_bytes(&h.o.blobs[&s.base]).unwrap();
            m.files
                .values()
                .map(|f| format!("blobs/{}", f.blake3))
                .collect::<Vec<_>>()
        })
        .collect();
    let gets = |k: &String| h.case.core.with(|st| st.object_gets.get(k).copied().unwrap_or(0));
    let before: Vec<u32> = others.iter().map(gets).collect();
    let lost = format!("blobs/{}", changed.last().unwrap().base);
    let t_id = publish(&h.case.core, &h.t.head, &h.t.blobs);
    h.case.core.with(|st| st.objects.remove(&lost));
    let c = h.case.core.set_config(&plan_config(
        &h.case.up,
        &[("s", t_id.clone())],
        &[],
        h.budget_mib,
    ));
    h.case.core.changed(&c);
    let edge = Arc::clone(&h.case.r.edge);
    let stopped = || {
        edge.bundles
            .executed()
            .divergences
            .iter()
            .any(|d| d.starts_with("the revert stopped"))
    };
    assert!(wait_until(T, stopped).await, "{:#?}", edge.bundles.executed());
    let state = || picket_edge::report::have(&edge).activation.map(|a| a.state);
    assert_eq!(state(), Some(ActivationState::Reverting), "a leftover");
    h.case.core.with(|st| st.unavailable.remove(&gone));
    assert!(
        wait_until(T, || !events(&h.case.core, "activation_reverted").is_empty()).await,
        "the retry finishes the revert: {:#?}",
        edge.bundles.executed()
    );
    // The retry goes on with T once the revert completes, fails for good again and reverts in
    // full: T is refused.
    assert!(
        wait_until(T, || state() == Some(ActivationState::Blocked)).await,
        "{:?}",
        picket_edge::report::have(&edge).activation
    );
    let o_object = h.case.r.edge.active().object_id.clone();
    assert_ne!(o_object.as_deref(), Some(c.as_str()), "T never went live");
    h.assert_o(&t_id, "back at O");
    let asked: Vec<&String> = others
        .iter()
        .zip(&before)
        .filter(|(k, n)| gets(k) > **n)
        .map(|(k, _)| k)
        .collect();
    assert!(asked.is_empty(), "O's files kept in the store: {asked:?}");
    h.case.r.shutdown().await;
}

/// A degraded attempt failing for good, whose revert stops (#153 §3.7, §3.9): it adds allow
/// bundle `x` and publishes the transitional runtime before `s`'s parts swap one by one; `s`'s
/// last changed shard is gone from core (404), and the revert stops at `s`'s first (O's file for
/// it gone from the store, core answering 503 for now). The leftover serves `x` and the
/// transitional runtime, and nothing unloads `x` outside the journal meanwhile (the refused
/// attempt's clean-up waits until no journal is pending). Once core serves O's file, a retry
/// finishes the revert, `x` leaving with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stopped_revert_keeps_its_leftover_for_the_journal_to_undo() {
    let StoppedDegraded {
        case, o_object, gone, ..
    } = StoppedDegraded::start(Duration::from_secs(1)).await;
    let edge = Arc::clone(&case.r.edge);
    let state = || picket_edge::report::have(&edge).activation.map(|a| a.state);
    assert_eq!(state(), Some(ActivationState::Reverting), "a leftover");
    // Past the attempt's own clean-up: the outcome is out once the convergence loop has it.
    assert!(
        wait_until(T, || !events(&case.core, "activation_failed").is_empty()).await,
        "the attempt failed"
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        edge.active().bundles.get("x").is_some(),
        "the leftover keeps x for its journal to undo"
    );
    case.core.with(|c| c.unavailable.remove(&gone));
    assert!(
        wait_until(T, || !events(&case.core, "activation_reverted").is_empty()).await,
        "a retry finishes the revert: {:#?}",
        edge.bundles.executed()
    );
    // The retry goes on with T once the revert completes, fails for good again and reverts in
    // full: T is refused, the edge back at O.
    assert!(
        wait_until(T, || state() == Some(ActivationState::Blocked)).await,
        "{:?}",
        picket_edge::report::have(&edge).activation
    );
    let active = edge.active();
    assert!(active.bundles.get("x").is_none(), "x leaves with the revert");
    assert_eq!(active.object_id, o_object);
    let allow = &active.dns.as_ref().unwrap().profiles["default"].cfg.allow;
    assert!(allow.is_empty(), "O's allow list serves again: {allow:?}");
    drop(active);
    case.r.shutdown().await;
}

/// A resume of a degraded attempt is degraded too (#153 §3.7: a resume is a normal attempt
/// unless T's was degraded; #261 item 25): as in
/// [`a_stopped_revert_keeps_its_leftover_for_the_journal_to_undo`], but core serves `s`'s lost
/// shard again once the revert has stopped, and O's file stays unavailable. The third revert
/// that fails raises `recovery_unavailable`, and T resumes from the leftover and completes: one
/// `activation_unstaged` `after_degraded` for it. (It was planned as a normal attempt, nothing
/// saying it was degraded.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_resume_of_a_degraded_attempt_is_degraded_too() {
    let StoppedDegraded {
        case, c, s_id, lost, ..
    } = StoppedDegraded::start(Duration::from_millis(200)).await;
    case.core
        .with(|st| st.objects.insert(lost.0.clone(), lost.1.clone()));
    assert!(
        wait_until(T, || !events(&case.core, "recovery_unavailable").is_empty()).await,
        "{:#?}",
        case.r.edge.bundles.executed()
    );
    wait_live(&case.r, &c).await;
    wait_head(&case.r, "s", &s_id).await;
    let counts = case.r.edge.bundles.counts();
    assert!(counts.resumes >= 1, "T resumed: {counts:?}");
    let ev = events_soon(&case.core, "activation_unstaged").await;
    let after: Vec<&serde_json::Value> = ev.iter().filter(|e| e["reason"] == "after_degraded").collect();
    assert_eq!(after.len(), 1, "once, for the resume: {ev:#?}");
    assert_eq!(
        (after[0]["target"].as_str(), after[0]["leftover_of"].as_str()),
        (Some(c.as_str()), Some(c.as_str())),
        "{ev:#?}"
    );
    assert!(
        events(&case.core, "activation_reverted").is_empty(),
        "nothing went back"
    );
    case.r.shutdown().await;
}

/// A degraded attempt failing for good whose revert stops
/// ([`a_stopped_revert_keeps_its_leftover_for_the_journal_to_undo`]).
struct StoppedDegraded {
    case: PlanCase,
    /// The object O.
    o_object: Option<String>,
    /// The object T.
    c: String,
    /// `s`'s head in T.
    s_id: String,
    /// O's file for `s`'s first changed shard: gone from the store, core answers 503.
    gone: String,
    /// T's manifest of `s`'s last changed shard, gone from core (404), and its bytes.
    lost: (String, Vec<u8>),
}

impl StoppedDegraded {
    /// Runs T until its revert stops, convergence retrying every `retry`.
    async fn start(retry: Duration) -> Self {
        use picket_rules::matcher::BundlePurpose;
        const MIB: u64 = 1 << 20;
        let so = built("s", BundlePurpose::Block, &spread("s", 5, 200_000), 20_000);
        let mut lines = spread("s", 6, 200_000);
        lines.push("||n.demo^".into());
        let st = built("s", BundlePurpose::Block, &lines, 20_000);
        let xa = built("x", BundlePurpose::Allow, &["||n.demo^".to_owned()], 1_000);
        let roomy = |up: &FakeUpstream, ids: &[(&str, String)]| allow_list_config(up, ids, &[], 256);
        let case = PlanCase::start(&[("s", &so)], &roomy, |t| {
            step_by_step(t);
            t.bundles.revert = true;
            t.convergence.retry_min = retry;
            t.convergence.retry_max = retry;
        })
        .await;
        let o_object = case.r.edge.active().object_id.clone();
        let resident = case.r.edge.bundles.accounted(&case.r.edge).0 as u64;
        let budget_mib = (resident + resident / 2).div_ceil(MIB);
        let tight =
            move |up: &FakeUpstream, ids: &[(&str, String)]| allow_list_config(up, ids, &["x"], budget_mib);
        let changed: Vec<&picket_bundle::head::ShardRef> = st
            .head
            .shards
            .iter()
            .filter(|s| so.head.shard(s.shard).is_none_or(|o| o.base != s.base))
            .collect();
        let first = so.head.shard(changed[0].shard).unwrap();
        let m = picket_bundle::head::Manifest::from_bytes(&so.blobs[&first.base]).unwrap();
        let file = m.files[picket_bundle::head::DOMAINS_NAMES].blake3.clone();
        assert!(remove_named(&case._d.data, std::slice::from_ref(&file)) > 0);
        let gone = format!("blobs/{file}");
        case.core.with(|c| c.unavailable.insert(gone.clone()));
        let lost = format!("blobs/{}", changed.last().unwrap().base);
        let ids = vec![
            ("s", publish(&case.core, &st.head, &st.blobs)),
            ("x", publish(&case.core, &xa.head, &xa.blobs)),
        ];
        let lost_bytes = case.core.with(|c| c.objects.remove(&lost)).unwrap();
        let c = case.core.set_config(&tight(&case.up, &ids));
        case.core.changed(&c);
        let edge = Arc::clone(&case.r.edge);
        let stopped = || {
            edge.bundles
                .executed()
                .divergences
                .iter()
                .any(|d| d.starts_with("the revert stopped"))
        };
        assert!(wait_until(T, stopped).await, "{:#?}", edge.bundles.executed());
        assert!(
            edge.bundles.executed().outcome.starts_with("degraded"),
            "{:#?}",
            edge.bundles.executed()
        );
        let s_id = ids[0].1.clone();
        StoppedDegraded {
            case,
            o_object,
            c,
            s_id,
            gone,
            lost: (lost, lost_bytes),
        }
    }
}

/// A revert with no room for even one step stops at once (#153 §3.7, 15:12): refused at
/// `budget`, it raises `recovery_unavailable` and publishes nothing, the edge serving the step
/// state the attempt reached. With the revert's budget its attempt's again (the knob off: the
/// budget the journal recorded), the next try completes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revert_without_room_for_a_step_stops_and_completes_within_its_attempts_budget() {
    let knob = Arc::new(std::sync::atomic::AtomicU32::new(1));
    let pubs = Arc::new(Publications::default());
    let observer = Arc::clone(&pubs) as Arc<dyn picket_edge::bundles::PublicationObserver>;
    let h = Headroom::start(2, &knob, Some(observer), Duration::from_millis(300)).await;
    let forward_before = pubs.forward.load(std::sync::atomic::Ordering::SeqCst);
    let (t_id, _) = h.offer();
    assert!(
        wait_until(T, || !events(&h.case.core, "recovery_unavailable").is_empty()).await,
        "{:#?}",
        h.case.r.edge.bundles.executed()
    );
    let ev = events(&h.case.core, "recovery_unavailable");
    assert!(
        ev[0]["reason"].as_str().unwrap().contains("bundle_budget_mib 1"),
        "{ev:#?}"
    );
    // Counted as published (#261 item 22: the record, read after the event, could be a retry's
    // by then).
    assert!(
        pubs.forward.load(std::sync::atomic::Ordering::SeqCst) > forward_before,
        "T published steps"
    );
    assert_eq!(
        pubs.reverting.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "nothing undone"
    );
    knob.store(0, std::sync::atomic::Ordering::SeqCst);
    assert!(
        wait_until(T, || !events(&h.case.core, "activation_reverted").is_empty()).await,
        "within T's budget the revert completes: {:#?}",
        h.case.r.edge.bundles.executed()
    );
    assert_eq!(events(&h.case.core, "recovery_unavailable").len(), 1);
    let _ = t_id;
    h.case.r.shutdown().await;
}

/// Counts the publications made while the activation reverts, and the others.
#[derive(Debug, Default)]
struct Publications {
    forward: std::sync::atomic::AtomicUsize,
    reverting: std::sync::atomic::AtomicUsize,
}

impl picket_edge::bundles::PublicationObserver for Publications {
    fn published(&self, edge: &picket_edge::edge::Edge, _: &picket_edge::edge::ActiveState) {
        // The record names each publication before it goes out: a revert's undoes steps (a
        // resume's, from the leftover, is forward).
        let n = if reverts(&edge.bundles.executed()) {
            &self.reverting
        } else {
            &self.forward
        };
        n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Holds the attempt's latest publication as a stuck query would, and notes when the revert
/// publishes.
#[derive(Debug, Default)]
struct HeldReader {
    state: std::sync::Mutex<Option<Arc<picket_edge::edge::ActiveState>>>,
    reverts: std::sync::Mutex<Vec<std::time::Instant>>,
}

impl picket_edge::bundles::PublicationObserver for HeldReader {
    fn published(&self, edge: &picket_edge::edge::Edge, _: &picket_edge::edge::ActiveState) {
        let reverting = picket_edge::report::have(edge)
            .activation
            .is_some_and(|a| a.state == ActivationState::Reverting);
        if reverting {
            self.reverts.lock().unwrap().push(std::time::Instant::now());
        } else {
            *self.state.lock().unwrap() = Some(edge.active());
        }
    }
}

/// The `wait_freed` deadline of [`StuckQuery`]'s edge.
const STUCK_WAIT: Duration = Duration::from_secs(3);

/// A revert short of the budget by what a stuck query pins (#153 §3.7): T swaps `s`'s shards step
/// by step, adds `big` and fails adding `late`. A query holds the state with `big`, so once the
/// revert's first publication takes `big` out it is still held past the deadline, counted as
/// lingering, and undoing `s`'s last step doesn't fit beside it, only without it.
struct StuckQuery {
    case: PlanCase,
    reader: Arc<HeldReader>,
    so: picket_bundle::compile::BuiltBundle,
    /// O's version of `s`.
    before: BundleVersion,
    t_id: String,
    /// When the revert's first publication went out.
    first: std::time::Instant,
}

impl StuckQuery {
    /// Runs until the revert's first publication.
    async fn start() -> Self {
        use picket_rules::matcher::BundlePurpose::Block;
        let cfg = |up: &FakeUpstream, ids: &[(&str, String)]| plan_config(up, ids, &[], 256);
        let (so, st) = headroom_pair();
        let big = built("big", Block, &spread("big", 7, 200_000), 20_000);
        let late = built("late", Block, &spread("late", 8, 4_000), 1_000);
        let knob = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let reader = Arc::new(HeldReader::default());
        let (k, observer) = (Arc::clone(&knob), Arc::clone(&reader));
        let case = PlanCase::start(&[("s", &so)], &cfg, move |t| {
            step_by_step(t);
            t.bundles.wait_freed = STUCK_WAIT;
            t.bundles.revert_budget_mib = k;
            t.bundles.observe = Some(observer);
            t.convergence.retry_min = Duration::from_secs(30);
            t.convergence.retry_max = Duration::from_secs(30);
        })
        .await;
        let before = case.r.edge.active().bundles.get("s").unwrap().versions();
        // Room to undo `s`'s steps (1 to 2 MiB over what O holds), not beside `big`.
        let resident = case.r.edge.bundles.accounted(&case.r.edge).0 as u64;
        let room = u32::try_from((resident + (1 << 20)).div_ceil(1 << 20)).unwrap();
        assert!(
            (big.head.shards.iter().map(|s| s.ram).sum::<u64>() >> 20) > 2,
            "big is bigger than the room"
        );
        knob.store(room, std::sync::atomic::Ordering::SeqCst);
        let held = format!("blobs/{}", late.head.shards[0].base);
        case.core.with(|c| c.unavailable.insert(held.clone()));
        let t_id = publish(&case.core, &st.head, &st.blobs);
        let ids = vec![
            ("s", t_id.clone()),
            ("big", publish(&case.core, &big.head, &big.blobs)),
            ("late", publish(&case.core, &late.head, &late.blobs)),
        ];
        // No profile reads `big` or `late`: `s`'s profile isn't tainted, so its shards swap in
        // tier 2.
        let c = case
            .core
            .set_config(&plan_config(&case.up, &ids, &["big", "late"], 256));
        case.core.changed(&c);
        assert!(
            wait_until(T, || !reader.reverts.lock().unwrap().is_empty()).await,
            "the failed attempt reverts: {:#?}",
            case.r.edge.bundles.executed()
        );
        let x = case.r.edge.bundles.executed();
        let first_undo = x.ran.iter().find(|b| b[0].starts_with("revert")).unwrap();
        assert!(
            first_undo.len() == 1 && first_undo[0].starts_with("revert add big"),
            "{x:#?}"
        );
        let first = reader.reverts.lock().unwrap()[0];
        StuckQuery {
            case,
            reader,
            so,
            before,
            t_id,
            first,
        }
    }
}

/// [`StuckQuery`]: past `big`'s own deadline the revert waits one more instead of stopping; the
/// query ends meanwhile, and it completes without a failed try, to O exactly.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revert_short_by_what_a_stuck_query_pins_waits_for_it() {
    let q = StuckQuery::start().await;
    // `big`'s own deadline is past, the one more isn't.
    tokio::time::sleep_until((q.first + STUCK_WAIT + STUCK_WAIT / 4).into()).await;
    let x = q.case.r.edge.bundles.executed();
    let undone = |s: &&String| s.starts_with("revert ") && !s.starts_with("revert add big");
    assert_eq!(
        x.ran.iter().flatten().find(undone),
        None,
        "the undo after `big`'s waits for the query: {x:#?}"
    );
    assert!(events(&q.case.core, "activation_reverted").is_empty());
    q.reader.state.lock().unwrap().take();
    assert!(
        wait_until(T, || !events(&q.case.core, "activation_reverted").is_empty()).await,
        "the revert goes on once the query ends: {:#?}",
        q.case.r.edge.bundles.executed()
    );
    let counts = q.case.r.edge.bundles.counts();
    assert_eq!(counts.reverts.failed, 0, "no try failed: {counts:?}");
    assert!(events(&q.case.core, "recovery_unavailable").is_empty());
    let active = q.case.r.edge.active();
    assert!(active.bundles.get("big").is_none(), "big leaves with the revert");
    let s = active.bundles.get("s").cloned().unwrap();
    drop(active);
    assert_o_exactly(&s, &q.before, &q.so.head_blob.id, &q.t_id, "back at O");
    q.case.r.shutdown().await;
}

/// [`StuckQuery`] with a query that doesn't end: the revert waits one more deadline, no longer,
/// then stops (15:12) with nothing more undone, and raises `recovery_unavailable`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revert_short_by_what_a_stuck_query_pins_stops_after_one_more_deadline() {
    let q = StuckQuery::start().await;
    assert!(
        wait_until(T, || !events(&q.case.core, "recovery_unavailable").is_empty()).await,
        "{:#?}",
        q.case.r.edge.bundles.executed()
    );
    assert!(
        q.first.elapsed() >= 2 * STUCK_WAIT,
        "it waited `big`'s deadline and a whole one more"
    );
    let ev = events(&q.case.core, "recovery_unavailable");
    assert!(
        ev[0]["reason"]
            .as_str()
            .unwrap()
            .contains("over bundle_budget_mib"),
        "{ev:#?}"
    );
    let x = q.case.r.edge.bundles.executed();
    let undone = x.ran.iter().filter(|b| b[0].starts_with("revert")).count();
    assert_eq!(undone, 1, "only `big`'s undo: {x:#?}");
    assert_eq!(q.case.r.edge.bundles.counts().reverts.failed, 1);
    assert!(events(&q.case.core, "activation_reverted").is_empty());
    q.case.r.shutdown().await;
}

/// The targets (config and heads) of core's current object, as the edge keys its killed
/// attempts (#56).
fn targets_of(core: &MockCore) -> String {
    let manifest = core.with(|s| s.config.clone().unwrap());
    let f = picket_edge::convergence::Fetched::from_bytes(&manifest, None).unwrap();
    let t = f.targets.as_ref().unwrap();
    picket_edge::oom::target_key(&f.hash, &t.bundles, &t.verdict_sets)
}

/// Writes into the stopped edge's `state.json` that `kills` attempts on core's current targets
/// killed it; with `died`, also what a run that died mid-attempt on them leaves: the attempt
/// marked and systemd's note saying the unit was killed for memory.
fn seed_killed(d: &Dirs, core: &MockCore, kills: u32, died: bool, served: bool) {
    use picket_edge::oom::{AttemptMark, ExitNote, KilledAttempts, cause, note_exit};
    let key = targets_of(core);
    let (object, config) = core.with(|s| {
        let m = s.config.clone().unwrap();
        (picket_api::ids::object_id(&m), s.config_id.clone().unwrap())
    });
    let state = picket_edge::state::StateStore::load(&d.data.join("state.json")).unwrap();
    state
        .update(|s| {
            s.attempt = died.then(|| AttemptMark::now(&key, &object, &config, served));
            s.killed = (kills > 0).then(|| KilledAttempts {
                target: key.clone(),
                object: object.clone(),
                config: config.clone(),
                kills,
                cause: cause::OOM_KILL.into(),
                at: Timestamp::now(),
                served,
                version: picket_api::release_version().to_owned(),
            });
        })
        .unwrap();
    if died {
        let note = ExitNote {
            result: "oom-kill".into(),
            code: "killed".into(),
            status: "KILL".into(),
            at: None,
            version: picket_api::release_version().to_owned(),
            ready: None,
        };
        // As the unit's `ExecStopPost` writes it: with the release that ran.
        assert!(note_exit(&picket_edge::paths::DataLayout::new(&d.data), &note).unwrap());
    }
}

/// Stops `r` once `state.json` holds what the next start is to find (the running config, no
/// attempt, a kill for memory delivered), and moves `d` to a copy of its data directory. A test
/// edge's tasks outlive its stop, and each write of `state.json` saves the whole state: a late one
/// in the same directory would undo what the test writes there next.
async fn settle_and_stop(r: Running, d: &mut Dirs) {
    let edge = Arc::clone(&r.edge);
    assert!(
        wait_until(T, || {
            let st = edge.state.get();
            st.attempt.is_none()
                && st.oom_kill.as_ref().is_none_or(|o| o.delivered)
                && st.configs.first().map(|c| c.hash.as_str()) == edge.active().config_hash.as_deref()
        })
        .await,
        "settled: {:?}",
        edge.state.get()
    );
    r.shutdown().await;
    assert_eq!(
        edge.state.get().attempt,
        None,
        "a clean stop leaves no attempt marked"
    );
    let copy = tempfile::tempdir_in(d.data.parent().unwrap()).unwrap().keep();
    copy_tree(&d.data, &copy);
    d.data = copy;
}

/// Copies the files under `from`, which a stopped edge's last tasks may still write, into `to`.
fn copy_tree(from: &Path, to: &Path) {
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let t = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            std::fs::create_dir(&t).unwrap();
            copy_tree(&e.path(), &t);
        } else if let Err(err) = std::fs::copy(e.path(), &t) {
            // A temporary file renamed, or a file deleted, since the listing named it.
            assert_eq!(err.kind(), std::io::ErrorKind::NotFound, "{}", e.path().display());
        }
    }
}

/// An edge the kernel killed during an activation attempt (#56): the start after reports the
/// kill (`oom_killed`, `activation_failed` at stage `killed` naming the bundle whose head
/// changes, `retrying`), waits before trying the same targets again, runs that attempt step by
/// step, and ends the count once they run. After three such deaths it refuses those targets
/// (`blocked`) and keeps serving what it ran, until core sends others. Targets it already serves
/// aren't held, whatever the count says.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attempts_the_edge_dies_in_wait_run_step_by_step_and_are_refused_after_three() {
    use picket_api::session::ActivationState;
    let cfg = |up: &FakeUpstream, ids: &[(&str, String)]| plan_config(up, ids, &[], 256);
    let o = excepted("b", 1, 4_000, 4, 700);
    let t = excepted("b", 2, 4_000, 4, 700);
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let mut d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let wait = Duration::from_millis(1500);
    let tune = |d: &Dirs| {
        let mut t = tuning(d, true);
        t.bundles.step_by_step = false;
        t.convergence.killed_wait = wait;
        t
    };
    let o_id = publish(&core, &o.head, &o.blobs);
    let c1 = core.set_config(&cfg(&up, &[("b", o_id.clone())]));
    let r = start(&d, tune(&d)).await;
    wait_live(&r, &c1).await;
    settle_and_stop(r, &mut d).await;

    // Killed during the attempt on v2: its config is v1's, only bundle b's head changes.
    let t_id = publish(&core, &t.head, &t.blobs);
    let c2 = core.set_config(&cfg(&up, &[("b", t_id.clone())]));
    let config = core.config_id();
    seed_killed(&d, &core, 0, true, false);
    let started = std::time::Instant::now();
    let r = start(&d, tune(&d)).await;
    let st = r.edge.state.get();
    assert_eq!(st.attempt, None);
    let k = st.killed.clone().expect("the death is counted");
    assert_eq!(
        (k.kills, k.cause.as_str(), k.config.as_str()),
        (1, "oom_kill", config.as_str())
    );
    let o = st.oom_kill.clone().expect("the kill is recorded");
    assert_eq!(
        (o.source.as_str(), o.during.as_deref()),
        ("systemd", Some(config.as_str()))
    );
    assert!(!d.data.join("exit.json").exists(), "systemd's note is read once");
    let edge = Arc::clone(&r.edge);
    assert!(
        wait_until(T, || edge.conditions.snapshot().iter().any(|c| c.kind
            == "oom_killed"
            && c.detail.as_ref().is_some_and(|x| x["during"]
                == picket_api::ids::short_id(&config)
                && x["source"] == "systemd")))
        .await,
        "oom_killed is held: {:?}",
        edge.conditions.snapshot()
    );
    assert!(
        wait_until(T, || edge
            .state
            .get()
            .oom_kill
            .as_ref()
            .is_some_and(|o| o.delivered))
        .await,
        "core had a report carrying it"
    );
    assert!(
        wait_until(T, || edge.convergence.load().activation.as_ref().is_some_and(
            |a| a.state == ActivationState::Retrying
                && a.failure.as_ref().is_some_and(|f| f.stage == "killed"
                    && f.component == "bundle"
                    && f.id.as_deref() == Some("b")
                    && f.head.as_deref() == Some(t_id.as_str())
                    && f.attempts == 1
                    && f.retry_at.is_some()
                    && f.reason.contains("killed for want of memory"))
        ))
        .await,
        "{:?}",
        edge.convergence.load()
    );
    let failed = events_soon(&core, "activation_failed").await;
    assert!(
        failed.iter().any(|e| e["stage"] == "killed"
            && e["bundle"] == "b"
            && e["head"] == picket_api::ids::short_id(&t_id)),
        "the bundle whose head changes, so the alert lasts until it runs: {failed:?}"
    );
    wait_live(&r, &c2).await;
    assert!(started.elapsed() >= wait, "it waited before trying again");
    let x = r.edge.bundles.executed();
    assert_ne!(x.outcome, "at once", "{x:#?}");
    assert!(
        x.planned.len() > 1 && x.planned.iter().all(|b| b.len() == 1),
        "step by step: {x:#?}"
    );
    assert_eq!(x.ran, x.planned, "{x:#?}");
    wait_head(&r, "b", &t_id).await;
    assert!(
        wait_until(T, || edge.state.get().killed.is_none()).await,
        "the targets run: the count ends"
    );
    settle_and_stop(r, &mut d).await;

    // A third death on v3's targets: refused, and v2's head keeps serving.
    let t3 = excepted("b", 3, 4_000, 4, 700);
    let t3_id = publish(&core, &t3.head, &t3.blobs);
    let c3 = core.set_config(&cfg(&up, &[("b", t3_id.clone())]));
    seed_killed(&d, &core, 2, true, false);
    let r = start(&d, tune(&d)).await;
    let edge = Arc::clone(&r.edge);
    assert!(
        wait_until(T, || edge.convergence.load().activation.as_ref().is_some_and(
            |a| a.target.as_deref() == Some(c3.as_str())
                && a.state == ActivationState::Blocked
                && a.failure
                    .as_ref()
                    .is_some_and(|f| f.stage == "killed" && f.attempts == 3 && f.retry_at.is_none())
        ))
        .await,
        "{:?}",
        edge.convergence.load()
    );
    assert_eq!(edge.state.get().killed.as_ref().map(|k| k.kills), Some(3));
    tokio::time::sleep(wait * 2).await;
    wait_head(&r, "b", &t_id).await;
    assert_ne!(r.edge.bundles.executed().object, c3, "nothing of v3 was tried");
    // An object core can't serve in between, then v3 again: still refused (the refusal is the
    // count's, not the loop's memory of the object).
    let good = core.with(|s| s.config.clone());
    core.with(|s| s.config = Some(b"{\"config\": 7}".to_vec()));
    core.changed("bad");
    assert!(
        wait_until(T, || edge
            .convergence
            .load()
            .activation
            .as_ref()
            .and_then(|a| a.failure.as_ref())
            .is_some_and(|f| f.stage == "fetch"))
        .await,
        "{:?}",
        edge.convergence.load()
    );
    core.with(|s| s.config = good);
    core.changed(&c3);
    assert!(
        wait_until(T, || edge.convergence.load().activation.as_ref().is_some_and(
            |a| a.target.as_deref() == Some(c3.as_str())
                && a.state == ActivationState::Blocked
                && a.failure.as_ref().is_some_and(|f| f.stage == "killed")
        ))
        .await,
        "{:?}",
        edge.convergence.load()
    );
    tokio::time::sleep(wait).await;
    wait_head(&r, "b", &t_id).await;
    assert_ne!(
        r.edge.bundles.executed().object,
        c3,
        "still nothing of v3 was tried"
    );
    // Other targets from core: they run, and the count ends.
    let c4 = core.set_config(&cfg(&up, &[("b", o_id.clone())]));
    core.changed(&c4);
    wait_live(&r, &c4).await;
    wait_head(&r, "b", &o_id).await;
    assert!(wait_until(T, || edge.state.get().killed.is_none()).await);
    settle_and_stop(r, &mut d).await;

    // A count for targets the edge serves already (a kill after their config swap, or an older
    // release that ran them meanwhile): nothing is held, and the count ends. The kill for memory
    // was delivered: no start holds it again.
    seed_killed(&d, &core, 3, false, false);
    let r = start(&d, tune(&d)).await;
    let edge = Arc::clone(&r.edge);
    wait_live(&r, &c4).await;
    assert!(wait_until(T, || edge.state.get().killed.is_none()).await);
    assert!(
        wait_until(T, || edge
            .convergence
            .load()
            .activation
            .as_ref()
            .is_some_and(|a| a.state == ActivationState::Applied))
        .await,
        "{:?}",
        edge.convergence.load()
    );
    assert!(
        !edge.conditions.snapshot().iter().any(|c| c.kind == "oom_killed"),
        "{:?}",
        edge.conditions.snapshot()
    );
    settle_and_stop(r, &mut d).await;

    // Killed in an attempt that began with the targets served already (nothing was to change):
    // serving them says nothing about what kills it, so the death is counted and held as any.
    seed_killed(&d, &core, 0, true, true);
    let r = start(&d, tune(&d)).await;
    let edge = Arc::clone(&r.edge);
    assert!(
        wait_until(T, || edge.convergence.load().activation.as_ref().is_some_and(
            |a| a.state == ActivationState::Retrying
                && a.failure
                    .as_ref()
                    .is_some_and(|f| f.stage == "killed" && f.attempts == 1)
        ))
        .await,
        "{:?}",
        edge.convergence.load()
    );
    assert_eq!(
        edge.state.get().killed.as_ref().map(|k| (k.kills, k.served)),
        Some((1, true))
    );
    // After the wait the attempt runs, and the count ends.
    wait_live(&r, &c4).await;
    assert!(wait_until(T, || edge.state.get().killed.is_none()).await);
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gateway_uses_the_published_pattern_budget_without_raising_the_layer_limit() {
    use picket_bundle::compile::{BuildOptions, build};
    use picket_bundle::patterns::PatternAdmit;
    let mut compiled = compile(&["||parent.example^", "@@/^shop[0-9]+\\.parent\\.example$/"]);
    // A synthetic admission cost exercises the boundary with one small automaton.
    compiled.pattern_budget = 40 << 20;
    compiled.patterns[0].admit = PatternAdmit::Resident { cost: 25 << 20 };
    let opts = BuildOptions::new("b", picket_rules::matcher::BundlePurpose::Block);
    let built = build(&compiled, &opts).unwrap();
    let entry = built.head.overrides.as_ref().unwrap();
    assert_eq!(entry.pattern_cost, 25 << 20);
    assert!(picket_bundle::overrides::layer_fits(&[entry]).is_err());

    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let head = publish(&core, &built.head, &built.blobs);
    let cfg = core.set_config(&config(&up, json!({"b": head})));
    let r = start(&d, tuning(&d, true)).await;
    wait_live(&r, &cfg).await;
    wait_head(&r, "b", &head).await;
    assert!(blocked(&r, "parent.example").await);
    assert!(!blocked(&r, "shop1.parent.example").await);
    r.shutdown().await;
}

/// A config that fits and that the planner admits goes live when a verdict directory grows in the
/// same object as a bundle shrinks: the guard before a step doesn't count the larger directory
/// beside the bundle that has yet to shrink.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_directory_that_grows_as_a_bundle_shrinks_is_not_refused() {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let generation = "0123456789abcdef";
    let set = |n: usize| {
        let mut x = 1u64;
        let mut hex = || {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            format!("{:016x}", x)
        };
        let fixed = ["c".repeat(63), "c".repeat(63), "c".repeat(63)].join(".");
        let names: Vec<String> = (0..n)
            .map(|_| format!("{fixed}.{}{}.example", hex(), hex()))
            .collect();
        let records: Vec<(&str, VerdictKind)> =
            names.iter().map(|n| (n.as_str(), VerdictKind::Clean)).collect();
        verdict_set("vp", generation, &records)
    };
    let (v1h, v1s) = set(8);
    let (v2h, v2s) = set(60_000);
    let (d1, d2) = (v1h.manifest.base_idx.size, v2h.manifest.base_idx.size);
    let lines = |n: usize| -> Vec<String> {
        let mut x: u64 = 99;
        (0..n)
            .map(|i| {
                x = x
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                format!("||filler{i}-{:012x}.example^", x >> 16)
            })
            .collect()
    };
    let sharded = |name: &str, l: &[String]| {
        build_sharded(
            name,
            &l.iter().map(String::as_str).collect::<Vec<_>>(),
            None,
            1 << 20,
        )
    };
    // Bundle a changes a little; bundle z, after it in the config's order, loses its lists.
    let a1 = sharded("a", &["||a1.example^".to_owned()]);
    let a2 = sharded("a", &["||a1.example^".to_owned(), "||a2.example^".to_owned()]);
    let z2 = sharded("z", &["||z.example^".to_owned()]);
    let (am1, am2, zm2) = (
        hinted_bytes(&a1.head),
        hinted_bytes(&a2.head),
        hinted_bytes(&z2.head),
    );
    let (_, ascratch, amargin) = picket_edge::bundles::plan::whole_cost(&a2.head, true);
    let budget: u64 = 1 << 20;
    // z beside the new a and the new directory is over the budget, though a's step itself fits.
    let lo = budget - d2 - am2;
    let hi = budget - (am1 + d1 + am2 + ascratch + amargin);
    assert!(
        lo + (32 << 10) < hi,
        "room between {lo} and {hi}: directories {d1} and {d2}"
    );
    let target = lo + (hi - lo) / 2;
    let mut n = 20_000usize;
    let mut built = None;
    for _ in 0..8 {
        let b = sharded("z", &lines(n));
        let m = hinted_bytes(&b.head);
        if m > lo + (8 << 10) && m + (8 << 10) <= hi {
            built = Some(b);
            break;
        }
        n = usize::try_from(u64::try_from(n).unwrap() * target / m.max(1))
            .unwrap()
            .max(1);
    }
    let z1 = built.expect("a bundle between the two bounds");
    let zm1 = hinted_bytes(&z1.head);
    assert!(am2 + zm2 + d2 + d1 < budget / 2, "the target fits easily");
    let cfg = |a: &str, z: &str, v: &str| {
        let mut c = lookup_config(&up, json!({"vp": v}));
        c["bundles"] = json!({"a": a, "z": z});
        c["profiles"]["default"]["block"] = json!(["a", "z"]);
        c["memory"] = json!({"bundle_budget_mib": 1, "overlay_budget_mib": 4});
        c
    };
    let ids = [
        publish(&core, &a1.head, &a1.blobs),
        publish(&core, &z1.head, &z1.blobs),
        publish_set(&core, &v1h, &v1s),
    ];
    let cfg1 = core.set_config(&cfg(&ids[0], &ids[1], &ids[2]));
    let (_module, reg) = scripted();
    let mut t = tuning(&d, true);
    t.lookup_registry = Some(reg);
    let r = start(&d, t).await;
    wait_live(&r, &cfg1).await;
    let refused = || {
        let failed = events(&core, "activation_failed");
        failed.into_iter().find(|e| e["stage"] == "budget")
    };
    assert_eq!(
        refused(),
        None,
        "the first config: a {am1}, z {zm1}, directory {d1}"
    );

    let ids = [
        publish(&core, &a2.head, &a2.blobs),
        publish(&core, &z2.head, &z2.blobs),
        publish_set(&core, &v2h, &v2s),
    ];
    let cfg2 = core.set_config(&cfg(&ids[0], &ids[1], &ids[2]));
    core.changed(&cfg2);
    let edge = Arc::clone(&r.edge);
    assert!(
        wait_until(T, || crate::support::live(&edge, &cfg2) || refused().is_some()).await,
        "neither live nor refused"
    );
    assert_eq!(
        refused(),
        None,
        "a {am1} -> {am2}, z {zm1} -> {zm2}, directory {d1} -> {d2}, budget {budget}; plan {:#?}",
        r.edge.bundles.executed()
    );
    assert!(crate::support::live(&edge, &cfg2));
    assert!(blocked(&r, "a2.example").await && blocked(&r, "z.example").await);
    r.shutdown().await;
}
