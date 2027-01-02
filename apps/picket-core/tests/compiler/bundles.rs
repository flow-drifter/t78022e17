//! The bundle compiler end to end (build-and-test.md §5 rows "AdGuard parity", "Bundles", "Hot and
//! cold parts", "Compile alerts", "Warn bundles"; bundles.md §1–§7): manual feeds through the real
//! ingest, builds in the heavy lane, versions in core's blob store loaded with picket-bundle's
//! reader, and decisions compared with picket-rules' reference matcher.

use crate::common;

use std::collections::{BTreeMap, BTreeSet};

use common::bundles::*;
use common::{Core, start_core};
use picket_core::compiler::BuildEvent;
use picket_core::compiler::guard::{cancel_key, psl_private_key, unsupported_key};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

async fn core() -> Core {
    start_core(Some(json!({"web": {"tls": "off"}}))).await
}

/// One group of the parity corpus (fixtures/rules/parity-corpus.txt).
struct Group {
    title: String,
    rules: Vec<String>,
    queries: Vec<Q>,
}

fn tokens(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    for c in s.chars() {
        match c {
            '"' => quoted = !quoted,
            c if c.is_whitespace() && !quoted => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn query(target: &str, is_ip: bool, opts: &[String]) -> Q {
    let mut q = if is_ip { Q::ip(target) } else { Q::name(target) };
    for o in opts {
        let Some((k, v)) = o.split_once('=') else { continue };
        match k {
            "qtype" => q.qtype = picket_rules::rrtype::parse_rr_type(v).unwrap(),
            "ip" => q.client_ip = Some(v.parse().unwrap()),
            "client" => q.client = Some(v.to_string()),
            "tags" => q.tags = v.split(',').map(String::from).collect(),
            _ => {}
        }
    }
    q
}

fn corpus() -> Vec<Group> {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/rules/parity-corpus.txt"
    ))
    .unwrap();
    let mut out: Vec<Group> = Vec::new();
    for raw in text.lines() {
        if raw.trim().is_empty() || raw.starts_with('#') {
            continue;
        }
        if let Some(t) = raw.strip_prefix("= ") {
            out.push(Group {
                title: t.to_string(),
                rules: vec![],
                queries: vec![],
            });
            continue;
        }
        if let Some(m) = raw.strip_prefix("m ") {
            let parts: Vec<&str> = m.split(" ~~").collect();
            let mut g = Group {
                title: format!("matrix {}", parts[0].trim()),
                rules: vec![parts[0].trim().to_string()],
                queries: vec![],
            };
            for names in &parts[1..] {
                for t in names.split_whitespace() {
                    g.queries
                        .push(query(t, t.parse::<std::net::IpAddr>().is_ok(), &[]));
                }
            }
            out.push(g);
            continue;
        }
        let g = out.last_mut().unwrap();
        if let Some(r) = raw.strip_prefix("r ") {
            g.rules.push(r.to_string());
            continue;
        }
        let (is_ip, rest) = match (raw.strip_prefix("e "), raw.strip_prefix("i ")) {
            (Some(r), _) => (false, r),
            (_, Some(r)) => (true, r),
            _ => panic!("unknown corpus line {raw:?}"),
        };
        let t = tokens(rest);
        g.queries.push(query(&t[0], is_ip, &t[2..]));
    }
    out
}

/// Each name with its parent, a child and the other address type.
fn widen(qs: &[Q]) -> Vec<Q> {
    let mut out = qs.to_vec();
    for q in qs {
        if let Some(n) = &q.name {
            if let Some((_, p)) = n.split_once('.') {
                let mut x = q.clone();
                x.name = Some(p.to_string());
                out.push(x);
            }
            let mut x = q.clone();
            x.name = Some(format!("zz.{n}"));
            out.push(x);
            let mut x = q.clone();
            x.qtype = if q.qtype == 28 { 1 } else { 28 };
            out.push(x);
        }
    }
    out
}

/// AdGuard parity end to end: every group of the parity corpus goes in a list of its own, through
/// ingest and a build, into a published version; that version, loaded with picket-bundle's reader,
/// decides every query (and its neighbours) as picket-rules' reference matcher does over the same
/// stored rules. Each group builds twice: all hot in one shard, and as a cold-tier bundle in shards
/// of two keys (cold stage, sharding, pruning across parts).
///
/// Each part takes every n-th group to a core of its own, `n` being the number of parts: core does more
/// for each build the more feeds and bundles it has, so all groups in one core take several times the work.
macro_rules! parity_corpus {
    ($($part:ident),* $(,)?) => {
        mod parity_corpus {
            const PARTS: &[&str] = &[$(stringify!($part)),*];
            $(
                #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
                async fn $part() {
                    let part = PARTS.iter().position(|p| *p == stringify!($part)).unwrap();
                    super::parity_corpus_part(part, PARTS.len()).await;
                }
            )*
        }
    };
}

parity_corpus!(part_1, part_2, part_3, part_4, part_5, part_6, part_7, part_8);

async fn parity_corpus_part(part: usize, parts: usize) {
    // Downloaded: a manual feed would refuse the exceptions a block can't carry.
    let lists = Lists::start().await;
    let c = lists.core().await;
    let groups = corpus();
    assert!(groups.len() > 50, "the corpus is there");
    let own = || groups.iter().enumerate().skip(part).step_by(parts);
    for (i, g) in own() {
        let f = format!("p{i}");
        lists.set(&c, &f, &format!("{}\n", g.rules.join("\n"))).await;
        put_entity(
            &c,
            "bundles",
            &f,
            json!({"id": f, "name": f, "feeds": [{"feed": f}], "max_shard_keys": 0}),
        )
        .await;
        let cold = format!("pc{i}");
        put_entity(
            &c,
            "bundles",
            &cold,
            json!({"id": cold, "name": cold, "feeds": [{"feed": f, "tier": "cold"}], "max_shard_keys": 2}),
        )
        .await;
    }
    let mut failures = Vec::new();
    let (mut checked, mut cold_parts, mut decided) = (0usize, 0usize, 0usize);
    for (i, g) in own() {
        for b in [format!("p{i}"), format!("pc{i}")] {
            let head = build(&c, &b)
                .await
                .unwrap_or_else(|| panic!("[{}] {b}: no published head", g.title));
            let (bundle, pages, h) = load(&c, &head);
            cold_parts += usize::from(!h.cold_shards.is_empty());
            let reference = reference(&c, &b).await;
            for q in widen(&g.queries) {
                let got = decide(&bundle, &pages, &q);
                let want = decide_ref(&reference, &q);
                checked += 1;
                decided += usize::from(got != "none");
                if got != want {
                    failures.push(format!(
                        "[{}] {b} rules={:?} {q:?}: published={got} reference={want}",
                        g.title, g.rules
                    ));
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} mismatches:\n{}",
        failures.len(),
        failures.join("\n")
    );
    assert!(
        checked > 100 && decided > 50,
        "{checked} checked, {decided} decided"
    );
    assert!(cold_parts > 1, "cold parts exercised: {cold_parts}");
}

fn probes() -> Vec<Q> {
    let mut v = Vec::new();
    for n in [
        "d.example",
        "sub.d.example",
        "a.sub.d.example",
        "e.example",
        "sub.e.example",
        "keep.example",
        "gone.example",
        "moved.example",
        "back.example",
        "cold.example",
        "x.cold.example",
        "rw.example",
        "tracker.example",
        "ads1.example",
        "new.example",
        "n1.example",
        "n2.example",
        "n3.example",
        "n4.example",
        "n5.example",
        "n6.example",
        "n7.example",
        "x.n7.example",
        "1.2.3.4",
    ] {
        let mut q = Q::name(n);
        v.push(q.clone());
        q.qtype = 28;
        v.push(q);
    }
    for ip in [
        "1.2.3.4",
        "1.2.3.5",
        "10.0.0.1",
        "10.1.0.1",
        "10.2.0.9",
        "45.12.3.4",
        "2001:db8::1",
        "2001:db8::5",
    ] {
        v.push(Q::ip(ip));
    }
    v
}

/// Decisions of a published head over the probe set.
fn decisions(c: &Core, head: &str) -> BTreeMap<String, String> {
    let (b, pages, _) = load(c, head);
    probes()
        .iter()
        .map(|q| (format!("{q:?}"), decide(&b, &pages, q)))
        .collect()
}

/// A bundle's key-set files as its row names them.
pub(super) async fn key_files(c: &Core, bundle: &str) -> Vec<picket_core::store::keys::FileRow> {
    let b = bundle.to_string();
    c.state
        .db
        .read(move |db| picket_core::store::keys::row(db, &b))
        .await
        .unwrap()
        .map(|r| r.files)
        .unwrap_or_default()
}

/// Lead review notes 2 and 3 (decision 0060 §8): what the key set of a bundle of a large address
/// feed holds, what a routine build of it writes, and how often that build reads the whole head.
/// The run file is written whole by every build that changes an address; the numbers are in
/// 0060 and the bounds keep them there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_routine_build_of_a_large_address_feed_writes_a_bounded_amount() {
    let c = core().await;
    manual_feed(&c, "ips", json!({"format": "plain"})).await;
    put_entity(
        &c,
        "bundles",
        "addr",
        json!({"id": "addr", "name": "addr", "feeds": [{"feed": "ips"}]}),
    )
    .await;
    let n: usize = std::env::var("PICKET_TEST_ADDRESSES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100_000);
    // Addresses 256 apart: no two make one run.
    let addr = |i: usize| format!("{}.{}.{}.7\n", 10 + i / 65_536, i / 256 % 256, i % 256);
    save(&c, "ips", &(0..n).map(addr).collect::<String>()).await;
    build(&c, "addr").await.unwrap();
    let first = key_files(&c, "addr").await;
    let runs = first
        .iter()
        .find(|f| f.kind == "runs")
        .expect("a run file")
        .clone();
    assert_eq!(runs.records, n as u64, "one run per address");

    // A routine run: fifty addresses go, fifty come.
    save(&c, "ips", &(50..n + 50).map(addr).collect::<String>()).await;
    let reg = c.state.keys.registry().clone();
    let passes = reg.passes();
    build(&c, "addr").await.unwrap();
    let passes = reg.passes() - passes;
    let second = key_files(&c, "addr").await;
    let written: u64 = second
        .iter()
        .filter(|f| !first.iter().any(|g| g.file == f.file))
        .map(|f| f.bytes)
        .sum();
    let runs_after = second.iter().find(|f| f.kind == "runs").unwrap();
    eprintln!(
        "{n} addresses: run file {} bytes ({:.1} per run); the routine build wrote {written} bytes in {:?}, {passes} passes over the head",
        runs.bytes,
        runs.bytes as f64 / n as f64,
        second
            .iter()
            .filter(|f| !first.iter().any(|g| g.file == f.file))
            .map(|f| (&f.kind, f.bytes))
            .collect::<Vec<_>>(),
    );
    assert_eq!(runs_after.records, n as u64);
    assert!(runs.bytes < 12 * n as u64, "{} bytes for {n} runs", runs.bytes);
    assert!(written <= runs_after.bytes + 64 * 1024, "{written} bytes written");
    assert!(passes <= 1, "{passes} passes over the head");
}

/// Incremental builds equal builds from scratch (build-and-test.md §5 "Bundles", "Hot and cold
/// parts"; bundles.md §2): across additions, removals, tier moves, IP runs that split and merge,
/// shards that split, a pruned parent/child pair, and a chain of three versions, an incremental
/// head (deltas on its bases) decides every probe as a fresh build over the same entries.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn incremental_builds_equal_builds_from_scratch() {
    let c = core().await;
    manual_feed(&c, "hotf", json!({})).await;
    manual_feed(&c, "coldf", json!({})).await;
    manual_feed(&c, "ipf", json!({"format": "plain"})).await;
    let def = |id: &str| {
        json!({"id": id, "name": id, "max_shard_keys": 3,
               "feeds": [{"feed": "hotf"}, {"feed": "coldf", "tier": "cold"}, {"feed": "ipf"}]})
    };
    put_entity(&c, "bundles", "inc", def("inc")).await;
    let v1_hot = "||d.example^\n||sub.d.example^\n||keep.example^\n||gone.example^\n||rw.example^$dnsrewrite=1.2.3.4\n\
                  ||tracker.example^$dnstype=AAAA\n||1.2.3.4^\n@@||10.0.0.1^\n||ads*.example^\n\
                  ||e.example^\n@@|e.example^\n||sub.e.example^\n@@|sub.e.example^\n";
    let v1_cold = "||cold.example^\n||back.example^\n||moved.example^\n";
    save(&c, "hotf", v1_hot).await;
    save(&c, "coldf", v1_cold).await;
    save(&c, "ipf", "10.0.0.0/8\n").await;
    let h1 = build(&c, "inc").await.unwrap();
    // v2: removes ||d^ (sub.d still blocks: its pruned key comes back), drops `gone`, moves
    // `back` hot (now in the hot feed too) and `moved` cold (left only in the cold feed), changes
    // a rewrite and the IP rules (a run splits), adds names that split shards.
    let v2_hot = "||sub.d.example^\n||keep.example^\n||back.example^\n||rw.example^$dnsrewrite=1.2.3.5\n\
                  ||tracker.example^$dnstype=AAAA\n@@||1.2.3.4^\n@@||10.1.0.1^\n||45.12.3.4^\n||2001:db8::1^\n\
                  ||ads*.example^\n/^x\\./\n||new.example^\n||n1.example^\n||n2.example^\n||n3.example^\n||n4.example^\n\
                  ||e.example^\n@@|e.example^\n||sub.e.example^\n@@|sub.e.example^\n";
    save(&c, "hotf", v2_hot).await;
    save(&c, "ipf", "10.0.0.0/8\n2001:db8::/32\n").await;
    let h2 = build(&c, "inc").await.unwrap();
    assert_ne!(h1, h2);
    check_hints(&c, &h1);
    check_hints(&c, &h2);
    let (_, _, head2) = load(&c, &h2);
    assert!(
        head2
            .shards
            .iter()
            .chain(head2.cold_shards.iter())
            .any(|s| !s.deltas.is_empty())
            || head2.ip_shards.iter().any(|s| !s.deltas.is_empty()),
        "an incremental head carries deltas"
    );
    // A fresh bundle over the same entries.
    put_entity(&c, "bundles", "inc-fresh", def("inc-fresh")).await;
    let f2 = build(&c, "inc-fresh").await.unwrap();
    let (a, b) = (decisions(&c, &h2), decisions(&c, &f2));
    assert_eq!(a, b, "v2: incremental == fresh");
    // The bundles.md rows.
    assert_eq!(
        a[&format!("{:?}", Q::name("sub.d.example"))],
        "block",
        "a run removing ||d^ still blocks sub.d"
    );
    assert_eq!(a[&format!("{:?}", Q::name("d.example"))], "none");
    assert_eq!(
        a[&format!("{:?}", Q::name("sub.e.example"))],
        "none",
        "||d^ + @@|d^ + ||sub.d^ + @@|sub.d^ exempts sub.d"
    );
    assert_eq!(
        a[&format!("{:?}", Q::ip("10.1.0.1"))],
        "block",
        "another feed's range"
    );
    // Moves: `back` is hot now, `moved` cold.
    let (bb, pages, _) = load(&c, &h2);
    let detail = |n: &str| {
        let labels: Vec<&[u8]> = n.split('.').map(str::as_bytes).collect();
        bb.lookup_labels_full(
            &labels,
            &picket_rules::QueryCtx {
                qtype: 1,
                ..Default::default()
            },
            &pages,
        )
    };
    assert!(!detail("back.example").reason.unwrap().cold, "moved hot");
    assert!(detail("moved.example").reason.unwrap().cold, "stays cold");
    // v3 on top: a chain of two deltas, removals across shards, the cold feed emptied.
    save(
        &c,
        "hotf",
        "||keep.example^\n||n5.example^\n||n6.example^\n||n7.example^\n||1.2.3.5^\n",
    )
    .await;
    save(&c, "coldf", "||cold.example^\n").await;
    save(&c, "ipf", "10.2.0.0/16\n").await;
    let h3 = build(&c, "inc").await.unwrap();
    let f3 = build(&c, "inc-fresh").await.unwrap();
    assert_eq!(decisions(&c, &h3), decisions(&c, &f3), "v3: incremental == fresh");
    for h in [&f2, &h3, &f3] {
        check_hints(&c, h);
    }
    // Every build that changed something is a version (the configuration watch may add one for
    // the new bundle before its feeds had runs).
    let (_, v) = get(&c, "/bundles/inc/versions").await;
    assert!(v["items"].as_array().unwrap().len() >= 3, "{v}");
    assert_eq!(v["items"][0]["head"], h3);
    assert_eq!(v["items"][0]["current"], true);
    // The materialised state equals the fresh bundle's (keys, parts and flags).
    assert_eq!(materialised(&c, "inc"), materialised(&c, "inc-fresh"));
}

/// #153 §5.1, §5.5: a head's `ram` hints equal what the edge's reader builds, part by part, at
/// boundary sizes: one entry, the overlay table's first capacity step (8 slots hold 6 entries),
/// overwrites and deletes (each key one entry however the chain treats it), and IP runs cut by a
/// delete inside them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn heads_hint_what_the_edge_builds_at_boundary_sizes() {
    let c = core().await;
    manual_feed(&c, "hf", json!({})).await;
    manual_feed(&c, "cf", json!({})).await;
    manual_feed(&c, "ipf", json!({"format": "plain"})).await;
    put_entity(
        &c,
        "bundles",
        "hint",
        json!({"id": "hint", "name": "hint", "max_shard_keys": 1000,
               "feeds": [{"feed": "hf"}, {"feed": "cf", "tier": "cold"}, {"feed": "ipf"}]}),
    )
    .await;
    let names = |r: std::ops::Range<u32>| -> String { r.map(|i| format!("||h{i}.example^\n")).collect() };
    save(&c, "hf", &names(0..20)).await;
    save(&c, "cf", "||c0.example^\n||c1.example^\n").await;
    save(&c, "ipf", "10.0.0.0/8\n2001:db8::/32\n").await;
    let mut heads = vec![build(&c, "hint").await.unwrap()];
    let steps: [(String, &str, &str); 4] = [
        (
            names(0..21),
            "||c0.example^\n||c1.example^\n||c2.example^\n",
            "10.0.0.0/8\n2001:db8::/32\n",
        ),
        (names(2..28), "||c1.example^\n", "10.0.0.0/9\n2001:db8::/33\n"),
        (
            format!("{}||h0.example^$important\n", names(4..28)),
            "||c1.example^\n||c3.example^\n",
            "10.0.0.0/10\n10.128.0.0/9\n",
        ),
        (names(0..1), "", "10.1.0.0/16\n"),
    ];
    for (hot, cold, ip) in steps {
        save(&c, "hf", &hot).await;
        save(&c, "cf", cold).await;
        save(&c, "ipf", ip).await;
        heads.push(build(&c, "hint").await.unwrap());
    }
    for h in &heads {
        check_hints(&c, h);
    }
}

/// #2265: a build that adds a delta reads none of the chain's earlier ones, which it knows from the
/// build before, and still says exactly what an edge holds. A core that starts again reads them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_update_reads_none_of_the_earlier_deltas() {
    use picket_bundle::alloc::{ip_shard_cost, shard_cost};
    use picket_bundle::compile::BlobSource;
    let mut c = core().await;
    for (id, def) in [
        ("hf", json!({})),
        ("cf", json!({})),
        ("ipf", json!({"format": "plain"})),
    ] {
        manual_feed(&c, id, def).await;
    }
    let feeds = json!([{"feed": "hf"}, {"feed": "cf", "tier": "cold"}, {"feed": "ipf"}]);
    put_entity(
        &c,
        "bundles",
        "chain",
        json!({"id": "chain", "name": "chain", "feeds": feeds}),
    )
    .await;
    // The build of the new bundle, whose feeds are still empty, comes first.
    common::idle(&c).await;
    // Of each part some entries stay, one goes, one comes, and one that went comes back.
    let update = async |c: &Core, i: u32| {
        let names = |p: &str| -> String {
            let own = (i..i + 60)
                .map(|n| format!("||{p}{n}.example^\n"))
                .collect::<String>();
            own + if i.is_multiple_of(2) {
                "||back.example^\n"
            } else {
                ""
            }
        };
        save(c, "hf", &names("h")).await;
        save(c, "cf", &names("c")).await;
        let ips: String = (i..i + 60).map(|n| format!("192.0.2.{}\n", 2 * n)).collect();
        save(c, "ipf", &ips).await;
        build(c, "chain").await
    };
    // The chains' lengths, hot, cold and IP, and their deltas.
    let chains = |c: &Core, head: &str| -> (Vec<usize>, Vec<String>) {
        let h = load(c, head).2;
        let keys = h.shards.iter().chain(&h.cold_shards).map(|s| &s.deltas);
        let of: Vec<_> = keys.chain(h.ip_shards.iter().map(|s| &s.deltas)).collect();
        let lengths = of.iter().map(|d| d.len()).collect();
        (
            lengths,
            of.into_iter().flatten().map(|d| d.blake3.clone()).collect(),
        )
    };
    let check = |c: &Core, head: &str| {
        check_hints(c, head);
        let (blobs, h) = (DirBlobs(c.dir.path().to_path_buf()), load(c, head).2);
        for s in h.shards.iter().chain(&h.cold_shards) {
            let want = shard_cost(s, &|id| blobs.blob(id)).unwrap();
            assert_eq!((s.ram, s.scratch), (want.ram, want.scratch), "shard {}", s.shard);
        }
        for s in &h.ip_shards {
            let want = ip_shard_cost(s, &|id| blobs.blob(id)).unwrap();
            assert_eq!(
                (s.ram, s.scratch),
                (want.ram, want.scratch),
                "ip shard {}",
                s.ip_shard
            );
        }
    };
    let away = |c: &Core, id: &str| {
        let at = picket_core::blobs::path(c.dir.path(), id).unwrap();
        (at.with_extension("away"), at)
    };
    let mut head = update(&c, 0).await.unwrap();
    for i in 1..=8 {
        let (lengths, earlier) = chains(&c, &head);
        let n = i as usize;
        assert_eq!(lengths, [n, n - 1, n - 1]);
        // The first build after a start needs them.
        if i != 5 {
            for (aside, at) in earlier.iter().map(|id| away(&c, id)) {
                std::fs::rename(at, aside).unwrap();
            }
        }
        head = update(&c, i).await.unwrap();
        if i != 5 {
            for (aside, at) in earlier.iter().map(|id| away(&c, id)) {
                std::fs::rename(aside, at).unwrap();
            }
        }
        check(&c, &head);
        if i == 4 {
            c.stop.cancel();
            let dir = tempfile::tempdir().unwrap();
            common::snapshot_dir(c.dir.path(), dir.path());
            c = common::start_core_in(dir, c.init.clone(), picket_core::run::StartOptions::default()).await;
        }
    }
    assert_eq!(chains(&c, &head).0, [9, 8, 8]);
}

/// The answer rules' stored orders in a head's `rich.json`: each object with a `dnsrewrite`,
/// with its `order` (#153 §6.6).
fn answer_orders(c: &Core, head: &picket_bundle::Head) -> Vec<String> {
    use picket_bundle::compile::BlobSource;
    fn walk(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::Object(m) => {
                if m.get("dnsrewrite").is_some_and(|d| !d.is_null()) {
                    out.push(format!(
                        "{} {}",
                        m["dnsrewrite"],
                        m.get("order").unwrap_or(&Value::Null)
                    ));
                }
                m.values().for_each(|x| walk(x, out));
            }
            Value::Array(a) => a.iter().for_each(|x| walk(x, out)),
            _ => {}
        }
    }
    let id = head.segment(picket_bundle::head::RICH).unwrap();
    let bytes = DirBlobs(c.dir.path().to_path_buf()).blob(id).unwrap();
    let mut out = Vec::new();
    walk(&serde_json::from_slice(&bytes).unwrap(), &mut out);
    out.sort();
    out.dedup();
    out
}

/// The parts of a head #153 §6.6 adds: its `overrides` entry, `answers_digest` and `has_answers`.
fn layer_fields(h: &picket_bundle::Head) -> (Option<picket_bundle::overrides::OverridesRef>, String, bool) {
    (h.overrides.clone(), h.answers_digest.clone(), h.has_answers)
}

/// A core head's `overrides.bin`, `answers_digest` and `has_answers` equal those of picket-bundle's
/// reference compile of the same rules, from the side index in an incremental build as from every
/// key in a fresh one. A scope bundle holds the overrides, a block bundle over the same rules
/// without their exceptions the answers. A block-only edit (rules added between overlapping
/// rewrites, whose orders are urlfilter's exact filing) leaves the overrides, the digest and the
/// rewrites' stored orders; an allow edit moves only the overrides, an answer edit only the digest.
/// A head without its side index builds fresh, with the same result.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn overrides_and_answers_follow_the_reference_across_builds() {
    let c = core().await;
    c.state.compiler.set_order_rows(Some(7));
    manual_feed(&c, "ovf", json!({})).await;
    manual_feed(&c, "ovr", json!({})).await;
    manual_feed(&c, "ovp", json!({"format": "plain"})).await;
    for (id, purpose, feed) in [("ov", "lookup_scope", "ovf"), ("an", "block", "ovr")] {
        let feeds = json!([{"feed": feed}, {"feed": "ovp"}]);
        let def = json!({"id": id, "name": id, "purpose": purpose, "feeds": feeds});
        put_entity(&c, "bundles", id, def).await;
    }
    // The test's own builds only: one that a save sets off could come right after step 5 takes the side
    // index away, and build it again.
    let _no_other = c.state.feeds.dirty().suppress_dispatch();
    let rules = |blocks: &str, allow: &str, answer: &str| {
        format!(
            "||ads.example^\n@@||ok.ads.example^\n||imp.example^\n@@||imp.example^$important\n\
             @@||kid.example^$client=kid\n@@/^banner[0-9]\\./\n@@||192.0.2.7^\n{allow}\
             ||rw.example^$dnsrewrite={answer}\n{blocks}||www.rw.example^$dnsrewrite=NOERROR;CNAME;target.example\n\
             {blocks}*.rw.example^$dnsrewrite=5.6.7.8\n||x.example^\n"
        )
    };
    let store = async |text: &str| {
        save(&c, "ovf", text).await;
        let blocks: String = text
            .split_inclusive('\n')
            .filter(|l| !l.starts_with("@@"))
            .collect();
        save(&c, "ovr", &blocks).await;
    };
    save(&c, "ovp", "192.0.2.0/24\n198.51.100.7\n").await;
    // Both bundles' heads, each checked against the reference compile.
    let heads = async |step: &str| {
        let mut out = Vec::new();
        for id in ["ov", "an"] {
            let h = build(&c, id).await.unwrap();
            check_hints(&c, &h);
            let h = load(&c, &h).2;
            let want = layer_fields(&reference_head(&c, id).await);
            assert_eq!(layer_fields(&h), want, "{step}: {id}");
            out.push(h);
        }
        let an = out.pop().unwrap();
        (out.pop().unwrap(), an)
    };
    let stats = async |id: &str| get(&c, &format!("/bundles/{id}/status")).await.1["stats"].clone();
    // 1. A fresh build.
    store(&rules("", "", "1.2.3.4")).await;
    let (o1, a1) = heads("fresh").await;
    assert!(a1.has_answers);
    assert!(o1.overrides.is_some());
    assert_eq!(stats("an").await["exact_rewrite_order"], true);
    assert_eq!(
        stats("ov").await["overrides_bytes"],
        o1.overrides.as_ref().unwrap().ram
    );
    // 2. Block-only edits, between the rewrites too.
    let more = rules("||b1.example^\n||b2.example^\n", "", "1.2.3.4");
    store(&format!("||first.example^\n{more}")).await;
    let (o2, a2) = heads("a block-only edit").await;
    assert_eq!(layer_fields(&o2), layer_fields(&o1));
    assert_eq!(layer_fields(&a2), layer_fields(&a1));
    assert_eq!(answer_orders(&c, &a2), answer_orders(&c, &a1));
    for id in ["ov", "an"] {
        assert_eq!(stats(id).await["mode"], "incremental", "{id}");
    }
    // 3. An allow edit: only the overrides move.
    store(&rules("||b1.example^\n", "@@||ok2.example^\n", "1.2.3.4")).await;
    let (o3, a3) = heads("an allow edit").await;
    assert_ne!(o3.overrides, o1.overrides);
    assert_eq!(a3.answers_digest, a1.answers_digest);
    // 4. An answer edit: only the digest moves.
    store(&rules("||b1.example^\n", "@@||ok2.example^\n", "1.2.3.5")).await;
    let (o4, a4) = heads("an answer edit").await;
    assert_eq!(o4.overrides, o3.overrides);
    assert_ne!(a4.answers_digest, a3.answers_digest);
    // 5. Without its side index the next build is a fresh one, with the same result.
    c.state
        .db
        .write(|db| {
            db.execute(
                "UPDATE bundle_builds SET state_json = json_remove(state_json, '$.override_index') WHERE bundle_id = 'ov'",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    store(&rules("||b3.example^\n", "@@||ok2.example^\n", "1.2.3.5")).await;
    let (o5, a5) = heads("no side index").await;
    assert_eq!(stats("ov").await["mode"], "fresh");
    assert_eq!(layer_fields(&o5), layer_fields(&o4));
    assert_eq!(layer_fields(&a5), layer_fields(&a4));
    // 6. No answer left: `has_answers` goes; the exceptions stay.
    store("||ads.example^\n@@||ok.ads.example^\n@@||ok2.example^\n@@||kid.example^$client=kid\n").await;
    let (o6, a6) = heads("no answer").await;
    assert!(!a6.has_answers);
    assert!(o6.overrides.is_some());
}

/// #1589: a `$badfilter` rule that carries `$dnsrewrite` answers as a rewrite at its target's key,
/// with a stored order. Edits elsewhere that move that order (rewrites added before it, which
/// turn on urlfilter's exact filing; rewrites removed again) recompile its domain key in an
/// incremental build, so its name-key and IP-shard copies carry the order picket-bundle's
/// reference compile gives them (with exact filing) or a build from scratch does (without), and
/// decide as the reference matcher does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn badfilter_rewrite_orders_follow_incremental_builds() {
    let c = core().await;
    c.state.compiler.set_order_rows(Some(7));
    manual_feed(&c, "bfa", json!({})).await;
    manual_feed(&c, "bfb", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "bfr",
        json!({"id": "bfr", "name": "bfr", "feeds": [{"feed": "bfa"}, {"feed": "bfb"}]}),
    )
    .await;
    save(
        &c,
        "bfb",
        "||192.0.2.1^$badfilter,dnsrewrite=NOERROR;A;198.51.100.1\n||192.0.2.1^\n||x.example^\n",
    )
    .await;
    let queries = [
        Q::ip("192.0.2.1"),
        Q::name("192.0.2.1"),
        Q::name("rw.example"),
        Q::name("x.example"),
        Q::name("pad.example"),
    ];
    // The build's mode and exact filing; with exact filing, the reference compile's answers (the
    // stored orders of both copies); the decisions.
    let check = async |head: &str, mode: Option<&str>, exact: bool, step: &str| {
        let (_, st) = get(&c, "/bundles/bfr/status").await;
        if let Some(mode) = mode {
            assert_eq!(st["stats"]["mode"], mode, "{step}: {st}");
        }
        assert_eq!(st["stats"]["exact_rewrite_order"], exact, "{step}: {st}");
        let (b, pages, h) = load(&c, head);
        if exact {
            assert_eq!(
                layer_fields(&h),
                layer_fields(&reference_head(&c, "bfr").await),
                "{step}: the stored rewrite orders"
            );
        }
        let reference = reference(&c, "bfr").await;
        for q in &queries {
            assert_eq!(decide(&b, &pages, q), decide_ref(&reference, q), "{step}: {q:?}");
        }
        h
    };
    // 1. The badfilter rewrite alone: ranked among the rewrites, without exact filing.
    save(&c, "bfa", "||pad.example^\n").await;
    let head = build(&c, "bfr").await.unwrap();
    check(&head, None, false, "first build").await;
    // 2. Pattern rewrites added before it, at no key of its: exact filing, a new order for it.
    save(
        &c,
        "bfa",
        "||pad.example^\n/192\\.0\\.2\\.1/$dnsrewrite=NOERROR;A;198.51.100.4\n\
         @@/192\\.0\\.2\\.1/$dnsrewrite=NOERROR;A;198.51.100.4\n",
    )
    .await;
    let head = build(&c, "bfr").await.unwrap();
    check(&head, Some("incremental"), true, "patterns added").await;
    // 3. The patterns removed and a rewrite at another key added before it: its rank moves again.
    save(
        &c,
        "bfa",
        "||pad.example^\n||rw.example^$dnsrewrite=NOERROR;CNAME;t.example\n",
    )
    .await;
    let head = build(&c, "bfr").await.unwrap();
    check(&head, Some("incremental"), true, "a keyed rewrite").await;
    // 4. Every other rewrite removed: ranked again, as a build from scratch of the same rules.
    save(&c, "bfa", "||pad.example^\n").await;
    let head = build(&c, "bfr").await.unwrap();
    let h4 = check(&head, Some("incremental"), false, "rewrites removed").await;
    retire(&c, "bfr").await;
    let head = build(&c, "bfr").await.unwrap();
    let h5 = check(&head, Some("fresh"), false, "from scratch").await;
    assert_eq!(layer_fields(&h5), layer_fields(&h4));
}

/// A scope bundle whose exceptions take an edge more than 16 MiB still builds. Its head is published
/// with an `overrides.bin` that an edge's layer loads within its allowance (`check_hints`), and the build
/// raises the `large_overrides` guardrail instead of failing. That the file has no cap on its number of
/// keys is tested in `picket-bundle` (`a_file_past_the_overlay_entry_cap_builds_and_loads`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_large_overrides_file_is_published_with_a_warning() {
    use std::fmt::Write as _;
    let c = core().await;
    manual_feed(&c, "manyallow", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "many",
        json!({"id": "many", "name": "many", "purpose": "lookup_scope", "feeds": [{"feed": "manyallow"}]}),
    )
    .await;
    // Names of 227 bytes, so that few rules pass the 16 MiB.
    let n = 75_000;
    let long = ["x"; 3].map(|x| x.repeat(63)).join(".");
    let mut text = String::from("||many.example^\n");
    for i in 0..n {
        writeln!(text, "@@||a{i:021}.{long}.many.example^").unwrap();
    }
    save(&c, "manyallow", &text).await;
    let h = build(&c, "many").await.expect("the head is published");
    let head = {
        use picket_bundle::compile::BlobSource;
        let bytes = DirBlobs(c.dir.path().to_path_buf()).blob(&h).expect("head blob");
        picket_bundle::Head::from_bytes(&bytes).unwrap()
    };
    let o = head.overrides.as_ref().expect("its overrides.bin");
    assert!(
        o.ram > picket_core::compiler::commit::LARGE_OVERRIDES_BYTES,
        "{} bytes on an edge",
        o.ram
    );
    // An edge's layer loads it, its ram as the head says.
    let part = {
        use picket_bundle::compile::BlobSource;
        let bytes = DirBlobs(c.dir.path().to_path_buf())
            .blob(&o.blob)
            .expect("overrides.bin");
        picket_bundle::overrides::OverridesPart::load_within(
            std::sync::Arc::from(h.as_str()),
            o,
            &bytes,
            head.hash_seed,
            &picket_bundle::alloc::Allowance::new(o.ram),
        )
        .expect("overrides.bin loads within its ram")
    };
    assert_eq!(part.key_count(), n);
    assert_eq!(part.memory_usage() as u64, o.ram);
    let (state, details) = alert(&c, &picket_core::compiler::commit::large_overrides_key("many"))
        .await
        .expect("the large_overrides warning");
    assert_eq!(state, "open");
    assert_eq!(details["overrides_bytes"], o.ram, "{details}");
    let (_, st) = get(&c, "/bundles/many/status").await;
    assert_eq!(st["stats"]["overrides_bytes"], o.ram, "{st}");
}

/// A bundle's head keys as (part, key, flags).
fn materialised(c: &Core, b: &'static str) -> Vec<(String, String, i64)> {
    c.state
        .keys
        .head_rows(b)
        .unwrap()
        .into_iter()
        .map(|(k, p, v, _)| (format!("{p:?}"), k, (v & 0xffff) as i64))
        .collect()
}

/// Determinism (bundles.md §2): the same entries give byte-identical outputs. A bundle built,
/// retired and built again from scratch with the same stamp names the same head (whose id is the
/// BLAKE3 of its bytes, naming every base, delta and segment by theirs).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_same_inputs_give_byte_identical_outputs() {
    let c = core().await;
    c.state
        .compiler
        .set_fixed_time(Some("2026-11-21T00:00:00.000000Z".into()));
    manual_feed(&c, "df", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "det",
        json!({"id": "det", "name": "det", "feeds": [{"feed": "df"}], "max_shard_keys": 2}),
    )
    .await;
    let mut text = String::new();
    for i in 0..40 {
        text.push_str(&format!("||n{i}.example^\n"));
    }
    text.push_str("||rw.example^$dnsrewrite=1.2.3.4\n/^ads[0-9]+\\./\n10.0.0.0/8\n");
    save(&c, "df", &text).await;
    build(&c, "det").await.unwrap();
    // Two builds from scratch over the same entries.
    retire(&c, "det").await;
    let h1 = build(&c, "det").await.unwrap();
    retire(&c, "det").await;
    let h2 = build(&c, "det").await.unwrap();
    assert_eq!(h1, h2, "byte-identical heads");
    let (_, _, head) = load(&c, &h1);
    assert!(head.shards.len() > 1, "split into shards of two keys");
}

/// How one step of [`fresh_builds_continue_the_shard_numbering`] builds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NumberingStep {
    /// Feed runs and their routine build.
    Routine,
    /// The cold feed emptied, and its routine build: a version without a cold part.
    ColdEmptied,
    /// The cold feed refilled, and its routine build.
    ColdRefilled,
    /// The key set found damaged: a fresh build of the same revision.
    DamagedSame,
    /// A feed run whose build fails, then the key set found damaged: a fresh build of a changed
    /// revision.
    DamagedChanged,
    /// [`Self::DamagedChanged`], the run refilling the cold feed.
    DamagedColdRefilled,
    /// The bundle's build rows dropped, as a config restore or deleting the bundle does, its
    /// versions kept: a fresh build of the same revision without a previous head.
    Retired,
}

/// A fixed-seed generator (splitmix64): the same sequence on every run.
struct SplitMix(u64);

impl SplitMix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A feed's text: 2 to 41 of the 48 names `{p}{i}.num.test`, picked at random, as blocks.
    fn feed(&mut self, p: &str) -> String {
        let mut names: Vec<usize> = (0..48).collect();
        for i in (1..names.len()).rev() {
            let j = usize::try_from(self.next() % (i as u64 + 1)).unwrap();
            names.swap(i, j);
        }
        names.truncate(usize::try_from(2 + self.next() % 40).unwrap());
        names.sort_unstable();
        names.iter().map(|i| format!("||{p}{i}.num.test^\n")).collect()
    }
}

/// #153 step 0 (X1; plan §1.2; bundles.md §4 "Shards"): a shard number names one hash range in
/// every version of a bundle, since an edge pairs a new shard with the running one by number. A
/// fresh build (a damaged key set) continues the previous head's directories and counters, and
/// without a previous head (its build rows dropped) those of the newest head the bundle's
/// versions keep: of the same revision it keeps both directories and counters, and the shards a
/// changed revision splits or merges take numbers no earlier head used. Over a seeded sequence of routine builds
/// and fresh ones, of the same and of changed revisions, with hot and cold shards splitting and
/// merging and the cold part leaving and coming back, no hot or cold number names two ranges,
/// every new number is past the previous head's counter, and each version decides its revision's
/// names.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fresh_builds_continue_the_shard_numbering() {
    use NumberingStep::{
        ColdEmptied, ColdRefilled, DamagedChanged, DamagedColdRefilled, DamagedSame, Retired, Routine,
    };
    use picket_bundle::shard_dir::ShardEntry;
    let c = core().await;
    manual_feed(&c, "nh", json!({})).await;
    manual_feed(&c, "nc", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "num",
        json!({"id": "num", "name": "num", "max_shard_keys": 3,
               "feeds": [{"feed": "nh"}, {"feed": "nc", "tier": "cold"}]}),
    )
    .await;
    let mut rng = SplitMix(153);
    // Every number a version used, with the range it named: (prefix, prefix bits).
    let mut hot: BTreeMap<u32, (u32, u8)> = BTreeMap::new();
    let mut cold: BTreeMap<u32, (u32, u8)> = BTreeMap::new();
    let check = |seen: &mut BTreeMap<u32, (u32, u8)>, dir: &[ShardEntry], counter: u32, what: &str| {
        for e in dir {
            let range = (e.prefix, e.prefix_bits);
            match seen.get(&e.shard) {
                Some(r) => assert_eq!(*r, range, "{what}: shard {} named two ranges", e.shard),
                None => {
                    assert!(
                        e.shard >= counter,
                        "{what}: shard {} is new, under the previous counter {counter}",
                        e.shard
                    );
                    seen.insert(e.shard, range);
                }
            }
        }
    };
    let mut text = [rng.feed("h"), rng.feed("c")];
    save(&c, "nh", &text[0]).await;
    save(&c, "nc", &text[1]).await;
    let mut id = build(&c, "num").await.unwrap();
    let mut prev = load(&c, &id).2;
    check(&mut hot, &prev.shard_dir, 0, "first build, hot");
    check(&mut cold, &prev.cold_shard_dir, 0, "first build, cold");
    let reg = c.state.keys.registry().clone();
    let steps = [
        Routine,
        Routine,
        DamagedSame,
        Routine,
        DamagedChanged,
        Routine,
        DamagedSame,
        Routine,
        DamagedChanged,
        DamagedSame,
        Routine,
        DamagedChanged,
        // Without a previous head, from the newest kept one.
        Retired,
        // Without a cold part, a fresh build keeps the cold counter; the cold part coming back,
        // in a routine build or a fresh one, takes a number past it.
        ColdEmptied,
        DamagedSame,
        Retired,
        ColdRefilled,
        ColdEmptied,
        DamagedColdRefilled,
        DamagedSame,
    ];
    let (mut taken, mut kept) = (0usize, 0usize);
    for (i, step) in steps.into_iter().enumerate() {
        let what = format!("step {i} ({step:?})");
        match step {
            Routine => {
                // The hot names, the cold names or both, sized at random so shards split and
                // merge.
                let side = rng.next() % 3;
                for (f, (feed, p)) in [("nh", "h"), ("nc", "c")].into_iter().enumerate() {
                    if side == 2 || side == f as u64 {
                        text[f] = rng.feed(p);
                        save(&c, feed, &text[f]).await;
                    }
                }
                id = build(&c, "num").await.unwrap();
            }
            ColdEmptied | ColdRefilled => {
                text[1] = if step == ColdEmptied {
                    String::new()
                } else {
                    rng.feed("c")
                };
                save(&c, "nc", &text[1]).await;
                id = build(&c, "num").await.unwrap();
            }
            Retired => {
                retire(&c, "num").await;
                id = build(&c, "num").await.unwrap();
            }
            DamagedSame | DamagedChanged | DamagedColdRefilled => {
                if step != DamagedSame {
                    // One feed's run lands and its build fails: the head stays the previous
                    // revision's.
                    let f = match step {
                        DamagedChanged => usize::try_from(rng.next() % 2).unwrap(),
                        _ => 1,
                    };
                    let (feed, p) = [("nh", "h"), ("nc", "c")][f];
                    let t = rng.feed(p);
                    assert_ne!(t, text[f]);
                    text[f] = t;
                    c.state.compiler.fail_next_build("num", "held by the test");
                    let mut events = c.state.compiler.events();
                    save(&c, feed, &text[f]).await;
                    let e = common::wait::next_build(&c, &mut events, "num").await;
                    assert!(
                        matches!(e, picket_core::compiler::BuildEvent::Failed { .. }),
                        "{what}: {e:?}"
                    );
                }
                let mut events = c.state.compiler.events();
                assert!(reg.mark_damaged("num", "a test found the key set damaged"));
                let e = common::wait::next_build(&c, &mut events, "num").await;
                assert!(
                    matches!(e, picket_core::compiler::BuildEvent::Built { .. }),
                    "{what}: {e:?}"
                );
                assert!(
                    !reg.is_damaged("num"),
                    "{what}: the fresh build made the set whole"
                );
                id = settle(&c, "num").await.unwrap();
            }
        }
        let head = load(&c, &id).2;
        match step {
            ColdEmptied => assert!(head.cold_shard_dir.is_empty(), "{what}: no cold part"),
            ColdRefilled | DamagedColdRefilled => {
                assert!(
                    prev.cold_shard_dir.is_empty() && !head.cold_shard_dir.is_empty(),
                    "{what}"
                )
            }
            _ => {}
        }
        if matches!(step, DamagedSame | Retired) {
            assert_eq!(
                head.shard_dir, prev.shard_dir,
                "{what}: the same revision keeps its hot directory"
            );
            assert_eq!(
                head.cold_shard_dir, prev.cold_shard_dir,
                "{what}: and its cold one"
            );
            assert_eq!(
                (head.next_shard, head.next_cold_shard),
                (prev.next_shard, prev.next_cold_shard),
                "{what}: and its counters"
            );
            // Every shard a new base: the same number and keys, no deltas, a seq past the
            // previous head's (seqs start again without one).
            for (new, old) in [
                (&head.shards, &prev.shards),
                (&head.cold_shards, &prev.cold_shards),
            ] {
                assert_eq!(new.len(), old.len(), "{what}");
                for (n, o) in new.iter().zip(old.iter()) {
                    assert_eq!((n.shard, &n.checksum), (o.shard, &o.checksum), "{what}");
                    assert!(
                        n.deltas.is_empty() && n.base_seq == n.seq && (step == Retired || n.seq > o.seq),
                        "{what}: shard {} isn't a new base",
                        n.shard
                    );
                }
            }
        }
        assert!(head.next_shard >= prev.next_shard, "{what}");
        assert!(head.next_cold_shard >= prev.next_cold_shard, "{what}");
        let before = hot.len() + cold.len();
        check(
            &mut hot,
            &head.shard_dir,
            prev.next_shard,
            &format!("{what}, hot"),
        );
        check(
            &mut cold,
            &head.cold_shard_dir,
            prev.next_cold_shard,
            &format!("{what}, cold"),
        );
        if matches!(step, DamagedChanged | DamagedColdRefilled) {
            taken += hot.len() + cold.len() - before;
            kept += head
                .shard_dir
                .iter()
                .filter(|e| prev.shard_dir.contains(e))
                .count()
                + head
                    .cold_shard_dir
                    .iter()
                    .filter(|e| prev.cold_shard_dir.contains(e))
                    .count();
        }
        let (b, pages, _) = load(&c, &id);
        for (f, p) in ["h", "c"].into_iter().enumerate() {
            for i in 0..=48 {
                let n = format!("{p}{i}.num.test");
                let want = if text[f].contains(&format!("||{n}^\n")) {
                    "block"
                } else {
                    "none"
                };
                assert_eq!(decide(&b, &pages, &Q::name(&n)), want, "{what}: {n}");
            }
        }
        prev = head;
    }
    // The fresh builds of changed revisions both kept entries and took new numbers.
    assert!(taken > 0 && kept > 0, "new numbers {taken}, kept entries {kept}");
}

/// Restarts (README §2 Restarts; build-and-test.md §5): a build stopped part-way (its job dropped
/// between steps, as a stop does) leaves only scratch rows; start-time recovery empties them and
/// builds the bundle again, to the same result as an uninterrupted build.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_build_stopped_part_way_is_rebuilt_at_start() {
    use picket_core::scheduler::HeavyJob;
    let c = core().await;
    c.state
        .compiler
        .set_fixed_time(Some("2026-11-21T00:00:00.000000Z".into()));
    manual_feed(&c, "rf", json!({})).await;
    let mut text = String::new();
    for i in 0..25_000 {
        text.push_str(&format!("||r{i}.example^\n"));
    }
    save(&c, "rf", &text).await;
    put_entity(
        &c,
        "bundles",
        "rb",
        json!({"id": "rb", "name": "rb", "feeds": [{"feed": "rf"}]}),
    )
    .await;
    // The configuration watch may queue a build of the new bundle: let it finish, then undo it
    // so the bundle is new again.
    settle(&c, "rb").await;
    let reference_head = build_row(&c, "rb").await.unwrap().1.unwrap();
    retire(&c, "rb").await;
    // Drive a build by hand into its key pass and stop it there.
    let mut job =
        picket_core::compiler::build::BuildJob::new(picket_core::compiler::BuildCx::of(&c.state), "rb");
    for _ in 0..8 {
        job.step().await.unwrap();
    }
    drop(job);
    let scratch = c.state.keys.work_rows("rb", "bundle_build_keys").unwrap()
        + c.state.keys.head_rows("rb").unwrap().len() as i64;
    assert!(scratch > 0, "the stopped build left work rows");
    assert!(
        build_row(&c, "rb").await.is_none_or(|r| r.1.is_none()),
        "nothing was published"
    );
    // As a start does.
    picket_core::compiler::clear_interrupted(&c.state.db)
        .await
        .unwrap();
    let n = picket_core::compiler::derive_pending(&picket_core::compiler::BuildCx::of(&c.state), "start")
        .await
        .unwrap();
    assert!(n >= 1);
    let head = settle(&c, "rb").await.unwrap();
    assert_eq!(
        head, reference_head,
        "the same version as the uninterrupted build"
    );
    assert_eq!(c.state.keys.work_files(), 0, "no scratch rows left");
}

/// "Build now" writes a published version's files again when the store has lost one: a new version
/// with every file, which edges take. With every file there it keeps the version.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn build_now_writes_a_lost_bundle_file_again() {
    use picket_bundle::compile::BlobSource;
    use picket_bundle::head::Manifest;
    let c = core().await;
    manual_feed(&c, "lf", json!({})).await;
    let text: String = (0..12).map(|i| format!("||l{i}.example^\n")).collect();
    save(&c, "lf", &text).await;
    put_entity(
        &c,
        "bundles",
        "lost",
        json!({"id": "lost", "name": "lost", "max_shard_keys": 4, "feeds": [{"feed": "lf"}]}),
    )
    .await;
    let first = build(&c, "lost").await.unwrap();
    let build_now = || async {
        let mut events = c.state.compiler.events();
        let r = ui(&c, Method::POST, "/bundles/lost/build").send().await.unwrap();
        assert_eq!(r.status(), StatusCode::ACCEPTED);
        let e = common::wait::next_build(&c, &mut events, "lost").await;
        assert!(
            !matches!(e, picket_core::compiler::BuildEvent::Failed { .. }),
            "{e:?}"
        );
        settle(&c, "lost").await.unwrap()
    };
    assert_eq!(build_now().await, first, "nothing is missing");

    let blobs = DirBlobs(c.dir.path().to_path_buf());
    let mut last = first;
    for lost in ["shard", "rich.json", "side index", "head"] {
        let head = load(&c, &last).2;
        let file = match lost {
            "shard" => {
                let base = &head.shards.last().unwrap().base;
                let m = Manifest::from_bytes(&blobs.blob(base).unwrap()).unwrap();
                m.files[picket_bundle::head::DOMAINS_NAMES].blake3.clone()
            }
            "rich.json" => head.segment(picket_bundle::head::RICH).unwrap().to_owned(),
            "side index" => c
                .state
                .db
                .read(|db| Ok::<_, anyhow::Error>(picket_core::compiler::store::build_row(db, "lost")?))
                .await
                .unwrap()
                .and_then(|r| r.state.override_index)
                .unwrap(),
            _ => last.clone(),
        };
        std::fs::remove_file(picket_core::blobs::path(c.dir.path(), &file).unwrap()).unwrap();
        let again = build_now().await;
        assert_ne!(again, last, "{lost}: a new version");
        // A head is of its own version; the other files hold the same bytes again.
        assert!(
            lost == "head" || blobs.blob(&file).is_some(),
            "{lost}: the file is back"
        );
        let (b, pages, new) = load(&c, &again);
        assert_eq!(
            new.shard_dir, head.shard_dir,
            "{lost}: the shards keep their numbers"
        );
        assert!(new.shards[0].seq > head.shards[0].seq, "{lost}");
        for i in 0..12 {
            let name = format!("l{i}.example");
            assert_eq!(decide(&b, &pages, &Q::name(&name)), "block", "{lost}: {name}");
        }
        last = again;
    }
}

/// After an upgrade a bundle's last version can be in a format this release doesn't read. The next build
/// starts afresh rather than fail for ever, which would leave the edges on the old lists.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_version_of_another_format_is_built_afresh() {
    let c = core().await;
    manual_feed(&c, "of", json!({})).await;
    save(&c, "of", "||one.example^\n").await;
    let bundle = json!({"id": "older", "name": "older", "feeds": [{"feed": "of"}]});
    put_entity(&c, "bundles", "older", bundle).await;
    let head = build(&c, "older").await.unwrap();
    let (dir, now) = (c.dir.path().to_path_buf(), c.state.clock.now());
    let of_older_release = c
        .state
        .db
        .write(move |db| {
            let tx = db.transaction()?;
            let mut doc: Value =
                serde_json::from_slice(&picket_core::blobs::read(&tx, &dir, &head)?.unwrap())?;
            doc["format"] = json!(picket_bundle::FORMAT - 1);
            let text = serde_json::to_string(&doc)?;
            let kind: String =
                tx.query_row("SELECT kind FROM blobs WHERE blake3 = ?1", [&head], |r| r.get(0))?;
            let old = picket_core::blobs::put(&tx, now, &dir, &kind, text.as_bytes())?;
            tx.execute(
                "UPDATE bundle_versions SET head_id = ?1, heads_json = ?2 WHERE head_id = ?3",
                [&old, &text, &head],
            )?;
            tx.execute(
                "UPDATE bundle_builds SET head_id = ?1 WHERE head_id = ?2",
                [&old, &head],
            )?;
            tx.commit()?;
            Ok::<_, anyhow::Error>(old)
        })
        .await
        .unwrap();
    save(&c, "of", "||one.example^\n||two.example^\n").await;
    let new = settle(&c, "older").await.unwrap();
    assert_ne!(new, of_older_release);
    let (b, pages, _) = load(&c, &new);
    for name in ["one.example", "two.example"] {
        assert_eq!(decide(&b, &pages, &Q::name(name)), "block", "{name}");
    }
}

async fn alert(c: &Core, key: &str) -> Option<(String, Value)> {
    c.state.alerts.get_by_key(key).await.unwrap().map(|a| {
        (
            serde_json::to_value(a.state)
                .unwrap()
                .as_str()
                .unwrap()
                .to_string(),
            a.details,
        )
    })
}

/// #2337: a listed public suffix, or a name of one label, stays in memory whatever its feed's tier: an
/// edge that can't read its cold files doesn't refuse the names below one for a chance hit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn listed_public_suffixes_stay_in_memory() {
    let c = core().await;
    manual_feed(&c, "sfx", json!({})).await;
    let feeds = json!([{"feed": "sfx", "tier": "cold"}]);
    put_entity(
        &c,
        "bundles",
        "sfx-b",
        json!({"id": "sfx-b", "name": "sfx-b", "feeds": feeds}),
    )
    .await;
    save(
        &c,
        "sfx",
        "||zip^\n||co.uk^\n||lan^\n||shop.org^\n||a.b.example^\n",
    )
    .await;
    let head = build(&c, "sfx-b").await.unwrap();
    let (b, pages, _) = load(&c, &head);
    for (name, cold) in [
        ("x.zip", false),
        ("x.co.uk", false),
        ("x.lan", false),
        ("shop.org", true),
        ("a.b.example", true),
    ] {
        let q = Q::name(name);
        assert_eq!(decide(&b, &pages, &q), "block", "{name}");
        // What memory alone says.
        let labels: Vec<&[u8]> = name.split('.').map(str::as_bytes).collect();
        let hot = b.lookup_labels(
            &labels,
            &picket_rules::QueryCtx {
                qtype: 1,
                ..Default::default()
            },
        );
        assert_eq!(hot.cold == picket_bundle::ColdCheck::Needed, cold, "{name}");
    }
}

/// Names that all start alike share eight of the 256 directory slots. In the hot and the cold
/// part alike they split eight ways past empty shards, and past that raise `cant_split`; a build
/// that doesn't change how many names a slot holds keeps the directory, a fresh one included; and
/// once most names are gone the shards merge and the warning resolves. Every name decides as
/// listed throughout.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_crowded_start_splits_warns_and_merges_in_both_parts() {
    use picket_bundle::head::{Manifest, ShardRef};
    const NAMES: usize = 80;
    let c = core().await;
    manual_feed(&c, "crh", json!({})).await;
    manual_feed(&c, "crc", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "crowd",
        json!({"id": "crowd", "name": "crowd", "max_shard_keys": 5,
               "feeds": [{"feed": "crh"}, {"feed": "crc", "tier": "cold"}]}),
    )
    .await;
    let text =
        |p: &str, n: usize| -> String { (0..n).map(|i| format!("||{p}{i}.crowd.example^\n")).collect() };
    let keys = |c: &Core, shards: &[ShardRef]| -> Vec<u64> {
        use picket_bundle::compile::BlobSource;
        let blobs = DirBlobs(c.dir.path().to_path_buf());
        shards
            .iter()
            .map(|s| Manifest::from_bytes(&blobs.blob(&s.base).unwrap()).unwrap().keys)
            .collect()
    };
    let check = |c: &Core, head: &str, hot: usize, cold: usize| {
        let (b, pages, _) = load(c, head);
        for (p, listed) in [("h", hot), ("c", cold)] {
            for i in 0..NAMES + 5 {
                let want = if i < listed { "block" } else { "none" };
                let name = format!("{p}{i}.crowd.example");
                assert_eq!(decide(&b, &pages, &Q::name(&name)), want, "{name}");
            }
        }
        check_hints(c, head);
    };

    save(&c, "crh", &text("h", NAMES)).await;
    save(&c, "crc", &text("c", NAMES)).await;
    let first = build(&c, "crowd").await.unwrap();
    check(&c, &first, NAMES, NAMES);
    let h1 = load(&c, &first).2;
    for (part, shards) in [("hot", &h1.shards), ("cold", &h1.cold_shards)] {
        let n = keys(&c, shards);
        assert_eq!(n.iter().filter(|&&n| n > 0).count(), 8, "{part}: {n:?}");
        assert_eq!(n.iter().filter(|&&n| n == 0).count(), 5, "{part}: {n:?}");
        assert_eq!(n.iter().sum::<u64>(), NAMES as u64, "{part}: {n:?}");
    }
    let key = "bundle_guardrail:crowd:cant_split";
    assert_eq!(alert(&c, key).await.unwrap().0, "open");

    // A value changes, no name comes or goes: the same directories and counters.
    let edited = text("h", NAMES).replace("||h0.crowd.example^", "||h0.crowd.example^$important");
    save(&c, "crh", &edited).await;
    let second = build(&c, "crowd").await.unwrap();
    assert_ne!(first, second);
    check(&c, &second, NAMES, NAMES);
    let h2 = load(&c, &second).2;
    // The key set found damaged: a fresh build of the same names, empty shards among them.
    let mut events = c.state.compiler.events();
    assert!(
        c.state
            .keys
            .registry()
            .mark_damaged("crowd", "a test found the key set damaged")
    );
    let e = common::wait::next_build(&c, &mut events, "crowd").await;
    assert!(
        matches!(e, picket_core::compiler::BuildEvent::Built { .. }),
        "{e:?}"
    );
    let fresh = settle(&c, "crowd").await.unwrap();
    check(&c, &fresh, NAMES, NAMES);
    let h3 = load(&c, &fresh).2;
    assert!(h3.shards.iter().all(|s| s.deltas.is_empty()));
    let layout = |h: &picket_bundle::Head| {
        (
            h.shard_dir.clone(),
            h.cold_shard_dir.clone(),
            h.next_shard,
            h.next_cold_shard,
        )
    };
    assert_eq!(layout(&h2), layout(&h1), "an incremental build");
    assert_eq!(layout(&h3), layout(&h1), "a fresh build");
    assert_eq!(alert(&c, key).await.unwrap().0, "open");

    // Most names of one part go: it merges, and the warning names the other's shards alone. Once
    // both fit it resolves.
    for (hot, cold) in [(NAMES, 2), (2, NAMES), (2, 2)] {
        save(&c, "crh", &text("h", hot)).await;
        save(&c, "crc", &text("c", cold)).await;
        let id = build(&c, "crowd").await.unwrap();
        check(&c, &id, hot, cold);
        let h = load(&c, &id).2;
        assert_eq!(h.shards.len() == 1, hot == 2, "{hot} hot, {cold} cold");
        assert_eq!(h.cold_shards.len() == 1, cold == 2, "{hot} hot, {cold} cold");
        let (state, details) = alert(&c, key).await.unwrap();
        if (hot, cold) == (2, 2) {
            assert_eq!(state, "resolved");
            continue;
        }
        assert_eq!(state, "open");
        for (part, n) in [("hot_shards", hot), ("cold_shards", cold)] {
            let over = details[part].as_array().unwrap();
            assert_eq!(over.is_empty(), n == 2, "{part}: {details}");
        }
    }
}

#[tokio::test]
async fn pattern_budget_tracks_builds_and_old_heads() {
    use picket_core::alerts::Severity;
    let c = core().await;
    manual_feed(&c, "patterns", json!({})).await;
    let def = |id: &str, budget: u32| {
        json!({
            "id": id, "name": id, "pattern_budget_mib": budget, "feeds": [{"feed":"patterns"}]
        })
    };
    for budget in [0, 1025] {
        let r = ui(&c, Method::POST, "/bundles")
            .json(&def("small", budget))
            .send()
            .await
            .unwrap();
        assert!(r.status().is_client_error());
    }
    let lines = |n: usize| {
        (0..n)
            .map(|i| format!(r"/^ad{i:05}[a-z]+\./"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    save(&c, "patterns", &lines(500)).await;
    put_entity(&c, "bundles", "small", def("small", 1)).await;
    let old = build(&c, "small").await.unwrap();
    let (loaded, _, head) = load(&c, &old);
    assert_eq!(head.pattern_budget, 1 << 20);
    let kept = loaded.patterns().patterns.len();
    assert!((1..500).contains(&kept));
    let key = "bundle_guardrail:small:patterns_over_budget";
    let first = alert_of(&c, key).await;
    assert_eq!(first.severity, Severity::Critical);
    assert_eq!(first.details["count"], 500 - kept);
    assert_eq!(first.details["sample"].as_array().unwrap().len(), 5);
    let (_, status) = get(&c, "/bundles/small/status").await;
    assert_eq!(status["pattern_alert_id"], first.id);
    assert_eq!(status["pattern_notice"]["dropped"], 500 - kept);
    let path = "/bundles/small/explain?name=ad00499x.example";
    assert_ne!(get(&c, path).await.1["outcome"], "block");

    save(&c, "patterns", &lines(kept + 1)).await;
    let incremental = build(&c, "small").await.unwrap();
    let one = alert_of(&c, key).await;
    let fresh = reference_head(&c, "small").await;
    assert_eq!(
        load(&c, &incremental).2.segment("patterns.bin"),
        fresh.segment("patterns.bin")
    );
    assert_eq!(one.id, first.id);
    assert_eq!(one.details["count"], 1);
    assert_eq!(one.details["sample"].as_array().unwrap().len(), 1);
    save(&c, "patterns", &lines(kept)).await;
    build(&c, "small").await.unwrap();
    let warning = alert_of(&c, key).await;
    assert_eq!(warning.id, first.id);
    assert_eq!(warning.severity, Severity::Warning);
    assert_eq!(warning.details["count"], 0);
    assert_eq!(warning.details["sample"], json!([]));

    save(&c, "patterns", &lines(500)).await;
    build(&c, "small").await.unwrap();
    put_entity(&c, "bundles", "other", def("other", 1)).await;
    let other = build(&c, "other").await.unwrap();
    assert_eq!(
        alert_of(&c, "bundle_guardrail:other:patterns_over_budget")
            .await
            .details["count"],
        first.details["count"]
    );
    let before = runs(&c, "patterns").await;
    let recommended = u32::try_from(first.details["recommended_mib"].as_u64().unwrap()).unwrap();
    put_entity(&c, "bundles", "small", def("small", recommended)).await;
    let new = settle(&c, "small").await.unwrap();
    assert_ne!(new, old);
    assert_eq!(runs(&c, "patterns").await, before);
    assert_eq!(settle(&c, "other").await.unwrap(), other);
    assert_eq!(load(&c, &new).0.patterns().patterns.len(), 500);
    assert!(!is_open(&alert_of(&c, key).await));
    assert_eq!(get(&c, path).await.1["outcome"], "block");
    let (code, past) = get(&c, &format!("{path}&head={old}")).await;
    assert_eq!(code, StatusCode::OK);
    assert_ne!(past["outcome"], "block");
    let entries = c.state.entries.clone();
    let caches = picket_core::logs::replay::ReplayCaches::new(entries.clone());
    c.state
        .db
        .read(move |db| {
            for (head, cut) in [(old, true), (new, false)] {
                let v = picket_core::logs::replay::load_version(db, &entries, "small", &head)?.unwrap();
                assert_eq!(caches.admission_cut(db, &v)?.is_some(), cut);
            }
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
}

/// #2496: a bundle without feeds has an empty build, which edges can tell from none. The feed's patterns
/// are back when the feed is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bundle_emptied_and_filled_again_has_its_patterns() {
    use picket_bundle::head::PATTERNS;
    let c = core().await;
    manual_feed(&c, "pf", json!({})).await;
    let bundle = |feeds: Value| json!({"id": "pb", "name": "pb", "feeds": feeds});
    put_entity(&c, "bundles", "pb", bundle(json!([{"feed": "pf"}]))).await;
    save_only(&c, "pf", "||a.example^\n||ad*.example^\n", &["pb"]).await;
    let mut patterns = vec![];
    for feeds in [json!([{"feed": "pf"}]), json!([]), json!([{"feed": "pf"}])] {
        put_entity(&c, "bundles", "pb", bundle(feeds)).await;
        settle(&c, "pb").await;
        let head = build(&c, "pb").await.expect("a version");
        patterns.push(load(&c, &head).2.segment(PATTERNS).unwrap().to_owned());
    }
    assert_ne!(patterns[1], patterns[0], "none without the feed");
    assert_eq!(patterns[2], patterns[0]);
}

/// The reader picks its shortcut index by the pattern budget, so the same `patterns.bin` takes
/// another amount of memory once the budget changes: the head says what it takes under its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_pattern_budget_corrects_the_memory_hint() {
    use picket_bundle::head::PATTERNS;
    let c = core().await;
    manual_feed(&c, "patterns", json!({})).await;
    // Shortcuts whose faster index fits beside the regexes in the larger budget only.
    let letter = |b: &u8| char::from(b"abcdefghijklmnopqrstuvwxyz0123456789"[usize::from(*b) % 36]);
    let mut lines: Vec<String> = (0..88)
        .map(|i| {
            let hash = blake3::hash(format!("shortcut {i}").as_bytes());
            let shortcut: String = hash.as_bytes().iter().map(letter).collect();
            format!("||w{shortcut}*x.example^")
        })
        .collect();
    lines.extend((0..3).map(|i| format!("/(?:\\w|-){{300}}x{i}/")));
    save(&c, "patterns", &lines.join("\n")).await;
    let feeds = json!([{"feed": "patterns"}]);
    let def = |budget: u32| json!({"id": "pb", "name": "pb", "pattern_budget_mib": budget, "feeds": feeds});
    let mut seen = Vec::new();
    for budget in [1, 2, 1] {
        put_entity(&c, "bundles", "pb", def(budget)).await;
        let id = settle(&c, "pb").await.unwrap();
        let (b, _, head) = load(&c, &id);
        assert_eq!(head.pattern_budget, (budget as usize) << 20);
        assert_eq!(b.patterns().patterns.len(), lines.len());
        check_hints(&c, &id);
        seen.push((
            head.segment(PATTERNS).unwrap().to_owned(),
            head.segment_hint(PATTERNS).ram,
        ));
    }
    assert_eq!(seen[0].0, seen[1].0, "the same file");
    assert!(seen[1].1 > seen[0].1 + seen[0].1 / 50, "{seen:?}");
    assert_eq!(seen[2], seen[0]);
}

/// Text rules and regexes share one budget, in one order: the build, an edge, the reference matcher and
/// a replay hold the same rules of a list that doesn't fit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn text_rules_and_regexes_share_a_small_budget() {
    let c = core().await;
    manual_feed(&c, "patterns", json!({})).await;
    let lines: Vec<String> = (0..3_000)
        .map(|i| match i % 30 {
            0 => format!(r"/^ad{i:05}[a-z]+\./"),
            _ => format!("||ad{i:05}*.example^"),
        })
        .collect();
    save(&c, "patterns", &lines.join("\n")).await;
    let def = json!({"id": "tb", "name": "tb", "pattern_budget_mib": 1, "feeds": [{"feed": "patterns"}]});
    put_entity(&c, "bundles", "tb", def).await;
    let head = build(&c, "tb").await.unwrap();
    let (bundle, pages, _) = load(&c, &head);
    let kept = bundle.patterns().patterns.len();
    assert!((100..2_900).contains(&kept), "{kept}");
    let reference = reference(&c, "tb").await;
    // Each rule's own name, the last held and the first left out among them.
    let names: Vec<String> = (0..3_000)
        .filter(|i| i % 97 == 0 || usize::abs_diff(*i, kept) < 3)
        .map(|i| format!("ad{i:05}x.example"))
        .collect();
    let edge: Vec<String> = names
        .iter()
        .map(|n| decide(&bundle, &pages, &Q::name(n)))
        .collect();
    let want: Vec<String> = names
        .iter()
        .map(|n| decide_ref(&reference, &Q::name(n)))
        .collect();
    assert_eq!(edge, want);
    let held = |n: &String| n[2..7].parse::<usize>().unwrap() < kept;
    let blocked: Vec<bool> = edge.iter().map(|o| o == "block").collect();
    assert_eq!(blocked, names.iter().map(held).collect::<Vec<_>>());
    assert_eq!(super::rich_limit::replayed_in(&c, "tb", &head, names).await, edge);
}

/// Compile alerts: `broad_block` once per rule (resolved when it leaves), the public-suffix
/// guardrail, exceptions a block bundle can't carry (one warning per feed), and a recorded FireHOL
/// level 1 file raising none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn guardrails_raise_once_and_resolve() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    manual_feed(&c, "ga", json!({})).await;
    lists.set(&c, "gb", "||ads*.example^\n@@||ads1.example^\n").await;
    put_entity(
        &c,
        "bundles",
        "gb1",
        json!({"id": "gb1", "name": "gb1", "feeds": [{"feed": "ga"}, {"feed": "gb"}]}),
    )
    .await;
    save(
        &c,
        "ga",
        "||com^\n||duckdns.org^\n||ads.example^\n||tracker.example^\n",
    )
    .await;
    build(&c, "gb1").await.unwrap();
    let broad = open_alerts(&c, "broad_block", "gb1").await;
    assert_eq!(broad.len(), 1, "{broad:?}");
    assert_eq!(broad[0].details["rule"], "||com^");
    assert_eq!(broad[0].details["feed"], "ga");
    let warnings = open_alerts(&c, "bundle_guardrail", "gb1").await;
    let kinds: Vec<&str> = warnings
        .iter()
        .filter_map(|a| a.details["warning"].as_str())
        .collect();
    assert!(kinds.contains(&"public_suffix"), "{warnings:?}");
    let cancel: Vec<_> = warnings
        .iter()
        .filter(|a| a.details["warning"] == "unsupported_exception")
        .collect();
    assert_eq!(cancel.len(), 1, "one warning per feed");
    assert_eq!(cancel[0].dedupe_key, unsupported_key("gb1", "gb"));
    assert_eq!(cancel[0].details["cancellers"], 1, "{}", cancel[0].details);
    assert_eq!(cancel[0].details["cancellations"], 1);
    assert_eq!(cancel[0].details["exhaustive"], true);
    assert_eq!(cancel[0].details["preview"][0]["rule"], "@@||ads1.example^");
    // A rebuild with the rules still there raises nothing new (count stays 1).
    save(
        &c,
        "ga",
        "||com^\n||duckdns.org^\n||ads.example^\n||tracker.example^\n||more.example^\n",
    )
    .await;
    build(&c, "gb1").await.unwrap();
    assert_eq!(open_alerts(&c, "broad_block", "gb1").await[0].count, 1);
    // The rule leaves: resolved.
    save(&c, "ga", "||duckdns.org^\n||ads.example^\n").await;
    lists.set(&c, "gb", "||ads.example^\n").await;
    build(&c, "gb1").await.unwrap();
    assert!(open_alerts(&c, "broad_block", "gb1").await.is_empty());
    assert!(
        open_alerts(&c, "bundle_guardrail", "gb1")
            .await
            .iter()
            .all(|a| a.details["warning"] != "unsupported_exception"),
        "the exception left"
    );
    // FireHOL level 1 raises none (private, reserved and multicast space isn't broad).
    manual_feed(&c, "fh", json!({"format": "plain"})).await;
    put_entity(
        &c,
        "bundles",
        "fhb",
        json!({"id": "fhb", "name": "fhb", "feeds": [{"feed": "fh"}]}),
    )
    .await;
    let firehol = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/rules/firehol-level1-sample.netset"
    ))
    .unwrap();
    save(&c, "fh", &firehol).await;
    build(&c, "fhb").await.unwrap();
    assert!(open_alerts(&c, "broad_block", "fhb").await.is_empty());
}

/// A rule a `$badfilter` cancels raises no broad-block alert and is no blocked public suffix. Both
/// follow when the cancellation leaves, though the rule itself didn't change, as when only a
/// conditional one is left; they clear when it returns.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancelled_rule_is_broad_only_while_in_force() {
    let c = core().await;
    manual_feed(&c, "ca", json!({})).await;
    manual_feed(&c, "cb", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "cr1",
        json!({"id": "cr1", "name": "cr1", "feeds": [{"feed": "ca"}, {"feed": "cb"}]}),
    )
    .await;
    let blocks = "||com^\n||co.uk^\n||*^\n";
    let cancelled = format!("{blocks}||com^$badfilter\n||co.uk^$badfilter\n||*^$badfilter\n");
    // Another feed's cancellations don't reach these.
    save(&c, "cb", "||net^\n||com^$badfilter\n||co.uk^$badfilter\n").await;
    let broad = async || {
        let mut rules: Vec<String> = open_alerts(&c, "broad_block", "cr1")
            .await
            .iter()
            .map(|a| a.details["rule"].as_str().unwrap().to_string())
            .collect();
        rules.sort();
        rules
    };
    let suffixes = async || get(&c, "/bundles/cr1/public-suffixes?feed=ca").await.1["total"].clone();
    save(&c, "ca", &cancelled).await;
    build(&c, "cr1").await.unwrap();
    assert_eq!(broad().await, ["||net^"]);
    assert_eq!(suffixes().await, 0);
    // The cancellations leave, one for some queries only; the pattern's stays.
    let lifted = format!("{blocks}||com^$badfilter,dnstype=AAAA\n||*^$badfilter\n");
    save(&c, "ca", &lifted).await;
    build(&c, "cr1").await.unwrap();
    assert_eq!(broad().await, ["||com^", "||net^"]);
    assert_eq!(suffixes().await, 1);
    assert!(is_open(&alert_of(&c, &psl_key("cr1", "ca")).await));
    // Resolved by hand, it stays so when the condition leaves: the rule was in force already.
    let com = open_alerts(&c, "broad_block", "cr1").await;
    let com = com.iter().find(|a| a.details["rule"] == "||com^").unwrap();
    resolve_by_hand(&c, &com.dedupe_key).await;
    let unconditional = format!("{blocks}||*^$badfilter\n");
    save(&c, "ca", &unconditional).await;
    build(&c, "cr1").await.unwrap();
    assert_eq!(broad().await, ["||net^"]);
    // So it does when a cancellation came and went between two builds.
    save(&c, "ca", &cancelled).await;
    save(&c, "ca", &unconditional).await;
    build(&c, "cr1").await.unwrap();
    assert_eq!(broad().await, ["||net^"]);
    // They return: neither blocks any more.
    save(&c, "ca", &cancelled).await;
    build(&c, "cr1").await.unwrap();
    assert_eq!(broad().await, ["||net^"]);
    assert_eq!(suffixes().await, 0);
    assert!(!is_open(&alert_of(&c, &psl_key("cr1", "ca")).await));
    // And leave again, the pattern's too: the alerts open again.
    save(&c, "ca", blocks).await;
    build(&c, "cr1").await.unwrap();
    assert_eq!(broad().await, ["||*^", "||com^", "||net^"]);
    assert!(is_open(&alert_of(&c, &psl_key("cr1", "ca")).await));
}

/// Cancelled broad rules don't use up the findings a build keeps: one in force after more of them
/// than that still raises its alert.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelled_rules_leave_room_for_the_findings_in_force() {
    let c = core().await;
    manual_feed(&c, "cf", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "cf1",
        json!({"id": "cf1", "name": "cf1", "feeds": [{"feed": "cf"}]}),
    )
    .await;
    let mut rules: String = (0..=picket_core::compiler::guard::MAX_FINDINGS)
        .map(|i| format!("||a{i:05}^\n||a{i:05}^$badfilter\n"))
        .collect();
    rules.push_str("||zip^\n");
    save(&c, "cf", &rules).await;
    build(&c, "cf1").await.unwrap();
    let open = open_alerts(&c, "broad_block", "cf1").await;
    assert_eq!(open.len(), 1, "{open:?}");
    assert_eq!(open[0].details["rule"], "||zip^");
}

/// A save sent with `review_broad` is refused with the broad blocks it would make effective and
/// changes nothing: those of the members a bundle gains, and those a manual feed's file restores
/// by dropping their `$badfilter`. The same save without it goes through, and one that adds none
/// isn't held up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_save_can_review_the_broad_blocks_it_makes_effective() {
    let c = core().await;
    manual_feed(&c, "ra", json!({})).await;
    manual_feed(&c, "rb", json!({})).await;
    manual_feed(&c, "rc", json!({"format": "plain"})).await;
    let restored = "||ads.example^\n||com^\n";
    let cancelled = format!("{restored}||com^$badfilter\n@@||jp^\n");
    save(&c, "ra", &cancelled).await;
    save(
        &c,
        "rb",
        "||net^\n|org^\n||co.uk^\n||www.co.uk^\n||city.kawasaki.jp^\n||any.kawasaki.jp^\n||github.io^\n\
         ||*^$dnstype=AAAA\n||biz^\n||biz^$badfilter\n||sch.uk^\n\
         ||*.*^\n||*.*^$badfilter\n||nas.lan^\n||lan^\n",
    )
    .await;
    save(&c, "rc", "8.0.0.0/8\n192.0.2.0/24\n").await;
    let bundle =
        |purpose: &str, feeds: Value| json!({"id": "rv1", "name": "rv1", "purpose": purpose, "feeds": feeds});
    put_entity(&c, "bundles", "rv1", bundle("block", json!([{"feed": "ra"}]))).await;
    let send = async |path: &str, body: Value| {
        let mut r = ui(&c, Method::PUT, path);
        r = match body {
            Value::String(text) => r.header("content-type", "text/plain").body(text),
            entity => r.json(&entity),
        };
        let r = r.send().await.unwrap();
        (r.status(), r.json::<Value>().await.unwrap())
    };
    let rules = |v: &Value| -> Vec<(String, String, i64, String)> {
        assert_eq!(v["error"]["code"], "broad_blocks_review", "{v}");
        let d = &v["error"]["details"];
        let mut out: Vec<_> = d["rules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                let text = |k: &str| r[k].as_str().unwrap().to_string();
                (
                    text("feed"),
                    text("rule"),
                    r["line"].as_i64().unwrap(),
                    text("breadth"),
                )
            })
            .collect();
        assert_eq!(d["total"], out.len(), "{v}");
        out.sort();
        out
    };
    let row = |feed: &str, rule: &str, line: i64, breadth: &str| {
        (feed.to_string(), rule.to_string(), line, breadth.to_string())
    };
    // The bundle gains rb and rc.
    let all = bundle("block", json!([{"feed": "ra"}, {"feed": "rb"}, {"feed": "rc"}]));
    let (st, v) = send("/bundles/rv1?review_broad=true", all.clone()).await;
    assert_eq!(st, StatusCode::CONFLICT, "{v}");
    let want = [
        row("rb", "||*^$dnstype=AAAA", 8, "broad"),
        row("rb", "||any.kawasaki.jp^", 6, "public_suffix"),
        row("rb", "||co.uk^", 3, "public_suffix"),
        row("rb", "||github.io^", 7, "private_suffix"),
        row("rb", "||lan^", 15, "broad"),
        row("rb", "||net^", 1, "broad"),
        row("rb", "||sch.uk^", 11, "public_suffix"),
        row("rc", "8.0.0.0/8", 1, "broad"),
    ];
    assert_eq!(rules(&v), want);
    assert_eq!(
        get(&c, "/bundles/rv1").await.1["feeds"].as_array().unwrap().len(),
        1
    );
    // Only the rule types it gains, and only as blocks.
    let dns_ip = |types: Value| {
        bundle(
            "block",
            json!([{"feed": "ra"}, {"feed": "rb", "rule_types": types}]),
        )
    };
    let (st, v) = send("/bundles/rv1?review_broad=true", dns_ip(json!(["ip"]))).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let (st, v) = send("/bundles/rv1?review_broad=true", dns_ip(json!(["dns", "ip"]))).await;
    assert_eq!(st, StatusCode::CONFLICT, "{v}");
    assert_eq!(rules(&v), want[..7]);
    // A draft of an older revision is refused as its save is, not sent for review.
    let stale = format!("/bundles/rv1?review_broad=true&base_revision={}", "0".repeat(32));
    let (st, v) = send(&stale, all.clone()).await;
    assert_eq!(st, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["error"]["code"], "intent_changed", "{v}");
    let (st, v) = send("/bundles/rv1", all.clone()).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let (st, v) = send("/bundles/rv1?review_broad=true", all).await;
    assert_eq!(st, StatusCode::OK, "nothing gained: {v}");

    // The file drops the cancellation.
    let version = get(&c, "/feeds/ra/file").await.1["version"]
        .as_str()
        .unwrap()
        .to_string();
    let path = format!("/feeds/ra/file?base_version={version}");
    // A repeated rule is one rule, at its first line.
    let repeated = format!("{restored}{}||net^\n", "||com^\n".repeat(60));
    for (text, more) in [
        (restored.to_string(), None),
        (repeated, Some(row("ra", "||net^", 63, "broad"))),
    ] {
        let (st, v) = send(&format!("{path}&review_broad=true"), json!(text)).await;
        assert_eq!(st, StatusCode::CONFLICT, "{v}");
        let mut want = vec![row("ra", "||com^", 2, "broad")];
        want.extend(more);
        assert_eq!(rules(&v), want);
    }
    assert_eq!(get(&c, "/feeds/ra/file").await.1["version"], version.as_str());
    let other = format!("{cancelled}||more.example^\n");
    let (st, v) = send(&format!("{path}&review_broad=true"), json!(other)).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let path = format!("/feeds/ra/file?base_version={}", v["version"].as_str().unwrap());
    let (st, v) = send(&path, json!(restored)).await;
    assert_eq!(st, StatusCode::OK, "{v}");

    // A feed that keeps the rules its file drops keeps the cancellation too.
    manual_feed(&c, "re", json!({"modes": {"dns": {"mode": "aggregate"}}})).await;
    save(&c, "re", &cancelled).await;
    let feeds = json!([{"feed": "ra"}, {"feed": "rb"}, {"feed": "rc"}, {"feed": "re"}]);
    let (st, v) = send("/bundles/rv1?review_broad=true", bundle("block", feeds)).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let version = get(&c, "/feeds/re/file").await.1["version"]
        .as_str()
        .unwrap()
        .to_string();
    let path = format!("/feeds/re/file?base_version={version}&review_broad=true");
    let (st, v) = send(&path, json!(format!("{restored}||info^\n"))).await;
    assert_eq!(st, StatusCode::CONFLICT, "{v}");
    assert_eq!(rules(&v), [row("re", "||info^", 3, "broad")]);

    // A feed no block bundle lists isn't reviewed, nor is a bundle that doesn't block.
    manual_feed(&c, "rd", json!({})).await;
    let (st, v) = send("/feeds/rd/file?review_broad=true", json!("||com^\n")).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let allow = json!({"id": "rv2", "name": "rv2", "purpose": "allow", "feeds": []});
    put_entity(&c, "bundles", "rv2", allow.clone()).await;
    let mut gains = allow;
    gains["feeds"] = json!([{"feed": "rb"}]);
    let (st, v) = send("/bundles/rv2?review_broad=true", gains).await;
    assert_eq!(st, StatusCode::OK, "{v}");
}

/// The cancelling rules behind `bundle`'s grouped cross-feed cancellation warnings, by rule.
async fn cancellations(c: &Core, bundle: &str) -> BTreeMap<String, Value> {
    let (st, page) = get(c, &format!("/bundles/{bundle}/cancellations?limit=500")).await;
    assert_eq!(st, 200, "{page}");
    assert!(page["next_cursor"].is_null(), "{page}");
    page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| (i["rule"].as_str().unwrap_or_default().to_string(), i.clone()))
        .collect()
}

/// After a skipped scan, the next incremental scan meets every key: an exception pattern that
/// stayed was never scanned against the keys that didn't change.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_scan_after_a_skipped_one_meets_every_key() {
    let c = core().await;
    manual_feed(&c, "sa", json!({})).await;
    manual_feed(&c, "sb", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "sk1",
        json!({"id": "sk1", "name": "sk1", "purpose": "lookup_scope", "feeds": [{"feed": "sa"}, {"feed": "sb"}]}),
    )
    .await;
    save(&c, "sa", "||zz1.example^\n").await;
    let many: String = (0..=picket_core::compiler::guard::MAX_CANCELLERS)
        .map(|i| format!("@@||e{i:05}.test^|\n"))
        .collect();
    save(&c, "sb", &format!("{many}@@/^zz1\\.example$/\n")).await;
    build(&c, "sk1").await.unwrap();
    let (state, _) = alert(&c, "bundle_guardrail:sk1:cancel_scan")
        .await
        .expect("skipped");
    assert_eq!(state, "open");
    assert!(cancellations(&c, "sk1").await.is_empty());
    // The keyed exceptions leave; the pattern and the key it cancels don't change.
    save(&c, "sb", "@@/^zz1\\.example$/\n").await;
    build(&c, "sk1").await.unwrap();
    let (state, _) = alert(&c, "bundle_guardrail:sk1:cancel_scan").await.unwrap();
    assert_eq!(state, "resolved");
    let found = cancellations(&c, "sk1").await;
    let w = &found[r"@@/^zz1\.example$/"];
    assert_eq!(w["cancelled"], 1, "{w}");
    assert_eq!(w["exhaustive"], true, "{w}");
}

/// #87: an exception pattern meets every keyed block it may cancel, not a sample of the changed
/// keys, whichever chunk of cancellers it falls in; an exception pattern added later meets the
/// unchanged keys too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exception_patterns_meet_every_key_of_other_feeds() {
    let c = core().await;
    manual_feed(&c, "pa", json!({})).await;
    manual_feed(&c, "pb", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "pk1",
        json!({"id": "pk1", "name": "pk1", "purpose": "lookup_scope", "feeds": [{"feed": "pa"}, {"feed": "pb"}]}),
    )
    .await;
    // More changed keys than the old 2000-key sample; the cancelled block sorts after them all.
    let mut blocks: String = (0..2500).map(|i| format!("||k{i:04}.example^\n")).collect();
    blocks.push_str("||zz1.example^\n");
    save(&c, "pa", &blocks).await;
    save(&c, "pb", "@@/^zz1\\.example$/\n").await;
    build(&c, "pk1").await.unwrap();
    let found = cancellations(&c, "pk1").await;
    let w = &found["@@/^zz1\\.example$/"];
    assert_eq!(w["proven"], true, "{w}");
    assert_eq!(w["exhaustive"], true, "{w}");
    assert_eq!(w["cancelled"], 1, "{w}");
    assert!(
        alert(&c, "bundle_guardrail:pk1:cancel_scan_incomplete")
            .await
            .is_none()
    );

    // An exception pattern added when the block it cancels is unchanged (an incremental build
    // whose changed keys don't include it), after more than a chunk of other cancellers; and a
    // pattern standing for a key, which meets the rules at its key.
    let keyed: String = (0..1200).map(|i| format!("@@||e{i:04}.other^\n")).collect();
    let pats = "@@/^zz1\\.example$/\n@@/^k0007\\.example$/\n@@||k0011.example^|\n";
    save(&c, "pb", &format!("{keyed}{pats}")).await;
    build(&c, "pk1").await.unwrap();
    let found = cancellations(&c, "pk1").await;
    assert_eq!(found.len(), 3, "{:?}", found.keys());
    let w = &found["@@/^k0007\\.example$/"];
    assert_eq!(
        (w["proven"].clone(), w["cancelled"].clone()),
        (json!(true), json!(1)),
        "{w}"
    );
    assert_eq!(w["sample"], json!(["||k0007.example^ (pa)"]));
    assert_eq!(found["@@||k0011.example^|"]["cancelled"], 1);

    // The same inputs moved to another chunk, with an exception pattern added so the scan runs
    // again: the standing warning stays, raised once, and the new one is found.
    save(&c, "pb", &format!("{pats}@@/^k0013\\.example$/\n{keyed}")).await;
    build(&c, "pk1").await.unwrap();
    let found = cancellations(&c, "pk1").await;
    assert_eq!(found.len(), 4, "{:?}", found.keys());
    let a = alert_of(&c, &cancel_key("pk1", "pb")).await;
    assert_eq!((is_open(&a), a.count), (true, 1), "{a:?}");
    assert_eq!(a.details["cancellers"], 4, "{}", a.details);
    let w = &found["@@/^k0013\\.example$/"];
    assert_eq!(
        (w["exhaustive"].clone(), w["cancelled"].clone()),
        (json!(true), json!(1)),
        "{w}"
    );
    assert!(
        alert(&c, "bundle_guardrail:pk1:cancel_scan_incomplete")
            .await
            .is_none()
    );
}

/// #87: candidates the scan cuts show as an incomplete scan, never as a complete count, and the
/// warning resolves once a scan is complete again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cut_scan_says_so_and_resolves_when_complete() {
    let c = core().await;
    manual_feed(&c, "qa", json!({})).await;
    manual_feed(&c, "qb", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "qk1",
        json!({"id": "qk1", "name": "qk1", "purpose": "lookup_scope", "feeds": [{"feed": "qa"}, {"feed": "qb"}]}),
    )
    .await;
    let blocks: String = (0..1500).map(|i| format!("||k{i:04}.example.org^\n")).collect();
    save(&c, "qa", &blocks).await;
    // More keys below it than the scan reads per subdomain-wide exception.
    save(&c, "qb", "@@||example.org^\n").await;
    build(&c, "qk1").await.unwrap();
    let found = cancellations(&c, "qk1").await;
    let w = &found["@@||example.org^"];
    assert_eq!(w["proven"], true);
    assert_eq!(w["exhaustive"], false, "{w}");
    let a = alert_of(&c, &cancel_key("qk1", "qb")).await;
    assert!(a.title.contains("at least"), "{}", a.title);
    assert_eq!(a.details["exhaustive"], false, "{}", a.details);
    let (state, d) = alert(&c, "bundle_guardrail:qk1:cancel_scan_incomplete")
        .await
        .expect("an incomplete scan warns");
    assert_eq!(state, "open");
    assert_eq!(d["reasons"], json!(["below_cap"]), "{d}");
    // The exception leaves: the scan is complete again.
    save(&c, "qb", "@@||elsewhere.test^\n").await;
    build(&c, "qk1").await.unwrap();
    assert!(cancellations(&c, "qk1").await.is_empty());
    assert!(!is_open(&alert_of(&c, &cancel_key("qk1", "qb")).await));
    let (state, _) = alert(&c, "bundle_guardrail:qk1:cancel_scan_incomplete")
        .await
        .unwrap();
    assert_eq!(state, "resolved");
    // A `$badfilter` rule meets only its own key: the keys below it aren't read, nor cut. In a
    // block bundle it cancels nothing of another feed.
    save(&c, "qa", &format!("{blocks}||example.org^\n")).await;
    save(&c, "qb", "||example.org^$badfilter\n").await;
    put_entity(
        &c,
        "bundles",
        "qk3",
        json!({"id": "qk3", "name": "qk3", "feeds": [{"feed": "qa"}, {"feed": "qb"}]}),
    )
    .await;
    build(&c, "qk3").await.unwrap();
    assert!(cancellations(&c, "qk3").await.is_empty());
    put_entity(
        &c,
        "bundles",
        "qk2",
        json!({"id": "qk2", "name": "qk2", "purpose": "allow", "feeds": [{"feed": "qa"}, {"feed": "qb"}]}),
    )
    .await;
    build(&c, "qk2").await.unwrap();
    let found = cancellations(&c, "qk2").await;
    let w = &found["||example.org^$badfilter"];
    assert_eq!(w["exhaustive"], true, "{w}");
    assert_eq!(w["cancelled"], 1, "{w}");
    for key in [
        "bundle_guardrail:qk1:cancel_scan_incomplete",
        "bundle_guardrail:qk2:cancel_scan_incomplete",
    ] {
        assert!(alert(&c, key).await.is_none_or(|(state, _)| state == "resolved"));
    }
}

/// In a block bundle a `$badfilter` rule cancels only rules of its own feed: another provider's
/// identical block, pattern or IP rule stands, and so does its exception. Checked in both feed
/// orders against written-out decisions, for incremental builds (a cancellation added or removed,
/// with the other feed edited at the same time), a changed member rule type, and a build from
/// scratch after each step. Other purposes keep one list.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_badfilter_cancels_only_its_own_feeds_rules() {
    let c = core().await;
    manual_feed(&c, "fa", json!({})).await;
    manual_feed(&c, "fb", json!({})).await;
    let define = async |id: &str, purpose: &str, order: [&str; 2], fa_types: Value| {
        let feeds: Vec<Value> = order
            .iter()
            .map(|f| match *f {
                "fa" => json!({"feed": "fa", "rule_types": fa_types}),
                f => json!({"feed": f}),
            })
            .collect();
        put_entity(
            &c,
            "bundles",
            id,
            json!({"id": id, "name": id, "purpose": purpose, "feeds": feeds}),
        )
        .await;
    };
    let all = json!(["dns", "ip"]);
    let blocks = "||pl.ua^\n||both.example^\n||cond.example^\n||exc.example^\n@@||exc.example^\n\
                  ||kept.example^\n@@||kept.example^\n||ad*.pat.example^\n||192.0.2.1^\n";
    let own = "||pl.ua^$badfilter\n||both.example^$badfilter\n||cond.example^$badfilter,dnstype=AAAA\n\
               @@||exc.example^$badfilter\n||ad*.pat.example^$badfilter\n||192.0.2.1^$badfilter\n";
    let fa = format!("{blocks}{own}");
    let fb = "||pl.ua^\n||both.example^\n||both.example^$badfilter\n@@||kept.example^$badfilter\n\
              ||ad*.pat.example^\n||192.0.2.1^\n";
    let queries = || {
        [
            Q::name("www.pl.ua"),
            Q::name("both.example"),
            Q::name("cond.example"),
            Q {
                qtype: 28,
                ..Q::name("cond.example")
            },
            Q::name("exc.example"),
            Q::name("kept.example"),
            Q::name("ad1.pat.example"),
            Q::ip("192.0.2.1"),
        ]
    };
    // What each step edits, `fa`'s rule types, and the decision of each query above.
    type Step = (
        &'static str,
        &'static str,
        String,
        String,
        Value,
        [&'static str; 8],
    );
    let steps: [Step; 5] = [
        (
            "both cancel, or only fa",
            "fresh",
            fa.clone(),
            fb.into(),
            all.clone(),
            [
                "block", "none", "block", "none", "block", "none", "block", "block",
            ],
        ),
        (
            "fa's cancellations leave as fb's blocks do",
            "incremental",
            blocks.into(),
            "||both.example^\n||both.example^$badfilter\n@@||kept.example^$badfilter\n".into(),
            all.clone(),
            [
                "block", "block", "block", "block", "none", "none", "block", "block",
            ],
        ),
        (
            "fa's cancellations return as fb adds a condition's block",
            "incremental",
            fa.clone(),
            "||cond.example^\n||cond.example^$badfilter,dnstype=A\n".into(),
            all.clone(),
            ["none", "none", "block", "block", "block", "none", "none", "none"],
        ),
        (
            "fa gives only its address rules",
            "full",
            fa.clone(),
            fb.into(),
            json!(["ip"]),
            ["block", "none", "none", "none", "none", "none", "block", "block"],
        ),
        (
            "fa gives every rule again",
            "full",
            fa.clone(),
            fb.into(),
            all.clone(),
            [
                "block", "none", "block", "none", "block", "none", "block", "block",
            ],
        ),
    ];
    for (step, mode, fa, fb, types, want) in steps {
        save(&c, "fa", &fa).await;
        save(&c, "fb", &fb).await;
        for (id, order) in [("iso-ab", ["fa", "fb"]), ("iso-ba", ["fb", "fa"])] {
            define(id, "block", order, types.clone()).await;
            // As the feeds changed, then from scratch.
            for mode in [mode, "fresh"] {
                if mode == "fresh" {
                    retire(&c, id).await;
                }
                let head = build(&c, id).await.unwrap();
                let (_, st) = get(&c, &format!("/bundles/{id}/status")).await;
                assert_eq!(st["stats"]["mode"], mode, "{step}: {id}: {st}");
                let (bundle, pages, _) = load(&c, &head);
                let reference = reference(&c, id).await;
                for (q, want) in queries().iter().zip(want) {
                    assert_eq!(decide(&bundle, &pages, q), want, "{step}: {id}: {mode}: {q:?}");
                    assert_eq!(decide_ref(&reference, q), want, "{step}: {id}: reference: {q:?}");
                }
            }
        }
    }
    // An allow bundle's feeds are one list: fa's cancellation takes fb's rule out too.
    define("iso-allow", "allow", ["fa", "fb"], all).await;
    let head = build(&c, "iso-allow").await.unwrap();
    let (bundle, pages, _) = load(&c, &head);
    assert_eq!(decide(&bundle, &pages, &Q::name("www.pl.ua")), "none");
    assert_eq!(decide(&bundle, &pages, &Q::ip("192.0.2.1")), "none");
}

/// #1477: exceptions meet the IP ranges (`plain` addresses and CIDR blocks) of other feeds: one
/// naming an address a range holds cancels it, and a pattern that may match an address's text may
/// cancel one (unproven). A range added later is met in an incremental build.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exceptions_meet_ip_ranges_of_other_feeds() {
    let c = core().await;
    manual_feed(&c, "ra", json!({"format": "plain"})).await;
    manual_feed(&c, "rb", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "rk1",
        json!({"id": "rk1", "name": "rk1", "purpose": "reference", "feeds": [{"feed": "ra"}, {"feed": "rb"}]}),
    )
    .await;
    save(&c, "ra", "192.0.2.0/24\n2001:db8::/32\n").await;
    save(
        &c,
        "rb",
        "@@||192.0.2.1^\n@@||192.0.2.1^|\n@@||2001:db8::1^\n@@||198.51.100.1^\n@@||ads.example^\n",
    )
    .await;
    build(&c, "rk1").await;
    let found = cancellations(&c, "rk1").await;
    assert_eq!(found.len(), 3, "{:?}", found.keys());
    for rule in ["@@||192.0.2.1^", "@@||192.0.2.1^|"] {
        let w = &found[rule];
        assert_eq!(
            (
                w["proven"].clone(),
                w["exhaustive"].clone(),
                w["cancelled"].clone()
            ),
            (json!(true), json!(true), json!(1)),
            "{w}"
        );
        assert_eq!(w["sample"], json!(["192.0.2.0/24 (ra)"]), "{w}");
    }
    // An IPv6 literal stays a pattern: the scan doesn't prove which addresses it matches.
    let w = &found["@@||2001:db8::1^"];
    assert_eq!(
        (w["proven"].clone(), w["cancelled"].clone()),
        (json!(false), json!(0)),
        "{w}"
    );

    // A range added later holds the address an unchanged exception names.
    save(&c, "ra", "192.0.2.0/24\n2001:db8::/32\n198.51.100.0/24\n").await;
    build(&c, "rk1").await;
    let found = cancellations(&c, "rk1").await;
    assert_eq!(found.len(), 4, "{:?}", found.keys());
    let w = &found["@@||198.51.100.1^"];
    assert_eq!(
        (w["proven"].clone(), w["cancelled"].clone()),
        (json!(true), json!(1)),
        "{w}"
    );
    assert_eq!(w["sample"], json!(["198.51.100.0/24 (ra)"]), "{w}");
}

/// The raw rules of a bundle's open `broad_block` alerts, sorted.
async fn broad_rules(c: &Core, bundle: &str) -> Vec<String> {
    let mut r: Vec<String> = open_alerts(c, "broad_block", bundle)
        .await
        .iter()
        .filter_map(|a| a.details["rule"].as_str().map(str::to_string))
        .collect();
    r.sort();
    r
}

/// A restricted rule with no pattern text (`$dnstype=A`, stored with an empty key) matches every
/// name for what it restricts, so it raises `broad_block` (bundles.md §2) in a fresh build, in a
/// full one (a feed added to a built bundle) and in an incremental one, like `*$client=…`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn empty_pattern_rules_raise_broad_alerts_in_every_build() {
    let c = core().await;
    // Fresh.
    manual_feed(&c, "ea", json!({})).await;
    save(&c, "ea", "||ads.example^\n$dnstype=A\n*$client=192.168.1.9\n").await;
    put_entity(
        &c,
        "bundles",
        "eb",
        json!({"id": "eb", "name": "eb", "feeds": [{"feed": "ea"}]}),
    )
    .await;
    build(&c, "eb").await.unwrap();
    assert_eq!(
        broad_rules(&c, "eb").await,
        ["$dnstype=A", "*$client=192.168.1.9"]
    );
    // Full: a feed holding one joins the built bundle (a changed definition).
    manual_feed(&c, "ec", json!({})).await;
    save(&c, "ec", "||tracker.example^\n$client=192.168.1.5\n").await;
    put_entity(
        &c,
        "bundles",
        "eb",
        json!({"id": "eb", "name": "eb", "feeds": [{"feed": "ea"}, {"feed": "ec"}]}),
    )
    .await;
    build(&c, "eb").await.unwrap();
    assert_eq!(
        broad_rules(&c, "eb").await,
        ["$client=192.168.1.5", "$dnstype=A", "*$client=192.168.1.9"]
    );
    // Incremental: a new one in a member feed.
    save(&c, "ec", "||tracker.example^\n$client=192.168.1.5\n$ctag=kids\n").await;
    build(&c, "eb").await.unwrap();
    assert_eq!(
        broad_rules(&c, "eb").await,
        [
            "$client=192.168.1.5",
            "$ctag=kids",
            "$dnstype=A",
            "*$client=192.168.1.9"
        ]
    );
}

/// Each open `broad_block` of a bundle: its raw rule → (severity, count).
async fn broad_severities(c: &Core, bundle: &str) -> BTreeMap<String, (String, u64)> {
    open_alerts(c, "broad_block", bundle)
        .await
        .into_iter()
        .map(|a| {
            (
                a.details["rule"].as_str().unwrap().to_string(),
                (
                    serde_json::to_value(a.severity)
                        .unwrap()
                        .as_str()
                        .unwrap()
                        .to_string(),
                    a.count as u64,
                ),
            )
        })
        .collect()
}

/// #67: a manual feed's broad block restricted to a selected audience (a positive `$client` or
/// `$ctag`, no broad source range) is a warning, the same for every equivalent form and in
/// fresh, full and incremental builds; exclusion-only selectors, broad source ranges, `$dnstype`
/// or `$denyallow` alone and unscoped rules stay critical. An open critical finding the policy
/// now puts at warning (an older release's) is reclassified in place: one alert, count and
/// history kept. Unchanged rebuilds count nothing; a rule that leaves resolves.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scoped_manual_broad_blocks_are_warnings() {
    let c = core().await;
    let warning = [
        "$client=kids-tablet",
        "*$client=kids-tablet",
        "||*^$client=kids-tablet",
        "/./$client=kids-tablet",
        "||com^$client=kids-tablet",
        "$ctag=kids",
        "$client=kids-tablet,dnstype=A",
        "$client=kids-tablet,denyallow=school.example",
        "$client=~admin,ctag=kids",
        "$client=192.168.1.9",
    ];
    let critical = [
        "$client=~kids-tablet",
        "$ctag=~kids",
        "$client=0.0.0.0/0",
        "$client=192.168.1.0/24",
        "$client=kids-tablet|192.168.0.0/16",
        "$dnstype=A",
        "*$denyallow=school.example",
        "||com^",
    ];
    let expected = |rules: &[&str]| -> BTreeMap<String, String> {
        rules
            .iter()
            .map(|r| {
                let sev = if warning.contains(r) {
                    "warning"
                } else {
                    "critical"
                };
                (r.to_string(), sev.to_string())
            })
            .collect()
    };
    let severities = |m: BTreeMap<String, (String, u64)>| -> BTreeMap<String, String> {
        m.into_iter().map(|(k, (s, _))| (k, s)).collect()
    };
    // Fresh: half of each list.
    manual_feed(&c, "sa", json!({})).await;
    let first: Vec<&str> = warning[..5].iter().chain(&critical[..4]).copied().collect();
    save(&c, "sa", &format!("||ads.example^\n{}\n", first.join("\n"))).await;
    put_entity(
        &c,
        "bundles",
        "sb",
        json!({"id": "sb", "name": "sb", "feeds": [{"feed": "sa"}]}),
    )
    .await;
    build(&c, "sb").await.unwrap();
    assert_eq!(severities(broad_severities(&c, "sb").await), expected(&first));
    // Incremental: the rest of the first list joins the feed.
    let mut all_a: Vec<&str> = first.clone();
    all_a.extend(&warning[5..8]);
    all_a.extend(&critical[4..6]);
    save(&c, "sa", &format!("||ads.example^\n{}\n", all_a.join("\n"))).await;
    build(&c, "sb").await.unwrap();
    assert_eq!(severities(broad_severities(&c, "sb").await), expected(&all_a));
    // Full: a second manual feed with the rest joins the built bundle.
    manual_feed(&c, "sc", json!({})).await;
    let rest: Vec<&str> = warning[8..].iter().chain(&critical[6..]).copied().collect();
    save(&c, "sc", &format!("{}\n", rest.join("\n"))).await;
    put_entity(
        &c,
        "bundles",
        "sb",
        json!({"id": "sb", "name": "sb", "feeds": [{"feed": "sa"}, {"feed": "sc"}]}),
    )
    .await;
    build(&c, "sb").await.unwrap();
    let mut every: Vec<&str> = all_a.clone();
    every.extend(&rest);
    assert_eq!(severities(broad_severities(&c, "sb").await), expected(&every));
    let scoped = open_alerts(&c, "broad_block", "sb")
        .await
        .into_iter()
        .find(|a| a.details["rule"] == "$ctag=kids")
        .unwrap();
    assert_eq!(
        (
            scoped.details["feed"].as_str(),
            scoped.details["scope"].as_str(),
            scoped.details["line"].is_number()
        ),
        (Some("sa"), Some("selected_audience"), true),
        "{}",
        scoped.details
    );
    assert!(scoped.title.contains("selected audience"), "{}", scoped.title);
    // An older release's critical finding of a scoped rule: reclassified at the next commit, in
    // place, without a new occurrence or a second open alert.
    let key = open_alerts(&c, "broad_block", "sb")
        .await
        .into_iter()
        .find(|a| a.details["rule"] == "$client=kids-tablet")
        .unwrap()
        .dedupe_key;
    let k2 = key.clone();
    c.state
        .db
        .write(move |db| {
            db.execute(
                "UPDATE alerts SET severity = 'critical', title = 'A broad block' WHERE dedupe_key = ?1",
                [&k2],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    save(&c, "sc", &format!("{}\n||more.example^\n", rest.join("\n"))).await;
    build(&c, "sb").await.unwrap();
    let now = broad_severities(&c, "sb").await;
    assert_eq!(severities(now.clone()), expected(&every));
    assert!(
        now.values().all(|(_, n)| *n == 1),
        "unchanged rules count nothing: {now:?}"
    );
    let (a, history, _) = {
        let a = c.state.alerts.get_by_key(&key).await.unwrap().unwrap();
        c.state.alerts.get(a.id).await.unwrap()
    };
    assert_eq!(a.count, 1);
    assert!(a.title.contains("selected audience"), "{}", a.title);
    assert!(history.iter().any(|h| h.change == "reclassified"), "{history:?}");
    assert_eq!(
        open_alerts(&c, "broad_block", "sb")
            .await
            .iter()
            .filter(|a| a.details["rule"] == "$client=kids-tablet")
            .count(),
        1
    );
    // The scoped rule leaves its feed: its finding resolves; the rest stand.
    let left: Vec<&str> = all_a
        .iter()
        .copied()
        .filter(|r| *r != "$client=kids-tablet")
        .collect();
    save(&c, "sa", &format!("||ads.example^\n{}\n", left.join("\n"))).await;
    build(&c, "sb").await.unwrap();
    assert_eq!(
        c.state.alerts.get_by_key(&key).await.unwrap().unwrap().state,
        picket_core::alerts::AlertState::Resolved
    );
    let mut remaining = left.clone();
    remaining.extend(&rest);
    assert_eq!(severities(broad_severities(&c, "sb").await), expected(&remaining));
}

/// Reference bundles: a block entry from a feed whose category enables the reference bundle
/// records a warning and raises `safety_finding`; the key keeps blocking; the warning resolves
/// when the entry leaves.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn warn_bundles_record_warnings() {
    let c = core().await;
    save(&c, "manual-warn", "||mycompany.example^\n").await;
    build(&c, "warn-common").await;
    manual_feed(&c, "wf", json!({"category": "security"})).await;
    put_entity(
        &c,
        "bundles",
        "wb",
        json!({"id": "wb", "name": "wb", "feeds": [{"feed": "wf"}]}),
    )
    .await;
    save(&c, "wf", "||ads.mycompany.example^\n||ads.example^\n").await;
    let head = build(&c, "wb").await.unwrap();
    let (_, w) = get(&c, "/bundles/wb/safety-findings").await;
    let items = w["findings"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{w}");
    assert_eq!(items[0]["value"], "ads.mycompany.example");
    assert_eq!(items[0]["by_bundle"], "warn-common");
    assert_eq!(items[0]["kind"], "warn");
    assert_eq!(
        alert(&c, "safety_finding:warn-common:wf").await.unwrap().0,
        "open"
    );
    // It keeps blocking.
    let (b, pages, _) = load(&c, &head);
    assert_eq!(decide(&b, &pages, &Q::name("ads.mycompany.example")), "block");
    // The entry leaves its feed: the warning and the alert resolve.
    save(&c, "wf", "||ads.example^\n").await;
    build(&c, "wb").await;
    let (_, w) = get(&c, "/bundles/wb/safety-findings").await;
    assert!(w["findings"]["items"].as_array().unwrap().is_empty(), "{w}");
    assert_eq!(
        alert(&c, "safety_finding:warn-common:wf").await.unwrap().0,
        "resolved"
    );
}

/// A failed build keeps the previous version and raises `bundle_build_failed`; the next good
/// build resolves it (core.md §9).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_build_keeps_the_previous_version() {
    let c = core().await;
    manual_feed(&c, "ff", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "fb",
        json!({"id": "fb", "name": "fb", "feeds": [{"feed": "ff"}]}),
    )
    .await;
    save(&c, "ff", "||a.example^\n").await;
    let h1 = build(&c, "fb").await.unwrap();
    // Damage the published rich.json: the next incremental build can't continue from it.
    let (_, _, head) = load(&c, &h1);
    let rich = head.segment(picket_bundle::head::RICH).unwrap().to_string();
    let path = picket_core::blobs::path(c.dir.path(), &rich).unwrap();
    let good = std::fs::read(&path).unwrap();
    std::fs::write(&path, b"{broken").unwrap();
    save(&c, "ff", "||a.example^\n||b.example^\n").await;
    let mut events = c.state.compiler.events();
    c.state.compiler.request(
        &picket_core::compiler::BuildCx::of(&c.state),
        "fb",
        picket_core::compiler::Request::default(),
        picket_core::scheduler::Priority::P0,
    );
    match common::wait::next_build(&c, &mut events, "fb").await {
        picket_core::compiler::BuildEvent::Failed { error, .. } => {
            assert!(!error.is_empty());
        }
        e => panic!("expected the build to fail: {e:?}"),
    }
    assert_eq!(build_row(&c, "fb").await.unwrap().0, "failed");
    assert_eq!(
        build_row(&c, "fb").await.unwrap().1.as_deref(),
        Some(h1.as_str()),
        "the previous version stays"
    );
    assert_eq!(alert(&c, "bundle_build_failed:fb").await.unwrap().0, "open");
    let (_, st) = get(&c, "/bundles/fb/status").await;
    assert_eq!(st["status"], "failed");
    std::fs::write(&path, good).unwrap();
    let h2 = build(&c, "fb").await.unwrap();
    assert_ne!(h1, h2);
    assert_eq!(alert(&c, "bundle_build_failed:fb").await.unwrap().0, "resolved");
}

/// Conditional `$badfilter` rules copy their suppressors into every rule they target: a build that
/// would copy more than `MAX_SUPPRESSOR_COPIES` is refused and the previous version stays, whether
/// the target × `$badfilter` pairs sit in one identity group or are split across keys.
/// Below the cap, a conditional `$badfilter` still removes its target only for its own queries.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn too_many_suppressor_copies_refuse_the_build() {
    let c = core().await;
    manual_feed(&c, "sf", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "sb",
        json!({"id": "sb", "name": "sb", "feeds": [{"feed": "sf"}]}),
    )
    .await;
    save(&c, "sf", "||c.example^\n||c.example^$badfilter,dnstype=AAAA\n").await;
    let h1 = build(&c, "sb").await.unwrap();
    let (b, pages, _) = load(&c, &h1);
    let aaaa = Q {
        qtype: 28,
        ..Q::name("c.example")
    };
    assert_eq!(decide(&b, &pages, &Q::name("c.example")), "block");
    assert_ne!(decide(&b, &pages, &aaaa), "block");
    let m = reference(&c, "sb").await;
    assert_eq!(decide_ref(&m, &Q::name("c.example")), "block");
    assert_ne!(decide_ref(&m, &aaaa), "block");
    // A feed can have a quarter of the cap, so it takes the pairs of five: (groups, targets and conditional
    // `$badfilter` rules per group).
    let feeds = ["s1", "s2", "s3", "s4", "s5"];
    for feed in feeds {
        manual_feed(&c, feed, json!({})).await;
    }
    for (groups, n) in [(1, 110), (10, 34)] {
        let mut list = String::new();
        for g in 0..groups {
            for t in 0..n {
                list.push_str(&format!("||g{g}.example^$denyallow=t{t}.example\n"));
            }
            for x in 0..n {
                list.push_str(&format!("||g{g}.example^$badfilter,denyallow=b{x}.example\n"));
            }
        }
        for feed in feeds {
            save(&c, feed, &list).await;
        }
        let mut events = c.state.compiler.events();
        let members: Vec<_> = ["sf"].iter().chain(&feeds).map(|f| json!({"feed": f})).collect();
        let def = json!({"id": "sb", "name": "sb", "feeds": members});
        put_entity(&c, "bundles", "sb", def).await;
        c.state.compiler.request(
            &picket_core::compiler::BuildCx::of(&c.state),
            "sb",
            picket_core::compiler::Request::default(),
            picket_core::scheduler::Priority::P0,
        );
        match common::wait::next_build(&c, &mut events, "sb").await {
            picket_core::compiler::BuildEvent::Failed { error, .. } => {
                assert!(error.contains("suppressor"), "{groups}: {error}");
            }
            e => panic!("expected the build to be refused ({groups} groups): {e:?}"),
        }
        assert_eq!(
            build_row(&c, "sb").await.unwrap().1.as_deref(),
            Some(h1.as_str()),
            "the previous version stays"
        );
    }
}

/// Publishing (bundles.md §7; core.md §4): a new version changes the head an edge's config object
/// names; a head past the edge's `bundle_budget_mib` isn't named (the edge keeps its version) and
/// `bundle_over_budget` names the edge and the bundle; serving the config pins what it names.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn versions_reach_edge_configs_within_budgets() {
    let c = core().await;
    let edge = common::edge::FakeEdge::registered(&c, "e1").await;
    // Its synchronous lookup provider (below) renders once the edge has reported the module.
    edge.report_modules(&c).await;
    save(&c, "manual-block", "||blocked.example^\n").await;
    let h1 = build(&c, "block-common").await.unwrap();
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    let named = |c: &Core| {
        c.state
            .edges
            .publisher
            .current(&edge.id)
            .unwrap()
            .manifest
            .bundles
            .get("block-common")
            .cloned()
    };
    assert_eq!(named(&c).as_deref(), Some(h1.as_str()));
    // A new version is named.
    save(&c, "manual-block", "||blocked.example^\n||also.example^\n").await;
    let h2 = build(&c, "block-common").await.unwrap();
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    assert_eq!(named(&c).as_deref(), Some(h2.as_str()));
    // A version too large for the edge's budget (its stats say 1 GiB): the edge keeps h2.
    // Inflated in its commit's own transaction, so the publisher's own render (debounced after
    // the commit) never sees it small.
    let sql = format!(
        "CREATE TRIGGER inflate_h3 AFTER INSERT ON bundle_versions
         WHEN NEW.bundle_id = 'block-common' AND NEW.head_id NOT IN ('{h1}', '{h2}')
         BEGIN UPDATE bundle_versions SET stats_json = json_set(stats_json, '$.edge_mem_bytes', 1073741824)
           WHERE bundle_id = NEW.bundle_id AND head_id = NEW.head_id; END"
    );
    c.state
        .db
        .write(move |db| {
            db.execute(&sql, [])?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    save(
        &c,
        "manual-block",
        "||blocked.example^\n||also.example^\n||third.example^\n",
    )
    .await;
    let h3 = build(&c, "block-common").await.unwrap();
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    assert_eq!(
        named(&c).as_deref(),
        Some(h2.as_str()),
        "the edge stays on its version"
    );
    let bundle_alert = format!("bundle_over_budget:{}:block-common", edge.id);
    let a = alert(&c, &bundle_alert).await.unwrap();
    assert_eq!(a.0, "open");
    assert_eq!(a.1["wanted_head"], h3);
    // While verdict directories alone exceed the budget, the publisher cannot evaluate h3.
    c.state.clock.pin(true);
    put_entity(
        &c,
        "lookup-providers",
        "lp",
        json!({
            "id": "lp", "name": "lp", "module": "http_json",
            "config": {"url": "https://lookup.example/{domain}",
                       "verdict": {"path": "$.risk", "block_if": ">= 7"}},
            "recheck": {"enabled": false}
        }),
    )
    .await;
    put_entity(&c, "profiles", "with-lookup", json!({
        "id": "with-lookup", "name": "With lookup", "lookup_providers": [{"provider": "lp", "timing": "before_answer"}]
    })).await;
    let mut signals = common::wait::Signals::of(&c.state);
    signals
        .until("the verdict directory", || async {
            c.state
                .db
                .read(|db| {
                    Ok::<_, anyhow::Error>(db.query_row(
                        "SELECT EXISTS(SELECT 1 FROM verdict_set_state WHERE provider_id = 'lp')",
                        [],
                        |row| row.get(0),
                    )?)
                })
                .await
                .unwrap()
        })
        .await;
    let directory_alert = format!("bundle_over_budget:{}:verdict:directories", edge.id);
    let mut edge_def = serde_json::to_value(&c.state.config.model().await.unwrap().edges[&edge.id]).unwrap();
    let initial_budget = edge_def["bundle_budget_mib"].as_u64().unwrap();
    assert!(initial_budget < 768, "the budget is raised below");
    for (index_bytes, budget_mib, expected_directory_state) in [
        (1_i64 << 30, initial_budget, "open"),
        (1_i64 << 30, 768, "open"),
        (2_i64 << 30, 768, "open"),
        (0, 768, "resolved"),
    ] {
        if edge_def["bundle_budget_mib"] != budget_mib {
            edge_def["bundle_budget_mib"] = json!(budget_mib);
            put_entity(&c, "edges", &edge.id, edge_def.clone()).await;
        }
        c.state
            .db
            .write(move |db| {
                assert_eq!(
                    db.execute(
                        "UPDATE verdict_set_state SET index_bytes = ?1 WHERE provider_id = 'lp'",
                        [index_bytes]
                    )?,
                    1
                );
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
        c.state.edges.publisher.render(&c.state, None).await.unwrap();
        let (directory_state, details) = alert(&c, &directory_alert).await.unwrap();
        assert_eq!(directory_state, expected_directory_state);
        if directory_state == "open" {
            assert_eq!(details["directory_bytes"], index_bytes);
            assert_eq!(details["budget_bytes"], budget_mib << 20);
        }
        let (state, details) = alert(&c, &bundle_alert).await.unwrap();
        assert_eq!(state, "open");
        assert_eq!(details["wanted_head"], h3);
        // The served object stays, and the edge's config view says why (N10 of the #234
        // review): the directories while they alone pass the budget, then the bundle again.
        assert_eq!(named(&c).as_deref(), Some(h2.as_str()), "the served object stays");
        let (status, view) = get(&c, &format!("/edges/{}/config", edge.id)).await;
        assert!(status.is_success(), "{view}");
        if expected_directory_state == "open" {
            assert_eq!(view["held"]["reason"], "over_budget", "{view}");
            let message = view["held"]["message"].as_str().unwrap_or_default();
            assert!(
                message.contains("verdict sets")
                    && message.contains(&format!("take {} MiB", index_bytes >> 20))
                    && message.contains(&format!("budget of {budget_mib} MiB")),
                "{message}"
            );
        } else {
            // Only the bundle is kept back again; nothing holds the whole object.
            assert!(view["held"].is_null(), "{view}");
            assert_eq!(view["kept_bundles"][0]["bundle"], "block-common", "{view}");
            assert_eq!(view["kept_bundles"][0]["wanted"], h3.as_str(), "{view}");
        }
    }
    // Verdict sets whose overlays alone pass the overlay budget: they are named, not the bundles, and
    // the alert of a bundle that isn't looked at meanwhile stays.
    let sets = |sql: &'static str| {
        c.state.db.write(move |db| {
            db.execute_batch(sql)?;
            Ok::<_, anyhow::Error>(())
        })
    };
    sets(
        "CREATE TRIGGER stays_large AFTER UPDATE ON verdict_set_state WHEN NEW.overlay_bytes < 1073741824
         BEGIN UPDATE verdict_set_state SET overlay_bytes = 1073741824 WHERE provider_id = NEW.provider_id; END;
         UPDATE verdict_set_state SET overlay_bytes = 1073741824;",
    )
    .await
    .unwrap();
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    let overlay_alert = format!("bundle_over_budget:{}:verdict:overlays", edge.id);
    let (state, details) = alert(&c, &overlay_alert).await.expect("the sets' own alert");
    assert_eq!(
        (state.as_str(), &details["overlay_bytes"]),
        ("open", &json!(1 << 30))
    );
    assert_eq!(alert(&c, &bundle_alert).await.unwrap().0, "open");
    let (_, view) = get(&c, &format!("/edges/{}/config", edge.id)).await;
    let message = view["held"]["message"].as_str().unwrap();
    assert!(message.contains("verdict sets"), "{message}");
    assert_eq!(view["kept_bundles"], json!([]), "{view}");
    // The sets' overlays fit again, but not with the bundle's, and now their directories don't fit: the
    // alert about their overlays is over all the same.
    sets(
        "DROP TRIGGER stays_large;
         CREATE TRIGGER stays_large AFTER UPDATE ON verdict_set_state WHEN NEW.index_bytes < 1073741824
         BEGIN UPDATE verdict_set_state SET index_bytes = 1073741824 WHERE provider_id = NEW.provider_id; END;
         UPDATE verdict_set_state SET overlay_bytes = 0, index_bytes = 1073741824;
         UPDATE bundle_versions SET stats_json = json_set(stats_json, '$.overlay_bytes', 1073741824)
          WHERE bundle_id = 'block-common';",
    )
    .await
    .unwrap();
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    assert_eq!(alert(&c, &directory_alert).await.unwrap().0, "open");
    assert_eq!(alert(&c, &overlay_alert).await.unwrap().0, "resolved");
    sets(
        "DROP TRIGGER stays_large; UPDATE verdict_set_state SET index_bytes = 0;
         UPDATE bundle_versions SET stats_json = json_set(stats_json, '$.overlay_bytes', 0)
          WHERE bundle_id = 'block-common';",
    )
    .await
    .unwrap();
    c.state.edges.publisher.render(&c.state, None).await.unwrap();
    assert_eq!(alert(&c, &overlay_alert).await.unwrap().0, "resolved");
    assert_eq!(alert(&c, &bundle_alert).await.unwrap().0, "open");
    // Serving the config pins the head it names.
    let r = edge
        .http
        .get(format!(
            "https://127.0.0.1:{}/objects/configs/{}.json",
            edge.port, edge.fp_path
        ))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success());
    let pinned: i64 = c
        .state
        .db
        .read(|db| {
            Ok::<_, anyhow::Error>(db.query_row(
                "SELECT count(*) FROM edge_pins WHERE kind = 'bundle' AND target = 'block-common'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert!(pinned >= 1);
    // The head and its blobs are served to the pinned edge.
    let r = edge
        .http
        .get(format!(
            "https://127.0.0.1:{}/objects/bundles/block-common/heads/{h2}.json",
            edge.port
        ))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success());
    let head: picket_bundle::Head = serde_json::from_slice(&r.bytes().await.unwrap()).unwrap();
    let base = &head.shards[0].base;
    let r = edge
        .http
        .get(format!("https://127.0.0.1:{}/objects/blobs/{base}", edge.port))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success());
}

/// The UI API (core.md §12 Bundles): status, versions, build now, explain with the reference
/// matcher.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bundle_routes() {
    let c = core().await;
    manual_feed(&c, "uf", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "ub",
        json!({"id": "ub", "name": "ub", "feeds": [{"feed": "uf"}]}),
    )
    .await;
    save(&c, "uf", "||ads.example^\n@@||ok.ads.example^\n").await;
    let head = build(&c, "ub").await.unwrap();
    let (st, all) = get(&c, "/bundle-status").await;
    assert!(st.is_success());
    assert!(
        all.as_array()
            .unwrap()
            .iter()
            .any(|b| b["bundle"] == "ub" && b["head"] == head)
    );
    let (_, s) = get(&c, "/bundles/ub/status").await;
    assert_eq!(s["status"], "ok");
    assert!(!s["shards"].as_array().unwrap().is_empty());
    let (_, e) = get(&c, "/bundles/ub/explain?name=x.ads.example").await;
    assert_eq!(e["outcome"], "block");
    assert_eq!(e["matches"][0]["rule"], "||ads.example^");
    let (_, e) = get(&c, "/bundles/ub/explain?name=ok.ads.example").await;
    assert_eq!(e["outcome"], "exception");
    let r = ui(&c, Method::POST, "/bundles/ub/build")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::ACCEPTED);
    settle(&c, "ub").await;
    let (st, _) = get(&c, "/bundles/nope/status").await;
    assert_eq!(st, reqwest::StatusCode::NOT_FOUND);
}

/// Explaining an address (#143, item 94): the rules keyed at its text labels count beside its IP
/// rules, as they do on the edge (`lookup_ip`) and in the reference matcher (`match_ip`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn explain_matches_an_address_by_its_text_too() {
    let c = core().await;
    manual_feed(&c, "xf", json!({})).await;
    manual_feed(&c, "xh", json!({"format": "hosts"})).await;
    put_entity(
        &c,
        "bundles",
        "xb",
        json!({"id": "xb", "name": "xb", "feeds": [{"feed": "xf"}, {"feed": "xh"}]}),
    )
    .await;
    save(&c, "xf", "||3.2.1^\n").await;
    save(&c, "xh", "192.0.2.1 5.6.7.8\n").await;
    let head = build(&c, "xb").await.unwrap();
    let (b, pages, _) = load(&c, &head);
    let reference = reference(&c, "xb").await;
    for (addr, rule) in [("4.3.2.1", "||3.2.1^"), ("5.6.7.8", "192.0.2.1 5.6.7.8")] {
        let q = Q::ip(addr);
        let want = decide_ref(&reference, &q);
        assert_eq!(decide(&b, &pages, &q), want, "{addr}: the edge");
        assert_ne!(want, "none", "{addr}");
        let (_, e) = get(&c, &format!("/bundles/xb/explain?name={addr}")).await;
        assert_ne!(e["outcome"], "none", "{addr}: {e}");
        assert_eq!(e["matches"][0]["rule"], rule, "{addr}: {e}");
    }
}

/// Explain decides an address as the published bundle does with more IP rules than it could read at
/// once: it looks up those that cover the address.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn explain_finds_an_address_among_any_number_of_ip_rules() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    let mut text = String::from("192.0.2.0/24\n@@||192.0.2.7^|\n");
    for i in 0..200_000u32 {
        text.push_str(&format!("{}\n", std::net::Ipv4Addr::from(0x0a00_0000 + 2 * i)));
    }
    lists.set(&c, "many", &text).await;
    put_entity(
        &c,
        "bundles",
        "ipb",
        json!({"id": "ipb", "name": "ipb", "feeds": [{"feed": "many"}]}),
    )
    .await;
    let head = build(&c, "ipb").await.unwrap();
    let (b, pages, _) = load(&c, &head);
    for (addr, blocked, rule) in [
        ("192.0.2.8", true, Some("192.0.2.0/24")),
        ("192.0.2.7", false, Some("192.0.2.0/24")),
        ("10.0.0.2", true, Some("10.0.0.2")),
        ("10.0.0.3", false, None),
    ] {
        assert_eq!(decide(&b, &pages, &Q::ip(addr)) == "block", blocked, "{addr}");
        let (_, e) = get(&c, &format!("/bundles/ipb/explain?name={addr}")).await;
        assert_eq!(e["outcome"] == "block", blocked, "{addr}: {e}");
        assert_eq!(e["partial"], false, "{addr}: {e}");
        let matched: Vec<&str> = e["matches"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|m| m["rule"].as_str())
            .collect();
        match rule {
            Some(rule) => assert!(matched.contains(&rule), "{addr}: {e}"),
            None => assert!(matched.is_empty(), "{addr}: {e}"),
        }
    }
}

/// Which of two rewrites of an address answers depends on the rules before them in the bundle, which
/// needn't cover the address.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn explain_orders_an_addresss_rewrites_as_the_bundle_does() {
    let c = core().await;
    manual_feed(&c, "rf", json!({})).await;
    save(
        &c,
        "rf",
        "||1.2.3.5^\n||1.2.3.4^$dnsrewrite=NXDOMAIN\n||1.2.3.4^$dnsrewrite=REFUSED\n",
    )
    .await;
    put_entity(
        &c,
        "bundles",
        "rb",
        json!({"id": "rb", "name": "rb", "feeds": [{"feed": "rf"}]}),
    )
    .await;
    let head = build(&c, "rb").await.unwrap();
    let (b, pages, _) = load(&c, &head);
    let (_, e) = get(&c, "/bundles/rb/explain?name=1.2.3.4").await;
    assert_eq!(decide(&b, &pages, &Q::ip("1.2.3.4")), "rewrite rcode 5");
    assert_eq!(e["outcome"]["rewrite"]["rcode"], 5, "{e}");
}

/// Explain says so when a bundle has more patterns than it reads: it checked none of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn explain_says_when_it_left_the_patterns_out() {
    let c = core().await;
    // Three feeds have more together than a build takes.
    let mut feeds = Vec::new();
    for (feed, own) in [("pf", "||keyed.example^\n"), ("pg", ""), ("ph", "")] {
        manual_feed(&c, feed, json!({})).await;
        let patterns = (0..67_000).map(|i| format!("||p{i}*.{feed}.example.org^\n"));
        save(&c, feed, &patterns.chain([own.to_string()]).collect::<String>()).await;
        feeds.push(json!({"feed": feed}));
    }
    put_entity(
        &c,
        "bundles",
        "pb",
        json!({"id": "pb", "name": "pb", "purpose": "lookup_scope", "feeds": feeds}),
    )
    .await;
    for (name, outcome) in [("keyed.example", "in_scope"), ("p7x.pf.example.org", "none")] {
        let (_, e) = get(&c, &format!("/bundles/pb/explain?name={name}")).await;
        assert_eq!(e["outcome"], outcome, "{e}");
        assert_eq!(e["partial"], true, "{e}");
    }

    // "Check a name" then knows nothing of the name, even one that a rule by name blocks.
    put_entity(
        &c,
        "bundles",
        "bb",
        json!({"id": "bb", "name": "bb", "feeds": feeds}),
    )
    .await;
    put_entity(
        &c,
        "profiles",
        "pp",
        json!({"id": "pp", "name": "pp", "block": ["bb"]}),
    )
    .await;
    let (_, v) = check_name(&c, "pp", json!({"name": "keyed.example"})).await;
    assert_eq!(v["decision"], json!({"kind": "unknown", "bundle": "bb"}), "{v}");
    assert_eq!(v["steps"][0]["reason"], "too_many_patterns", "{v}");
    assert_eq!(v["unread"], json!(["bb"]), "{v}");
    assert_eq!(v["steps"][0]["rules"], json!(null), "{v}");
}

/// A CNAME or service target can be spelled like an address: `value_type` says which it is, for the
/// feeds as they stand and for a retained version. An IP range rule takes the address only, a rule
/// keyed at the text's labels both, as on the edge. Without it, such text is an address (#1688).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn explain_tells_a_numeric_name_from_an_address() {
    let c = core().await;
    manual_feed(&c, "vf", json!({})).await;
    manual_feed(&c, "vr", json!({"format": "plain"})).await;
    put_entity(
        &c,
        "bundles",
        "vb",
        json!({"id": "vb", "name": "vb", "feeds": [{"feed": "vf"}, {"feed": "vr"}]}),
    )
    .await;
    let range = "198.51.100.0/24";
    save(&c, "vf", "||113.9^\n").await;
    save(&c, "vr", &format!("{range}\n")).await;
    let head = build(&c, "vb").await.unwrap();
    let (b, pages, _) = load(&c, &head);
    // Both rules are gone from the feed since: only the retained version still has them.
    save(&c, "vf", "||other.example^\n").await;
    save(&c, "vr", "192.0.2.0/24\n").await;
    let newer = build(&c, "vb").await.unwrap();
    assert_ne!(newer, head);
    let at_head = format!("&head={head}");
    for (text, value_type, query, rule) in [
        ("198.51.100.7", "", &*at_head, Some(range)),
        ("198.51.100.7", "&value_type=address", &at_head, Some(range)),
        ("198.51.100.7", "&value_type=name", &at_head, None),
        ("198.51.100.7", "&value_type=address", "", None),
        ("203.0.113.9", "&value_type=address", &at_head, Some("||113.9^")),
        ("203.0.113.9", "&value_type=name", &at_head, Some("||113.9^")),
        ("203.0.113.9", "&value_type=name", "", None),
        ("192.0.2.1", "&value_type=address", "", Some("192.0.2.0/24")),
        ("192.0.2.1", "&value_type=name", "", None),
        ("other.example", "&value_type=name", "", Some("||other.example^")),
    ] {
        let what = format!("{text}{value_type}{query}");
        if !query.is_empty() {
            let q = if value_type == "&value_type=name" {
                Q::name(text)
            } else {
                Q::ip(text)
            };
            let want = if rule.is_some() { "block" } else { "none" };
            assert_eq!(decide(&b, &pages, &q), want, "{what}: the edge");
        }
        let (st, e) = get(&c, &format!("/bundles/vb/explain?name={what}")).await;
        assert!(st.is_success(), "{what}: {e}");
        assert_eq!(e["name"], text, "{what}: {e}");
        assert_eq!(e["matches"][0]["rule"].as_str(), rule, "{what}: {e}");
        assert_eq!(
            e["outcome"],
            if rule.is_some() { "block" } else { "none" },
            "{what}: {e}"
        );
    }
    for query in [
        "name=a.example&value_type=address",
        "name=1.2.3.4&value_type=other",
    ] {
        let (st, e) = get(&c, &format!("/bundles/vb/explain?{query}")).await;
        assert_eq!(st, reqwest::StatusCode::BAD_REQUEST, "{query}: {e}");
    }
}

/// MISP `regex` entries match what their regex matches (#1478): urlfilter's shortcut, which
/// `adblock` rules keep, would need `bmalware` and `dtrack` here, in the reference matcher and
/// explain alike. A MISP feed joins only reference bundles, which publish no version; the
/// compiled matcher is checked in picket-bundle. Values between slashes match too, and one that Go's
/// syntax can't express is skipped and shown, without rejecting this short list.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn misp_regexes_match_without_a_guessed_shortcut() {
    let c = core().await;
    manual_feed(&c, "mf", json!({"format": "misp-warninglist"})).await;
    put_entity(
        &c,
        "bundles",
        "mb",
        json!({"id": "mb", "name": "mb", "purpose": "reference", "feeds": [{"feed": "mf"}]}),
    )
    .await;
    let list = json!({"name": "t", "type": "regex", "list": [
        r"\bmalware\b", r"ads\dtrack", r"/^cdn\./i", "/^(?!www)x/i",
    ]});
    save(&c, "mf", &list.to_string()).await;
    let (_, runs) = get(&c, "/feeds/mf/runs").await;
    let run = &runs["items"][0];
    assert_eq!(run["status"], "accepted", "{run}");
    let parse = &run["parse"];
    assert_eq!((&parse["errors"], &parse["rule_lines"]), (&json!(0), &json!(4)));
    assert_eq!(parse["warnings"], json!({"UnsupportedValue": 1}));
    assert_eq!(parse["warning_samples"][0]["text"], "/^(?!www)x/i");
    build(&c, "mb").await;
    let reference = reference(&c, "mb").await;
    for (name, want) in [
        ("malware.example", "block"),
        ("ads1track.example", "block"),
        ("antimalware.example", "none"),
        ("cdn.example", "block"),
        ("x.example", "none"),
    ] {
        let q = Q::name(name);
        assert_eq!(decide_ref(&reference, &q), want, "{name}: the reference");
        let (_, e) = get(&c, &format!("/bundles/mb/explain?name={name}")).await;
        assert_eq!(e["outcome"], want, "{name}: {e}");
    }
}

/// Short-pattern rewrites (#143, item 75): rewrites under patterns whose shortcut urlfilter
/// doesn't index, one of them a second rule with the same pattern (filed once), decide on the
/// published bundle as the reference matcher does, and the head's answer fields equal the
/// reference compile's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn short_pattern_rewrites_follow_the_reference() {
    let c = core().await;
    manual_feed(&c, "sf", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "sb",
        json!({"id": "sb", "name": "sb", "feeds": [{"feed": "sf"}]}),
    )
    .await;
    save(
        &c,
        "sf",
        "||ab*^$dnsrewrite=NOERROR;CNAME;aaaa.example,dnstype=AAAA\n\
         ||pad.example^\n\
         ||ab*^$dnsrewrite=NOERROR;CNAME;dup.example\n\
         ||a*^$dnsrewrite=NOERROR;CNAME;later.example\n\
         ||abc.example^$dnsrewrite=NOERROR;CNAME;indexed.example\n",
    )
    .await;
    let head = build(&c, "sb").await.unwrap();
    let (b, pages, h) = load(&c, &head);
    let (_, st) = get(&c, "/bundles/sb/status").await;
    assert_eq!(st["stats"]["exact_rewrite_order"], true, "{st}");
    let reference = reference(&c, "sb").await;
    let aaaa = |n: &str| Q {
        qtype: 28,
        ..Q::name(n)
    };
    for (q, want) in [
        (Q::name("abx.example"), "rewrite cname dup.example"),
        (aaaa("abx.example"), "rewrite cname aaaa.example"),
        (Q::name("ax.example"), "rewrite cname later.example"),
        (Q::name("abc.example"), "rewrite cname indexed.example"),
    ] {
        assert_eq!(decide_ref(&reference, &q), want, "{q:?}: the reference");
        assert_eq!(decide(&b, &pages, &q), want, "{q:?}: the published bundle");
    }
    assert_eq!(layer_fields(&h), layer_fields(&reference_head(&c, "sb").await));
}

/// Hot and cold parts (build-and-test.md §5; bundles.md §1 Tiers, §2 Tiering): an
/// auto feed's keys all start hot; the build that pushes the hot part past
/// `hot_max_mib` re-ranks, and the keys ranking within it stay hot while the rest move cold (both
/// sides of each move in one head); a second re-rank of the same inputs moves nothing (ranking
/// determinism); a cold key still blocks, answered from the cold part.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn intelligent_tiering_ranks_and_moves_keys() {
    let c = core().await;
    manual_feed(&c, "itf", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "tier",
        json!({"id": "tier", "name": "tier", "hot_max_mib": 1, "max_shard_keys": 0,
               "feeds": [{"feed": "itf", "tier": "auto"}]}),
    )
    .await;
    let n = 75_000usize;
    save(&c, "itf", &block_rules("t", n)).await;
    build(&c, "tier").await.unwrap();
    // The re-rank the build asked for (P2) runs; wait for it.
    settle(&c, "tier").await;
    common::idle(&c).await;
    let (hot, cold) = full(&c, "tier").await;
    assert_eq!(hot + cold, n);
    let head = build_row(&c, "tier").await.unwrap().1.unwrap();
    let (b, pages, h) = load(&c, &head);
    assert!(!h.cold_shards.is_empty());
    // A cold key blocks, from the cold part.
    let cold_key: String = c
        .state
        .keys
        .head_rows("tier")
        .unwrap()
        .into_iter()
        .find(|r| r.1 == picket_rules::compile::Part::Cold)
        .unwrap()
        .0;
    let name = picket_rules::name::reverse_dotted(&cold_key);
    let labels: Vec<&[u8]> = name.split('.').map(str::as_bytes).collect();
    let d = b.lookup_labels_full(
        &labels,
        &picket_rules::QueryCtx {
            qtype: 1,
            ..Default::default()
        },
        &pages,
    );
    assert_eq!(outcome(&d.outcome), "block");
    assert!(d.reason.unwrap().cold, "answered from the cold part");
    // Ranking determinism: re-ranking the same inputs moves nothing and publishes nothing new.
    c.state.compiler.request(
        &picket_core::compiler::BuildCx::of(&c.state),
        "tier",
        picket_core::compiler::Request {
            rerank: true,
            ..Default::default()
        },
        picket_core::scheduler::Priority::P0,
    );
    settle(&c, "tier").await;
    assert_eq!(hot_cold(&c, "tier"), (hot, cold));
    assert_eq!(
        build_row(&c, "tier").await.unwrap().1.unwrap(),
        head,
        "the same head"
    );
}

/// The hot and cold keys of `bundle`'s version.
fn hot_cold(c: &Core, bundle: &str) -> (usize, usize) {
    let rows = c.state.keys.head_rows(bundle).unwrap();
    let cold = rows
        .iter()
        .filter(|r| r.1 == picket_rules::compile::Part::Cold)
        .count();
    (rows.len() - cold, cold)
}

/// Saves `bundle` as `body`, waits for the split to apply, and returns its builds: whether each
/// published a new version.
async fn resplit(c: &Core, bundle: &str, body: serde_json::Value) -> Vec<bool> {
    common::idle(c).await;
    let mut events = c.state.compiler.events();
    put_entity(c, "bundles", bundle, body).await;
    settle(c, bundle).await;
    common::idle(c).await;
    builds(&mut events, bundle)
}

/// The builds of `bundle` on `events` so far: whether each published a new version.
fn builds(events: &mut tokio::sync::broadcast::Receiver<BuildEvent>, bundle: &str) -> Vec<bool> {
    std::iter::from_fn(|| events.try_recv().ok())
        .filter(|e| e.bundle() == bundle)
        .filter_map(|e| match e {
            BuildEvent::Built { published, .. } => Some(published),
            _ => None,
        })
        .collect()
}

/// The hot and cold keys of `bundle`'s version, whose auto keys fill a limit of 1 MiB: the hot part
/// takes at most that on an edge, and not much less.
async fn full(c: &Core, bundle: &str) -> (usize, usize) {
    let head = build_row(c, bundle).await.unwrap().1.unwrap();
    let bytes = hot_bytes(c, &head);
    assert!((960 << 10..=1 << 20).contains(&bytes), "{bytes} bytes");
    let (hot, cold) = hot_cold(c, bundle);
    assert!(cold > 0);
    (hot, cold)
}

/// A raised, lowered or removed `hot_max_mib` ranks the keys again in the build that applies it,
/// also while a feed stays cold: no key keeps the place an earlier limit gave it, and
/// `bundle_over_budget` follows.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_changed_hot_limit_splits_the_keys_again_in_its_own_build() {
    let c = core().await;
    for f in ["lh", "la", "lc"] {
        manual_feed(&c, f, json!({})).await;
    }
    // The hot feed's keys alone pass 1 MiB.
    save(&c, "lh", &block_rules("h", 70_000)).await;
    save(&c, "la", &block_rules("a", 5)).await;
    save(&c, "lc", &block_rules("c", 1)).await;
    let def = |mib: Option<u32>, hot: &str| {
        json!({"id": "lim", "name": "lim", "hot_max_mib": mib, "feeds": [
            {"feed": "lh", "tier": hot}, {"feed": "la", "tier": "auto"}, {"feed": "lc", "tier": "cold"}]})
    };
    let over = || async { open_alerts(&c, "bundle_over_budget", "lim").await.len() };
    resplit(&c, "lim", def(Some(1), "hot")).await;
    assert_eq!((hot_cold(&c, "lim"), over().await), ((70_000, 6), 1));

    assert_eq!(resplit(&c, "lim", def(Some(2), "hot")).await, [true]);
    assert_eq!((hot_cold(&c, "lim"), over().await), ((70_005, 1), 0), "raised");
    assert_eq!(resplit(&c, "lim", def(Some(1), "hot")).await, [true]);
    assert_eq!((hot_cold(&c, "lim"), over().await), ((70_000, 6), 1), "lowered");
    assert_eq!(resplit(&c, "lim", def(None, "hot")).await, [true]);
    assert_eq!((hot_cold(&c, "lim"), over().await), ((70_005, 1), 0), "removed");

    // With a feed's tier in the same save, that build ranks by the tiers the keys had: it takes only
    // the other feed's few keys for auto ones. The re-rank after it, by the new tiers, sets it right.
    resplit(&c, "lim", def(Some(1), "hot")).await;
    assert_eq!((hot_cold(&c, "lim"), over().await), ((70_000, 6), 1));
    resplit(&c, "lim", def(Some(2), "auto")).await;
    assert_eq!((hot_cold(&c, "lim"), over().await), ((70_005, 1), 0), "both");
}

/// A feed's changed tier alone ranks the keys again too, without the daily job: cutoffs from when
/// the hot feed passed the limit alone would leave all its keys cold and the alert open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_changed_feed_tier_splits_the_keys_again() {
    let c = core().await;
    for f in ["th", "ta"] {
        manual_feed(&c, f, json!({})).await;
    }
    save(&c, "th", &block_rules("h", 70_000)).await;
    save(&c, "ta", &block_rules("a", 5)).await;
    let def = |tier: &str| {
        json!({"id": "tch", "name": "tch", "hot_max_mib": 1, "feeds": [
            {"feed": "th", "tier": tier}, {"feed": "ta", "tier": "auto"}]})
    };
    let over = || async { open_alerts(&c, "bundle_over_budget", "tch").await.len() };
    resplit(&c, "tch", def("hot")).await;
    assert_eq!((hot_cold(&c, "tch"), over().await), ((70_000, 5), 1));
    resplit(&c, "tch", def("auto")).await;
    assert_eq!(over().await, 0);
    full(&c, "tch").await;

    // A build that changes neither asks for no re-rank.
    common::idle(&c).await;
    let mut events = c.state.compiler.events();
    save(&c, "ta", &block_rules("a", 6)).await;
    settle(&c, "tch").await;
    common::idle(&c).await;
    assert_eq!(builds(&mut events, "tch"), [true]);

    // A stop between a tier change and its re-rank loses the request. The start finds the cutoffs
    // of other tiers, and the bundle due.
    let tiers = || async {
        let row = c
            .state
            .db
            .read(|db| Ok::<_, anyhow::Error>(picket_core::compiler::store::build_row(db, "tch")?));
        row.await.unwrap().unwrap().state.tier.unwrap().tiers
    };
    let ranked = tiers().await;
    c.state
        .db
        .write(|db| {
            db.execute(
                "UPDATE bundle_builds SET state_json = json_set(state_json, '$.tier.tiers', json('{}'))
                 WHERE bundle_id = 'tch'",
                [],
            )?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let mut events = c.state.compiler.events();
    let cx = picket_core::compiler::BuildCx::of(&c.state);
    assert_eq!(
        picket_core::compiler::derive_pending(&cx, "start").await.unwrap(),
        1
    );
    let e = common::wait::next_build(&c, &mut events, "tch").await;
    assert!(matches!(e, BuildEvent::Built { .. }), "{e:?}");
    assert_eq!((ranked.len(), tiers().await), (2, ranked));
}

/// A core with bundle `lim2` at 1 MiB, which holds about 59,200 keys, and 56,200 in 95 % of it: `hot`
/// keys of hot feed `h`, and `auto` ones of auto feed `a`.
async fn limited(hot: usize, auto: usize) -> Core {
    let c = core().await;
    for (feed, n) in [("h", hot), ("a", auto)] {
        manual_feed(&c, feed, json!({})).await;
        save(&c, feed, &block_rules(feed, n)).await;
    }
    let def = json!({"id": "lim2", "name": "lim2", "hot_max_mib": 1, "feeds": [
        {"feed": "h", "tier": "hot"}, {"feed": "a", "tier": "auto"}]});
    resplit(&c, "lim2", def).await;
    c
}

/// Makes `feed` hold `n` keys, and returns the builds that follow (whether each published), the hot
/// and cold keys, and the open alerts for the limit.
async fn resize(c: &Core, feed: &str, n: usize) -> (Vec<bool>, (usize, usize), usize) {
    common::idle(c).await;
    let mut events = c.state.compiler.events();
    save(c, feed, &block_rules(feed, n)).await;
    settle(c, "lim2").await;
    common::idle(c).await;
    let alerts = open_alerts(c, "bundle_over_budget", "lim2").await.len();
    (builds(&mut events, "lim2"), hot_cold(c, "lim2"), alerts)
}

/// Once the hot feeds no longer fill `hot_max_mib` alone, the auto keys come back and the alert
/// ends without the daily job. Hot feeds that stay right at the limit ask for no re-rank, on either
/// side of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn auto_keys_come_back_when_the_hot_feeds_shrink() {
    let c = limited(70_000, 5).await;
    // The alert follows whether the hot feeds fit.
    for (n, alerts) in [(59_600, 1), (58_600, 0), (59_700, 1)] {
        assert_eq!(resize(&c, "h", n).await, (vec![true], (n, 5), alerts), "{n}");
    }
    assert_eq!(resize(&c, "h", 45_000).await, (vec![true, true], (45_005, 0), 0));
}

/// The same when the hot feeds only just fit, but leave the auto keys no room: there is no alert.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn auto_keys_come_back_when_nearly_full_hot_feeds_shrink() {
    let c = limited(58_800, 1_000).await;
    assert_eq!(hot_cold(&c, "lim2"), (58_800, 1_000));
    assert_eq!(resize(&c, "h", 58_810).await, (vec![true], (58_810, 1_000), 0));
    assert_eq!(resize(&c, "h", 45_000).await, (vec![true, true], (46_000, 0), 0));
}

/// Room that opens while some auto keys are hot brings the cold ones back too, once it is more than
/// 5 % of the limit. Smaller changes ask for no re-rank, nor does a shrink while every key fits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cold_auto_keys_come_back_when_some_room_opens() {
    let c = limited(50_000, 15_000).await;
    let (hot, cold) = full(&c, "lim2").await;
    assert_eq!(
        resize(&c, "h", 49_000).await,
        (vec![true], (hot - 1_000, cold), 0)
    );
    assert_eq!(resize(&c, "h", 45_000).await.0, [true, true]);
    full(&c, "lim2").await;
    assert_eq!(resize(&c, "h", 30_000).await, (vec![true, true], (45_000, 0), 0));
    assert_eq!(resize(&c, "h", 25_000).await, (vec![true], (40_000, 0), 0));
}

/// So does room that opens in the build that re-ranks: it ranks the keys there were before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cold_auto_keys_come_back_when_the_re_rank_takes_a_shrunk_feed() {
    let c = limited(50_000, 15_000).await;
    common::idle(&c).await;
    save_only(&c, "h", &block_rules("h", 30_000), &["lim2"]).await;
    let mut events = c.state.compiler.events();
    c.state.compiler.request(
        &picket_core::compiler::BuildCx::of(&c.state),
        "lim2",
        picket_core::compiler::Request {
            rerank: true,
            ..Default::default()
        },
        picket_core::scheduler::Priority::P0,
    );
    settle(&c, "lim2").await;
    common::idle(&c).await;
    assert_eq!(hot_cold(&c, "lim2"), (45_000, 0));
    assert_eq!(builds(&mut events, "lim2"), [true, true]);
}

/// The version leaves out a cold name below a cold parent, which covers it. When a re-rank gives such a
/// name room and its parent stays cold, the name is back, hot. The names are long, so that some 10,000 of
/// them fill the smallest limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_name_left_out_below_a_cold_parent_comes_back_hot() {
    let c = core().await;
    let name = |feed: &str, i: usize| -> String {
        let labels: Vec<String> = (0..6)
            .map(|l| random_name(&format!("{feed}{l}"), i).replace(".example", ""))
            .collect();
        format!("{}.example", labels.join("."))
    };
    let below = |i: usize| format!("sub.{}", name("p", i));
    let rules =
        |feed: &str, n: usize| -> String { (0..n).map(|i| format!("||{}^\n", name(feed, i))).collect() };
    // The parents are the oldest names, so they go cold first, and the names below them the newest.
    for (feed, text) in [
        ("h", rules("h", 12_000)),
        ("p", rules("p", 50)),
        ("a", rules("a", 6_000)),
        ("n", (0..50).map(|i| format!("||{}^\n", below(i))).collect()),
    ] {
        manual_feed(&c, feed, json!({})).await;
        save_only(&c, feed, &text, &[]).await;
    }
    let def = json!({"id": "lim2", "name": "lim2", "hot_max_mib": 1, "feeds": [
        {"feed": "h", "tier": "hot"}, {"feed": "p", "tier": "auto"},
        {"feed": "a", "tier": "auto"}, {"feed": "n", "tier": "auto"}]});
    resplit(&c, "lim2", def).await;
    assert_eq!(hot_cold(&c, "lim2"), (12_000, 6_050), "no room for auto names");

    // The hot feed shrinks, and the re-rank after that finds room for a part of the auto names.
    let mut events = c.state.compiler.events();
    save_only(&c, "h", &rules("h", 6_000), &["lim2"]).await;
    build(&c, "lim2").await;
    common::idle(&c).await;
    assert_eq!(builds(&mut events, "lim2"), [true, true]);
    full(&c, "lim2").await;
    let parts: std::collections::HashMap<String, picket_rules::compile::Part> = c
        .state
        .keys
        .head_rows("lim2")
        .unwrap()
        .into_iter()
        .map(|r| (r.0, r.1))
        .collect();
    let part = |name: String| parts.get(&picket_rules::name::reverse_dotted(&name)).copied();
    for i in 0..50 {
        use picket_rules::compile::Part;
        assert_eq!(part(name("p", i)), Some(Part::Cold), "parent {i}");
        assert_eq!(part(below(i)), Some(Part::Hot), "name {i}");
    }
}

/// A bundle at its limit has room for new names after a re-rank: small updates don't rank every key
/// again, and one that passes the limit does. While every key fits, none goes cold.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_bundle_does_not_re_rank_after_each_small_update() {
    let c = limited(1, 58_000).await;
    assert_eq!(hot_cold(&c, "lim2"), (58_001, 0), "every key fits");
    assert_eq!(resize(&c, "a", 62_000).await.0, [true, true]);
    let (hot, cold) = full(&c, "lim2").await;
    for n in [10, 20, 30] {
        let got = resize(&c, "a", 62_000 + n).await;
        assert_eq!(got, (vec![true], (hot + n, cold), 0), "{n} more");
    }
    assert_eq!(resize(&c, "a", 67_000).await.0, [true, true], "a large addition");
    full(&c, "lim2").await;
}

/// `n` block rules on long random names, which take about 26 bytes each on an edge.
fn long_rules(n: usize) -> String {
    let rule = |i| format!("||{}-{}^\n", &random_name("m", i)[1..17], random_name("l", i));
    (0..n).map(rule).collect()
}

/// A lowered limit can leave only the always-hot names, which take less than the average of before. The
/// build that lowers it gives back what the others took, so the rest fits and there is no alert.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lowered_limit_gives_back_what_the_cold_names_took() {
    let c = core().await;
    for (feed, rules) in [("ls", block_rules("s", 50_000)), ("ll", long_rules(60_000))] {
        manual_feed(&c, feed, json!({})).await;
        save(&c, feed, &rules).await;
    }
    let def = |mib: u32| {
        json!({"id": "low", "name": "low", "hot_max_mib": mib, "feeds": [
            {"feed": "ls", "tier": "hot"}, {"feed": "ll", "tier": "auto"}]})
    };
    resplit(&c, "low", def(3)).await;
    let mut events = c.state.compiler.events();
    c.state.compiler.request(
        &picket_core::compiler::BuildCx::of(&c.state),
        "low",
        picket_core::compiler::Request {
            rerank: true,
            ..Default::default()
        },
        picket_core::scheduler::Priority::P0,
    );
    common::wait::next_build(&c, &mut events, "low").await;
    assert_eq!(hot_cold(&c, "low"), (110_000, 0));
    resplit(&c, "low", def(1)).await;
    assert_eq!(hot_cold(&c, "low"), (50_000, 60_000));
    let head = build_row(&c, "low").await.unwrap().1.unwrap();
    let bytes = hot_bytes(&c, &head);
    assert!(bytes <= 1 << 20, "{bytes} bytes");
    assert!(open_alerts(&c, "bundle_over_budget", "low").await.is_empty());
}

/// The limit is on what the names take on an edge, not on their number: long names that have little in
/// common take about 26 bytes each, so fewer of them stay hot.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bundle_of_long_names_keeps_within_its_limit() {
    let c = core().await;
    manual_feed(&c, "lng", json!({})).await;
    save(&c, "lng", &long_rules(45_000)).await;
    let def =
        json!({"id": "lng", "name": "lng", "hot_max_mib": 1, "feeds": [{"feed": "lng", "tier": "auto"}]});
    resplit(&c, "lng", def).await;
    let (hot, _) = full(&c, "lng").await;
    assert!((36_000..42_000).contains(&hot), "{hot}");
}

/// A small bundle that grows at once: its shards' bases don't tell yet what a name takes, and with the
/// estimate for that, some of the names would go cold.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bundle_that_grows_at_once_counts_its_new_names() {
    let c = limited(1, 10).await;
    let rules: String = (0..100_000).map(|i| format!("||g{i}.example^\n")).collect();
    common::idle(&c).await;
    let mut events = c.state.compiler.events();
    save(&c, "a", &rules).await;
    settle(&c, "lim2").await;
    common::idle(&c).await;
    assert_eq!(builds(&mut events, "lim2"), [true]);
    assert_eq!(hot_cold(&c, "lim2"), (100_001, 0));
}

/// The names that stay hot can take far less than the ones that go cold. That makes it look as if all
/// would fit, but no later re-rank brings the others back and out again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cheap_hot_names_bring_no_costly_ones_back() {
    let c = core().await;
    manual_feed(&c, "mix", json!({})).await;
    // The costly names are older, so they go first.
    let costly = block_rules("c", 40_000);
    save(&c, "mix", &costly).await;
    let cheap = |n: usize| -> String { (0..n).map(|i| format!("||g{i}.example^\n")).collect() };
    save(&c, "mix", &(costly.clone() + &cheap(150_000))).await;
    let def =
        json!({"id": "mix", "name": "mix", "hot_max_mib": 1, "feeds": [{"feed": "mix", "tier": "auto"}]});
    resplit(&c, "mix", def).await;
    let (hot, cold) = hot_cold(&c, "mix");
    assert!(cold > 0);
    for n in [1, 2] {
        common::idle(&c).await;
        let mut events = c.state.compiler.events();
        save(&c, "mix", &(costly.clone() + &cheap(150_000 + n))).await;
        settle(&c, "mix").await;
        c.state.compiler.request(
            &picket_core::compiler::BuildCx::of(&c.state),
            "mix",
            picket_core::compiler::Request {
                rerank: true,
                force: true,
                ..Default::default()
            },
            picket_core::scheduler::Priority::P0,
        );
        common::idle(&c).await;
        assert_eq!(builds(&mut events, "mix").len(), 2);
        let (now, _) = hot_cold(&c, "mix");
        assert!(now.abs_diff(hot) < 100, "{hot} then {now}");
        let head = build_row(&c, "mix").await.unwrap().1.unwrap();
        assert!(hot_bytes(&c, &head) <= 1 << 20);
    }
}

/// Changed names take more until their shard is rebuilt, and those that left keep their bytes until
/// then. When that would pass the limit, the build rebuilds the shard; no name goes cold for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replaced_names_keep_a_bundle_within_its_limit() {
    let c = limited(1, 58_000).await;
    common::idle(&c).await;
    let mut events = c.state.compiler.events();
    let rules = block_rules("a", 56_000) + &block_rules("b", 2_000);
    save(&c, "a", &rules).await;
    settle(&c, "lim2").await;
    common::idle(&c).await;
    assert_eq!(builds(&mut events, "lim2"), [true]);
    assert_eq!(hot_cold(&c, "lim2"), (58_001, 0));
    let head = build_row(&c, "lim2").await.unwrap().1.unwrap();
    let bytes = hot_bytes(&c, &head);
    assert!(bytes <= 1 << 20, "{bytes} bytes");
}

/// The build after a damaged key set doesn't re-rank for a changed `hot_max_mib`; the one it asks
/// for does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_changed_hot_limit_waits_for_the_build_after_a_damaged_key_set() {
    use picket_core::scheduler::Priority;

    let time = picket_core::clock::ManualTime::starting_at("2030-06-01T12:00:00Z".parse().unwrap());
    let c = common::start_core_at(Some(json!({"web": {"tls": "off"}})), &time).await;
    common::wait::park_analysis(&c).await;
    manual_feed(&c, "df", json!({})).await;
    save(&c, "df", &block_rules("d", 75_000)).await;
    let def = |mib: u32| json!({"id": "dam", "name": "dam", "hot_max_mib": mib, "feeds": [{"feed": "df", "tier": "auto"}]});
    resplit(&c, "dam", def(1)).await;
    full(&c, "dam").await;

    // Nothing builds until the new limit is released and the key set is damaged.
    let (entered_tx, entered) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release) = tokio::sync::oneshot::channel::<()>();
    c.state
        .scheduler
        .heavy
        .submit_fn("test", "hold", Priority::P0, move || async move {
            entered_tx.send(()).ok();
            release.await.ok();
            Ok(())
        });
    entered.await.unwrap();
    put_entity(&c, "bundles", "dam", def(2)).await;
    let generation = *c.state.config.subscribe().borrow();
    common::wait::Signals::of(&c.state)
        .until("the compiler to register the proposal", || async {
            c.state.compiler.config_seen() >= generation
        })
        .await;
    time.advance(picket_core::compiler::tier::DRY_RUN_HOLD);
    let reg = c.state.keys.registry().clone();
    let mut events = c.state.compiler.events();
    reg.mark_damaged("dam", "a test found a file missing");
    release_tx.send(()).unwrap();
    settle(&c, "dam").await;
    common::idle(&c).await;

    let mut published = Vec::new();
    while let Ok(e) = events.try_recv() {
        match e {
            BuildEvent::Built { bundle, head, .. } if bundle == "dam" => published.extend(head),
            e => assert!(!matches!(e, BuildEvent::Failed { .. }), "{e:?}"),
        }
    }
    // The full build kept the old split, as it must not rank a damaged set; the next one applied
    // the limit.
    assert!(!reg.is_damaged("dam"));
    assert_eq!(published.len(), 2, "{published:?}");
    assert_ne!(published[0], published[1], "the full build's split already fits");
    assert_eq!(hot_cold(&c, "dam"), (75_000, 0));
}

/// The grouped public-suffix warning's dedupe key (#49).
fn psl_key(bundle: &str, feed: &str) -> String {
    format!("bundle_guardrail:{bundle}:public_suffix:{feed}")
}

/// The alert under `key`.
async fn alert_of(c: &Core, key: &str) -> picket_core::alerts::Alert {
    c.state
        .alerts
        .get_by_key(key)
        .await
        .unwrap()
        .unwrap_or_else(|| panic!("no alert {key}"))
}

fn is_open(a: &picket_core::alerts::Alert) -> bool {
    a.state == picket_core::alerts::AlertState::Open
}

/// Resolves the alert under `key` by hand, through the UI API.
async fn resolve_by_hand(c: &Core, key: &str) {
    let id = alert_of(c, key).await.id;
    let r = ui(c, Method::POST, &format!("/alerts/{id}/resolve"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.status());
}

/// Twenty public suffixes below the top level, sorted.
const SUFFIXES: [&str; 20] = [
    "ac.uk",
    "co.jp",
    "co.nz",
    "co.uk",
    "com.au",
    "com.br",
    "edu.au",
    "gov.uk",
    "ltd.uk",
    "me.uk",
    "ne.jp",
    "net.au",
    "net.br",
    "net.nz",
    "or.jp",
    "org.au",
    "org.nz",
    "org.uk",
    "plc.uk",
    "police.uk",
];

fn psl_rules(suffixes: &[&str], extra: &str) -> String {
    let mut s: String = suffixes.iter().map(|x| format!("||{x}^\n")).collect();
    s.push_str(extra);
    s
}

/// Public-suffix guardrail (#49): one warning per (bundle, feed) pair with the exact counts and
/// a preview, the full list behind it paginated; its summary follows the set without new
/// occurrences while open; a hand resolve holds until a suffix it hasn't shown enters, which
/// reopens it (also when the count stays the same); a feed leaving the bundle and the bundle's
/// deletion resolve theirs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn public_suffix_warnings_are_grouped_per_bundle_and_feed() {
    let c = core().await;
    manual_feed(&c, "pa", json!({})).await;
    manual_feed(&c, "pb", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "p1",
        json!({"id": "p1", "name": "p1", "feeds": [{"feed": "pa"}, {"feed": "pb"}]}),
    )
    .await;
    put_entity(
        &c,
        "bundles",
        "p2",
        json!({"id": "p2", "name": "p2", "feeds": [{"feed": "pa"}]}),
    )
    .await;
    // co.uk twice: two rules, one suffix.
    save(
        &c,
        "pa",
        &psl_rules(&SUFFIXES, "||co.uk^$important\n||fine.example^\n"),
    )
    .await;
    save(&c, "pb", "||com.au^\n").await;
    build(&c, "p1").await.unwrap();
    build(&c, "p2").await.unwrap();

    let a = alert_of(&c, &psl_key("p1", "pa")).await;
    assert!(is_open(&a));
    assert_eq!(a.details["warning"], "public_suffix");
    assert_eq!(a.details["suffixes"], 20);
    assert_eq!(a.details["rules"], 21);
    assert_eq!(a.details["preview"], json!(SUFFIXES[..10]));
    assert_eq!(a.details["more"], 10);
    assert_eq!(a.title, "Bundle p1 blocks 20 public suffixes (feed pa)");
    let count = a.count;
    let b = alert_of(&c, &psl_key("p1", "pb")).await;
    assert!(is_open(&b));
    assert_eq!(b.details["suffixes"], 1);
    assert_eq!(b.title, "Bundle p1 blocks 1 public suffix (feed pb)");
    assert_eq!(alert_of(&c, &psl_key("p2", "pa")).await.details["suffixes"], 20);
    // One warning per pair, none per rule.
    let open: Vec<String> = open_alerts(&c, "bundle_guardrail", "p1")
        .await
        .iter()
        .filter(|a| a.details["warning"] == "public_suffix")
        .map(|a| a.dedupe_key.clone())
        .collect();
    assert_eq!(open.len(), 2, "{open:?}");

    // The full list, paginated past the preview.
    let (st, page) = get(&c, "/bundles/p1/public-suffixes?feed=pa&limit=15").await;
    assert_eq!(st, 200, "{page}");
    assert_eq!(page["total"], 20);
    let items = page["items"].as_array().unwrap();
    assert_eq!(items.len(), 15);
    let co = items.iter().find(|i| i["suffix"] == "co.uk").unwrap();
    let mut rules: Vec<&str> = co["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["rule"].as_str().unwrap())
        .collect();
    rules.sort_unstable();
    assert_eq!(rules, ["||co.uk^", "||co.uk^$important"]);
    assert!(co["rules"][0]["line"].as_i64().unwrap() > 0);
    let cursor = page["next_cursor"].as_str().unwrap();
    let (_, page2) = get(
        &c,
        &format!("/bundles/p1/public-suffixes?feed=pa&limit=15&cursor={cursor}"),
    )
    .await;
    assert_eq!(page2["items"].as_array().unwrap().len(), 5);
    assert!(page2["next_cursor"].is_null());
    let (_, all) = get(&c, "/bundles/p1/public-suffixes").await;
    assert_eq!(all["total"], 21, "both feeds");
    assert_eq!(get(&c, "/bundles/nope/public-suffixes").await.0, 404);

    // A suffix leaves: the summary follows, no new occurrence.
    let fewer: Vec<&str> = SUFFIXES.iter().copied().filter(|s| *s != "police.uk").collect();
    save(
        &c,
        "pa",
        &psl_rules(&fewer, "||co.uk^$important\n||fine.example^\n"),
    )
    .await;
    build(&c, "p1").await.unwrap();
    let a = alert_of(&c, &psl_key("p1", "pa")).await;
    assert!(is_open(&a));
    assert_eq!(a.details["suffixes"], 19);
    assert_eq!(a.count, count, "a summary update isn't an occurrence");

    // Resolved by hand: a rebuild with the same suffixes leaves it resolved.
    resolve_by_hand(&c, &psl_key("p1", "pa")).await;
    save(
        &c,
        "pa",
        &psl_rules(&fewer, "||co.uk^$important\n||fine.example^\n||other.example^\n"),
    )
    .await;
    build(&c, "p1").await.unwrap();
    assert!(
        !is_open(&alert_of(&c, &psl_key("p1", "pa")).await),
        "nothing new: stays resolved"
    );

    // The same count with one suffix replaced reopens it, naming the new one.
    let replaced: Vec<&str> = fewer
        .iter()
        .map(|s| if *s == "me.uk" { "com.mx" } else { s })
        .collect();
    save(
        &c,
        "pa",
        &psl_rules(&replaced, "||co.uk^$important\n||fine.example^\n"),
    )
    .await;
    build(&c, "p1").await.unwrap();
    let a = alert_of(&c, &psl_key("p1", "pa")).await;
    assert!(is_open(&a), "a suffix it hadn't shown reopens it");
    assert_eq!(a.details["suffixes"], 19);
    assert_eq!(a.details["added"], json!(["com.mx"]));

    // Feed pb leaves p1: its warning resolves. p2 is deleted: its warning resolves.
    put_entity(
        &c,
        "bundles",
        "p1",
        json!({"id": "p1", "name": "p1", "feeds": [{"feed": "pa"}]}),
    )
    .await;
    build(&c, "p1").await.unwrap();
    assert!(!is_open(&alert_of(&c, &psl_key("p1", "pb")).await));
    assert!(is_open(&alert_of(&c, &psl_key("p1", "pa")).await));
    let r = ui(&c, Method::DELETE, "/bundles/p2")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    wait("p2's warning to resolve", || async {
        !is_open(&alert_of(&c, &psl_key("p2", "pa")).await)
    })
    .await;
}

/// The most characters of a rule a warning keeps, and room for the feed beside it.
const RULE_SAMPLE: usize = 600;

/// `$denyallow` names that make a rule about `bytes` long.
fn long_denyallow(bytes: usize) -> String {
    let names: Vec<String> = (0..bytes / 14).map(|i| format!("n{i:05}.example")).collect();
    names.join("|")
}

/// The samples of a cancelling exception are cut: up to 100,000 of them stay in memory during a build,
/// and a line can be 64 KiB long.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_samples_of_cancelled_rules_are_cut() {
    let c = core().await;
    manual_feed(&c, "la", json!({})).await;
    manual_feed(&c, "lb", json!({})).await;
    let feeds = json!([{"feed": "la"}, {"feed": "lb"}]);
    put_entity(
        &c,
        "bundles",
        "l1",
        json!({"id": "l1", "name": "l1", "purpose": "lookup_scope", "feeds": feeds}),
    )
    .await;
    let long = long_denyallow(50_000);
    save(&c, "la", &format!("||x.example.org^$denyallow={long}\n")).await;
    save(&c, "lb", "@@||x.example.org^\n").await;
    build(&c, "l1").await.unwrap();
    let (_, page) = get(&c, "/bundles/l1/cancellations?feed=lb").await;
    let sample = page["items"][0]["sample"][0].as_str().unwrap();
    assert!(
        sample.starts_with("||x.example.org^$denyallow=n00000.example|"),
        "{sample}"
    );
    assert!(sample.ends_with(" (la)"), "the feed stays: {}", sample.len());
    assert!(sample.len() < RULE_SAMPLE, "{}", sample.len());
}

/// The alert on a long broad rule keeps which rule it is about, as the rule's text is cut. Without
/// that the alert would stay open once the rule is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_alert_on_a_long_broad_rule_ends_with_the_rule() {
    let c = core().await;
    manual_feed(&c, "lr", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "lr1",
        json!({"id": "lr1", "name": "lr1", "feeds": [{"feed": "lr"}]}),
    )
    .await;
    let long = long_denyallow(35_000);
    save(&c, "lr", &format!("||com^$denyallow={long}\n||ads.example^\n")).await;
    build(&c, "lr1").await.unwrap();
    let open = open_alerts(&c, "broad_block", "lr1").await;
    assert_eq!(open.len(), 1);
    let d = &open[0].details;
    assert_eq!(
        d["identity"]["feed"],
        "lr",
        "{:?}",
        d.as_object().map(|o| o.keys().collect::<Vec<_>>())
    );
    let rule = d["rule"].as_str().unwrap();
    assert!(rule.starts_with("||com^$denyallow=n00000.example|"), "{rule}");
    assert!(rule.len() < RULE_SAMPLE, "{}", rule.len());
    save(&c, "lr", "||ads.example^\n").await;
    build(&c, "lr1").await.unwrap();
    assert!(open_alerts(&c, "broad_block", "lr1").await.is_empty());
}

/// A bundle keeps at most 20,000 rules on public suffixes for each feed. Its warning says that there are
/// more, and another feed's rules are all kept. A rule that was left out is found once the others go.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rules_on_public_suffixes_are_kept_up_to_a_limit_for_each_feed() {
    let c = core().await;
    manual_feed(&c, "na", json!({})).await;
    manual_feed(&c, "nb", json!({})).await;
    let feeds = json!([{"feed": "na"}, {"feed": "nb"}]);
    put_entity(
        &c,
        "bundles",
        "n1",
        json!({"id": "n1", "name": "n1", "feeds": feeds}),
    )
    .await;
    // Every name below `ck` is a public suffix, but for one.
    let many: String = (0..20_005).map(|i| format!("||n{i}.ck^\n")).collect();
    save(&c, "na", &format!("{many}||org.uk^\n")).await;
    save(&c, "nb", "||co.uk^\n").await;
    build(&c, "n1").await.unwrap();
    let a = alert_of(&c, &psl_key("n1", "na")).await;
    assert_eq!(a.details["rules"], 20_000);
    assert_eq!(a.details["at_least"], true);
    assert_eq!(
        a.title,
        "Bundle n1 blocks at least 20000 public suffixes (feed na)"
    );
    let b = alert_of(&c, &psl_key("n1", "nb")).await;
    assert_eq!(
        (b.details["rules"].clone(), b.details["at_least"].clone()),
        (json!(1), json!(false))
    );
    save(&c, "na", "||org.uk^\n").await;
    build(&c, "n1").await.unwrap();
    let a = alert_of(&c, &psl_key("n1", "na")).await;
    assert!(is_open(&a));
    assert_eq!(a.details["preview"], json!(["org.uk"]));
    assert_eq!(a.details["at_least"], false);
}

/// Nothing reads the conditions of a reference bundle's rules as the edge would hold them: its build
/// keeps none, so a list of them takes no memory.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reference_bundle_keeps_no_sets_of_conditions() {
    let c = core().await;
    manual_feed(&c, "rc", json!({})).await;
    save(
        &c,
        "rc",
        "||a.example^$denyallow=x.a.example\n||b.example^$denyallow=y.b.example\n",
    )
    .await;
    for (bundle, purpose) in [("rc1", "reference"), ("rc2", "block")] {
        put_entity(
            &c,
            "bundles",
            bundle,
            json!({"id": bundle, "name": bundle, "purpose": purpose, "feeds": [{"feed": "rc"}]}),
        )
        .await;
        build(&c, bundle).await;
    }
    let values = |bundle: &str| -> Vec<_> {
        let rows = c.state.keys.head_rows(bundle).unwrap();
        rows.into_iter().map(|r| r.2).collect()
    };
    let (reference, block) = (values("rc1"), values("rc2"));
    assert_eq!((reference.len(), block.len()), (2, 2));
    assert_ne!(block[0], block[1], "each rule has a set of its own");
    assert_eq!(reference[0], reference[1], "no sets");
}

/// #1345: the rules of a feed that cancel rules of other feeds raise one warning per (bundle,
/// feed) with the counts and a preview, most cancelled first, the full list behind it paginated;
/// its summary follows the rules while open; a hand resolve holds until a cancelling rule it
/// hasn't shown enters; and a complete scan finding none left resolves it, though the rules that
/// cancelled stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancellations_are_grouped_per_bundle_and_feed() {
    let c = core().await;
    manual_feed(&c, "ca", json!({})).await;
    manual_feed(&c, "cb", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "c1",
        json!({"id": "c1", "name": "c1", "purpose": "lookup_scope", "feeds": [{"feed": "ca"}, {"feed": "cb"}]}),
    )
    .await;
    let blocks =
        "||x.example.org^\n||y.example.org^\n||a1.example^\n||a2.example^\n||a3.example^\n||b1.example^\n";
    save(&c, "ca", blocks).await;
    save(
        &c,
        "cb",
        "@@||example.org^\n@@||a1.example^\n@@||a2.example^\n@@||a3.example^\n@@||b1.example^\n",
    )
    .await;
    build(&c, "c1").await.unwrap();

    let open: Vec<_> = open_alerts(&c, "bundle_guardrail", "c1")
        .await
        .into_iter()
        .filter(|a| a.details["warning"] == "cross_feed_cancellation")
        .collect();
    assert_eq!(open.len(), 1, "one warning for the feed, none per rule: {open:?}");
    let a = &open[0];
    assert_eq!(a.dedupe_key, cancel_key("c1", "cb"));
    assert_eq!(a.feed.as_deref(), Some("cb"));
    assert_eq!(
        a.title,
        "5 rules in feed cb cancel rules of other feeds in bundle c1 (6 cancellations)"
    );
    let d = &a.details;
    assert_eq!(
        (
            d["cancellers"].clone(),
            d["cancellations"].clone(),
            d["unproven"].clone()
        ),
        (json!(5), json!(6), json!(0)),
        "{d}"
    );
    assert_eq!(d["exhaustive"], true);
    assert_eq!(d["preview"].as_array().unwrap().len(), 5, "{d}");
    assert_eq!(
        d["preview"][0]["rule"], "@@||example.org^",
        "most cancelled first: {d}"
    );
    assert_eq!(d["preview"][0]["cancelled"], 2);
    assert_eq!(d["more"], 0);
    let count = a.count;

    // The full list, a page at a time, with each rule's line, count and sample.
    let (st, page) = get(&c, "/bundles/c1/cancellations?feed=cb&limit=2").await;
    assert_eq!(st, 200, "{page}");
    assert_eq!(page["total"], 5);
    let first = &page["items"][0];
    assert_eq!(first["rule"], "@@||example.org^", "{page}");
    assert_eq!(first["line"], 1);
    assert_eq!(
        (first["cancelled"].clone(), first["proven"].clone()),
        (json!(2), json!(true))
    );
    let mut sample: Vec<&str> = first["sample"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap())
        .collect();
    sample.sort_unstable();
    assert_eq!(sample, ["||x.example.org^ (ca)", "||y.example.org^ (ca)"]);
    let mut rules: Vec<String> = Vec::new();
    let mut page = page;
    loop {
        let items = page["items"].as_array().unwrap();
        assert!(items.len() <= 2, "{page}");
        rules.extend(items.iter().map(|i| i["rule"].as_str().unwrap().to_string()));
        let Some(cursor) = page["next_cursor"].as_str() else {
            break;
        };
        page = get(
            &c,
            &format!("/bundles/c1/cancellations?feed=cb&limit=2&cursor={cursor}"),
        )
        .await
        .1;
    }
    rules.sort_unstable();
    assert_eq!(
        rules,
        [
            "@@||a1.example^",
            "@@||a2.example^",
            "@@||a3.example^",
            "@@||b1.example^",
            "@@||example.org^"
        ]
    );
    assert_eq!(get(&c, "/bundles/c1/cancellations?feed=ca").await.1["total"], 0);
    assert_eq!(get(&c, "/bundles/nope/cancellations").await.0, 404);
    assert_eq!(get(&c, "/bundles/c1/cancellations?cursor=bad").await.0, 400);

    // A cancelling rule leaves: the summary follows, no new occurrence.
    let fewer = "@@||example.org^\n@@||a1.example^\n@@||a2.example^\n@@||b1.example^\n";
    save(&c, "cb", fewer).await;
    build(&c, "c1").await.unwrap();
    let a = alert_of(&c, &cancel_key("c1", "cb")).await;
    assert!(is_open(&a));
    assert_eq!(
        (
            a.details["cancellers"].clone(),
            a.details["cancellations"].clone()
        ),
        (json!(4), json!(5))
    );
    assert_eq!(a.count, count, "a summary update isn't an occurrence");

    // Resolved by hand: a rebuild with the same cancelling rules leaves it resolved.
    resolve_by_hand(&c, &cancel_key("c1", "cb")).await;
    save(&c, "ca", &format!("{blocks}||other.example^\n")).await;
    build(&c, "c1").await.unwrap();
    assert!(
        !is_open(&alert_of(&c, &cancel_key("c1", "cb")).await),
        "nothing new: stays resolved"
    );

    // A cancelling rule it hasn't shown reopens it.
    save(&c, "ca", &format!("{blocks}||a4.example^\n")).await;
    save(&c, "cb", &format!("{fewer}@@||a4.example^\n")).await;
    build(&c, "c1").await.unwrap();
    let a = alert_of(&c, &cancel_key("c1", "cb")).await;
    assert!(is_open(&a), "a rule it hadn't shown reopens it");
    assert_eq!(a.details["cancellers"], 5, "{}", a.details);

    // The rules they cancelled leave while the cancelling rules stay: a complete scan finds no
    // cancellation left and resolves it; one resolved by hand can no longer be reopened.
    resolve_by_hand(&c, &cancel_key("c1", "cb")).await;
    save(&c, "ca", "||other.example^\n").await;
    build(&c, "c1").await.unwrap();
    let a = alert_of(&c, &cancel_key("c1", "cb")).await;
    assert!(!is_open(&a) && !a.resolved_by_hand, "{a:?}");
    assert!(cancellations(&c, "c1").await.is_empty());
}

/// #1345: an incremental build whose exception pattern meets only the changed keys still drops
/// the rules it checked in full and found cancelling nothing (so their feed's warning resolves),
/// and keeps every count it stores true, as a lower bound: the larger of the old count and what
/// the changed keys show while no rule of another feed left; what they show once one did, or
/// unproven when they show nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn incremental_scans_drop_what_they_checked_and_keep_lower_bounds() {
    let c = core().await;
    for f in ["ia", "ib", "ic"] {
        manual_feed(&c, f, json!({})).await;
    }
    put_entity(
        &c,
        "bundles",
        "i1",
        json!({"id": "i1", "name": "i1", "purpose": "lookup_scope", "feeds": [{"feed": "ia"}, {"feed": "ib"}, {"feed": "ic"}]}),
    )
    .await;
    save(&c, "ia", "||ads.example^\n||p1.example^\n||p2.example^\n").await;
    save(&c, "ib", "@@||ads.example^\n").await;
    save(&c, "ic", "@@/^p[0-9]\\.example$/\n").await;
    build(&c, "i1").await.unwrap();
    for f in ["ib", "ic"] {
        let a = alert_of(&c, &cancel_key("i1", f)).await;
        assert!(is_open(&a), "{a:?}");
        assert_eq!(a.details["exhaustive"], true, "{}", a.details);
    }
    let pattern = r"@@/^p[0-9]\.example$/";
    assert_eq!(cancellations(&c, "i1").await[pattern]["cancelled"], 2);
    // (proven, cancelled, exhaustive) of the exception pattern.
    let of = |found: &BTreeMap<String, Value>| {
        let p = &found[pattern];
        (
            p["proven"].clone(),
            p["cancelled"].clone(),
            p["exhaustive"].clone(),
        )
    };

    // Only a rule added, none it cancels: the exception pattern meets only the changed keys and
    // finds nothing there, so its count stands, no longer exact; the keyed exception is checked
    // in full again.
    save(
        &c,
        "ia",
        "||ads.example^\n||p1.example^\n||p2.example^\n||zz.example^\n",
    )
    .await;
    build(&c, "i1").await.unwrap();
    let found = cancellations(&c, "i1").await;
    assert_eq!(of(&found), (json!(true), json!(2), json!(false)), "{found:?}");
    assert_eq!(found["@@||ads.example^"]["exhaustive"], true);
    let a = alert_of(&c, &cancel_key("i1", "ic")).await;
    assert!(a.title.contains("at least"), "{}", a.title);

    // A rule it cancels added, nothing removed: the 2 it counted still hold, so its count
    // doesn't drop to the 1 the changed keys show.
    save(
        &c,
        "ia",
        "||ads.example^\n||p1.example^\n||p2.example^\n||p4.example^\n||zz.example^\n",
    )
    .await;
    build(&c, "i1").await.unwrap();
    assert_eq!(
        of(&cancellations(&c, "i1").await),
        (json!(true), json!(2), json!(false))
    );

    // p1 and p2 replaced by p3: what it counted may have left, so its count is what the changed
    // keys show, a lower bound (not the 2 it counted before).
    save(
        &c,
        "ia",
        "||ads.example^\n||p3.example^\n||p4.example^\n||zz.example^\n",
    )
    .await;
    build(&c, "i1").await.unwrap();
    assert_eq!(
        of(&cancellations(&c, "i1").await),
        (json!(true), json!(1), json!(false))
    );

    // The only rule the keyed exception cancelled leaves, on an incremental build that doesn't
    // sweep every key: its feed's warning resolves. What the pattern counted may have left with
    // it, so the pattern may cancel (unproven), and its warning stands.
    save(&c, "ia", "||p3.example^\n||p4.example^\n||zz.example^\n").await;
    build(&c, "i1").await.unwrap();
    assert!(!is_open(&alert_of(&c, &cancel_key("i1", "ib")).await));
    assert!(is_open(&alert_of(&c, &cancel_key("i1", "ic")).await));
    let found = cancellations(&c, "i1").await;
    assert_eq!(found.len(), 1, "{:?}", found.keys());
    assert_eq!(of(&found), (json!(false), json!(0), json!(false)), "{found:?}");
}

/// Issue 115: a suffix named by many rules lists only the first few of them in the suffix page,
/// with how many there are and a cursor to the rest, which its own paged endpoint walks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn public_suffix_pages_bound_the_rules_of_each_suffix() {
    use picket_core::compiler::api::PUBLIC_SUFFIX_RULES;
    let c = core().await;
    manual_feed(&c, "pm", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "pm1",
        json!({"id": "pm1", "name": "pm1", "feeds": [{"feed": "pm"}]}),
    )
    .await;
    let n = PUBLIC_SUFFIX_RULES * 2 + 5;
    let mut text: String = (0..n).map(|i| format!("||co.uk^$ctag=tag{i}\n")).collect();
    text.push_str("||org.uk^\n");
    save(&c, "pm", &text).await;
    build(&c, "pm1").await.unwrap();
    assert_eq!(alert_of(&c, &psl_key("pm1", "pm")).await.details["rules"], n + 1);

    // One suffix a page: co.uk with its first rules only, then org.uk.
    let (st, page) = get(&c, "/bundles/pm1/public-suffixes?feed=pm&limit=1").await;
    assert_eq!(st, 200, "{page}");
    assert_eq!(page["total"], 2);
    let items = page["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    let co = &items[0];
    assert_eq!(co["suffix"], "co.uk");
    assert_eq!(co["rule_count"], n);
    let first = co["rules"].as_array().unwrap();
    assert_eq!(first.len(), PUBLIC_SUFFIX_RULES, "{co}");
    let cursor = co["rules_cursor"].as_str().expect("more rules").to_string();
    let next = page["next_cursor"].as_str().unwrap();
    let (_, page2) = get(
        &c,
        &format!("/bundles/pm1/public-suffixes?feed=pm&limit=1&cursor={next}"),
    )
    .await;
    let org = &page2["items"][0];
    assert_eq!(
        (org["suffix"].clone(), org["rule_count"].clone()),
        (json!("org.uk"), json!(1))
    );
    assert_eq!(org["rules"][0]["rule"], "||org.uk^");
    assert!(org["rules_cursor"].is_null(), "{org}");
    assert!(page2["next_cursor"].is_null());

    // The rest of co.uk's rules, a page at a time, each once.
    let mut rules: Vec<String> = first
        .iter()
        .map(|r| r["rule"].as_str().unwrap().to_string())
        .collect();
    let mut cursor = Some(cursor);
    let mut pages = 0;
    while let Some(cur) = cursor {
        let (st, p) = get(
            &c,
            &format!("/bundles/pm1/public-suffixes/rules?feed=pm&suffix=co.uk&limit={PUBLIC_SUFFIX_RULES}&cursor={cur}"),
        )
        .await;
        assert_eq!(st, 200, "{p}");
        let items = p["items"].as_array().unwrap();
        assert!(items.len() <= PUBLIC_SUFFIX_RULES);
        rules.extend(items.iter().map(|r| r["rule"].as_str().unwrap().to_string()));
        assert!(items.iter().all(|r| r["line"].as_i64().unwrap() > 0));
        cursor = p["next_cursor"].as_str().map(str::to_string);
        pages += 1;
    }
    assert_eq!(pages, 2);
    rules.sort_unstable();
    let mut want: Vec<String> = (0..n).map(|i| format!("||co.uk^$ctag=tag{i}")).collect();
    want.sort_unstable();
    assert_eq!(rules, want);

    // Without a cursor the rules start from the first; a bad cursor, a missing suffix and an
    // unknown bundle are refused.
    let (_, p) = get(
        &c,
        "/bundles/pm1/public-suffixes/rules?feed=pm&suffix=co.uk&limit=3",
    )
    .await;
    let firsts: Vec<&Value> = p["items"].as_array().unwrap().iter().collect();
    assert_eq!(firsts, first.iter().take(3).collect::<Vec<_>>());
    assert_eq!(
        get(
            &c,
            "/bundles/pm1/public-suffixes/rules?feed=pm&suffix=co.uk&cursor=%25"
        )
        .await
        .0,
        400
    );
    assert_eq!(get(&c, "/bundles/pm1/public-suffixes/rules?feed=pm").await.0, 400);
    assert_eq!(
        get(&c, "/bundles/nope/public-suffixes/rules?feed=pm&suffix=co.uk")
            .await
            .0,
        404
    );
    let (_, none) = get(&c, "/bundles/pm1/public-suffixes/rules?feed=pm&suffix=com.au").await;
    assert_eq!(none["items"], json!([]));
    assert!(none["next_cursor"].is_null());
}

/// #49 follow-ups: a rule added or removed for a suffix already listed updates the rule count; a
/// rule replaced by another for the same suffix keeps a hand resolve (the suffix never left);
/// a bundle that stops taking the feed's DNS rules, or stops blocking, drops the rows and
/// resolves the warning.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn public_suffix_rule_counts_replacements_and_bundles_that_stop_blocking() {
    let c = core().await;
    manual_feed(&c, "pc", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "pc1",
        json!({"id": "pc1", "name": "pc1", "feeds": [{"feed": "pc"}]}),
    )
    .await;
    let key = psl_key("pc1", "pc");
    save(&c, "pc", "||co.uk^\n||org.uk^\n").await;
    build(&c, "pc1").await.unwrap();
    assert_eq!(alert_of(&c, &key).await.details["rules"], 2);
    // A second rule for co.uk: the same suffixes, one more rule.
    save(&c, "pc", "||co.uk^\n||co.uk^$important\n||org.uk^\n").await;
    build(&c, "pc1").await.unwrap();
    let a = alert_of(&c, &key).await;
    assert_eq!(
        (a.details["suffixes"].clone(), a.details["rules"].clone()),
        (json!(2), json!(3))
    );
    resolve_by_hand(&c, &key).await;
    // The first co.uk rule goes; the one added after the warning was shown stays.
    save(&c, "pc", "||co.uk^$important\n||org.uk^\n").await;
    build(&c, "pc1").await.unwrap();
    let a = alert_of(&c, &key).await;
    assert!(!is_open(&a), "co.uk never left: stays resolved");
    assert_eq!(a.details["rules"], 2);
    // Replaced within one build: still resolved.
    save(&c, "pc", "||co.uk^\n||org.uk^\n").await;
    build(&c, "pc1").await.unwrap();
    assert!(!is_open(&alert_of(&c, &key).await), "replaced, not new");
    // A suffix it hasn't shown still reopens it.
    save(&c, "pc", "||co.uk^\n||org.uk^\n||me.uk^\n").await;
    build(&c, "pc1").await.unwrap();
    assert!(is_open(&alert_of(&c, &key).await));
    // The bundle takes only IP rules from the feed: no public-suffix rows left.
    put_entity(
        &c,
        "bundles",
        "pc1",
        json!({"id": "pc1", "name": "pc1", "feeds": [{"feed": "pc", "rule_types": ["ip"]}]}),
    )
    .await;
    build(&c, "pc1").await.unwrap();
    assert!(!is_open(&alert_of(&c, &key).await));
    assert_eq!(get(&c, "/bundles/pc1/public-suffixes").await.1["total"], 0);
    // Back to DNS rules: raised again; then an allow bundle, which blocks nothing.
    put_entity(
        &c,
        "bundles",
        "pc1",
        json!({"id": "pc1", "name": "pc1", "feeds": [{"feed": "pc"}]}),
    )
    .await;
    build(&c, "pc1").await.unwrap();
    assert!(is_open(&alert_of(&c, &key).await));
    put_entity(
        &c,
        "bundles",
        "pc1",
        json!({"id": "pc1", "name": "pc1", "purpose": "allow", "feeds": [{"feed": "pc"}]}),
    )
    .await;
    build(&c, "pc1").await.unwrap();
    assert!(!is_open(&alert_of(&c, &key).await));
    assert_eq!(get(&c, "/bundles/pc1/public-suffixes").await.1["total"], 0);
}

/// A hand-resolved public-suffix warning stays resolved across a restart and a rebuild with
/// the same suffixes (#49).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hand_resolved_public_suffix_warning_survives_a_restart() {
    let c = core().await;
    manual_feed(&c, "pr", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "pr1",
        json!({"id": "pr1", "name": "pr1", "feeds": [{"feed": "pr"}]}),
    )
    .await;
    save(&c, "pr", "||co.uk^\n||org.uk^\n").await;
    build(&c, "pr1").await.unwrap();
    resolve_by_hand(&c, &psl_key("pr1", "pr")).await;
    let c = restarted(c).await;
    assert!(!is_open(&alert_of(&c, &psl_key("pr1", "pr")).await));
    save(&c, "pr", "||co.uk^\n||org.uk^\n||fine.example^\n").await;
    build(&c, "pr1").await.unwrap();
    assert!(
        !is_open(&alert_of(&c, &psl_key("pr1", "pr")).await),
        "same suffixes: stays resolved"
    );
    save(&c, "pr", "||co.uk^\n||org.uk^\n||me.uk^\n").await;
    build(&c, "pr1").await.unwrap();
    let a = alert_of(&c, &psl_key("pr1", "pr")).await;
    assert!(is_open(&a));
    assert_eq!(a.details["added"], json!(["me.uk"]));
}

/// Public-suffix guardrail splits ICANN suffixes (Warning) from PSL private-section entries
/// (Info), keeping their dedupe keys, resolution states, and API listings independent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn public_suffix_splits_icann_warnings_from_private_info() {
    let c = core().await;
    manual_feed(&c, "ps", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "ps1",
        json!({"id": "ps1", "name": "ps1", "feeds": [{"feed": "ps"}]}),
    )
    .await;
    save(&c, "ps", "||com.au^\n||duckdns.org^\n||normal.example^\n").await;
    build(&c, "ps1").await.unwrap();

    let icann_key = psl_key("ps1", "ps");
    let private_key = "bundle_guardrail:ps1:public_suffix_private:ps";
    let icann = alert_of(&c, &icann_key).await;
    assert!(is_open(&icann));
    assert_eq!(icann.severity, picket_core::alerts::Severity::Warning);
    assert_eq!(icann.details["warning"], "public_suffix");
    assert_eq!(icann.details["section"], "icann");
    assert_eq!(icann.details["suffixes"], 1);
    assert_eq!(icann.details["preview"], json!(["com.au"]));

    let priv_alert = alert_of(&c, private_key).await;
    assert!(is_open(&priv_alert));
    assert_eq!(priv_alert.severity, picket_core::alerts::Severity::Info);
    assert_eq!(priv_alert.details["warning"], "public_suffix");
    assert_eq!(priv_alert.details["section"], "private");
    assert_eq!(priv_alert.details["suffixes"], 1);
    assert_eq!(priv_alert.details["preview"], json!(["duckdns.org"]));

    // Resolving the ICANN warning stays resolved even when a new PSL private suffix enters.
    resolve_by_hand(&c, &icann_key).await;
    save(
        &c,
        "ps",
        "||com.au^\n||duckdns.org^\n||blogspot.com^\n||normal.example^\n",
    )
    .await;
    build(&c, "ps1").await.unwrap();
    assert!(
        !is_open(&alert_of(&c, &icann_key).await),
        "new private suffix must not reopen a resolved ICANN warning"
    );
    let priv_alert = alert_of(&c, private_key).await;
    assert!(is_open(&priv_alert));
    assert_eq!(priv_alert.details["suffixes"], 2);

    // Section filter on GET /bundles/{id}/public-suffixes.
    let (st, v_icann) = get(&c, "/bundles/ps1/public-suffixes?feed=ps&section=icann").await;
    assert_eq!(st, 200, "{v_icann}");
    assert_eq!(v_icann["total"], 1);
    assert_eq!(v_icann["items"][0]["suffix"], "com.au");
    assert_eq!(v_icann["items"][0]["section"], "icann");

    let (st, v_priv) = get(&c, "/bundles/ps1/public-suffixes?feed=ps&section=private").await;
    assert_eq!(st, 200, "{v_priv}");
    assert_eq!(v_priv["total"], 2);
    let priv_suffixes: Vec<&str> = v_priv["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["suffix"].as_str().unwrap())
        .collect();
    assert_eq!(priv_suffixes, vec!["blogspot.com", "duckdns.org"]);
    assert_eq!(v_priv["items"][0]["section"], "private");

    let (st, _) = get(&c, "/bundles/ps1/public-suffixes?section=invalid").await;
    assert_eq!(st, 400);
}

/// Calls `POST /alerts/{id}/reopen` and returns its status code.
async fn reopen_alert(c: &Core, id: i64) -> StatusCode {
    ui(c, Method::POST, &format!("/alerts/{id}/reopen"))
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .status()
}

/// #1358: hand-resolved ICANN and private public-suffix alerts stay reopenable while their
/// causes remain unchanged, clear `resolved_by_hand` (refusing reopen) once their last cause
/// disappears (each section independently with no other section's rows present), and also clear
/// on bundle deletion/retirement.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hand_resolved_public_suffix_alerts_clear_when_their_last_cause_goes() {
    let c = core().await;
    manual_feed(&c, "ps", json!({})).await;
    put_entity(
        &c,
        "bundles",
        "ps2",
        json!({"id": "ps2", "name": "ps2", "feeds": [{"feed": "ps"}]}),
    )
    .await;

    let icann_key = psl_key("ps2", "ps");
    let private_key = psl_private_key("ps2", "ps");

    // 1. ICANN-only: unchanged cause stays hand-resolved and reopenable; removing the last ICANN
    // suffix (leaving zero `bundle_psl_hits` rows for the feed) clears `resolved_by_hand`.
    save(&c, "ps", "||co.uk^\n||fine.example^\n").await;
    build(&c, "ps2").await.unwrap();
    assert!(is_open(&alert_of(&c, &icann_key).await));
    resolve_by_hand(&c, &icann_key).await;

    save(&c, "ps", "||co.uk^\n||fine.example^\n||other.example^\n").await;
    build(&c, "ps2").await.unwrap();
    let icann = alert_of(&c, &icann_key).await;
    assert!(!is_open(&icann) && icann.resolved_by_hand, "{icann:?}");
    assert_eq!(reopen_alert(&c, icann.id).await, StatusCode::OK);
    assert!(is_open(&alert_of(&c, &icann_key).await));

    resolve_by_hand(&c, &icann_key).await;
    save(&c, "ps", "||fine.example^\n").await;
    build(&c, "ps2").await.unwrap();
    let icann = alert_of(&c, &icann_key).await;
    assert!(!is_open(&icann) && !icann.resolved_by_hand, "{icann:?}");
    assert_eq!(reopen_alert(&c, icann.id).await, StatusCode::CONFLICT);
    assert_eq!(get(&c, "/bundles/ps2/public-suffixes").await.1["total"], 0);

    // 2. Private-only: unchanged cause stays hand-resolved and reopenable; removing the last
    // private suffix (leaving zero `bundle_psl_hits` rows for the feed) clears `resolved_by_hand`.
    save(&c, "ps", "||duckdns.org^\n||fine.example^\n").await;
    build(&c, "ps2").await.unwrap();
    assert!(is_open(&alert_of(&c, &private_key).await));
    resolve_by_hand(&c, &private_key).await;

    save(&c, "ps", "||duckdns.org^\n||fine.example^\n||other.example^\n").await;
    build(&c, "ps2").await.unwrap();
    let priv_alert = alert_of(&c, &private_key).await;
    assert!(
        !is_open(&priv_alert) && priv_alert.resolved_by_hand,
        "{priv_alert:?}"
    );
    assert_eq!(reopen_alert(&c, priv_alert.id).await, StatusCode::OK);
    assert!(is_open(&alert_of(&c, &private_key).await));

    resolve_by_hand(&c, &private_key).await;
    save(&c, "ps", "||fine.example^\n").await;
    build(&c, "ps2").await.unwrap();
    let priv_alert = alert_of(&c, &private_key).await;
    assert!(
        !is_open(&priv_alert) && !priv_alert.resolved_by_hand,
        "{priv_alert:?}"
    );
    assert_eq!(reopen_alert(&c, priv_alert.id).await, StatusCode::CONFLICT);
    assert_eq!(get(&c, "/bundles/ps2/public-suffixes").await.1["total"], 0);

    // 3. Both sections present: removing only ICANN clears ICANN while leaving the unchanged
    // private alert hand-resolved; retiring a deleted bundle clears both hand-resolved alerts.
    save(&c, "ps", "||co.uk^\n||duckdns.org^\n").await;
    build(&c, "ps2").await.unwrap();
    assert!(is_open(&alert_of(&c, &icann_key).await));
    assert!(is_open(&alert_of(&c, &private_key).await));
    resolve_by_hand(&c, &icann_key).await;
    resolve_by_hand(&c, &private_key).await;

    save(&c, "ps", "||duckdns.org^\n").await;
    build(&c, "ps2").await.unwrap();
    let icann = alert_of(&c, &icann_key).await;
    let priv_alert = alert_of(&c, &private_key).await;
    assert!(!is_open(&icann) && !icann.resolved_by_hand, "{icann:?}");
    assert_eq!(reopen_alert(&c, icann.id).await, StatusCode::CONFLICT);
    assert!(
        !is_open(&priv_alert) && priv_alert.resolved_by_hand,
        "{priv_alert:?}"
    );

    save(&c, "ps", "||co.uk^\n||duckdns.org^\n").await;
    build(&c, "ps2").await.unwrap();
    assert!(is_open(&alert_of(&c, &icann_key).await));
    assert!(!is_open(&alert_of(&c, &private_key).await));
    resolve_by_hand(&c, &icann_key).await;

    let r = ui(&c, Method::DELETE, "/bundles/ps2")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    wait(
        "hand-resolved public-suffix alerts to clear on retirement",
        || async {
            let icann = alert_of(&c, &icann_key).await;
            let priv_alert = alert_of(&c, &private_key).await;
            !is_open(&icann)
                && !icann.resolved_by_hand
                && !is_open(&priv_alert)
                && !priv_alert.resolved_by_hand
        },
    )
    .await;
    assert_eq!(
        reopen_alert(&c, alert_of(&c, &icann_key).await.id).await,
        StatusCode::CONFLICT
    );
    assert_eq!(
        reopen_alert(&c, alert_of(&c, &private_key).await.id).await,
        StatusCode::CONFLICT
    );
}

/// #1358: reusing a bundle id before `retire` runs starts clean without inheriting the old
/// incarnation's `bundle_psl_hits` (ICANN and private) or `bundle_cancellers` rows, and a late
/// `retire` for the old incarnation leaves the new incarnation's rows and alerts intact.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reused_bundle_id_clears_guardrail_rows_and_survives_late_retirement() {
    use picket_core::compiler::{BuildCx, BuildEvent, store as cstore};
    use picket_core::config::model::EntityKind;
    use picket_core::config::store::{self as cfg_store, Actor, Op, SaveOpts};

    let lists = Lists::start().await;
    let c = lists.core().await;
    for f in ["pa", "ca", "clean"] {
        manual_feed(&c, f, json!({})).await;
    }
    save(&c, "pa", "||co.uk^\n||duckdns.org^\n").await;
    save(&c, "ca", "||ads.example^\n").await;
    lists.set(&c, "cb", "||ads*.example^\n@@||ads1.example^\n").await;
    save(&c, "clean", "||safe.example^\n").await;

    let full_body = json!({
        "id": "re1",
        "name": "re1",
        "feeds": [{"feed": "pa"}, {"feed": "ca"}, {"feed": "cb"}],
    });
    put_entity(&c, "bundles", "re1", full_body.clone()).await;
    build(&c, "re1").await.unwrap();

    let icann_key = psl_key("re1", "pa");
    let private_key = psl_private_key("re1", "pa");
    let cancel = unsupported_key("re1", "cb");
    assert_eq!(get(&c, "/bundles/re1/public-suffixes").await.1["total"], 2);
    assert_eq!(get(&c, "/bundles/re1/cancellations").await.1["total"], 1);
    for k in [&icann_key, &private_key, &cancel] {
        assert!(is_open(&alert_of(&c, k).await), "{k}");
        resolve_by_hand(&c, k).await;
        let a = alert_of(&c, k).await;
        assert!(!is_open(&a) && a.resolved_by_hand, "{a:?}");
    }

    let incarnation_of = |c: &Core| {
        let db = c.state.db.clone();
        async move {
            db.read(|db| Ok::<_, anyhow::Error>(cstore::incarnation(db, "re1")?.unwrap()))
                .await
                .unwrap()
        }
    };
    let wait_incarnation_built = |c: &Core, inc: i64, generation: u64| {
        let state = c.state.clone();
        async move {
            let mut signals = common::wait::Signals::of(&state);
            signals
                .until("recreated bundle incarnation to build", || async {
                    if state.compiler.config_seen() < generation || state.compiler.busy("re1") {
                        return false;
                    }
                    state
                        .db
                        .read(|db| Ok::<_, anyhow::Error>(cstore::build_row(db, "re1")?))
                        .await
                        .unwrap()
                        .is_some_and(|r| r.incarnation == inc && r.status == "ok")
                })
                .await;
        }
    };
    let delete_and_recreate = |c: &Core, expected_old_inc: i64, body: Value| {
        let modules = c.state.config.modules.clone();
        let clock = c.state.clock.clone();
        let cfg = c.state.config.clone();
        async move {
            let (psl_after_del, cancel_after_del, old_build_inc, new_inc) = cfg
                .change(move |tx| {
                    let now = clock.now();
                    let actor = Actor::cli();
                    cfg_store::apply_selected(
                        tx,
                        now,
                        EntityKind::Bundle,
                        Op::Delete("re1".into()),
                        &actor,
                        SaveOpts::default(),
                        &modules,
                    )?;
                    let psl_after_del: i64 = tx.query_row(
                        "SELECT count(*) FROM bundle_psl_hits WHERE bundle_id = 're1'",
                        [],
                        |r| r.get(0),
                    )?;
                    let cancel_after_del: i64 = tx.query_row(
                        "SELECT count(*) FROM bundle_cancellers WHERE bundle_id = 're1'",
                        [],
                        |r| r.get(0),
                    )?;
                    let old_build_inc = cstore::build_row(tx, "re1")?.map(|r| r.incarnation);
                    cfg_store::apply_selected(
                        tx,
                        now,
                        EntityKind::Bundle,
                        Op::Create(body),
                        &actor,
                        SaveOpts::default(),
                        &modules,
                    )?;
                    let new_inc = cstore::incarnation(tx, "re1")?.unwrap();
                    Ok((psl_after_del, cancel_after_del, old_build_inc, new_inc))
                })
                .await
                .unwrap();
            assert_eq!((psl_after_del, cancel_after_del), (0, 0));
            // Old incarnation's build row is still present: retire hasn't run yet.
            assert_eq!(old_build_inc, Some(expected_old_inc));
            assert_ne!(new_inc, expected_old_inc);
            new_inc
        }
    };

    let inc1 = incarnation_of(&c).await;

    // Delete and immediately recreate `re1` with the same feeds before `retire` runs.
    // The new incarnation must not inherit `inc1`'s `alerted = 1` rows, so all three alerts raise.
    let inc2 = delete_and_recreate(&c, inc1, full_body).await;
    let generation = *c.state.config.subscribe().borrow();
    wait_incarnation_built(&c, inc2, generation).await;
    for k in [&icann_key, &private_key, &cancel] {
        let a = alert_of(&c, k).await;
        assert!(
            is_open(&a) && !a.resolved_by_hand,
            "new incarnation raises {k}: {a:?}"
        );
    }
    assert_eq!(get(&c, "/bundles/re1/public-suffixes").await.1["total"], 2);
    assert_eq!(get(&c, "/bundles/re1/cancellations").await.1["total"], 1);

    // Late `retire` for `inc1`: incarnation protection leaves `inc2`'s build, rows and alerts intact.
    let mut events = c.state.compiler.events();
    let cx = BuildCx::of(&c.state);
    picket_core::compiler::retire(&cx, "re1", Some(inc1))
        .await
        .unwrap();
    while let Ok(ev) = events.try_recv() {
        assert!(
            !matches!(ev, BuildEvent::Retired { ref bundle } if bundle == "re1"),
            "late retire for inc1 must not retire inc2: {ev:?}"
        );
    }
    let row = c
        .state
        .db
        .read(|db| Ok::<_, anyhow::Error>(cstore::build_row(db, "re1")?))
        .await
        .unwrap()
        .unwrap();
    assert_eq!((row.incarnation, row.status.as_str()), (inc2, "ok"));
    assert_eq!(get(&c, "/bundles/re1/public-suffixes").await.1["total"], 2);
    assert_eq!(get(&c, "/bundles/re1/cancellations").await.1["total"], 1);
    for k in [&icann_key, &private_key, &cancel] {
        assert!(is_open(&alert_of(&c, k).await), "late retire kept {k} open");
    }

    // Resolve all three by hand, then delete and recreate `re1` with a clean feed before `retire`.
    // The new incarnation clears every hand-resolved alert and keeps no stale guardrail rows.
    for k in [&icann_key, &private_key, &cancel] {
        resolve_by_hand(&c, k).await;
    }
    let inc3 = delete_and_recreate(
        &c,
        inc2,
        json!({"id": "re1", "name": "re1", "feeds": [{"feed": "clean"}]}),
    )
    .await;
    let generation = *c.state.config.subscribe().borrow();
    wait_incarnation_built(&c, inc3, generation).await;
    // A build of the new incarnation scanned it and found nothing (#1385).
    for path in ["/bundles/re1/public-suffixes", "/bundles/re1/cancellations"] {
        let v = get(&c, path).await.1;
        assert_eq!(
            (&v["scanned"], &v["total"]),
            (&json!(true), &json!(0)),
            "{path}: {v}"
        );
    }
    for k in [&icann_key, &private_key, &cancel] {
        let a = alert_of(&c, k).await;
        assert!(!is_open(&a) && !a.resolved_by_hand, "{k}: {a:?}");
        assert_eq!(reopen_alert(&c, a.id).await, StatusCode::CONFLICT);
    }
    let mut events = c.state.compiler.events();
    picket_core::compiler::retire(&cx, "re1", Some(inc2))
        .await
        .unwrap();
    while let Ok(ev) = events.try_recv() {
        assert!(
            !matches!(ev, BuildEvent::Retired { ref bundle } if bundle == "re1"),
            "late retire for inc2 must not retire inc3: {ev:?}"
        );
    }
    let row = c
        .state
        .db
        .read(|db| Ok::<_, anyhow::Error>(cstore::build_row(db, "re1")?))
        .await
        .unwrap()
        .unwrap();
    assert_eq!((row.incarnation, row.status.as_str()), (inc3, "ok"));
}

/// A bundle id reused before the deleted incarnation retires, whose replacement's first build
/// fails: the old public-suffix (ICANN and private) and cancellation warnings resolve, keeping
/// their recorded details, and can't be reopened; the lists say no build of the bundle as defined
/// now has scanned it instead of reading as a clean scan. A late retirement of the old
/// incarnation leaves the replacement alone, its first good build raises its own warnings, and a
/// failed rebuild keeps that build's results.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_first_build_after_id_reuse_is_not_a_clean_guardrail_scan() {
    use picket_core::compiler::{BuildCx, BuildEvent, Request, store as cstore};
    use picket_core::config::model::EntityKind;
    use picket_core::config::store::{self as cfg_store, Actor, Op, SaveOpts};
    use picket_core::scheduler::Priority;

    let lists = Lists::start().await;
    let c = lists.core().await;
    for f in ["pa", "ca"] {
        manual_feed(&c, f, json!({})).await;
    }
    save(&c, "pa", "||co.uk^\n||duckdns.org^\n").await;
    save(&c, "ca", "||ads.example^\n").await;
    lists.set(&c, "cb", "||ads*.example^\n@@||ads1.example^\n").await;
    let body = json!({
        "id": "re2",
        "name": "re2",
        "feeds": [{"feed": "pa"}, {"feed": "ca"}, {"feed": "cb"}],
    });
    put_entity(&c, "bundles", "re2", body.clone()).await;
    build(&c, "re2").await.unwrap();

    let icann_key = psl_key("re2", "pa");
    let private_key = psl_private_key("re2", "pa");
    let cancel = unsupported_key("re2", "cb");
    // (scanned, total) of each list.
    async fn read_lists(c: &Core) -> Vec<(Value, Value)> {
        let mut out = Vec::new();
        for path in [
            "/bundles/re2/public-suffixes?section=icann",
            "/bundles/re2/public-suffixes?section=private",
            "/bundles/re2/cancellations",
        ] {
            let (st, v) = get(c, path).await;
            assert_eq!(st, StatusCode::OK, "{path}: {v}");
            out.push((v["scanned"].clone(), v["total"].clone()));
        }
        out
    }
    // Each alert resolved, not by hand, with the details it recorded, and can't be reopened.
    async fn check_old_resolved(c: &Core, keys: &[&String], recorded: &[Value]) {
        for (k, details) in keys.iter().zip(recorded) {
            let a = alert_of(c, k).await;
            assert!(!is_open(&a) && !a.resolved_by_hand, "{k}: {a:?}");
            assert_eq!(&a.details, details, "{k} keeps what it recorded");
            assert_eq!(reopen_alert(c, a.id).await, StatusCode::CONFLICT, "{k}");
        }
    }
    let scanned = vec![(json!(true), json!(1)); 3];
    assert_eq!(read_lists(&c).await, scanned);
    // The ICANN warning stays open; the private and cancellation ones are resolved by hand.
    for k in [&icann_key, &private_key, &cancel] {
        assert!(is_open(&alert_of(&c, k).await), "{k}");
    }
    resolve_by_hand(&c, &private_key).await;
    resolve_by_hand(&c, &cancel).await;
    let recorded: Vec<Value> = {
        let mut v = Vec::new();
        for k in [&icann_key, &private_key, &cancel] {
            v.push(alert_of(&c, k).await.details);
        }
        v
    };
    let inc1 = c
        .state
        .db
        .read(|db| Ok::<_, anyhow::Error>(cstore::incarnation(db, "re2")?.unwrap()))
        .await
        .unwrap();

    // Delete and create `re2` again in one change, before the old incarnation retires; the
    // replacement's first build fails before it scans anything. Idle first: a build the first
    // definition's config change asked for would take the injected failure.
    common::wait::idle(&c).await;
    let mut events = c.state.compiler.events();
    c.state.compiler.fail_next_build("re2", "first failure");
    let modules = c.state.config.modules.clone();
    let clock = c.state.clock.clone();
    let inc2 = c
        .state
        .config
        .change(move |tx| {
            let now = clock.now();
            for op in [Op::Delete("re2".into()), Op::Create(body)] {
                cfg_store::apply_selected(
                    tx,
                    now,
                    EntityKind::Bundle,
                    op,
                    &Actor::cli(),
                    SaveOpts::default(),
                    &modules,
                )?;
            }
            Ok(cstore::incarnation(tx, "re2")?.unwrap())
        })
        .await
        .unwrap();
    assert_ne!(inc1, inc2);
    assert!(matches!(
        common::wait::next_build(&c, &mut events, "re2").await,
        BuildEvent::Failed { .. }
    ));
    let unscanned = vec![(json!(false), json!(0)); 3];
    assert_eq!(read_lists(&c).await, unscanned);
    let old_keys = [&icann_key, &private_key, &cancel];
    check_old_resolved(&c, &old_keys, &recorded).await;

    // A late retirement of the old incarnation leaves the replacement and its failure alone.
    let cx = BuildCx::of(&c.state);
    picket_core::compiler::retire(&cx, "re2", Some(inc1))
        .await
        .unwrap();
    while let Ok(ev) = events.try_recv() {
        assert!(
            !matches!(ev, BuildEvent::Retired { ref bundle } if bundle == "re2"),
            "a late retire of the old incarnation must not retire the replacement: {ev:?}"
        );
    }
    let row = c
        .state
        .db
        .read(|db| Ok::<_, anyhow::Error>(cstore::build_row(db, "re2")?))
        .await
        .unwrap()
        .unwrap();
    assert_eq!((row.incarnation, row.status.as_str()), (inc2, "failed"));
    assert!(is_open(&alert_of(&c, "bundle_build_failed:re2").await));
    assert_eq!(read_lists(&c).await, unscanned);
    check_old_resolved(&c, &old_keys, &recorded).await;

    // The replacement's first good build scans it and raises its own warnings.
    let request = |c: &Core| {
        c.state.compiler.request(
            &BuildCx::of(&c.state),
            "re2",
            Request {
                reasons: ["test".to_string()].into(),
                ..Request::default()
            },
            Priority::P0,
        );
    };
    request(&c);
    assert!(matches!(
        common::wait::next_build(&c, &mut events, "re2").await,
        BuildEvent::Built { .. }
    ));
    assert_eq!(read_lists(&c).await, scanned);
    for k in [&icann_key, &private_key, &cancel] {
        let a = alert_of(&c, k).await;
        assert!(is_open(&a) && !a.resolved_by_hand, "{k}: {a:?}");
    }
    resolve_by_hand(&c, &private_key).await;

    // A failed rebuild keeps the scan of the same incarnation and its warnings.
    common::wait::idle(&c).await;
    c.state.compiler.fail_next_build("re2", "second failure");
    request(&c);
    assert!(matches!(
        common::wait::next_build(&c, &mut events, "re2").await,
        BuildEvent::Failed { .. }
    ));
    assert_eq!(read_lists(&c).await, scanned);
    assert!(is_open(&alert_of(&c, &icann_key).await));
    assert!(is_open(&alert_of(&c, &cancel).await));
    let a = alert_of(&c, &private_key).await;
    assert!(!is_open(&a) && a.resolved_by_hand, "{a:?}");
    assert_eq!(reopen_alert(&c, a.id).await, StatusCode::OK);
}

/// Stops `c` and starts a core on a copy of its data directory.
async fn restarted(c: Core) -> Core {
    c.stop.cancel();
    let dir = tempfile::tempdir().unwrap();
    common::snapshot_dir(c.dir.path(), dir.path());
    let init = c.init.clone();
    drop(c);
    let stop = tokio_util::sync::CancellationToken::new();
    let opts = picket_core::run::StartOptions {
        release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
        any_port: true,
        clock_synced: Some(true),
        disk_watch: false,
        ..Default::default()
    };
    let (state, info) = picket_core::run::start_with(dir.path(), stop.clone(), opts)
        .await
        .unwrap();
    let session = common::new_session(&state);
    Core {
        dir,
        init,
        state,
        info,
        stop,
        session,
    }
}

/// Two feeds that list the same patterns take the room of one, in the build and wherever core decides
/// as the edge does; and each feed's own `$badfilter` cancels only its own copy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn patterns_two_feeds_share_are_charged_once() {
    let c = core().await;
    let lines = |from: usize, to: usize| -> String {
        (from..to).map(|i| format!("/^ad{i:05}[a-z]+\\./\n")).collect()
    };
    manual_feed(&c, "pa", json!({})).await;
    manual_feed(&c, "pb", json!({})).await;
    save(&c, "pa", &lines(0, 500)).await;
    save(&c, "pb", "||plain.example^\n").await;
    let feeds = json!([{"feed": "pa"}, {"feed": "pb"}]);
    let def = json!({"id": "sp", "name": "sp", "pattern_budget_mib": 1, "feeds": feeds});
    put_entity(&c, "bundles", "sp", def).await;
    let head = build(&c, "sp").await.unwrap();
    let kept = load(&c, &head).0.patterns().patterns.len();
    assert!((20..480).contains(&kept), "{kept}");

    // The first feed leaves room for ten more. The second lists its patterns too, then twenty new ones.
    save(&c, "pa", &lines(0, kept - 10)).await;
    save(
        &c,
        "pb",
        &format!("/^ad00003[a-z]+\\./$badfilter\n{}", lines(0, kept + 10)),
    )
    .await;
    let head = build(&c, "sp").await.unwrap();
    let (b, pages, _) = load(&c, &head);
    assert_eq!(b.patterns().patterns.len(), kept);
    assert_eq!(
        load(&c, &head).2.segment("patterns.bin"),
        reference_head(&c, "sp").await.segment("patterns.bin")
    );
    let alert = alert_of(&c, "bundle_guardrail:sp:patterns_over_budget").await;
    assert_eq!(alert.details["count"], 10);
    let reference = reference(&c, "sp").await;
    for (i, blocked) in [
        (0, true),
        (3, true),
        (kept - 1, true),
        (kept, false),
        (kept + 9, false),
    ] {
        let name = format!("ad{i:05}x.example");
        let q = Q::name(&name);
        assert_eq!(decide(&b, &pages, &q) == "block", blocked, "{name}");
        assert_eq!(decide_ref(&reference, &q) == "block", blocked, "{name}");
        let (_, v) = get(&c, &format!("/bundles/sp/explain?name={name}")).await;
        assert_eq!(v["outcome"] == "block", blocked, "{name}: {v}");
    }

    // Replay leaves out the same, and names both feeds where both list a pattern past the cut.
    save(&c, "pa", &lines(0, 500)).await;
    // Cancelled for some queries, one of the second feed's is another pattern than the first feed's.
    // Its last repeats one that is past the cut itself.
    save(
        &c,
        "pb",
        &format!(
            "{}/^ad00004[a-z]+\\./$badfilter,dnstype=A\n{}",
            lines(0, 5),
            lines(499, 500)
        ),
    )
    .await;
    let head = build(&c, "sp").await.unwrap();
    let entries = c.state.entries.clone();
    c.state
        .db
        .read(move |db| {
            use picket_core::logs::replay;
            let caches = replay::ReplayCaches::new(entries);
            let v = replay::load_version(db, &caches.entries, "sp", &head)?.unwrap();
            let cut = caches.admission_cut(db, &v)?.unwrap();
            let view = picket_core::compiler::source::View::new(&caches.entries, &v.spec, &v.runs)?;
            let rows = view.patterns(db, 10_000, &mut 0)?.unwrap();
            let dropped = rows.iter().filter(|r| cut.drops(r));
            // The second feed comes after the cut. Its first four patterns repeat the first feed's.
            let of = |feed: &str| -> Vec<&str> {
                let own = dropped
                    .clone()
                    .filter(|r| r.feed == feed && !r.rule.is_badfilter());
                own.map(|r| r.rule.key.as_str()).collect()
            };
            assert_eq!(of("pa").len(), 500 - kept);
            assert_eq!(of("pb"), [r"/^ad00004[a-z]+\./", r"/^ad00499[a-z]+\./"]);
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
}

/// The patterns that one text makes a lookup run are limited, whatever they cost. The build, its
/// reference, explain and replay leave out the same ones, and the alert names the feed with most of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn patterns_past_a_limit_on_a_lookups_work_are_left_out_everywhere() {
    use picket_rules::admission::MAX_ALIKE;
    let c = core().await;
    manual_feed(&c, "honest", json!({})).await;
    manual_feed(&c, "crowd", json!({})).await;
    let lines = |from: usize, to: usize| -> String {
        (from..to)
            .map(|i| format!("||trackers{i:04}*.example^\n"))
            .collect()
    };
    save(&c, "honest", &lines(0, 10)).await;
    save(&c, "crowd", &lines(10, MAX_ALIKE)).await;
    let feeds = json!([{"feed": "honest"}, {"feed": "crowd"}]);
    let def = json!({"id": "lim", "name": "lim", "feeds": feeds});
    put_entity(&c, "bundles", "lim", def).await;
    let head = build(&c, "lim").await.unwrap();
    assert_eq!(
        load(&c, &head).0.patterns().patterns.len(),
        MAX_ALIKE,
        "just within"
    );
    let key = "bundle_guardrail:lim:patterns_past_limits";
    assert!(alert(&c, key).await.is_none());

    // Thirty more, one of which repeats the honest feed's, and one of too many separators.
    let more = lines(MAX_ALIKE, MAX_ALIKE + 30);
    let crowd = format!(
        "{}{}{more}{}",
        lines(10, MAX_ALIKE),
        lines(0, 1),
        "^001".repeat(9)
    );
    save(&c, "crowd", &crowd).await;
    let head = build(&c, "lim").await.unwrap();
    let (b, pages, files) = load(&c, &head);
    assert_eq!(b.patterns().patterns.len(), MAX_ALIKE);
    assert_eq!(
        files.segment("patterns.bin"),
        reference_head(&c, "lim").await.segment("patterns.bin")
    );
    let raised = alert_of(&c, key).await;
    assert_eq!(raised.details["count"], 31);
    assert_eq!(raised.details["feed"], "crowd");
    assert_eq!(
        raised.title,
        "31 of the 1022 pattern rules of feed crowd have no effect in bundle lim"
    );
    let why = raised.details["why"].as_str().unwrap();
    assert!(
        why.starts_with("1 rule(s) with the sign ^ more than 8 times."),
        "{why}"
    );
    assert!(why.contains(" 30 rule(s) like many others: "), "{why}");
    assert_eq!(
        raised.details["help"],
        "Move a feed whose rules have no effect further up in the bundle, take out a list with \
         many rules of this kind, or split the bundle. A rule with too many ^ has to be shortened."
    );
    let matcher = reference(&c, "lim").await;
    for (i, blocked) in [
        (0, true),
        (MAX_ALIKE - 1, true),
        (MAX_ALIKE, false),
        (MAX_ALIKE + 29, false),
    ] {
        let name = format!("trackers{i:04}x.example");
        let q = Q::name(&name);
        assert_eq!(decide(&b, &pages, &q) == "block", blocked, "{name}");
        assert_eq!(decide_ref(&matcher, &q) == "block", blocked, "{name}");
        let (_, v) = get(&c, &format!("/bundles/lim/explain?name={name}")).await;
        assert_eq!(v["outcome"] == "block", blocked, "{name}: {v}");
    }
    let entries = c.state.entries.clone();
    c.state
        .db
        .read(move |db| {
            use picket_core::logs::replay;
            let caches = replay::ReplayCaches::new(entries);
            let v = replay::load_version(db, &caches.entries, "lim", &head)?.unwrap();
            let cut = caches.admission_cut(db, &v)?.unwrap();
            let view = picket_core::compiler::source::View::new(&caches.entries, &v.spec, &v.runs)?;
            let rows = view.patterns(db, 10_000, &mut 0)?.unwrap();
            let dropped: Vec<_> = rows.iter().filter(|r| cut.drops(r)).collect();
            assert_eq!(dropped.len(), 31);
            assert!(dropped.iter().all(|r| r.feed == "crowd"));
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();

    // The budget runs out after the limit is reached. A third feed repeats a pattern that is kept, one past
    // the limit and one past the budget. Its rule for every name takes nothing of the budget.
    let regexes: String = (0..200).map(|i| format!("/^ad{i:05}[a-z]+\\./\n")).collect();
    save(&c, "crowd", &format!("{}{more}{regexes}", lines(10, MAX_ALIKE))).await;
    manual_feed(&c, "late", json!({})).await;
    let repeats = format!(
        "{}{}/^ad00199[a-z]+\\./\n||new*.other^\n*$denyallow=other\n",
        lines(3, 4),
        lines(MAX_ALIKE, MAX_ALIKE + 1)
    );
    save(&c, "late", &repeats).await;
    let feeds = json!([{"feed": "honest"}, {"feed": "crowd"}, {"feed": "late"}]);
    let def = json!({"id": "lim", "name": "lim", "feeds": feeds, "pattern_budget_mib": 1});
    put_entity(&c, "bundles", "lim", def).await;
    let head = build(&c, "lim").await.unwrap();
    assert_eq!(
        load(&c, &head).2.segment("patterns.bin"),
        reference_head(&c, "lim").await.segment("patterns.bin")
    );
    let matcher = reference(&c, "lim").await;
    let (over, past) = (matcher.patterns_over_budget(), matcher.patterns_past_limits());
    assert_eq!(past.len(), 31, "with the third feed's");
    assert!(over.len() > 100, "{}", over.len());
    let mut want: Vec<String> = over
        .iter()
        .chain(&past)
        .map(|&i| matcher.rules()[i].key.clone())
        .collect();
    want.sort_unstable();
    let entries = c.state.entries.clone();
    let mut got = c
        .state
        .db
        .read(move |db| {
            use picket_core::logs::replay;
            let caches = replay::ReplayCaches::new(entries);
            let v = replay::load_version(db, &caches.entries, "lim", &head)?.unwrap();
            let cut = caches.admission_cut(db, &v)?.unwrap();
            let view = picket_core::compiler::source::View::new(&caches.entries, &v.spec, &v.runs)?;
            let rows = view.patterns(db, 10_000, &mut 0)?.unwrap();
            let dropped = rows.iter().filter(|r| cut.drops(r));
            Ok::<_, anyhow::Error>(dropped.map(|r| r.rule.key.clone()).collect::<Vec<_>>())
        })
        .await
        .unwrap();
    got.sort_unstable();
    assert_eq!(got, want);

    // The alert names the feed that lost most, and doesn't say whose rules took the places: first another
    // feed than the one that fills its own group, then two feeds together.
    let help = "Move a feed whose rules have no effect further up in the bundle, take out a list with \
                many rules of this kind, or split the bundle.";
    let alike = |text: &str, from: usize, to: usize| -> String {
        (from..to)
            .map(|i| format!("||{text}{i:04}*.example^\n"))
            .collect()
    };
    let feeds = json!([{"feed": "honest"}, {"feed": "crowd"}, {"feed": "late"}]);
    let def = json!({"id": "lim", "name": "lim", "feeds": feeds});
    put_entity(&c, "bundles", "lim", def).await;
    for (honest, crowd, late, title) in [
        (
            lines(0, MAX_ALIKE),
            alike("bannerad", 0, MAX_ALIKE + 2),
            lines(MAX_ALIKE, MAX_ALIKE + 3),
            "3 of the 3 pattern rules of feed late have no effect in bundle lim, and 2 of other feeds",
        ),
        (
            lines(0, 400),
            lines(400, MAX_ALIKE + 5),
            String::new(),
            "5 of the 605 pattern rules of feed crowd have no effect in bundle lim",
        ),
    ] {
        save(&c, "honest", &honest).await;
        save(&c, "crowd", &crowd).await;
        save(&c, "late", &late).await;
        build(&c, "lim").await.unwrap();
        let raised = alert_of(&c, key).await;
        assert_eq!(raised.title, title);
        assert_eq!(raised.details["help"], help);
    }

    // It ends with the patterns.
    save(&c, "crowd", &lines(400, MAX_ALIKE)).await;
    build(&c, "lim").await.unwrap();
    assert!(!is_open(&alert_of(&c, key).await));
}

/// The alerts about patterns left out count none that a `$badfilter` rule of their own feed removes, and
/// say nothing when there are no others.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn patterns_a_feed_cancels_itself_are_not_reported_as_left_out() {
    use picket_core::alerts::Severity;
    use picket_rules::admission::MAX_ALIKE;
    let c = core().await;
    manual_feed(&c, "own", json!({})).await;
    let def = |budget: u32| json!({"id": "ow", "name": "ow", "feeds": [{"feed": "own"}], "pattern_budget_mib": budget});
    put_entity(&c, "bundles", "ow", def(16)).await;
    let alike: Vec<String> = (0..MAX_ALIKE + 5)
        .map(|i| format!("||trackers{i:04}*.example^"))
        .collect();
    // The second one's regex can't be built.
    let large = [1000, 999].map(|n| format!("/(?:{}){{{n}}}/", "[a-z]x".repeat(600)));
    let list = |rules: &[String], cancelled: &[String]| {
        let gone = cancelled.iter().map(|r| format!("{r}$badfilter\n"));
        rules
            .iter()
            .map(|r| format!("{r}\n"))
            .chain(gone)
            .collect::<String>()
    };
    let raised = async |what: &str| {
        let key = format!("bundle_guardrail:ow:{what}");
        alert(&c, &key).await.filter(|(state, _)| state == "open")
    };
    let mut rules = alike.clone();
    rules.extend(large.clone());
    let mut cancelled = alike[MAX_ALIKE..].to_vec();
    cancelled.extend(large.clone());
    save(&c, "own", &list(&rules, &cancelled)).await;
    let all_gone = build(&c, "ow").await.unwrap();
    assert_eq!(raised("patterns_past_limits").await, None);
    assert_eq!(raised("patterns_too_large").await, None);
    assert_eq!(
        load(&c, &all_gone).2.segment("patterns.bin"),
        reference_head(&c, "ow").await.segment("patterns.bin")
    );

    // Two of the five, and one of the two, are lost.
    save(
        &c,
        "own",
        &list(&rules, &[&alike[MAX_ALIKE + 2..], &large[1..]].concat()),
    )
    .await;
    build(&c, "ow").await.unwrap();
    let past = alert_of(&c, "bundle_guardrail:ow:patterns_past_limits").await;
    assert_eq!(past.details["count"], 2);
    let why = past.details["why"].as_str().unwrap();
    assert!(why.starts_with("2 rule(s) like many others: "), "{why}");
    let too_large = alert_of(&c, "bundle_guardrail:ow:patterns_too_large").await;
    assert_eq!(too_large.details["count"], 1);

    let regexes: Vec<String> = (0..500).map(|i| format!("/^ad{i:05}[a-z]+\\./")).collect();
    put_entity(&c, "bundles", "ow", def(1)).await;
    save(&c, "own", &list(&regexes, &[])).await;
    let head = build(&c, "ow").await.unwrap();
    let kept = load(&c, &head).0.patterns().patterns.len();
    assert!((1..490).contains(&kept), "{kept}");
    for (lost, severity) in [(3, Severity::Critical), (0, Severity::Warning)] {
        save(
            &c,
            "own",
            &list(&regexes[..kept + 10], &regexes[kept + lost..kept + 10]),
        )
        .await;
        build(&c, "ow").await.unwrap();
        let over = alert_of(&c, "bundle_guardrail:ow:patterns_over_budget").await;
        assert_eq!((&over.details["count"], over.severity), (&json!(lost), severity));
    }
}

/// The limit on patterns counts one that two feeds list once, as the bundle holds it. With more than the
/// limit of different ones the last have no effect, and the feeds after them go on. An allow bundle and a
/// lookup scope are refused instead, since a name whose rule were left out would be blocked, or sent to a
/// provider.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn patterns_two_feeds_share_count_once_for_the_limit() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    let half = picket_core::compiler::build::MAX_PATTERN_RULES / 2;
    let list = |from: usize| -> String {
        let own = (from..from + half + 1).map(|i| format!("||ads*.n{i}.test^\n"));
        own.collect()
    };
    // Its own rules remove some more. The last feed lists one of those too.
    let gone: String = (0..5)
        .map(|i| format!("||gone{i}*.test^\n||gone{i}*.test^$badfilter\n"))
        .collect();
    lists.set(&c, "pa", &format!("{gone}{}", list(0))).await;
    lists
        .set(&c, "pb", &format!("||second.example^\n{}", list(0)))
        .await;
    let feeds = json!([{"feed": "pa"}, {"feed": "pb"}]);
    put_entity(
        &c,
        "bundles",
        "tw",
        json!({"id": "tw", "name": "tw", "feeds": feeds}),
    )
    .await;
    let head = build(&c, "tw").await.unwrap();
    let (b, pages, _) = load(&c, &head);
    assert_eq!(b.patterns().patterns.len(), half + 1);
    assert_eq!(decide(&b, &pages, &Q::name("ads1.n0.test")), "block");
    assert_eq!(decide(&b, &pages, &Q::name("second.example")), "block");

    // One rule of the last feed is a name.
    let list_pc = format!("||gone0*.test^\n{}||third.example^\n", list(half + 1));
    lists.set(&c, "pc", &list_pc).await;
    let feeds = json!([{"feed": "pa"}, {"feed": "pc"}]);
    let def = |id: &str, purpose: &str| json!({"id": id, "name": id, "purpose": purpose, "feeds": feeds});
    put_entity(&c, "bundles", "al", def("al", "allow")).await;
    put_entity(&c, "bundles", "sc", def("sc", "lookup_scope")).await;
    // Another feed loses more of its rules, but to another limit.
    let separators: String = (0..5)
        .map(|i| format!("{}\n", format!("^{i}01").repeat(9)))
        .collect();
    lists.set(&c, "ps", &separators).await;
    let feeds = json!([{"feed": "pa"}, {"feed": "ps"}, {"feed": "pc"}]);
    put_entity(
        &c,
        "bundles",
        "un",
        json!({"id": "un", "name": "un", "feeds": feeds}),
    )
    .await;
    let head = build(&c, "un").await.unwrap();
    let (b, pages, _) = load(&c, &head);
    assert_eq!(b.patterns().patterns.len(), 2 * half);
    let last = 2 * half - 2;
    for (name, blocked) in [
        ("ads1.n0.test".to_string(), true),
        ("gone0x.test".to_string(), true),
        ("gone1x.test".to_string(), false),
        (format!("ads1.n{last}.test"), true),
        (format!("ads1.n{}.test", last + 1), false),
        (format!("ads1.n{}.test", last + 3), false),
        ("third.example".to_string(), true),
    ] {
        assert_eq!(decide(&b, &pages, &Q::name(&name)) == "block", blocked, "{name}");
        let (_, v) = get(&c, &format!("/bundles/un/explain?name={name}")).await;
        assert_eq!(v["outcome"] == "block", blocked, "{name}: {v}");
    }
    let raised = alert_of(&c, "bundle_guardrail:un:patterns_past_limits").await;
    assert_eq!(raised.severity, picket_core::alerts::Severity::Critical);
    assert_eq!(
        raised.title,
        "3 of the 32770 pattern rules of feed pc have no effect in bundle un, and 5 of other feeds"
    );
    assert_eq!(raised.details["feed"], "pc");
    let sample = raised.details["sample"].as_array().unwrap();
    assert!(
        sample.iter().all(|s| s.as_str().unwrap().contains(".n")),
        "{sample:?}"
    );
    let why = raised.details["why"].as_str().unwrap();
    assert!(why.starts_with("5 rule(s) with the sign ^"), "{why}");
    assert!(why.ends_with(
        "3 rule(s) past the 65536 with wildcards, regular expressions or parts of names that a bundle can hold."
    ), "{why}");

    // Replay leaves out the same.
    let matcher = reference(&c, "un").await;
    let past = matcher.patterns_past_limits();
    let want: BTreeSet<String> = past.iter().map(|&i| matcher.rules()[i].key.clone()).collect();
    let (entries, at) = (c.state.entries.clone(), head.clone());
    let got = c
        .state
        .db
        .read(move |db| {
            use picket_core::logs::replay;
            let caches = replay::ReplayCaches::new(entries);
            let v = replay::load_version(db, &caches.entries, "un", &at)?.unwrap();
            let cut = caches.admission_cut(db, &v)?.unwrap();
            let view = picket_core::compiler::source::View::new(&caches.entries, &v.spec, &v.runs)?;
            let rows = view.patterns(db, view.pattern_cap(), &mut 0)?.unwrap();
            let dropped = rows.iter().filter(|r| cut.drops(r));
            Ok::<_, anyhow::Error>(dropped.map(|r| r.rule.key.clone()).collect::<BTreeSet<_>>())
        })
        .await
        .unwrap();
    assert_eq!(got.len(), 8);
    assert_eq!(got, want);
    // Also once the feed has moved on.
    lists.set(&c, "pc", &list(half + 2)).await;
    let names = [0, 1, 3].map(|n| format!("ads1.n{}.test", last + n));
    assert_eq!(
        super::rich_limit::replayed_in(&c, "un", &head, names.to_vec()).await,
        ["block", "none", "none"]
    );

    for refused in ["al", "sc"] {
        wait("the refused build's alert", || async {
            !open_alerts(&c, "bundle_build_failed", refused).await.is_empty()
        })
        .await;
        assert_eq!(
            alert_of(&c, &format!("bundle_build_failed:{refused}"))
                .await
                .details["error"],
            "more than 65536 pattern rules; the build is refused"
        );
    }
}

/// The limit on patterns counts those the bundle holds: neither a `$badfilter` rule nor a pattern its own
/// feed's rule removes. What another feed lists of the same stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn badfilter_rules_do_not_count_for_the_limit_on_patterns() {
    let lists = Lists::start().await;
    let c = lists.core().await;
    // The patterns removed and those left are each within the limit, but not together.
    let n = picket_core::compiler::build::MAX_PATTERN_RULES / 2 + 1;
    let own: String = (0..n)
        .map(|i| format!("||ads*.n{i}.test^\n||ads*.n{i}.test^$badfilter\n||ads*.m{i}.test^\n"))
        .collect();
    lists.set(&c, "pa", &own).await;
    lists.set(&c, "pb", "||ads*.n0.test^\n||second.example^\n").await;
    let feeds = json!([{"feed": "pa"}, {"feed": "pb"}]);
    let def = json!({"id": "bf", "name": "bf", "feeds": feeds});
    put_entity(&c, "bundles", "bf", def).await;
    let head = build(&c, "bf").await.unwrap();
    let (b, pages, _) = load(&c, &head);
    assert_eq!(b.patterns().patterns.len(), n + 1);
    for (name, blocked) in [
        ("ads1.n0.test", true),
        ("ads1.n1.test", false),
        ("ads1.m1.test", true),
        ("second.example", true),
    ] {
        assert_eq!(decide(&b, &pages, &Q::name(name)) == "block", blocked, "{name}");
        // It reads all these patterns: on a busy machine longer than the client's 20 s.
        let r = ui(
            &c,
            Method::GET,
            &format!("/bundles/bf/explain?name={name}&head={head}"),
        )
        .timeout(std::time::Duration::from_secs(120))
        .send()
        .await
        .unwrap();
        assert_eq!(r.status(), 200);
        let v: Value = r.json().await.unwrap();
        assert_eq!(v["outcome"] == "block", blocked, "{name}: {v}");
    }
}
