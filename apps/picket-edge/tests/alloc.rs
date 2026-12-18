//! Hot-path allocation budgets, measured on the real serving path: an edge started in process
//! with a config and a block bundle, and each query driven through `pipeline::serve_with`, the
//! entry every listener uses (decode, device limits, profile choice, the ladder, the cache, the
//! reply and the log step). This file is the budgets' source of truth.
//!
//! **Metric:** allocation operations, allocations plus reallocations (a buffer that grows counts
//! each time it moves), as `picket-wire`'s `alloc_budget` and `picket-bundle`'s `alloc` count.
//!
//! **Fixtures:** the baseline queries, a block reply (`x.ads.example.com/A`, blocked by the
//! bundle, `null_ip`) and a cache hit (`www.example.com/A`, one warmed answer), each with and
//! without temporary allows in `allows.json`, from a client with no name, into a reply buffer the
//! listener lends (listeners reuse theirs).
//!
//! - **Serving, `query_log: none`:** at most 2 operations per query, decoding included, and none after
//!   decoding. Nothing else is allocated: the `q` record's fields are built only when the profile
//!   keeps the record.
//! - **Logging, `query_log: all`:** the log step builds the `q` record's fields (with a copy of
//!   `versions`), its reason and preview, serializes its JSON line and enqueues it, synchronously
//!   before `serve_with` returns. Its operations are the difference between a fixture with
//!   `query_log: all` and the same fixture with `query_log: none`: at most [`LOG_FULL_CEILING`] (36) on these
//!   fixtures, so at most 38 in all with the serving budget, and at most the measured
//!   per-fixture regression thresholds [`LOG_FULL_BLOCK`] and [`LOG_FULL_HIT`]. These are
//!   baseline regression budgets for these fixtures, not a maximum for every configuration:
//!   richer previews, longer names and larger bundle-version sets allocate more.
//!
//! - **Firewall, `query_log: none`:** an answer whose addresses go to the firewall ensure point (#156,
//!   decision record 0090): a cache hit with a CNAME and two addresses, the profile adding
//!   entries and a firewall hook that accepts at once. The step may add only the hook call's own
//!   boxed future ([`FW_STEP`]): each address's `client_ttl` comes from the answer's facts and
//!   the reply's TTL rule, never from decoding the reply again.
//!
//! **Method:** one test in its own binary, since the counting allocator is global. It counts per
//! thread, and only the serving thread's operations are read: the edge's blocking work runs on
//! threads of its own and may overlap a whole measurement (the log shipper reading its spool back
//! each second, temporary-allow expiry). The edge runs on a current-thread runtime and each
//! measured query is polled once, synchronously, so none of its background tasks runs inside a
//! measurement either: transport and task overhead (sockets, the listener's task) and the
//! shipping of log records to core aren't counted. Each fixture is
//! served three times first (first-use allocations: the device's bucket, the allow index,
//! matchers), then each count is the least of 7 runs, with inputs prepared and results dropped
//! outside the count.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::disallowed_methods,
    reason = "integration test code: a failed unwrap or expect is the test's report, and it may cast freely"
)]

mod dnsh;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Instant, SystemTime};

use futures_util::FutureExt as _;

use picket_api::logs::Proto;
use picket_edge::dns::cache::{Entry, KeyRef};
use picket_edge::dns::pipeline::{self, Admitted, Inbound};
use picket_edge::edge::Edge;
use picket_edge::hooks::{Activation, ActivationTarget, Activator};
use picket_rules::matcher::BundlePurpose;
use picket_wire::{AnswerLimits, CacheValue, SentQuery};

/// The most allocation operations the log step may add on the baseline fixtures (`query_log: all`
/// over `query_log: none`).
const LOG_FULL_CEILING: usize = 36;
/// The log step's committed regression thresholds per fixture, measured with this metric
/// (allocations plus reallocations) at 31 (block reply) and 33 (cache hit), with and without
/// temporary allows, plus about 5 % rounded up. Every record carries its device's MAC and key,
/// its network and its assignment. A change that needs more raises these in the same
/// commit, reviewed like code, within [`LOG_FULL_CEILING`].
const LOG_FULL_BLOCK: usize = 33;
const LOG_FULL_HIT: usize = 35;
/// What the firewall step may add to a cache hit under `query_log: none`: the hook's boxed future.
const FW_STEP: usize = 1;

async fn activate(edge: &Edge, log: &str, n: u8) {
    activate_with(edge, log, n, serde_json::json!({}), false).await;
}

/// [`activate`] with `limits` (the config's `limits` object).
async fn activate_with(edge: &Edge, log: &str, n: u8, limits: serde_json::Value, waterfall: bool) {
    let cfg: picket_api::edge_config::EdgeConfig = serde_json::from_value(serde_json::json!({
        "unifi": {"controller": {"generation": picket_edge::testkit::GENERATION}},
        "profiles": {"default": {"upstream_group": "g", "block": ["block-common"], "query_log": log}},
        "upstreams": {"up1": {"protocol": "udp", "ip": "127.0.0.1", "port": 9}},
        "upstream_groups": {"g": {"upstreams": ["up1"]}},
        "limits": limits,
        "logging": {"query_waterfall": waterfall},
    }))
    .unwrap();
    let id = format!("{n:064x}");
    let t = ActivationTarget {
        object_id: id.clone(),
        config_version: id.clone(),
        config_hash: id,
        config: Arc::new(picket_edge::desired::Desired::from_policy(cfg)),
        config_changed: true,
        from_disk: false,
        attempt_id: None,
        cautious: false,
        assignment: None,
    };
    assert_eq!(
        picket_edge::dns::activation::DnsActivator
            .activate(edge, &t)
            .await,
        Activation::Active
    );
    picket_edge::testkit::hold(
        edge,
        picket_edge::testkit::assignment("default", vec![]),
        &t.config_version,
    );
    dnsh::set_bundles(
        edge,
        vec![(
            "block-common",
            dnsh::bundle(
                "block-common",
                BundlePurpose::Block,
                &["||ads.example.com^", "||tracker.example^"],
            ),
        )],
    );
}

/// The firewall fixtures (#156): (query name, type, the answer's records, its addresses). A CDN
/// answer whose CNAME names are longer than hickory keeps inline, and an HTTPS answer with
/// address hints; every record has TTL 300.
fn fw_fixtures() -> Vec<(&'static str, u16, Vec<dnsh::Rr>, u64)> {
    vec![
        (
            "fw.example.com",
            1,
            vec![
                dnsh::cname("fw.example.com", "fw.example.com.edgekey.cdn-example.net", 300),
                dnsh::cname(
                    "fw.example.com.edgekey.cdn-example.net",
                    "e1234.a.edge-cache.cdn-example.net",
                    300,
                ),
                dnsh::a("e1234.a.edge-cache.cdn-example.net", "192.0.2.1", 300),
                dnsh::a("e1234.a.edge-cache.cdn-example.net", "192.0.2.2", 300),
            ],
            2,
        ),
        (
            "fwh.example.com",
            65,
            vec![dnsh::https(
                "fwh.example.com",
                1,
                ".",
                &["192.0.2.3", "192.0.2.4"],
                300,
            )],
            2,
        ),
    ]
}

/// Caches a checked upstream answer with `records` for `name`/`qtype` in the profile's group.
fn warm(edge: &Edge, name: &str, qtype: u16, records: Vec<dnsh::Rr>) {
    let q_msg = dnsh::Q::new(name, qtype).bytes();
    let q = picket_wire::check_query(&q_msg).unwrap();
    let answer = dnsh::answer(&q_msg, &dnsh::Ans::records(records));
    let sent = SentQuery {
        id: q.id,
        qname: q.qname().as_name(),
        qtype,
        qclass: 1,
    };
    let scrubbed = picket_wire::check_answer(&answer, &sent, &AnswerLimits::default()).unwrap();
    let g = edge.dns.pool.group("g").unwrap();
    let key = KeyRef::new(q.qname().as_name(), qtype, 1, false, false, "g", g.generation);
    edge.dns.resolver.cache.insert(
        key.to_owned(),
        Arc::new(Entry::new(
            CacheValue::new(scrubbed, SystemTime::now(), Instant::now()),
            "up1".into(),
            edge.dns.resolver.cache.epoch(),
        )),
    );
}

/// A firewall hook that accepts every answer at once, counting its calls and noting the last
/// call's addresses and the least and greatest of their `client_ttl`s (atomics: nothing
/// allocated).
#[derive(Default)]
struct AcceptAll {
    calls: std::sync::atomic::AtomicU64,
    addrs: std::sync::atomic::AtomicUsize,
    ttl_min: std::sync::atomic::AtomicU32,
    ttl_max: std::sync::atomic::AtomicU32,
}

/// [`AcceptAll`] as the edge's firewall hook.
struct Hook(Arc<AcceptAll>);

#[async_trait::async_trait]
impl picket_edge::dns::FirewallEnsure for Hook {
    async fn ensure(&self, req: &picket_edge::dns::FwRequest<'_>) -> picket_edge::dns::FwOutcome {
        use std::sync::atomic::Ordering::Relaxed;
        self.0.calls.fetch_add(1, Relaxed);
        self.0.addrs.store(req.addrs.len(), Relaxed);
        let ttls = req.addrs.iter().map(|a| a.client_ttl);
        self.0.ttl_min.store(ttls.clone().min().unwrap_or(0), Relaxed);
        self.0.ttl_max.store(ttls.max().unwrap_or(0), Relaxed);
        picket_edge::dns::FwOutcome::default()
    }
}

/// Installs `hook` as the edge's firewall, or none.
fn set_hook(edge: &Edge, hook: Option<Arc<AcceptAll>>) {
    let h: Box<dyn picket_edge::dns::FirewallEnsure> = match hook {
        Some(a) => Box::new(Hook(a)),
        None => Box::new(picket_edge::dns::NoFirewall),
    };
    edge.dns.hooks.firewall.store(Arc::new(h));
}

/// A DNS allow for `device` (its MAC) in `allows.json`, as the bypass API stores it.
fn stored_dns_allow(id: &str, device: &str, target: &str) -> picket_edge::allows::StoredAllow {
    serde_json::from_value(serde_json::json!({
        "allow_id": id, "kind": "dns", "device": device, "source_addr": "127.0.0.1",
        "target": target, "profile": "default", "created_at": "2026-01-01T00:00:00.000000Z",
        "expires_at": "2099-01-01T00:00:00.000000Z",
    }))
    .unwrap()
}

/// Caches one checked upstream answer for www.example.com/A in the profile's group.
fn warm_cache(edge: &Edge) {
    let www = dnsh::Q::new("www.example.com", 1).bytes();
    let q = picket_wire::check_query(&www).unwrap();
    let answer = dnsh::answer(
        &www,
        &dnsh::Ans::records(vec![dnsh::a("www.example.com", "93.184.216.34", 300)]),
    );
    let sent = SentQuery {
        id: q.id,
        qname: q.qname().as_name(),
        qtype: 1,
        qclass: 1,
    };
    let scrubbed = picket_wire::check_answer(&answer, &sent, &AnswerLimits::default()).unwrap();
    let g = edge.dns.pool.group("g").unwrap();
    let key = KeyRef::new(q.qname().as_name(), 1, 1, false, false, "g", g.generation);
    edge.dns.resolver.cache.insert(
        key.to_owned(),
        Arc::new(Entry::new(
            CacheValue::new(scrubbed, SystemTime::now(), Instant::now()),
            "up1".into(),
            edge.dns.resolver.cache.epoch(),
        )),
    );
}

fn inbound(msg: &[u8]) -> Inbound<'_> {
    inbound_from(msg, SocketAddr::from(([127, 0, 0, 1], 53000)))
}

fn inbound_from(msg: &[u8], client: SocketAddr) -> Inbound<'_> {
    Inbound {
        msg,
        client,
        ingress: None,
        local: None,
        listener: "lan-dns",
        udp_payload: 1232,
        proto: Proto::Udp,
        named_profile: None,
        extension: false,
        internal: false,
        admitted: Admitted::Here,
    }
}

/// Serves `msg` once, polled synchronously, into a lent buffer; returns the reply's rcode.
fn serve(edge: &Edge, msg: &[u8], buf: Vec<u8>) -> (u16, Option<Vec<u8>>) {
    serve_inbound(edge, inbound(msg), buf)
}

fn serve_inbound(edge: &Edge, inb: Inbound<'_>, buf: Vec<u8>) -> (u16, Option<Vec<u8>>) {
    let out = pipeline::serve_with(edge, inb, buf)
        .now_or_never()
        .expect("answered without waiting");
    let reply = out.reply.expect("a reply");
    (u16::from(reply[3] & 0x0F), Some(reply))
}

/// The least count of allocation operations (allocations plus reallocations: a buffer that grows
/// counts each time it moves, as in `picket-wire`'s and `picket-bundle`'s budgets) `f` makes on
/// this thread over 7 runs, inputs prepared and the result dropped outside the count.
fn least<P, R>(mut prep: impl FnMut() -> P, mut f: impl FnMut(P) -> R) -> usize {
    (0..7)
        .map(|_| {
            let p = prep();
            let mut r = None;
            // `count_total` has reallocations too: the crate's allocator makes each a new allocation.
            let n = allocation_counter::measure(|| r = Some(f(p))).count_total;
            drop(r);
            n as usize
        })
        .min()
        .unwrap()
}

/// Starts an edge in process (no core) with its files under `dir`.
async fn start_edge(dir: &std::path::Path) -> picket_edge::service::Running {
    start_edge_with(dir, picket_edge::testkit::simulate).await
}

/// [`start_edge`] with the test's own network.
async fn start_edge_with(
    dir: &std::path::Path,
    network: impl FnOnce(&mut picket_edge::service::Tuning),
) -> picket_edge::service::Running {
    std::fs::create_dir_all(dir.join("dev")).unwrap();
    std::fs::write(dir.join("dev/edge.json"), br#"{"updates_enabled": false}"#).unwrap();
    let mut t = picket_edge::service::Tuning {
        clock: Some(picket_edge::clock::Clock::fixed(true)),
        service: Some(false),
        firmware_file: dir.join("none"),
        ..Default::default()
    };
    network(&mut t);
    picket_edge::service::start(
        picket_edge::service::Options {
            config: Some(dir.join("dev/edge.json")),
            data_dir: Some(dir.join("dev/edge")),
            runtime_dir: dir.join("dev/run"),
        },
        t,
        |_| {},
    )
    .await
    .unwrap()
}

#[test]
fn cache_hit_and_block_reply_budgets_on_the_real_serving_path() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    rt.block_on(async {
        let running = start_edge(dir.path()).await;
        let edge = Arc::clone(&running.edge);
        let block_msg = dnsh::Q::new("x.ads.example.com", 1).bytes();
        let hit_msg = dnsh::Q::new("www.example.com", 1).bytes();
        let lend = || Vec::with_capacity(4096);
        // The `query_log: none` counts of the run just before, for the log step's increment.
        let mut unlogged: Option<(usize, usize)> = None;
        // (n, log, temporary allows): also measured with a non-empty `allows.json`, so ladder
        // step 1 looks the device up by its text (`DeviceKey::with_text`, on the stack).
        for (n, log, allows) in [
            (1u8, "none", false),
            (2, "all", false),
            (3, "none", true),
            (4, "all", true),
        ] {
            activate(&edge, log, n).await;
            warm_cache(&edge);
            if allows {
                for (id, device, target) in [
                    ("a1", "02:00:00:00:00:01", "allowed.example"),
                    ("a2", "02:00:00:00:00:02", "x.ads.example.com"),
                ] {
                    edge.allows.upsert(stored_dns_allow(id, device, target)).unwrap();
                }
            }
            // Warm-up: first-use allocations (the device's bucket, the allow index, matchers).
            for _ in 0..3 {
                assert_eq!(serve(&edge, &block_msg, lend()).0, 0, "blocked: null_ip NOERROR");
                assert_eq!(serve(&edge, &hit_msg, lend()).0, 0);
                tokio::task::yield_now().await;
            }
            let decode_block = least(|| (), |_| picket_wire::check_query(&block_msg).unwrap());
            let decode_hit = least(|| (), |_| picket_wire::check_query(&hit_msg).unwrap());
            let block = least(lend, |b| serve(&edge, &block_msg, b));
            let hit = least(lend, |b| serve(&edge, &hit_msg, b));
            eprintln!(
                "allocation operations per query, log {log}, allows {allows}: block reply {block} \
                 (decode {decode_block}), cache hit {hit} (decode {decode_hit})"
            );
            match log {
                "none" => {
                    assert!(block <= 2, "block reply, decoding included: {block}");
                    assert_eq!(
                        block, decode_block,
                        "a block reply after decoding allocates nothing"
                    );
                    assert!(hit <= 2, "cache hit, decoding included: {hit}");
                    assert_eq!(hit, decode_hit, "serving a hit after decoding allocates nothing");
                    unlogged = Some((block, hit));
                }
                _ => {
                    let (off_block, off_hit) = unlogged.take().expect("the query_log: none run comes first");
                    let (log_block, log_hit) = (block - off_block, hit - off_hit);
                    eprintln!(
                        "  log step (full over off), allows {allows}: block reply {log_block}, cache hit {log_hit}"
                    );
                    for (what, n, threshold) in [
                        ("block reply", log_block, LOG_FULL_BLOCK),
                        ("cache hit", log_hit, LOG_FULL_HIT),
                    ] {
                        assert!(
                            n <= LOG_FULL_CEILING,
                            "{what}'s log step: {n} operations, over the ceiling of {LOG_FULL_CEILING}"
                        );
                        assert!(
                            n <= threshold,
                            "{what}'s log step: {n} operations, over its regression threshold of {threshold}"
                        );
                    }
                }
            }
        }
        // The firewall ensure point (#156): `query_log: none`, the profile adding entries (its
        // default), a hook accepting every answer.
        activate(&edge, "none", 5).await;
        let hook = Arc::new(AcceptAll::default());
        for (name, qtype, records, n) in fw_fixtures() {
            let warmed = Instant::now();
            warm(&edge, name, qtype, records);
            let msg = dnsh::Q::new(name, qtype).bytes();
            let [with, without] = [true, false].map(|on| {
                set_hook(&edge, on.then(|| Arc::clone(&hook)));
                for _ in 0..3 {
                    assert_eq!(serve(&edge, &msg, lend()).0, 0);
                }
                least(lend, |b| serve(&edge, &msg, b))
            });
            let step = with.saturating_sub(without);
            eprintln!(
                "allocation operations per query, query_log none, {name}/{qtype} to the firewall: {with} \
                 (without the hook {without}; the firewall step {step})"
            );
            use std::sync::atomic::Ordering::Relaxed;
            assert_eq!(hook.addrs.load(Relaxed), n as usize, "{name}: every address");
            // The pipeline ages a hit by the monotonic clock in whole seconds, from the instant
            // `warm` stamped (after `warmed`) to its own reading (before now), so each served TTL
            // is 300 less at most the whole seconds since `warmed`: a bound that holds however
            // slowly the run goes, not a guess at how long it took.
            let since = u32::try_from(warmed.elapsed().as_secs()).unwrap_or(u32::MAX);
            let (lo, hi) = (hook.ttl_min.load(Relaxed), hook.ttl_max.load(Relaxed));
            assert_eq!(lo, hi, "{name}: every address with the TTL its record carries (all 300)");
            assert!(
                (300u32.saturating_sub(since)..=300).contains(&hi),
                "{name}: TTL {hi}, not 300 aged by at most the {since} s since the answer was cached"
            );
            assert!(
                step <= FW_STEP,
                "{name}: the firewall step makes {step} allocation operations, over {FW_STEP}"
            );
        }
        // A traced, excluded hit with a firewall grant uses all six inline spans. The hook
        // allocates its own future. Toggling tracing must add no allocations to the ready path.
        set_hook(&edge, Some(Arc::clone(&hook)));
        for (n, policy) in [(6, "none"), (8, "blocked_and_problems")] {
            let mut counts = Vec::new();
            for capture in [false, true] {
                activate_with(&edge, policy, n + u8::from(capture), serde_json::json!({}), capture).await;
                warm_cache(&edge);
                for _ in 0..3 { assert_eq!(serve(&edge, &hit_msg, lend()).0, 0); }
                let seq = edge.logs.current_seq();
                let before = hook.calls.load(std::sync::atomic::Ordering::Relaxed);
                counts.push(least(lend, |buf| serve(&edge, &hit_msg, buf)));
                assert_eq!(edge.logs.current_seq(), seq, "the policy excludes this hit");
                assert!(hook.calls.load(std::sync::atomic::Ordering::Relaxed) > before);
            }
            assert_eq!(counts[0], counts[1], "waterfall allocations on {policy} hit");
        }
        drop(edge);
        running.shutdown().await;
    });
}

/// The time the firewall step takes per answer on the fixtures of the check above: the least of
/// 9 rounds of 100,000 hits with a hook accepting every answer, less the same without a hook
/// (which skips the step). Each round's queries come from a device of their own, under the
/// highest `client_qps`, so none is refused. A measurement, not a check (decision record 0090
/// has the figures): `cargo test --release -p picket-edge --test alloc -- --ignored
/// --nocapture`; under `valgrind --tool=callgrind --dump-before=alloc::set_hook` each round's
/// instructions land in a dump of their own.
#[test]
#[ignore = "a measurement, run by hand on a release build"]
fn the_time_the_firewall_step_takes() {
    const CALLS: u32 = 100_000;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    rt.block_on(async {
        let running = start_edge(dir.path()).await;
        let edge = Arc::clone(&running.edge);
        activate_with(
            &edge,
            "none",
            1,
            serde_json::json!({"client_qps": 100_000}),
            false,
        )
        .await;
        let hook = Arc::new(AcceptAll::default());
        let mut device = 0u32;
        for (name, qtype, records, _) in fw_fixtures() {
            warm(&edge, name, qtype, records);
            let msg = dnsh::Q::new(name, qtype).bytes();
            let mut buf = Some(Vec::with_capacity(4096));
            let mut round = |on: bool| {
                set_hook(&edge, on.then(|| Arc::clone(&hook)));
                device += 1;
                let client = SocketAddr::from((std::net::Ipv4Addr::from(0x0a00_0000 | device), 53000));
                let calls = hook.calls.load(std::sync::atomic::Ordering::Relaxed);
                let t = Instant::now();
                for _ in 0..CALLS {
                    let inb = inbound_from(std::hint::black_box(&msg), client);
                    let (rcode, b) = serve_inbound(&edge, inb, buf.take().unwrap());
                    assert_eq!(rcode, 0);
                    buf = b;
                }
                let ns = t.elapsed().as_nanos() / u128::from(CALLS);
                let made = hook.calls.load(std::sync::atomic::Ordering::Relaxed) - calls;
                assert_eq!(made, if on { u64::from(CALLS) } else { 0 });
                ns
            };
            let (mut with, mut without) = (u128::MAX, u128::MAX);
            for _ in 0..9 {
                with = with.min(round(true));
                without = without.min(round(false));
            }
            println!(
                "{name}/{qtype}: {with} ns per answer with the firewall step, {without} ns without \
                 ({} ns for the step)",
                with.saturating_sub(without)
            );
        }
        drop(edge);
        running.shutdown().await;
    });
}

/// Capture plus serialization/enqueue on ready paths. Each scenario has its own edge so the
/// producer buffer has room for every admitted record. Drive one worker with a lent reply buffer.
#[test]
#[ignore = "release measurement for each gateway architecture"]
fn waterfall_capture_cost() {
    const PER_ROUND: u64 = 1000;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        for policy in ["none", "blocked_and_problems", "all"] {
            for capture in [false, true] {
                let dir = tempfile::tempdir().unwrap();
                let running = start_edge(dir.path()).await;
                let edge = &running.edge;
                activate_with(
                    edge,
                    policy,
                    1,
                    serde_json::json!({"client_qps":100_000}),
                    capture,
                )
                .await;
                warm_cache(edge);
                for (path, name) in [("hit", "www.example.com"), ("block", "x.ads.example.com")] {
                    let msg = dnsh::Q::new(name, 1).bytes();
                    let lend = || Vec::with_capacity(4096);
                    for _ in 0..3 {
                        assert_eq!(serve(edge, &msg, lend()).0, 0);
                    }
                    let allocs = least(lend, |buf| serve(edge, &msg, buf));
                    if policy == "none" || (policy == "blocked_and_problems" && path == "hit") {
                        assert_eq!(allocs, least(|| (), |_| picket_wire::check_query(&msg).unwrap()));
                    }
                    let seq = edge.logs.current_seq();
                    let mut rounds = Vec::new();
                    for _ in 0..3 {
                        let mut buf = lend();
                        let start = Instant::now();
                        for _ in 0..PER_ROUND {
                            let (rcode, reply) = serve(edge, &msg, buf);
                            assert_eq!(rcode, 0);
                            buf = reply.unwrap();
                        }
                        rounds.push(start.elapsed().as_nanos() / u128::from(PER_ROUND));
                    }
                    let admitted = policy == "all" || (policy == "blocked_and_problems" && path == "block");
                    assert_eq!(
                        edge.logs.current_seq() - seq,
                        if admitted { 3 * PER_ROUND } else { 0 }
                    );
                    rounds.sort_unstable();
                    println!(
                        "policy={policy} capture={capture} path={path} allocations={allocs} ns/query={}",
                        rounds[1]
                    );
                }
                running.shutdown().await;
            }
        }
    });
}

/// The profile choice (#729) adds nothing to the serving budget: identity on
/// the ingress link (a datagram's) or the route back (a stream's), the network, the assignment's
/// matrix, `$client` and `$ctag`, on a block reply and a cache hit with `query_log: none`. The
/// assignment is the one the last run stored, as a start without core applies it.
#[test]
fn the_profile_choice_allocates_nothing_after_decoding() {
    use picket_api::unifi::{Assignment, ClientAssignment, NetworkAssignment};
    const LAN: u32 = 10;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("dev/edge");
    let a = Assignment {
        site: "s1".into(),
        generation: "g1".into(),
        adoption_known: true,
        networks: vec![NetworkAssignment {
            id: "lan".into(),
            subnets: vec!["192.168.1.1/24".into()],
            profile: Some("home".into()),
            ..Default::default()
        }],
        clients: vec![ClientAssignment {
            mac: "02:00:00:00:00:01".into(),
            profiles: vec!["kids".into()],
            ..Default::default()
        }],
        devices: vec![],
    };
    let bytes = serde_json::to_vec(&a).unwrap();
    let id = picket_api::ids::object_id(&bytes);
    std::fs::create_dir_all(data.join("assignments")).unwrap();
    std::fs::write(data.join(format!("assignments/{id}.json")), &bytes).unwrap();
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    std::fs::write(
        data.join("state.json"),
        serde_json::to_vec(&serde_json::json!({"unifi_assignment":
            {"id": id, "observed_at": now - 10, "expires_at": now + 3600},
            // Paired with the config activated below.
            "unifi_assignment_paired": {"config": format!("{:064x}", 77)}}))
        .unwrap(),
    )
    .unwrap();
    rt.block_on(async {
        let nb = picket_edge::neighbours::Neighbours::new();
        let running = start_edge_with(dir.path(), |t| t.neighbours = Some(Arc::clone(&nb))).await;
        let edge = Arc::clone(&running.edge);
        let profile =
            |block: &[&str]| serde_json::json!({"upstream_group": "g", "block": block, "query_log": "none"});
        let cfg: picket_api::edge_config::EdgeConfig = serde_json::from_value(serde_json::json!({
            "profiles": {"home": profile(&[]), "kids": profile(&["block-common"])},
            "upstreams": {"up1": {"protocol": "udp", "ip": "127.0.0.1", "port": 9}},
            "upstream_groups": {"g": {"upstreams": ["up1"]}},
            "unifi": {"controller": {"generation": "g1"}},
        }))
        .unwrap();
        let oid = format!("{:064x}", 77);
        let t = ActivationTarget {
            object_id: oid.clone(),
            config_version: oid.clone(),
            config_hash: oid,
            config: Arc::new(picket_edge::desired::Desired::from_policy(cfg)),
            config_changed: true,
            from_disk: false,
            attempt_id: None,
            cautious: false,
            assignment: None,
        };
        assert_eq!(
            picket_edge::dns::activation::DnsActivator
                .activate(&edge, &t)
                .await,
            Activation::Active
        );
        dnsh::set_bundles(
            &edge,
            vec![(
                "block-common",
                dnsh::bundle("block-common", BundlePurpose::Block, &["||ads.example.com^"]),
            )],
        );
        warm_cache(&edge);
        let client: SocketAddr = SocketAddr::from(([192, 168, 1, 140], 53000));
        nb.apply_on(&[(
            picket_edge::neighbours::Change::Upsert {
                ip: client.ip(),
                mac: [2, 0, 0, 0, 0, 1],
            },
            LAN,
        )]);
        let table = || {
            let gw: ipnet::IpNet = "192.168.1.1/24".parse().unwrap();
            picket_edge::dns::interfaces::Table {
                names: std::collections::HashMap::from([(LAN, "br0".into())]),
                addrs: std::collections::HashMap::from([(gw.addr(), LAN)]),
                nets: vec![(gw, LAN)],
                ..Default::default()
            }
        };
        let block_msg = dnsh::Q::new("x.ads.example.com", 1).bytes();
        let hit_msg = dnsh::Q::new("www.example.com", 1).bytes();
        let lend = || Vec::with_capacity(4096);
        for ingress in [Some(LAN), None] {
            let ask = |msg: &[u8], b| {
                let mut inb = inbound_from(msg, client);
                inb.ingress = ingress;
                serve_inbound(&edge, inb, b)
            };
            edge.dns.interfaces.set(table());
            // Warm-up, and the choice is the group's (kids blocks, so the block reply is NOERROR).
            for _ in 0..3 {
                assert_eq!(ask(&block_msg, lend()).0, 0, "kids blocks: null_ip NOERROR");
                assert_eq!(ask(&hit_msg, lend()).0, 0);
            }
            edge.dns.interfaces.set(table());
            let decode_block = least(|| (), |_| picket_wire::check_query(&block_msg).unwrap());
            let decode_hit = least(|| (), |_| picket_wire::check_query(&hit_msg).unwrap());
            let block = least(lend, |b| ask(&block_msg, b));
            let hit = least(lend, |b| ask(&hit_msg, b));
            eprintln!("ingress {ingress:?}: block reply {block}, cache hit {hit}");
            assert_eq!(
                block, decode_block,
                "{ingress:?}: a block reply after decoding allocates nothing"
            );
            assert_eq!(
                hit, decode_hit,
                "{ingress:?}: a hit after decoding allocates nothing"
            );
        }
        assert_eq!(
            picket_edge::assignment::have(&edge)
                .as_ref()
                .map(|l| l.id.as_str()),
            Some(id.as_str()),
            "the stored assignment is the one in use"
        );
        drop(edge);
        running.shutdown().await;
    });
}
