//! Delta replay window adapted from a92d0bd, using a child edge and a controlled local upstream.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    reason = "temporary benchmark harness"
)]
mod bundlekit;
mod dnsh;
mod support;
use bundlekit::*;
use dnsh::*;
use serde_json::{Value, json};
use std::{
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

fn proc_values(pid: u32) -> (u64, u64, u64, u64) {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let rss = status
        .lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let v: Vec<_> = s.split_once(") ").unwrap().1.split_whitespace().collect();
    let ticks = v[11].parse::<u64>().unwrap() + v[12].parse::<u64>().unwrap();
    let io = std::fs::read_to_string(format!("/proc/{pid}/io")).unwrap();
    let get = |k: &str| {
        io.lines()
            .find_map(|l| l.strip_prefix(k))
            .unwrap()
            .trim()
            .parse::<u64>()
            .unwrap()
    };
    (rss, ticks, get("write_bytes:"), get("wchar:"))
}
async fn wait_applied(socket: &Path, object_id: &str, head_id: &str) -> Value {
    let start = Instant::now();
    loop {
        if let Ok(s) = picket_edge::admin::call(socket, "status", json!({})).await {
            // A head-only update retains versions.config. Convergence identifies the full
            // published object and reports Applied after the activation finishes.
            let activation = &s["convergence"]["activation"];
            if activation["target"] == object_id
                && activation["state"] == "applied"
                && s["versions"].get("not_loaded").is_none()
                && s["versions"]["bundles"]["b"] == picket_api::ids::short_id(head_id)
                && s["listeners"]
                    .as_array()
                    .is_some_and(|ls| ls.iter().any(|l| l["state"] == "bound"))
            {
                return s;
            }
            assert!(
                start.elapsed() < Duration::from_secs(90),
                "object {object_id} with head {head_id} did not finish activation: {s}"
            );
        } else {
            assert!(start.elapsed() < Duration::from_secs(90), "no admin socket");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
async fn load(addr: std::net::SocketAddr, clock_origin: Instant, stable: Arc<Vec<String>>) -> Value {
    const N: usize = 6000;
    let sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    sock.connect(addr).await.unwrap();
    let sent = Arc::new(Mutex::new(vec![None::<Instant>; N]));
    let s = Arc::clone(&sock);
    let times = Arc::clone(&sent);
    let recv = tokio::spawn(async move {
        let mut rows = Vec::new();
        let mut b = [0; 4096];
        let stop = tokio::time::Instant::now() + Duration::from_secs(8);
        loop {
            match tokio::time::timeout_at(stop, s.recv(&mut b)).await {
                Ok(Ok(n)) => {
                    let id = u16::from_be_bytes(b[..2].try_into().unwrap()) as usize;
                    if id >= N {
                        continue;
                    }
                    let sent = times.lock().unwrap()[id].take();
                    if let Some(t) = sent {
                        let want = if id % 4 < 2 { 3 } else { 0 };
                        let m = parse(&b[..n]);
                        rows.push((
                            id,
                            t.duration_since(clock_origin).as_micros() as u64,
                            t.elapsed().as_nanos() as u64,
                            m.rcode != want,
                        ));
                    }
                    if rows.len() == N {
                        break;
                    }
                }
                _ => break,
            }
        }
        rows
    });
    let origin = tokio::time::Instant::now();
    let mut lag = Vec::new();
    for i in 0..N {
        let deadline = origin + Duration::from_micros(i as u64 * 1000);
        tokio::time::sleep_until(deadline).await;
        lag.push(deadline.elapsed().as_nanos() as u64);
        let name = match i % 4 {
            0 => stable[(i / 4) % stable.len()].clone(),
            1 => format!("sub.{}", stable[(i / 4) % stable.len()]),
            2 => format!("q{i}.unlisted.invalid"),
            _ => "sub.exact.invalid".into(),
        };
        let mut q = Q::new(&name, 1);
        q.id = i as u16;
        sent.lock().unwrap()[i] = Some(Instant::now());
        sock.send(&q.bytes()).await.unwrap();
    }
    let rows = recv.await.unwrap();
    let mut ns: Vec<_> = rows.iter().map(|r| r.2).collect();
    ns.sort_unstable();
    lag.sort_unstable();
    let wrong = rows.iter().filter(|r| r.3).count();
    assert_eq!(wrong, 0);
    let pct = |p: usize| {
        ns.get(ns.len().saturating_sub(1) * p / 100)
            .map(|v| *v as f64 / 1000.0)
    };
    json!({"samples_id_send_us_latency_ns_wrong":rows,"offered_qps":1000,"sent":N,"received":rows.len(),"timeouts":N-rows.len(),"wrong":wrong,"dns_p50_us":pct(50),"dns_p99_us":pct(99),"sender_lag_p99_us":lag[(lag.len()-1)*99/100] as f64/1000.0,"mix":"25% hits,25% blocked subdomains,25% misses,25% exact-only subdomain misses","latency_boundary":"actual UDP send to reply; scheduling lag reported separately"})
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn followup153_live_feed() {
    let repeats: usize = std::env::var("BUNDLE_EVAL_REPEATS")
        .unwrap_or_else(|_| "3".into())
        .parse()
        .unwrap();
    let tick_hz = String::from_utf8(
        tokio::process::Command::new("getconf")
            .arg("CLK_TCK")
            .output()
            .await
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .parse::<f64>()
    .unwrap();
    let dir = std::path::PathBuf::from(std::env::var("FOLLOWUP_FEEDS").unwrap());
    let get = |label: &str| {
        let mut lines: Vec<String> = std::fs::read_to_string(dir.join(format!("{label}.txt")))
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        lines.extend(
            [
                "|exact.invalid|",
                "||rich.invalid^$dnstype=A",
                "@@||exception.invalid^",
            ]
            .map(String::from),
        );
        lines
    };
    let old = get("old");
    let new = get("new");
    let as_domains = |rows: &Vec<String>| -> std::collections::BTreeSet<String> {
        rows.iter()
            .filter_map(|s| s.strip_prefix("||")?.strip_suffix('^'))
            .filter(|s| s.is_ascii() && !s.contains('*'))
            .map(str::to_owned)
            .collect()
    };
    let left = as_domains(&old);
    let right = as_domains(&new);
    let stable = Arc::new(
        left.intersection(&right)
            .step_by(499)
            .take(500)
            .cloned()
            .collect::<Vec<_>>(),
    );
    assert!(stable.len() >= 400);
    let removed = left.difference(&right).count();
    let added = right.difference(&left).count();
    assert!(removed > 0 && added > 0);
    let mut witnesses: Vec<_> = left
        .difference(&right)
        .step_by(107)
        .take(20)
        .chain(right.difference(&left).step_by(19).take(20))
        .cloned()
        .collect();
    witnesses.extend(["rich.invalid", "exception.invalid", "sub.exact.invalid"].map(String::from));
    let refs: Vec<_> = old.iter().map(String::as_str).collect();
    let refs2: Vec<_> = new.iter().map(String::as_str).collect();
    let decide = |lines: &[&str]| {
        use picket_rules::{
            QueryCtx,
            matcher::{BundlePurpose, BundleMatcher, Outcome},
        };
        let m = BundleMatcher::new(BundlePurpose::Block, parse_rules(lines));
        let ctx = QueryCtx {
            qtype: 1,
            ..Default::default()
        };
        witnesses
            .iter()
            .map(|n| {
                let labels: Vec<_> = n.split('.').map(str::as_bytes).collect();
                if m.match_name(&labels, &ctx).outcome == Outcome::Block {
                    3u16
                } else {
                    0
                }
            })
            .collect::<Vec<_>>()
    };
    let tiering = |k: &str, _: picket_rules::Flags| {
        if picket_bundle::hash::KeyHash::of(153, k.as_bytes()).low64() % 2 == 1 {
            picket_rules::compile::Part::Cold
        } else {
            picket_rules::compile::Part::Hot
        }
    };
    let part = Some(&tiering as PartOf<'_>);
    let b1 = build_sharded("b", &refs, part, 16384);
    let format = std::env::var("FOLLOWUP_FORMAT").unwrap();
    let (h2, blobs2, hot, cold) =
        incremental(&b1.head, &b1.blobs, &b1.hot_keys, &b1.cold_keys, &refs2, part, 1);
    let changed = h2
        .shards
        .iter()
        .chain(h2.cold_shards.iter())
        .filter(|s| !s.deltas.is_empty())
        .count();
    assert!(changed > 0);
    let builder_peak = std::fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find(|l| l.starts_with("VmHWM:"))
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u64>()
        .unwrap();
    let expected_old = decide(&refs);
    let expected_new = decide(&refs2);
    let cold_pages_bytes: u64 = b1
        .head
        .cold_shards
        .iter()
        .map(|s| {
            let m = picket_bundle::head::Manifest::from_bytes(&b1.blobs[&s.base]).unwrap();
            m.file(picket_bundle::head::COLD_PAGES).unwrap().size
        })
        .sum();
    let published_bytes: u64 = blobs2
        .iter()
        .filter(|(id, _)| !b1.blobs.contains_key(*id))
        .map(|(_, v)| v.len() as u64)
        .sum();
    for budget in [16] {
        for rep in 0..repeats {
            let up = FakeUpstream::plain(|m, _| Act::Answer(Ans::records(vec![a(&m.qname, "192.0.2.1", 0)])))
                .await;
            let core = support::MockCore::start().await;
            let d = tempfile::tempdir().unwrap();
            let config = d.path().join("edge.json");
            let data = d.path().join("data");
            let runtime = d.path().join("run");
            let socket = runtime.join("edge.sock");
            support::write_edge_json(&config, Some(&core), json!({}));
            let port = std::net::UdpSocket::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let addr = format!("127.0.0.1:{port}").parse().unwrap();
            let id1 = publish(&core, &b1.head, &b1.blobs);
            let id2 = publish(&core, &h2, &blobs2);
            let cfg = |id: &str| json!({"edge":{"id":"e-01","name":"benchmark","platform":"debian"},"listeners":[{"id":"lan-dns","proto":"dns","bind":format!("127.0.0.1:{port}")}],"default_profile":"default","profiles":{"default":{"upstream_group":"g","block":["b"],"block_response":{"type":"nxdomain","ttl":10}}},"upstreams":{"up1":plain_upstream(&up,"udp")},"upstream_groups":{"g":{"upstreams":["up1"],"strategy":"failover"}},"bundles":{"b":id},"logging":{"spool_after_s":1},"limits":{"client_qps":10000,"client_inflight":256,"max_rrset_records":256},"memory":{"bundle_budget_mib":384,"overlay_budget_mib":budget}});
            let initial_object = core.set_config(&cfg(&id1));
            let logfile = std::fs::File::create(d.path().join("edge.log")).unwrap();
            let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_picket-edge"))
                .kill_on_drop(true)
                .arg("run")
                .arg("--config")
                .arg(&config)
                .arg("--data-dir")
                .arg(&data)
                .arg("--runtime-dir")
                .arg(&runtime)
                .env("PICKET_CLOCK_SYNCED", "1")
                .stdout(std::process::Stdio::null())
                .stderr(logfile)
                .spawn()
                .unwrap();
            let pid = child.id().unwrap();
            wait_applied(&socket, &initial_object, &id1).await;
            let validate = |expect: Vec<u16>| {
                let ns = witnesses.clone();
                async move {
                    for (name, want) in ns.iter().zip(expect) {
                        assert_eq!(udp_q(addr, &Q::new(name, 1)).await.rcode, want, "{name}");
                    }
                }
            };
            validate(expected_old.clone()).await;
            let start = proc_values(pid);
            let clock_origin = Instant::now();
            let offer = tokio::spawn(load(addr, clock_origin, stable.clone()));
            tokio::time::sleep(Duration::from_secs(2)).await;
            let done = Arc::new(AtomicBool::new(false));
            let flag = Arc::clone(&done);
            let sampler = std::thread::spawn(move || {
                let mut top = 0;
                while !flag.load(Ordering::Relaxed) {
                    top = top.max(proc_values(pid).0);
                    std::thread::sleep(Duration::from_millis(10));
                }
                top
            });
            let at = Instant::now();
            let window_start_us = clock_origin.elapsed().as_micros() as u64;
            let cpu0 = proc_values(pid);
            let target = core.set_config(&cfg(&id2));
            core.changed(&target);
            let after_status = wait_applied(&socket, &target, &id2).await;
            let cpu1 = proc_values(pid);
            let window_end_us = clock_origin.elapsed().as_micros() as u64;
            let elapsed = at.elapsed();
            done.store(true, Ordering::Relaxed);
            let peak = sampler.join().unwrap().max(cpu0.0).max(cpu1.0);
            let traffic = offer.await.unwrap();
            let samples = traffic["samples_id_send_us_latency_ns_wrong"].as_array().unwrap();
            let send_times = || samples.iter().map(|s| s[1].as_u64().unwrap());
            assert!(
                send_times().min().unwrap() <= window_start_us
                    && send_times().max().unwrap() >= window_end_us,
                "offered DNS traffic must cover the entire measured update"
            );
            let mut window_ns: Vec<u64> = samples
                .iter()
                .filter(|s| {
                    s[1].as_u64().unwrap() >= window_start_us && s[1].as_u64().unwrap() < window_end_us
                })
                .map(|s| s[2].as_u64().unwrap())
                .collect();
            window_ns.sort_unstable();
            let window_p99_us = window_ns
                .get((window_ns.len() * 99).div_ceil(100).saturating_sub(1))
                .map(|n| *n as f64 / 1000.0);
            validate(expected_new.clone()).await;
            assert_eq!(traffic["timeouts"], 0);
            assert!(!window_ns.is_empty());
            let window_count = window_ns.len();
            let r = json!({"case":"live","format":format,"strategy":"delta","budget_mib":budget,"rep":rep,"old_head":id1,"new_head":id2,
                    "old_hot":b1.hot_keys.len(),"old_cold":b1.cold_keys.len(),"new_hot":hot.len(),"new_cold":cold.len(),"added":added,"removed":removed,"changed_parts":changed,
                    "witnesses":witnesses,"old_reference":expected_old,"new_reference":expected_new,
                    "base_cold_page_bytes":cold_pages_bytes,"constructed_update_blob_bytes":published_bytes,"builder_process_hwm_kib":builder_peak,"edge_peak_rss_kib":peak,"initial_edge_rss_kib":start.0,
                    "edge_write_bytes":cpu1.2-cpu0.2,"update_ms":elapsed.as_secs_f64()*1000.0,
                    "window_cpu_ms":(cpu1.1-cpu0.1) as f64/tick_hz*1000.0,"window_samples":window_count,"window_p99_us":window_p99_us,
                    "sent":traffic["sent"],"received":traffic["received"],"wrong":traffic["wrong"],"timeouts":traffic["timeouts"],
                    "applied_object":after_status["convergence"]["activation"]["target"],"active":after_status["versions"]["bundles"]["b"]});
            println!("FOLLOWUP {r}");
            child.kill().await.unwrap();
        }
    }
}
