//! Temporary allows, the bypass API and the recent-blocks ring (edge.md §12; api.md §6;
//! browser-extension.md §3; build-and-test.md §5 "Temporary allows", "Bypass scope"): the
//! extension's DoH probes, DNS allows by block id with every limit, persistence in
//! `allows.json`, revocation by the extension and by core, the browser protections, and IP allows
//! through the real helper engine (with the PTR probe).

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

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls_pki_types::ServerName;
use serde_json::{Value, json};
use tokio::net::TcpStream;

use bundlekit::*;
use dnsh::*;
use picket_api::time::Timestamp;
use picket_edge::service::{self, Options, Running, Tuning};
use support::{CsrSigner, MockCore, wait_until, write_edge_json};

const T: Duration = Duration::from_secs(30);
const SNI: &str = "dns.home.arpa";

struct Dirs {
    _tmp: tempfile::TempDir,
    config: PathBuf,
    data: PathBuf,
    run: PathBuf,
}

fn dirs() -> Dirs {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    Dirs {
        config: root.join("dev/edge.json"),
        data: root.join("dev/edge"),
        run: root.join("dev/run"),
        _tmp: tmp,
    }
}

fn tuning(d: &Dirs, socket: PathBuf) -> Tuning {
    let mut t = Tuning {
        platform: Some(picket_edge::paths::HostPlatform::Debian),
        clock: Some(picket_edge::clock::Clock::fixed(true)),
        neighbours: Some(picket_edge::neighbours::Neighbours::new()),
        update_result: Some(d.data.join("no-update-result.json")),
        service: Some(false),
        firmware_file: d.data.join("no-such-version-file"),
        ..Default::default()
    };
    t.session.heartbeat = Duration::from_millis(300);
    t.session.backoff_min = Duration::from_millis(50);
    t.session.backoff_max = Duration::from_millis(300);
    t.convergence.retry_min = Duration::from_millis(50);
    t.convergence.retry_max = Duration::from_millis(300);
    t.shipper.tick = Duration::from_millis(50);
    t.shipper.retry_min = Duration::from_millis(20);
    t.shipper.retry_max = Duration::from_millis(100);
    t.supervisor.min = Duration::from_millis(20);
    t.firewall.socket = socket;
    t.firewall.reconnect = (Duration::from_millis(50), Duration::from_millis(300));
    t.firewall.seed_wait = Duration::from_millis(500);
    t
}

fn ok_upstream() -> impl Fn(&Msg, &[u8]) -> Act + Send + Sync + 'static {
    |m: &Msg, _q: &[u8]| match m.qtype {
        1 => Act::Answer(Ans::records(vec![a(&m.qname, "93.184.216.34", 300)])),
        _ => Act::Answer(Ans::records(vec![])),
    }
}

fn config(up: &FakeUpstream, head: &str, bypass: Value, firewall: Value) -> Value {
    json!({
        "edge": {"id": "e-01", "name": "test-edge", "platform": "debian"},
        "listeners": [
            {"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"},
            {"id": "lan-doh", "proto": "doh", "bind": "127.0.0.1:0", "tls": {"managed": SNI}, "api": true},
        ],
        "default_profile": "default",
        "profiles": {"default": {"upstream_group": "g", "block": ["b"], "temporary_allows": bypass,
            "block_response": {"type": "null_ip", "ttl": 10}}},
        "upstreams": {"up1": plain_upstream(up, "udp")},
        "upstream_groups": {"g": {"upstreams": ["up1"], "strategy": "failover"}},
        "bundles": {"b": head},
        "firewall": firewall,
        "logging": {"spool_after_s": 1},
    })
}

struct Env {
    core: MockCore,
    up: FakeUpstream,
    r: Running,
    ca: String,
    head: String,
    _d: Dirs,
}

async fn env(bypass: Value, firewall: Value, socket: Option<PathBuf>) -> Env {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let signer = CsrSigner::new(&[SNI, &format!("*.{SNI}")], &[], (2026, 1, 1));
    core.with(|s| s.csr_signer = Some(signer.clone()));
    let b = build_bundle(
        "b",
        &[
            "||blocked.example^",
            "||block2.example^",
            "||block3.example^",
            "||block4.example^",
        ],
        None,
    );
    let head = publish(&core, &b.head, &b.blobs);
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let id = core.set_config(&config(&up, &head, bypass, firewall));
    let sock = socket.unwrap_or_else(|| d.run.join("no-helper.sock"));
    let r = service::start(
        Options {
            config: Some(d.config.clone()),
            data_dir: Some(d.data.clone()),
            runtime_dir: d.run.clone(),
        },
        tuning(&d, sock),
        |_| {},
    )
    .await
    .unwrap();
    let edge = Arc::clone(&r.edge);
    assert!(
        wait_until(T, || edge.active().object_id.as_deref() == Some(id.as_str())
            && !edge.dns.listeners.local_addrs("lan-dns").is_empty()
            && edge.dns.certs.slot("lan-doh").is_some_and(|s| s.has_cert())
            && !edge.dns.listeners.local_addrs("lan-doh").is_empty())
        .await,
        "config live, listeners bound"
    );
    Env {
        core,
        up,
        r,
        ca: signer.ca_cert_pem.clone(),
        head,
        _d: d,
    }
}

impl Env {
    fn dns(&self) -> SocketAddr {
        *self.r.edge.dns.listeners.local_addrs("lan-dns").first().unwrap()
    }
    fn doh(&self) -> SocketAddr {
        *self.r.edge.dns.listeners.local_addrs("lan-doh").first().unwrap()
    }
    /// The extension's DoH probe.
    async fn probe(&self, name: &str, qtype: u16) -> Msg {
        let (st, h, body) = doh(
            self.doh(),
            SNI,
            &self.ca,
            "/dns-query",
            &Q::new(name, qtype).bytes(),
            false,
            &[("x-picket-client", "extension")],
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(h.get("cache-control").unwrap(), "no-store");
        parse(&body)
    }
    /// A bypass API call: (status, headers, JSON body).
    async fn api(
        &self,
        method: &str,
        body: Option<Value>,
        headers: &[(&str, &str)],
    ) -> (u16, http::HeaderMap, Value) {
        let tcp = TcpStream::connect(self.doh()).await.unwrap();
        let tls = tokio_rustls::TlsConnector::from(client_tls(&self.ca, &[b"h2"]))
            .connect(ServerName::try_from(SNI.to_owned()).unwrap(), tcp)
            .await
            .unwrap();
        let (mut s, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .handshake(TokioIo::new(tls))
            .await
            .unwrap();
        tokio::spawn(conn);
        let mut b = http::Request::builder()
            .method(method)
            .uri(format!("https://{SNI}/v1/temporary-allows"));
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        let payload = body.map(|v| serde_json::to_vec(&v).unwrap()).unwrap_or_default();
        if !payload.is_empty() {
            b = b.header("content-type", "application/json");
        }
        let resp = s
            .send_request(b.body(Full::new(Bytes::from(payload))).unwrap())
            .await
            .unwrap();
        let st = resp.status().as_u16();
        let h = resp.headers().clone();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let v = if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&body).unwrap_or(Value::Null)
        };
        (st, h, v)
    }
    async fn ext(&self, method: &str, body: Option<Value>) -> (u16, Value) {
        let (st, h, v) = self
            .api(
                method,
                body,
                &[
                    ("x-picket-client", "extension"),
                    ("origin", "moz-extension://abc"),
                ],
            )
            .await;
        assert!(
            !h.keys().any(|k| k.as_str().starts_with("access-control-")),
            "no CORS headers, ever"
        );
        (st, v)
    }
    fn allow_records(&self) -> Vec<Value> {
        self.core
            .with(|s| s.logs.iter().filter(|l| l["t"] == "allow").cloned().collect())
    }
}

fn block_id(m: &Msg) -> String {
    let text = &m.ede()[0].1;
    text.split(' ')
        .find_map(|t| t.strip_prefix("block="))
        .expect("block= token")
        .to_owned()
}

/// The reverse-lookup name the extension's PTR probe asks for an IP.
fn ptr_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v) => {
            let hex = format!("{:032x}", u128::from(v));
            let nibbles: Vec<String> = hex.chars().rev().map(|c| c.to_string()).collect();
            format!("{}.ip6.arpa", nibbles.join("."))
        }
    }
}

/// This host's address on its default route, if it has one (nothing is sent).
fn own_address() -> Option<IpAddr> {
    let s = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("192.0.2.1:9").ok()?;
    let a = s.local_addr().ok()?.ip();
    (!a.is_loopback() && !a.is_unspecified()).then_some(a)
}

fn now() -> i64 {
    Timestamp::now().as_second()
}

fn loopback() -> IpAddr {
    IpAddr::from([127, 0, 0, 1])
}

/// A device known by its address alone, for the firewall's per-device checks.
fn by_addr(ip: IpAddr) -> picket_edge::dns::profiles::DeviceKey {
    picket_edge::dns::profiles::DeviceKey::Addr(ip)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_ring_answers_probes_and_dns_allows_follow_every_limit() {
    let e = env(
        json!({"self_service": true, "max_duration": "1h", "ips": false, "max_active": 2, "rate_per_hour": 3}),
        json!({"interfaces": []}),
        None,
    )
    .await;
    // A block by DNS: recorded in the device's ring.
    let m = udp_q(e.dns(), &Q::new("blocked.example", 1)).await;
    assert_eq!(m.ede_codes(), vec![15, 4]);
    let bid = block_id(&m);
    // The extension's probe answers as that block did, whatever profile it gets.
    let p = e.probe("blocked.example", 1).await;
    assert_eq!(p.ede_codes(), vec![15, 4]);
    assert_eq!(block_id(&p), bid);
    // A probe that misses: NOERROR, no records, no EDE; nothing else happens.
    let seen = e.up.count();
    let p = e.probe("never-blocked.example", 1).await;
    assert_eq!(p.rcode, 0);
    assert!(p.answers.is_empty() && p.ede().is_empty());
    assert_eq!(e.up.count(), seen, "no resolution for a probe");

    // Browser protections: the header, an extension origin, no preflight.
    let (st, _, _) = e.api("GET", None, &[]).await;
    assert_eq!(st, 403);
    let (st, _, _) = e
        .api(
            "GET",
            None,
            &[
                ("x-picket-client", "extension"),
                ("origin", "https://evil.example"),
            ],
        )
        .await;
    assert_eq!(st, 403);
    let (st, _, _) = e.api("OPTIONS", None, &[("x-picket-client", "extension")]).await;
    assert_eq!(st, 403);
    let (st, v) = e.ext("GET", None).await;
    assert_eq!((st, v), (200, json!([])));

    // A DNS allow by block id: shortened to max_duration, with retry_after_s.
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([{"block_id": bid, "expires_at": now() + 7200}])),
        )
        .await;
    assert_eq!(st, 200, "{v}");
    let a = &v[0];
    assert_eq!(a["kind"], "dns");
    assert_eq!(a["target"], "blocked.example");
    assert!(
        a["expires_at"].as_i64().unwrap() <= now() + 3600,
        "max_duration 1h"
    );
    let ra = a["retry_after_s"].as_u64().unwrap();
    assert!((55..=65).contains(&ra), "hold = max(65 s, block TTL 10): {ra}");
    let allow_id = a["allow_id"].as_str().unwrap().to_owned();
    // It applies at ladder step 1.
    let m = udp_q(e.dns(), &Q::new("blocked.example", 1)).await;
    assert_eq!(m.rcode, 0);
    assert!(m.ede().is_empty(), "allowed: {:?}", m.ede());
    // Recorded and logged (security class).
    assert!(e._d.data.join("allows.json").exists());
    let stored: Value =
        serde_json::from_slice(&std::fs::read(e._d.data.join("allows.json")).unwrap()).unwrap();
    assert_eq!(stored["allows"][0]["allow_id"], allow_id.as_str());
    assert!(
        wait_until(T, || e.allow_records().iter().any(|r| r["action"] == "created"
            && r["via"] == "extension"
            && r["allow_id"] == allow_id.as_str()))
        .await
    );
    // A block id the ring doesn't hold: 409, with the entry's index.
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([{"block_id": "zzzzzzzz", "expires_at": now() + 60}])),
        )
        .await;
    assert_eq!(st, 409);
    assert_eq!(v["error"]["index"], 0);
    // max_active 2: a second allow fits, a third doesn't.
    let b2 = block_id(&udp_q(e.dns(), &Q::new("block2.example", 1)).await);
    let b3 = block_id(&udp_q(e.dns(), &Q::new("block3.example", 1)).await);
    let (st, _) = e
        .ext(
            "PATCH",
            Some(json!([{"block_id": b2, "expires_at": now() + 600}])),
        )
        .await;
    assert_eq!(st, 200);
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([{"block_id": b3, "expires_at": now() + 600}])),
        )
        .await;
    assert_eq!(st, 403);
    assert_eq!(v["error"]["code"], "max_active");
    // rate_per_hour 3: two created so far; a re-time is the third, and the next is refused.
    let (st, _) = e
        .ext(
            "PATCH",
            Some(json!([{"allow_id": allow_id, "expires_at": now() + 900}])),
        )
        .await;
    assert_eq!(st, 200);
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([{"allow_id": allow_id, "expires_at": now() + 800}])),
        )
        .await;
    assert_eq!(st, 403);
    assert_eq!(v["error"]["code"], "rate_limited");
    // A past expiry revokes (always allowed); PUT [] revokes the rest.
    let (st, v) = e
        .ext("PATCH", Some(json!([{"allow_id": allow_id, "expires_at": 1}])))
        .await;
    assert_eq!(st, 200);
    assert_eq!(v.as_array().unwrap().len(), 1);
    let (st, v) = e.ext("PUT", Some(json!([]))).await;
    assert_eq!((st, v), (200, json!([])));
    assert!(
        wait_until(T, || e
            .allow_records()
            .iter()
            .filter(|r| r["action"] == "revoked")
            .count()
            == 2)
        .await,
        "{:#?}",
        e.allow_records()
    );
    let m = udp_q(e.dns(), &Q::new("blocked.example", 1)).await;
    assert_eq!(m.ede_codes(), vec![15, 4], "blocked again");
    e.r.shutdown().await;
}

/// Pushes a config whose profile has `bypass` and a 600 s NXDOMAIN block answer, and waits for it.
async fn with_block_ttl_600(e: &Env, bypass: Value) {
    with_block_ttl(e, bypass, 600).await;
}

async fn with_block_ttl(e: &Env, bypass: Value, ttl: u32) {
    let mut cfg = config(&e.up, &e.head, bypass, json!({"interfaces": []}));
    cfg["profiles"]["default"]["block_response"] = json!({"type": "nxdomain", "ttl": ttl});
    let id = e.core.set_config(&cfg);
    e.core.changed(&id);
    let edge = Arc::clone(&e.r.edge);
    assert!(wait_until(T, || edge.active().object_id.as_deref() == Some(id.as_str())).await);
}

/// A browser may still hold an earlier block answer for the name with a longer hold than the
/// latest one (here the block TTL dropped from 600 s to 10 s): the longest hold governs both the
/// minimum and the countdown.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_earlier_block_with_a_longer_hold_governs_a_dns_allow() {
    let e = env(json!({"self_service": false}), json!({"interfaces": []}), None).await;
    let bypass = json!({"self_service": true, "max_duration": "1h", "rate_per_hour": 10});
    with_block_ttl(&e, bypass.clone(), 600).await;
    let m = udp_q(e.dns(), &Q::new("blocked.example", 1)).await;
    assert_eq!(m.rcode, 3);
    let first = block_id(&m);
    with_block_ttl(&e, bypass, 10).await;
    let m = udp_q(e.dns(), &Q::new("blocked.example", 1)).await;
    // The same block, so the same id: the request names the later ring entry (TTL 10 s).
    let later = block_id(&m);
    assert_eq!(first, later);
    // By the later entry (hold 65 s): 2 min would outlast it, not the earlier one.
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([{"block_id": later, "expires_at": now() + 120}])),
        )
        .await;
    assert_eq!((st, &v["error"]["code"]), (403, &json!("too_short")), "{v}");
    // 15 min: allowed, and the countdown waits out the earlier block's hold.
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([{"block_id": later, "expires_at": now() + 900}])),
        )
        .await;
    assert_eq!(st, 200, "{v}");
    let ra = v[0]["retry_after_s"].as_u64().unwrap();
    assert!((590..=605).contains(&ra), "the earlier block's hold: {ra}");
}

/// #50: a DNS allow must outlast its block's cached answer (hold max(65 s, TTL + 5 s), then 5 s
/// for the reload). One that would end sooner is refused with `403 too_short`, whether the
/// profile's `max_duration` or the request is short, with nothing recorded and no limit used; a
/// compatible one reports the full hold as its countdown.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dns_allow_that_ends_inside_its_blocks_cache_hold_is_refused() {
    let e = env(json!({"self_service": false}), json!({"interfaces": []}), None).await;
    // A fresh 600 s block under a 5 min maximum: the grant would be shortened to 300 s.
    with_block_ttl_600(
        &e,
        json!({"self_service": true, "max_duration": "5m", "rate_per_hour": 2}),
    )
    .await;
    let m = udp_q(e.dns(), &Q::new("blocked.example", 1)).await;
    assert_eq!(m.rcode, 3);
    let bid = block_id(&m);
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([{"block_id": bid, "expires_at": now() + 3600}])),
        )
        .await;
    assert_eq!(st, 403, "{v}");
    assert_eq!(v["error"]["code"], "too_short");
    assert_eq!(v["error"]["index"], 0);
    let msg = v["error"]["message"].as_str().unwrap();
    assert!(
        msg.contains("ask again in") && msg.contains("max_duration"),
        "{msg}"
    );
    assert_eq!(e.ext("GET", None).await, (200, json!([])), "nothing recorded");

    // Under a 1 h maximum, a short request is refused too, saying how long it needs.
    with_block_ttl_600(
        &e,
        json!({"self_service": true, "max_duration": "1h", "rate_per_hour": 2}),
    )
    .await;
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([{"block_id": bid, "expires_at": now() + 300}])),
        )
        .await;
    assert_eq!(st, 403, "{v}");
    assert_eq!(v["error"]["code"], "too_short");
    let msg = v["error"]["message"].as_str().unwrap();
    let need: u64 = msg
        .rsplit("at least ")
        .next()
        .and_then(|t| t.trim_end_matches(" s").parse().ok())
        .unwrap_or_else(|| panic!("{msg}"));
    assert!(
        (600..=610).contains(&need),
        "hold 605 s + 5 s, less the time since the block: {need}"
    );

    // A compatible request (15 min): created, its countdown the rest of the hold.
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([{"block_id": bid, "expires_at": now() + 900}])),
        )
        .await;
    assert_eq!(st, 200, "{v}");
    let ra = v[0]["retry_after_s"].as_u64().unwrap();
    assert!((590..=605).contains(&ra), "the hold, not cut short: {ra}");
    let allow_id = v[0]["allow_id"].as_str().unwrap().to_owned();
    let expires = v[0]["expires_at"].as_i64().unwrap();
    // Re-timing it to end inside the hold: refused, the allow keeps its end.
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([{"allow_id": allow_id, "expires_at": now() + 120}])),
        )
        .await;
    assert_eq!((st, &v["error"]["code"]), (403, &json!("too_short")), "{v}");
    let (_, v) = e.ext("GET", None).await;
    assert_eq!(v[0]["expires_at"], expires);
    // None of the refusals counted against rate_per_hour 2: a re-time past the hold is the
    // second change this hour.
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([{"allow_id": allow_id, "expires_at": now() + 1800}])),
        )
        .await;
    assert_eq!(st, 200, "{v}");
    e.r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bypass_off_is_refused_and_core_revokes_allows() {
    let e = env(json!({"self_service": false}), json!({"interfaces": []}), None).await;
    let bid = block_id(&udp_q(e.dns(), &Q::new("blocked.example", 1)).await);
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([{"block_id": bid, "expires_at": now() + 600}])),
        )
        .await;
    assert_eq!(st, 403, "{v}");

    // A profile with bypass on: an allow, then core's revoke list ends it.
    let up = FakeUpstream::plain(ok_upstream()).await;
    let mut cfg = config(
        &up,
        &e.head,
        json!({"self_service": true, "max_duration": "1h"}),
        json!({"interfaces": []}),
    );
    cfg["upstreams"] = json!({"up1": plain_upstream(&e.up, "udp")});
    let id = e.core.set_config(&cfg);
    e.core.changed(&id);
    let edge = Arc::clone(&e.r.edge);
    assert!(wait_until(T, || edge.active().object_id.as_deref() == Some(id.as_str())).await);
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([{"block_id": bid, "expires_at": now() + 600}])),
        )
        .await;
    assert_eq!(st, 200, "{v}");
    let allow_id = v[0]["allow_id"].as_str().unwrap().to_owned();
    cfg["revoked_allows"] = json!({"id": "00112233445566ff", "allows": [allow_id, "a-unknown"]});
    let id = e.core.set_config(&cfg);
    e.core.changed(&id);
    assert!(
        wait_until(T, || edge.state.get().applied.revoked_allows.as_deref()
            == Some("00112233445566ff"))
        .await
    );
    assert!(edge.allows.list().is_empty());
    assert!(
        wait_until(T, || e
            .allow_records()
            .iter()
            .any(|r| r["action"] == "revoked" && r["via"] == "core"))
        .await
    );
    // After a config activation that turns bypass off, every allow is revoked `via: config`.
    let (st, _) = e
        .ext(
            "PATCH",
            Some(json!([{"block_id": bid, "expires_at": now() + 600}])),
        )
        .await;
    assert_eq!(st, 200);
    let mut off = cfg.clone();
    off["profiles"]["default"]["temporary_allows"] = json!({"self_service": false});
    off["revoked_allows"] = Value::Null;
    let id = e.core.set_config(&off);
    e.core.changed(&id);
    assert!(
        wait_until(T, || e
            .allow_records()
            .iter()
            .any(|r| r["action"] == "revoked" && r["via"] == "config"))
        .await,
        "{:#?}",
        e.allow_records()
    );
    assert!(edge.allows.list().is_empty());
    e.r.shutdown().await;
}

/// Grants from core (UI need A-26; the config object's `granted_allows`): each made once under
/// its id (`via: core`), shortened to the governing `max_duration`, refused with a code in
/// `applied.grants` past `max_active` or for an address that names another device now; one past
/// its expiry is left alone; a made grant is never made again, even after it is revoked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn core_grants_are_made_once_and_refusals_are_reported() {
    let e = env(
        json!({"self_service": true, "max_duration": "1h", "max_active": 1}),
        json!({"interfaces": []}),
        None,
    )
    .await;
    let blocked = udp_q(e.dns(), &Q::new("blocked.example", 1)).await;
    assert_eq!(blocked.answers[0].3, vec![0, 0, 0, 0], "blocked first");
    let grant = |id: &str, target: &str, device: Option<&str>, expires: i64| {
        let mut g = json!({"id": id, "source_addr": "127.0.0.1", "target": target, "subdomains": false,
            "block_id": "k3j9q2", "profile": "default", "block_time": now() - 30, "expires_at": expires});
        if let Some(d) = device {
            g["device"] = json!(d);
        }
        g
    };
    let mut cfg = config(
        &e.up,
        &e.head,
        json!({"self_service": true, "max_duration": "1h", "max_active": 1}),
        json!({"interfaces": []}),
    );
    cfg["granted_allows"] = json!([
        grant("g-000000000001", "blocked.example", None, now() + 7200),
        grant("g-000000000002", "block2.example", None, now() + 600),
        grant(
            "g-000000000003",
            "block3.example",
            Some("someone-else"),
            now() + 600
        ),
        grant("g-000000000004", "block4.example", None, now() - 1),
    ]);
    let id = e.core.set_config(&cfg);
    e.core.changed(&id);
    let edge = Arc::clone(&e.r.edge);
    assert!(
        wait_until(T, || edge.state.get().applied.grants.len() == 3).await,
        "{:?}",
        edge.state.get().applied.grants
    );
    let grants = edge.state.get().applied.grants.clone();
    assert_eq!(grants["g-000000000001"], "made");
    assert_eq!(grants["g-000000000002"], "max_active");
    assert_eq!(grants["g-000000000003"], "unknown_device");
    assert!(
        !grants.contains_key("g-000000000004"),
        "an expired grant is left alone"
    );
    let list = edge.allows.list();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].allow_id, "g-000000000001");
    assert_eq!(list[0].target, "blocked.example");
    assert!(
        list[0].expires_at.as_second() <= now() + 3600,
        "shortened to max_duration"
    );
    assert!(
        wait_until(T, || e.allow_records().iter().any(|r| r["action"] == "created"
            && r["via"] == "core"
            && r["allow_id"] == "g-000000000001"))
        .await
    );
    // The allow is in force.
    let m = udp_q(e.dns(), &Q::new("blocked.example", 1)).await;
    assert_eq!(m.answers[0].3, vec![93, 184, 216, 34]);
    // Revoked by core while the object still carries the grant: it is not made again.
    cfg["revoked_allows"] = json!({"id": "00112233445566ff", "allows": ["g-000000000001"]});
    let id = e.core.set_config(&cfg);
    e.core.changed(&id);
    assert!(
        wait_until(T, || edge.state.get().applied.revoked_allows.as_deref()
            == Some("00112233445566ff"))
        .await
    );
    assert!(
        wait_until(T, || edge.allows.list().is_empty()).await,
        "{:?}",
        edge.allows.list()
    );
    // An object without grants: nothing is kept about them.
    cfg["granted_allows"] = json!([]);
    let id = e.core.set_config(&cfg);
    e.core.changed(&id);
    assert!(wait_until(T, || edge.state.get().applied.grants.is_empty()).await);
    let created = e
        .allow_records()
        .iter()
        .filter(|r| r["action"] == "created" && r["allow_id"] == "g-000000000001")
        .count();
    assert_eq!(created, 1, "made once");
    e.r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ip_allows_go_through_the_firewall_and_the_ptr_probe_sees_them() {
    let h = helperkit::start();
    let e = env(
        json!({"self_service": true, "max_duration": "1h", "ips": true}),
        json!({"interfaces": [{"name": "lo", "mode": "enforce"}], "always_reachable": ["192.168.1.0/24"], "ack_wait_ms": 1000}),
        Some(h.path.clone()),
    )
    .await;
    let edge = Arc::clone(&e.r.edge);
    assert!(
        wait_until(T, || edge.fw.state.load().connected).await,
        "helper connected"
    );
    // 1.2.3.4 counts as blocked for this device: the extension's PTR probe says so.
    let p = e.probe("4.3.2.1.in-addr.arpa", 12).await;
    assert_eq!(p.rcode, 3);
    assert_eq!(p.ede(), vec![(15, "cause=firewall".to_owned())]);
    // An IP no allow may name (not unicast, or the edge itself) gets no firewall answer, though
    // `lo` enforces: the probe reports only blocks the API would lift (edge.md §12).
    let mut not_allowable: Vec<IpAddr> = [
        "127.0.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "255.255.255.255",
        "::1",
        "::",
        "::ffff:127.0.0.1",
        "ff02::1",
    ]
    .iter()
    .map(|s| s.parse().unwrap())
    .collect();
    if let Some(own) = own_address().filter(|a| edge.dns.interfaces.is_local(*a)) {
        not_allowable.push(own);
    }
    for ip in &not_allowable {
        let p = e.probe(&ptr_name(*ip), 12).await;
        assert_eq!(p.rcode, 0, "{ip}");
        assert!(p.ede().is_empty(), "{ip}: {:?}", p.ede());
        let (st, v) = e
            .ext(
                "PATCH",
                Some(json!([{"ip": ip.to_string(), "expires_at": now() + 600}])),
            )
            .await;
        assert_eq!(st, 409, "{ip}: {v}");
    }
    // An IP allow: a per-client pair for the device's addresses, acked by the helper.
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([{"ip": "1.2.3.4", "expires_at": now() + 600}])),
        )
        .await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v[0]["kind"], "ip");
    assert_eq!(v[0]["retry_after_s"], 0);
    assert!(
        h.has("picket4", Some("127.0.0.1"), "1.2.3.4"),
        "{:?}",
        h.members("picket4")
    );
    let t = h
        .members("picket4")
        .into_iter()
        .find(|(_, d, _)| *d == Some("1.2.3.4".parse().unwrap()))
        .and_then(|(_, _, t)| t)
        .unwrap();
    assert!((590..=600).contains(&t), "timeout = the allow's duration: {t}");
    let p = e.probe("4.3.2.1.in-addr.arpa", 12).await;
    assert_eq!(p.rcode, 0, "not blocked any more");
    assert!(p.ede().is_empty());
    // Not blocked: in always_reachable, or the edge itself.
    let (st, _) = e
        .ext(
            "PATCH",
            Some(json!([{"ip": "192.168.1.5", "expires_at": now() + 600}])),
        )
        .await;
    assert_eq!(st, 409);
    let (st, _) = e
        .ext(
            "PATCH",
            Some(json!([{"ip": "127.0.0.1", "expires_at": now() + 600}])),
        )
        .await;
    assert_eq!(st, 409);
    // Revoking deletes the entry (no DNS grant keeps it).
    let allow_id = v[0]["allow_id"].as_str().unwrap().to_owned();
    let (st, _) = e
        .ext("PATCH", Some(json!([{"allow_id": allow_id, "expires_at": 1}])))
        .await;
    assert_eq!(st, 200);
    assert!(
        wait_until(T, || !h.has("picket4", Some("127.0.0.1"), "1.2.3.4")).await,
        "{:?}",
        h.members("picket4")
    );
    e.r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ip_allow_the_helper_can_not_take_is_refused_with_503_and_not_recorded() {
    let d = dirs();
    let e = env(
        json!({"self_service": true, "max_duration": "1h", "ips": true}),
        json!({"interfaces": [{"name": "lo", "mode": "enforce"}], "ack_wait_ms": 100}),
        Some(d.run.join("nobody.sock")),
    )
    .await;
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([{"ip": "1.2.3.4", "expires_at": now() + 600}])),
        )
        .await;
    assert_eq!(st, 503, "{v}");
    assert_eq!(v["error"]["index"], 0);
    assert!(e.r.edge.allows.list().is_empty(), "nothing recorded");
    e.r.shutdown().await;
}

/// A DNS block's id for `name` (queried over plain DNS from the test's address).
async fn block_of(e: &Env, name: &str) -> String {
    let m = udp_q(e.dns(), &Q::new(name, 1)).await;
    assert_eq!(m.ede_codes(), vec![15, 4], "{name} blocked");
    block_id(&m)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn duplicate_entries_for_one_allow_count_once_and_conflicting_ones_are_refused() {
    let e = env(
        json!({"self_service": true, "max_duration": "1h", "ips": false, "max_active": 2, "rate_per_hour": 50}),
        json!({"interfaces": []}),
        None,
    )
    .await;
    let (b1, b2, b3, b4) = (
        block_of(&e, "blocked.example").await,
        block_of(&e, "block2.example").await,
        block_of(&e, "block3.example").await,
        block_of(&e, "block4.example").await,
    );
    let end = now() + 600;
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([{"block_id": b1, "expires_at": end}, {"block_id": b2, "expires_at": end}])),
        )
        .await;
    assert_eq!(st, 200, "{v}");
    let a1 = v[0]["allow_id"].as_str().unwrap().to_owned();
    // Revoking one allow twice while creating two: still three active, over max_active 2.
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([
                {"allow_id": a1, "expires_at": 1},
                {"allow_id": a1, "expires_at": 1},
                {"block_id": b3, "expires_at": end},
                {"block_id": b4, "expires_at": end},
            ])),
        )
        .await;
    assert_eq!(st, 403, "{v}");
    assert_eq!(v["error"]["code"], "max_active");
    assert_eq!(e.r.edge.allows.list().len(), 2, "nothing changed");
    // The same allow named twice with different expiries: refused, naming the second entry.
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([
                {"allow_id": a1, "expires_at": end},
                {"block_id": b1, "expires_at": 1},
            ])),
        )
        .await;
    assert_eq!(st, 400, "{v}");
    assert_eq!(v["error"]["index"], 1);
    // The same entry twice: one allow.
    let (st, v) = e
        .ext(
            "PATCH",
            Some(
                json!([{"allow_id": a1, "expires_at": 1}, {"allow_id": a1, "expires_at": 1},
                {"block_id": b3, "expires_at": end}, {"block_id": b3, "expires_at": end}]),
            ),
        )
        .await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(e.r.edge.allows.list().len(), 2, "{:?}", e.r.edge.allows.list());
    e.r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_batch_leaves_existing_ip_allows_as_they_were() {
    let h = helperkit::start();
    let d = dirs();
    std::fs::create_dir_all(&d.run).unwrap();
    // The helper refuses every entry for 9.9.9.9.
    let gate = refuse_gate(
        h.path.clone(),
        d.run.join("refuse.sock"),
        vec!["9.9.9.9".parse().unwrap()],
    );
    let e = env(
        json!({"self_service": true, "max_duration": "1h", "ips": true}),
        json!({"interfaces": [{"name": "lo", "mode": "enforce"}], "ack_wait_ms": 1000}),
        Some(gate),
    )
    .await;
    let edge = Arc::clone(&e.r.edge);
    assert!(wait_until(T, || edge.fw.state.load().connected).await);
    let timeout_of = |ip: &str| {
        h.members("picket4")
            .into_iter()
            .find(|(_, d, _)| *d == Some(ip.parse().unwrap()))
            .and_then(|(_, _, t)| t)
    };
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([{"ip": "1.2.3.4", "expires_at": now() + 600},
                {"ip": "5.6.7.8", "expires_at": now() + 600}])),
        )
        .await;
    assert_eq!(st, 200, "{v}");
    let before = edge.allows.list();
    // Extend one, shorten the other, then an entry the helper refuses once the extension's
    // grant has gone through: 503, and nothing changes (the extension is put back).
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([
                {"ip": "1.2.3.4", "expires_at": now() + 1200},
                {"ip": "5.6.7.8", "expires_at": now() + 60},
                {"ip": "9.9.9.9", "expires_at": now() + 600},
            ])),
        )
        .await;
    assert_eq!(st, 503, "{v}");
    assert_eq!(
        (&v["error"]["code"], &v["error"]["index"]),
        (&json!("firewall"), &json!(2)),
        "{v}"
    );
    let mut after = edge.allows.list();
    let mut b = before.clone();
    after.sort_by(|x, y| x.allow_id.cmp(&y.allow_id));
    b.sort_by(|x, y| x.allow_id.cmp(&y.allow_id));
    assert_eq!(after, b, "the stored allows are unchanged");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let t1 = timeout_of("1.2.3.4").expect("1.2.3.4 keeps its entry");
    let t2 = timeout_of("5.6.7.8").expect("5.6.7.8 keeps its entry");
    assert!((560..=600).contains(&t1), "1.2.3.4 back at its old expiry: {t1}");
    assert!((560..=600).contains(&t2), "5.6.7.8 not shortened: {t2}");
    e.r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_huge_max_duration_is_bounded_and_never_panics() {
    let e = env(
        json!({"self_service": true, "max_duration": "18446744073709551615", "ips": false}),
        json!({"interfaces": []}),
        None,
    )
    .await;
    let b1 = block_of(&e, "blocked.example").await;
    let far = now() + 100 * 365 * 86_400;
    let (st, v) = e
        .ext("PATCH", Some(json!([{"block_id": b1, "expires_at": far}])))
        .await;
    assert_eq!(st, 200, "{v}");
    assert!(
        v[0]["expires_at"].as_i64().unwrap() < far,
        "shortened to the bound"
    );
    e.r.shutdown().await;
}

/// A bypass PATCH whose body declares `len` bytes and never arrives.
async fn stalled_patch(e: &Env, len: usize) -> Result<u16, ()> {
    use futures_util::StreamExt;
    let tcp = TcpStream::connect(e.doh()).await.unwrap();
    let tls = tokio_rustls::TlsConnector::from(client_tls(&e.ca, &[b"h2"]))
        .connect(ServerName::try_from(SNI.to_owned()).unwrap(), tcp)
        .await
        .unwrap();
    let (mut s, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(conn);
    let body = http_body_util::StreamBody::new(
        futures_util::stream::iter(vec![Ok::<_, std::convert::Infallible>(hyper::body::Frame::data(
            Bytes::from_static(b"["),
        ))])
        .chain(futures_util::stream::pending()),
    );
    let req = http::Request::builder()
        .method("PATCH")
        .uri(format!("https://{SNI}/v1/temporary-allows"))
        .header("x-picket-client", "extension")
        .header("content-type", "application/json")
        .header("content-length", len.to_string())
        .body(body)
        .unwrap();
    match tokio::time::timeout(Duration::from_secs(2), s.send_request(req)).await {
        Ok(Ok(r)) => Ok(r.status().as_u16()),
        _ => Err(()),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bypass_bodies_are_charged_to_the_shared_body_budget_before_they_are_read() {
    let e = env(
        json!({"self_service": true, "max_duration": "1h", "ips": false}),
        json!({"interfaces": []}),
        None,
    )
    .await;
    // A source's bodies share its 1 MiB budget: 20 stalled 64 KiB bodies don't all fit, and the
    // ones that don't are refused at once instead of being buffered.
    let mut tasks = Vec::new();
    for _ in 0..20 {
        let ee = &e;
        tasks.push(async move { stalled_patch(ee, 64 << 10).await });
    }
    let results = futures_util::future::join_all(tasks).await;
    let refused = results.iter().filter(|r| **r == Ok(503)).count();
    assert!(refused >= 4, "{results:?}");
    e.r.shutdown().await;
}

/// A helper that answers everything but `ensure` (an ack that never comes).
fn mute_helper(path: &std::path::Path) -> tokio::task::JoinHandle<()> {
    use futures_util::{SinkExt, StreamExt};
    use picket_api::helper::{Frame, PROTO_VERSION, kind};
    let l = tokio::net::UnixListener::bind(path).unwrap();
    tokio::spawn(async move {
        while let Ok((sock, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut io =
                    tokio_util::codec::Framed::new(sock, tokio_util::codec::LengthDelimitedCodec::new());
                while let Some(Ok(b)) = io.next().await {
                    let f: Frame = serde_json::from_slice(&b).unwrap();
                    let data = match f.kind.as_str() {
                        kind::HELLO => json!({"proto_version": PROTO_VERSION, "rules_ok": true}),
                        kind::DUMP => json!({"entries": []}),
                        kind::APPLY => json!({"ok": true, "rules_ok": true}),
                        kind::STATUS => json!({"rules_ok": true}),
                        kind::ENSURE | kind::DELETE => continue,
                        _ => json!({}),
                    };
                    let out = Frame {
                        kind: f.kind.clone(),
                        id: f.id,
                        data,
                    };
                    if io
                        .send(Bytes::from(serde_json::to_vec(&out).unwrap()))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            });
        }
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancelled_ip_allow_request_still_ends_cleanly() {
    let d = dirs();
    let sock = d.run.join("mute.sock");
    std::fs::create_dir_all(&d.run).unwrap();
    let _h = mute_helper(&sock);
    let e = env(
        json!({"self_service": true, "max_duration": "1h", "ips": true}),
        json!({"interfaces": [{"name": "lo", "mode": "enforce"}], "ack_wait_ms": 100}),
        Some(sock.clone()),
    )
    .await;
    let edge = Arc::clone(&e.r.edge);
    assert!(wait_until(T, || edge.fw.state.load().connected).await);
    // The request goes away (a stream reset) while it waits for the helper's ack.
    let r = tokio::time::timeout(
        Duration::from_millis(400),
        e.ext(
            "PATCH",
            Some(json!([{"ip": "1.2.3.4", "expires_at": now() + 600}])),
        ),
    )
    .await;
    assert!(r.is_err(), "still waiting for the ack");
    // The change still ends as the spec says for no ack: nothing recorded, and the IP counts as
    // blocked again (the extension's PTR probe sees it).
    assert!(
        wait_until(T, || edge.fw.ip_blocked(
            loopback(),
            &by_addr(loopback()),
            "1.2.3.4".parse().unwrap()
        ))
        .await,
        "the shadow map gave the key back"
    );
    assert!(edge.allows.list().is_empty());
    e.r.shutdown().await;
}

/// An address that moved to another device never gets the first device's IP allow back, not even
/// when the first device later gains another address (edge.md §12; edge-firewall.md §1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_moved_address_never_gets_the_old_devices_ip_allow_back() {
    use picket_edge::neighbours::{Change, format_mac};
    let h = helperkit::start();
    let e = env(
        json!({"self_service": true, "max_duration": "1h", "ips": true}),
        json!({"interfaces": [{"name": "lo", "mode": "enforce"}], "ack_wait_ms": 1000}),
        Some(h.path.clone()),
    )
    .await;
    let edge = Arc::clone(&e.r.edge);
    assert!(wait_until(T, || edge.fw.state.load().connected).await);
    let (a, b) = ([0x02, 0, 0, 0, 0, 0x0a], [0x02, 0, 0, 0, 0, 0x0b]);
    let (x, y): (IpAddr, IpAddr) = ("127.0.0.1".parse().unwrap(), "127.0.0.2".parse().unwrap());
    edge.neighbours.apply(&[Change::Upsert { ip: x, mac: a }]);
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([{"ip": "1.2.3.4", "expires_at": now() + 600}])),
        )
        .await;
    assert_eq!(st, 200, "{v}");
    let id = v[0]["allow_id"].as_str().unwrap().to_owned();
    let stored = || edge.allows.list().into_iter().find(|s| s.allow_id == id).unwrap();
    assert_eq!(stored().device, format_mac(&a));
    assert!(h.has("picket4", Some("127.0.0.1"), "1.2.3.4"));
    // A DNS answer to device a too: its grant is the firewall's own per-device state, which only
    // the firewall's neighbour task carries to a's new address below, so seeing it there marks
    // that task's handling of the change as done (the bypass re-check handles the IP allow).
    udp_q(e.dns(), &Q::new("ok.example", 1)).await;
    assert!(
        wait_until(T, || h.has("picket4", Some("127.0.0.1"), "93.184.216.34")).await,
        "{:?}",
        h.members("picket4")
    );
    // The address moves to device b: a's allow and grant stop covering it.
    edge.neighbours.apply(&[Change::Upsert { ip: x, mac: b }]);
    assert!(
        wait_until(T, || !h.has("picket4", Some("127.0.0.1"), "1.2.3.4")
            && !h.has("picket4", Some("127.0.0.1"), "93.184.216.34")
            && stored().addresses.is_empty())
        .await,
        "{:?} {:?}",
        h.members("picket4"),
        stored().addresses
    );
    // Device a gains another address: its allow and grant cover that one, and b's stays out.
    edge.neighbours.apply(&[Change::Upsert { ip: y, mac: a }]);
    // The synchronisation point for the checks below is each of the change's two handlers having
    // finished, shown by its positive effect alone (never by the absence of b's entries, which
    // would wait a regression out): the bypass re-check's entry for a's new address and its
    // stored allow listing that address — it grants new entries, and waits for the helper's acks,
    // before it stores them — and the firewall's backfill of a's grant to that address. b's
    // address holding a's allow or grant after that is the regression this test guards
    // (edge-firewall.md §1), not a lag: the fixed 500 ms sleep this replaces failed on a slow
    // runner whose store write (two fsyncs) took longer.
    assert!(
        wait_until(T, || h.has("picket4", Some("127.0.0.2"), "1.2.3.4")
            && h.has("picket4", Some("127.0.0.2"), "93.184.216.34")
            && stored().addresses.iter().any(|s| s == "127.0.0.2"))
        .await,
        "a's new address isn't covered: {:?} {:?}",
        h.members("picket4"),
        stored().addresses
    );
    assert!(
        !h.has("picket4", Some("127.0.0.1"), "1.2.3.4")
            && !h.has("picket4", Some("127.0.0.1"), "93.184.216.34"),
        "b got a's allow back: {:?}",
        h.members("picket4")
    );
    assert_eq!(stored().addresses, vec!["127.0.0.2".to_owned()]);
    e.r.shutdown().await;
}

/// The real helper behind a socket of its own that holds back `ensure` acks while `hold` is set
/// (the requests go through at once, so the entries reach the helper; only the edge's wait for
/// the ack is stretched). `held` counts the acks it held back.
struct AckGate {
    path: PathBuf,
    hold: tokio::sync::watch::Sender<bool>,
    held: Arc<std::sync::atomic::AtomicUsize>,
    /// Every `ensure` entry the edge sent, in order: (destination, timeout).
    sent: Arc<std::sync::Mutex<Vec<(String, u32)>>>,
}

impl AckGate {
    /// The timeouts of the `ensure` entries sent for `dst`, in order.
    fn sent_for(&self, dst: &str) -> Vec<u32> {
        self.sent
            .lock()
            .unwrap()
            .iter()
            .filter(|(d, _)| d == dst)
            .map(|(_, t)| *t)
            .collect()
    }
}

fn ack_gate(upstream: PathBuf, path: PathBuf) -> AckGate {
    use futures_util::{SinkExt, StreamExt};
    use picket_api::helper::{Frame, kind};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio_util::codec::{Framed, LengthDelimitedCodec};
    let l = tokio::net::UnixListener::bind(&path).unwrap();
    let (hold, _) = tokio::sync::watch::channel(false);
    let held = Arc::new(AtomicUsize::new(0));
    let sent: Arc<std::sync::Mutex<Vec<(String, u32)>>> = Arc::default();
    let (hold2, held2, sent2) = (hold.clone(), Arc::clone(&held), Arc::clone(&sent));
    tokio::spawn(async move {
        while let Ok((sock, _)) = l.accept().await {
            let up = tokio::net::UnixStream::connect(&upstream).await.unwrap();
            let (mut csink, mut cstream) = Framed::new(sock, LengthDelimitedCodec::new()).split();
            let (mut usink, mut ustream) = Framed::new(up, LengthDelimitedCodec::new()).split();
            let sent = Arc::clone(&sent2);
            tokio::spawn(async move {
                while let Some(Ok(b)) = cstream.next().await {
                    if let Ok(f) = serde_json::from_slice::<Frame>(&b)
                        && f.kind == kind::ENSURE
                        && let Ok(r) = f.parse_data::<picket_api::helper::EnsureRequest>()
                    {
                        sent.lock()
                            .unwrap()
                            .extend(r.entries.iter().map(|e| (e.dst.to_string(), e.timeout_s)));
                    }
                    if usink.send(b.freeze()).await.is_err() {
                        return;
                    }
                }
            });
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Bytes>();
            tokio::spawn(async move {
                while let Some(b) = rx.recv().await {
                    if csink.send(b).await.is_err() {
                        return;
                    }
                }
            });
            let (hold, held) = (hold2.clone(), Arc::clone(&held2));
            tokio::spawn(async move {
                while let Some(Ok(b)) = ustream.next().await {
                    let b = b.freeze();
                    let ensure = serde_json::from_slice::<Frame>(&b).is_ok_and(|f| f.kind == kind::ENSURE);
                    if ensure && *hold.borrow() {
                        held.fetch_add(1, Ordering::SeqCst);
                        let (tx, mut rx) = (tx.clone(), hold.subscribe());
                        tokio::spawn(async move {
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "test synchronization channel where peer may already have exited"
                            )]
                            let _ = rx.wait_for(|h| !*h).await;
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "test synchronization channel where peer may already have exited"
                            )]
                            let _ = tx.send(b);
                        });
                    } else if tx.send(b).is_err() {
                        return;
                    }
                }
            });
        }
    });
    AckGate {
        path,
        hold,
        held,
        sent,
    }
}

/// What [`refuse_gate`] does with a frame the edge sends the helper.
enum Gated {
    /// Not an `ensure` holding a refused entry: passed on as it is.
    Pass,
    /// Every entry refused: this reply goes straight back.
    Refuse(Bytes),
    /// Some entries refused: the frame passed on holds the others, `kept` their indices in the
    /// request as sent, `out` the refused ones'.
    Split {
        id: u64,
        kept: Vec<usize>,
        out: Vec<usize>,
        frame: Bytes,
    },
}

/// The entries at `indices`, reported failed as refused.
fn refused_entries(indices: &[usize]) -> Vec<picket_api::helper::EntryFailure> {
    indices
        .iter()
        .map(|&index| picket_api::helper::EntryFailure {
            index,
            reason: "refused".into(),
        })
        .collect()
}

/// A helper frame of `kind` and `id` carrying `data`.
fn helper_frame(kind: String, id: Option<u64>, data: impl serde::Serialize) -> Bytes {
    let f = picket_api::helper::Frame {
        kind,
        id,
        data: serde_json::to_value(data).unwrap(),
    };
    Bytes::from(serde_json::to_vec(&f).unwrap())
}

/// [`Gated`] for a frame the edge sends the helper.
fn gate_ensure(b: &Bytes, refused: &[IpAddr]) -> Gated {
    use picket_api::helper::{EnsureRequest, EnsureResponse, Frame, kind};
    let Ok(f) = serde_json::from_slice::<Frame>(b) else {
        return Gated::Pass;
    };
    let (Some(id), true) = (f.id, f.kind == kind::ENSURE) else {
        return Gated::Pass;
    };
    let Ok(req) = serde_json::from_value::<EnsureRequest>(f.data) else {
        return Gated::Pass;
    };
    let (out, kept): (Vec<usize>, Vec<usize>) = (0..req.entries.len()).partition(|&i| {
        let x = &req.entries[i];
        x.src.is_some_and(|s| refused.contains(&s)) || refused.contains(&x.dst)
    });
    if out.is_empty() {
        return Gated::Pass;
    }
    if kept.is_empty() {
        let reply = EnsureResponse {
            ok: false,
            failed: refused_entries(&out),
        };
        return Gated::Refuse(helper_frame(f.kind, f.id, reply));
    }
    let passed = EnsureRequest {
        entries: kept.iter().map(|&i| req.entries[i].clone()).collect(),
    };
    Gated::Split {
        id,
        frame: helper_frame(f.kind, f.id, passed),
        kept,
        out,
    }
}

/// The helper's reply to a split `ensure`, as the edge's whole request would have had it: its
/// failures at their indices in the request as sent, and the refused entries failed too.
fn merge_ensure_reply(b: &Bytes, kept: &[usize], out: &[usize]) -> Bytes {
    use picket_api::helper::{EnsureResponse, EntryFailure, Frame};
    let f: Frame = serde_json::from_slice(b).unwrap();
    let resp: EnsureResponse = serde_json::from_value(f.data).unwrap_or_default();
    let mut failed: Vec<EntryFailure> = resp
        .failed
        .into_iter()
        .map(|e| EntryFailure {
            index: kept[e.index],
            reason: e.reason,
        })
        .collect();
    failed.extend(refused_entries(out));
    helper_frame(f.kind, f.id, EnsureResponse { ok: false, failed })
}

/// The id of a helper `ensure` reply.
fn ensure_reply_id(b: &Bytes) -> Option<u64> {
    use picket_api::helper::{Frame, kind};
    serde_json::from_slice::<Frame>(b)
        .ok()
        .filter(|f| f.kind == kind::ENSURE)
        .and_then(|f| f.id)
}

/// The real helper behind a socket of its own that refuses every `ensure` entry from or to one
/// of the `refused` addresses: those entries aren't passed on, the rest are, and the reply
/// reports the refused ones failed along with whatever the helper reports for the others.
fn refuse_gate(upstream: PathBuf, path: PathBuf, refused: Vec<IpAddr>) -> PathBuf {
    use futures_util::{SinkExt, StreamExt};
    use tokio_util::codec::{Framed, LengthDelimitedCodec};
    type Splits = std::collections::HashMap<u64, (Vec<usize>, Vec<usize>)>;
    let l = tokio::net::UnixListener::bind(&path).unwrap();
    tokio::spawn(async move {
        while let Ok((sock, _)) = l.accept().await {
            let up = tokio::net::UnixStream::connect(&upstream).await.unwrap();
            let (mut csink, mut cstream) = Framed::new(sock, LengthDelimitedCodec::new()).split();
            let (mut usink, mut ustream) = Framed::new(up, LengthDelimitedCodec::new()).split();
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Bytes>();
            let splits: Arc<std::sync::Mutex<Splits>> = Arc::default();
            let (refused, to_edge, splits_out) = (refused.clone(), tx.clone(), Arc::clone(&splits));
            tokio::spawn(async move {
                while let Some(Ok(b)) = cstream.next().await {
                    let b = b.freeze();
                    let passed = match gate_ensure(&b, &refused) {
                        Gated::Pass => b,
                        Gated::Refuse(reply) => {
                            if to_edge.send(reply).is_err() {
                                return;
                            }
                            continue;
                        }
                        Gated::Split { id, kept, out, frame } => {
                            splits_out.lock().unwrap().insert(id, (kept, out));
                            frame
                        }
                    };
                    if usink.send(passed).await.is_err() {
                        return;
                    }
                }
            });
            tokio::spawn(async move {
                while let Some(b) = rx.recv().await {
                    if csink.send(b).await.is_err() {
                        return;
                    }
                }
            });
            tokio::spawn(async move {
                while let Some(Ok(b)) = ustream.next().await {
                    let b = b.freeze();
                    let split = ensure_reply_id(&b).and_then(|id| splits.lock().unwrap().remove(&id));
                    let reply = match split {
                        Some((kept, out)) => merge_ensure_reply(&b, &kept, &out),
                        None => b,
                    };
                    if tx.send(reply).is_err() {
                        return;
                    }
                }
            });
        }
    });
    path
}

/// edge.md §12: a re-check covers each of a device's new addresses on its own: one whose entry
/// the helper refuses stays out, and the device's other new address is still covered and
/// listed (a single grant for both covered both or neither).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_new_address_leaves_the_devices_other_new_address_covered() {
    use picket_edge::neighbours::{Change, format_mac};
    let h = helperkit::start();
    let d = dirs();
    std::fs::create_dir_all(&d.run).unwrap();
    let (x, y, z): (IpAddr, IpAddr, IpAddr) = (
        "127.0.0.1".parse().unwrap(),
        "127.0.0.2".parse().unwrap(),
        "127.0.0.3".parse().unwrap(),
    );
    let gate = refuse_gate(h.path.clone(), d.run.join("refuse.sock"), vec![y]);
    let e = env(
        json!({"self_service": true, "max_duration": "1h", "ips": true}),
        enforce_lo(),
        Some(gate),
    )
    .await;
    let edge = Arc::clone(&e.r.edge);
    assert!(wait_until(T, || edge.fw.state.load().connected).await);
    let a = [0x02, 0, 0, 0, 0, 0x0a];
    edge.neighbours.apply(&[Change::Upsert { ip: x, mac: a }]);
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([{"ip": "1.2.3.4", "expires_at": now() + 600}])),
        )
        .await;
    assert_eq!(st, 200, "{v}");
    let id = v[0]["allow_id"].as_str().unwrap().to_owned();
    let stored = || edge.allows.list().into_iter().find(|s| s.allow_id == id).unwrap();
    // The device gains two addresses at once; the helper refuses y's entry.
    edge.neighbours
        .apply(&[Change::Upsert { ip: y, mac: a }, Change::Upsert { ip: z, mac: a }]);
    // A device re-check of its own, whatever the one the event started has done: it takes the
    // bypass lock, so the expansion has finished once it returns.
    edge.bypass.recheck_device(&edge, &format_mac(&a)).await;
    assert!(
        h.has("picket4", Some("127.0.0.3"), "1.2.3.4") && !h.has("picket4", Some("127.0.0.2"), "1.2.3.4"),
        "{:?}",
        h.members("picket4")
    );
    let listed = stored().addresses;
    assert!(
        listed.contains(&"127.0.0.3".to_owned()) && !listed.contains(&"127.0.0.2".to_owned()),
        "{listed:?}"
    );
    e.r.shutdown().await;
}

/// edge.md §12: a device re-check grants again an address its IP allow lists, and the device
/// holds, whose entry the device has lost: what an extension leaves when it takes the entry off
/// an address another device holds and then can't write the allow that stops listing it, once
/// the address is the device's again. It stays listed once. The test waits until the event
/// re-checks have finished with the setup's `Gained` (and any re-check it started), so none is
/// left to restore the entry, and on this single-threaded runtime no other task runs between the
/// revoke and the explicit re-check that follows.
#[tokio::test(flavor = "current_thread")]
async fn a_listed_address_whose_entry_was_taken_is_covered_again_by_a_recheck() {
    use picket_edge::neighbours::{Change, format_mac};
    let h = helperkit::start();
    let e = env(
        json!({"self_service": true, "max_duration": "1h", "ips": true}),
        enforce_lo(),
        Some(h.path.clone()),
    )
    .await;
    let edge = Arc::clone(&e.r.edge);
    assert!(wait_until(T, || edge.fw.state.load().connected).await);
    let a = [0x02, 0, 0, 0, 0, 0x0a];
    let x: IpAddr = "127.0.0.1".parse().unwrap();
    let handled = || {
        edge.bypass
            .events_handled
            .load(std::sync::atomic::Ordering::SeqCst)
    };
    let before = handled();
    edge.neighbours.apply(&[Change::Upsert { ip: x, mac: a }]);
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([{"ip": "1.2.3.4", "expires_at": now() + 600}])),
        )
        .await;
    assert_eq!(st, 200, "{v}");
    let id = v[0]["allow_id"].as_str().unwrap().to_owned();
    let stored = || edge.allows.list().into_iter().find(|s| s.allow_id == id).unwrap();
    let device = format_mac(&a);
    let keys = picket_edge::bypass::allow_keys(&stored());
    assert!(
        wait_until(T, || handled() > before).await,
        "the setup's Gained is handled"
    );
    assert!(edge.fw.holds_allow(&device, &keys[0]));
    edge.fw.revoke_allow(&device, &keys);
    assert!(!edge.fw.holds_allow(&device, &keys[0]), "the entry is taken");
    edge.bypass.recheck_device(&edge, &device).await;
    assert!(
        edge.fw.holds_allow(&device, &keys[0]),
        "the re-check grants it again"
    );
    assert!(
        wait_until(T, || h.has("picket4", Some("127.0.0.1"), "1.2.3.4")).await,
        "{:?}",
        h.members("picket4")
    );
    assert_eq!(stored().addresses, vec!["127.0.0.1".to_owned()]);
    e.r.shutdown().await;
}

/// An address that moves to another device while a new or extended IP allow waits for the
/// helper's ack isn't listed by the allow the request stores, and its new owner gets no entry
/// from it (edge.md §12; edge-firewall.md §1). The device's other address stays covered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_address_that_moves_during_the_ack_wait_is_not_stored_with_the_allow() {
    use picket_edge::neighbours::Change;
    use std::sync::atomic::Ordering;
    let h = helperkit::start();
    let d = dirs();
    std::fs::create_dir_all(&d.run).unwrap();
    let gate = ack_gate(h.path.clone(), d.run.join("gate.sock"));
    let e = env(
        json!({"self_service": true, "max_duration": "1h", "ips": true}),
        enforce_lo(),
        Some(gate.path.clone()),
    )
    .await;
    let edge = Arc::clone(&e.r.edge);
    assert!(wait_until(T, || edge.fw.state.load().connected).await);
    let (a, b) = ([0x02, 0, 0, 0, 0, 0x0a], [0x02, 0, 0, 0, 0, 0x0b]);
    let (x, y): (IpAddr, IpAddr) = ("127.0.0.1".parse().unwrap(), "127.0.0.2".parse().unwrap());
    let (xs, ys) = ("127.0.0.1".to_owned(), "127.0.0.2".to_owned());
    // One request while `x` moves from a to b, its acks held back until the move is through.
    let moving = |entry: Value| {
        let (edge, gate, h) = (Arc::clone(&edge), &gate, &h);
        let e = &e;
        async move {
            edge.neighbours.apply(&[Change::Upsert { ip: x, mac: a }]);
            gate.held.store(0, Ordering::SeqCst);
            gate.hold.send_replace(true);
            let req = e.ext("PATCH", Some(json!([entry])));
            let mover = async {
                assert!(wait_until(T, || gate.held.load(Ordering::SeqCst) > 0).await);
                edge.neighbours.apply(&[Change::Upsert { ip: x, mac: b }]);
                // The firewall has handled the move once the old device's allow no longer
                // covers the address in its own view (the kernel follows after the ack).
                assert!(
                    wait_until(Duration::from_secs(1), || edge.fw.ip_blocked(
                        x,
                        &by_addr(x),
                        "1.2.3.4".parse().unwrap()
                    ))
                    .await,
                    "the move went through before the ack"
                );
                gate.hold.send_replace(false);
            };
            let ((st, v), ()) = tokio::join!(req, mover);
            assert_eq!(st, 200, "{v}");
            assert!(
                wait_until(T, || !h.has("picket4", Some("127.0.0.1"), "1.2.3.4")).await,
                "b got a's allow: {:?}",
                h.members("picket4")
            );
            v
        }
    };
    edge.neighbours
        .apply(&[Change::Upsert { ip: x, mac: a }, Change::Upsert { ip: y, mac: a }]);
    // A new allow: made for both of a's addresses, stored with only the one a still holds.
    let v = moving(json!({"ip": "1.2.3.4", "expires_at": now() + 600})).await;
    let id = v[0]["allow_id"].as_str().unwrap().to_owned();
    let stored = || edge.allows.list().into_iter().find(|s| s.allow_id == id).unwrap();
    assert_eq!(stored().addresses, vec![ys.clone()]);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !h.has("picket4", Some("127.0.0.1"), "1.2.3.4"),
        "b got a's allow: {:?}",
        h.members("picket4")
    );
    assert!(h.has("picket4", Some("127.0.0.2"), "1.2.3.4"));
    // Device a gets x back (it gains it again): a re-check lists it again.
    edge.neighbours.apply(&[Change::Upsert { ip: x, mac: a }]);
    assert!(
        wait_until(T, || stored().addresses.contains(&xs)
            && h.has("picket4", Some("127.0.0.1"), "1.2.3.4"))
        .await,
        "{:?} {:?}",
        stored().addresses,
        h.members("picket4")
    );
    // An extension while x moves again: the stored allow drops it and keeps y, at the new expiry.
    let until = now() + 1200;
    moving(json!({"allow_id": id, "expires_at": until})).await;
    assert_eq!(stored().addresses, vec![ys.clone()]);
    assert_eq!(stored().expires_at.as_second(), until);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !h.has("picket4", Some("127.0.0.1"), "1.2.3.4"),
        "b got a's allow: {:?}",
        h.members("picket4")
    );
    assert!(h.has("picket4", Some("127.0.0.2"), "1.2.3.4"));
    // allows.json holds the same.
    let file: Value = serde_json::from_slice(&std::fs::read(e._d.data.join("allows.json")).unwrap()).unwrap();
    let rec = file["allows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["allow_id"] == id.as_str())
        .unwrap();
    assert_eq!(rec["addresses"], json!([ys]));
    e.r.shutdown().await;
}

/// A DNS allow from a profile with `bypass: self` (1 h), on an edge whose config the tests then
/// change; returns the allow's id.
async fn one_dns_allow(e: &Env) -> String {
    let bid = block_id(&udp_q(e.dns(), &Q::new("blocked.example", 1)).await);
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([{"block_id": bid, "expires_at": now() + 600}])),
        )
        .await;
    assert_eq!(st, 200, "{v}");
    v[0]["allow_id"].as_str().unwrap().to_owned()
}

/// Activates the env's config with `bypass` as the default profile's.
async fn activate_bypass(e: &Env, bypass: Value) {
    let id = e
        .core
        .set_config(&config(&e.up, &e.head, bypass, json!({"interfaces": []})));
    e.core.changed(&id);
    let edge = Arc::clone(&e.r.edge);
    assert!(wait_until(T, || edge.active().object_id.as_deref() == Some(id.as_str())).await);
}

fn revoked_by_config(e: &Env) -> bool {
    e.allow_records()
        .iter()
        .any(|r| r["action"] == "revoked" && r["via"] == "config")
}

/// The extension's `method` (`PUT` or `PATCH`) with `body`, all of it but the first byte held
/// back until `release` fires: the edge has taken the request (and charged its declared length
/// to the body budget) but can't read the body meanwhile. (status, JSON body.)
async fn held_change(
    e: &Env,
    method: &str,
    body: Value,
    release: tokio::sync::oneshot::Receiver<()>,
) -> (u16, Value) {
    use futures_util::StreamExt;
    use hyper::body::Frame;
    let payload = Bytes::from(serde_json::to_vec(&body).unwrap());
    let (first, rest) = (payload.slice(..1), payload.slice(1..));
    let tcp = TcpStream::connect(e.doh()).await.unwrap();
    let tls = tokio_rustls::TlsConnector::from(client_tls(&e.ca, &[b"h2"]))
        .connect(ServerName::try_from(SNI.to_owned()).unwrap(), tcp)
        .await
        .unwrap();
    let (mut s, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(conn);
    let frames = futures_util::stream::iter([Ok::<_, std::convert::Infallible>(Frame::data(first))]).chain(
        futures_util::stream::once(Box::pin(async move {
            release.await.unwrap();
            Ok(Frame::data(rest))
        })),
    );
    let req = http::Request::builder()
        .method(method)
        .uri(format!("https://{SNI}/v1/temporary-allows"))
        .header("x-picket-client", "extension")
        .header("origin", "moz-extension://abc")
        .header("content-type", "application/json")
        .header("content-length", payload.len().to_string())
        .body(http_body_util::StreamBody::new(frames))
        .unwrap();
    let resp = s.send_request(req).await.unwrap();
    let st = resp.status().as_u16();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (st, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

/// Whether the edge is reading a bypass body (its declared length is charged until it ends).
fn reading_a_body(e: &Env) -> bool {
    e.r.edge.dns.listeners.shares.body_bytes() > 0
}

/// A change is decided by the config active when it runs, not the one its request arrived under
/// (#134 item 85): a `PATCH` whose body arrives after an activation turned bypass off is
/// refused and records nothing, though the re-check that activation ran had nothing to revoke.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_whose_body_arrives_after_bypass_is_turned_off_is_refused() {
    let e = env(
        json!({"self_service": true, "max_duration": "1h"}),
        json!({"interfaces": []}),
        None,
    )
    .await;
    let edge = Arc::clone(&e.r.edge);
    let bid = block_id(&udp_q(e.dns(), &Q::new("blocked.example", 1)).await);
    let (release, held) = tokio::sync::oneshot::channel();
    let req = held_change(
        &e,
        "PATCH",
        json!([{"block_id": bid, "expires_at": now() + 600}]),
        held,
    );
    let turn_off = async {
        assert!(wait_until(T, || reading_a_body(&e)).await);
        activate_bypass(&e, json!({"self_service": false})).await;
        release.send(()).unwrap();
    };
    let ((st, v), ()) = tokio::join!(req, turn_off);
    assert_eq!(st, 403, "{v}");
    assert_eq!(v["error"]["code"], "forbidden", "{v}");
    assert!(edge.allows.list().is_empty());
    e.r.shutdown().await;
}

/// A change is made for the device its request came from, or not at all (#134 item 85): a
/// `PATCH` or `PUT` from an address that moved to another device while its body was read is
/// refused, 403, and neither device's allows change. The `PUT`, which names no allow, would
/// otherwise revoke every allow of the device the address belongs to now. Back with the first
/// device, its change goes through, for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_from_an_address_that_moved_meanwhile_is_refused() {
    use picket_edge::neighbours::{Change, format_mac};
    let e = env(
        json!({"self_service": true, "max_duration": "1h"}),
        json!({"interfaces": []}),
        None,
    )
    .await;
    let edge = Arc::clone(&e.r.edge);
    let (a, b) = ([0x02, 0, 0, 0, 0, 0x0a], [0x02, 0, 0, 0, 0, 0x0b]);
    let owner = |mac| edge.neighbours.apply(&[Change::Upsert { ip: loopback(), mac }]);
    // b's allow, made while the address was b's; then a's block, once the address is a's.
    owner(b);
    let b_allow = one_dns_allow(&e).await;
    owner(a);
    let bid = block_id(&udp_q(e.dns(), &Q::new("block2.example", 1)).await);
    let entry = json!([{"block_id": bid, "expires_at": now() + 600}]);
    let devices = || {
        edge.allows
            .list()
            .into_iter()
            .map(|x| (x.allow_id, x.device))
            .collect::<Vec<_>>()
    };
    let b_only = vec![(b_allow.clone(), format_mac(&b))];
    assert_eq!(devices(), b_only);
    for (method, body) in [("PATCH", entry.clone()), ("PUT", json!([]))] {
        owner(a);
        let (release, held) = tokio::sync::oneshot::channel();
        let req = held_change(&e, method, body, held);
        let mover = async {
            assert!(wait_until(T, || reading_a_body(&e)).await);
            owner(b);
            release.send(()).unwrap();
        };
        let ((st, v), ()) = tokio::join!(req, mover);
        assert_eq!(st, 403, "{method}: {v}");
        assert_eq!(v["error"]["code"], "forbidden", "{method}: {v}");
        assert_eq!(devices(), b_only, "{method}");
    }
    owner(a);
    let (st, v) = e.ext("PATCH", Some(entry)).await;
    assert_eq!(st, 200, "{v}");
    let a_allow = v[0]["allow_id"].as_str().unwrap().to_owned();
    let mut got = devices();
    got.sort();
    let mut want = vec![(a_allow, format_mac(&a)), (b_allow, format_mac(&b))];
    want.sort();
    assert_eq!(got, want);
    e.r.shutdown().await;
}

/// A re-check reads the clock once it has its turn (README §2 Clocks; #134): the activation's
/// re-check, queued behind another holder of the turn while the clock is synchronised, finds
/// it unsynchronised when its turn comes and is skipped; it runs once the clock syncs. The
/// fixture starts from quiet (the initial activation's re-check, the first, has ended, and so
/// has every one started since) and follows the one it queues, by its number, from its
/// queueing to its end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_queued_recheck_reads_the_clock_when_its_turn_comes() {
    let e = env(
        json!({"self_service": true, "max_duration": "1h"}),
        json!({"interfaces": []}),
        None,
    )
    .await;
    let edge = Arc::clone(&e.r.edge);
    one_dns_allow(&e).await;
    let marks = || edge.bypass.recheck_marks.lock().unwrap();
    assert!(
        wait_until(T, || {
            let m = marks();
            m.ended_ids.contains(&1) && m.ended == m.started
        })
        .await,
        "the initial activation's re-check ended, and every one since"
    );
    let armed = marks().started;
    let turn = edge.bypass.hold_turn().await;
    activate_bypass(&e, json!({"self_service": false})).await;
    // The activation's re-check, started since, is queued for the turn with the clock
    // synchronised.
    let mut id = None;
    assert!(
        wait_until(T, || {
            id = marks().queued_ids.iter().copied().find(|&n| n > armed);
            id.is_some()
        })
        .await
    );
    let id = id.unwrap();
    edge.clock.set(false);
    drop(turn);
    assert!(wait_until(T, || marks().ended_ids.contains(&id)).await);
    assert_eq!(
        edge.allows.list().len(),
        1,
        "no re-check on an unsynchronised clock"
    );
    edge.clock.set(true);
    assert!(
        wait_until(T, || edge.allows.list().is_empty()).await,
        "the skipped re-check ran once the clock synced"
    );
    assert!(wait_until(T, || revoked_by_config(&e)).await);
    e.r.shutdown().await;
}

/// An extension is checked before any grant as a new allow is (#134 item 84): a stored IP
/// allow whose addresses hold none in its IP's family (they moved away), or whose target isn't
/// an IP (an edited file), can't be extended (503 `firewall`), nor one whose target no allow
/// may name (409 `not_blocked`, as for a new allow), so a request extending it is refused at
/// its entry before the request's other grant reaches the helper, and nothing changes.
/// Shortening and revoking it need no grant.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_extension_with_no_address_in_its_family_is_refused_before_any_grant() {
    use std::sync::atomic::Ordering;
    let h = helperkit::start();
    let d = dirs();
    std::fs::create_dir_all(&d.run).unwrap();
    let gate = ack_gate(h.path.clone(), d.run.join("gate.sock"));
    let e = env(
        json!({"self_service": true, "max_duration": "1h", "ips": true}),
        enforce_lo(),
        Some(gate.path.clone()),
    )
    .await;
    let edge = Arc::clone(&e.r.edge);
    assert!(wait_until(T, || edge.fw.state.load().connected).await);
    // This device's stored IP allows: one with its addresses gone (an IPv6 one left: none in
    // IPv4), one whose target can't be read.
    let now_ts = Timestamp::now();
    let stored = |id: &str, target: &str, addresses: &[&str]| picket_edge::allows::StoredAllow {
        allow_id: id.into(),
        kind: picket_api::logs::AllowKind::Ip,
        device: "127.0.0.1".into(),
        device_name: None,
        source_addr: "127.0.0.1".into(),
        target: target.into(),
        subdomains: None,
        block_id: None,
        profile: None,
        block_time: None,
        block_ttl: None,
        addresses: addresses.iter().map(|x| (*x).to_owned()).collect(),
        created_at: now_ts,
        expires_at: now_ts + jiff::SignedDuration::from_secs(600),
        extra: Default::default(),
    };
    for (a, refused) in [
        (stored("a-000000000001", "1.2.3.4", &["::1"]), (503, "firewall")),
        (
            stored("a-000000000002", "not-an-ip", &["127.0.0.1"]),
            (503, "firewall"),
        ),
        (
            stored("a-000000000003", "127.0.0.2", &["127.0.0.1"]),
            (409, "not_blocked"),
        ),
    ] {
        edge.allows.upsert(a.clone()).unwrap();
        let before = edge.allows.list();
        gate.held.store(0, Ordering::SeqCst);
        gate.hold.send_replace(true);
        let (st, v) = e
            .ext(
                "PATCH",
                Some(json!([
                    {"ip": "5.6.7.8", "expires_at": now() + 600},
                    {"allow_id": a.allow_id, "expires_at": now() + 1200},
                ])),
            )
            .await;
        gate.hold.send_replace(false);
        assert_eq!(st, refused.0, "{v}");
        assert_eq!(
            (&v["error"]["code"], &v["error"]["index"]),
            (&json!(refused.1), &json!(1)),
            "{v}"
        );
        assert_eq!(gate.held.load(Ordering::SeqCst), 0, "a grant reached the helper");
        assert_eq!(edge.allows.list(), before);
        assert!(h.members("picket4").is_empty(), "{:?}", h.members("picket4"));
        // Shortening it needs no grant; nor does revoking it.
        let (st, v) = e
            .ext(
                "PATCH",
                Some(json!([{"allow_id": a.allow_id, "expires_at": now() + 120}])),
            )
            .await;
        assert_eq!(st, 200, "{v}");
        assert!(edge.allows.list()[0].expires_at < a.expires_at);
        let (st, v) = e
            .ext(
                "PATCH",
                Some(json!([{"allow_id": a.allow_id, "expires_at": now() - 1}])),
            )
            .await;
        assert_eq!(st, 200, "{v}");
        assert!(edge.allows.list().is_empty());
    }
    e.r.shutdown().await;
}

/// A refusal names the entry it comes from (#134): with two stored IP allows for one target, a
/// request that revokes one by its IP and extends the other by its id has the extension refused
/// at its own entry (here: no address in its IP's family), before any helper operation, and
/// nothing changes. Shortening and revoking still work, by id and by IP.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_names_its_own_entry_among_allows_sharing_a_target() {
    use std::sync::atomic::Ordering;
    let h = helperkit::start();
    let d = dirs();
    std::fs::create_dir_all(&d.run).unwrap();
    let gate = ack_gate(h.path.clone(), d.run.join("gate.sock"));
    let e = env(
        json!({"self_service": true, "max_duration": "1h", "ips": true}),
        enforce_lo(),
        Some(gate.path.clone()),
    )
    .await;
    let edge = Arc::clone(&e.r.edge);
    assert!(wait_until(T, || edge.fw.state.load().connected).await);
    let now_ts = Timestamp::now();
    let stored = |id: &str, addresses: &[&str]| picket_edge::allows::StoredAllow {
        allow_id: id.into(),
        kind: picket_api::logs::AllowKind::Ip,
        device: "127.0.0.1".into(),
        device_name: None,
        source_addr: "127.0.0.1".into(),
        target: "1.2.3.4".into(),
        subdomains: None,
        block_id: None,
        profile: None,
        block_time: None,
        block_ttl: None,
        addresses: addresses.iter().map(|x| (*x).to_owned()).collect(),
        created_at: now_ts,
        expires_at: now_ts + jiff::SignedDuration::from_secs(600),
        extra: Default::default(),
    };
    let (a1, a2) = (
        stored("a-000000000011", &["127.0.0.1"]),
        stored("a-000000000012", &["::1"]),
    );
    edge.allows.upsert(a1.clone()).unwrap();
    edge.allows.upsert(a2.clone()).unwrap();
    let before = edge.allows.list();
    gate.held.store(0, Ordering::SeqCst);
    gate.hold.send_replace(true);
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([
                {"ip": "1.2.3.4", "expires_at": now() - 1},
                {"allow_id": a2.allow_id, "expires_at": now() + 1200},
            ])),
        )
        .await;
    gate.hold.send_replace(false);
    assert_eq!(st, 503, "{v}");
    assert_eq!(
        (&v["error"]["code"], &v["error"]["index"]),
        (&json!("firewall"), &json!(1)),
        "{v}"
    );
    assert_eq!(
        gate.held.load(Ordering::SeqCst),
        0,
        "a helper operation came first"
    );
    assert_eq!(edge.allows.list(), before);
    // Shortening a2 by its id, then revoking a1 by the IP and a2 by its id.
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([{"allow_id": a2.allow_id, "expires_at": now() + 120}])),
        )
        .await;
    assert_eq!(st, 200, "{v}");
    let (st, v) = e
        .ext("PATCH", Some(json!([{"ip": "1.2.3.4", "expires_at": now() - 1}])))
        .await;
    assert_eq!(st, 200, "{v}");
    let left = edge.allows.list();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].allow_id, a2.allow_id);
    assert!(left[0].expires_at < a2.expires_at);
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([{"allow_id": a2.allow_id, "expires_at": now() - 1}])),
        )
        .await;
    assert_eq!(st, 200, "{v}");
    assert!(edge.allows.list().is_empty());
    e.r.shutdown().await;
}

/// This device's stored IP allow `id` for `target`, on its address, ending `secs` from now.
fn stored_ip_allow(id: &str, target: &str, secs: i64) -> picket_edge::allows::StoredAllow {
    let now = Timestamp::now();
    picket_edge::allows::StoredAllow {
        allow_id: id.into(),
        kind: picket_api::logs::AllowKind::Ip,
        device: "127.0.0.1".into(),
        device_name: None,
        source_addr: "127.0.0.1".into(),
        target: target.into(),
        subdomains: None,
        block_id: None,
        profile: None,
        block_time: None,
        block_ttl: None,
        addresses: vec!["127.0.0.1".into()],
        created_at: now,
        expires_at: now + jiff::SignedDuration::from_secs(secs),
        extra: Default::default(),
    }
}

/// Two stored allows of one device for one IP share its firewall keys (a store can hold both)
/// (#134): a key takes the latest end among the allows that stand: at load, whatever their
/// order; after a change that shortens or ends either of them; after a batch that ends one and
/// extends the other, in either order; after a failed grant rolls a batch back; and when one is
/// extended to less than the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn allows_sharing_keys_keep_the_latest_end_among_them() {
    let h = helperkit::start();
    let d = dirs();
    std::fs::create_dir_all(&d.run).unwrap();
    let gate = refuse_gate(
        h.path.clone(),
        d.run.join("refuse.sock"),
        vec!["9.9.9.9".parse().unwrap()],
    );
    let e = env(
        json!({"self_service": true, "max_duration": "1h", "ips": true, "max_active": 50, "rate_per_hour": 100}),
        enforce_lo(),
        Some(gate),
    )
    .await;
    let edge = Arc::clone(&e.r.edge);
    assert!(wait_until(T, || edge.fw.state.load().connected).await);
    let timeout_of = |target: &str| {
        h.members("picket4")
            .into_iter()
            .find(|(s, d, _)| *s == loopback() && *d == Some(target.parse().unwrap()))
            .and_then(|(_, _, t)| t)
    };
    let near = |target: &str, secs: u32| {
        let target = target.to_owned();
        move || timeout_of(&target).is_some_and(|t| t <= secs && t + 60 >= secs)
    };
    // Each case's pair, `long` (1800 s) and `short` (600 s), loaded (replayed into the
    // firewall) with `long` first or `short` first.
    let load = |n: u8, long_first: bool| {
        let target = format!("203.0.113.{n}");
        let (long, short) = (
            stored_ip_allow(&format!("a-00000000{n:02x}01"), &target, 1800),
            stored_ip_allow(&format!("a-00000000{n:02x}02"), &target, 600),
        );
        let order = if long_first {
            [&long, &short]
        } else {
            [&short, &long]
        };
        for a in order {
            edge.allows.upsert(a.clone()).unwrap();
        }
        edge.fw.replay_allows();
        (target, long.allow_id, short.allow_id)
    };
    let patch = |body: Value| e.ext("PATCH", Some(body));
    // At load, either order: the long one's end.
    let (t1, _, short1) = load(11, true);
    let (t2, long2, short2) = load(12, false);
    assert!(wait_until(T, near(&t1, 1800)).await, "{:?}", timeout_of(&t1));
    assert!(wait_until(T, near(&t2, 1800)).await, "{:?}", timeout_of(&t2));
    // Shortening the short one, then revoking it: the long one's end stays.
    let (st, v) = patch(json!([{"allow_id": short1, "expires_at": now() + 120}])).await;
    assert_eq!(st, 200, "{v}");
    assert!(wait_until(T, near(&t1, 1800)).await, "{:?}", timeout_of(&t1));
    let (st, v) = patch(json!([{"allow_id": short1, "expires_at": now() - 1}])).await;
    assert_eq!(st, 200, "{v}");
    assert!(wait_until(T, near(&t1, 1800)).await, "{:?}", timeout_of(&t1));
    // Shortening the long one below the short one, then revoking it: the short one's end.
    let (st, v) = patch(json!([{"allow_id": long2, "expires_at": now() + 120}])).await;
    assert_eq!(st, 200, "{v}");
    assert!(wait_until(T, near(&t2, 600)).await, "{:?}", timeout_of(&t2));
    let (st, v) = patch(json!([{"allow_id": long2, "expires_at": now() - 1}])).await;
    assert_eq!(st, 200, "{v}");
    assert!(wait_until(T, near(&t2, 600)).await, "{:?}", timeout_of(&t2));
    let (st, v) = patch(json!([{"allow_id": short2, "expires_at": now() - 1}])).await;
    assert_eq!(st, 200, "{v}");
    assert!(
        wait_until(T, || timeout_of(&t2).is_none()).await,
        "the last one's end"
    );
    // One batch ends the long one (by its IP: it was loaded first) and extends the short one,
    // in either order: the extension's end.
    for (n, extend_first) in [(13, false), (14, true)] {
        let (t, _, short) = load(n, true);
        assert!(wait_until(T, near(&t, 1800)).await, "{:?}", timeout_of(&t));
        let revoke = json!({"ip": t, "expires_at": now() - 1});
        let extend = json!({"allow_id": short, "expires_at": now() + 900});
        let body = if extend_first {
            json!([extend, revoke])
        } else {
            json!([revoke, extend])
        };
        let (st, v) = patch(body).await;
        assert_eq!(st, 200, "{v}");
        assert!(wait_until(T, near(&t, 900)).await, "{n}: {:?}", timeout_of(&t));
    }
    // A batch extending the short one past the long one, with a grant the helper refuses: the
    // batch is undone, and the key is back at the long one's end.
    let (t, _, short) = load(15, false);
    assert!(wait_until(T, near(&t, 1800)).await, "{:?}", timeout_of(&t));
    let before = edge.allows.list();
    let (st, v) = patch(json!([
        {"allow_id": short, "expires_at": now() + 2400},
        {"ip": "9.9.9.9", "expires_at": now() + 600},
    ]))
    .await;
    assert_eq!(st, 503, "{v}");
    assert_eq!(
        (&v["error"]["code"], &v["error"]["index"]),
        (&json!("firewall"), &json!(1)),
        "{v}"
    );
    assert_eq!(edge.allows.list(), before);
    assert!(wait_until(T, near(&t, 1800)).await, "{:?}", timeout_of(&t));
    // Extending the short one to less than the long one: the long one's end stays.
    let (t, _, short) = load(16, true);
    assert!(wait_until(T, near(&t, 1800)).await, "{:?}", timeout_of(&t));
    let (st, v) = patch(json!([{"allow_id": short, "expires_at": now() + 900}])).await;
    assert_eq!(st, 200, "{v}");
    // The grant was acked before the answer: the helper holds what it will.
    assert!(near(&t, 1800)(), "{:?}", timeout_of(&t));
    e.r.shutdown().await;
}

/// A re-check's expansion of a key two allows of a device share (#134): absent from the
/// firewall, the key both list takes the latest end among them, whichever comes first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recheck_gives_a_shared_absent_key_the_latest_end() {
    use picket_edge::neighbours::{Change, format_mac};
    let h = helperkit::start();
    let e = env(
        json!({"self_service": true, "max_duration": "1h", "ips": true, "max_active": 50, "rate_per_hour": 100}),
        enforce_lo(),
        Some(h.path.clone()),
    )
    .await;
    let edge = Arc::clone(&e.r.edge);
    assert!(wait_until(T, || edge.fw.state.load().connected).await);
    // Startup's replay has run, with the store empty: it can't give a key the re-check is to.
    assert!(
        wait_until(T, || edge
            .fw
            .replays_done
            .load(std::sync::atomic::Ordering::SeqCst)
            >= 1)
        .await,
        "no startup replay"
    );
    let a = [0x02, 0, 0, 0, 0, 0x0a];
    // The fixture's own address event, handled while the store is still empty: no re-check it
    // causes can grant a key before the one this test runs.
    let handled = || {
        edge.bypass
            .events_handled
            .load(std::sync::atomic::Ordering::SeqCst)
    };
    let before = handled();
    edge.neighbours.apply(&[Change::Upsert {
        ip: loopback(),
        mac: a,
    }]);
    assert!(
        wait_until(T, || handled() > before).await,
        "the event's re-check ran"
    );
    let dev = format_mac(&a);
    let timeout_of = |target: &str| {
        h.members("picket4")
            .into_iter()
            .find(|(s, d, _)| *s == loopback() && *d == Some(target.parse().unwrap()))
            .and_then(|(_, _, t)| t)
    };
    // Each target's pair, its key absent: the long one first, or the short one first.
    for (n, long_first) in [(31, true), (32, false)] {
        let target = format!("203.0.113.{n}");
        let pair = [
            stored_ip_allow(&format!("a-00000000{n:02x}01"), &target, 1800),
            stored_ip_allow(&format!("a-00000000{n:02x}02"), &target, 600),
        ];
        let order = if long_first { [0, 1] } else { [1, 0] };
        for i in order {
            let mut x = pair[i].clone();
            x.device = dev.clone();
            edge.allows.upsert(x).unwrap();
        }
        assert!(timeout_of(&target).is_none());
    }
    edge.bypass.recheck_device(&edge, &dev).await;
    for target in ["203.0.113.31", "203.0.113.32"] {
        assert!(
            wait_until(T, || timeout_of(target)
                .is_some_and(|t| t <= 1800 && t + 60 >= 1800))
            .await,
            "{target}: {:?}",
            timeout_of(target)
        );
    }
    e.r.shutdown().await;
}

/// The firewall's replay of the stored allows runs in turn with the allow changes (#134): asked
/// for while a change's grant awaits its ack, it waits for the change to end, so it meets only
/// committed state. A stored allow with no entry yet, whose extension's grant fails and is
/// undone, ends up with its committed entry; a stored allow of another device for the same key
/// (its address's owner unknown) doesn't take the key from a grant made meanwhile, which keeps
/// its own end and stays its device's to revoke.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_stored_allows_replay_waits_for_a_change_in_progress() {
    use std::sync::atomic::Ordering;
    let h = helperkit::start();
    let d = dirs();
    std::fs::create_dir_all(&d.run).unwrap();
    // The helper refuses every entry for 9.9.9.9; acks are held on demand.
    let refuse = refuse_gate(
        h.path.clone(),
        d.run.join("refuse.sock"),
        vec!["9.9.9.9".parse().unwrap()],
    );
    let gate = ack_gate(refuse, d.run.join("gate.sock"));
    let e = env(
        json!({"self_service": true, "max_duration": "1h", "ips": true, "max_active": 50, "rate_per_hour": 100}),
        enforce_lo(),
        Some(gate.path.clone()),
    )
    .await;
    let edge = Arc::clone(&e.r.edge);
    assert!(wait_until(T, || edge.fw.state.load().connected).await);
    let timeout_of = |target: &str| {
        h.members("picket4")
            .into_iter()
            .find(|(s, d, _)| *s == loopback() && *d == Some(target.parse().unwrap()))
            .and_then(|(_, _, t)| t)
    };
    let replays = || edge.fw.replays_done.load(Ordering::SeqCst);
    // Startup's own replay (the firewall asks for it once seeded with the clock synchronised).
    assert!(wait_until(T, || replays() >= 1).await, "no startup replay");
    // A change whose first grant's ack is held while a replay is asked for: the replay waits
    // for the change. The ack is let go while the change waits for it, or (`expire`) only once
    // the change has ended, its grant having failed for want of it.
    let with_replay_asked = |body: Value, expire: bool| {
        let (edge, gate) = (Arc::clone(&edge), &gate);
        let e = &e;
        async move {
            let before = replays();
            gate.held.store(0, Ordering::SeqCst);
            gate.hold.send_replace(true);
            let req = e.ext("PATCH", Some(body));
            let ask = async {
                assert!(wait_until(T, || gate.held.load(Ordering::SeqCst) > 0).await);
                let waiting = edge.bypass.replays_waiting.load(Ordering::SeqCst);
                edge.fw.request_replay();
                // The replay has reached the turn the change holds, and waits for it.
                assert!(
                    wait_until(T, || edge.bypass.replays_waiting.load(Ordering::SeqCst) > waiting).await,
                    "the replay never reached the turn"
                );
                assert!(
                    !wait_until(Duration::from_millis(500), || replays() > before).await,
                    "a replay ran inside the change"
                );
                if !expire {
                    gate.hold.send_replace(false);
                }
            };
            let (r, ()) = tokio::join!(req, ask);
            gate.hold.send_replace(false);
            assert!(wait_until(T, || replays() > before).await, "the replay never ran");
            r
        }
    };
    // A stored allow with no entry yet, whose extension fails (its grant's ack never comes in
    // time, and the grant is undone): the committed allow's entry.
    let a = stored_ip_allow("a-000000000041", "203.0.113.41", 600);
    edge.allows.upsert(a.clone()).unwrap();
    assert!(timeout_of("203.0.113.41").is_none());
    let (st, v) = with_replay_asked(
        json!([{"allow_id": a.allow_id, "expires_at": now() + 1800}]),
        true,
    )
    .await;
    assert_eq!(st, 503, "{v}");
    assert!(
        wait_until(T, || timeout_of("203.0.113.41")
            .is_some_and(|t| (540..=600).contains(&t)))
        .await,
        "{:?}",
        timeout_of("203.0.113.41")
    );
    // Another device's stored allow for the key a grant is made on meanwhile: the grant's end.
    let mut y = stored_ip_allow("a-000000000042", "203.0.113.42", 600);
    y.device = "02:00:00:00:00:0b".into();
    edge.allows.upsert(y).unwrap();
    let (st, v) = with_replay_asked(json!([{"ip": "203.0.113.42", "expires_at": now() + 1200}]), false).await;
    assert_eq!(st, 200, "{v}");
    assert!(
        wait_until(T, || timeout_of("203.0.113.42")
            .is_some_and(|t| (1140..=1200).contains(&t)))
        .await,
        "{:?}",
        timeout_of("203.0.113.42")
    );
    // The key is still this device's grant: revoking it takes the entry off.
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([{"ip": "203.0.113.42", "expires_at": now() - 1}])),
        )
        .await;
    assert_eq!(st, 200, "{v}");
    assert!(
        wait_until(T, || timeout_of("203.0.113.42").is_none()).await,
        "the grant was taken from its device: {:?}",
        timeout_of("203.0.113.42")
    );
    e.r.shutdown().await;
}

/// The stored allows' replay leaves a key with the device whose committed allow the map holds
/// there (#134): with the address's owner unknown, another device's stored allow for the same IP
/// lists it too, and its longer or equal end doesn't take the key, whether it was stored before
/// the device's or after. The key stays the device's: its end, and its device's to revoke.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_stored_allows_replay_keeps_a_key_with_its_committed_device() {
    use picket_edge::firewall::shadow::owner_of;
    use std::sync::atomic::Ordering;
    let h = helperkit::start();
    let e = env(
        json!({"self_service": true, "max_duration": "1h", "ips": true, "max_active": 50, "rate_per_hour": 100}),
        enforce_lo(),
        Some(h.path.clone()),
    )
    .await;
    let edge = Arc::clone(&e.r.edge);
    assert!(wait_until(T, || edge.fw.state.load().connected).await);
    let timeout_of = |target: &str| {
        h.members("picket4")
            .into_iter()
            .find(|(s, d, _)| *s == loopback() && *d == Some(target.parse().unwrap()))
            .and_then(|(_, _, t)| t)
    };
    let replays = || edge.fw.replays_done.load(Ordering::SeqCst);
    assert!(wait_until(T, || replays() >= 1).await, "no startup replay");
    // A rival whose owner sorts above the device's: a tie on the end would go to it.
    let rival = (0x10..=0xff)
        .map(|n| format!("02:00:00:00:00:{n:02x}"))
        .find(|r| owner_of(r) > owner_of("127.0.0.1"))
        .unwrap();
    for (i, (longer, rival_first)) in [(true, true), (true, false), (false, true), (false, false)]
        .into_iter()
        .enumerate()
    {
        let target = format!("203.0.113.{}", 60 + i);
        let end = now() + 1200;
        let mut theirs = stored_ip_allow(&format!("a-00000000006{i}"), &target, 0);
        theirs.device = rival.clone();
        theirs.expires_at = Timestamp::from_second(if longer { end + 1800 } else { end }).unwrap();
        if rival_first {
            edge.allows.upsert(theirs.clone()).unwrap();
        }
        let (st, v) = e
            .ext("PATCH", Some(json!([{"ip": target, "expires_at": end}])))
            .await;
        assert_eq!(st, 200, "case {i}: {v}");
        if !rival_first {
            edge.allows.upsert(theirs).unwrap();
        }
        let before = replays();
        edge.fw.request_replay();
        assert!(wait_until(T, || replays() > before).await, "the replay never ran");
        assert!(
            timeout_of(&target).is_some_and(|t| t <= 1200),
            "case {i}: {:?}",
            timeout_of(&target)
        );
        let (st, v) = e
            .ext("PATCH", Some(json!([{"ip": target, "expires_at": now() - 1}])))
            .await;
        assert_eq!(st, 200, "case {i}: {v}");
        assert!(
            wait_until(T, || timeout_of(&target).is_none()).await,
            "case {i}: the key was taken from its device: {:?}",
            timeout_of(&target)
        );
    }
    e.r.shutdown().await;
}

/// A change that fails after a grant on a key another device's allow held (the address's owner
/// unknown: both devices' allows list it) gives the key back to that device with its end (#134):
/// each grant is undone from what it staged, the last first, rather than worked out again from
/// the requesting device's own allows, after a later grant the helper refuses and after a store
/// write that fails alike, and the stored allows' replay then keeps the key with its device. Two
/// extensions of the requester's allows that share the key are undone in turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_change_gives_a_contested_key_back_to_its_device() {
    use std::sync::atomic::Ordering;
    let h = helperkit::start();
    let d = dirs();
    std::fs::create_dir_all(&d.run).unwrap();
    let gate = refuse_gate(
        h.path.clone(),
        d.run.join("refuse.sock"),
        vec!["9.9.9.9".parse().unwrap()],
    );
    let e = env(
        json!({"self_service": true, "max_duration": "1h", "ips": true, "max_active": 50, "rate_per_hour": 100}),
        enforce_lo(),
        Some(gate),
    )
    .await;
    let edge = Arc::clone(&e.r.edge);
    assert!(wait_until(T, || edge.fw.state.load().connected).await);
    let replays = || edge.fw.replays_done.load(Ordering::SeqCst);
    assert!(wait_until(T, || replays() >= 1).await, "no startup replay");
    let target = "203.0.113.80";
    let timeout_of = || {
        h.members("picket4")
            .into_iter()
            .find(|(s, d, _)| *s == loopback() && *d == Some(target.parse().unwrap()))
            .and_then(|(_, _, t)| t)
    };
    let theirs = || timeout_of().is_some_and(|t| t <= 3000 && t + 60 >= 3000);
    let replayed = || async {
        let before = replays();
        edge.fw.request_replay();
        assert!(wait_until(T, || replays() > before).await, "the replay never ran");
    };
    // The requester's two allows for the IP, and another device's longer one, which the replay
    // gives the key.
    let r1 = stored_ip_allow("a-000000000081", target, 600);
    let r2 = stored_ip_allow("a-000000000082", target, 900);
    let mut c = stored_ip_allow("a-000000000083", target, 3000);
    c.device = "02:00:00:00:00:0c".into();
    for a in [&r1, &r2, &c] {
        edge.allows.upsert(a.clone()).unwrap();
    }
    replayed().await;
    assert!(wait_until(T, theirs).await, "{:?}", timeout_of());
    // Both extensions are granted, then the helper refuses the new allow after them.
    let before = edge.allows.list();
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([
                {"allow_id": r1.allow_id, "expires_at": now() + 1200},
                {"allow_id": r2.allow_id, "expires_at": now() + 1500},
                {"ip": "9.9.9.9", "expires_at": now() + 600},
            ])),
        )
        .await;
    assert_eq!(st, 503, "{v}");
    assert_eq!(
        (&v["error"]["code"], &v["error"]["index"]),
        (&json!("firewall"), &json!(2)),
        "{v}"
    );
    assert_eq!(edge.allows.list(), before);
    assert!(wait_until(T, theirs).await, "{:?}", timeout_of());
    replayed().await;
    assert!(theirs(), "{:?}", timeout_of());
    // An extension whose write fails: allows.json's place is a non-empty directory.
    let path = e._d.data.join("allows.json");
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir_all(path.join("x")).unwrap();
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([{"allow_id": r1.allow_id, "expires_at": now() + 1200}])),
        )
        .await;
    assert_eq!(st, 503, "{v}");
    assert_eq!(v["error"]["code"], "storage", "{v}");
    assert!(wait_until(T, theirs).await, "{:?}", timeout_of());
    replayed().await;
    assert!(theirs(), "{:?}", timeout_of());
    e.r.shutdown().await;
}

/// A change that lands keeps, on each key its grants staged on, the latest end among the
/// device's committed allows (#134): extending one of two allows of the device that share a key
/// another device's allow held leaves the key at the other, longer one's end, and the stored
/// allows' replay keeps it there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_landed_change_keeps_the_devices_longer_claim_on_a_granted_key() {
    use std::sync::atomic::Ordering;
    let h = helperkit::start();
    let e = env(
        json!({"self_service": true, "max_duration": "1h", "ips": true, "max_active": 50, "rate_per_hour": 100}),
        enforce_lo(),
        Some(h.path.clone()),
    )
    .await;
    let edge = Arc::clone(&e.r.edge);
    assert!(wait_until(T, || edge.fw.state.load().connected).await);
    let replays = || edge.fw.replays_done.load(Ordering::SeqCst);
    assert!(wait_until(T, || replays() >= 1).await, "no startup replay");
    let target = "203.0.113.85";
    let timeout_of = || {
        h.members("picket4")
            .into_iter()
            .find(|(s, d, _)| *s == loopback() && *d == Some(target.parse().unwrap()))
            .and_then(|(_, _, t)| t)
    };
    let near = |secs: u32| move || timeout_of().is_some_and(|t| t <= secs && t + 60 >= secs);
    let replayed = || async {
        let before = replays();
        edge.fw.request_replay();
        assert!(wait_until(T, || replays() > before).await, "the replay never ran");
    };
    let long = stored_ip_allow("a-000000000086", target, 1800);
    let short = stored_ip_allow("a-000000000087", target, 600);
    let mut theirs = stored_ip_allow("a-000000000088", target, 3000);
    theirs.device = "02:00:00:00:00:0c".into();
    for a in [&long, &short, &theirs] {
        edge.allows.upsert(a.clone()).unwrap();
    }
    replayed().await;
    assert!(wait_until(T, near(3000)).await, "{:?}", timeout_of());
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([{"allow_id": short.allow_id, "expires_at": now() + 900}])),
        )
        .await;
    assert_eq!(st, 200, "{v}");
    assert!(wait_until(T, near(1800)).await, "{:?}", timeout_of());
    replayed().await;
    assert!(near(1800)(), "{:?}", timeout_of());
    e.r.shutdown().await;
}

/// A re-check's expansion to an address its device gained reckons each grant's time left when
/// the grant is made (#134), not when the re-check began: with the first allow's grant waiting
/// for its ack while the (fake) clock moves on 30 s, the next allow's grant, shortened to the
/// config's `max_duration` at the re-check's start, goes out with what is left of that then;
/// an allow whose end came meanwhile gets none. Once written, each key has what is left of its
/// allow.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rechecks_expansion_reckons_each_grant_when_it_is_made() {
    use picket_edge::neighbours::Change;
    use std::sync::atomic::Ordering;
    let h = helperkit::start();
    let d = dirs();
    std::fs::create_dir_all(&d.run).unwrap();
    let gate = ack_gate(h.path.clone(), d.run.join("gate.sock"));
    let e = env(
        json!({"self_service": true, "max_duration": "10m", "ips": true}),
        enforce_lo(),
        Some(gate.path.clone()),
    )
    .await;
    let edge = Arc::clone(&e.r.edge);
    assert!(wait_until(T, || edge.fw.state.load().connected).await);
    assert!(wait_until(T, || edge.fw.replays_done.load(Ordering::SeqCst) >= 1).await);
    let a = [0x02, 0, 0, 0, 0, 0x0a];
    let (x, y): (IpAddr, IpAddr) = ("127.0.0.1".parse().unwrap(), "127.0.0.2".parse().unwrap());
    let handled = || edge.bypass.events_handled.load(Ordering::SeqCst);
    let before = handled();
    edge.neighbours.apply(&[Change::Upsert { ip: x, mac: a }]);
    assert!(
        wait_until(T, || handled() > before).await,
        "the event's re-check ran"
    );
    let on_y = |target: &str| {
        h.members("picket4")
            .into_iter()
            .find(|(s, d, _)| *s == y && *d == Some(target.parse().unwrap()))
            .and_then(|(_, _, t)| t)
    };
    let mut stored = Vec::new();
    for (id, target, secs) in [
        ("a-000000000091", "203.0.113.91", 500),
        ("a-000000000092", "203.0.113.92", 1200),
        ("a-000000000093", "203.0.113.93", 20),
    ] {
        let mut s = stored_ip_allow(id, target, secs);
        s.device = "02:00:00:00:00:0a".into();
        edge.allows.upsert(s.clone()).unwrap();
        stored.push(s);
    }
    // The first allow's grants wait for their acks while the clock moves on.
    gate.held.store(0, Ordering::SeqCst);
    gate.hold.send_replace(true);
    let before = handled();
    edge.neighbours.apply(&[Change::Upsert { ip: y, mac: a }]);
    assert!(wait_until(T, || gate.held.load(Ordering::SeqCst) > 0).await);
    assert!(
        gate.sent_for("203.0.113.92").is_empty(),
        "the next allow's grant waits"
    );
    edge.bypass.clock_skew_s.store(30, Ordering::SeqCst);
    gate.hold.send_replace(false);
    assert!(
        wait_until(T, || on_y("203.0.113.91").is_some()
            && on_y("203.0.113.92").is_some())
        .await,
        "{:?}",
        h.members("picket4")
    );
    let (first, next) = (gate.sent_for("203.0.113.91"), gate.sent_for("203.0.113.92"));
    assert!(
        first.first().is_some_and(|t| (470..=500).contains(t)),
        "made at the start: {first:?}"
    );
    assert!(
        next.first().is_some_and(|t| (540..=570).contains(t)),
        "made 30 s on: {next:?}"
    );
    // Once the event's re-check is done with every allow, nothing went out for the third.
    assert!(
        wait_until(T, || handled() > before).await,
        "the event's re-check ran"
    );
    assert!(gate.sent_for("203.0.113.93").is_empty(), "ended by then");
    // Written and settled: what is left of each allow 30 s on.
    let near = |t: Option<u32>, hi: u32| t.is_some_and(|t| t <= hi && t + 30 >= hi);
    assert!(
        wait_until(T, || near(on_y("203.0.113.91"), 470)
            && near(on_y("203.0.113.92"), 570))
        .await,
        "{:?} {:?}",
        on_y("203.0.113.91"),
        on_y("203.0.113.92")
    );
    assert_eq!(on_y("203.0.113.93"), None);
    let listed = |id: &str| {
        edge.allows
            .list()
            .into_iter()
            .find(|s| s.allow_id == id)
            .map(|s| s.addresses)
    };
    let both = Some(vec!["127.0.0.1".to_owned(), "127.0.0.2".to_owned()]);
    assert!(
        wait_until(T, || listed(&stored[0].allow_id) == both).await,
        "{:?}",
        listed(&stored[0].allow_id)
    );
    edge.bypass.clock_skew_s.store(0, Ordering::SeqCst);
    e.r.shutdown().await;
}

/// An address that moves to another device while a new IP allow's grant awaits the helper's ack
/// loses, as the change takes the allow off it, the DNS permission there of the device it left
/// (#134), as a failed grant's undo takes it, though the firewall's own cleanup of the move
/// hasn't run. The device's other address keeps the allow.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_move_during_the_ack_wait_takes_the_departed_devices_dns_permission() {
    use picket_api::edge_config::ProfileFirewall;
    use picket_edge::dns::{FwAddr, FwRequest};
    use picket_edge::neighbours::Change;
    use std::sync::atomic::Ordering;
    let h = helperkit::start();
    let d = dirs();
    std::fs::create_dir_all(&d.run).unwrap();
    let gate = ack_gate(h.path.clone(), d.run.join("gate.sock"));
    let e = env(
        json!({"self_service": true, "max_duration": "1h", "ips": true}),
        enforce_lo(),
        Some(gate.path.clone()),
    )
    .await;
    let edge = Arc::clone(&e.r.edge);
    assert!(wait_until(T, || edge.fw.state.load().connected).await);
    // Startup's replay (and the reconcile after it) is done.
    assert!(wait_until(T, || edge.fw.replays_done.load(Ordering::SeqCst) >= 1).await);
    let (a, b) = ([0x02, 0, 0, 0, 0, 0x0a], [0x02, 0, 0, 0, 0, 0x0b]);
    let (x, y): (IpAddr, IpAddr) = ("127.0.0.1".parse().unwrap(), "127.0.0.2".parse().unwrap());
    let target = "203.0.113.90";
    // The firewall's handling of neighbour events is held throughout: its own work on them
    // (backfilling a's DNS grant to y, which would leave the IP unblocked for a there, and the
    // move's cleanup) doesn't run; the table is what the change and the grants read.
    edge.fw.hold_events.send_replace(true);
    edge.neighbours.apply(&[Change::Upsert { ip: x, mac: a }]);
    // a's DNS permission for the IP on x (an answer that waits for its ack).
    let device = picket_edge::dns::profiles::DeviceKey::Mac(a);
    let fw = ProfileFirewall {
        confirm_before_answer: true,
        ..ProfileFirewall::default()
    };
    let addrs = [FwAddr {
        ip: target.parse().unwrap(),
        client_ttl: 900,
    }];
    let o = edge
        .fw
        .ensure(&FwRequest {
            client: x,
            device: &device,
            profile: "p",
            firewall: &fw,
            addrs: &addrs,
        })
        .await;
    assert_eq!(o.refusal, None);
    assert!(h.has("picket4", Some("127.0.0.1"), target));
    edge.neighbours.apply(&[Change::Upsert { ip: y, mac: a }]);
    // The grant's ack is held until x has moved.
    gate.hold.send_replace(true);
    let req = e.ext("PATCH", Some(json!([{"ip": target, "expires_at": now() + 600}])));
    let mover = async {
        // The grant's entry on y reaches the helper (its ack held): x moves.
        assert!(wait_until(T, || h.has("picket4", Some("127.0.0.2"), target)).await);
        edge.neighbours.apply(&[Change::Upsert { ip: x, mac: b }]);
        gate.hold.send_replace(false);
    };
    let ((st, v), ()) = tokio::join!(req, mover);
    assert_eq!(st, 200, "{v}");
    let id = v[0]["allow_id"].as_str().unwrap().to_owned();
    let stored = edge.allows.list().into_iter().find(|s| s.allow_id == id).unwrap();
    assert_eq!(stored.addresses, ["127.0.0.2"]);
    assert!(
        wait_until(T, || !h.has("picket4", Some("127.0.0.1"), target)).await,
        "the departed device's DNS permission stayed: {:?}",
        h.members("picket4")
    );
    assert!(h.has("picket4", Some("127.0.0.2"), target));
    edge.fw.hold_events.send_replace(false);
    e.r.shutdown().await;
}

/// A replay asked for that finds the clock unsynchronised once it has the allow changes' turn
/// doesn't run (#134: expiries are wall-clock times); it is kept, and runs once the clock syncs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replay_waits_for_the_clock_when_its_turn_comes() {
    use std::sync::atomic::Ordering;
    let h = helperkit::start();
    let e = env(
        json!({"self_service": true, "max_duration": "1h", "ips": true}),
        enforce_lo(),
        Some(h.path.clone()),
    )
    .await;
    let edge = Arc::clone(&e.r.edge);
    assert!(wait_until(T, || edge.fw.state.load().connected).await);
    let replays = || edge.fw.replays_done.load(Ordering::SeqCst);
    assert!(wait_until(T, || replays() >= 1).await, "no startup replay");
    let before = replays();
    // Asked for while a change has the turn: taken up, and queued for the turn.
    let (waiting, deferred) = (
        edge.bypass.replays_waiting.load(Ordering::SeqCst),
        edge.bypass.replays_deferred.load(Ordering::SeqCst),
    );
    let turn = edge.bypass.hold_turn().await;
    edge.fw.request_replay();
    // The replay waits for the turn; the clock goes unsynchronised before it gets it.
    assert!(
        wait_until(T, || edge.bypass.replays_waiting.load(Ordering::SeqCst) > waiting).await,
        "the replay never reached the turn"
    );
    edge.clock.set(false);
    drop(turn);
    // Once it has the turn, it reads the clock and is kept.
    assert!(
        wait_until(T, || edge.bypass.replays_deferred.load(Ordering::SeqCst)
            > deferred)
        .await,
        "the replay wasn't kept for the clock"
    );
    assert_eq!(replays(), before, "a replay ran on an unsynchronised clock");
    // The turn is free again: the replay isn't holding it.
    drop(edge.bypass.hold_turn().await);
    edge.clock.set(true);
    assert!(
        wait_until(T, || replays() > before).await,
        "the replay never ran once the clock synced"
    );
    e.r.shutdown().await;
}

/// A revocation whose caller goes away while its store write runs (the CLI's admin handler cut
/// off at its deadline) still reaches the firewall (#134): the write and the firewall step run
/// to their end together, holding the allow changes' turn until both are done.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoke_whose_caller_goes_away_mid_write_still_reaches_the_firewall() {
    let h = helperkit::start();
    let e = env(
        json!({"self_service": true, "max_duration": "1h", "ips": true}),
        enforce_lo(),
        Some(h.path.clone()),
    )
    .await;
    let edge = Arc::clone(&e.r.edge);
    assert!(wait_until(T, || edge.fw.state.load().connected).await);
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([{"ip": "203.0.113.70", "expires_at": now() + 600}])),
        )
        .await;
    assert_eq!(st, 200, "{v}");
    let id = v[0]["allow_id"].as_str().unwrap().to_owned();
    assert!(wait_until(T, || h.has("picket4", Some("127.0.0.1"), "203.0.113.70")).await);
    // The store's write is held once it has begun.
    let (begun_tx, begun) = std::sync::mpsc::channel();
    let (release, release_rx) = std::sync::mpsc::channel();
    *edge.allows.end_gate.lock().unwrap() = Some((begun_tx, release_rx));
    let task = {
        let (edge, id) = (Arc::clone(&edge), id.clone());
        tokio::spawn(async move { edge.bypass.revoke(&edge, &[id], "cli").await })
    };
    tokio::task::spawn_blocking(move || begun.recv_timeout(T))
        .await
        .unwrap()
        .expect("the write began");
    // The caller goes away; the write is under way.
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert!(
        tokio::time::timeout(Duration::from_millis(300), edge.bypass.hold_turn())
            .await
            .is_err(),
        "the turn was let go before the revocation reached the firewall"
    );
    release.send(()).unwrap();
    assert!(
        wait_until(T, || !h.has("picket4", Some("127.0.0.1"), "203.0.113.70")).await,
        "the revoked allow's entry stayed: {:?}",
        h.members("picket4")
    );
    assert!(edge.allows.list().iter().all(|a| a.allow_id != id));
    e.r.shutdown().await;
}

/// Each grant's lifetime is reckoned when it is made (#134): a later grant of a batch, made
/// after an earlier one's ack waited while the clock moved on (a fake clock here), gets what is
/// left of its allow then, not what was left when the request came. One whose end came
/// meanwhile isn't made: the request is refused at its entry, and what was granted is undone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_grant_takes_what_is_left_of_its_allow_when_it_is_made() {
    use std::sync::atomic::Ordering;
    let h = helperkit::start();
    let d = dirs();
    std::fs::create_dir_all(&d.run).unwrap();
    let gate = ack_gate(h.path.clone(), d.run.join("gate.sock"));
    let e = env(
        json!({"self_service": true, "max_duration": "1h", "ips": true, "max_active": 50, "rate_per_hour": 100}),
        enforce_lo(),
        Some(gate.path.clone()),
    )
    .await;
    let edge = Arc::clone(&e.r.edge);
    assert!(wait_until(T, || edge.fw.state.load().connected).await);
    let timeout_of = |target: &str| {
        h.members("picket4")
            .into_iter()
            .find(|(_, d, _)| *d == Some(target.parse().unwrap()))
            .and_then(|(_, _, t)| t)
    };
    // The first grant's ack waits while the clock moves on 300 s.
    let skew_while_held = |secs: i64| {
        let (edge, gate) = (Arc::clone(&edge), &gate);
        async move {
            assert!(wait_until(T, || gate.held.load(Ordering::SeqCst) > 0).await);
            edge.bypass.clock_skew_s.store(secs, Ordering::SeqCst);
            gate.hold.send_replace(false);
        }
    };
    gate.held.store(0, Ordering::SeqCst);
    gate.hold.send_replace(true);
    let ((st, v), ()) = tokio::join!(
        e.ext(
            "PATCH",
            Some(json!([
                {"ip": "203.0.113.21", "expires_at": now() + 600},
                {"ip": "203.0.113.22", "expires_at": now() + 600},
            ])),
        ),
        skew_while_held(300)
    );
    assert_eq!(st, 200, "{v}");
    // The second grant took what was left when it was made: its `ensure` went out with it.
    let sent = gate.sent_for("203.0.113.22");
    assert!(sent.first().is_some_and(|t| (240..=300).contains(t)), "{sent:?}");
    // After the write, each granted key is settled against what was committed, on the clock
    // then: both have what is left of their allow once the helper has the settlement.
    let left = |t: Option<u32>| t.is_some_and(|t| (240..=300).contains(&t));
    assert!(
        wait_until(T, || left(timeout_of("203.0.113.21"))
            && left(timeout_of("203.0.113.22")))
        .await,
        "{:?} {:?}",
        timeout_of("203.0.113.21"),
        timeout_of("203.0.113.22")
    );
    // The second allow's end (100 s) comes while the first grant's ack waits (200 s).
    edge.bypass.clock_skew_s.store(0, Ordering::SeqCst);
    let before = edge.allows.list();
    gate.held.store(0, Ordering::SeqCst);
    gate.hold.send_replace(true);
    let ((st, v), ()) = tokio::join!(
        e.ext(
            "PATCH",
            Some(json!([
                {"ip": "203.0.113.23", "expires_at": now() + 600},
                {"ip": "203.0.113.24", "expires_at": now() + 100},
            ])),
        ),
        skew_while_held(200)
    );
    edge.bypass.clock_skew_s.store(0, Ordering::SeqCst);
    assert_eq!(st, 503, "{v}");
    assert_eq!(
        (&v["error"]["code"], &v["error"]["index"]),
        (&json!("firewall"), &json!(1)),
        "{v}"
    );
    assert_eq!(edge.allows.list(), before);
    assert!(
        wait_until(T, || timeout_of("203.0.113.23").is_none()).await,
        "the first grant wasn't undone"
    );
    assert!(timeout_of("203.0.113.24").is_none());
    e.r.shutdown().await;
}

/// A device with no address in an IP's family has nothing there an IP allow could lift (#134
/// item 84): the extension's PTR probe for such an IP misses, and a request naming one is
/// refused, 503 `firewall` at its index, before any of the request's grants reaches the helper.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ip_in_a_family_the_device_has_no_address_in_is_refused_before_any_grant() {
    use std::sync::atomic::Ordering;
    let h = helperkit::start();
    let d = dirs();
    std::fs::create_dir_all(&d.run).unwrap();
    let gate = ack_gate(h.path.clone(), d.run.join("gate.sock"));
    let e = env(
        json!({"self_service": true, "max_duration": "1h", "ips": true}),
        enforce_lo(),
        Some(gate.path.clone()),
    )
    .await;
    let edge = Arc::clone(&e.r.edge);
    assert!(wait_until(T, || edge.fw.state.load().connected).await);
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([{"ip": "1.2.3.4", "expires_at": now() + 600}])),
        )
        .await;
    assert_eq!(st, 200, "{v}");
    let before = edge.allows.list();
    // From this IPv4-only device, an IPv4 IP is a block to lift; an IPv6 one isn't.
    let p = e.probe(&ptr_name("192.0.2.5".parse().unwrap()), 12).await;
    assert_eq!((p.rcode, p.ede()), (3, vec![(15, "cause=firewall".to_owned())]));
    let p = e.probe(&ptr_name("2001:db8::1".parse().unwrap()), 12).await;
    assert_eq!((p.rcode, p.ede()), (0, vec![]));
    // With acks held, any grant made before the refusal would wait here for its ack.
    gate.held.store(0, Ordering::SeqCst);
    gate.hold.send_replace(true);
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([
                {"ip": "1.2.3.4", "expires_at": now() + 1200},
                {"ip": "2001:db8::1", "expires_at": now() + 600},
            ])),
        )
        .await;
    gate.hold.send_replace(false);
    assert_eq!(st, 503, "{v}");
    assert_eq!(
        (&v["error"]["code"], &v["error"]["index"]),
        (&json!("firewall"), &json!(1)),
        "{v}"
    );
    assert_eq!(gate.held.load(Ordering::SeqCst), 0, "a grant reached the helper");
    assert_eq!(edge.allows.list(), before);
    assert!(h.members("picket6").is_empty(), "{:?}", h.members("picket6"));
    e.r.shutdown().await;
}

/// The re-check after a config activation needs a synchronised clock (README §2 Clocks); one it
/// skipped runs once the clock syncs (edge.md §12 "After each config activation").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recheck_skipped_while_the_clock_is_unsynchronised_runs_once_it_syncs() {
    let e = env(
        json!({"self_service": true, "max_duration": "1h"}),
        json!({"interfaces": []}),
        None,
    )
    .await;
    let edge = Arc::clone(&e.r.edge);
    one_dns_allow(&e).await;
    edge.clock.set(false);
    activate_bypass(&e, json!({"self_service": false})).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        edge.allows.list().len(),
        1,
        "no re-check on an unsynchronised clock"
    );
    edge.clock.set(true);
    assert!(
        wait_until(Duration::from_secs(10), || edge.allows.list().is_empty()).await,
        "the skipped re-check ran once the clock synced"
    );
    assert!(wait_until(T, || revoked_by_config(&e)).await);
    e.r.shutdown().await;
}

/// A re-check's revocation holds in memory when `allows.json` can't be written, and the write is
/// retried until it lands (edge.md §12; README §2 Restarts).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rechecks_failed_allows_json_write_holds_in_memory_and_is_retried() {
    let e = env(
        json!({"self_service": true, "max_duration": "1h"}),
        json!({"interfaces": []}),
        None,
    )
    .await;
    let edge = Arc::clone(&e.r.edge);
    one_dns_allow(&e).await;
    // A non-empty directory where allows.json goes: no rename replaces it, not even root's.
    let path = e._d.data.join("allows.json");
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir_all(path.join("x")).unwrap();
    activate_bypass(&e, json!({"self_service": false})).await;
    assert!(
        wait_until(T, || edge.allows.list().is_empty()).await,
        "the revocation holds in memory"
    );
    assert!(wait_until(T, || revoked_by_config(&e)).await);
    assert!(
        udp_q(e.dns(), &Q::new("blocked.example", 1))
            .await
            .ede_codes()
            .contains(&15),
        "queries follow the memory"
    );
    std::fs::remove_dir_all(&path).unwrap();
    let stored = || -> Option<Value> { serde_json::from_slice(&std::fs::read(&path).ok()?).ok() };
    assert!(
        wait_until(T, || stored().is_some_and(|v| v["allows"] == json!([]))).await,
        "the write is retried until it lands: {:?}",
        stored()
    );
    e.r.shutdown().await;
}

/// Neighbour events the re-check task missed (its broadcast channel overflowed) are made up by a
/// full re-check: a device's IP allow still covers the address it gained meanwhile (edge.md §12).
/// On this single-threaded runtime one burst of changes sends every event before the task reads
/// any, so the device's `Gained` is gone when it does.
#[tokio::test(flavor = "current_thread")]
async fn missed_neighbour_events_are_made_up_by_a_full_recheck() {
    use picket_edge::neighbours::Change;
    let h = helperkit::start();
    let e = env(
        json!({"self_service": true, "max_duration": "1h", "ips": true}),
        json!({"interfaces": [{"name": "lo", "mode": "enforce"}], "ack_wait_ms": 1000}),
        Some(h.path.clone()),
    )
    .await;
    let edge = Arc::clone(&e.r.edge);
    assert!(wait_until(T, || edge.fw.state.load().connected).await);
    let a = [0x02, 0, 0, 0, 0, 0x0a];
    let (x, y): (IpAddr, IpAddr) = ("127.0.0.1".parse().unwrap(), "127.0.0.2".parse().unwrap());
    edge.neighbours.apply(&[Change::Upsert { ip: x, mac: a }]);
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([{"ip": "1.2.3.4", "expires_at": now() + 600}])),
        )
        .await;
    assert_eq!(st, 200, "{v}");
    assert!(h.has("picket4", Some("127.0.0.1"), "1.2.3.4"));
    let mut burst = vec![Change::Upsert { ip: y, mac: a }];
    for i in 0..3000u32 {
        burst.push(Change::Upsert {
            ip: IpAddr::from([10, 99, (i >> 8) as u8, i as u8]),
            mac: [0x02, 0, 0, 0, 1, (i % 200) as u8],
        });
    }
    edge.neighbours.apply(&burst);
    assert!(
        wait_until(T, || h.has("picket4", Some("127.0.0.2"), "1.2.3.4")).await,
        "{:?}",
        h.members("picket4")
    );
    e.r.shutdown().await;
}

/// Activates the env's config with `bypass` as the default profile's and `firewall` as is.
async fn activate_with(e: &Env, bypass: Value, firewall: Value) {
    let id = e.core.set_config(&config(&e.up, &e.head, bypass, firewall));
    e.core.changed(&id);
    let edge = Arc::clone(&e.r.edge);
    assert!(wait_until(T, || edge.active().object_id.as_deref() == Some(id.as_str())).await);
}

fn enforce_lo() -> Value {
    json!({"interfaces": [{"name": "lo", "mode": "enforce"}], "ack_wait_ms": 1000})
}

/// An IP allow expanded to an address the device gained holds that address in memory even when
/// `allows.json` can't be written, so a later revocation removes that address's kernel entry
/// too (edge.md §12 re-checks; edge-firewall.md §3).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_expansion_allows_json_cannot_take_is_still_revoked_in_full() {
    use picket_edge::neighbours::Change;
    let h = helperkit::start();
    let e = env(
        json!({"self_service": true, "max_duration": "1h", "ips": true}),
        enforce_lo(),
        Some(h.path.clone()),
    )
    .await;
    let edge = Arc::clone(&e.r.edge);
    assert!(wait_until(T, || edge.fw.state.load().connected).await);
    let a = [0x02, 0, 0, 0, 0, 0x0a];
    let (x, y): (IpAddr, IpAddr) = ("127.0.0.1".parse().unwrap(), "127.0.0.2".parse().unwrap());
    edge.neighbours.apply(&[Change::Upsert { ip: x, mac: a }]);
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([{"ip": "1.2.3.4", "expires_at": now() + 600}])),
        )
        .await;
    assert_eq!(st, 200, "{v}");
    // A non-empty directory where allows.json goes: no rename replaces it, not even root's.
    let path = e._d.data.join("allows.json");
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir_all(path.join("x")).unwrap();
    edge.neighbours.apply(&[Change::Upsert { ip: y, mac: a }]);
    assert!(
        wait_until(T, || h.has("picket4", Some("127.0.0.2"), "1.2.3.4")).await,
        "{:?}",
        h.members("picket4")
    );
    // The profile turns IP allows off: the re-check revokes the allow on every address.
    activate_with(
        &e,
        json!({"self_service": true, "max_duration": "1h", "ips": false}),
        enforce_lo(),
    )
    .await;
    assert!(wait_until(T, || edge.allows.list().is_empty()).await);
    assert!(
        wait_until(T, || !h.has("picket4", Some("127.0.0.1"), "1.2.3.4")
            && !h.has("picket4", Some("127.0.0.2"), "1.2.3.4"))
        .await,
        "the revoked allow's entries stay: {:?}",
        h.members("picket4")
    );
    e.r.shutdown().await;
}

/// A catch-up re-check (here: after the clock syncs) that must both shorten an IP allow and
/// cover an address its device gained meanwhile does both (edge.md §12).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_catch_up_both_shortens_and_expands_an_ip_allow() {
    use picket_edge::neighbours::Change;
    let h = helperkit::start();
    let e = env(
        json!({"self_service": true, "max_duration": "1h", "ips": true}),
        enforce_lo(),
        Some(h.path.clone()),
    )
    .await;
    let edge = Arc::clone(&e.r.edge);
    assert!(wait_until(T, || edge.fw.state.load().connected).await);
    let a = [0x02, 0, 0, 0, 0, 0x0a];
    let (x, y): (IpAddr, IpAddr) = ("127.0.0.1".parse().unwrap(), "127.0.0.2".parse().unwrap());
    edge.neighbours.apply(&[Change::Upsert { ip: x, mac: a }]);
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([{"ip": "1.2.3.4", "expires_at": now() + 3000}])),
        )
        .await;
    assert_eq!(st, 200, "{v}");
    let id = v[0]["allow_id"].as_str().unwrap().to_owned();
    let stored = || edge.allows.list().into_iter().find(|s| s.allow_id == id).unwrap();
    // While the clock is unsynchronised the profile's limit drops and the device gains an
    // address; both re-checks are skipped.
    edge.clock.set(false);
    activate_with(
        &e,
        json!({"self_service": true, "max_duration": "10m", "ips": true}),
        enforce_lo(),
    )
    .await;
    edge.neighbours.apply(&[Change::Upsert { ip: y, mac: a }]);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(stored().addresses, vec!["127.0.0.1".to_owned()]);
    assert!(stored().expires_at.as_second() > now() + 2000);
    edge.clock.set(true);
    assert!(
        wait_until(T, || stored().expires_at.as_second() <= now() + 600
            && stored().addresses.contains(&"127.0.0.2".to_owned()))
        .await,
        "{:?} until {}",
        stored().addresses,
        stored().expires_at
    );
    assert!(
        wait_until(T, || h.has("picket4", Some("127.0.0.2"), "1.2.3.4")).await,
        "{:?}",
        h.members("picket4")
    );
    e.r.shutdown().await;
}

/// Neighbour events the firewall's loop missed (its channel overflowed) are made up from the
/// current neighbour table: an address that moved meanwhile loses the old device's IP-allow
/// entry, so its new owner doesn't get it (edge-firewall.md §1; edge.md §12). On this
/// single-threaded runtime one burst of changes sends every event before the loop reads any.
#[tokio::test(flavor = "current_thread")]
async fn a_move_the_firewall_missed_still_takes_the_old_devices_entries_off() {
    use picket_edge::neighbours::Change;
    let h = helperkit::start();
    let e = env(
        json!({"self_service": true, "max_duration": "1h", "ips": true}),
        enforce_lo(),
        Some(h.path.clone()),
    )
    .await;
    let edge = Arc::clone(&e.r.edge);
    assert!(wait_until(T, || edge.fw.state.load().connected).await);
    let (a, b) = ([0x02, 0, 0, 0, 0, 0x0a], [0x02, 0, 0, 0, 0, 0x0b]);
    let x: IpAddr = "127.0.0.1".parse().unwrap();
    edge.neighbours.apply(&[Change::Upsert { ip: x, mac: a }]);
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([{"ip": "1.2.3.4", "expires_at": now() + 600}])),
        )
        .await;
    assert_eq!(st, 200, "{v}");
    let id = v[0]["allow_id"].as_str().unwrap().to_owned();
    assert!(h.has("picket4", Some("127.0.0.1"), "1.2.3.4"));
    let mut burst = vec![Change::Upsert { ip: x, mac: b }];
    for i in 0..3000u32 {
        burst.push(Change::Upsert {
            ip: IpAddr::from([10, 99, (i >> 8) as u8, i as u8]),
            mac: [0x02, 0, 0, 0, 1, (i % 200) as u8],
        });
    }
    edge.neighbours.apply(&burst);
    assert!(
        wait_until(T, || !h.has("picket4", Some("127.0.0.1"), "1.2.3.4")).await,
        "the new owner kept the old device's allow: {:?}",
        h.members("picket4")
    );
    let stored = edge.allows.list().into_iter().find(|s| s.allow_id == id).unwrap();
    assert!(stored.addresses.is_empty(), "{:?}", stored.addresses);
    e.r.shutdown().await;
}

/// UniFi's local networks never reach Picket's jump (issue #47):
/// the helper reads the `…local_zoned_subnets` set that guards `lo`'s zone→External chain, and
/// the PTR probe and IP allows treat its members as not blocked, scoped by interface and family,
/// while every other destination still counts as blocked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unifi_local_networks_get_no_firewall_block_and_no_ip_allow() {
    use picket_edge::firewall::IpBlock;
    use picket_edge_helper::ipset::{Elem, SetFamily, SetType};
    use picket_edge_helper::iptables::{Family, TableName};
    let h = helperkit::start();
    // `lo` is one of the Internal zone's interfaces here.
    let lo =
        "-A UBIOS_FORWARD_IN_USER -i lo -m comment --comment \"UBIOS zone Internal\" -j UBIOS_LAN_IN_USER\n";
    for (f, fx) in [
        (Family::V4, "filter-block-all-reject.rules"),
        (Family::V6, "filter6-block-all-reject.rules"),
    ] {
        h.b.set_table(f, TableName::Filter, &format!("{}{lo}", helperkit::fx(fx)));
    }
    let net = |s: &str| {
        let (a, l) = s.split_once('/').unwrap();
        (Elem::net(a.parse().unwrap(), l.parse().unwrap()), false)
    };
    let local4 = |nets: &[&str]| {
        let m: Vec<_> = nets.iter().map(|s| net(s)).collect();
        h.b.put_set("UBIOS_local_zoned_subnets", SetType::HashNet, SetFamily::Inet, &m);
    };
    // The NAS VLAN, and a routed network no interface of this host is on.
    local4(&["198.51.100.0/24", "203.0.113.0/26"]);
    h.b.put_set(
        "UBIOS6_local_zoned_subnets",
        SetType::HashNet,
        SetFamily::Inet6,
        &[net("2001:db8:20::/64")],
    );
    let e = env(
        json!({"self_service": true, "max_duration": "1h", "ips": true, "max_active": 1, "rate_per_hour": 1}),
        json!({"interfaces": [{"name": "lo", "mode": "enforce"}], "ack_wait_ms": 1000}),
        Some(h.path.clone()),
    )
    .await;
    let edge = Arc::clone(&e.r.edge);
    let client: IpAddr = "127.0.0.1".parse().unwrap();
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    let block = |s: &str| edge.fw.ip_block(client, &by_addr(client), ip(s));
    let blocked = |s: &str| block(s) == IpBlock::Blocked;
    assert!(
        wait_until(T, || !blocked("198.51.100.10")).await,
        "the helper's local networks reach the edge: {:?}",
        edge.fw.state.load().conditions.local_dst
    );
    for local in ["198.51.100.10", "203.0.113.5"] {
        let p = e.probe(&ptr_name(ip(local)), 12).await;
        assert_eq!(p.rcode, 0, "{local}");
        assert!(p.ede().is_empty(), "{local}: {:?}", p.ede());
        let (st, v) = e
            .ext("PATCH", Some(json!([{"ip": local, "expires_at": now() + 600}])))
            .await;
        assert_eq!(st, 409, "{local}: {v}");
        assert_eq!(v["error"]["code"], "not_blocked", "{v}");
    }
    assert!(edge.allows.list().is_empty());
    assert!(h.members("picket4").is_empty(), "{:?}", h.members("picket4"));
    // IPv6 has its own set; an IPv4 member doesn't make the same bits local in IPv6. (This
    // IPv4-only device has no IPv6 address an allow could pair a non-local one with.)
    assert_eq!(block("2001:db8:20::10"), IpBlock::Open);
    assert_eq!(block("2001:db8:99::10"), IpBlock::NoAddress);
    // Outside the set (the WAN side, or the rest of a routed /24): blocked, and allowable with the
    // one allow the limits leave (the refusals above spent none of them).
    assert!(blocked("203.0.113.70"));
    let p = e.probe(&ptr_name(ip("192.0.2.5")), 12).await;
    assert_eq!(p.rcode, 3);
    assert_eq!(p.ede(), vec![(15, "cause=firewall".to_owned())]);
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([{"ip": "192.0.2.5", "expires_at": now() + 600}])),
        )
        .await;
    assert_eq!(st, 200, "{v}");
    assert!(h.has("picket4", Some("127.0.0.1"), "192.0.2.5"));
    // A network edit on the gateway shows at the helper's next pass.
    local4(&["203.0.113.0/26"]);
    assert!(
        wait_until(T, || blocked("198.51.100.10")).await,
        "the NAS VLAN left UniFi's local networks"
    );
    assert!(!blocked("203.0.113.5"));
    // A heartbeat's status poll applies the conditions it brings and keeps them.
    local4(&["198.51.100.0/24"]);
    let _ = edge.fw.snapshot().await;
    assert!(
        wait_until(T, || !blocked("198.51.100.10")).await,
        "{:?}",
        edge.fw.state.load().conditions.local_dst
    );
    for _ in 0..3 {
        let _ = edge.fw.snapshot().await;
        assert!(!blocked("198.51.100.10"));
    }
    local4(&["203.0.113.0/26"]);
    assert!(wait_until(T, || blocked("198.51.100.10")).await);
    // A set the helper can't fully read is not used at all.
    h.b.put_set(
        "UBIOS_local_zoned_subnets",
        SetType::HashNet,
        SetFamily::Inet,
        &[net("203.0.113.0/24"), (net("203.0.113.64/26").0, true)],
    );
    assert!(wait_until(T, || blocked("203.0.113.5")).await);
    // The snapshot counts only while the helper is connected.
    local4(&["203.0.113.0/26"]);
    assert!(wait_until(T, || !blocked("203.0.113.5")).await);
    let mut st = picket_edge::firewall::HelperState::clone(&edge.fw.state.load());
    st.connected = false;
    edge.fw.state.store(Arc::new(st));
    assert!(blocked("203.0.113.5"));
    e.r.shutdown().await;
}

/// Response-stage temporary allow sets `temp_allowed: true` on the logged `q` record (#260 / #153
/// §4), while normal allows omit it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn response_stage_temp_allow_sets_temp_allowed_on_query_log() {
    let up = FakeUpstream::plain(|m: &Msg, _q: &[u8]| match m.qname.as_str() {
        "alias.example" => Act::Answer(Ans::records(vec![
            cname("alias.example", "blocked.example", 300),
            a("blocked.example", "93.184.216.34", 300),
        ])),
        _ => Act::Answer(Ans::records(vec![a(&m.qname, "93.184.216.34", 300)])),
    })
    .await;
    let core = MockCore::start().await;
    let signer = CsrSigner::new(&[SNI, &format!("*.{SNI}")], &[], (2026, 1, 1));
    core.with(|s| s.csr_signer = Some(signer.clone()));
    let b = build_bundle("b", &["||blocked.example^"], None);
    let head = publish(&core, &b.head, &b.blobs);
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let id = core.set_config(&config(
        &up,
        &head,
        json!({"self_service": true, "max_duration": "1h", "max_active": 10, "rate_per_hour": 10}),
        json!({}),
    ));
    let r = service::start(
        Options {
            config: Some(d.config.clone()),
            data_dir: Some(d.data.clone()),
            runtime_dir: d.run.clone(),
        },
        tuning(&d, d.run.join("no-helper.sock")),
        |_| {},
    )
    .await
    .unwrap();
    let edge = Arc::clone(&r.edge);
    assert!(
        wait_until(T, || edge.active().object_id.as_deref() == Some(id.as_str())
            && !edge.dns.listeners.local_addrs("lan-dns").is_empty()
            && edge.dns.certs.slot("lan-doh").is_some_and(|s| s.has_cert())
            && !edge.dns.listeners.local_addrs("lan-doh").is_empty())
        .await
    );
    let e = Env {
        core,
        up,
        r,
        ca: signer.ca_cert_pem.clone(),
        head,
        _d: d,
    };

    // 1. Query blocked.example directly so the recent-blocks ring has a block_id for it.
    let m = udp_q(e.dns(), &Q::new("blocked.example", 1)).await;
    assert_eq!(m.rcode, 0);
    assert!(m.ede_codes().contains(&15));
    let bid = block_id(&m);

    // 2. Create a DNS temporary allow for blocked.example.
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([{"block_id": bid, "expires_at": now() + 600}])),
        )
        .await;
    assert_eq!(st, 200, "{v}");

    // 3. Query alias.example -> CNAME blocked.example: allowed at response stage via temp allow!
    let m = udp_q(e.dns(), &Q::new("alias.example", 1)).await;
    assert_eq!(m.rcode, 0);
    assert!(
        m.ede().is_empty(),
        "allowed via response temp allow: {:?}",
        m.ede()
    );

    // 4. Query clean.example: normal allow, no temp_allowed.
    let m = udp_q(e.dns(), &Q::new("clean.example", 1)).await;
    assert_eq!(m.rcode, 0);

    assert!(
        wait_until(T, || {
            e.core.with(|s| {
                s.logs
                    .iter()
                    .any(|l| l["t"] == "q" && l["qname"] == "alias.example")
                    && s.logs
                        .iter()
                        .any(|l| l["t"] == "q" && l["qname"] == "clean.example")
            })
        })
        .await
    );
    let q_alias = e.core.with(|s| {
        s.logs
            .iter()
            .find(|l| l["t"] == "q" && l["qname"] == "alias.example")
            .cloned()
            .unwrap()
    });
    assert_eq!(q_alias["decision"], "allow", "{q_alias}");
    assert_eq!(q_alias["temp_allowed"], true, "{q_alias}");
    assert!(q_alias.get("reason").is_none_or(Value::is_null), "{q_alias}");

    let q_clean = e.core.with(|s| {
        s.logs
            .iter()
            .find(|l| l["t"] == "q" && l["qname"] == "clean.example")
            .cloned()
            .unwrap()
    });
    assert!(q_clean.get("temp_allowed").is_none(), "{q_clean}");
    e.r.shutdown().await;
}
