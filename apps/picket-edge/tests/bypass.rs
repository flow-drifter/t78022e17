//! Temporary allows, the bypass API and the recent-blocks ring (edge.md §12; api.md §6;
//! browser-extension.md §3; build-and-test.md §5 "Temporary allows", "Bypass scope"): the
//! extension's DoH probes, DNS allows by block id with every limit, persistence in
//! `allows.json`, revocation by the extension and by core, the browser protections, and IP allows
//! through the real helper engine (with the PTR probe).

use crate::helperkit;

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

use crate::bundlekit::*;
use crate::dnsh::*;
use crate::support::{CsrSigner, Dirs, MockCore, dirs, wait_until, write_edge_json};
use picket_api::time::Timestamp;
use picket_edge::edge::Edge;
use picket_edge::service::{self, Options, Running, Tuning};

const T: Duration = Duration::from_secs(30);
const SNI: &str = "dns.home.arpa";

/// Neighbour changes on the simulated LAN.
fn on_lan(changes: &[picket_edge::neighbours::Change]) -> Vec<(picket_edge::neighbours::Change, u32)> {
    changes.iter().map(|c| (*c, picket_edge::testkit::LINK)).collect()
}

fn tuning(d: &Dirs, socket: PathBuf) -> Tuning {
    let mut t = crate::support::simulated_tuning(&d.data);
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

fn config(up: &FakeUpstream, head: &str, bypass: Value, enforce_ack_ms: Option<u32>) -> Value {
    let mut cfg = json!({
        "edge": {"id": "e-01", "name": "test-edge"},
        "listeners": [
            {"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"},
            {"id": "lan-doh", "proto": "doh", "bind": "127.0.0.1:0", "name": SNI},
        ],
        "lan": "default",
        "profiles": {"default": {"upstream_group": "g", "block": ["b"], "temporary_allows": bypass,
            "block_response": {"type": "null_ip", "ttl": 10}}},
        "upstreams": {"up1": plain_upstream(up, "udp")},
        "upstream_groups": {"g": {"upstreams": ["up1"], "strategy": "failover"}},
        "bundles": {"b": head},
        "logging": {"spool_after_s": 1},
    });
    if let Some(ack_wait_ms) = enforce_ack_ms {
        cfg["unifi"] =
            json!({"networks": [{"network": picket_edge::testkit::NETWORK, "destination": "enforce"}]});
        cfg["firewall"] = json!({"ack_wait_ms": ack_wait_ms});
    }
    cfg
}

struct Env {
    core: MockCore,
    up: FakeUpstream,
    r: Running,
    ca: String,
    head: String,
    _d: Dirs,
}

async fn env(bypass: Value, enforce_ack_ms: Option<u32>, socket: Option<PathBuf>) -> Env {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let signer = CsrSigner::new(&[SNI, &format!("*.{SNI}")], (2026, 1, 1));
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
    let id = core.set_config(&config(&up, &head, bypass, enforce_ack_ms));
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
    let enforced = enforce_ack_ms.is_some();
    assert!(
        wait_until(T, || crate::support::live(&edge, id.as_str())
            && !edge.dns.listeners.local_addrs("lan-dns").is_empty()
            && edge.dns.certs.slot("lan-doh").is_some_and(|s| s.has_cert())
            && !edge.dns.listeners.local_addrs("lan-doh").is_empty()
            && edge.dns.interfaces.has_fresh_complete_local_table()
            && (!enforced
                || edge.fw.view().modes.get("lo")
                    == Some(&picket_api::edge_config::FwMode::Enforce)))
        .await,
        "config live, listeners bound, interface inventory ready"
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

/// Until the helper can take an IP allow: the fast connection, which sends its entry, is up, and
/// the edge's first `apply` has made the set it goes in. `connected` alone comes before that
/// `apply`, and the helper refuses the entry (`no_set`) until then.
async fn helper_takes_allows(edge: &Edge) {
    assert!(
        wait_until(T, || {
            let st = edge.fw.state.load();
            st.connected && st.apply_error.is_none() && edge.fw.helper_grant_ready()
        })
        .await,
        "helper connected and firewall policy applied: {:?}",
        edge.fw.state.load()
    );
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
        self.api_path(method, "/v1/temporary-allows", body, headers).await
    }
    async fn api_path(
        &self,
        method: &str,
        path: &str,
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
            .uri(format!("https://{SNI}{path}"));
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_ring_answers_probes_and_dns_allows_follow_every_limit() {
    let e = env(
        json!({"self_service": true, "max_duration": "1h", "ips": false}),
        None,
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
    // Multiple active allows and repeated re-times succeed.
    let b2 = block_id(&udp_q(e.dns(), &Q::new("block2.example", 1)).await);
    let b3 = block_id(&udp_q(e.dns(), &Q::new("block3.example", 1)).await);
    let (st, _) = e
        .ext(
            "PATCH",
            Some(json!([{"block_id": b2, "expires_at": now() + 600}])),
        )
        .await;
    assert_eq!(st, 200);
    let (st, _) = e
        .ext(
            "PATCH",
            Some(json!([{"block_id": b3, "expires_at": now() + 600}])),
        )
        .await;
    assert_eq!(st, 200);
    let (st, _) = e
        .ext(
            "PATCH",
            Some(json!([{"allow_id": allow_id, "expires_at": now() + 900}])),
        )
        .await;
    assert_eq!(st, 200);
    let (st, _) = e
        .ext(
            "PATCH",
            Some(json!([{"allow_id": allow_id, "expires_at": now() + 800}])),
        )
        .await;
    assert_eq!(st, 200);
    // A past expiry revokes (always allowed); PUT [] revokes the rest.
    let (st, v) = e
        .ext("PATCH", Some(json!([{"allow_id": allow_id, "expires_at": 1}])))
        .await;
    assert_eq!(st, 200);
    assert_eq!(v.as_array().unwrap().len(), 2);
    let (st, v) = e.ext("PUT", Some(json!([]))).await;
    assert_eq!((st, v), (200, json!([])));
    assert!(
        wait_until(T, || e
            .allow_records()
            .iter()
            .filter(|r| r["action"] == "revoked")
            .count()
            == 3)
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
    let mut cfg = config(&e.up, &e.head, bypass, None);
    cfg["profiles"]["default"]["block_response"] = json!({"type": "nxdomain", "ttl": ttl});
    let id = e.core.set_config(&cfg);
    e.core.changed(&id);
    let edge = Arc::clone(&e.r.edge);
    assert!(wait_until(T, || crate::support::live(&edge, id.as_str())).await);
}

/// A browser may still hold an earlier block answer for the name with a longer hold than the
/// latest one (here the block TTL dropped from 600 s to 10 s): the longest hold governs both the
/// minimum and the countdown.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_earlier_block_with_a_longer_hold_governs_a_dns_allow() {
    let e = env(json!({"self_service": false}), None, None).await;
    let bypass = json!({"self_service": true, "max_duration": "1h"});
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
    let e = env(json!({"self_service": false}), None, None).await;
    // A fresh 600 s block under a 5 min maximum: the grant would be shortened to 300 s.
    with_block_ttl_600(&e, json!({"self_service": true, "max_duration": "5m"})).await;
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
    assert!(!msg.contains("  "), "{msg}");
    assert!(
        msg.contains("ask again in") && msg.contains("max_duration"),
        "{msg}"
    );
    assert_eq!(e.ext("GET", None).await, (200, json!([])), "nothing recorded");

    // Under a 1 h maximum, a short request is refused too, saying how long it needs.
    with_block_ttl_600(&e, json!({"self_service": true, "max_duration": "1h"})).await;
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([{"block_id": bid, "expires_at": now() + 300}])),
        )
        .await;
    assert_eq!(st, 403, "{v}");
    assert_eq!(v["error"]["code"], "too_short");
    let msg = v["error"]["message"].as_str().unwrap();
    assert!(!msg.contains("  "), "{msg}");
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
    let e = env(json!({"self_service": false}), None, None).await;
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
        None,
    );
    cfg["upstreams"] = json!({"up1": plain_upstream(&e.up, "udp")});
    let id = e.core.set_config(&cfg);
    e.core.changed(&id);
    let edge = Arc::clone(&e.r.edge);
    assert!(wait_until(T, || crate::support::live(&edge, id.as_str())).await);
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([{"block_id": bid, "expires_at": now() + 600}])),
        )
        .await;
    assert_eq!(st, 200, "{v}");
    let allow_id = v[0]["allow_id"].as_str().unwrap().to_owned();
    // A below-floor edge receives a withdrawal, with no policy to activate.
    let withdrawal = picket_api::ids::canonical_json(&json!({
        "config": null, "release": null,
        "requests": {"install_now": null, "revoked_allows": {
            "id": "00112233445566ff", "allows": [allow_id, "a-unknown"]
        }}
    }));
    let etag = picket_api::ids::object_id(&withdrawal);
    e.core.with(|s| s.config = Some(withdrawal));
    e.core.changed(&etag);
    assert!(
        wait_until(T, || edge.state.get().applied.revoked_allows.as_deref()
            == Some("00112233445566ff"))
        .await
    );
    assert!(edge.allows.list().is_empty());
    assert_eq!(edge.active().object_id.as_deref(), Some(id.as_str()));
    assert!(
        wait_until(T, || e.core.with(|s| s.heartbeats.iter().any(|h| h
            .applied
            .revoked_allows
            .as_deref()
            == Some("00112233445566ff"))))
        .await
    );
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
/// `applied.grants` where the policy forbids it or no MAC names the device; one past its expiry is
/// left alone; a made grant is never made again, even after it is revoked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn core_grants_are_made_once_and_refusals_are_reported() {
    let e = env(json!({"self_service": true, "max_duration": "1h"}), None, None).await;
    let blocked = udp_q(e.dns(), &Q::new("blocked.example", 1)).await;
    assert_eq!(blocked.answers[0].3, vec![0, 0, 0, 0], "blocked first");
    let grant = |id: &str, target: &str, profile: &str, device: Option<&str>, expires: i64| {
        let mut g = json!({"id": id, "source_addr": "127.0.0.1", "target": target, "subdomains": false,
            "block_id": "k3j9q2", "profile": profile, "block_time": now() - 30, "expires_at": expires, "duration_s": 7200});
        if let Some(d) = device {
            g["device"] = json!(d);
        }
        g
    };
    let mut cfg = config(
        &e.up,
        &e.head,
        json!({"self_service": true, "max_duration": "1h"}),
        None,
    );
    let self_mac =
        picket_edge::neighbours::format_mac(&picket_edge::testkit::mac("127.0.0.1".parse().unwrap()));
    cfg["granted_allows"] = json!([
        grant(
            "g-000000000001",
            "blocked.example",
            "default",
            Some(self_mac.as_str()),
            now() + 7200
        ),
        grant(
            "g-000000000002",
            "block2.example",
            "missing-profile",
            Some(self_mac.as_str()),
            now() + 600
        ),
        grant(
            "g-000000000003",
            "block3.example",
            "default",
            Some("someone-else"),
            now() + 600
        ),
        grant(
            "g-000000000004",
            "block4.example",
            "default",
            Some(self_mac.as_str()),
            now() - 1
        ),
        grant("g-000000000005", "block4.example", "default", None, now() + 600),
    ]);
    let id = e.core.set_config(&cfg);
    e.core.changed(&id);
    let edge = Arc::clone(&e.r.edge);
    assert!(
        wait_until(T, || edge.state.get().applied.grants.len() == 4).await,
        "{:?}",
        edge.state.get().applied.grants
    );
    let grants = edge.state.get().applied.grants.clone();
    assert_eq!(grants["g-000000000001"], "made");
    assert_eq!(grants["g-000000000002"], "bypass_off");
    assert_eq!(grants["g-000000000003"], "unknown_device");
    assert_eq!(grants["g-000000000005"], "unknown_device");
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

/// A grant for a device that is away stays as core sent it and is made when the device is back, with
/// the end it was asked for. One that core withdraws meanwhile is never made.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_core_grant_waits_for_a_device_that_is_away() {
    use picket_edge::neighbours::{Change, format_mac};
    let e = env(json!({"self_service": true, "max_duration": "1h"}), None, None).await;
    let edge = Arc::clone(&e.r.edge);
    let mac_of = |ip: &str| picket_edge::testkit::mac(ip.parse().unwrap());
    let end = now() + 600;
    let grant = |id: &str, ip: &str| {
        json!({"id": id, "source_addr": ip, "target": "blocked.example", "subdomains": false,
            "block_id": "k3j9q2", "profile": "default", "block_time": end - 630,
            "device": format_mac(&mac_of(ip)), "expires_at": end, "duration_s": 600})
    };
    let waits = grant("g-000000000001", "127.0.0.1");
    let withdrawn = grant("g-000000000002", "127.0.0.1");
    let quiet: IpAddr = "127.0.0.1".parse().unwrap();
    edge.neighbours.apply_on(&on_lan(&[Change::Remove { ip: quiet }]));
    // The present device's grant is judged in the same call as the others.
    let send = async |grants: Value, present: &str| {
        let bypass = json!({"self_service": true, "max_duration": "1h"});
        let mut cfg = config(&e.up, &e.head, bypass, None);
        cfg["granted_allows"] = grants;
        let id = e.core.set_config(&cfg);
        e.core.changed(&id);
        let made = || edge.state.get().applied.grants.get(present).map(String::as_str) == Some("made");
        assert!(wait_until(T, made).await, "{:?}", edge.state.get().applied.grants);
        edge.state.get().applied.grants.clone()
    };
    let present = grant("g-000000000003", "127.0.0.2");
    let applied = send(json!([waits, withdrawn, present]), "g-000000000003").await;
    assert_eq!(applied.len(), 1, "both wait: {applied:?}");
    // Withdrawn before the device is back.
    let applied = send(
        json!([waits, grant("g-000000000005", "127.0.0.4")]),
        "g-000000000005",
    )
    .await;
    assert_eq!(applied.len(), 1, "it still waits: {applied:?}");
    // Core can't be asked while the device comes back: the grant may be withdrawn by now. The first
    // round of these has ended once the second one asks.
    e.core.with(|s| s.config_unavailable = true);
    edge.neighbours.apply_on(&on_lan(&[Change::Upsert {
        ip: quiet,
        mac: mac_of("127.0.0.1"),
    }]));
    for _ in 0..2 {
        let before = e.core.with(|s| s.fetches.len());
        edge.fetch_now.notify_one();
        assert!(wait_until(T, || e.core.with(|s| s.fetches.len()) > before).await);
    }
    let applied = edge.state.get().applied.grants.clone();
    assert!(!applied.contains_key("g-000000000001"), "{applied:?}");
    e.core.with(|s| s.config_unavailable = false);
    let applied = send(
        json!([waits, grant("g-000000000004", "127.0.0.3")]),
        "g-000000000004",
    )
    .await;
    assert_eq!(applied["g-000000000001"], "made");
    let own = format_mac(&mac_of("127.0.0.1"));
    let allows = edge.allows.list();
    let made: Vec<_> = allows.iter().filter(|a| a.device == own).collect();
    assert_eq!(made.len(), 1, "{made:?}");
    assert_eq!(
        (made[0].allow_id.as_str(), made[0].expires_at.as_second()),
        ("g-000000000001", end)
    );
    e.r.shutdown().await;
}

/// #2476: core judged a grant by a config that the edge can't activate yet. The policy that runs refuses
/// or shortens it, so it stays open until the new config runs, and ends at its expiry if none does.
/// Revocations and flushes don't wait (#154).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_grant_waits_for_the_config_that_permits_it() {
    let short = json!({"self_service": true, "max_duration": "10m"});
    for old in [json!({"self_service": false}), short] {
        let e = env(old.clone(), None, None).await;
        let edge = Arc::clone(&e.r.edge);
        let self_mac =
            picket_edge::neighbours::format_mac(&picket_edge::testkit::mac("127.0.0.1".parse().unwrap()));
        let grant = |id: &str, target: &str, expires: i64| {
            json!({"id": id, "source_addr": "127.0.0.1", "target": target, "subdomains": false,
                "block_id": "k3j9q2", "profile": "default", "block_time": now() - 30,
                "expires_at": expires, "duration_s": 7200, "device": self_mac})
        };
        let permits = json!({"self_service": true, "max_duration": "2h"});
        let mut cfg = config(&e.up, &e.head, permits, None);
        let expires = now() + 3600;
        let mut grants = vec![grant("g-000000002476", "blocked.example", expires)];
        if old["self_service"] == false {
            grants.push(grant("g-000000002477", "block2.example", now() + 2));
        }
        cfg["granted_allows"] = json!(grants);
        cfg["revoked_allows"] = json!({"id": "00112233445566ff", "allows": ["g-000000000001"]});
        cfg["flush"] = json!({"dns": "00112233445566aa", "lookups": {}});
        // The edge learns of the config, but core can't serve it.
        e.core.with(|s| s.config_unavailable = true);
        let id = e.core.set_config(&cfg);
        let config_id = e.core.config_id();
        let body = e.core.with(|s| {
            s.config_unavailable = false;
            s.by_id.remove(&config_id).unwrap()
        });
        e.core.changed(&id);
        let applied = || edge.state.get().applied.clone();
        assert!(
            wait_until(T, || applied().revoked_allows.as_deref()
                == Some("00112233445566ff")
                && applied().flush_dns.as_deref() == Some("00112233445566aa"))
            .await
        );
        // The requests above and the grants are recorded in one write.
        assert!(applied().grants.is_empty(), "{old}: {:?}", applied().grants);
        assert!(edge.allows.list().is_empty(), "{old}");
        assert!(wait_until(T, || now() > expires - 3598).await);

        e.core.with(|s| s.by_id.insert(config_id, body));
        e.core.changed(&id);
        assert!(
            wait_until(T, || !applied().grants.is_empty()).await,
            "{old}: made once its config runs"
        );
        assert_eq!(
            applied().grants,
            [("g-000000002476".to_owned(), "made".to_owned())].into(),
            "{old}: the expired one ended"
        );
        let list = edge.allows.list();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].expires_at.as_second(), expires, "{old}: not shortened");
        e.r.shutdown().await;
    }
}

/// A grant made from one object and then dropped by a later one whose profile no longer permits
/// temporary allows (core refused the grant meanwhile, #1433): the edge does not make it again,
/// stops reporting it in `applied.grants`, and its re-check after activating that object ends the
/// allow `via: config`, so the block applies again. Core relies on this when it reconciles the
/// refused grant to `made` from the gateway's report.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_core_grant_dropped_by_a_policy_change_is_revoked_by_the_config_recheck() {
    let e = env(json!({"self_service": true, "max_duration": "1h"}), None, None).await;
    let edge = Arc::clone(&e.r.edge);
    let self_mac =
        picket_edge::neighbours::format_mac(&picket_edge::testkit::mac("127.0.0.1".parse().unwrap()));
    let mut cfg = config(
        &e.up,
        &e.head,
        json!({"self_service": true, "max_duration": "1h"}),
        None,
    );
    cfg["granted_allows"] = json!([{"id": "g-000000001433", "source_addr": "127.0.0.1",
        "target": "blocked.example", "subdomains": false, "block_id": "k3j9q2", "profile": "default",
        "block_time": now() - 30, "expires_at": now() + 600, "duration_s": 600, "device": self_mac}]);
    let id = e.core.set_config(&cfg);
    e.core.changed(&id);
    assert!(
        wait_until(T, || edge.state.get().applied.grants.get("g-000000001433")
            == Some(&"made".to_owned()))
        .await
    );
    assert_eq!(edge.allows.list().len(), 1);
    let m = udp_q(e.dns(), &Q::new("blocked.example", 1)).await;
    assert_eq!(m.answers[0].3, vec![93, 184, 216, 34], "the allow is in force");

    // The next object: core refused the grant (no longer listed) and the profile turned
    // temporary allows off.
    let mut off = config(&e.up, &e.head, json!({"self_service": false}), None);
    off["granted_allows"] = json!([]);
    let id = e.core.set_config(&off);
    e.core.changed(&id);
    assert!(
        wait_until(T, || e.allow_records().iter().any(|r| r["action"] == "revoked"
            && r["via"] == "config"
            && r["allow_id"] == "g-000000001433"))
        .await,
        "{:#?}",
        e.allow_records()
    );
    assert!(edge.allows.list().is_empty());
    assert!(wait_until(T, || edge.state.get().applied.grants.is_empty()).await);
    let blocked = udp_q(e.dns(), &Q::new("blocked.example", 1)).await;
    assert_eq!(blocked.answers[0].3, vec![0, 0, 0, 0], "blocked again");
    let created = e
        .allow_records()
        .iter()
        .filter(|r| r["action"] == "created" && r["allow_id"] == "g-000000001433")
        .count();
    assert_eq!(created, 1, "made once");
    e.r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ip_allows_go_through_the_firewall_and_the_ptr_probe_sees_them() {
    let h = helperkit::start();
    let e = env(
        json!({"self_service": true, "max_duration": "1h", "ips": true}),
        Some(1000),
        Some(h.path.clone()),
    )
    .await;
    let edge = Arc::clone(&e.r.edge);
    helper_takes_allows(&edge).await;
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
        h.has("picket4-lo", Some("127.0.0.1"), "1.2.3.4"),
        "{:?}",
        h.members("picket4-lo")
    );
    let t = h
        .members("picket4-lo")
        .into_iter()
        .find(|(_, d, _)| *d == Some("1.2.3.4".parse().unwrap()))
        .and_then(|(_, _, t)| t)
        .unwrap();
    assert!((590..=600).contains(&t), "timeout = the allow's duration: {t}");
    let p = e.probe("4.3.2.1.in-addr.arpa", 12).await;
    assert_eq!(p.rcode, 0, "not blocked any more");
    assert!(p.ede().is_empty());
    // Not blocked: the edge itself.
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
        wait_until(T, || !h.has("picket4-lo", Some("127.0.0.1"), "1.2.3.4")).await,
        "{:?}",
        h.members("picket4-lo")
    );
    // The gateway's own command revokes one too, once.
    let allow = json!([{"ip": "1.2.3.4", "expires_at": now() + 600}]);
    let (_, v) = e.ext("PATCH", Some(allow.clone())).await;
    let id = v[0]["allow_id"].clone();
    let revoke = || {
        edge.admin
            .call(Arc::clone(&edge), "allows.revoke", json!({"id": id}))
    };
    assert_eq!(revoke().await.unwrap(), json!({"revoked": id}));
    assert!(wait_until(T, || !h.has("picket4-lo", Some("127.0.0.1"), "1.2.3.4")).await);
    assert_eq!(revoke().await.unwrap_err().code, "not_found");
    // An allow that can't be stored is refused, and the entry the helper took for it goes. (A
    // non-empty directory is where allows.json goes: no rename replaces it.)
    let path = e._d.data.join("allows.json");
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir_all(path.join("x")).unwrap();
    let (st, v) = e.ext("PATCH", Some(allow)).await;
    assert_eq!((st, &v["error"]["code"]), (503, &json!("storage")), "{v}");
    assert!(edge.allows.list().is_empty());
    assert!(wait_until(T, || !h.has("picket4-lo", Some("127.0.0.1"), "1.2.3.4")).await);
    e.r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ip_allow_the_helper_can_not_take_is_refused_with_503_and_not_recorded() {
    let d = dirs();
    let e = env(
        json!({"self_service": true, "max_duration": "1h", "ips": true}),
        Some(100),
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
        json!({"self_service": true, "max_duration": "1h", "ips": false}),
        None,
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
    let a1 = v
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["target"] == "blocked.example")
        .unwrap()["allow_id"]
        .as_str()
        .unwrap()
        .to_owned();
    // Duplicate identical revocations in one batch succeed once alongside new creates.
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
    assert_eq!(st, 200, "{v}");
    assert_eq!(
        e.r.edge.allows.list().len(),
        3,
        "a1 revoked once, b3 and b4 added"
    );
    let a2 = v
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["target"] == "block2.example")
        .unwrap()["allow_id"]
        .as_str()
        .unwrap()
        .to_owned();
    // The same allow named twice with different expiries: refused, naming the second entry.
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([
                {"allow_id": a2, "expires_at": end},
                {"block_id": b2, "expires_at": 1},
            ])),
        )
        .await;
    assert_eq!(st, 400, "{v}");
    assert_eq!(v["error"]["index"], 1);
    // Clean up b3/b4 so the remainder of the test runs with 2 active allows as expected.
    let _ = e.ext("PUT", Some(json!([]))).await;
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([{"block_id": b1, "expires_at": end}, {"block_id": b2, "expires_at": end}])),
        )
        .await;
    assert_eq!(st, 200);
    let a1 = v
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["target"] == "blocked.example")
        .unwrap()["allow_id"]
        .as_str()
        .unwrap()
        .to_owned();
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
    let e = env(
        json!({"self_service": true, "max_duration": "1h", "ips": true}),
        Some(1000),
        Some(h.path.clone()),
    )
    .await;
    let edge = Arc::clone(&e.r.edge);
    helper_takes_allows(&edge).await;
    let timeout_of = |ip: &str| {
        h.members("picket4-lo")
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
    // Extend one, shorten the other, then an entry this IPv4-only device can't be blocked from
    // (it has no IPv6 address to pair it with): 409 at that entry, and nothing changes.
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([
                {"ip": "1.2.3.4", "expires_at": now() + 1200},
                {"ip": "5.6.7.8", "expires_at": now() + 60},
                {"ip": "2001:db8::1", "expires_at": now() + 600},
            ])),
        )
        .await;
    assert_eq!((st, &v["error"]["index"]), (409, &json!(2)), "{v}");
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
        None,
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
        None,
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
        Some(100),
        Some(sock.clone()),
    )
    .await;
    let edge = Arc::clone(&e.r.edge);
    helper_takes_allows(&edge).await;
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
        wait_until(T, || edge
            .fw
            .ip_blocked(&["127.0.0.1".parse().unwrap()], "1.2.3.4".parse().unwrap()))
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
        Some(1000),
        Some(h.path.clone()),
    )
    .await;
    let edge = Arc::clone(&e.r.edge);
    helper_takes_allows(&edge).await;
    let (a, b) = ([0x02, 0, 0, 0, 1, 0x0a], [0x02, 0, 0, 0, 1, 0x0b]);
    let (x, y): (IpAddr, IpAddr) = ("127.0.0.1".parse().unwrap(), "127.0.0.2".parse().unwrap());
    // Device a keeps another address throughout: one left with none loses the allow itself.
    let z: IpAddr = "127.0.0.3".parse().unwrap();
    edge.neighbours.apply_on(&on_lan(&[
        Change::Upsert { ip: x, mac: a },
        Change::Upsert { ip: z, mac: a },
    ]));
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
    assert!(h.has("picket4-lo", Some("127.0.0.1"), "1.2.3.4"));
    // A DNS answer to device a too: its grant is the firewall's own per-device state, which only
    // the firewall's neighbour task carries to a's new address below, so seeing it there marks
    // that task's handling of the change as done (the bypass re-check handles the IP allow).
    udp_q(e.dns(), &Q::new("ok.example", 1)).await;
    assert!(
        wait_until(T, || h.has("picket4-lo", Some("127.0.0.1"), "93.184.216.34")).await,
        "{:?}",
        h.members("picket4-lo")
    );
    // The address moves to device b: a's allow and grant stop covering it.
    edge.neighbours
        .apply_on(&on_lan(&[Change::Upsert { ip: x, mac: b }]));
    assert!(
        wait_until(T, || !h.has("picket4-lo", Some("127.0.0.1"), "1.2.3.4")
            && !h.has("picket4-lo", Some("127.0.0.1"), "93.184.216.34")
            && stored().addresses == ["127.0.0.3"])
        .await,
        "{:?} {:?}",
        h.members("picket4-lo"),
        stored().addresses
    );
    // Device a gains another address: its allow and grant cover that one, and b's stays out.
    edge.neighbours
        .apply_on(&on_lan(&[Change::Upsert { ip: y, mac: a }]));
    // The synchronisation point for the checks below is each of the change's two handlers having
    // finished, shown by its positive effect alone (never by the absence of b's entries, which
    // would wait a regression out): the bypass re-check's entry for a's new address and its
    // stored allow listing that address — it grants new entries, and waits for the helper's acks,
    // before it stores them — and the firewall's backfill of a's grant to that address. b's
    // address holding a's allow or grant after that is the regression this test guards
    // (edge-firewall.md §1), not a lag: the fixed 500 ms sleep this replaces failed on a slow
    // runner whose store write (two fsyncs) took longer.
    assert!(
        wait_until(T, || h.has("picket4-lo", Some("127.0.0.2"), "1.2.3.4")
            && h.has("picket4-lo", Some("127.0.0.2"), "93.184.216.34")
            && stored().addresses.iter().any(|s| s == "127.0.0.2"))
        .await,
        "a's new address isn't covered: {:?} {:?}",
        h.members("picket4-lo"),
        stored().addresses
    );
    assert!(
        !h.has("picket4-lo", Some("127.0.0.1"), "1.2.3.4")
            && !h.has("picket4-lo", Some("127.0.0.1"), "93.184.216.34"),
        "b got a's allow back: {:?}",
        h.members("picket4-lo")
    );
    let mut addresses = stored().addresses;
    addresses.sort();
    assert_eq!(addresses, ["127.0.0.2", "127.0.0.3"]);
    e.r.shutdown().await;
}

/// The real helper behind a socket of its own that holds back `ensure` acks while `hold` is set
/// (the requests go through at once, so the entries reach the helper; only the edge's wait for
/// the ack is stretched). `held` counts the acks it held back.
struct AckGate {
    path: PathBuf,
    hold: tokio::sync::watch::Sender<bool>,
    held: Arc<std::sync::atomic::AtomicUsize>,
}

fn ack_gate(upstream: PathBuf, path: PathBuf) -> AckGate {
    use futures_util::{SinkExt, StreamExt};
    use picket_api::helper::{Frame, kind};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio_util::codec::{Framed, LengthDelimitedCodec};
    let l = tokio::net::UnixListener::bind(&path).unwrap();
    let (hold, _) = tokio::sync::watch::channel(false);
    let held = Arc::new(AtomicUsize::new(0));
    let (hold2, held2) = (hold.clone(), Arc::clone(&held));
    tokio::spawn(async move {
        while let Ok((sock, _)) = l.accept().await {
            let up = tokio::net::UnixStream::connect(&upstream).await.unwrap();
            let (mut csink, mut cstream) = Framed::new(sock, LengthDelimitedCodec::new()).split();
            let (mut usink, mut ustream) = Framed::new(up, LengthDelimitedCodec::new()).split();
            tokio::spawn(async move {
                while let Some(Ok(b)) = cstream.next().await {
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
    AckGate { path, hold, held }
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
    let (out, kept): (Vec<usize>, Vec<usize>) =
        (0..req.entries.len()).partition(|&i| req.entries[i].src.is_some_and(|s| refused.contains(&s)));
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

/// The real helper behind a socket of its own that refuses every `ensure` entry for one of the
/// `refused` source addresses: those entries aren't passed on, the rest are, and the reply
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
    helper_takes_allows(&edge).await;
    let a = [0x02, 0, 0, 0, 1, 0x0a];
    edge.neighbours
        .apply_on(&on_lan(&[Change::Upsert { ip: x, mac: a }]));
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
    edge.neighbours.apply_on(&on_lan(&[
        Change::Upsert { ip: y, mac: a },
        Change::Upsert { ip: z, mac: a },
    ]));
    // A device re-check of its own, whatever the one the event started has done: it takes the
    // bypass lock, so the expansion has finished once it returns.
    edge.bypass.recheck_device(&edge, &format_mac(&a)).await;
    assert!(
        h.has("picket4-lo", Some("127.0.0.3"), "1.2.3.4")
            && !h.has("picket4-lo", Some("127.0.0.2"), "1.2.3.4"),
        "{:?}",
        h.members("picket4-lo")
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
/// the address is the device's again. It stays listed once. The setup's `Gained` gets its re-check
/// first, so it isn't left to restore the entry, and on this single-threaded runtime no other task
/// runs between the revoke and the explicit re-check that follows.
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
    helper_takes_allows(&edge).await;
    let a = [0x02, 0, 0, 0, 1, 0x0a];
    let x: IpAddr = "127.0.0.1".parse().unwrap();
    edge.neighbours
        .apply_on(&on_lan(&[Change::Upsert { ip: x, mac: a }]));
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
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(edge.fw.holds_allow(&device, &keys[0]));
    edge.fw.revoke_allow(&device, &keys);
    assert!(!edge.fw.holds_allow(&device, &keys[0]), "the entry is taken");
    edge.bypass.recheck_device(&edge, &device).await;
    assert!(
        edge.fw.holds_allow(&device, &keys[0]),
        "the re-check grants it again"
    );
    assert!(
        wait_until(T, || h.has("picket4-lo", Some("127.0.0.1"), "1.2.3.4")).await,
        "{:?}",
        h.members("picket4-lo")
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
    helper_takes_allows(&edge).await;
    let (a, b) = ([0x02, 0, 0, 0, 1, 0x0a], [0x02, 0, 0, 0, 1, 0x0b]);
    let (x, y): (IpAddr, IpAddr) = ("127.0.0.2".parse().unwrap(), "127.0.0.1".parse().unwrap());
    let (xs, ys) = ("127.0.0.2".to_owned(), "127.0.0.1".to_owned());
    // One request while `x` moves from a to b, its acks held back until the move is through.
    let moving = |entry: Value| {
        let (edge, gate, h) = (Arc::clone(&edge), &gate, &h);
        let e = &e;
        async move {
            edge.neighbours
                .apply_on(&on_lan(&[Change::Upsert { ip: x, mac: a }]));
            gate.held.store(0, Ordering::SeqCst);
            gate.hold.send_replace(true);
            let req = e.ext("PATCH", Some(json!([entry])));
            let mover = async {
                assert!(wait_until(T, || gate.held.load(Ordering::SeqCst) > 0).await);
                edge.neighbours
                    .apply_on(&on_lan(&[Change::Upsert { ip: x, mac: b }]));
                // The firewall has handled the move once the old device's allow no longer
                // covers the address in its own view (the kernel follows after the ack).
                assert!(
                    wait_until(Duration::from_secs(1), || edge
                        .fw
                        .ip_blocked(&[x], "1.2.3.4".parse().unwrap()))
                    .await,
                    "the move went through before the ack"
                );
                gate.hold.send_replace(false);
            };
            let ((st, v), ()) = tokio::join!(req, mover);
            assert_eq!(st, 200, "{v}");
            assert!(
                wait_until(T, || !h.has("picket4-lo", Some("127.0.0.2"), "1.2.3.4")).await,
                "b got a's allow: {:?}",
                h.members("picket4-lo")
            );
            v
        }
    };
    edge.neighbours.apply_on(&on_lan(&[
        Change::Upsert { ip: x, mac: a },
        Change::Upsert { ip: y, mac: a },
    ]));
    // A new allow: made for both of a's addresses, stored with only the one a still holds.
    let v = moving(json!({"ip": "1.2.3.4", "expires_at": now() + 600})).await;
    let id = v[0]["allow_id"].as_str().unwrap().to_owned();
    let stored = || edge.allows.list().into_iter().find(|s| s.allow_id == id).unwrap();
    assert_eq!(stored().addresses, vec![ys.clone()]);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !h.has("picket4-lo", Some("127.0.0.2"), "1.2.3.4"),
        "b got a's allow: {:?}",
        h.members("picket4-lo")
    );
    assert!(h.has("picket4-lo", Some("127.0.0.1"), "1.2.3.4"));
    // Device a gets x back (it gains it again): a re-check lists it again.
    edge.neighbours
        .apply_on(&on_lan(&[Change::Upsert { ip: x, mac: a }]));
    assert!(
        wait_until(T, || stored().addresses.contains(&xs)
            && h.has("picket4-lo", Some("127.0.0.2"), "1.2.3.4"))
        .await,
        "{:?} {:?}",
        stored().addresses,
        h.members("picket4-lo")
    );
    // An extension while x moves again: the stored allow drops it and keeps y, at the new expiry.
    let until = now() + 1200;
    moving(json!({"allow_id": id, "expires_at": until})).await;
    assert_eq!(stored().addresses, vec![ys.clone()]);
    assert_eq!(stored().expires_at.as_second(), until);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !h.has("picket4-lo", Some("127.0.0.2"), "1.2.3.4"),
        "b got a's allow: {:?}",
        h.members("picket4-lo")
    );
    assert!(h.has("picket4-lo", Some("127.0.0.1"), "1.2.3.4"));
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
    let id = e.core.set_config(&config(&e.up, &e.head, bypass, None));
    e.core.changed(&id);
    let edge = Arc::clone(&e.r.edge);
    assert!(wait_until(T, || crate::support::live(&edge, id.as_str())).await);
}

fn revoked_by_config(e: &Env) -> bool {
    e.allow_records()
        .iter()
        .any(|r| r["action"] == "revoked" && r["via"] == "config")
}

/// The re-check after a config activation needs a synchronised clock (README §2 Clocks); one it
/// skipped runs once the clock syncs (edge.md §12 "After each config activation").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recheck_skipped_while_the_clock_is_unsynchronised_runs_once_it_syncs() {
    let e = env(json!({"self_service": true, "max_duration": "1h"}), None, None).await;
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
    let e = env(json!({"self_service": true, "max_duration": "1h"}), None, None).await;
    let edge = Arc::clone(&e.r.edge);
    one_dns_allow(&e).await;
    // A non-empty directory where allows.json goes: no rename replaces it, not even root's.
    let path = e._d.data.join("allows.json");
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir_all(path.join("x")).unwrap();
    // Nor can it be moved aside.
    std::fs::create_dir_all(path.with_extension("json.bad").join("x")).unwrap();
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
        Some(1000),
        Some(h.path.clone()),
    )
    .await;
    let edge = Arc::clone(&e.r.edge);
    helper_takes_allows(&edge).await;
    let a = [0x02, 0, 0, 0, 1, 0x0a];
    let (x, y): (IpAddr, IpAddr) = ("127.0.0.1".parse().unwrap(), "127.0.0.2".parse().unwrap());
    edge.neighbours
        .apply_on(&on_lan(&[Change::Upsert { ip: x, mac: a }]));
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([{"ip": "1.2.3.4", "expires_at": now() + 600}])),
        )
        .await;
    assert_eq!(st, 200, "{v}");
    assert!(h.has("picket4-lo", Some("127.0.0.1"), "1.2.3.4"));
    let mut burst = vec![Change::Upsert { ip: y, mac: a }];
    for i in 0..3000u32 {
        burst.push(Change::Upsert {
            ip: IpAddr::from([10, 99, (i >> 8) as u8, i as u8]),
            mac: [0x02, 0, 0, 0, 2, (i % 200) as u8],
        });
    }
    edge.neighbours.apply_on(&on_lan(&burst));
    assert!(
        wait_until(T, || h.has("picket4-lo", Some("127.0.0.2"), "1.2.3.4")).await,
        "{:?}",
        h.members("picket4-lo")
    );
    e.r.shutdown().await;
}

/// Activates the env's config with `bypass` as the default profile's and `firewall` as is.
async fn activate_with(e: &Env, bypass: Value, enforce_ack_ms: Option<u32>) {
    let id = e.core.set_config(&config(&e.up, &e.head, bypass, enforce_ack_ms));
    e.core.changed(&id);
    let edge = Arc::clone(&e.r.edge);
    assert!(wait_until(T, || crate::support::live(&edge, id.as_str())).await);
}

fn enforce_lo() -> Option<u32> {
    Some(1000)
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
    helper_takes_allows(&edge).await;
    let a = [0x02, 0, 0, 0, 1, 0x0a];
    let (x, y): (IpAddr, IpAddr) = ("127.0.0.1".parse().unwrap(), "127.0.0.2".parse().unwrap());
    edge.neighbours
        .apply_on(&on_lan(&[Change::Upsert { ip: x, mac: a }]));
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
    // Nor can it be moved aside.
    std::fs::create_dir_all(path.with_extension("json.bad").join("x")).unwrap();
    edge.neighbours
        .apply_on(&on_lan(&[Change::Upsert { ip: y, mac: a }]));
    assert!(
        wait_until(T, || h.has("picket4-lo", Some("127.0.0.2"), "1.2.3.4")).await,
        "{:?}",
        h.members("picket4-lo")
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
        wait_until(T, || !h.has("picket4-lo", Some("127.0.0.1"), "1.2.3.4")
            && !h.has("picket4-lo", Some("127.0.0.2"), "1.2.3.4"))
        .await,
        "the revoked allow's entries stay: {:?}",
        h.members("picket4-lo")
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
    helper_takes_allows(&edge).await;
    let a = [0x02, 0, 0, 0, 1, 0x0a];
    let (x, y): (IpAddr, IpAddr) = ("127.0.0.1".parse().unwrap(), "127.0.0.2".parse().unwrap());
    edge.neighbours
        .apply_on(&on_lan(&[Change::Upsert { ip: x, mac: a }]));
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
    edge.neighbours
        .apply_on(&on_lan(&[Change::Upsert { ip: y, mac: a }]));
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
        wait_until(T, || h.has("picket4-lo", Some("127.0.0.2"), "1.2.3.4")).await,
        "{:?}",
        h.members("picket4-lo")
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
    helper_takes_allows(&edge).await;
    let (a, b) = ([0x02, 0, 0, 0, 1, 0x0a], [0x02, 0, 0, 0, 1, 0x0b]);
    let x: IpAddr = "127.0.0.1".parse().unwrap();
    edge.neighbours
        .apply_on(&on_lan(&[Change::Upsert { ip: x, mac: a }]));
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([{"ip": "1.2.3.4", "expires_at": now() + 600}])),
        )
        .await;
    assert_eq!(st, 200, "{v}");
    let id = v[0]["allow_id"].as_str().unwrap().to_owned();
    assert!(h.has("picket4-lo", Some("127.0.0.1"), "1.2.3.4"));
    let mut burst = vec![Change::Upsert { ip: x, mac: b }];
    for i in 0..3000u32 {
        burst.push(Change::Upsert {
            ip: IpAddr::from([10, 99, (i >> 8) as u8, i as u8]),
            mac: [0x02, 0, 0, 0, 2, (i % 200) as u8],
        });
    }
    edge.neighbours.apply_on(&on_lan(&burst));
    assert!(
        wait_until(T, || !h.has("picket4-lo", Some("127.0.0.1"), "1.2.3.4")).await,
        "the new owner kept the old device's allow: {:?}",
        h.members("picket4-lo")
    );
    // The device's re-check may end the allow altogether: its source address isn't its own now.
    let stored = edge.allows.list().into_iter().find(|s| s.allow_id == id);
    assert!(
        stored.as_ref().is_none_or(|s| s.addresses.is_empty()),
        "{stored:?}"
    );
    e.r.shutdown().await;
}

/// UniFi's local networks never reach Picket's jump (issue #47):
/// the helper reads the `…local_zoned_subnets` set that guards `lo`'s zone→External chain, and
/// the PTR probe and IP allows treat its members as not blocked, scoped by interface and family,
/// while every other destination still counts as blocked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unifi_local_networks_get_no_firewall_block_and_no_ip_allow() {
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
        json!({"self_service": true, "max_duration": "1h", "ips": true}),
        Some(1000),
        Some(h.path.clone()),
    )
    .await;
    let edge = Arc::clone(&e.r.edge);
    let client: IpAddr = "127.0.0.1".parse().unwrap();
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    assert!(
        wait_until(T, || !edge.fw.ip_blocked(&[client], ip("198.51.100.10"))).await,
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
    assert!(
        h.members("picket4-lo").is_empty(),
        "{:?}",
        h.members("picket4-lo")
    );
    // IPv6 has its own set; an IPv4 member doesn't make the same bits local in IPv6. Only the
    // device's IPv6 address counts there.
    let dual = [client, ip("::1")];
    assert!(!edge.fw.ip_blocked(&dual, ip("2001:db8:20::10")));
    assert!(edge.fw.ip_blocked(&dual, ip("2001:db8:99::10")));
    assert!(!edge.fw.ip_blocked(&[client], ip("2001:db8:99::10")));
    // Outside the set (the WAN side, or the rest of a routed /24): blocked, and allowable with the
    // one allow the limits leave (the refusals above spent none of them).
    assert!(edge.fw.ip_blocked(&[client], ip("203.0.113.70")));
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
    assert!(h.has("picket4-lo", Some("127.0.0.1"), "192.0.2.5"));
    // A network edit on the gateway shows at the helper's next pass.
    local4(&["203.0.113.0/26"]);
    assert!(
        wait_until(T, || edge.fw.ip_blocked(&[client], ip("198.51.100.10"))).await,
        "the NAS VLAN left UniFi's local networks"
    );
    assert!(!edge.fw.ip_blocked(&[client], ip("203.0.113.5")));
    // A heartbeat's status poll applies the conditions it brings and keeps them.
    local4(&["198.51.100.0/24"]);
    let _ = edge.fw.snapshot().await;
    assert!(
        wait_until(T, || !edge.fw.ip_blocked(&[client], ip("198.51.100.10"))).await,
        "{:?}",
        edge.fw.state.load().conditions.local_dst
    );
    for _ in 0..3 {
        let _ = edge.fw.snapshot().await;
        assert!(!edge.fw.ip_blocked(&[client], ip("198.51.100.10")));
    }
    local4(&["203.0.113.0/26"]);
    assert!(wait_until(T, || edge.fw.ip_blocked(&[client], ip("198.51.100.10"))).await);
    // A set the helper can't fully read is not used at all.
    h.b.put_set(
        "UBIOS_local_zoned_subnets",
        SetType::HashNet,
        SetFamily::Inet,
        &[net("203.0.113.0/24"), (net("203.0.113.64/26").0, true)],
    );
    assert!(wait_until(T, || edge.fw.ip_blocked(&[client], ip("203.0.113.5"))).await);
    // The snapshot counts only while the helper is connected.
    local4(&["203.0.113.0/26"]);
    assert!(wait_until(T, || !edge.fw.ip_blocked(&[client], ip("203.0.113.5"))).await);
    let mut st = picket_edge::firewall::HelperState::clone(&edge.fw.state.load());
    st.connected = false;
    edge.fw.state.store(Arc::new(st));
    assert!(edge.fw.ip_blocked(&[client], ip("203.0.113.5")));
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
    let signer = CsrSigner::new(&[SNI, &format!("*.{SNI}")], (2026, 1, 1));
    core.with(|s| s.csr_signer = Some(signer.clone()));
    let b = build_bundle("b", &["||blocked.example^"], None);
    let head = publish(&core, &b.head, &b.blobs);
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let id = core.set_config(&config(
        &up,
        &head,
        json!({"self_service": true, "max_duration": "1h"}),
        None,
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
        wait_until(T, || crate::support::live(&edge, id.as_str())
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

/// DNS replies permitted by a temporary allow cap both the wire TTL and the firewall ipset grant
/// timeout to the temporary allow's remaining lifetime instead of serving the upstream's longer
/// TTL.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn temp_allow_caps_served_ttl_and_firewall_grant_to_remaining_lifetime() {
    let h = helperkit::start();
    let up = FakeUpstream::plain(|m: &Msg, _q: &[u8]| match m.qname.as_str() {
        "alias.example" => Act::Answer(Ans::records(vec![
            cname("alias.example", "blocked.example", 300),
            a("blocked.example", "93.184.216.34", 300),
        ])),
        _ => Act::Answer(Ans::records(vec![a(&m.qname, "93.184.216.34", 300)])),
    })
    .await;
    let core = MockCore::start().await;
    let signer = CsrSigner::new(&[SNI, &format!("*.{SNI}")], (2026, 1, 1));
    core.with(|s| s.csr_signer = Some(signer.clone()));
    let b = build_bundle("b", &["||blocked.example^"], None);
    let head = publish(&core, &b.head, &b.blobs);
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let mut cfg = config(
        &up,
        &head,
        json!({"self_service": true, "max_duration": "1h"}),
        Some(1000),
    );
    // Non-zero grace (120 s default) must still be capped by the 90 s temporary allow.
    cfg["firewall"]["grace_s"] = json!(120);
    let id = core.set_config(&cfg);
    let r = service::start(
        Options {
            config: Some(d.config.clone()),
            data_dir: Some(d.data.clone()),
            runtime_dir: d.run.clone(),
        },
        tuning(&d, h.path.clone()),
        |_| {},
    )
    .await
    .unwrap();
    let edge = Arc::clone(&r.edge);
    assert!(
        wait_until(T, || crate::support::live(&edge, id.as_str())
            && !edge.dns.listeners.local_addrs("lan-dns").is_empty()
            && edge.dns.certs.slot("lan-doh").is_some_and(|s| s.has_cert())
            && !edge.dns.listeners.local_addrs("lan-doh").is_empty()
            && edge.fw.view().modes.get("lo")
                == Some(&picket_api::edge_config::FwMode::Enforce))
        .await
    );
    helper_takes_allows(&edge).await;
    let e = Env {
        core,
        up,
        r,
        ca: signer.ca_cert_pem.clone(),
        head,
        _d: d,
    };

    // 1. Trigger a block for blocked.example to obtain its block_id.
    let m = udp_q(e.dns(), &Q::new("blocked.example", 1)).await;
    assert!(m.ede_codes().contains(&15));
    let bid = block_id(&m);

    // 2. Create a short (90 s) temporary allow for blocked.example.
    let (st, v) = e
        .ext(
            "PATCH",
            Some(json!([{"block_id": bid, "expires_at": now() + 90}])),
        )
        .await;
    assert_eq!(st, 200, "{v}");

    // 3. Direct query-stage temp allow caps the 300 s upstream TTL to <= 90 s.
    let m = udp_q(e.dns(), &Q::new("blocked.example", 1)).await;
    assert_eq!(m.rcode, 0);
    assert_eq!(m.answers.len(), 1, "{:?}", m.answers);
    let ttl = m.answers[0].2;
    assert!(
        (1..=90).contains(&ttl),
        "direct temp allow TTL should be <= 90, got {ttl}"
    );

    // The firewall grant timeout must also be capped to <= 90 s.
    let fw_t = h
        .members("picket4-lo")
        .into_iter()
        .find(|(_, dst, _)| *dst == Some("93.184.216.34".parse().unwrap()))
        .and_then(|(_, _, t)| t)
        .expect("firewall grant for 93.184.216.34");
    assert!(
        (1..=90).contains(&fw_t),
        "firewall grant timeout should be <= 90, got {fw_t}"
    );

    // 4. Response-stage (CNAME) temp allow also caps the 300 s upstream TTL to <= 90 s.
    let m = udp_q(e.dns(), &Q::new("alias.example", 1)).await;
    assert_eq!(m.rcode, 0);
    assert!(!m.answers.is_empty());
    for rr in &m.answers {
        assert!(
            (1..=90).contains(&rr.2),
            "response-stage temp allow TTL should be <= 90, got {}",
            rr.2
        );
    }

    // 5. Both records say the cap, so core shows the TTLs that were sent.
    let logged = |name: &'static str| {
        e.core.with(|s| {
            let allowed = |l: &&Value| l["t"] == "q" && l["qname"] == name && l["decision"] == "allow";
            s.logs.iter().find(allowed).cloned()
        })
    };
    assert!(
        wait_until(T, || logged("blocked.example").is_some()
            && logged("alias.example").is_some())
        .await
    );
    let cap = logged("blocked.example").unwrap()["ttl_cap"].clone();
    assert_eq!(cap, json!(ttl), "the cap is the TTL the client got");
    let cap = logged("alias.example").unwrap()["ttl_cap"].clone();
    assert_eq!(cap, json!(m.answers[0].2));
    e.r.shutdown().await;
}

/// When an initial per-interface set creation fails during `Apply` and a subsequent IP-allow
/// expansion hits fast-path `no_set`, a later `Apply` that succeeds in creating the set emits
/// `rules_repaired { recreated_sets }` and the edge automatically retries the deferred expansion
/// on the existing helper connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_set_allow_expansion_recovers_when_real_helper_apply_creates_set() {
    use picket_edge::neighbours::Change;

    let h = helperkit::start();
    // Fail initial creation of `picket4-lo` so the helper's first Apply leaves it missing.
    h.b.st().create_fail.push("picket4-lo".into());
    let e = env(
        json!({"self_service": true, "max_duration": "1h", "ips": true}),
        Some(1000),
        Some(h.path.clone()),
    )
    .await;
    let edge = Arc::clone(&e.r.edge);
    assert!(
        wait_until(T, || edge.fw.state.load().connected
            && !h.b.st().sets.contains_key("picket4-lo"))
        .await
    );

    let mac = [0x02, 0, 0, 0, 1, 0x22];
    let src1: IpAddr = "127.0.0.1".parse().unwrap();
    let src2: IpAddr = "127.0.0.2".parse().unwrap();
    // Seed only src1 first so adding src2 below emits a fresh NeighbourEvent::Gained and
    // triggers an IP allow expansion attempt while `picket4-lo` is still missing.
    edge.neighbours
        .apply_on(&on_lan(&[Change::Upsert { ip: src1, mac }]));

    let stored = picket_edge::allows::StoredAllow {
        allow_id: "a-real-noset".into(),
        kind: picket_api::logs::AllowKind::Ip,
        device: "02:00:00:00:01:22".into(),
        device_name: None,
        source_addr: src1.to_string(),
        target: "1.2.3.4".into(),
        subdomains: None,
        profile: Some("default".into()),
        created_at: Timestamp::now(),
        expires_at: Timestamp::from_second(now() + 1800).unwrap(),
        block_id: None,
        block_time: None,
        block_ttl: None,
        addresses: vec![src1.to_string()],
        extra: Default::default(),
    };
    edge.allows.upsert(stored).unwrap();

    // Wait until the edge's fast path is connected, then gain src2 while `picket4-lo` is missing
    // so the fast-path `ensure` hits `no_set` and defers expansion until the set is created.
    assert!(wait_until(T, || edge.fw.helper_grant_ready()).await);
    edge.neighbours
        .apply_on(&on_lan(&[Change::Upsert { ip: src2, mac }]));
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(!h.b.st().sets.contains_key("picket4-lo"));
    assert!(!edge.allows.list()[0].addresses.contains(&src2.to_string()));

    // Allow creation to succeed and let the helper's Apply create `picket4-lo` and emit
    // `rules_repaired { recreated_sets: ["picket4"] }`.
    h.b.st().create_fail.clear();
    let mut cfg = config(
        &e.up,
        &e.head,
        json!({"self_service": true, "max_duration": "1h", "ips": true}),
        Some(1000),
    );
    cfg["unifi"]["networks"][0]["destination"] = json!("monitor");
    let id2 = e.core.set_config(&cfg);
    e.core.changed(&id2);
    assert!(wait_until(T, || crate::support::live(&edge, id2.as_str())).await);
    assert!(
        wait_until(T, || h.has("picket4-lo", Some("127.0.0.2"), "1.2.3.4")).await,
        "deferred IP allow expansion must recover when helper Apply creates picket4-lo: {:?}",
        h.members("picket4-lo")
    );
    e.r.shutdown().await;
}

/// Cursor pagination (`GET ?limit=&cursor=` + `X-Picket-Next-Cursor`) for a busy device, whose
/// changes no quota counts by the hour, and 0s deny / 72h max bounds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn allows_api_paginates_with_cursor_for_a_busy_device() {
    let e = env(
        json!({"self_service": true, "max_duration": "72h", "ips": false}),
        None,
        None,
    )
    .await;
    // Create 55 distinct DNS allows for one busy device.
    let mut created_ids = Vec::new();
    for i in 0..55 {
        let name = format!("sub{i}.blocked.example");
        let m = udp_q(e.dns(), &Q::new(&name, 1)).await;
        assert_eq!(m.ede_codes(), vec![15, 4], "expected block for {name}");
        let bid = block_id(&m);
        let (st, v) = e
            .ext(
                "PATCH",
                Some(json!([{"block_id": bid, "expires_at": now() + 72 * 3600}])),
            )
            .await;
        assert_eq!(st, 200, "allow #{i} refused: {v}");
        let list = v.as_array().unwrap();
        let entry = list
            .iter()
            .find(|a| a["target"].as_str() == Some(name.as_str()))
            .expect("created allow present");
        created_ids.push(entry["allow_id"].as_str().unwrap().to_owned());
    }
    assert_eq!(created_ids.len(), 55);

    // Page through all 55 allows using GET ?limit=20&cursor=...
    let mut seen = Vec::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0;
    loop {
        let query = match &cursor {
            Some(c) => format!("?limit=20&cursor={c}"),
            None => "?limit=20".to_owned(),
        };
        let path = format!("/v1/temporary-allows{query}");
        let (st, hdrs, v) = e
            .api_path(
                "GET",
                &path,
                None,
                &[
                    ("x-picket-client", "extension"),
                    ("origin", "moz-extension://abc"),
                ],
            )
            .await;
        assert_eq!(st, 200, "{v}");
        let items = v.as_array().unwrap();
        assert!(items.len() <= 20);
        for item in items {
            seen.push(item["allow_id"].as_str().unwrap().to_owned());
        }
        pages += 1;
        cursor = hdrs
            .get(picket_api::bypass::NEXT_CURSOR_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        if cursor.is_none() {
            break;
        }
        assert!(pages <= 10, "pagination loop did not terminate");
    }
    assert_eq!(pages, 3, "55 items at limit=20 should take 3 pages");
    seen.sort();
    created_ids.sort();
    assert_eq!(
        seen, created_ids,
        "cursor pagination must return every allow once"
    );
    e.r.shutdown().await;
}

/// One device holds at most 256 allows it made itself. What core made for it counts too, but core
/// may go above. At the cap it can still change, end and replace the ones it has.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_device_makes_at_most_256_allows() {
    let e = env(
        json!({"self_service": true, "max_duration": "1h", "ips": false}),
        None,
        None,
    )
    .await;
    let edge = Arc::clone(&e.r.edge);
    let patch = async |entries: Value| {
        let (st, v) = e.ext("PATCH", Some(entries)).await;
        (st, v["error"].clone())
    };
    let first = one_dns_allow(&e).await;
    let template = edge.allows.list().remove(0);
    let held = || {
        let all = edge.allows.list();
        all.iter().filter(|a| a.device == template.device).count()
    };
    let store = |device: &str, ids: std::ops::Range<usize>| {
        let made: Vec<_> = ids
            .map(|i| {
                let mut a = template.clone();
                (a.allow_id, a.target) = (format!("{device}-{i}"), format!("n{i}.example"));
                a.device = device.to_owned();
                (a, picket_api::logs::AllowAction::Created)
            })
            .collect();
        edge.allows
            .commit(&made, &[], picket_api::logs::AllowAction::Revoked, "core")
            .unwrap();
    };
    store("02:00:00:00:00:99", 0..300);
    store(&template.device, 0..254);
    let new =
        async |name: &str, s: i64| json!({"block_id": block_of(&e, name).await, "expires_at": now() + s});
    let own = |i: usize, end: i64| json!({"allow_id": format!("{}-{i}", template.device), "expires_at": end});

    assert_eq!(held(), 255);
    let two = json!([
        new("a.blocked.example", 600).await,
        new("b.blocked.example", 600).await
    ]);
    let (st, err) = patch(two).await;
    assert_eq!(
        (st, &err["code"], &err["index"]),
        (503, &json!("limit"), &json!(1)),
        "{err}"
    );
    assert!(err["message"].as_str().unwrap().contains("256"), "{err}");
    assert_eq!(held(), 255, "all or nothing");
    assert_eq!(patch(json!([new("a.blocked.example", 600).await])).await.0, 200);
    assert_eq!(held(), 256);

    // Full, and then above it, as core may grant more.
    for above in [0, 10] {
        let grants: Vec<picket_api::edge_config::GrantedAllow> = (0..above)
            .map(|i| {
                serde_json::from_value(json!({"id": format!("g-{i:012}"), "source_addr": "127.0.0.1",
                    "device": template.device_name, "target": format!("g{i}.example"), "subdomains": false,
                    "profile": "default", "expires_at": now() + 1800, "duration_s": 1800}))
                .unwrap()
            })
            .collect();
        let made = edge.bypass.grant(&edge, &grants, None).await.unwrap();
        assert!(
            made.len() == above && made.iter().all(|(_, r)| r == "made"),
            "{made:?}"
        );
        let full = held();
        assert_eq!(full, 256 + above);
        let (st, err) = patch(json!([new("b.blocked.example", 600).await])).await;
        assert_eq!((st, &err["code"]), (503, &json!("limit")), "{err}");
        for end in [now() + 1200, now() + 300] {
            assert_eq!(
                patch(json!([{"allow_id": first, "expires_at": end}])).await.0,
                200
            );
        }
        let name = format!("r{above}.blocked.example");
        assert_eq!(
            patch(json!([own(above, 0), new(&name, 600).await])).await.0,
            200,
            "replaced"
        );
        assert_eq!(held(), full);
        assert_eq!(patch(json!([own(above + 1, 0)])).await.0, 200, "ended");
        assert_eq!(held(), full - 1);
        store(&template.device, 500 + above..501 + above);
    }
    let (st, _) = e
        .ext(
            "PUT",
            Some(json!([{"allow_id": first, "expires_at": now() + 600}])),
        )
        .await;
    assert_eq!((st, held()), (200, 1));
    e.r.shutdown().await;
}

/// Listing the allows counts toward the device's limits, as every change and query does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn listing_allows_is_within_the_devices_limits() {
    let e = env(
        json!({"self_service": true, "max_duration": "1h", "ips": false}),
        None,
        None,
    )
    .await;
    let mut slots = Vec::new();
    while let Ok(Some(s)) = picket_edge::dns::pipeline::admit_early(&e.r.edge, "127.0.0.1:1".parse().unwrap())
    {
        slots.push(s);
    }
    let headers = [("x-picket-client", "extension")];
    let (st, h, v) = e.api("GET", None, &headers).await;
    assert_eq!((st, &v["error"]["code"]), (429, &json!("busy")), "{v}");
    assert_eq!(h["retry-after"], "1");
    drop(slots);
    assert_eq!(e.api("GET", None, &headers).await.0, 200);
    e.r.shutdown().await;
}
