//! The designated edge's UniFi controller worker and an integrated edge's assignment (#729),
//! against an in-process controller fixture that answers as UniFi Network does: the legacy
//! `{"meta", "data"}` lists, the v2 client groups with `CLIENTS` members, clients' alias and
//! `network_members_group_ids`, offline known clients. Nothing here reaches a real controller.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, Response};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use tokio::net::TcpListener;

use picket_api::unifi::{ControllerConfig, ControllerWrite, GroupKind, Role, WriteOp, WriteState};
use picket_edge::controller::client::{ControllerClient, code};
use picket_edge::controller::{read, write};
use picket_edge::service::{self, Options, Running, Tuning};

use crate::support::{Dirs, MockCore, dirs, wait_until, write_edge_json};

const T: Duration = Duration::from_secs(10);
const KEY: &str = "fixture-api-key";

// ---------------------------------------------------------------------------------------------
// The controller fixture

impl Site {
    /// Each client record's `network_members_group_ids` as the groups list it, as the controller
    /// keeps them after a membership change.
    fn sync_memberships(&mut self) {
        let groups = self.groups.clone();
        for c in self.users.iter_mut().chain(self.sta.iter_mut()) {
            let mac = c["mac"].as_str().unwrap_or("").to_ascii_lowercase();
            let ids: Vec<Value> = groups
                .iter()
                .filter(|g| {
                    g["members"].as_array().is_some_and(|m| {
                        m.iter()
                            .any(|x| x.as_str().is_some_and(|x| x.eq_ignore_ascii_case(&mac)))
                    })
                })
                .map(|g| g["id"].clone())
                .collect();
            c["network_members_group_ids"] = Value::Array(ids);
        }
    }
}

/// A site's lists, as the controller holds them.
#[derive(Clone, Default)]
struct Site {
    id: String,
    name: String,
    role: String,
    networks: Vec<Value>,
    sta: Vec<Value>,
    users: Vec<Value>,
    devices: Vec<Value>,
    groups: Vec<Value>,
    /// `None`: no `rest/tag` (404).
    tags: Option<Vec<Value>>,
    /// The event list (`stat/event`), newest first; `None`: none (404).
    events: Option<Vec<Value>>,
    /// The wired port timeline (`v2 ports/history/timeline`), each entry with its `timestamp`;
    /// a read gets those within its `start` and `end`. `None`: none (404). The reply format is
    /// synthetic: no raw controller reply was kept (`controller::ports` module docs).
    timeline: Option<Vec<Value>>,
}

#[derive(Default)]
struct State {
    sites: Vec<Site>,
    /// Path suffix → status answered instead.
    fail: BTreeMap<String, u16>,
    /// Every request: method and path.
    requests: Vec<(Method, String)>,
    /// Every request's path and query string.
    queries: Vec<(String, String)>,
    /// Requests without the right API key.
    unauthorised: usize,
    next_id: u32,
    /// Creations answer without the new object's id.
    anonymous_creates: bool,
}

struct Fixture {
    addr: SocketAddr,
    /// The CA that signed its certificate (PEM), and the leaf's SHA-256 (hex).
    ca_pem: String,
    leaf_sha256: String,
    state: Arc<Mutex<State>>,
    inflight: Arc<AtomicUsize>,
    max_inflight: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn legacy(data: &[Value]) -> Value {
    json!({"meta": {"rc": "ok"}, "data": data})
}

fn reply(status: u16, v: &Value) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(serde_json::to_vec(v).unwrap())))
        .unwrap()
}

impl Fixture {
    async fn start(sites: Vec<Site>, delay: Duration) -> Self {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_cert = ca.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::new(ca, ca_key);
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let mut leaf = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
        leaf.subject_alt_names = vec![rcgen::SanType::IpAddress("127.0.0.1".parse().unwrap())];
        let leaf_cert = leaf.signed_by(&leaf_key, &issuer).unwrap();
        let leaf_der = leaf_cert.der().to_vec();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(leaf_der.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
            )
            .unwrap();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(State {
            sites,
            ..Default::default()
        }));
        let inflight = Arc::new(AtomicUsize::new(0));
        let max_inflight = Arc::new(AtomicUsize::new(0));
        let (st, inf, max) = (
            Arc::clone(&state),
            Arc::clone(&inflight),
            Arc::clone(&max_inflight),
        );
        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                let (st, inf, max) = (Arc::clone(&st), Arc::clone(&inf), Arc::clone(&max));
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let svc = service_fn(move |req| {
                        let (st, inf, max) = (Arc::clone(&st), Arc::clone(&inf), Arc::clone(&max));
                        async move {
                            let n = inf.fetch_add(1, SeqCst) + 1;
                            max.fetch_max(n, SeqCst);
                            tokio::time::sleep(delay).await;
                            let r = handle(req, &st).await;
                            inf.fetch_sub(1, SeqCst);
                            Ok::<_, std::convert::Infallible>(r)
                        }
                    });
                    #[expect(clippy::let_underscore_must_use, reason = "the client may hang up")]
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), svc)
                        .await;
                });
            }
        });
        Self {
            addr,
            ca_pem: ca_cert.pem(),
            leaf_sha256: hex(&picket_edge::controller::client::sha256(&leaf_der)),
            state,
            inflight,
            max_inflight,
            task,
        }
    }

    fn url(&self) -> String {
        format!("https://{}", self.addr)
    }

    fn config(&self, sites: &[&str], writes: bool) -> ControllerConfig {
        ControllerConfig {
            generation: "gen1".into(),
            url: self.url(),
            api_key: "${secret:unifi_key}".into(),
            pin_sha256: Some(self.leaf_sha256.clone()),
            writes,
            refresh_s: 300,
            sites: sites.iter().map(|s| (*s).to_owned()).collect(),
            ..Default::default()
        }
    }

    fn with<R>(&self, f: impl FnOnce(&mut State) -> R) -> R {
        f(&mut self.state.lock().unwrap())
    }

    fn writes_seen(&self) -> Vec<(Method, String)> {
        self.with(|s| {
            s.requests
                .iter()
                .filter(|(m, _)| *m != Method::GET)
                .cloned()
                .collect()
        })
    }

    /// The timeline requests made, by query string.
    fn timeline_reads(&self) -> Vec<String> {
        self.with(|s| {
            s.queries
                .iter()
                .filter(|(p, _)| p.ends_with("ports/history/timeline"))
                .map(|(_, q)| q.clone())
                .collect()
        })
    }

    fn reads_of(&self, suffix: &str) -> usize {
        self.with(|s| {
            s.requests
                .iter()
                .filter(|(m, p)| *m == Method::GET && p.ends_with(suffix))
                .count()
        })
    }
}

async fn handle(req: Request<Incoming>, st: &Mutex<State>) -> Response<Full<Bytes>> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let query = req.uri().query().unwrap_or("").to_owned();
    let authorised = req.headers().get("x-api-key").and_then(|v| v.to_str().ok()) == Some(KEY);
    let body: Value = req
        .into_body()
        .collect()
        .await
        .ok()
        .and_then(|b| serde_json::from_slice(&b.to_bytes()).ok())
        .unwrap_or(Value::Null);
    let mut s = st.lock().unwrap();
    s.requests.push((method.clone(), path.clone()));
    s.queries.push((path.clone(), query.clone()));
    if !authorised {
        s.unauthorised += 1;
        return reply(401, &json!({}));
    }
    if let Some((_, code)) = s.fail.iter().find(|(k, _)| path.ends_with(k.as_str())) {
        return reply(*code, &json!({}));
    }
    if path == "/proxy/network/api/self/sites" {
        let data: Vec<Value> = s
            .sites
            .iter()
            .map(|x| json!({"_id": x.id, "name": x.name, "desc": format!("Site {}", x.name), "role": x.role}))
            .collect();
        return reply(200, &legacy(&data));
    }
    let next_id = {
        s.next_id += 1;
        format!("new{}", s.next_id)
    };
    let legacy_prefix = "/proxy/network/api/s/";
    let v2_prefix = "/proxy/network/v2/api/site/";
    let (site_name, rest, v2) = if let Some(r) = path.strip_prefix(legacy_prefix) {
        let (n, r) = r.split_once('/').unwrap_or((r, ""));
        (n.to_owned(), r.to_owned(), false)
    } else if let Some(r) = path.strip_prefix(v2_prefix) {
        let (n, r) = r.split_once('/').unwrap_or((r, ""));
        (n.to_owned(), r.to_owned(), true)
    } else {
        return reply(404, &json!({}));
    };
    let Some(site) = s.sites.iter_mut().find(|x| x.name == site_name) else {
        return reply(
            400,
            &json!({"meta": {"rc": "error", "msg": "api.err.NoSiteContext"}}),
        );
    };
    match (method.clone(), v2, rest.as_str()) {
        (Method::GET, false, "stat/sysinfo") => reply(200, &legacy(&[json!({"version": "11.1.61"})])),
        (Method::GET, false, "rest/networkconf") => reply(200, &legacy(&site.networks)),
        (Method::GET, false, "stat/sta") => reply(200, &legacy(&site.sta)),
        (Method::GET, false, "rest/user") => reply(200, &legacy(&site.users)),
        (Method::GET, false, "stat/event") => match &site.events {
            Some(e) => {
                let arg = |k: &str| {
                    query
                        .split('&')
                        .find_map(|p| p.strip_prefix(k)?.strip_prefix('='))
                        .and_then(|v| v.parse::<usize>().ok())
                };
                let start = arg("_start").unwrap_or(0).min(e.len());
                let end = (start + arg("_limit").unwrap_or(e.len())).min(e.len());
                reply(200, &legacy(&e[start..end]))
            }
            None => reply(404, &json!({})),
        },
        (Method::GET, false, "stat/device") => reply(200, &legacy(&site.devices)),
        (Method::GET, false, "rest/tag") => match &site.tags {
            Some(t) => reply(200, &legacy(t)),
            None => reply(404, &json!({})),
        },
        (Method::POST, false, "rest/tag") => match &mut site.tags {
            Some(t) => {
                let mut o = body.clone();
                o["_id"] = next_id.into();
                t.push(o.clone());
                reply(200, &legacy(&[o]))
            }
            None => reply(404, &json!({})),
        },
        (Method::PUT, false, r) if r.starts_with("rest/tag/") => {
            let id = r.trim_start_matches("rest/tag/");
            match site.tags.iter_mut().flatten().find(|t| t["_id"] == id) {
                Some(t) => {
                    *t = body.clone();
                    reply(200, &legacy(&[body]))
                }
                None => reply(404, &json!({})),
            }
        }
        (Method::PUT, false, r) if r.starts_with("rest/user/") => {
            let id = r.trim_start_matches("rest/user/");
            match site.users.iter_mut().find(|u| u["_id"] == id) {
                Some(u) => {
                    u["name"] = body["name"].clone();
                    let mac = u["mac"].clone();
                    for c in site.sta.iter_mut().filter(|c| c["mac"] == mac) {
                        c["name"] = body["name"].clone();
                    }
                    reply(200, &legacy(std::slice::from_ref(u)))
                }
                None => reply(404, &json!({})),
            }
        }
        (Method::GET, true, "ports/history/timeline") => match &site.timeline {
            Some(t) => {
                let arg = |k: &str| {
                    query
                        .split('&')
                        .find_map(|p| p.strip_prefix(k)?.strip_prefix('='))
                        .and_then(|v| v.parse::<i64>().ok())
                };
                let (Some(from), Some(to)) = (arg("start"), arg("end")) else {
                    return reply(400, &json!({}));
                };
                let data: Vec<Value> = t
                    .iter()
                    .filter(|e| e["timestamp"].as_i64().is_some_and(|x| (from..=to).contains(&x)))
                    .cloned()
                    .collect();
                reply(200, &json!({"data": data}))
            }
            None => reply(404, &json!({})),
        },
        (Method::GET, true, "network-members-groups") => reply(200, &Value::Array(site.groups.clone())),
        (Method::POST, true, "network-members-group") => {
            let mut o = body.clone();
            o["id"] = next_id.into();
            site.groups.push(o.clone());
            if s.anonymous_creates {
                return reply(200, &json!({}));
            }
            reply(200, &o)
        }
        (Method::PUT, true, r) if r.starts_with("network-members-group/") => {
            let id = r.trim_start_matches("network-members-group/");
            match site.groups.iter_mut().find(|g| g["id"] == id) {
                Some(g) => {
                    *g = body.clone();
                    site.sync_memberships();
                    reply(200, &body)
                }
                None => reply(404, &json!({})),
            }
        }
        _ => reply(404, &json!({})),
    }
}

/// A synthetic site in the Network 11.1.61 format with two networks, an active client in two groups with an
/// alias, an offline known client in one, a gateway and a switch.
fn site(id: &str, name: &str, role: &str) -> Site {
    Site {
        id: id.into(),
        name: name.into(),
        role: role.into(),
        networks: vec![
            json!({"_id": format!("{id}n1"), "name": "Default", "purpose": "corporate", "ip_subnet": "192.168.1.1/24", "enabled": true}),
            json!({"_id": format!("{id}n2"), "name": "Kids", "purpose": "corporate", "vlan": "20", "vlan_enabled": true, "ip_subnet": "192.168.20.1/24"}),
        ],
        sta: vec![json!({
            "mac": "AA:BB:CC:00:00:01", "ip": "192.168.20.10", "network_id": format!("{id}n2"),
            "is_wired": false, "ap_mac": "f0:00:00:00:00:02", "essid": "home", "last_seen": 1_800_000_000,
            "name": "Tablet", "hostname": "tablet", "network_members_group_ids": ["g1", "g2"]
        })],
        users: vec![
            json!({"_id": "u1", "mac": "aa:bb:cc:00:00:01", "name": "Tablet", "network_members_group_ids": ["g1", "g2"]}),
            json!({"_id": "u2", "mac": "aa:bb:cc:00:00:02", "name": "Laptop", "last_seen": 1_700_000_000, "network_members_group_ids": ["g1"]}),
        ],
        devices: vec![
            json!({"mac": "f0:00:00:00:00:01", "name": "Gateway", "model": "TEST-GW", "type": "udm", "adopted": true, "state": 1, "ip": "192.168.1.1"}),
            json!({"mac": "f0:00:00:00:00:02", "name": "AP", "model": "U7", "type": "uap", "adopted": true, "state": 1,
                   "uplink": {"uplink_mac": "f0:00:00:00:00:01", "uplink_remote_port": 4}}),
        ],
        groups: vec![
            json!({"id": "g1", "name": "Picket:Profile:kids", "type": "CLIENTS", "members": ["aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"]}),
            json!({"id": "g2", "name": "Streaming", "type": "CLIENTS", "members": ["aa:bb:cc:00:00:01"]}),
        ],
        tags: None,
        events: None,
        timeline: None,
    }
}

fn client(cfg: &ControllerConfig) -> ControllerClient {
    ControllerClient::new(cfg, KEY).unwrap()
}

// ---------------------------------------------------------------------------------------------
// Reads

/// Every site's lists in one inventory, one request at a time across the sites; membership,
/// aliases, offline clients and adoption as the controller reports them.
#[tokio::test]
async fn reads_every_site_one_request_at_a_time() {
    let f = Fixture::start(
        vec![site("s1", "default", "admin"), site("s2", "branch", "admin")],
        Duration::from_millis(15),
    )
    .await;
    let cfg = f.config(&["s1", "s2"], true);
    let inv = read::read(&client(&cfg), &cfg, "r1".into()).await;
    assert!(inv.complete, "{:?}", inv.error);
    assert_eq!(f.max_inflight.load(SeqCst), 1, "never two requests at once");
    assert_eq!(f.inflight.load(SeqCst), 0);
    assert_eq!(inv.version.as_deref(), Some("11.1.61"));
    assert_eq!(
        inv.sites.iter().map(|s| s.id.as_str()).collect::<Vec<_>>(),
        ["s1", "s2"]
    );
    let caps = &inv.capabilities;
    assert!(caps.groups && !caps.tags && caps.adoption && !caps.port_history && !caps.nat);
    assert_eq!(caps.role, Role::Admin);
    assert!(caps.writes);
    let s = &inv.sites[0];
    assert_eq!(s.networks[1].vlan, Some(20));
    assert_eq!(s.networks[1].subnets, ["192.168.20.1/24"]);
    let tablet = s.clients.iter().find(|c| c.mac == "aa:bb:cc:00:00:01").unwrap();
    assert!(tablet.active);
    assert_eq!(tablet.name.as_deref(), Some("Tablet"));
    assert_eq!(tablet.groups, ["g1", "g2"], "multiple groups");
    assert_eq!(tablet.uplink.essid.as_deref(), Some("home"));
    let laptop = s.clients.iter().find(|c| c.mac == "aa:bb:cc:00:00:02").unwrap();
    assert!(!laptop.active, "an offline client stays");
    assert_eq!(laptop.groups, ["g1"]);
    assert!(
        s.devices
            .iter()
            .any(|d| d.is_gateway && d.mac == "f0:00:00:00:00:01")
    );
    assert_eq!(f.with(|s| s.unauthorised), 0);
    // A rename keeps the client and its memberships (ids are stable).
    f.with(|st| st.sites[0].users[1]["name"] = "Work laptop".into());
    let inv = read::read(&client(&cfg), &cfg, "r2".into()).await;
    let laptop = inv.sites[0]
        .clients
        .iter()
        .find(|c| c.mac == "aa:bb:cc:00:00:02")
        .unwrap();
    assert_eq!(
        (laptop.name.as_deref(), laptop.groups.as_slice()),
        (Some("Work laptop"), &["g1".to_owned()][..])
    );
}

/// A list that fails part-way leaves the read incomplete with the reason; a role short of admin
/// leaves writes off; an unknown site is `not_found`.
#[tokio::test]
async fn partial_reads_are_never_complete() {
    let f = Fixture::start(
        vec![site("s1", "default", "admin"), site("s2", "branch", "readonly")],
        Duration::ZERO,
    )
    .await;
    let cfg = f.config(&["s1", "s2"], true);
    f.with(|s| s.fail.insert("/branch/stat/device".into(), 500));
    let inv = read::read(&client(&cfg), &cfg, "r1".into()).await;
    assert!(!inv.complete);
    assert_eq!(inv.error.as_ref().unwrap().code, "http_500");
    assert_eq!(inv.sites.len(), 1, "what it had read, never sent as complete");
    f.with(|s| s.fail.clear());
    let inv = read::read(&client(&cfg), &cfg, "r2".into()).await;
    assert!(inv.complete);
    assert_eq!(inv.capabilities.role, Role::ReadOnly);
    assert!(!inv.capabilities.writes, "a read-only key never writes");
    let cfg = f.config(&["s1", "s9"], true);
    let inv = read::read(&client(&cfg), &cfg, "r3".into()).await;
    assert_eq!(inv.error.unwrap().code, code::NOT_FOUND);
    // A wrong key: unauthorized.
    let bad = ControllerClient::new(&cfg, "wrong").unwrap();
    let inv = read::read(&bad, &cfg, "r4".into()).await;
    assert_eq!(inv.error.unwrap().code, code::UNAUTHORIZED);
}

/// Trust is the config's: the pinned leaf or the private CA; otherwise nothing is sent.
#[tokio::test]
async fn controller_tls_is_verified_before_the_key_is_sent() {
    let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
    let mut cfg = f.config(&["s1"], false);
    assert!(
        read::read(&client(&cfg), &cfg, "r1".into()).await.complete,
        "pinned leaf"
    );
    cfg.pin_sha256 = Some("0".repeat(64));
    let before = f.with(|s| s.requests.len());
    let inv = read::read(&client(&cfg), &cfg, "r2".into()).await;
    assert_eq!(inv.error.unwrap().code, code::TLS_UNTRUSTED);
    cfg.pin_sha256 = None;
    let inv = read::read(&client(&cfg), &cfg, "r3".into()).await;
    assert_eq!(
        inv.error.unwrap().code,
        code::TLS_UNTRUSTED,
        "the Mozilla roots don't vouch for it"
    );
    assert_eq!(
        f.with(|s| s.requests.len()),
        before,
        "no request on an untrusted connection"
    );
    cfg.trust_store = Some(f.ca_pem.clone());
    assert!(
        read::read(&client(&cfg), &cfg, "r4".into()).await.complete,
        "private CA"
    );
}

// ---------------------------------------------------------------------------------------------
// Writes

fn w(id: &str, op: WriteOp) -> ControllerWrite {
    ControllerWrite {
        id: id.into(),
        generation: "gen1".into(),
        site: "s1".into(),
        op,
    }
}

/// Deltas keep other members and groups; renames and creations are read back.
#[tokio::test]
async fn writes_change_only_what_they_name_and_are_read_back() {
    let mut s = site("s1", "default", "admin");
    s.tags = Some(vec![
        json!({"_id": "t1", "name": "Picket:Profile:iot", "member_table": ["f0:00:00:00:00:02"]}),
    ]);
    let f = Fixture::start(vec![s], Duration::ZERO).await;
    let cfg = f.config(&["s1"], true);
    let c = client(&cfg);
    let done = write::apply(
        &c,
        "default",
        &w(
            "w1",
            WriteOp::SetClientGroups {
                mac: "aa:bb:cc:00:00:02".into(),
                add: vec!["g2".into()],
                remove: vec!["g1".into()],
            },
        ),
    )
    .await
    .unwrap();
    assert!(done.verified);
    let groups = f.with(|s| s.sites[0].groups.clone());
    assert_eq!(
        groups[0]["members"],
        json!(["aa:bb:cc:00:00:01"]),
        "only that MAC left g1"
    );
    assert_eq!(
        groups[1]["members"],
        json!(["aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"])
    );
    assert_eq!(groups[1]["name"], "Streaming", "the rest of the group as it was");

    let done = write::apply(
        &c,
        "default",
        &w(
            "w2",
            WriteOp::RenameClient {
                mac: "aa:bb:cc:00:00:02".into(),
                name: "Homework".into(),
            },
        ),
    )
    .await
    .unwrap();
    assert!(done.verified);

    let done = write::apply(
        &c,
        "default",
        &w(
            "w3",
            WriteOp::SetDeviceTags {
                mac: "f0:00:00:00:00:01".into(),
                add: vec!["t1".into()],
                remove: vec![],
            },
        ),
    )
    .await
    .unwrap();
    assert!(done.verified);
    assert_eq!(
        f.with(|s| s.sites[0].tags.as_ref().unwrap()[0]["member_table"].clone()),
        json!(["f0:00:00:00:00:02", "f0:00:00:00:00:01"])
    );

    let create = w(
        "w4",
        WriteOp::CreateGroup {
            kind: GroupKind::ClientGroup,
            name: "Picket:Profile:guests".into(),
        },
    );
    let done = write::apply(&c, "default", &create).await.unwrap();
    assert!(done.verified && done.created.is_some());
    // The same name again: nothing is made, nothing bound by name.
    let before = f.writes_seen().len();
    let e = write::apply(&c, "default", &create).await.unwrap_err();
    assert_eq!(e.code, code::INVALID);
    assert_eq!(f.writes_seen().len(), before);

    // A group that isn't there: nothing is written.
    let e = write::apply(
        &c,
        "default",
        &w(
            "w5",
            WriteOp::SetClientGroups {
                mac: "aa:bb:cc:00:00:02".into(),
                add: vec!["gone".into()],
                remove: vec![],
            },
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(e.code, code::NOT_FOUND);
    assert_eq!(f.writes_seen().len(), before);

    // A later read confirms what a write did.
    let inv = read::read(&c, &cfg, "r1".into()).await;
    assert!(write::confirms(
        &create.op,
        &inv.sites[0],
        done.created.as_deref()
    ));

    // A creation the controller answers without the new id is accepted, never verified by
    // finding an object of its name: that could be another's.
    f.with(|s| s.anonymous_creates = true);
    let anonymous = w(
        "w6",
        WriteOp::CreateGroup {
            kind: GroupKind::ClientGroup,
            name: "Picket:Profile:visitors".into(),
        },
    );
    let done = write::apply(&c, "default", &anonymous).await.unwrap();
    assert_eq!(
        done,
        write::Done {
            created: None,
            verified: false
        }
    );
    let inv = read::read(&c, &cfg, "r2".into()).await;
    assert!(
        inv.sites[0]
            .groups
            .iter()
            .any(|g| g.name == "Picket:Profile:visitors")
    );
    assert!(!write::confirms(&anonymous.op, &inv.sites[0], None));
}

/// What a read can't trust makes it incomplete, never a complete read with less in it: two
/// sides of a membership that disagree, a legacy reply without its data or with fewer entries
/// than it counts, a device whose MAC isn't one, an object listed twice.
#[tokio::test]
async fn untrustworthy_lists_leave_the_read_incomplete() {
    let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
    let cfg = f.config(&["s1"], false);
    let c = client(&cfg);
    let base = f.with(|s| s.sites[0].clone());
    type Change = fn(&mut Site);
    let cases: [(&str, &str, Change); 5] = [
        // The laptop was taken out of g1, but its record still says g1 (read before the change).
        ("stale membership", code::INCONSISTENT, |s| {
            s.groups[0]["members"] = json!(["aa:bb:cc:00:00:01"]);
        }),
        (
            "a record naming a group that doesn't list it",
            code::INCONSISTENT,
            |s| {
                s.users[1]["network_members_group_ids"] = json!(["g1", "g2"]);
            },
        ),
        ("a device without a MAC", code::INCOMPATIBLE, |s| {
            s.devices[1]["mac"] = json!("not-a-mac");
        }),
        ("a network twice", code::INCOMPATIBLE, |s| {
            let n = s.networks[0].clone();
            s.networks.push(n);
        }),
        ("a group member that isn't a MAC", code::INCOMPATIBLE, |s| {
            s.groups[1]["members"] = json!(["aa:bb:cc:00:00:01", "x"]);
        }),
    ];
    for (n, (what, want, change)) in cases.into_iter().enumerate() {
        f.with(|s| {
            s.sites[0] = base.clone();
            change(&mut s.sites[0]);
        });
        let inv = read::read(&c, &cfg, format!("r{n}")).await;
        assert!(!inv.complete, "{what}");
        assert_eq!(inv.error.as_ref().unwrap().code, want, "{what}: {:?}", inv.error);
    }
    f.with(|s| s.sites[0] = base.clone());
    assert!(read::read(&c, &cfg, "ok".into()).await.complete);

    // The legacy envelope: `data` absent, or fewer entries than `meta.count`.
    let none: read::Legacy<read::WClient> = serde_json::from_value(json!({"meta": {"rc": "ok"}})).unwrap();
    assert_eq!(none.ok("/x").unwrap_err().code, code::INCOMPATIBLE);
    let cut: read::Legacy<read::WClient> = serde_json::from_value(
        json!({"meta": {"rc": "ok", "count": 3}, "data": [{"mac": "aa:bb:cc:00:00:01"}]}),
    )
    .unwrap();
    assert_eq!(cut.ok("/x").unwrap_err().code, code::TRUNCATED);
    let whole: read::Legacy<read::WClient> = serde_json::from_value(
        json!({"meta": {"rc": "ok", "count": "1"}, "data": [{"mac": "aa:bb:cc:00:00:01"}]}),
    )
    .unwrap();
    assert_eq!(whole.ok("/x").unwrap().len(), 1);
}

// ---------------------------------------------------------------------------------------------
// The worker and the assignment, end to end with the mock core

fn tuning(d: &Dirs) -> Tuning {
    let mut t = Tuning {
        platform: Some(picket_edge::paths::HostPlatform::Debian),
        clock: Some(picket_edge::clock::Clock::fixed(true)),
        update_result: Some(d.result.clone()),
        service: Some(false),
        firmware_file: d.data.join("no-such-version-file"),
        import_every: Duration::from_millis(200),
        neighbours: Some(picket_edge::neighbours::Neighbours::new()),
        ..Default::default()
    };
    t.session.heartbeat = Duration::from_millis(200);
    t.session.backoff_min = Duration::from_millis(50);
    t.session.backoff_max = Duration::from_millis(200);
    t.convergence.retry_min = Duration::from_millis(50);
    t.convergence.retry_max = Duration::from_millis(200);
    t.shipper.tick = Duration::from_millis(50);
    t.supervisor.min = Duration::from_millis(20);
    t.unifi.dnsfilter = vec![];
    t.unifi.dnsmasq = vec![];
    t.controller.tick = Duration::from_millis(50);
    t.controller.coalesce = Duration::from_millis(50);
    t.controller.min_gap = Duration::from_millis(300);
    t.controller.retry = Duration::from_millis(300);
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

fn doc(extra: Value) -> Value {
    let mut v = json!({
        "edge": {"id": "e-01", "name": "test-edge", "platform": "debian"},
        "listeners": [{"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"}],
        "default_profile": "default",
        "profiles": {"default": {}},
        "logging": {"spool_after_s": 1, "batch_max": 1000},
    });
    for (k, x) in extra.as_object().unwrap() {
        v[k] = x.clone();
    }
    v
}

/// Starts an edge whose config makes it the designated edge for `f`, with the key sealed in its
/// envelope, without waiting for a successful read.
async fn designate(core: &MockCore, d: &Dirs, f: &Fixture, writes: bool, t: Tuning) -> (Running, String) {
    write_edge_json(&d.config, Some(core), json!({}));
    core.set_config(&doc(json!({})));
    let r = start(d, t).await;
    assert!(wait_until(T, || core.edge_secrets_key().is_some()).await);
    let env = core.seal_secrets(&core.edge_secrets_key().unwrap(), &[("unifi_key", "r1", KEY)]);
    let controller = serde_json::to_value(f.config(&["s1"], writes)).unwrap();
    let m = core.set_config(&doc(
        json!({"secrets": {"id": env}, "unifi": {"controller": controller}}),
    ));
    core.changed(&m);
    (r, env)
}

async fn designated(core: &MockCore, d: &Dirs, f: &Fixture, writes: bool, t: Tuning) -> (Running, String) {
    let (r, env) = designate(core, d, f, writes, t).await;
    assert!(
        wait_until(T, || core.with(|s| s.inventories.iter().any(|i| i.complete))).await,
        "a complete read reaches core: {:?} {:?}",
        core.with(|s| s.inventories.last().map(|i| i.error.clone())),
        r.edge.conditions.snapshot()
    );
    (r, env)
}

/// The designated edge reads at start, sends complete inventories, makes core's writes once
/// each with their read-back, answers a refresh request, and reads again soon after the
/// neighbour table shows a MAC it didn't know (coalesced).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_designated_edge_reads_writes_and_refreshes() {
    let core = MockCore::start().await;
    let d = dirs();
    let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
    let (r, env) = designated(&core, &d, &f, true, tuning(&d)).await;
    let edge = Arc::clone(&r.edge);
    assert_eq!(f.with(|s| s.unauthorised), 0);
    let inv = core
        .with(|s| s.inventories.iter().rev().find(|i| i.complete).cloned())
        .unwrap();
    assert_eq!(inv.sites[0].clients.len(), 2);

    // Writes, and a refresh.
    let writes = json!([
        {"id": "w1", "generation": "gen1", "site": "s1", "op": {"set_client_groups": {"mac": "aa:bb:cc:00:00:02", "add": ["g2"]}}},
        {"id": "w2", "generation": "gen1", "site": "s1", "op": {"rename_client": {"mac": "aa:bb:cc:00:00:01", "name": "Kids tablet"}}},
        {"id": "w3", "generation": "gen1", "site": "s9", "op": {"rename_client": {"mac": "aa:bb:cc:00:00:01", "name": "x"}}},
        // Asked under another controller: never made with this one, nor reported.
        {"id": "w4", "generation": "gen0", "site": "s1", "op": {"rename_client": {"mac": "aa:bb:cc:00:00:01", "name": "old"}}},
        // The controller has no device tags: failed with nothing sent.
        {"id": "w5", "generation": "gen1", "site": "s1", "op": {"set_device_tags": {"mac": "f0:00:00:00:00:01", "add": ["t1"]}}}
    ]);
    let controller = serde_json::to_value(f.config(&["s1"], true)).unwrap();
    let m = core.set_config(&doc(json!({
        "secrets": {"id": env}, "unifi": {"controller": controller.clone()},
        "controller_writes": writes, "controller_refresh": "0123456789abcdef"
    })));
    core.changed(&m);
    let state_of = |id: &str| {
        edge.state
            .get()
            .applied
            .controller_writes
            .get(id)
            .map(|r| r.state)
    };
    assert!(
        wait_until(T, || state_of("w1") == Some(WriteState::Verified)
            && state_of("w2") == Some(WriteState::Verified)
            && state_of("w3") == Some(WriteState::Failed)
            && state_of("w5") == Some(WriteState::Failed))
        .await,
        "{:?}",
        edge.state.get().applied.controller_writes
    );
    assert_eq!(state_of("w4"), None, "another generation's write waits");
    assert_eq!(
        edge.state.get().applied.controller_writes["w5"]
            .error
            .as_ref()
            .unwrap()
            .code,
        code::UNSUPPORTED
    );
    assert!(
        wait_until(T, || edge.state.get().applied.controller_refresh.as_deref()
            == Some("0123456789abcdef"))
        .await
    );
    let puts = f.writes_seen().len();
    assert_eq!(puts, 2, "one put per write: {:?}", f.writes_seen());
    assert!(
        wait_until(T, || core.with(|s| s.heartbeats.last().is_some_and(|h| h
            .applied
            .controller_writes
            .len()
            == 4)))
        .await,
        "reported to core"
    );
    // Each once: later rounds don't write again.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(f.writes_seen().len(), puts);
    // A manifest without them drops their results.
    let m = core.set_config(&doc(
        json!({"secrets": {"id": env}, "unifi": {"controller": controller}}),
    ));
    core.changed(&m);
    assert!(wait_until(T, || edge.state.get().applied.controller_writes.is_empty()).await);

    // A MAC the last read didn't know: one coalesced read soon, then one retry, no more.
    tokio::time::sleep(Duration::from_millis(400)).await;
    let reads = f.reads_of("/stat/sta");
    let mac = picket_edge::neighbours::parse_mac("aa:bb:cc:00:00:99").unwrap();
    edge.neighbours.apply(&[
        picket_edge::neighbours::Change::Upsert {
            ip: "192.168.1.50".parse().unwrap(),
            mac,
        },
        picket_edge::neighbours::Change::Upsert {
            ip: "192.168.1.51".parse().unwrap(),
            mac,
        },
    ]);
    assert!(
        wait_until(T, || f.reads_of("/stat/sta") >= reads + 2).await,
        "a read and one retry"
    );
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(
        f.reads_of("/stat/sta"),
        reads + 2,
        "the gains coalesce, and the retry happens once"
    );

    // A known client at an address the last read didn't give it (it moved, or took another's
    // address): a read soon. IPv6 addresses are read at most once a minute.
    let reads = f.reads_of("/stat/sta");
    let tablet = picket_edge::neighbours::parse_mac("aa:bb:cc:00:00:01").unwrap();
    edge.neighbours.apply(&[picket_edge::neighbours::Change::Upsert {
        ip: "fd00::1234".parse().unwrap(),
        mac: tablet,
    }]);
    assert!(
        wait_until(T, || f.reads_of("/stat/sta") > reads).await,
        "a new IPv6 address"
    );
    tokio::time::sleep(Duration::from_millis(400)).await;
    let reads = f.reads_of("/stat/sta");
    edge.neighbours.apply(&[picket_edge::neighbours::Change::Upsert {
        ip: "fd00::1235".parse().unwrap(),
        mac: tablet,
    }]);
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(f.reads_of("/stat/sta"), reads, "the next IPv6 address waits");
    edge.neighbours.apply(&[picket_edge::neighbours::Change::Upsert {
        ip: "192.168.1.77".parse().unwrap(),
        mac: tablet,
    }]);
    assert!(
        wait_until(T, || f.reads_of("/stat/sta") > reads).await,
        "a move is read soon"
    );
    r.shutdown().await;
}

/// A read-only key, or writes off in Picket: every write fails with nothing sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn read_only_keys_and_disabled_writes_never_write() {
    for (role, writes, want) in [
        ("readonly", true, code::READ_ONLY),
        ("admin", false, code::WRITES_DISABLED),
    ] {
        let core = MockCore::start().await;
        let d = dirs();
        let f = Fixture::start(vec![site("s1", "default", role)], Duration::ZERO).await;
        let (r, env) = designated(&core, &d, &f, writes, tuning(&d)).await;
        let controller = serde_json::to_value(f.config(&["s1"], writes)).unwrap();
        let m = core.set_config(&doc(json!({
            "secrets": {"id": env}, "unifi": {"controller": controller},
            "controller_writes": [
                {"id": "w1", "generation": "gen1", "site": "s1", "op": {"set_client_groups": {"mac": "aa:bb:cc:00:00:02", "add": ["g2"]}}},
                {"id": "w2", "generation": "gen1", "site": "s1", "op": {"create_group": {"kind": "client_group", "name": "Picket:Profile:x"}}}
            ]
        })));
        core.changed(&m);
        let edge = Arc::clone(&r.edge);
        assert!(
            wait_until(T, || {
                let a = edge.state.get().applied.controller_writes.clone();
                ["w1", "w2"].iter().all(|id| {
                    a.get(*id).is_some_and(|r| {
                        r.state == WriteState::Failed && r.error.as_ref().unwrap().code == want
                    })
                })
            })
            .await,
            "{role}: {:?}",
            edge.state.get().applied.controller_writes
        );
        assert!(f.writes_seen().is_empty(), "{role}: {:?}", f.writes_seen());
        r.shutdown().await;
    }
}

/// Core rejects an inventory for a different generation, including a failed read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_controller_timeout_reports_the_generation_that_started_the_read() {
    let core = MockCore::start().await;
    let d = dirs();
    let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::from_secs(1)).await;
    let mut t = tuning(&d);
    t.controller.read_deadline = Duration::from_millis(50);
    let (r, _) = designate(&core, &d, &f, false, t).await;
    assert!(
        wait_until(T, || core.with(|s| s.inventories.iter().any(|i| !i.complete
            && i.generation == "gen1"
            && i.started_at < i.observed_at
            && i.error.as_ref().is_some_and(|e| e.code == code::TIMEOUT))))
        .await
    );
    r.shutdown().await;
}

/// A controller that fails holds `unifi_controller` (keyed by the error) and still tells core
/// with an incomplete read; the next complete read clears it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_reads_hold_a_condition_and_are_retried() {
    let core = MockCore::start().await;
    let d = dirs();
    let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
    let (r, _) = designated(&core, &d, &f, false, tuning(&d)).await;
    let edge = Arc::clone(&r.edge);
    f.with(|s| s.fail.insert("/stat/sta".into(), 503));
    edge.controller.hint();
    let held = |k: &str| edge.conditions.is_set("unifi_controller", Some(k));
    assert!(
        wait_until(T, || held("http_503")).await,
        "{:?}",
        edge.conditions.snapshot()
    );
    assert!(
        wait_until(T, || core
            .with(|s| s.inventories.last().is_some_and(|i| !i.complete)))
        .await
    );
    f.with(|s| s.fail.clear());
    assert!(wait_until(T, || !held("http_503")).await, "a retry clears it");
    // The controller condition clears before the recovered inventory reaches Core.
    assert!(
        wait_until(T, || core
            .with(|s| s.inventories.last().is_some_and(|i| i.complete)))
        .await
    );
    r.shutdown().await;
}

/// An integrated edge fetches the leased assignment, verifies, stores and reports it; a
/// restart applies the stored one under the same lease; an expired lease grants nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_assignment_is_verified_stored_and_leased() {
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    core.set_config(&doc(json!({})));
    let r = start(&d, tuning(&d)).await;
    let edge = Arc::clone(&r.edge);
    let a = picket_api::unifi::Assignment {
        site: "s1".into(),
        ..Default::default()
    };
    let bytes = serde_json::to_vec(&a).unwrap();
    let id = picket_api::ids::object_id(&bytes);
    let fp = edge.identity.fp_path();
    core.with(|s| {
        s.objects
            .insert(format!("assignments/{fp}/{id}.json"), bytes.clone())
    });
    let now = jiff::Timestamp::now().as_second();
    let lease = json!({"id": id, "observed_at": now - 10, "expires_at": now + 3600});
    let m = core.set_config(&doc(json!({"unifi": {"site": "s1"}, "assignment": lease})));
    core.changed(&m);
    assert!(
        wait_until(T, || core.with(|s| s.heartbeats.last().is_some_and(|h| h
            .have
            .assignment
            .as_deref()
            == Some(id.as_str()))))
        .await,
        "reported in use"
    );
    assert_eq!(
        edge.state.get().unifi_assignment.as_ref().unwrap().expires_at,
        now + 3600
    );
    assert!(d.data.join(format!("assignments/{id}.json")).exists());
    assert!(!edge.conditions.is_set("unifi_assignment", Some("missing")));

    // An assignment that isn't the one named is refused, and the old one stops granting.
    let other = picket_api::unifi::Assignment {
        site: "s1".into(),
        adoption_known: true,
        ..Default::default()
    };
    let other_id = picket_api::ids::object_id(&serde_json::to_vec(&other).unwrap());
    core.with(|s| {
        s.objects
            .insert(format!("assignments/{fp}/{other_id}.json"), b"{}".to_vec())
    });
    let m = core.set_config(&doc(json!({"unifi": {"site": "s1"},
        "assignment": {"id": other_id, "observed_at": now - 5, "expires_at": now + 3600}})));
    core.changed(&m);
    assert!(wait_until(T, || edge.conditions.is_set("unifi_assignment", Some("missing"))).await);
    assert!(edge.assignment.held().is_none());

    // Back to the first, then a lease that has ended.
    let m = core.set_config(&doc(json!({"unifi": {"site": "s1"},
        "assignment": {"id": id, "observed_at": now - 7200, "expires_at": now - 1}})));
    core.changed(&m);
    assert!(wait_until(T, || edge.conditions.is_set("unifi_assignment", Some("expired"))).await);
    assert!(picket_edge::assignment::have(&edge).is_none());
    r.shutdown().await;

    // A restart without core: the stored assignment under its stored (ended) lease, never renewed.
    drop(core);
    let r = start(&d, tuning(&d)).await;
    let held = r
        .edge
        .assignment
        .held()
        .expect("stored assignment applies at start");
    assert_eq!(held.lease.expires_at, now - 1);
    assert!(picket_edge::assignment::have(&r.edge).is_none());
    r.shutdown().await;
}

/// After each complete read the designated edge sends the site's moves and the controller's
/// history to core, one batch per site, in the same serialised pass. A batch core didn't
/// acknowledge moves nothing: the next read sends every MAC again and reads the history from the
/// same start. Once acknowledged, the next history read resumes at that end, a little earlier,
/// and only moves are sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn topology_follows_each_complete_read_and_resumes() {
    use picket_api::unifi::{TOPOLOGY_BACKFILL_MS, TOPOLOGY_OVERLAP_MS, TopologySource};
    let core = MockCore::start().await;
    let d = dirs();
    let now = jiff::Timestamp::now().as_millisecond();
    let mut s = site("s1", "default", "admin");
    s.events = Some(vec![
        json!({"_id": "e2", "key": "EVT_WU_Roam", "time": now - 60_000, "user": "aa:bb:cc:00:00:01",
               "ap_from": "f0:00:00:00:00:03", "ap_to": "f0:00:00:00:00:02", "ssid": "home"}),
        json!({"_id": "e1", "key": "EVT_LU_Connected", "time": now - 3_600_000, "user": "aa:bb:cc:00:00:02",
               "sw": "f0:00:00:00:00:01", "port": 5}),
        json!({"_id": "e0", "key": "EVT_AP_Upgraded", "time": now - 7_200_000}),
    ]);
    s.timeline = Some(vec![
        json!({"timestamp": now - 3_600_000, "client_mac": "aa:bb:cc:00:00:02",
        "device_mac": "f0:00:00:00:00:01", "port_idx": 5, "event": "connected", "_id": "t1"}),
    ]);
    core.with(|st| st.topology_fail = 1);
    let f = Fixture::start(vec![s], Duration::ZERO).await;
    let (r, _env) = designated(&core, &d, &f, false, tuning(&d)).await;
    let edge = Arc::clone(&r.edge);
    assert!(
        wait_until(T, || core.with(|st| st.topology_fail == 0)).await,
        "the first batch was refused"
    );
    assert!(edge.state.get().unifi_topology_cursor.is_none());
    assert!(
        core.with(|st| st
            .inventories
            .iter()
            .any(|i| i.complete && i.capabilities.port_history)),
        "the port timeline is readable"
    );

    edge.controller.hint();
    assert!(wait_until(T, || core.with(|st| !st.topologies.is_empty())).await);
    let first = core.with(|st| st.topologies[0].clone());
    assert_eq!(first.site, "s1");
    assert!(first.check().is_ok());
    let snapshot = first
        .events
        .iter()
        .filter(|e| e.source == TopologySource::Snapshot)
        .count();
    assert_eq!(
        snapshot, 3,
        "the active client and both devices, again: {first:?}"
    );
    let mut history: Vec<&str> = first
        .events
        .iter()
        .filter(|e| e.source == TopologySource::History)
        .map(|e| e.key.as_str())
        .collect();
    history.sort_unstable();
    assert_eq!(
        history,
        ["h:e2", "p:t1"],
        "roams, and wired moves from the port timeline rather than the event list"
    );
    let from = first.history_from_ms.unwrap();
    assert!(
        from <= now - TOPOLOGY_BACKFILL_MS + 60_000,
        "the first read backfills the window"
    );
    let to = first.history_to_ms.unwrap();
    assert!(
        wait_until(T, || picket_edge::state::TopologyCursor::get(
            edge.state.get().unifi_topology_cursor.as_ref(),
            &first.generation,
            "s1"
        ) == Some(picket_edge::state::HistoryCursor {
            through_ms: to,
            caught_up: true
        }))
        .await,
        "the acknowledged end is kept"
    );

    edge.controller.hint();
    assert!(wait_until(T, || core.with(|st| st.topologies.len() >= 2)).await);
    let second = core.with(|st| st.topologies[1].clone());
    assert_eq!(second.history_from_ms, Some(to - TOPOLOGY_OVERLAP_MS));
    assert!(
        second.events.iter().all(|e| e.source == TopologySource::History),
        "nothing moved: {:?}",
        second.events
    );
    assert_eq!(
        f.max_inflight.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "one request at a time"
    );
    r.shutdown().await;
}

// ---------------------------------------------------------------------------------------------
// The wired port timeline and hints from other integrated edges

fn port_entry(at: i64, mac: &str, port: u16, id: &str) -> Value {
    json!({"timestamp": at, "client_mac": mac, "device_mac": "f0:00:00:00:00:01", "port_idx": port,
           "event": "connected", "_id": id})
}

/// The timeline is read oldest first in windows that halve while a reply may be cut short, down
/// to a minute (past which it is a `truncated` gap), within a request bound; a missing endpoint
/// or a reply in an unknown format is a gap and claims nothing.
#[tokio::test]
async fn the_port_timeline_is_read_in_bounded_windows() {
    use picket_edge::controller::ports::{self, MAX_REQUESTS, SPLIT_AT, Status};
    let now = jiff::Timestamp::now().as_millisecond();
    let since = now - 4 * 60_000;
    let mut s = site("s1", "default", "admin");
    // A full reply's worth of moves 30 s into the interval, and one more later.
    let mut t: Vec<Value> = (0..SPLIT_AT)
        .map(|i| {
            port_entry(
                since + 30_000,
                "aa:bb:cc:00:00:05",
                1 + (i % 40) as u16,
                &format!("b{i}"),
            )
        })
        .collect();
    t.push(port_entry(since + 200_000, "aa:bb:cc:00:00:06", 3, "late"));
    s.timeline = Some(t);
    let f = Fixture::start(vec![s], Duration::ZERO).await;
    let c = client(&f.config(&["s1"], false));
    let devices = std::collections::BTreeSet::new();
    let p = ports::read_ports(&c, "default", since, now, &devices).await;
    assert_eq!(p.status, Status::Readable);
    assert_eq!(p.reached, now);
    assert_eq!(
        p.events.len(),
        SPLIT_AT + 1,
        "the minute held full is kept, as a gap"
    );
    assert_eq!(p.gaps.len(), 1);
    assert_eq!(
        (p.gaps[0].from_ms, p.gaps[0].to_ms, p.gaps[0].reason.as_str()),
        (since, since + 60_000, "truncated")
    );
    let reads = f.timeline_reads();
    assert_eq!(
        reads.first().map(String::as_str),
        Some(format!("start={since}&end={now}").as_str()),
        "one request for the whole interval first"
    );
    assert_eq!(
        reads.len(),
        5,
        "4 min → 2 → 1 min, and the other halves: {reads:?}"
    );

    // Busy everywhere: never more than the bound per read, and it reaches only as far as it read.
    let mut s = site("s1", "default", "admin");
    s.timeline = Some(
        (0..SPLIT_AT * 4)
            .map(|i| {
                port_entry(
                    since - 3_600_000 + i as i64 * 1_000,
                    "aa:bb:cc:00:00:05",
                    1,
                    &format!("x{i}"),
                )
            })
            .collect(),
    );
    let f = Fixture::start(vec![s], Duration::ZERO).await;
    let c = client(&f.config(&["s1"], false));
    let p = ports::read_ports(&c, "default", since - 3_600_000, now, &devices).await;
    assert!(f.timeline_reads().len() <= MAX_REQUESTS);
    assert_eq!(p.status, Status::Readable);
    assert!(p.reached > since - 3_600_000 && p.reached <= now, "{}", p.reached);
    assert!(p.events.iter().all(|e| e.at_ms <= p.reached));

    // No timeline, and one in a format this release can't read.
    let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
    let c = client(&f.config(&["s1"], false));
    let p = ports::read_ports(&c, "default", since, now, &devices).await;
    assert_eq!(p.status, Status::Unavailable("ports_unsupported"));
    assert_eq!((p.gaps[0].from_ms, p.gaps[0].to_ms), (since, now));
    assert!(p.events.is_empty());
    let mut s = site("s1", "default", "admin");
    s.timeline = Some(vec![
        port_entry(since + 1, "aa:bb:cc:00:00:05", 1, "ok"),
        json!({"timestamp": since + 2, "port": {"idx": 2}, "clients": ["aa:bb:cc:00:00:05"]}),
    ]);
    let f = Fixture::start(vec![s], Duration::ZERO).await;
    let c = client(&f.config(&["s1"], false));
    let p = ports::read_ports(&c, "default", since, now, &devices).await;
    assert_eq!(p.status, Status::Unavailable("ports_unrecognised"));
    assert!(p.events.is_empty(), "nothing from a reply it can't read");
}

/// A cable move the timeline shows wins over a read that still shows the old port: the batch
/// carries the port event, not the stale snapshot place, and claims the history it read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn port_events_win_over_a_stale_read() {
    use picket_api::unifi::TopologySource;
    let core = MockCore::start().await;
    let d = dirs();
    let now = jiff::Timestamp::now().as_millisecond();
    let mut s = site("s1", "default", "admin");
    s.sta.push(json!({
        "mac": "aa:bb:cc:00:00:07", "ip": "192.168.1.70", "network_id": "s1n1", "is_wired": true,
        "sw_mac": "f0:00:00:00:00:01", "sw_port": 3, "last_seen": 1_800_000_000, "hostname": "desk"
    }));
    s.events = Some(vec![
        json!({"_id": "e1", "key": "EVT_LU_Connected", "time": now - 120_000,
        "user": "aa:bb:cc:00:00:07", "sw": "f0:00:00:00:00:01", "port": 3}),
    ]);
    s.timeline = Some(vec![port_entry(now - 60_000, "aa:bb:cc:00:00:07", 8, "mv")]);
    let f = Fixture::start(vec![s], Duration::ZERO).await;
    let (r, _env) = designated(&core, &d, &f, false, tuning(&d)).await;
    assert!(wait_until(T, || core.with(|st| !st.topologies.is_empty())).await);
    let b = core.with(|st| st.topologies[0].clone());
    assert!(b.check().is_ok());
    let desk: Vec<_> = b.events.iter().filter(|e| e.mac == "aa:bb:cc:00:00:07").collect();
    assert_eq!(desk.len(), 1, "{desk:?}");
    assert_eq!(desk[0].key, "p:mv");
    assert_eq!(desk[0].source, TopologySource::History);
    assert_eq!(desk[0].uplink.port, Some(8));
    assert!(b.history_from_ms.is_some() && b.history_to_ms.is_some());
    assert!(
        b.events.iter().any(|e| e.source == TopologySource::Snapshot),
        "other places still go"
    );
    r.shutdown().await;
}

/// An integrated edge without the controller hints core when its neighbour table shows a new
/// device, address or link on an assignment network, coalesced, with one retry while no read
/// answers; nothing for an address outside them, nor while a DNS refusal was hinted recently.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn other_integrated_edges_hint_a_read() {
    use picket_edge::neighbours::Change;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    core.set_config(&doc(json!({})));
    let r = start(&d, tuning(&d)).await;
    let edge = Arc::clone(&r.edge);
    let a = picket_api::unifi::Assignment {
        site: "s1".into(),
        networks: vec![picket_api::unifi::NetworkAssignment {
            id: "n1".into(),
            subnets: vec!["192.168.20.1/24".into(), "2001:db8:20::1/64".into()],
            ..Default::default()
        }],
        ..Default::default()
    };
    let bytes = serde_json::to_vec(&a).unwrap();
    let id = picket_api::ids::object_id(&bytes);
    let fp = edge.identity.fp_path();
    core.with(|s| {
        s.objects
            .insert(format!("assignments/{fp}/{id}.json"), bytes.clone())
    });
    let now = jiff::Timestamp::now().as_second();
    let lease = json!({"id": id, "observed_at": now - 10, "expires_at": now + 3600});
    let m = core.set_config(&doc(json!({"unifi": {"site": "s1"}, "assignment": lease})));
    core.changed(&m);
    assert!(wait_until(T, || edge.assignment.held().is_some()).await);
    let hints = || -> Vec<String> {
        let mut v: Vec<String> = Vec::new();
        for h in core.with(|s| s.heartbeats.clone()) {
            if let Some(x) = h.unifi_hint
                && v.last() != Some(&x)
            {
                v.push(x);
            }
        }
        v
    };
    let mac = [0xaa, 0xbb, 0xcc, 0, 0, 0x20];
    let up = |ip: &str, mac, link| {
        edge.neighbours.apply_on(&[(
            Change::Upsert {
                ip: ip.parse().unwrap(),
                mac,
            },
            link,
        )]);
    };

    up("10.9.9.9", mac, 2);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(hints().is_empty(), "outside the assignment's networks");

    up("192.168.20.30", mac, 2);
    up("192.168.20.31", mac, 2);
    assert!(wait_until(T, || !hints().is_empty()).await, "a new device");
    // No read answers it (the lease rests on an older one): once more, then no more.
    assert!(wait_until(T, || hints().len() == 2).await, "the retry");
    tokio::time::sleep(Duration::from_millis(1000)).await;
    assert_eq!(hints().len(), 2, "one retry");
    for h in hints() {
        assert!(picket_api::unifi::is_object_id(&h), "{h}");
    }

    // A new IPv6 address alone hints at most once a minute; the device on another link doesn't
    // wait.
    up("2001:db8:20::5", mac, 2);
    assert!(
        wait_until(T, || hints().len() == 4).await,
        "an IPv6 address, and its retry"
    );
    up("2001:db8:20::6", mac, 2);
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(hints().len(), 4, "the next IPv6 address alone waits");
    up("2001:db8:20::6", mac, 3); // Same MAC and IP, new link.
    assert!(wait_until(T, || hints().len() >= 5).await, "a move between links");
    tokio::time::sleep(Duration::from_millis(1000)).await;
    let n = hints().len();

    // A DNS refusal a read may lift: one hint, then paced.
    edge.controller.note_unresolved();
    assert!(wait_until(T, || hints().len() > n).await, "a refusal");
    tokio::time::sleep(Duration::from_millis(1000)).await;
    let n = hints().len();
    edge.controller.note_unresolved();
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(hints().len(), n, "paced");
    r.shutdown().await;
}
