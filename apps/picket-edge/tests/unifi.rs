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
    /// `None`: no v2 `nat` (404).
    nat: Option<Vec<Value>>,
}

#[derive(Default)]
struct State {
    sites: Vec<Site>,
    /// Path suffix → status answered instead.
    fail: BTreeMap<String, u16>,
    /// Every request: method and path.
    requests: Vec<(Method, String)>,
    /// Requests without the right API key.
    unauthorised: usize,
    next_id: u32,
    /// Creations answer without the new object's id.
    anonymous_creates: bool,
    /// The next NAT create is made but answered 502 (an answer lost on the way).
    lose_nat_create: bool,
    /// NAT rules are stored with their destination filter rewritten to any port.
    nat_rewrite: bool,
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
    let nat_id = format!("{:024x}", 0xa000 + s.next_id);
    let lose = method == Method::POST && path.ends_with("/nat") && std::mem::take(&mut s.lose_nat_create);
    let rewrite = s.nat_rewrite;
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
        (Method::GET, true, "nat") => match &site.nat {
            Some(n) => reply(200, &Value::Array(n.clone())),
            None => reply(404, &json!({})),
        },
        (Method::POST, true, "nat") => match &mut site.nat {
            Some(n) => {
                let mut o = body.clone();
                o["_id"] = nat_id.into();
                o["rule_index"] = n.len().into();
                if rewrite {
                    o["destination_filter"]["filter_type"] = "NONE".into();
                }
                n.push(o.clone());
                if lose {
                    reply(502, &json!({}))
                } else {
                    reply(200, &o)
                }
            }
            None => reply(404, &json!({})),
        },
        (Method::PUT, true, r) if r.starts_with("nat/") => {
            let id = r.trim_start_matches("nat/");
            match site.nat.iter_mut().flatten().find(|x| x["_id"] == id) {
                Some(x) => {
                    *x = body.clone();
                    reply(200, &body)
                }
                None => reply(404, &json!({})),
            }
        }
        (Method::DELETE, true, r) if r.starts_with("nat/") => {
            let id = r.trim_start_matches("nat/").to_owned();
            match &mut site.nat {
                Some(n) if n.iter().any(|x| x["_id"] == id.as_str()) => {
                    n.retain(|x| x["_id"] != id.as_str());
                    reply(200, &json!({}))
                }
                _ => reply(404, &json!({})),
            }
        }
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

/// A site as Network 11.1.61 reports one: two networks, an active client in two groups with an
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
            json!({"mac": "f0:00:00:00:00:01", "name": "Gateway", "model": "UCGF", "type": "udm", "adopted": true, "state": 1, "ip": "192.168.1.1"}),
            json!({"mac": "f0:00:00:00:00:02", "name": "AP", "model": "U7", "type": "uap", "adopted": true, "state": 1,
                   "uplink": {"uplink_mac": "f0:00:00:00:00:01", "uplink_remote_port": 4}}),
        ],
        groups: vec![
            json!({"id": "g1", "name": "Picket:Profile:kids", "type": "CLIENTS", "members": ["aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"]}),
            json!({"id": "g2", "name": "Streaming", "type": "CLIENTS", "members": ["aa:bb:cc:00:00:01"]}),
        ],
        tags: None,
        events: None,
        nat: None,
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
/// envelope. Returns once its first complete read reached core.
async fn designated(core: &MockCore, d: &Dirs, f: &Fixture, writes: bool, t: Tuning) -> (Running, String) {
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

    // A known client at an IPv4 address the last read didn't give it (it moved, or took
    // another's address): a read soon. Its IPv6 addresses aren't chased.
    let reads = f.reads_of("/stat/sta");
    let tablet = picket_edge::neighbours::parse_mac("aa:bb:cc:00:00:01").unwrap();
    edge.neighbours.apply(&[picket_edge::neighbours::Change::Upsert {
        ip: "fd00::1234".parse().unwrap(),
        mac: tablet,
    }]);
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(f.reads_of("/stat/sta"), reads, "an IPv6 address alone");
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
    assert!(core.with(|s| s.inventories.last().is_some_and(|i| i.complete)));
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
        "the controller's history is readable"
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
    assert_eq!(history, ["h:e1", "h:e2"], "connects and roams, not other events");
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
        ) == Some(to))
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
// Port-53 NAT rules (#729 §5)

mod nat_rules {
    use super::*;
    use picket_api::unifi_nat::{Family, NatIntent, NatState, RedirectMode};
    use picket_edge::controller::nat::{self, Owned};

    /// Owned rules kept in memory, as `state.json` keeps them.
    #[derive(Default)]
    struct Mem(Mutex<BTreeMap<String, Owned>>, AtomicUsize);

    #[async_trait::async_trait]
    impl nat::Store for Mem {
        async fn save(&self, owned: &BTreeMap<String, Owned>) -> Result<(), String> {
            *self.0.lock().unwrap() = owned.clone();
            self.1.fetch_add(1, SeqCst);
            Ok(())
        }
    }

    fn ctx(writes: bool, role: Role) -> nat::Context {
        nat::Context {
            sites: BTreeMap::from([("s1".to_owned(), "default".to_owned())]),
            writes,
            role,
            now: 1_800_000_000,
        }
    }

    fn intent(
        key: &str,
        network: &str,
        family: Family,
        mode: RedirectMode,
        target: Option<&str>,
    ) -> NatIntent {
        NatIntent {
            key: key.into(),
            site: "s1".into(),
            network: network.into(),
            family,
            mode,
            target: target.map(|t| t.parse().unwrap()),
        }
    }

    /// An administrator's rule: port 443 of the Default network to a server.
    fn admin_rule() -> Value {
        json!({
            "_id": "admin1", "type": "DNAT", "description": "web server", "enabled": true,
            "in_interface": "s1n1", "ip_version": "IPV4", "protocol": "tcp", "ip_address": "192.168.1.50",
            "port": "443", "destination_filter": {"filter_type": "ADDRESS_AND_PORT", "address": "", "port": "443"},
            "source_filter": {"filter_type": "NONE"}
        })
    }

    async fn with_nat(rules: Vec<Value>) -> Fixture {
        let mut s = site("s1", "default", "admin");
        s.nat = Some(rules);
        Fixture::start(vec![s], Duration::ZERO).await
    }

    fn rules(f: &Fixture) -> Vec<Value> {
        f.with(|s| s.sites[0].nat.clone().unwrap_or_default())
    }

    /// A managed redirect is created, read back, updated in place, left alone when it is right,
    /// and removed on decommission; the administrator's rule is never touched.
    #[tokio::test]
    async fn managed_rules_live_through_create_update_and_decommission() {
        let f = with_nat(vec![admin_rule()]).await;
        let cfg = f.config(&["s1"], true);
        let c = client(&cfg);
        let store = Mem::default();
        let v4 = intent(
            "k4",
            "s1n2",
            Family::Ipv4,
            RedirectMode::Manage,
            Some("192.168.20.1:53"),
        );
        let v6 = intent(
            "k6",
            "s1n2",
            Family::Ipv6,
            RedirectMode::Manage,
            Some("[fd20::1]:53"),
        );
        let x = ctx(true, Role::Admin);

        let out = nat::reconcile(&c, &x, &[v4.clone(), v6.clone()], BTreeMap::new(), true, &store).await;
        assert!(!out.retry);
        for k in ["k4", "k6"] {
            assert_eq!(
                out.results[k].state,
                NatState::Verified,
                "{k}: {:?}",
                out.results[k]
            );
            assert!(out.results[k].conflicts.is_empty());
        }
        let id4 = out.owned["k4"].rule_id.clone().unwrap();
        assert!(out.owned.values().all(|o| o.marker.is_none()));
        assert_eq!(*store.0.lock().unwrap(), out.owned, "persisted");
        let r = rules(&f);
        assert_eq!(r.len(), 3);
        assert_eq!(r[0], admin_rule());
        let mine = r.iter().find(|x| x["_id"] == id4.as_str()).unwrap();
        assert_eq!(mine["in_interface"], "s1n2");
        assert_eq!(mine["ip_version"], "IPV4");
        assert_eq!(mine["protocol"], "tcp_udp");
        assert_eq!(mine["destination_filter"]["port"], "53");
        assert_eq!(
            (mine["ip_address"].as_str(), mine["port"].as_str()),
            (Some("192.168.20.1"), Some("53"))
        );

        // Nothing to do: reads only.
        let before = f.writes_seen().len();
        let out = nat::reconcile(&c, &x, &[v4.clone(), v6.clone()], out.owned, true, &store).await;
        assert_eq!(f.writes_seen().len(), before);
        assert_eq!(out.results["k4"].state, NatState::Verified);

        // A replacement listener on 5353: the same rule, updated in place.
        let moved = NatIntent {
            target: Some("192.168.20.1:5353".parse().unwrap()),
            ..v4.clone()
        };
        let out = nat::reconcile(&c, &x, &[moved, v6.clone()], out.owned, true, &store).await;
        assert_eq!(out.results["k4"].state, NatState::Verified);
        assert_eq!(out.owned["k4"].rule_id.as_deref(), Some(id4.as_str()));
        let w = f.writes_seen();
        assert_eq!(w.last().unwrap().0, Method::PUT);
        assert!(w.last().unwrap().1.ends_with(&format!("/nat/{id4}")));
        let r = rules(&f);
        assert_eq!(r.len(), 3);
        assert_eq!(
            r.iter().find(|x| x["_id"] == id4.as_str()).unwrap()["port"],
            "5353"
        );

        // Decommission: IPv6 off. Its rule goes, the rest stays.
        let moved = NatIntent {
            target: Some("192.168.20.1:5353".parse().unwrap()),
            ..v4.clone()
        };
        let out = nat::reconcile(&c, &x, std::slice::from_ref(&moved), out.owned, true, &store).await;
        assert!(!out.owned.contains_key("k6"));
        assert!(!out.results.contains_key("k6"));
        assert_eq!(rules(&f).len(), 2);
        assert_eq!(f.writes_seen().last().unwrap().0, Method::DELETE);

        // Every network off: Picket's rules are gone, the administrator's stays as it was.
        let out = nat::reconcile(&c, &x, &[], out.owned, true, &store).await;
        assert!(out.owned.is_empty() && out.results.is_empty());
        assert_eq!(rules(&f), vec![admin_rule()]);
        assert!(f.writes_seen().iter().all(|(_, p)| !p.contains("admin1")));
        assert_eq!(f.max_inflight.load(SeqCst), 1, "one request at a time");
    }

    /// Check mode, writes off and a read-only key read and report but never write.
    #[tokio::test]
    async fn check_mode_and_read_only_keys_never_write() {
        let theirs = json!({
            "_id": "theirs", "type": "DNAT", "enabled": true, "in_interface": "s1n1", "ip_version": "IPV4",
            "protocol": "tcp_udp", "ip_address": "192.168.1.1", "port": "53",
            "destination_filter": {"filter_type": "ADDRESS_AND_PORT", "address": "", "port": "53"},
            "source_filter": {"filter_type": "NONE"}, "description": "DNS to gateway"
        });
        let f = with_nat(vec![admin_rule(), theirs.clone()]).await;
        let cfg = f.config(&["s1"], true);
        let c = client(&cfg);
        let store = Mem::default();
        let present = intent(
            "a",
            "s1n1",
            Family::Ipv4,
            RedirectMode::Check,
            Some("192.168.1.1:53"),
        );
        let missing = intent(
            "b",
            "s1n2",
            Family::Ipv4,
            RedirectMode::Check,
            Some("192.168.20.1:53"),
        );
        let wrong_port = intent(
            "c",
            "s1n1",
            Family::Ipv4,
            RedirectMode::Check,
            Some("192.168.1.1:5353"),
        );
        let out = nat::reconcile(
            &c,
            &ctx(true, Role::Admin),
            &[present, missing, wrong_port],
            BTreeMap::new(),
            true,
            &store,
        )
        .await;
        assert_eq!(out.results["a"].state, NatState::Present);
        assert_eq!(out.results["a"].matched.as_deref(), Some("theirs"));
        assert!(out.owned.is_empty(), "a match is never adopted");
        assert_eq!(out.results["b"].state, NatState::Missing);
        assert_eq!(out.results["c"].state, NatState::Conflict);
        assert_eq!(out.results["c"].conflicts, ["theirs"]);

        let m = intent(
            "m",
            "s1n2",
            Family::Ipv4,
            RedirectMode::Manage,
            Some("192.168.20.1:53"),
        );
        let out = nat::reconcile(
            &c,
            &ctx(false, Role::Admin),
            std::slice::from_ref(&m),
            BTreeMap::new(),
            true,
            &store,
        )
        .await;
        assert_eq!(out.results["m"].state, NatState::WritesDisabled);
        let out = nat::reconcile(
            &c,
            &ctx(true, Role::ReadOnly),
            std::slice::from_ref(&m),
            BTreeMap::new(),
            true,
            &store,
        )
        .await;
        assert_eq!(out.results["m"].state, NatState::ReadOnly);
        assert!(f.writes_seen().is_empty(), "{:?}", f.writes_seen());
        assert_eq!(store.1.load(SeqCst), 0, "nothing to own");
        assert_eq!(rules(&f), vec![admin_rule(), theirs]);
    }

    /// An administrator's rule on the same traffic blocks Picket's writes; one elsewhere doesn't.
    #[tokio::test]
    async fn conflicting_rules_block_writes_and_keep_what_picket_owns() {
        let exclude = json!({
            "_id": "excl", "type": "DNAT", "exclude": true, "enabled": true, "in_interface": "s1n2",
            "protocol": "udp", "destination_filter": {"port": "53"}
        });
        let f = with_nat(vec![admin_rule(), exclude]).await;
        let cfg = f.config(&["s1"], true);
        let c = client(&cfg);
        let store = Mem::default();
        let x = ctx(true, Role::Admin);
        let blocked = intent(
            "k",
            "s1n2",
            Family::Ipv4,
            RedirectMode::Manage,
            Some("192.168.20.1:53"),
        );
        let free = intent(
            "j",
            "s1n1",
            Family::Ipv4,
            RedirectMode::Manage,
            Some("192.168.1.1:53"),
        );
        let out = nat::reconcile(&c, &x, &[blocked.clone(), free], BTreeMap::new(), true, &store).await;
        assert_eq!(out.results["k"].state, NatState::Conflict);
        assert_eq!(out.results["k"].conflicts, ["excl"]);
        assert_eq!(
            out.results["j"].state,
            NatState::Verified,
            "port 443 elsewhere is no conflict"
        );
        assert_eq!(f.writes_seen().len(), 1);

        // A rule Picket owned before the conflict appeared stays as it is.
        f.with(|s| s.sites[0].nat.as_mut().unwrap().retain(|r| r["_id"] != "excl"));
        let out = nat::reconcile(&c, &x, std::slice::from_ref(&blocked), out.owned, true, &store).await;
        assert_eq!(out.results["k"].state, NatState::Verified);
        let id = out.owned["k"].rule_id.clone().unwrap();
        f.with(|s| {
            s.sites[0].nat.as_mut().unwrap().push(json!({
                "_id": "later", "type": "DNAT", "enabled": true, "in_interface": "s1n2", "ip_version": "IPV4",
                "protocol": "tcp_udp", "ip_address": "10.0.0.53", "port": "53", "destination_filter": {"port": "53"}
            }));
        });
        let n = f.writes_seen().len();
        let out = nat::reconcile(&c, &x, std::slice::from_ref(&blocked), out.owned, true, &store).await;
        assert_eq!(out.results["k"].state, NatState::Conflict);
        assert_eq!(out.results["k"].rule_id.as_deref(), Some(id.as_str()));
        assert_eq!(f.writes_seen().len(), n, "nothing written, nothing removed");
        assert!(rules(&f).iter().any(|r| r["_id"] == id.as_str()));
    }

    /// A create whose answer is lost is found by its marker at the next pass, not created twice;
    /// a rule merely named like Picket's is never taken for it.
    #[tokio::test]
    async fn an_interrupted_create_is_found_by_its_marker_never_by_name() {
        let lookalike = json!({
            "_id": "lookalike", "type": "DNAT", "enabled": false, "description": "Picket DNS redirect [0000]",
            "in_interface": "s1n2", "ip_version": "IPV4", "protocol": "tcp_udp", "ip_address": "192.168.20.1",
            "port": "53", "destination_filter": {"port": "53"}
        });
        let f = with_nat(vec![lookalike.clone()]).await;
        f.with(|s| s.lose_nat_create = true);
        let cfg = f.config(&["s1"], true);
        let c = client(&cfg);
        let store = Mem::default();
        let x = ctx(true, Role::Admin);
        let i = intent(
            "k",
            "s1n2",
            Family::Ipv4,
            RedirectMode::Manage,
            Some("192.168.20.1:53"),
        );
        let out = nat::reconcile(&c, &x, std::slice::from_ref(&i), BTreeMap::new(), true, &store).await;
        assert_eq!(out.results["k"].state, NatState::Failed);
        assert!(out.retry);
        let o = store.0.lock().unwrap()["k"].clone();
        assert!(
            o.rule_id.is_none() && o.marker.is_some(),
            "the marker was saved before the create"
        );
        assert_eq!(rules(&f).len(), 2, "the controller made it anyway");

        // A restart: the owned rules come back from the store.
        let owned = store.0.lock().unwrap().clone();
        let out = nat::reconcile(&c, &x, std::slice::from_ref(&i), owned, true, &store).await;
        assert_eq!(
            out.results["k"].state,
            NatState::Verified,
            "{:?}",
            out.results["k"]
        );
        assert_eq!(
            f.writes_seen().iter().filter(|(m, _)| *m == Method::POST).count(),
            1
        );
        assert_ne!(out.owned["k"].rule_id.as_deref(), Some("lookalike"));
        assert_eq!(rules(&f)[0], lookalike, "never adopted, never changed");
    }

    /// A rule Picket owns that was edited or removed outside Picket is put back, in place when it
    /// still exists.
    #[tokio::test]
    async fn drift_is_put_back() {
        let f = with_nat(vec![]).await;
        let cfg = f.config(&["s1"], true);
        let c = client(&cfg);
        let store = Mem::default();
        let x = ctx(true, Role::Admin);
        let i = intent(
            "k",
            "s1n2",
            Family::Ipv4,
            RedirectMode::Manage,
            Some("192.168.20.1:53"),
        );
        let out = nat::reconcile(&c, &x, std::slice::from_ref(&i), BTreeMap::new(), true, &store).await;
        let id = out.owned["k"].rule_id.clone().unwrap();
        f.with(|s| s.sites[0].nat.as_mut().unwrap()[0]["protocol"] = "udp".into());
        let out = nat::reconcile(&c, &x, std::slice::from_ref(&i), out.owned, true, &store).await;
        assert_eq!(out.results["k"].state, NatState::Verified);
        assert!(out.results["k"].drift);
        assert_eq!(out.owned["k"].rule_id.as_deref(), Some(id.as_str()));
        assert_eq!(rules(&f)[0]["protocol"], "tcp_udp");
        f.with(|s| s.sites[0].nat.as_mut().unwrap().clear());
        let out = nat::reconcile(&c, &x, std::slice::from_ref(&i), out.owned, true, &store).await;
        assert_eq!(out.results["k"].state, NatState::Verified);
        assert!(out.results["k"].drift);
        assert_ne!(out.owned["k"].rule_id.as_deref(), Some(id.as_str()), "recreated");
    }

    /// An outage keeps the redirect: an intent without a target, or a manifest that didn't parse
    /// whole, never removes a rule Picket owns.
    #[tokio::test]
    async fn outages_and_partial_manifests_keep_owned_rules() {
        let f = with_nat(vec![]).await;
        let cfg = f.config(&["s1"], true);
        let c = client(&cfg);
        let store = Mem::default();
        let x = ctx(true, Role::Admin);
        let i = intent(
            "k",
            "s1n2",
            Family::Ipv4,
            RedirectMode::Manage,
            Some("192.168.20.1:53"),
        );
        let out = nat::reconcile(&c, &x, std::slice::from_ref(&i), BTreeMap::new(), true, &store).await;
        let owned = out.owned;
        let no_target = NatIntent {
            target: None,
            ..i.clone()
        };
        let out = nat::reconcile(
            &c,
            &x,
            std::slice::from_ref(&no_target),
            owned.clone(),
            true,
            &store,
        )
        .await;
        assert_eq!(out.results["k"].state, NatState::NoTarget);
        assert_eq!(out.owned, owned);
        let out = nat::reconcile(&c, &x, &[], owned.clone(), false, &store).await;
        assert_eq!(out.owned, owned, "no decommission without a whole manifest");
        // A read-only key can't remove it: cleanup stays pending and says why.
        let out = nat::reconcile(&c, &ctx(true, Role::ReadOnly), &[], owned.clone(), true, &store).await;
        assert_eq!(out.results["k"].state, NatState::CleanupPending);
        assert_eq!(out.owned, owned);
        assert_eq!(rules(&f).len(), 1);
        assert_eq!(
            f.writes_seen()
                .iter()
                .filter(|(m, _)| *m == Method::DELETE)
                .count(),
            0
        );
        // A failed read leaves it too, and is retried.
        f.with(|s| s.fail.insert("/nat".into(), 500));
        let out = nat::reconcile(&c, &x, &[], owned.clone(), true, &store).await;
        assert_eq!(out.results["k"].state, NatState::CleanupPending);
        assert!(out.retry);
        assert_eq!(out.owned, owned);
    }

    /// A controller without the endpoint, and one that stores the rule with another meaning, are
    /// never reported as protection.
    #[tokio::test]
    async fn unsupported_and_rewritten_rules_are_never_verified() {
        let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
        let cfg = f.config(&["s1"], true);
        let store = Mem::default();
        let x = ctx(true, Role::Admin);
        let i = intent(
            "k",
            "s1n2",
            Family::Ipv4,
            RedirectMode::Manage,
            Some("192.168.20.1:53"),
        );
        let out = nat::reconcile(
            &client(&cfg),
            &x,
            std::slice::from_ref(&i),
            BTreeMap::new(),
            true,
            &store,
        )
        .await;
        assert_eq!(out.results["k"].state, NatState::Unsupported);
        assert!(f.writes_seen().is_empty());

        let f = with_nat(vec![]).await;
        f.with(|s| s.nat_rewrite = true);
        let cfg = f.config(&["s1"], true);
        let out = nat::reconcile(
            &client(&cfg),
            &x,
            std::slice::from_ref(&i),
            BTreeMap::new(),
            true,
            &store,
        )
        .await;
        assert_eq!(out.results["k"].state, NatState::Accepted);
        assert_eq!(out.results["k"].error.as_ref().unwrap().code, code::MISMATCH);
        assert!(out.retry);
        assert!(
            out.owned["k"].rule_id.is_some(),
            "owned, so it can be fixed or removed"
        );
    }
}
