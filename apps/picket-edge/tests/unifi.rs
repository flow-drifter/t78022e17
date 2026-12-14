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

use picket_api::unifi::{
    ControllerConfig, ControllerError, ControllerWrite, GroupKind, Role, WriteOp, WriteState,
};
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
    /// `None`: no `device-tags` (404).
    tags: Option<Vec<Value>>,
    /// The event list (`system-log/all`), newest first; `None`: none (404).
    events: Option<Vec<Value>>,
    /// The wired port timeline (`v2 ports/history/timeline`), each entry with its `timestamp`;
    /// a read gets those within its `start` and `end`. `None`: none (404). The reply format is
    /// synthetic: no raw controller reply was kept (`controller::ports` module docs).
    timeline: Option<Vec<Value>>,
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
    /// Every request's path and query string.
    queries: Vec<(String, String)>,
    /// Requests without the right API key.
    unauthorised: usize,
    next_id: u32,
    /// Creations answer without the new object's id.
    anonymous_creates: bool,
    oversized_create: bool,
    /// The next NAT create is made but answered 502 (an answer lost on the way).
    lose_nat_create: bool,
    /// NAT rules are stored with their destination filter rewritten to any port.
    nat_rewrite: bool,
    /// A NAT create is answered with the new rule's id, but what is listed is a copy of it
    /// under another id (an administrator copied it and deleted the original).
    copy_nat_create: bool,
    /// The next list read after a create fails (500).
    fail_read_after_create: bool,
    /// Every NAT list read is answered with this, 200.
    nat_list_reply: Option<Value>,
    /// One response per window, with a missing response simulating a stalled request.
    timeline_replies: std::collections::VecDeque<Option<Value>>,
    /// The next NAT write of this method also takes Picket's marker out of the rule with this id
    /// (an administrator's edit landing during a pass).
    strip_on_nat: Option<(Method, String)>,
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
            api_key_revision: "r1".into(),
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
                .filter(|(m, path)| *m != Method::GET && !path.ends_with("/system-log/all"))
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

// Global routes and injected controller failures run before site routing.
fn fixture_response(
    method: &Method,
    path: &str,
    authorised: bool,
    s: &mut State,
) -> Option<Response<Full<Bytes>>> {
    if !authorised {
        s.unauthorised += 1;
        return Some(reply(401, &json!({})));
    }
    if let Some((_, code)) = s.fail.iter().find(|(k, _)| path.ends_with(k.as_str())) {
        return Some(reply(*code, &json!({})));
    }
    if method == Method::GET
        && path.ends_with("/nat")
        && let Some(v) = &s.nat_list_reply
    {
        return Some(reply(200, v));
    }
    if path.contains("/nat")
        && let Some((_, id)) = s.strip_on_nat.take_if(|(m, _)| m == method)
    {
        for r in s.sites.iter_mut().flat_map(|x| x.nat.iter_mut().flatten()) {
            if r["_id"] == id.as_str() {
                r["description"] = "edited by an administrator".into();
            }
        }
    }
    if method == Method::GET
        && s.fail_read_after_create
        && s.requests
            .iter()
            .rev()
            .nth(1)
            .is_some_and(|(m, _)| *m == Method::POST)
    {
        s.fail_read_after_create = false;
        return Some(reply(500, &json!({})));
    }
    if path == "/proxy/network/api/self/sites" {
        let data: Vec<Value> = s
            .sites
            .iter()
            .map(|x| json!({"_id": x.id, "name": x.name, "desc": format!("Site {}", x.name), "role": x.role}))
            .collect();
        return Some(reply(200, &legacy(&data)));
    }
    None
}

fn update_tag(site: &mut Site, id: &str, body: &Value) -> Response<Full<Bytes>> {
    match site.tags.iter_mut().flatten().find(|t| t["_id"] == id) {
        Some(t) => {
            let (Some(add), Some(remove)) = (
                body["device_mac_additions"].as_array(),
                body["device_mac_removals"].as_array(),
            ) else {
                return reply(400, &json!({}));
            };
            if body["name"] != t["name"] || body.get("member_device_macs").is_some() {
                return reply(400, &json!({}));
            }
            let members = t["member_device_macs"].as_array_mut().unwrap();
            members.retain(|m| !remove.contains(m));
            members.extend(add.iter().cloned());
            reply(200, t)
        }
        None => reply(404, &json!({})),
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
    let response = {
        let mut s = st.lock().unwrap();
        s.requests.push((method.clone(), path.clone()));
        s.queries.push((path.clone(), query.clone()));
        if authorised
            && method == Method::GET
            && path.ends_with("/ports/history/timeline")
            && let Some(next) = s.timeline_replies.pop_front()
        {
            next.map(|v| reply(200, &v))
        } else {
            Some(controller_reply(&mut s, method, &path, &query, authorised, body))
        }
    };
    // A scripted stall must leave the controller free to answer the retry.
    match response {
        Some(r) => r,
        None => std::future::pending().await,
    }
}

fn controller_reply(
    s: &mut State,
    method: Method,
    path: &str,
    query: &str,
    authorised: bool,
    body: Value,
) -> Response<Full<Bytes>> {
    if let Some(response) = fixture_response(&method, path, authorised, s) {
        return response;
    }
    let next_id = {
        s.next_id += 1;
        format!("new{}", s.next_id)
    };
    let nat_id = format!("{:024x}", 0xa000 + s.next_id);
    let lose = method == Method::POST && path.ends_with("/nat") && std::mem::take(&mut s.lose_nat_create);
    let rewrite = s.nat_rewrite;
    let copy_id = s.copy_nat_create.then(|| format!("{:024x}", 0xb000 + s.next_id));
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
        (Method::POST, true, "system-log/all") => match &site.events {
            Some(e) => {
                let size = body["pageSize"].as_u64().unwrap() as usize;
                let start = (size * body["pageNumber"].as_u64().unwrap() as usize).min(e.len());
                let end = (start + size).min(e.len());
                assert!(body["timestampFrom"].as_i64() <= body["timestampTo"].as_i64());
                reply(200, &json!({"data": &e[start..end]}))
            }
            None => reply(404, &json!({})),
        },
        (Method::GET, false, "stat/device") => reply(200, &legacy(&site.devices)),
        (Method::GET, false, "rest/tag") => {
            reply(400, &json!({"meta":{"rc":"error","msg":"api.err.InvalidObject"}}))
        }
        (Method::GET, true, "device-tags") => match &site.tags {
            Some(t) => reply(200, &json!(t)),
            None => reply(404, &json!({})),
        },
        (Method::POST, true, "device-tags") => match &mut site.tags {
            Some(t) if body["member_device_macs"] == json!([]) => {
                let mut o = body.clone();
                o["_id"] = next_id.into();
                t.push(o.clone());
                reply(200, &o)
            }
            _ => reply(404, &json!({})),
        },
        (Method::PUT, true, r) if r.starts_with("device-tags/") => {
            let id = r.trim_start_matches("device-tags/");
            update_tag(site, id, &body)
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
        (method, true, r) if r == "nat" || r.starts_with("nat/") => {
            nat_reply(site, method, r, body, (nat_id, copy_id), rewrite, lose)
        }
        (Method::GET, true, "network-members-groups") => reply(200, &Value::Array(site.groups.clone())),
        (Method::POST, true, "network-members-group") => {
            let mut o = body.clone();
            o["id"] = next_id.into();
            site.groups.push(o.clone());
            if s.oversized_create {
                return reply(201, &json!({"extra":"x".repeat(1 << 20)}));
            }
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

fn nat_reply(
    site: &mut Site,
    method: Method,
    path: &str,
    body: Value,
    (nat_id, copy_id): (String, Option<String>),
    rewrite: bool,
    lose: bool,
) -> Response<Full<Bytes>> {
    match (method, path) {
        (Method::GET, "nat") => match &site.nat {
            Some(n) => reply(200, &Value::Array(n.clone())),
            None => reply(404, &json!({})),
        },
        (Method::POST, "nat") => match &mut site.nat {
            Some(n) => {
                let mut o = body.clone();
                o["_id"] = nat_id.into();
                if o["destination_filter"].get("address").is_some()
                    || o["rule_index"].as_u64().is_none()
                    || n.iter().any(|r| r["rule_index"] == o["rule_index"])
                {
                    return reply(400, &json!({}));
                }
                if rewrite {
                    o["destination_filter"]["filter_type"] = "NONE".into();
                }
                let mut stored = o.clone();
                if let Some(id) = copy_id {
                    stored["_id"] = id.into();
                }
                n.push(stored);
                if lose {
                    reply(502, &json!({}))
                } else {
                    reply(200, &o)
                }
            }
            None => reply(404, &json!({})),
        },
        (Method::PUT, r) if r.starts_with("nat/") => {
            let id = r.trim_start_matches("nat/");
            match site.nat.iter_mut().flatten().find(|x| x["_id"] == id) {
                Some(x) => {
                    *x = body.clone();
                    reply(200, &body)
                }
                None => reply(404, &json!({})),
            }
        }
        (Method::DELETE, r) if r.starts_with("nat/") => {
            let id = r.trim_start_matches("nat/").to_owned();
            match &mut site.nat {
                Some(n) if n.iter().any(|x| x["_id"] == id.as_str()) => {
                    n.retain(|x| x["_id"] != id.as_str());
                    reply(200, &json!({}))
                }
                _ => reply(404, &json!({})),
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
        nat: None,
    }
}

fn client(cfg: &ControllerConfig) -> ControllerClient {
    ControllerClient::new(cfg, KEY).unwrap()
}

/// A write gate that always allows.
fn open() -> Result<(), ControllerError> {
    Ok(())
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

/// The NAT capability is what the controller answers: the rule list on every site read, never
/// assumed; a failure costs the capability, never the read.
#[tokio::test]
async fn the_nat_capability_is_read_from_the_controller() {
    let mut s1 = site("s1", "default", "admin");
    s1.nat = Some(vec![]);
    let mut s2 = site("s2", "branch", "admin");
    s2.nat = Some(vec![]);
    let f = Fixture::start(vec![s1, s2], Duration::ZERO).await;
    let cfg = f.config(&["s1", "s2"], true);
    let inv = read::read(&client(&cfg), &cfg, "r1".into()).await;
    assert!(inv.complete && inv.capabilities.nat);
    // One site without it: not the controller's capability.
    f.with(|s| s.sites[1].nat = None);
    let inv = read::read(&client(&cfg), &cfg, "r2".into()).await;
    assert!(inv.complete && !inv.capabilities.nat);
    // A failed NAT read: the read is complete, the capability unproven.
    f.with(|s| {
        s.sites[1].nat = Some(vec![]);
        s.fail.insert("default/nat".into(), 500);
    });
    let inv = read::read(&client(&cfg), &cfg, "r3".into()).await;
    assert!(inv.complete, "{:?}", inv.error);
    assert!(!inv.capabilities.nat);
    // A reply the NAT work would refuse proves nothing, even with an empty list.
    f.with(|s| {
        s.fail.clear();
        s.nat_list_reply = Some(json!({"meta": {"rc": "error", "msg": "api.err.NoPermission"}, "data": []}));
    });
    let inv = read::read(&client(&cfg), &cfg, "r4".into()).await;
    assert!(inv.complete, "{:?}", inv.error);
    assert!(!inv.capabilities.nat);
    f.with(|s| s.nat_list_reply = Some(json!({"meta": {"rc": "ok"}, "data": []})));
    let inv = read::read(&client(&cfg), &cfg, "r5".into()).await;
    assert!(
        inv.complete && inv.capabilities.nat,
        "a valid empty list proves it"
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
        json!({"_id": "t1", "name": "Picket:Profile:iot", "member_device_macs": ["f0:00:00:00:00:02"]}),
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
        &open,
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
        &open,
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
        &open,
    )
    .await
    .unwrap();
    assert!(done.verified);
    assert_eq!(
        f.with(|s| s.sites[0].tags.as_ref().unwrap()[0]["member_device_macs"].clone()),
        json!(["f0:00:00:00:00:02", "f0:00:00:00:00:01"])
    );

    let remove = w(
        "remove",
        WriteOp::SetDeviceTags {
            mac: "f0:00:00:00:00:01".into(),
            add: vec![],
            remove: vec!["t1".into()],
        },
    );
    assert!(
        write::apply(&c, "default", &remove, &open)
            .await
            .unwrap()
            .verified
    );
    assert_eq!(
        f.with(|s| s.sites[0].tags.as_ref().unwrap()[0]["member_device_macs"].clone()),
        json!(["f0:00:00:00:00:02"])
    );
    let create_tag = w(
        "tag",
        WriteOp::CreateGroup {
            kind: GroupKind::DeviceTag,
            name: "Picket:Profile:infra".into(),
        },
    );
    let done = write::apply(&c, "default", &create_tag, &open).await.unwrap();
    assert!(done.verified && done.created.is_some());

    let create = w(
        "w4",
        WriteOp::CreateGroup {
            kind: GroupKind::ClientGroup,
            name: "Picket:Profile:guests".into(),
        },
    );
    let done = write::apply(&c, "default", &create, &open).await.unwrap();
    assert!(done.verified && done.created.is_some());
    // The same name again: nothing is made, nothing bound by name.
    let before = f.writes_seen().len();
    let e = write::apply(&c, "default", &create, &open).await.unwrap_err();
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
        &open,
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
    let done = write::apply(&c, "default", &anonymous, &open).await.unwrap();
    assert_eq!(
        done,
        write::Done {
            created: None,
            verified: false,
            error: None,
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
    let m = core.set_config(&doc(json!({
        "secrets": {"id": env}, "unifi": {"controller": controller},
        "controller_authority": grant(writes),
    })));
    core.changed(&m);
    (r, env)
}

/// Core's grant of writes under `gen1` (`requests.controller_authority`).
fn grant(writes: bool) -> Value {
    json!({"generation": "gen1", "writes": writes})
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
        "controller_writes": writes, "controller_refresh": "0123456789abcdef",
        "controller_authority": grant(true),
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
            "controller_authority": grant(writes),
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
        json!({"id":"e2","event":"CLIENT_CONNECTED_WIRELESS","timestamp":now-60_000,
            "parameters":{"CLIENT":{"id":"aa:bb:cc:00:00:01"},"DEVICE":{"id":"f0:00:00:00:00:02"},"WLAN":{"name":"home"}}}),
        json!({"id":"e0","event":"DEVICE_ONLINE","timestamp":now-7_200_000}),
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
    assert_eq!(
        first.snapshot_macs.as_ref().map(Vec::len),
        Some(3),
        "without a base the batch names every MAC the read showed"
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
    assert_eq!(second.snapshot_macs, None, "a diff carries its own departures");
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
    let devices = std::collections::BTreeMap::new();
    let deadline = || tokio::time::Instant::now() + T;
    let p = ports::read_ports(&c, "default", since, now, &devices, deadline()).await;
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

    // A burst dense enough to exhaust the request budget before reaching the end.
    let start = since - 3_600_000;
    let mut s = site("s1", "default", "admin");
    s.timeline = Some(
        (0..SPLIT_AT * 8)
            .map(|i| port_entry(start + i as i64 * 250, "aa:bb:cc:00:00:05", 1, &format!("x{i}")))
            .collect(),
    );
    let f = Fixture::start(vec![s], Duration::ZERO).await;
    let c = client(&f.config(&["s1"], false));
    let p = ports::read_ports(&c, "default", start, now, &devices, deadline()).await;
    let reads = f.timeline_reads();
    assert_eq!(reads.len(), MAX_REQUESTS);
    assert_eq!(p.status, Status::Readable);
    // At four events per second a four-minute page splits, but two minutes
    // fit. Request 16 finishes the seventh two-minute window.
    let completed = start + 7 * 120_000;
    assert_eq!(
        reads.last().unwrap(),
        &format!("start={}&end={completed}", completed - 120_000)
    );
    assert_eq!(p.reached, completed);
    assert!(p.reached < now);
    assert!(p.events.iter().all(|e| e.at_ms <= p.reached));

    // No timeline, and one in a format this release can't read.
    let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
    let c = client(&f.config(&["s1"], false));
    let p = ports::read_ports(&c, "default", since, now, &devices, deadline()).await;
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
    let p = ports::read_ports(&c, "default", since, now, &devices, deadline()).await;
    assert_eq!(p.status, Status::Readable);
    assert_eq!(p.gaps[0].reason, "ports_unrecognised");
    assert_eq!((p.gaps[0].from_ms, p.gaps[0].to_ms), (since, now));
    assert_eq!(p.events.len(), 1);
    assert_eq!(p.events[0].at_ms, since + 1);
}

/// A reply in an unknown format after windows read in full: their moves stand, and only the rest
/// is a gap.
#[tokio::test]
async fn an_unknown_timeline_reply_keeps_the_windows_read_before_it() {
    use picket_edge::controller::ports::{self, Status};
    let now = jiff::Timestamp::now().as_millisecond();
    let since = now - 4 * 60_000;
    let early = port_entry(since + 30_000, "aa:bb:cc:00:00:05", 1, "early");
    let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
    f.with(|s| {
        s.timeline_replies = [
            // Cut short: read again in halves.
            Some(json!({"meta": {"rc": "ok", "count": 2}, "data": [early]})),
            Some(json!([early])),
            Some(json!({"unknown": true})),
        ]
        .into();
    });
    let c = client(&f.config(&["s1"], false));
    let devices = std::collections::BTreeMap::new();
    let end = tokio::time::Instant::now() + T;
    let p = ports::read_ports(&c, "default", since, now, &devices, end).await;
    assert_eq!(p.status, Status::Unavailable("ports_unrecognised"));
    assert_eq!(p.reached, now);
    assert_eq!(p.events.len(), 1);
    let gaps: Vec<_> = p
        .gaps
        .iter()
        .map(|g| (g.from_ms, g.to_ms, g.reason.as_str()))
        .collect();
    assert_eq!(gaps, [(since + 2 * 60_000, now, "ports_unrecognised")]);
}

/// Even a short page can be incomplete. If the second half stalls, the next
/// inventory must resume at the first half's acknowledged end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_short_timeline_page_resumes_after_the_last_complete_window() {
    use picket_api::unifi::TOPOLOGY_BACKFILL_MS;
    use picket_edge::state::{HistoryCursor, TopologyCursor};

    let core = MockCore::start().await;
    let d = dirs();
    let now = jiff::Timestamp::now().as_millisecond();
    let mut s = site("s1", "default", "admin");
    s.events = Some(vec![]);
    let f = Fixture::start(vec![s], Duration::ZERO).await;
    let movement = |at, port| {
        json!({"timestamp":at,"type":"CLIENT_CONNECTED",
        "mac":"02:00:00:00:00:08","source_mac":"02:00:00:00:00:02","port_idx":port})
    };
    let early = movement(now - TOPOLOGY_BACKFILL_MS * 3 / 4, 2);
    let late = movement(now - TOPOLOGY_BACKFILL_MS / 4, 6);
    f.with(|state| {
        state.timeline_replies = [
            Some(json!({"meta":{"rc":"ok","count":2},"data":[late]})),
            Some(json!([early])),
            None,
            Some(json!([late])),
        ]
        .into();
    });
    let mut t = tuning(&d);
    t.controller.read_deadline = Duration::from_secs(2);
    let (r, _) = designated(&core, &d, &f, false, t).await;
    assert!(wait_until(T, || core.with(|st| !st.topologies.is_empty())).await);
    let first = core.with(|st| st.topologies[0].clone());
    let start = first.history_from_ms.expect("the completed half was sent");
    let midpoint = start + TOPOLOGY_BACKFILL_MS / 2;
    assert_eq!(first.history_to_ms, Some(midpoint));
    let ports = |t: &picket_api::unifi::Topology| {
        t.events
            .iter()
            .filter(|e| e.mac == "02:00:00:00:00:08")
            .map(|e| e.uplink.port)
            .collect::<Vec<_>>()
    };
    assert_eq!(ports(&first), [Some(2)]);
    assert!(
        wait_until(T, || TopologyCursor::get(
            r.edge.state.get().unifi_topology_cursor.as_ref(),
            &first.generation,
            "s1"
        ) == Some(HistoryCursor {
            through_ms: midpoint,
            caught_up: false
        }))
        .await
    );

    r.edge.controller.hint();
    assert!(wait_until(T, || core.with(|st| st.topologies.len() >= 2)).await);
    let second = core.with(|st| st.topologies[1].clone());
    assert_eq!(second.history_from_ms, Some(midpoint));
    assert_eq!(ports(&second), [Some(6)]);
    assert!(f.timeline_reads()[3].starts_with(&format!("start={midpoint}&")));
    r.shutdown().await;
}

/// A move Core never received cannot stand in for an observed port on retry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_port_move_cannot_hide_the_next_snapshot() {
    use picket_api::unifi::TopologySource;
    let core = MockCore::start().await;
    let d = dirs();
    let mut s = site("s1", "default", "admin");
    let mac = "02:00:00:00:00:07";
    s.sta.push(json!({
        "mac": mac, "network_id": "s1n1", "is_wired": true,
        "sw_mac": s.devices[0]["mac"], "sw_port": 3
    }));
    s.events = Some(vec![]);
    let at = jiff::Timestamp::now().as_millisecond() - 60_000;
    s.timeline = Some(vec![port_entry(at, mac, 8, "move")]);
    core.with(|st| st.topology_fail = 1);
    let f = Fixture::start(vec![s], Duration::ZERO).await;
    let (r, _) = designated(&core, &d, &f, false, tuning(&d)).await;
    assert!(wait_until(T, || core.with(|st| st.topology_fail == 0)).await);
    assert!(core.with(|st| st.topologies.is_empty()));
    // The timeline is unavailable when the edge retries, but inventory is complete.
    f.with(|s| s.sites[0].timeline = None);
    r.edge.controller.hint();
    assert!(wait_until(T, || core.with(|st| !st.topologies.is_empty())).await);
    let b = core.with(|st| st.topologies[0].clone());
    assert_eq!(b.check(), Ok(()));
    assert!(b.snapshot_macs.as_ref().unwrap().iter().any(|m| m == mac));
    let sent = b
        .events
        .iter()
        .find(|e| e.mac == mac)
        .expect("resend the observed client");
    assert_eq!(sent.source, TopologySource::Snapshot);
    assert_eq!(sent.uplink.port, Some(3));
    r.shutdown().await;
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
        json!({"id":"e1","event":"CLIENT_CONNECTED_WIRED","timestamp":now-120_000}),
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

/// A member list the write didn't read whole is never put back, and a group listed twice is
/// refused: either would drop members the write never named. Nothing is sent.
#[tokio::test]
async fn memberships_change_only_from_whole_reads() {
    let mut s = site("s1", "default", "admin");
    s.tags = Some(vec![json!({"_id": "t1", "name": "iot"})]);
    let f = Fixture::start(vec![s], Duration::ZERO).await;
    let c = client(&f.config(&["s1"], true));
    let groups = |mac: &str| {
        w(
            "w1",
            WriteOp::SetClientGroups {
                mac: mac.into(),
                add: vec!["g2".into()],
                remove: vec![],
            },
        )
    };
    type Change = fn(&mut Site);
    let cases: [(&str, &str, Change); 3] = [
        ("no members", code::INCOMPATIBLE, |s| {
            s.groups[1].as_object_mut().unwrap().remove("members");
        }),
        ("a member that isn't a MAC", code::INCOMPATIBLE, |s| {
            s.groups[1]["members"] = json!(["aa:bb:cc:00:00:01", 7]);
        }),
        ("the group twice", code::INCOMPATIBLE, |s| {
            let g = s.groups[1].clone();
            s.groups.push(g);
        }),
    ];
    let base = f.with(|s| s.sites[0].clone());
    for (what, want, change) in cases {
        f.with(|s| {
            s.sites[0] = base.clone();
            change(&mut s.sites[0]);
        });
        let e = write::apply(&c, "default", &groups("aa:bb:cc:00:00:02"), &open)
            .await
            .unwrap_err();
        assert_eq!(e.code, want, "{what}: {e:?}");
    }
    let e = write::apply(
        &c,
        "default",
        &w(
            "w2",
            WriteOp::SetDeviceTags {
                mac: "f0:00:00:00:00:01".into(),
                add: vec!["t1".into()],
                remove: vec![],
            },
        ),
        &open,
    )
    .await
    .unwrap_err();
    assert_eq!(e.code, code::INCOMPATIBLE, "a tag without its member table");
    assert!(f.writes_seen().is_empty(), "{:?}", f.writes_seen());
    // A read is refused alike: a group without its member list isn't one without members.
    f.with(|s| s.sites[0].groups[1].as_object_mut().unwrap().remove("members"));
    let inv = read::read(&c, &f.config(&["s1"], true), "r1".into()).await;
    assert!(!inv.complete);
    assert_eq!(inv.error.unwrap().code, code::INCOMPATIBLE);
}

/// The gate is asked before each request a write makes: one that closes stops it before the
/// next.
#[tokio::test]
async fn a_closed_gate_stops_a_write_between_requests() {
    let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
    let c = client(&f.config(&["s1"], true));
    let both = w(
        "w1",
        WriteOp::SetClientGroups {
            mac: "aa:bb:cc:00:00:02".into(),
            add: vec!["g2".into()],
            remove: vec!["g1".into()],
        },
    );
    let closed = || Err(ControllerError::new(code::WRITES_DISABLED, "revoked"));
    let e = write::apply(&c, "default", &both, &closed).await.unwrap_err();
    assert_eq!(e.code, code::WRITES_DISABLED);
    assert!(f.writes_seen().is_empty());
    let left = AtomicUsize::new(1);
    let once = || {
        if left.fetch_sub(1, SeqCst) == 1 {
            Ok(())
        } else {
            Err(ControllerError::new(code::WRITES_DISABLED, "revoked"))
        }
    };
    // Stopped after one change went through: accepted with why it stopped, never verified.
    let done = write::apply(&c, "default", &both, &once).await.unwrap();
    assert!(!done.verified);
    assert_eq!(done.error.unwrap().code, code::WRITES_DISABLED);
    assert_eq!(f.writes_seen().len(), 1, "{:?}", f.writes_seen());
}

/// A creation the controller accepted keeps the id its reply gave when the read-back fails, so
/// a later read verifies it.
#[tokio::test]
async fn a_created_groups_id_outlives_a_failed_read_back() {
    let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
    let cfg = f.config(&["s1"], true);
    let c = client(&cfg);
    f.with(|s| s.fail_read_after_create = true);
    let create = w(
        "w1",
        WriteOp::CreateGroup {
            kind: GroupKind::ClientGroup,
            name: "Picket:Profile:guests".into(),
        },
    );
    let done = write::apply(&c, "default", &create, &open).await.unwrap();
    assert!(!done.verified);
    assert!(done.error.is_some());
    let id = done.created.clone().expect("the reply's id is kept");
    let inv = read::read(&c, &cfg, "r1".into()).await;
    assert!(write::confirms(&create.op, &inv.sites[0], Some(&id)));
}

#[tokio::test]
async fn a_successful_create_with_an_oversized_body_is_accepted_once_and_unverified() {
    let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
    let c = client(&f.config(&["s1"], true));
    f.with(|s| s.oversized_create = true);
    let create = w(
        "w1",
        WriteOp::CreateGroup {
            kind: GroupKind::ClientGroup,
            name: "Picket:Profile:guests".into(),
        },
    );
    let done = write::apply(&c, "default", &create, &open).await.unwrap();
    assert!(!done.verified);
    assert!(done.created.is_none());
    assert_eq!(f.writes_seen().len(), 1);
}

/// The API key goes only with the config made for its revision: an envelope newer than the
/// config in force (a config held back, or one that failed to activate) stops the worker, and
/// the new key reaches the controller only once a config made for it is in force.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_newer_than_the_config_is_never_sent() {
    let core = MockCore::start().await;
    let d = dirs();
    let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
    let (r, _) = designated(&core, &d, &f, false, tuning(&d)).await;
    let edge = Arc::clone(&r.edge);
    let env = core.seal_secrets(
        &core.edge_secrets_key().unwrap(),
        &[("unifi_key", "r2", "rotated-key")],
    );
    let old = serde_json::to_value(f.config(&["s1"], false)).unwrap();
    let m = core.set_config(&doc(json!({
        "secrets": {"id": env}, "unifi": {"controller": old}, "controller_authority": grant(false),
    })));
    core.changed(&m);
    let refused = || {
        edge.conditions.snapshot().iter().any(|c| {
            c.kind == picket_api::session::condition_kind::UNIFI_CONTROLLER
                && c.key.as_deref() == Some(code::NO_SECRET)
        })
    };
    assert!(wait_until(T, refused).await, "{:?}", edge.conditions.snapshot());
    let n = f.with(|s| s.requests.len());
    edge.controller.hint();
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(f.with(|s| s.requests.len()), n, "nothing more is sent");
    assert_eq!(f.with(|s| s.unauthorised), 0, "the new key never went out");
    // A config made for the new revision: the new key goes with it.
    let mut new = f.config(&["s1"], false);
    new.api_key_revision = "r2".into();
    let m = core.set_config(&doc(json!({
        "secrets": {"id": env}, "unifi": {"controller": serde_json::to_value(new).unwrap()},
        "controller_authority": grant(false),
    })));
    core.changed(&m);
    assert!(wait_until(T, || f.with(|s| s.unauthorised) > 0).await);
    r.shutdown().await;
}

/// Writes follow core's grant in the requests, not only the config: a grant that is off fails
/// them with nothing sent, a missing one keeps them waiting, and a grant makes them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn writes_follow_cores_grant_not_only_the_config() {
    let core = MockCore::start().await;
    let d = dirs();
    let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
    let (r, env) = designated(&core, &d, &f, true, tuning(&d)).await;
    let edge = Arc::clone(&r.edge);
    let controller = serde_json::to_value(f.config(&["s1"], true)).unwrap();
    let write = |id: &str| json!({"id": id, "generation": "gen1", "site": "s1", "op": {"rename_client": {"mac": "aa:bb:cc:00:00:01", "name": id}}});
    let serve = |extra: Value| {
        let mut v = json!({"secrets": {"id": env}, "unifi": {"controller": controller.clone()}});
        v.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let m = core.set_config(&doc(v));
        core.changed(&m);
    };
    let result = |id: &str| edge.state.get().applied.controller_writes.get(id).cloned();
    serve(json!({"controller_writes": [write("w1")], "controller_authority": grant(false)}));
    assert!(
        wait_until(T, || result("w1").is_some_and(
            |r| r.state == WriteState::Failed && r.error.as_ref().unwrap().code == code::WRITES_DISABLED
        ))
        .await,
        "{:?}",
        result("w1")
    );
    serve(json!({"controller_writes": [write("w2")]}));
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(result("w2").is_none(), "no grant: the write waits");
    assert!(f.writes_seen().is_empty(), "{:?}", f.writes_seen());
    serve(json!({"controller_writes": [write("w2")], "controller_authority": grant(true)}));
    assert!(
        wait_until(T, || result("w2")
            .is_some_and(|r| r.state == WriteState::Verified))
        .await,
        "{:?}",
        result("w2")
    );
    assert_eq!(f.writes_seen().len(), 1);
    r.shutdown().await;
}

/// Serves `extra` beside the controller config (and `env`'s secrets), lets the edge's own
/// manifest fetch take it, and runs `meanwhile` before core answers the first fetch that
/// confirms a write (one without `If-None-Match`).
async fn confirming(core: &MockCore, f: &Fixture, env: &str, extra: Value, meanwhile: impl FnOnce()) {
    let mut steps = core.step_config_fetches();
    let controller = serde_json::to_value(f.config(&["s1"], true)).unwrap();
    let mut v = json!({"secrets": {"id": env}, "unifi": {"controller": controller}});
    v.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    let m = core.set_config(&doc(v));
    core.changed(&m);
    let mut meanwhile = Some(meanwhile);
    while let Ok(Some((inm, permit))) = tokio::time::timeout(T, steps.recv()).await {
        if inm.is_none()
            && let Some(m) = meanwhile.take()
        {
            m();
            #[expect(clippy::let_underscore_must_use, reason = "the fetch may have given up")]
            let _ = permit.send(());
            break;
        }
        #[expect(clippy::let_underscore_must_use, reason = "the fetch may have given up")]
        let _ = permit.send(());
    }
    assert!(meanwhile.is_none(), "a write asked core to confirm it");
    core.resume_config_fetches();
}

fn rename(id: &str) -> Value {
    json!({"id": id, "generation": "gen1", "site": "s1", "op": {"rename_client": {"mac": "aa:bb:cc:00:00:01", "name": id}}})
}

/// Core's manifest decides at the moment a write goes out: a write it no longer lists is never
/// sent, though the manifest the edge holds still asks for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_write_core_withdrew_is_never_sent() {
    let core = MockCore::start().await;
    let d = dirs();
    let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
    let (r, env) = designated(&core, &d, &f, true, tuning(&d)).await;
    let edge = Arc::clone(&r.edge);
    let controller = serde_json::to_value(f.config(&["s1"], true)).unwrap();
    confirming(
        &core,
        &f,
        &env,
        json!({"controller_writes": [rename("w1")], "controller_authority": grant(true)}),
        || {
            core.set_config(&doc(json!({
                "secrets": {"id": env}, "unifi": {"controller": controller},
                "controller_authority": grant(true),
            })));
        },
    )
    .await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(
        edge.controller.requests().writes.iter().any(|w| w.id == "w1"),
        "the edge still holds the manifest that asked for it"
    );
    assert!(f.writes_seen().is_empty(), "{:?}", f.writes_seen());
    assert!(!edge.state.get().applied.controller_writes.contains_key("w1"));
    assert!(edge.state.get().unifi_writes_started.is_empty());
    r.shutdown().await;
}

/// An edge cut off from core writes nothing under the grant it holds (its designation may have
/// moved meanwhile); the write waits, unmarked, and goes once core confirms the grant again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_grant_core_cant_confirm_writes_nothing() {
    let core = MockCore::start().await;
    let d = dirs();
    let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
    let (r, env) = designated(&core, &d, &f, true, tuning(&d)).await;
    let edge = Arc::clone(&r.edge);
    confirming(
        &core,
        &f,
        &env,
        json!({"controller_writes": [rename("w1")], "controller_authority": grant(true)}),
        || core.with(|s| s.forbid_config = true),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(edge.controller.requests().authority.is_some(), "the grant held");
    assert!(f.writes_seen().is_empty(), "{:?}", f.writes_seen());
    assert!(!edge.state.get().applied.controller_writes.contains_key("w1"));
    assert!(edge.state.get().unifi_writes_started.is_empty());
    core.with(|s| s.forbid_config = false);
    assert!(
        wait_until(T, || edge
            .state
            .get()
            .applied
            .controller_writes
            .get("w1")
            .is_some_and(|r| r.state == WriteState::Verified))
        .await,
        "{:?}",
        edge.state.get().applied.controller_writes
    );
    assert_eq!(f.writes_seen().len(), 1);
    r.shutdown().await;
}

/// A release-only reply supersedes the last manifest: the controller grant it carried goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_release_only_reply_withdraws_the_grant() {
    let core = MockCore::start().await;
    let d = dirs();
    let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
    let (r, _) = designated(&core, &d, &f, true, tuning(&d)).await;
    let edge = Arc::clone(&r.edge);
    assert!(edge.controller.requests().authority.is_some());
    core.update_only(Value::Null, Value::Null);
    assert!(wait_until(T, || edge.controller.requests().authority.is_none()).await);
    r.shutdown().await;
}

// Port-53 NAT rules (#729)

mod nat_rules {
    use super::*;
    use picket_api::unifi_nat::{Family, NatIntent, NatRule, NatState, RedirectMode, RuleState};
    use picket_edge::controller::nat;

    /// What `state.json` keeps, in memory, and how many more times writing is allowed (`None`:
    /// always).
    #[derive(Default)]
    struct Mem(
        Mutex<BTreeMap<String, NatRule>>,
        AtomicUsize,
        Mutex<Option<usize>>,
        /// Whether each next save fails, in turn (then they succeed).
        Mutex<std::collections::VecDeque<bool>>,
    );

    #[async_trait::async_trait]
    impl nat::Store for Mem {
        fn reserved(&self, _: &NatRule) -> bool {
            true // Simulate immediate confirmation in the standalone reconciler tests.
        }

        async fn save(&self, local: &BTreeMap<String, NatRule>) -> Result<(), String> {
            if self.3.lock().unwrap().pop_front() == Some(true) {
                return Err("disk full".into());
            }
            *self.0.lock().unwrap() = local.clone();
            self.1.fetch_add(1, SeqCst);
            Ok(())
        }

        async fn may_write(&self) -> Result<(), ControllerError> {
            match &mut *self.2.lock().unwrap() {
                Some(0) => Err(ControllerError::new(code::WRITES_DISABLED, "revoked")),
                Some(n) => {
                    *n -= 1;
                    Ok(())
                }
                None => Ok(()),
            }
        }
    }

    /// Core and one designated edge's `state.json`: core lists every rule it knows, marking for
    /// removal those no intent of the generation wants, and keeps what the edge reports as core
    /// does for its designated edge.
    #[derive(Default)]
    struct Sim {
        core: BTreeMap<String, NatRule>,
        store: Mem,
    }

    impl Sim {
        async fn pass(
            &mut self,
            c: &ControllerClient,
            x: &nat::Context,
            intents: &[NatIntent],
        ) -> nat::Outcome {
            let keys: std::collections::BTreeSet<&str> = intents
                .iter()
                .filter(|i| i.generation == x.generation)
                .map(|i| i.key.as_str())
                .collect();
            let known: Vec<NatRule> = self
                .core
                .values()
                .map(|r| NatRule {
                    marker: r.marker.clone(),
                    key: r.key.clone(),
                    generation: r.generation.clone(),
                    edge: r.edge.clone(),
                    site: r.site.clone(),
                    network: r.network.clone(),
                    family: r.family,
                    rule_id: r.rule_id.clone(),
                    remove: !keys.contains(r.key.as_str()),
                    ..Default::default()
                })
                .collect();
            let local = self.store.0.lock().unwrap().clone();
            let out = nat::reconcile(c, x, intents, &known, &local, &self.store).await;
            for (m, r) in &out.rules {
                if r.state == RuleState::Removed {
                    self.core.remove(m);
                } else {
                    self.core.insert(m.clone(), r.clone());
                }
            }
            out
        }

        /// The rules Picket owns now, by key.
        fn owned(&self) -> BTreeMap<String, String> {
            self.core
                .values()
                .filter(|r| r.state == RuleState::Owned)
                .filter_map(|r| r.rule_id.clone().map(|id| (r.key.clone(), id)))
                .collect()
        }
    }

    fn ctx(writes: bool, role: Role) -> nat::Context {
        nat::Context {
            sites: BTreeMap::from([
                ("s1".to_owned(), "default".to_owned()),
                ("s2".to_owned(), "branch".to_owned()),
            ]),
            writes,
            role,
            generation: "g1".into(),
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
            generation: "g1".into(),
            edge: "e1".into(),
            site: "s1".into(),
            network: network.into(),
            family,
            mode,
            target: target.map(|t| t.parse().unwrap()),
        }
    }

    fn managed(key: &str, target: &str) -> NatIntent {
        intent(key, "s1n2", Family::Ipv4, RedirectMode::Manage, Some(target))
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

    #[tokio::test]
    async fn core_knows_the_marker_before_a_redirect_is_created() {
        let core = MockCore::start().await;
        let d = dirs();
        let f = with_nat(vec![]).await;
        let (r, env) = designated(&core, &d, &f, true, tuning(&d)).await;
        let mut intent = managed("k4", "192.0.2.1:5353");
        intent.generation = "gen1".into();
        let serve = |known: &[NatRule]| {
            let m = core.set_config(&doc(json!({
                "secrets": {"id": env},
                "unifi": {"controller": f.config(&["s1"], true)},
                "controller_authority": grant(true),
                "controller_nat": [intent],
                "controller_nat_rules": known,
            })));
            core.changed(&m);
        };
        serve(&[]);
        let state = || {
            r.edge
                .state
                .get()
                .applied
                .controller_nat_rules
                .values()
                .next()
                .cloned()
        };
        assert!(wait_until(T, || state().is_some_and(|v| v.state == RuleState::Creating)).await);
        let rec = state().unwrap();
        assert!(rec.rule_id.is_none());
        assert_eq!(count(&f, Method::POST), 0);
        serve(std::slice::from_ref(&rec));
        assert!(wait_until(T, || state().is_some_and(|v| v.state == RuleState::Owned)).await);
        assert_eq!(state().unwrap().marker, rec.marker);
        assert_eq!(count(&f, Method::POST), 1);
        r.shutdown().await;
    }

    fn rules(f: &Fixture) -> Vec<Value> {
        f.with(|s| s.sites[0].nat.clone().unwrap_or_default())
    }

    fn count(f: &Fixture, m: Method) -> usize {
        f.writes_seen().iter().filter(|(x, _)| *x == m).count()
    }

    /// A managed redirect is created, read back, updated in place, left alone when it is right,
    /// and removed when core asks for it; the administrator's rule is never touched.
    #[tokio::test]
    async fn managed_rules_live_through_create_update_and_removal() {
        let mut existing = admin_rule();
        existing["rule_index"] = json!(23);
        let f = with_nat(vec![existing.clone()]).await;
        let cfg = f.config(&["s1"], true);
        let c = client(&cfg);
        let mut sim = Sim::default();
        let v4 = managed("k4", "192.168.20.1:53");
        let v6 = intent(
            "k6",
            "s1n2",
            Family::Ipv6,
            RedirectMode::Manage,
            Some("[fd20::1]:53"),
        );
        let x = ctx(true, Role::Admin);

        let out = sim.pass(&c, &x, &[v4.clone(), v6.clone()]).await;
        assert!(!out.retry);
        for k in ["k4", "k6"] {
            assert_eq!(
                out.results[k].state,
                NatState::Verified,
                "{k}: {:?}",
                out.results[k]
            );
            assert!(out.results[k].conflicts.is_empty());
            assert_eq!(out.results[k].generation, "g1");
        }
        let listed = rules(&f);
        assert_eq!(listed[1]["rule_index"], 24);
        assert_eq!(listed[2]["rule_index"], 25);
        let id4 = sim.owned()["k4"].clone();
        assert_eq!(out.results["k4"].rule_id.as_deref(), Some(id4.as_str()));
        // Not acknowledged by core when the pass ended: kept on disk with its id.
        assert_eq!(out.local.len(), 2);
        assert!(
            out.local
                .values()
                .all(|r| r.rule_id.is_some() && r.state == RuleState::Owned)
        );
        let r = rules(&f);
        assert_eq!(r.len(), 3);
        assert_eq!(r[0], existing.clone());
        let mine = r.iter().find(|x| x["_id"] == id4.as_str()).unwrap();
        assert_eq!(mine["in_interface"], "s1n2");
        assert_eq!(mine["ip_version"], "IPV4");
        assert_eq!(mine["protocol"], "tcp_udp");
        assert_eq!(mine["destination_filter"]["port"], "53");
        let marker = out.results["k4"].marker.clone().unwrap();
        assert!(
            mine["description"]
                .as_str()
                .unwrap()
                .contains(&format!("[{marker}]"))
        );
        assert_eq!(
            (mine["ip_address"].as_str(), mine["port"].as_str()),
            (Some("192.168.20.1"), Some("53"))
        );

        // Nothing to do: reads only. Core has acknowledged both: `state.json` lets them go.
        let before = f.writes_seen().len();
        let out = sim.pass(&c, &x, &[v4.clone(), v6.clone()]).await;
        assert_eq!(f.writes_seen().len(), before);
        assert_eq!(out.results["k4"].state, NatState::Verified);
        assert!(out.local.is_empty(), "{:?}", out.local);
        assert!(sim.store.0.lock().unwrap().is_empty());

        // A replacement listener on 5353: the same rule, updated in place.
        let moved = managed("k4", "192.168.20.1:5353");
        let out = sim.pass(&c, &x, &[moved.clone(), v6.clone()]).await;
        assert_eq!(out.results["k4"].state, NatState::Verified);
        assert!(out.results["k4"].drift);
        assert_eq!(sim.owned()["k4"], id4);
        let w = f.writes_seen();
        assert_eq!(w.last().unwrap().0, Method::PUT);
        assert!(w.last().unwrap().1.ends_with(&format!("/nat/{id4}")));
        let r = rules(&f);
        assert_eq!(r.len(), 3);
        let mine = r.iter().find(|x| x["_id"] == id4.as_str()).unwrap();
        assert_eq!(mine["port"], "5353");
        assert!(
            mine["description"]
                .as_str()
                .unwrap()
                .contains(&format!("[{marker}]")),
            "the marker stays"
        );

        // IPv6 off: core marks its rule for removal. It goes, the rest stays.
        let out = sim.pass(&c, &x, std::slice::from_ref(&moved)).await;
        assert!(!sim.owned().contains_key("k6"));
        assert!(!out.results.contains_key("k6"));
        assert_eq!(rules(&f).len(), 2);
        assert_eq!(f.writes_seen().last().unwrap().0, Method::DELETE);

        // Every network off: Picket's rules are gone, the administrator's stays as it was.
        let out = sim.pass(&c, &x, &[]).await;
        assert!(sim.core.is_empty() && out.results.is_empty());
        assert_eq!(rules(&f), vec![existing.clone()]);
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
        let mut sim = Sim::default();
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
        let out = sim
            .pass(&c, &ctx(true, Role::Admin), &[present, missing, wrong_port])
            .await;
        assert_eq!(out.results["a"].state, NatState::Present);
        assert_eq!(out.results["a"].matched.as_deref(), Some("theirs"));
        assert!(sim.core.is_empty(), "a match is never adopted");
        assert_eq!(out.results["b"].state, NatState::Missing);
        assert_eq!(out.results["c"].state, NatState::Conflict);
        assert_eq!(out.results["c"].conflicts, ["theirs"]);

        let m = managed("m", "192.168.20.1:53");
        let out = sim
            .pass(&c, &ctx(false, Role::Admin), std::slice::from_ref(&m))
            .await;
        assert_eq!(out.results["m"].state, NatState::WritesDisabled);
        let out = sim
            .pass(&c, &ctx(true, Role::ReadOnly), std::slice::from_ref(&m))
            .await;
        assert_eq!(out.results["m"].state, NatState::ReadOnly);
        assert!(f.writes_seen().is_empty(), "{:?}", f.writes_seen());
        assert_eq!(sim.store.1.load(SeqCst), 0, "nothing to own");
        assert_eq!(rules(&f), vec![admin_rule(), theirs]);
    }

    /// A read-only key's lifecycle: a rule Picket created while it could write stays as it is
    /// when the key loses its role, its removal waits and says why, and nothing is written until
    /// the role is back.
    #[tokio::test]
    async fn a_read_only_key_keeps_owned_rules_and_waits_to_remove_them() {
        let f = with_nat(vec![]).await;
        let cfg = f.config(&["s1"], true);
        let c = client(&cfg);
        let mut sim = Sim::default();
        let i = managed("k", "192.168.20.1:53");
        sim.pass(&c, &ctx(true, Role::Admin), std::slice::from_ref(&i))
            .await;
        let writes = f.writes_seen().len();
        let ro = ctx(true, Role::ReadOnly);
        // Still right: verified without a write. A new target: read-only, nothing written.
        let out = sim.pass(&c, &ro, std::slice::from_ref(&i)).await;
        assert_eq!(out.results["k"].state, NatState::Verified);
        let out = sim.pass(&c, &ro, &[managed("k", "192.168.20.1:5353")]).await;
        assert_eq!(out.results["k"].state, NatState::ReadOnly);
        // Turned off: the removal waits, with why.
        let out = sim.pass(&c, &ro, &[]).await;
        let r = out.rules.values().next().unwrap();
        assert_eq!(r.state, RuleState::Owned);
        assert!(r.remove);
        assert_eq!(r.error.as_ref().unwrap().code, code::READ_ONLY);
        assert_eq!(f.writes_seen().len(), writes, "nothing written while read-only");
        assert_eq!(rules(&f).len(), 1);
        // The role is back: removed.
        sim.pass(&c, &ctx(true, Role::Admin), &[]).await;
        assert!(rules(&f).is_empty() && sim.core.is_empty());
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
        let mut sim = Sim::default();
        let x = ctx(true, Role::Admin);
        let blocked = managed("k", "192.168.20.1:53");
        let free = intent(
            "j",
            "s1n1",
            Family::Ipv4,
            RedirectMode::Manage,
            Some("192.168.1.1:53"),
        );
        let out = sim.pass(&c, &x, &[blocked.clone(), free]).await;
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
        let out = sim.pass(&c, &x, std::slice::from_ref(&blocked)).await;
        assert_eq!(out.results["k"].state, NatState::Verified);
        let id = sim.owned()["k"].clone();
        f.with(|s| {
            s.sites[0].nat.as_mut().unwrap().push(json!({
                "_id": "later", "type": "DNAT", "enabled": true, "in_interface": "s1n2", "ip_version": "IPV4",
                "protocol": "tcp_udp", "ip_address": "10.0.0.53", "port": "53", "destination_filter": {"port": "53"}
            }));
        });
        let n = f.writes_seen().len();
        let out = sim.pass(&c, &x, std::slice::from_ref(&blocked)).await;
        assert_eq!(out.results["k"].state, NatState::Conflict);
        assert_eq!(out.results["k"].rule_id.as_deref(), Some(id.as_str()));
        assert_eq!(f.writes_seen().len(), n, "nothing written, nothing removed");
        assert!(rules(&f).iter().any(|r| r["_id"] == id.as_str()));
    }

    /// A list Picket can't read whole writes nothing: an administrator's redirect of the same
    /// traffic listed without a usable id, or Picket's own rule listed twice, fails the pass
    /// instead of being left out, so no create goes around the conflict or beside the rule.
    #[tokio::test]
    async fn a_list_with_an_unreadable_rule_writes_nothing() {
        let theirs = json!({
            "type": "DNAT", "enabled": true, "in_interface": "s1n2", "ip_version": "IPV4",
            "protocol": "tcp_udp", "ip_address": "10.0.0.53", "port": "53", "destination_filter": {"port": "53"}
        });
        let f = with_nat(vec![admin_rule(), theirs]).await;
        let cfg = f.config(&["s1"], true);
        let c = client(&cfg);
        let mut sim = Sim::default();
        let x = ctx(true, Role::Admin);
        let i = managed("k", "192.168.20.1:53");
        for _ in 0..2 {
            let out = sim.pass(&c, &x, std::slice::from_ref(&i)).await;
            assert_eq!(out.results["k"].state, NatState::Failed, "{:?}", out.results["k"]);
            assert_eq!(
                out.results["k"].error.as_ref().map(|e| e.code.as_str()),
                Some("incompatible")
            );
            assert!(out.retry);
        }
        assert!(f.writes_seen().is_empty());

        // Readable again: Picket's rule is made once; listed twice, nothing more is written.
        f.with(|s| s.sites[0].nat = Some(vec![admin_rule()]));
        let out = sim.pass(&c, &x, std::slice::from_ref(&i)).await;
        assert_eq!(out.results["k"].state, NatState::Verified);
        let mine = rules(&f).into_iter().find(|r| r["_id"] != "admin1").unwrap();
        f.with(|s| s.sites[0].nat.as_mut().unwrap().push(mine.clone()));
        let n = f.writes_seen().len();
        let out = sim.pass(&c, &x, std::slice::from_ref(&i)).await;
        assert_eq!(out.results["k"].state, NatState::Failed);
        assert_eq!(f.writes_seen().len(), n);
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
        let i = managed("k", "192.168.20.1:53");
        // Core never hears of it: the edge stops before its next heartbeat.
        let out = nat::reconcile(&c, &x, std::slice::from_ref(&i), &[], &BTreeMap::new(), &store).await;
        assert_eq!(out.results["k"].state, NatState::Failed);
        assert!(out.retry);
        let saved = store.0.lock().unwrap().clone();
        let o = saved.values().next().unwrap();
        assert!(
            o.rule_id.is_none() && o.state == RuleState::Creating && o.key == "k",
            "the marker was saved before the create: {o:?}"
        );
        assert_eq!(rules(&f).len(), 2, "the controller made it anyway");

        // A restart: the rule comes back from the store and is found by its marker.
        let out = nat::reconcile(&c, &x, std::slice::from_ref(&i), &[], &saved, &store).await;
        assert_eq!(
            out.results["k"].state,
            NatState::Verified,
            "{:?}",
            out.results["k"]
        );
        assert_eq!(count(&f, Method::POST), 1);
        assert_ne!(out.results["k"].rule_id.as_deref(), Some("lookalike"));
        assert_eq!(rules(&f)[0], lookalike, "never adopted, never changed");
    }

    /// A rule Picket owns that was edited or removed outside Picket is put back, in place when it
    /// still exists.
    #[tokio::test]
    async fn drift_is_put_back() {
        let f = with_nat(vec![]).await;
        let cfg = f.config(&["s1"], true);
        let c = client(&cfg);
        let mut sim = Sim::default();
        let x = ctx(true, Role::Admin);
        let i = managed("k", "192.168.20.1:53");
        sim.pass(&c, &x, std::slice::from_ref(&i)).await;
        let id = sim.owned()["k"].clone();
        f.with(|s| s.sites[0].nat.as_mut().unwrap()[0]["protocol"] = "udp".into());
        let out = sim.pass(&c, &x, std::slice::from_ref(&i)).await;
        assert_eq!(out.results["k"].state, NatState::Verified);
        assert!(out.results["k"].drift);
        assert_eq!(sim.owned()["k"], id);
        assert_eq!(rules(&f)[0]["protocol"], "tcp_udp");
        f.with(|s| s.sites[0].nat.as_mut().unwrap().clear());
        let out = sim.pass(&c, &x, std::slice::from_ref(&i)).await;
        assert_eq!(out.results["k"].state, NatState::Verified);
        assert_ne!(sim.owned()["k"], id, "recreated");
        assert_eq!(sim.core.len(), 1, "the removed one is forgotten");
    }

    /// An outage keeps the redirect: an intent without a target, or one missing from the
    /// manifest, never removes a rule Picket owns; only core's request does.
    #[tokio::test]
    async fn outages_and_missing_intents_keep_owned_rules() {
        let f = with_nat(vec![]).await;
        let cfg = f.config(&["s1"], true);
        let c = client(&cfg);
        let mut sim = Sim::default();
        let x = ctx(true, Role::Admin);
        let i = managed("k", "192.168.20.1:53");
        sim.pass(&c, &x, std::slice::from_ref(&i)).await;
        let no_target = NatIntent {
            target: None,
            ..i.clone()
        };
        let out = sim.pass(&c, &x, std::slice::from_ref(&no_target)).await;
        assert_eq!(out.results["k"].state, NatState::NoTarget);
        // A manifest cut short or out of date: the intent is missing, and core didn't ask for a
        // removal.
        let known: Vec<NatRule> = sim.core.values().cloned().collect();
        assert!(known.iter().all(|r| !r.remove));
        let out = nat::reconcile(&c, &x, &[], &known, &BTreeMap::new(), &sim.store).await;
        assert_eq!(out.rules.values().next().unwrap().state, RuleState::Owned);
        assert_eq!(rules(&f).len(), 1);
        assert_eq!(count(&f, Method::DELETE), 0);
        // A failed read leaves it too, and is retried.
        f.with(|s| s.fail.insert("/nat".into(), 500));
        let out = sim.pass(&c, &x, &[]).await;
        let r = out.rules.values().next().unwrap();
        assert_eq!(r.state, RuleState::Unknown);
        assert!(out.retry);
        assert_eq!(sim.core.len(), 1);
        assert_eq!(count(&f, Method::DELETE), 0);
    }

    /// Only intents of the config's controller generation are acted on: core's manifest may run
    /// ahead of the config, or behind it.
    #[tokio::test]
    async fn intents_of_another_generation_wait() {
        let f = with_nat(vec![]).await;
        let cfg = f.config(&["s1"], true);
        let c = client(&cfg);
        let mut sim = Sim::default();
        let other = NatIntent {
            generation: "g2".into(),
            ..managed("k", "192.168.20.1:53")
        };
        let out = sim
            .pass(&c, &ctx(true, Role::Admin), std::slice::from_ref(&other))
            .await;
        assert!(out.results.is_empty());
        assert!(f.writes_seen().is_empty());
        assert!(rules(&f).is_empty());
    }

    /// A new designated edge, or the same console under a new generation (a rotated key), takes
    /// over the rules core lists: each is proven Picket's by its id and marker and kept in place,
    /// never created again. One not found under another generation stays for a person, and one
    /// whose marker was removed is released, never touched again.
    #[tokio::test]
    async fn ownership_moves_by_proof_and_never_by_trust() {
        let f = with_nat(vec![]).await;
        let cfg = f.config(&["s1"], true);
        let c = client(&cfg);
        let mut sim = Sim::default();
        let i = managed("k", "192.168.20.1:53");
        sim.pass(&c, &ctx(true, Role::Admin), std::slice::from_ref(&i))
            .await;
        sim.pass(&c, &ctx(true, Role::Admin), std::slice::from_ref(&i))
            .await;
        let id = sim.owned()["k"].clone();
        let posts = count(&f, Method::POST);

        // A new designated edge (an empty `state.json`) under a new generation.
        let g2 = nat::Context {
            generation: "g2".into(),
            ..ctx(true, Role::Admin)
        };
        let i2 = NatIntent {
            generation: "g2".into(),
            target: Some("192.168.20.1:5353".parse().unwrap()),
            ..i.clone()
        };
        let mut next = Sim {
            core: sim.core.clone(),
            store: Mem::default(),
        };
        let out = next.pass(&c, &g2, std::slice::from_ref(&i2)).await;
        assert_eq!(
            out.results["k"].state,
            NatState::Verified,
            "{:?}",
            out.results["k"]
        );
        assert_eq!(next.owned()["k"], id, "updated in place");
        assert_eq!(count(&f, Method::POST), posts, "never created twice");
        assert!(
            next.core.values().all(|r| r.generation == "g2"),
            "proven under g2"
        );

        // A rule of an older generation that isn't on this controller: unproven, kept, never
        // removed by Picket, even when core asks.
        next.core.insert(
            "0123456789abcdef".into(),
            NatRule {
                marker: "0123456789abcdef".into(),
                key: "gone".into(),
                generation: "g0".into(),
                edge: "e9".into(),
                site: "s1".into(),
                network: "s1n1".into(),
                rule_id: Some("ffffffffffffffffffffffff".into()),
                ..Default::default()
            },
        );
        let out = next.pass(&c, &g2, std::slice::from_ref(&i2)).await;
        let u = &out.rules["0123456789abcdef"];
        assert_eq!(u.state, RuleState::Unproven);
        assert!(u.remove);
        assert_eq!(u.error.as_ref().unwrap().code, "unproven");
        assert!(next.core.contains_key("0123456789abcdef"), "not forgotten");

        // An administrator takes Picket's label off its rule: released, an administrator's rule
        // from then on, and a conflict for the intent that names it.
        let deletes = count(&f, Method::DELETE);
        f.with(|s| s.sites[0].nat.as_mut().unwrap()[0]["description"] = "mine now".into());
        let out = next.pass(&c, &g2, std::slice::from_ref(&i2)).await;
        let m = out.results["k"].clone();
        assert_eq!(m.state, NatState::Conflict, "{m:?}");
        assert_eq!(m.conflicts, std::slice::from_ref(&id));
        let rel = out
            .rules
            .values()
            .find(|r| r.rule_id.as_deref() == Some(id.as_str()))
            .unwrap();
        assert_eq!(rel.state, RuleState::Released);
        // Turned off: the released rule is never removed.
        let out = next.pass(&c, &g2, &[]).await;
        assert!(out.results.is_empty());
        assert_eq!(count(&f, Method::DELETE), deletes);
        assert_eq!(rules(&f).len(), 1);
    }

    /// A copy of Picket's rule (its description and marker with another id) is never taken for
    /// it: once Picket's own is gone, the copy is a conflict.
    #[tokio::test]
    async fn a_copy_of_a_picket_rule_is_never_adopted() {
        let f = with_nat(vec![]).await;
        let cfg = f.config(&["s1"], true);
        let c = client(&cfg);
        let mut sim = Sim::default();
        let x = ctx(true, Role::Admin);
        let i = managed("k", "192.168.20.1:53");
        sim.pass(&c, &x, std::slice::from_ref(&i)).await;
        f.with(|s| {
            let n = s.sites[0].nat.as_mut().unwrap();
            let mut copy = n[0].clone();
            copy["_id"] = "cccccccccccccccccccccccc".into();
            n.clear();
            n.push(copy);
        });
        let out = sim.pass(&c, &x, std::slice::from_ref(&i)).await;
        assert_eq!(out.results["k"].state, NatState::Conflict);
        assert_eq!(out.results["k"].conflicts, ["cccccccccccccccccccccccc"]);
        assert!(
            out.results["k"]
                .error
                .as_ref()
                .unwrap()
                .detail
                .contains("Picket's label")
        );
        assert!(sim.core.is_empty(), "Picket's own was read back as gone");
        assert_eq!(count(&f, Method::POST), 1);
        assert_eq!(count(&f, Method::PUT) + count(&f, Method::DELETE), 0);
    }

    /// A second rule of Picket's for one redirect goes only once the one kept is verified: without
    /// a target nothing says which of them works.
    #[tokio::test]
    async fn a_duplicate_goes_only_once_the_kept_rule_is_verified() {
        let f = with_nat(vec![]).await;
        let cfg = f.config(&["s1"], true);
        let c = client(&cfg);
        let mut sim = Sim::default();
        let x = ctx(true, Role::Admin);
        let i = managed("k", "192.168.20.1:53");
        sim.pass(&c, &x, std::slice::from_ref(&i)).await;
        let first = sim.core.values().next().unwrap().clone();
        // Another rule Picket made for the same key, sorted first, and turned off.
        let marker = "0123456789abcdef";
        let second = "000000000000000000000001";
        f.with(|s| {
            let nat = s.sites[0].nat.as_mut().unwrap();
            let mut r = nat[0].clone();
            r["_id"] = second.into();
            r["enabled"] = false.into();
            r["description"] = r["description"]
                .as_str()
                .unwrap()
                .replace(&first.marker, marker)
                .into();
            nat.push(r);
        });
        sim.core.insert(
            marker.into(),
            NatRule {
                marker: marker.into(),
                rule_id: Some(second.into()),
                ..first.clone()
            },
        );
        let untargeted = NatIntent {
            target: None,
            ..i.clone()
        };
        let out = sim.pass(&c, &x, &[untargeted]).await;
        assert_eq!(out.results["k"].state, NatState::NoTarget);
        assert_eq!(count(&f, Method::DELETE), 0);
        assert_eq!(rules(&f).len(), 2);
        // With its target the working one is kept, and the other goes.
        let out = sim.pass(&c, &x, std::slice::from_ref(&i)).await;
        assert_eq!(out.results["k"].state, NatState::Verified);
        assert_eq!(out.results["k"].rule_id, first.rule_id);
        assert_eq!(rules(&f).len(), 1);
    }

    /// Sites are apart: one site's failed read or missing endpoint leaves another's rules alone,
    /// and a rule is only ever looked for on its own site.
    #[tokio::test]
    async fn sites_are_kept_apart() {
        let mut s1 = site("s1", "default", "admin");
        s1.nat = Some(vec![]);
        let mut s2 = site("s2", "branch", "admin");
        s2.nat = Some(vec![]);
        let f = Fixture::start(vec![s1, s2], Duration::ZERO).await;
        let cfg = f.config(&["s1", "s2"], true);
        let c = client(&cfg);
        let mut sim = Sim::default();
        let x = ctx(true, Role::Admin);
        let a = managed("a", "192.168.20.1:53");
        let b = NatIntent {
            site: "s2".into(),
            network: "s2n2".into(),
            ..managed("b", "192.168.20.1:53")
        };
        let out = sim.pass(&c, &x, &[a.clone(), b.clone()]).await;
        assert!(out.results.values().all(|r| r.state == NatState::Verified));
        let site_rules = |i: usize| f.with(|s| s.sites[i].nat.clone().unwrap());
        assert_eq!((site_rules(0).len(), site_rules(1).len()), (1, 1));
        // Site s2 fails: s1 goes on, s2's rule stays as it was, unknown.
        f.with(|s| s.fail.insert("branch/nat".into(), 500));
        let out = sim.pass(&c, &x, std::slice::from_ref(&a)).await;
        assert_eq!(out.results["a"].state, NatState::Verified);
        let r2 = out.rules.values().find(|r| r.site == "s2").unwrap();
        assert_eq!(r2.state, RuleState::Unknown);
        assert_eq!(
            site_rules(1).len(),
            1,
            "nothing removed while its site can't be read"
        );
        // A site this edge doesn't read: unknown, not gone.
        let only_s1 = nat::Context {
            sites: BTreeMap::from([("s1".to_owned(), "default".to_owned())]),
            ..ctx(true, Role::Admin)
        };
        f.with(|s| s.fail.clear());
        let out = sim.pass(&c, &only_s1, &[a]).await;
        assert_eq!(
            out.rules.values().find(|r| r.site == "s2").unwrap().state,
            RuleState::Unknown
        );
        assert!(sim.core.values().any(|r| r.site == "s2"));
    }

    /// A controller without the endpoint, and one that stores the rule with another meaning, are
    /// never reported as protection.
    #[tokio::test]
    async fn unsupported_and_rewritten_rules_are_never_verified() {
        let f = Fixture::start(vec![site("s1", "default", "admin")], Duration::ZERO).await;
        let cfg = f.config(&["s1"], true);
        let x = ctx(true, Role::Admin);
        let i = managed("k", "192.168.20.1:53");
        let mut sim = Sim::default();
        let out = sim.pass(&client(&cfg), &x, std::slice::from_ref(&i)).await;
        assert_eq!(out.results["k"].state, NatState::Unsupported);
        assert!(f.writes_seen().is_empty());

        let f = with_nat(vec![]).await;
        f.with(|s| s.nat_rewrite = true);
        let cfg = f.config(&["s1"], true);
        let out = sim.pass(&client(&cfg), &x, std::slice::from_ref(&i)).await;
        assert_eq!(out.results["k"].state, NatState::Accepted);
        assert_eq!(out.results["k"].error.as_ref().unwrap().code, code::MISMATCH);
        assert!(out.retry);
        assert!(
            sim.owned().contains_key("k"),
            "owned, so it can be fixed or removed"
        );
    }

    /// The id a create's reply gives is saved at once and is the only way to the rule from then
    /// on: a copy carrying its marker under another id is an administrator's, never adopted.
    #[tokio::test]
    async fn a_created_rules_id_is_kept_and_a_copy_never_adopted() {
        let f = with_nat(vec![]).await;
        f.with(|s| s.copy_nat_create = true);
        let cfg = f.config(&["s1"], true);
        let c = client(&cfg);
        let store = Mem::default();
        let x = ctx(true, Role::Admin);
        let i = managed("k", "192.168.20.1:53");
        let out = nat::reconcile(&c, &x, std::slice::from_ref(&i), &[], &BTreeMap::new(), &store).await;
        let listed = rules(&f);
        let copy = listed[0]["_id"].as_str().unwrap().to_owned();
        assert_eq!(
            out.results["k"].state,
            NatState::Accepted,
            "{:?}",
            out.results["k"]
        );
        assert_ne!(out.results["k"].rule_id.as_deref(), Some(copy.as_str()));
        let saved = store.0.lock().unwrap().clone();
        let rec = saved.values().next().unwrap();
        let id = rec.rule_id.clone().expect("the reply's id was saved");
        assert_ne!(id, copy);
        // The next pass (after a restart, too): the rule is gone under its id, and the copy is
        // someone else's, carrying Picket's label.
        f.with(|s| s.copy_nat_create = false);
        let out = nat::reconcile(&c, &x, std::slice::from_ref(&i), &[], &saved, &store).await;
        assert_eq!(
            out.results["k"].state,
            NatState::Conflict,
            "{:?}",
            out.results["k"]
        );
        assert_eq!(out.results["k"].conflicts, vec![copy.clone()]);
        assert!(
            out.rules
                .values()
                .all(|r| r.rule_id.as_deref() != Some(copy.as_str()))
        );
        assert_eq!(count(&f, Method::POST), 1);
        assert_eq!(rules(&f).len(), 1, "the copy is never changed or removed");
    }

    /// A create whose read-back fails keeps the id its reply gave, so the next pass proves the
    /// rule by it.
    #[tokio::test]
    async fn a_failed_read_back_keeps_the_created_id() {
        let f = with_nat(vec![]).await;
        f.with(|s| s.fail_read_after_create = true);
        let cfg = f.config(&["s1"], true);
        let c = client(&cfg);
        let store = Mem::default();
        let x = ctx(true, Role::Admin);
        let i = managed("k", "192.168.20.1:53");
        let out = nat::reconcile(&c, &x, std::slice::from_ref(&i), &[], &BTreeMap::new(), &store).await;
        assert_eq!(out.results["k"].state, NatState::Accepted);
        let id = rules(&f)[0]["_id"].as_str().unwrap().to_owned();
        let saved = store.0.lock().unwrap().clone();
        assert_eq!(
            saved.values().next().unwrap().rule_id.as_deref(),
            Some(id.as_str())
        );
        let out = nat::reconcile(&c, &x, std::slice::from_ref(&i), &[], &saved, &store).await;
        assert_eq!(out.results["k"].state, NatState::Verified);
        assert_eq!(out.results["k"].rule_id.as_deref(), Some(id.as_str()));
        assert_eq!(count(&f, Method::POST), 1);
    }

    /// The created id's own save fails and so does the read-back: the pass's last save keeps
    /// the id, so a restart never has to find the rule by its marker.
    #[tokio::test]
    async fn a_created_id_whose_save_failed_is_saved_again() {
        let f = with_nat(vec![]).await;
        f.with(|s| s.fail_read_after_create = true);
        let cfg = f.config(&["s1"], true);
        let c = client(&cfg);
        let store = Mem::default();
        // The marker's save, then the id's.
        *store.3.lock().unwrap() = [false, true].into();
        let x = ctx(true, Role::Admin);
        let i = managed("k", "192.168.20.1:53");
        let out = nat::reconcile(&c, &x, std::slice::from_ref(&i), &[], &BTreeMap::new(), &store).await;
        assert_eq!(out.results["k"].state, NatState::Accepted);
        let id = rules(&f)[0]["_id"].as_str().unwrap().to_owned();
        let saved = store.0.lock().unwrap().clone();
        assert_eq!(
            saved.values().next().unwrap().rule_id.as_deref(),
            Some(id.as_str()),
            "{saved:?}"
        );
    }

    /// A rule Picket owned whose marker an administrator removes during a pass is released at
    /// the next read-back, never written to again in that pass.
    #[tokio::test]
    async fn a_marker_removed_during_a_pass_releases_the_rule_at_once() {
        let f = with_nat(vec![]).await;
        let cfg = f.config(&["s1"], true);
        let c = client(&cfg);
        let mut sim = Sim::default();
        let x = ctx(true, Role::Admin);
        sim.pass(&c, &x, &[managed("k1", "192.168.20.1:53")]).await;
        let first = sim.owned()["k1"].clone();
        // k1 goes (core asks for its rule's removal) and k2 comes: k2's create lands with the
        // administrator's edit of k1's rule.
        f.with(|s| s.strip_on_nat = Some((Method::POST, first.clone())));
        let k2 = intent(
            "k2",
            "s1n1",
            Family::Ipv4,
            RedirectMode::Manage,
            Some("192.168.1.1:53"),
        );
        let out = sim.pass(&c, &x, &[k2]).await;
        assert_eq!(out.results["k2"].state, NatState::Verified);
        assert_eq!(count(&f, Method::DELETE), 0, "{:?}", f.writes_seen());
        assert!(rules(&f).iter().any(|r| r["_id"] == first.as_str()));
        let r = out.rules.values().find(|r| r.key == "k1").unwrap();
        assert_eq!(r.state, RuleState::Released, "{r:?}");
    }

    /// Two rules to remove in one pass: one an administrator takes over while the other is
    /// deleted is released at that deletion's read-back, and never deleted.
    #[tokio::test]
    async fn a_rule_taken_over_during_another_removal_is_kept() {
        let f = with_nat(vec![]).await;
        let cfg = f.config(&["s1"], true);
        let c = client(&cfg);
        let mut sim = Sim::default();
        let x = ctx(true, Role::Admin);
        let k2 = intent(
            "k2",
            "s1n1",
            Family::Ipv4,
            RedirectMode::Manage,
            Some("192.168.1.1:53"),
        );
        sim.pass(&c, &x, &[managed("k1", "192.168.20.1:53"), k2]).await;
        // The markers are random: whichever rule goes second is the one taken over.
        let second = sim.core.values().last().unwrap().rule_id.clone().unwrap();
        f.with(|s| s.strip_on_nat = Some((Method::DELETE, second.clone())));
        let out = sim.pass(&c, &x, &[]).await;
        assert_eq!(count(&f, Method::DELETE), 1, "{:?}", f.writes_seen());
        let left: Vec<_> = rules(&f).iter().map(|r| r["_id"].clone()).collect();
        assert_eq!(left, [second.as_str()]);
        let state = |id: &str| {
            out.rules
                .values()
                .find(|r| r.rule_id.as_deref() == Some(id))
                .map(|r| r.state)
        };
        assert_eq!(state(&second), Some(RuleState::Released));
    }

    /// Writing is asked for again before each request: a grant revoked during a pass stops
    /// what is left of it.
    #[tokio::test]
    async fn a_revoked_grant_stops_the_pass_in_flight() {
        let f = with_nat(vec![]).await;
        let cfg = f.config(&["s1"], true);
        let c = client(&cfg);
        let store = Mem::default();
        // One create asks twice (before its marker is saved, and before the request).
        *store.2.lock().unwrap() = Some(2);
        let x = ctx(true, Role::Admin);
        let a = managed("a", "192.168.20.1:53");
        let b = intent(
            "b",
            "s1n1",
            Family::Ipv4,
            RedirectMode::Manage,
            Some("192.168.1.1:53"),
        );
        let out = nat::reconcile(&c, &x, &[a, b], &[], &BTreeMap::new(), &store).await;
        assert_eq!(out.results["a"].state, NatState::Verified);
        assert_eq!(
            out.results["b"].state,
            NatState::WritesDisabled,
            "{:?}",
            out.results["b"]
        );
        assert_eq!(count(&f, Method::POST), 1);
        // A removal core asks for is held back too.
        let known: Vec<NatRule> = out
            .rules
            .values()
            .map(|r| NatRule {
                remove: true,
                ..r.clone()
            })
            .collect();
        let out = nat::reconcile(&c, &x, &[], &known, &BTreeMap::new(), &store).await;
        assert!(out.rules.values().all(|r| r.state == RuleState::Owned));
        assert_eq!(count(&f, Method::DELETE), 0);
        assert_eq!(rules(&f).len(), 1);
    }
}
