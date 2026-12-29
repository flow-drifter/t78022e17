//! An edge's DNS choice under its UniFi assignment (#729), end to end in process:
//! the mock core serves the assignment by lease, the test sets the kernel's interface and
//! neighbour tables the edge reads, and queries go through the pipeline with the ingress link a
//! UDP listener would report (none for a stream). Nothing here reaches a real controller or
//! device.
//!
//! The interface table is the edge's own reader's, refreshed from the kernel every 30 s: each
//! case sets it again just before its query, and the test ends well within one refresh.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};

use picket_api::bypass::AllowEntry;
use picket_api::logs::{AllowKind, Proto};
use picket_api::time::Timestamp;
use picket_api::unifi::{Adoption, Assignment, ClientAssignment, DeviceAssignment, NetworkAssignment};
use picket_edge::allows::StoredAllow;
use picket_edge::dns::interfaces::Table;
use picket_edge::dns::pipeline::{self, Admitted, Inbound};
use picket_edge::dns::profiles::DeviceKey;
use picket_edge::edge::Edge;
use picket_edge::neighbours::{Change, Mac};
use picket_edge::service::{self, Running, Tuning};
use picket_edge_helper::iptables::{Family, TableName};
use picket_rules::matcher::BundlePurpose;

use crate::dnsh::*;
use crate::helperkit;
use crate::support::{Dirs, Lines, MockCore, dirs, wait_until, write_edge_json};

const T: Duration = Duration::from_secs(10);
// Links no host has: a query without a MAC sends on its link (`picket_edge::neighbour_resolve`).
const LAN: u32 = 1_000_010;
const IOT: u32 = 1_000_020;
const VTI: u32 = 1_000_064;
const CONFLICT: &str = "unifi_assignment_conflict";

fn mac(n: u8) -> Mac {
    [0x02, 0, 0, 0, 0, n]
}

fn mac_text(n: u8) -> String {
    picket_edge::neighbours::format_mac(&mac(n))
}

/// Answers every name alike, but names under `alt.example` with other addresses.
fn ok_upstream() -> impl Fn(&Msg, &[u8]) -> Act + Send + Sync + 'static {
    |m: &Msg, _q: &[u8]| {
        let alt = m.qname.trim_end_matches('.').ends_with(".alt.example");
        match (m.qtype, alt) {
            (1, false) => Act::Answer(Ans::records(vec![a(&m.qname, "93.184.216.34", 300)])),
            (1, true) => Act::Answer(Ans::records(vec![a(&m.qname, "93.184.216.35", 300)])),
            (28, false) => Act::Answer(Ans::records(vec![aaaa(&m.qname, "2001:db8::34", 300)])),
            (28, true) => Act::Answer(Ans::records(vec![aaaa(&m.qname, "2001:db8::35", 300)])),
            _ => Act::Answer(Ans::records(vec![])),
        }
    }
}

fn tuning(d: &Dirs) -> Tuning {
    let mut t = crate::support::fast_tuning(d);
    t.neighbours = Some(picket_edge::neighbours::Neighbours::new());
    t.convergence.every = Duration::from_millis(300);
    t.unifi.dnsfilter = vec![];
    t.unifi.dnsmasq = vec![];
    // Blocks count at once, however new.
    t.dns.sensor_hold = Duration::ZERO;
    t
}

async fn start_service(d: &Dirs, t: Tuning) -> Running {
    service::start(d.options(), t, |_| {}).await.unwrap()
}

/// The edge's config, with its controller.
fn config(up: &FakeUpstream, lease: Option<Value>) -> Value {
    let allows = json!({"self_service": true, "max_duration": "1d"});
    let mut v = json!({
        "edge": {"id": "e-01", "name": "test-edge"},
        "listeners": [{"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"}],
        "profiles": {
            "home": {"upstream_group": "g", "block": ["tags"], "temporary_allows": allows},
            "kids": {"upstream_group": "g", "block": ["b", "tags"], "temporary_allows": allows},
            "adults": {"upstream_group": "g"},
            "infra": {"upstream_group": "g"},
            "quiet": {"upstream_group": "g", "query_log": "blocked_and_problems"},
        },
        "upstreams": {"up1": plain_upstream(up, "udp")},
        "upstream_groups": {"g": {"upstreams": ["up1"], "strategy": "failover"}},
        "unifi": {"controller": {"generation": "g1"}},
        "logging": {"spool_after_s": 1},
        // More than any test here asks: a refusal is never the rate limit's.
        "limits": {"client_qps": 100_000},
    });
    if let Some(l) = lease {
        v["assignment"] = l;
    }
    v
}

fn net(id: &str, subnet: &str, profile: Option<&str>, additional: &[&str]) -> NetworkAssignment {
    NetworkAssignment {
        id: id.into(),
        subnets: vec![subnet.into()],
        ipv6_pd: false,
        routed: false,
        profile: profile.map(Into::into),
        additional: additional.iter().map(ToString::to_string).collect(),
        ..Default::default()
    }
}

fn client(n: u8, profiles: &[&str]) -> ClientAssignment {
    ClientAssignment {
        mac: mac_text(n),
        profiles: profiles.iter().map(ToString::to_string).collect(),
        allowed: vec![],
    }
}

fn device(n: u8, adoption: Adoption, profiles: &[&str]) -> DeviceAssignment {
    DeviceAssignment {
        mac: mac_text(n),
        adoption,
        is_gateway: false,
        profiles: profiles.iter().map(ToString::to_string).collect(),
        allowed: vec![],
    }
}

/// lan (home, may name adults), iot (blocked) and a site behind an IPsec tunnel (adults); clients
/// 1 kids, 2 home (kids allowed), 3 adults+kids, 4 quiet; devices 10 adopted
/// infra, 11 conflicting tags, 13 pending, 15 the gateway (tagged infra).
fn assignment() -> Assignment {
    Assignment {
        site: "s1".into(),
        generation: "g1".into(),
        adoption_known: true,
        networks: vec![
            net("lan", "192.168.10.1/24", Some("home"), &["adults"]),
            net("iot", "192.168.20.1/24", None, &[]),
            NetworkAssignment {
                routed: true,
                subnets: vec![],
                tunnel: Some(picket_api::unifi::Tunnel {
                    interface: "vti64".into(),
                    remote: vec!["10.50.0.0/16".into()],
                }),
                ..net("s2s", "", Some("adults"), &[])
            },
        ],
        clients: vec![
            client(1, &["kids"]),
            ClientAssignment {
                allowed: vec!["kids".into()],
                ..client(2, &["home"])
            },
            client(3, &["adults", "kids"]),
            client(4, &["quiet"]),
        ],
        devices: vec![
            device(10, Adoption::Adopted, &["infra"]),
            device(11, Adoption::Adopted, &["infra", "home"]),
            device(13, Adoption::Pending, &["infra"]),
            DeviceAssignment {
                is_gateway: true,
                ..device(15, Adoption::Adopted, &["infra"])
            },
        ],
    }
}

/// The interface table: br10 holds lan's gateway, br20 iot's, and each a link-local address. The other
/// site's network is routed into vti64.
fn table() -> Table {
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    Table {
        names: HashMap::from([(LAN, "br10".into()), (IOT, "br20".into()), (VTI, "vti64".into())]),
        routes: vec![picket_edge::dns::interfaces::Route {
            net: "10.50.0.0/16".parse().unwrap(),
            link: Some(VTI),
            metric: 30,
        }],
        addrs: HashMap::from([
            (ip("192.168.10.1"), LAN),
            (ip("192.168.20.1"), IOT),
            (ip("fe80::a"), LAN),
            (ip("fe80::b"), IOT),
        ]),
        // Every link holds fe80::/64.
        nets: vec![
            ("192.168.10.1/24".parse().unwrap(), LAN),
            ("192.168.20.1/24".parse().unwrap(), IOT),
            ("fe80::a/64".parse().unwrap(), LAN),
            ("fe80::b/64".parse().unwrap(), IOT),
        ],
        ..Default::default()
    }
}

struct Env {
    core: MockCore,
    up: FakeUpstream,
    _d: Dirs,
    r: Running,
}

impl Env {
    fn edge(&self) -> &Arc<Edge> {
        &self.r.edge
    }

    /// Publishes `a` under a lease ending `ttl` seconds from now and waits until the edge holds
    /// it (or, for an ended lease, holds it unusable).
    async fn assign(&self, a: &Assignment, ttl: i64) -> String {
        self.assign_with(a, ttl, config(&self.up, None)).await
    }

    /// [`Self::assign`] with a custom edge config.
    async fn assign_with(&self, a: &Assignment, ttl: i64, cfg: Value) -> String {
        let (id, now, m) = self.publish(a, ttl, cfg, None);
        let edge = Arc::clone(self.edge());
        assert!(
            wait_until(T, || edge
                .assignment
                .held()
                .is_some_and(|h| h.lease.id == id && h.lease.expires_at == now + ttl))
            .await,
            "the edge holds the assignment"
        );
        assert!(
            wait_until(T, || edge.active().object_id.as_deref() == Some(m.as_str())
                && edge.bundles.record().object.as_deref() == Some(m.as_str()))
            .await,
            "config goes live"
        );
        self.bundles();
        id
    }

    /// Publishes `a` under a lease ending `ttl` seconds from now with `cfg`, its fetch taking
    /// `delay` (or failing, with `Duration::MAX`): (its id, now, the manifest).
    fn publish(
        &self,
        a: &Assignment,
        ttl: i64,
        mut cfg: Value,
        delay: Option<Duration>,
    ) -> (String, i64, String) {
        let bytes = serde_json::to_vec(a).unwrap();
        let id = picket_api::ids::object_id(&bytes);
        let fp = self.edge().identity.fp_path();
        let key = format!("assignments/{fp}/{id}.json");
        self.core.with(|s| {
            s.objects.insert(key.clone(), bytes);
            match delay {
                Some(Duration::MAX) => {
                    s.unavailable.insert(key.clone());
                }
                Some(d) => {
                    s.object_delays.insert(key.clone(), d);
                }
                None => {}
            }
        });
        let now = jiff::Timestamp::now().as_second();
        cfg["assignment"] = json!({"id": id, "observed_at": now - 10, "expires_at": now + ttl});
        let m = self.core.set_config(&cfg);
        self.core.changed(&m);
        (id, now, m)
    }

    /// The test's bundles: kids blocks `blocked.example`; `tags` blocks by `$ctag` and
    /// `$client`. Set by hand, so put back after any activation.
    fn bundles(&self) {
        let client = format!("||client.example^$client='{}'", mac_text(50));
        set_bundles(
            self.edge(),
            vec![
                ("b", bundle("b", BundlePurpose::Block, &["||blocked.example^"])),
                (
                    "tags",
                    bundle(
                        "tags",
                        BundlePurpose::Block,
                        &["||tagged.example^$ctag=picket_kids", &client],
                    ),
                ),
            ],
        );
    }

    /// Serves one query as a listener would: UDP with its ingress link, or a stream (DoT, DoH)
    /// with none.
    async fn ask(
        &self,
        from: &str,
        ingress: Option<u32>,
        proto: Proto,
        named: Option<&str>,
        name: &str,
    ) -> Heard {
        let client = SocketAddr::new(from.parse().unwrap(), 53_000);
        self.ask_at(client, None, ingress, proto, named, name).await
    }

    /// [`Self::ask`] from `client` to `local`, the address the query arrived at.
    async fn ask_at(
        &self,
        client: SocketAddr,
        local: Option<SocketAddr>,
        ingress: Option<u32>,
        proto: Proto,
        named: Option<&str>,
        name: &str,
    ) -> Heard {
        self.ask_typed(client, local, ingress, proto, named, name, 1)
            .await
    }

    /// [`Self::ask_at`] for `qtype`.
    #[expect(clippy::too_many_arguments, reason = "a test query's whole description")]
    async fn ask_typed(
        &self,
        client: SocketAddr,
        local: Option<SocketAddr>,
        ingress: Option<u32>,
        proto: Proto,
        named: Option<&str>,
        name: &str,
        qtype: u16,
    ) -> Heard {
        self.serve(client, local, ingress, proto, named, name, qtype, false)
            .await
    }

    /// The extension's recent-blocks probe for `name` from `from`, over DoH.
    async fn probe(&self, from: &str, name: &str) -> Heard {
        let client = SocketAddr::new(from.parse().unwrap(), 53_000);
        self.serve(client, None, None, Proto::Doh, None, name, 1, true)
            .await
    }

    /// [`Self::ask_typed`], as the extension's probe when `extension`.
    #[expect(clippy::too_many_arguments, reason = "a test query's whole description")]
    async fn serve(
        &self,
        client: SocketAddr,
        local: Option<SocketAddr>,
        ingress: Option<u32>,
        proto: Proto,
        named: Option<&str>,
        name: &str,
        qtype: u16,
        extension: bool,
    ) -> Heard {
        self.edge().dns.interfaces.set(table());
        let out = serve_raw(
            self.edge(),
            client,
            local,
            ingress,
            proto,
            named,
            name,
            qtype,
            extension,
        )
        .await;
        classify_heard(out, proto, name)
    }

    /// The id of the block a query gets, served as [`Self::ask`] does.
    async fn block(
        &self,
        from: &str,
        ingress: Option<u32>,
        proto: Proto,
        named: Option<&str>,
        name: &str,
    ) -> String {
        self.edge().dns.interfaces.set(table());
        let client = SocketAddr::new(from.parse().unwrap(), 53_000);
        let out = serve_raw(self.edge(), client, None, ingress, proto, named, name, 1, false).await;
        let m = parse(&out.reply.expect("a reply"));
        let ede = m.ede();
        assert_eq!(ede.first().map(|e| e.0), Some(15), "{name} blocked");
        ede[0]
            .1
            .split(' ')
            .find_map(|t| t.strip_prefix("block="))
            .expect("block= token")
            .to_owned()
    }

    /// Asks the edge for a DNS allow lifting `block`, as the extension's request from `src` (on
    /// `ingress`) would, for device `mac`.
    async fn lift(&self, mac: u8, src: &str, ingress: Option<u32>, block: &str) -> Result<String, String> {
        let edge = self.edge();
        let rt = edge.active().dns.clone().unwrap();
        let entry = AllowEntry {
            block_id: Some(block.into()),
            ip: None,
            allow_id: None,
            expires_at: jiff::Timestamp::now().as_second() + 3600,
            subdomains: None,
        };
        edge.bypass
            .change(
                edge,
                &rt,
                &DeviceKey::Mac(self::mac(mac)),
                (src.parse().unwrap(), ingress),
                vec![entry],
                false,
                "extension",
            )
            .await
            .map(|v| {
                // The reply lists every allow of the device; the one made here says how soon to retry.
                let own = v.iter().find(|a| a.retry_after_s.is_some());
                own.expect("the allow made").allow_id.clone()
            })
            .map_err(|r| format!("{r:?}"))
    }

    fn records(&self, kind: &str) -> Vec<Value> {
        self.core
            .with(|s| s.logs.iter().filter(|l| l["t"] == kind).cloned().collect())
    }

    async fn record(&self, kind: &str, qname: &str) -> Value {
        let mut found = None;
        wait_until(T, || {
            found = self.records(kind).into_iter().rev().find(|r| r["qname"] == qname);
            found.is_some()
        })
        .await;
        found.unwrap_or_else(|| panic!("no {kind} record for {qname}"))
    }

    async fn restart(self) -> Self {
        self.restart_with(|_| {}, tuning).await
    }

    async fn restart_with(
        self,
        before_start: impl FnOnce(&MockCore),
        make_tuning: impl FnOnce(&Dirs) -> Tuning,
    ) -> Self {
        let Env { core, up, _d: d, r } = self;
        r.shutdown().await;
        before_start(&core);
        let r = start_service(&d, make_tuning(&d)).await;
        Env { core, up, _d: d, r }
    }
}

#[expect(clippy::too_many_arguments, reason = "a test query's whole description")]
async fn serve_raw(
    edge: &Edge,
    client: SocketAddr,
    local: Option<SocketAddr>,
    ingress: Option<u32>,
    proto: Proto,
    named_profile: Option<&str>,
    name: &str,
    qtype: u16,
    extension: bool,
) -> pipeline::Outbound {
    let msg = Q::new(name, qtype).bytes();
    pipeline::serve(
        edge,
        Inbound {
            msg: &msg,
            client,
            ingress,
            local,
            listener: "lan-dns",
            udp_payload: 1232,
            proto,
            named_profile,
            extension,
            internal: false,
            admitted: Admitted::Here,
        },
    )
    .await
}

fn classify_heard(out: pipeline::Outbound, proto: Proto, name: &str) -> Heard {
    if out.named_refused {
        return Heard::Forbidden;
    }
    if out.close {
        assert!(out.reply.is_none() && proto == Proto::Dot, "{name}");
        return Heard::Closed;
    }
    let m = parse(&out.reply.expect("a reply"));
    if m.rcode == 5 {
        // Over UDP a source on no network gets no reason, so the reply is no longer than its query.
        let codes = m.ede_codes();
        assert!(
            codes == [18] || (codes.is_empty() && proto == Proto::Udp),
            "{name}: {codes:?}"
        );
        Heard::Refused
    } else if m.ede_codes().contains(&15) {
        Heard::Blocked
    } else {
        assert_eq!(m.rcode, 0, "{name}");
        Heard::Answered
    }
}

/// What [`spawn_lan_asker`] runs.
struct LanAsker {
    task: tokio::task::JoinHandle<HashMap<Heard, u32>>,
    answers: Arc<std::sync::atomic::AtomicU32>,
}

impl LanAsker {
    /// Waits until a query asked from now on is answered.
    async fn answered(&self) {
        let answers = || self.answers.load(std::sync::atomic::Ordering::Relaxed);
        // The next answer may be to a query from before, the one after it isn't.
        let before = answers();
        assert!(wait_until(T, || answers() > before + 1).await, "no answer");
    }
}

/// Repeatedly queries `name` from the LAN client until `stop` is set, counting each outcome.
fn spawn_lan_asker(
    env: &Arc<Env>,
    stop: &Arc<std::sync::atomic::AtomicBool>,
    name: &'static str,
) -> LanAsker {
    let (env, stop) = (Arc::clone(env), Arc::clone(stop));
    let answers = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let so_far = Arc::clone(&answers);
    let task = tokio::spawn(async move {
        let mut heard: HashMap<Heard, u32> = HashMap::new();
        while !stop.load(std::sync::atomic::Ordering::Relaxed) {
            let h = ask_lan(&env, name).await;
            *heard.entry(h).or_default() += 1;
            so_far.fetch_add(
                u32::from(h == Heard::Answered),
                std::sync::atomic::Ordering::Relaxed,
            );
            // Up to about 500 a second, which `config` permits a client.
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        heard
    });
    LanAsker { task, answers }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Heard {
    Answered,
    Blocked,
    Refused,
    Forbidden,
    /// The connection is closed (DoT, no profile named).
    Closed,
}

async fn start() -> Env {
    start_with(json!({})).await
}

/// [`start`] with `extra` in `edge.json`.
async fn start_with(extra: Value) -> Env {
    start_at(extra, None).await
}

/// [`start_with`], its helper at `helper` when given.
async fn start_at(extra: Value, helper: Option<&std::path::Path>) -> Env {
    start_config(extra, helper, |up| config(up, None)).await
}

/// [`start_at`] with the first config `cfg` gives.
async fn start_config(
    extra: Value,
    helper: Option<&std::path::Path>,
    cfg: impl FnOnce(&FakeUpstream) -> Value,
) -> Env {
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), extra);
    let id = core.set_config(&cfg(&up));
    let mut t = tuning(&d);
    if let Some(h) = helper {
        t.firewall.socket = h.to_path_buf();
    }
    let r = start_service(&d, t).await;
    let edge = Arc::clone(&r.edge);
    assert!(
        wait_until(T, || edge.active().object_id.as_deref() == Some(id.as_str())).await,
        "config live"
    );
    // The reader's first kernel read is done: the test's table is the last one set.
    assert!(wait_until(T, || edge.dns.interfaces.available()).await);
    edge.dns.interfaces.set(table());
    let n = &edge.neighbours;
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    let up_on = |a: &str, m: u8, link: u32| {
        (
            Change::Upsert {
                ip: ip(a),
                mac: mac(m),
            },
            link,
        )
    };
    n.apply_on(&[
        up_on("192.168.10.5", 1, LAN),
        up_on("192.168.10.6", 2, LAN),
        up_on("192.168.10.7", 3, LAN),
        up_on("192.168.10.4", 4, LAN),
        up_on("192.168.10.8", 50, LAN),
        up_on("192.168.20.8", 51, IOT),
        up_on("192.168.20.10", 10, IOT),
        up_on("192.168.20.11", 11, IOT),
        up_on("192.168.20.13", 13, IOT),
        up_on("192.168.10.254", 15, LAN),
        // One address, a different device on each link.
        up_on("192.168.10.9", 52, LAN),
        up_on("192.168.10.9", 53, IOT),
    ]);
    Env { core, up, _d: d, r }
}

/// The first query from an address the neighbour table lacks waits for its MAC and is answered by the
/// profile chosen then. The new MAC gives nothing by itself: pending infrastructure stays refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_first_query_from_a_new_address_waits_for_its_mac() {
    use futures_util::FutureExt as _;
    let env = start().await;
    env.assign(&assignment(), 3600).await;
    // The kernel must have the link to send on it: lan is on the loopback one here.
    let lo = 1;
    let on_lo = || {
        let mut t = table();
        t.names.insert(lo, "lo".into());
        t.addrs.insert("192.168.10.1".parse().unwrap(), lo);
        t.nets[0].1 = lo;
        t
    };
    for (from, device, name, expected) in [
        ("192.168.10.80", 1, "first.example", Heard::Answered),
        ("192.168.10.81", 13, "first-pending.example", Heard::Refused),
    ] {
        env.edge().dns.interfaces.set(on_lo());
        let ip: IpAddr = from.parse().unwrap();
        let client = SocketAddr::new(ip, 53_000);
        let mut asked = std::pin::pin!(serve_raw(
            env.edge(),
            client,
            None,
            Some(lo),
            Proto::Udp,
            None,
            name,
            1,
            false
        ));
        // Nothing polls the query until its MAC is in: however late that is, it is looked up again.
        assert!(asked.as_mut().now_or_never().is_none(), "{name} waits");
        env.edge()
            .neighbours
            .apply_on(&[(Change::Upsert { ip, mac: mac(device) }, lo)]);
        assert_eq!(classify_heard(asked.await, Proto::Udp, name), expected, "{name}");
        assert_eq!(env.record("q", name).await["mac"], mac_text(device));
    }
    assert_eq!(env.record("q", "first.example").await["profile"], "kids");
    assert_eq!(
        env.record("q", "first-pending.example").await["refusal"],
        "pending_adoption"
    );
    // No MAC comes: refused as before.
    env.edge().dns.interfaces.set(on_lo());
    let client = "192.168.10.82:53000".parse().unwrap();
    let out = serve_raw(
        env.edge(),
        client,
        None,
        Some(lo),
        Proto::Udp,
        None,
        "never.example",
        1,
        false,
    )
    .await;
    assert_eq!(classify_heard(out, Proto::Udp, "never.example"), Heard::Refused);
    assert_eq!(
        env.record("q", "never.example").await["refusal"],
        "unresolved_identity"
    );
}

/// What a connection to `name` from `from` counts as: `not_blocked`, `<profile>/<bundle>/<key>` for
/// a block, or why it can't be judged.
async fn reached(env: &Env, from: &str, server: Option<&str>, name: &str) -> String {
    use picket_edge::dns::reached::{Reached, reached};
    env.edge().dns.interfaces.set(table());
    let name = picket_wire::QName::from_text(name).unwrap();
    let server = server.map(|s| s.parse().unwrap());
    match reached(env.edge(), from.parse().unwrap(), None, server, &name).await {
        Reached::NotBlocked(_) => "not_blocked".into(),
        Reached::Blocked { profile, hit, .. } => format!("{profile}/{}/{}", hit.bundle, hit.key()),
        Reached::Uncertain(why) => why.as_str().into(),
    }
}

/// kids sends blocked names to a page of its own and asks the allow bundle `ok` first.
fn reached_config(up: &FakeUpstream) -> Value {
    let mut cfg = config(up, None);
    cfg["profiles"]["kids"]["allow"] = json!(["ok"]);
    cfg["profiles"]["kids"]["block_response"] =
        json!({"type": "custom_ip", "ipv4": "93.184.216.99", "ipv6": "::ffff:93.184.216.98"});
    cfg
}

fn reached_bundles(edge: &Edge) {
    let of = |id: &str, purpose, rules: &[&str]| bundle(id, purpose, rules);
    let client = format!("||client.example^$client='{}'", mac_text(1));
    set_bundles(
        edge,
        vec![
            ("ok", of("ok", BundlePurpose::Allow, &["||let.blocked.example^"])),
            (
                "b",
                of(
                    "b",
                    BundlePurpose::Block,
                    &[
                        "||blocked.example^",
                        "@@||fine.blocked.example^",
                        "||typed.example^$dnstype=A",
                        "||hinted.example^$dnstype=A|AAAA",
                        "||rewritten.example^$dnsrewrite=93.184.216.35",
                    ],
                ),
            ),
            (
                "tags",
                of(
                    "tags",
                    BundlePurpose::Block,
                    &["||tagged.example^$ctag=picket_kids", "||both.example^", &client],
                ),
            ),
        ],
    );
}

/// A sensor's question and a DNS query for the same client and name agree: a name counts as
/// blocked when every address query for it is, and as not blocked only when one is answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_client_reached_is_judged_as_its_queries_are() {
    let env = start().await;
    env.assign_with(&assignment(), 3600, reached_config(&env.up))
        .await;
    reached_bundles(env.edge());
    let kid = "192.168.10.5";
    for (name, expected) in [
        ("plain.example", "not_blocked"),
        ("blocked.example", "kids/b/blocked.example"),
        ("www.blocked.example", "kids/b/blocked.example"),
        ("fine.blocked.example", "not_blocked"),
        ("let.blocked.example", "not_blocked"),
        ("tagged.example", "kids/tags/tagged.example"),
        ("client.example", "kids/tags/client.example"),
        ("typed.example", "query_type"),
        ("hinted.example", "query_type"),
        ("rewritten.example", "rewrite"),
        ("localhost", "local_name"),
    ] {
        assert_eq!(reached(&env, kid, None, name).await, expected, "{name}");
        let client = SocketAddr::new(kid.parse().unwrap(), 53_000);
        let mut heard = vec![];
        for qtype in [1, 28, 65] {
            heard.push(
                env.ask_typed(client, None, Some(LAN), Proto::Udp, None, name, qtype)
                    .await,
            );
        }
        let all_blocked = heard.iter().all(|h| *h == Heard::Blocked);
        assert_eq!(all_blocked, expected.starts_with("kids/"), "{name}: {heard:?}");
        assert!(
            all_blocked || heard.contains(&Heard::Answered),
            "{name}: {heard:?}"
        );
    }
    env.r.shutdown().await;
}

/// A name a hosts file maps to an address counts as blocked only where DNS blocks it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_client_reached_by_a_mapped_name_is_blocked_where_dns_blocks_it() {
    let env = start().await;
    env.assign_with(&assignment(), 3600, reached_config(&env.up))
        .await;
    let hosts = bundle_fmt(
        "tags",
        BundlePurpose::Block,
        &["93.184.216.35 mapped.example"],
        picket_rules::formats::Format::Hosts,
    );
    set_bundles(env.edge(), vec![("tags", hosts)]);
    // kids answers with its block page, home with the mapped address.
    for (from, dns, expected) in [
        ("192.168.10.5", Heard::Blocked, "kids/tags/mapped.example"),
        ("192.168.10.6", Heard::Answered, "rewrite"),
    ] {
        assert_eq!(env.ask(from, None, Proto::Doh, None, "mapped.example").await, dns);
        assert_eq!(reached(&env, from, None, "mapped.example").await, expected);
    }
    env.r.shutdown().await;
}

/// A client that may name another profile over DoH is judged by the laxest one it may use, and one
/// with several addresses by all of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_client_reached_is_judged_by_the_laxest_profile_it_may_use() {
    let env = start().await;
    env.assign_with(&assignment(), 3600, reached_config(&env.up))
        .await;
    reached_bundles(env.edge());
    let name = "both.example";
    // Its network's profile blocks it; the additional one, adults, doesn't.
    let lax = "192.168.10.8";
    assert_eq!(env.ask(lax, None, Proto::Doh, None, name).await, Heard::Blocked);
    assert_eq!(
        env.ask(lax, None, Proto::Doh, Some("adults"), name).await,
        Heard::Answered
    );
    assert_eq!(reached(&env, lax, None, name).await, "other_way");
    // home and kids, which it may name, both do.
    let strict = "192.168.10.6";
    assert_eq!(
        env.ask(strict, None, Proto::Doh, Some("kids"), name).await,
        Heard::Blocked
    );
    assert_eq!(reached(&env, strict, None, name).await, "home/tags/both.example");

    // It may have asked from its other address, which a rule lets through.
    set_bundles(
        env.edge(),
        vec![(
            "tags",
            bundle(
                "tags",
                BundlePurpose::Block,
                &["||both.example^", "@@||both.example^$client=192.168.10.60"],
            ),
        )],
    );
    assert_eq!(reached(&env, strict, None, name).await, "home/tags/both.example");
    let holds = |ip: &str, m: u8, link: u32| {
        let (ip, mac) = (ip.parse().unwrap(), mac(m));
        env.edge()
            .neighbours
            .apply_on(&[(Change::Upsert { ip, mac }, link)]);
    };
    holds("192.168.10.60", 2, LAN);
    assert_eq!(
        env.ask("192.168.10.60", None, Proto::Doh, None, name).await,
        Heard::Answered
    );
    assert_eq!(reached(&env, strict, None, name).await, "other_way");

    // A link-local address, which every link's subnet holds.
    let linked = "@@||both.example^$client=fe80::1";
    let tags = bundle("tags", BundlePurpose::Block, &["||both.example^", linked]);
    set_bundles(env.edge(), vec![("tags", tags)]);
    let kid = "192.168.10.5";
    assert_eq!(reached(&env, kid, None, name).await, "kids/tags/both.example");
    holds("fe80::1", 1, LAN);
    assert_eq!(
        env.ask("fe80::1", Some(LAN), Proto::Udp, None, name).await,
        Heard::Answered
    );
    assert_eq!(reached(&env, kid, None, name).await, "other_way");

    // An address on a network that answers only queries naming a profile.
    let mut a = assignment();
    a.networks[0].additional.clear();
    a.networks[1] = net("iot", "192.168.20.1/24", Some("none"), &["adults"]);
    env.assign_with(&a, 3600, reached_config(&env.up)).await;
    reached_bundles(env.edge());
    assert_eq!(reached(&env, lax, None, name).await, "home/tags/both.example");
    let there = "192.168.20.50";
    holds(there, 50, IOT);
    assert_eq!(env.ask(there, None, Proto::Doh, None, name).await, Heard::Refused);
    assert_eq!(
        env.ask(there, None, Proto::Doh, Some("adults"), name).await,
        Heard::Answered
    );
    assert_eq!(reached(&env, lax, None, name).await, "other_way");
    env.r.shutdown().await;
}

/// No block is claimed for a client or server the edge can't place, and none past a temporary
/// allow or an unread part. Asking leaves no record and raises nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_client_reached_is_uncertain_without_a_verified_client_and_a_public_server() {
    let env = start().await;
    let kid = "192.168.10.5";
    assert_eq!(reached(&env, kid, None, "blocked.example").await, "client");
    env.assign_with(&assignment(), 3600, reached_config(&env.up))
        .await;
    reached_bundles(env.edge());
    for (from, server, expected) in [
        (kid, Some("93.184.216.34"), "kids/b/blocked.example"),
        (kid, Some("192.168.10.30"), "private_server"),
        (kid, Some("93.184.216.99"), "block_page"),
        (kid, Some("93.184.216.98"), "block_page"),
        // No MAC; behind a route; in two default groups; on a network without a profile; the
        // gateway.
        ("192.168.10.99", None, "client"),
        ("10.50.0.9", None, "client"),
        ("192.168.10.7", None, "client"),
        ("192.168.20.8", None, "client"),
        ("192.168.10.1", None, "client"),
    ] {
        assert_eq!(
            reached(&env, from, server, "blocked.example").await,
            expected,
            "{from} {server:?}"
        );
    }
    let conflict = format!("group:{}", mac_text(3));
    assert!(!env.edge().conditions.is_set(CONFLICT, Some(&conflict)));

    let explained = picket_edge::dns::explain::explain(
        Arc::clone(env.edge()),
        json!({"name": "www.blocked.example", "client": kid}),
    )
    .await
    .unwrap();
    assert_eq!(explained["connection"]["result"], "blocked", "{explained}");
    assert_eq!(explained["connection"]["key"], "blocked.example", "{explained}");

    // The only record of the name is the query's own. Records arrive in order, so all are here once
    // the later query's is.
    let block = env
        .block(kid, Some(LAN), Proto::Udp, None, "blocked.example")
        .await;
    env.ask(kid, Some(LAN), Proto::Udp, None, "later.example").await;
    env.record("q", "later.example").await;
    let of_name = env.records("q").into_iter();
    assert_eq!(of_name.filter(|r| r["qname"] == "blocked.example").count(), 1);

    env.lift(1, kid, Some(LAN), &block).await.unwrap();
    assert_eq!(reached(&env, kid, None, "blocked.example").await, "not_blocked");
    assert_eq!(
        reached(&env, kid, None, "www.blocked.example").await,
        "kids/b/blocked.example",
        "the allow is for the one name"
    );

    // A cold part no reader is there for.
    let cold = crate::bundlekit::cold_if(&["cold"]);
    let built = crate::bundlekit::build_bundle("b", &["||cold.example^", "||hot.example^"], Some(&cold));
    let loaded = picket_bundle::compile::load_bundle(
        &built.head_blob.bytes,
        &built.blobs,
        None,
        picket_bundle::patterns::DEFAULT_BUDGET,
    )
    .unwrap();
    set_bundles(env.edge(), vec![("b", Arc::new(loaded))]);
    assert_eq!(reached(&env, kid, None, "cold.example").await, "unread");
    assert!(!env.edge().conditions.is_set("cold_unchecked", Some("b")));
    assert_eq!(
        reached(&env, kid, None, "hot.example").await,
        "kids/b/hot.example"
    );

    // The interfaces can't be read: queries are refused.
    env.edge().dns.interfaces.mark_unavailable();
    let name = picket_wire::QName::from_text("hot.example").unwrap();
    let out = picket_edge::dns::reached::reached(env.edge(), kid.parse().unwrap(), None, None, &name).await;
    assert!(
        matches!(&out, picket_edge::dns::reached::Reached::Uncertain(why) if why.as_str() == "not_ready"),
        "{out:?}"
    );
    env.r.shutdown().await;
}

const SENSOR_TOKEN: &str = "a-sensors-token";

/// An edge that takes names from a sensor, on a DoH listener with a certificate of the returned CA.
async fn start_sensor() -> (Env, String) {
    let env = start_config(json!({}), None, |up| sensor_config(up, None)).await;
    let signer = crate::support::CsrSigner::new(&["dns.home.arpa", "*.dns.home.arpa"], (2026, 11, 1));
    let ca = signer.ca_cert_pem.clone();
    env.core.with(|s| s.csr_signer = Some(signer));
    set_sensor(&env, Some(SENSOR_TOKEN)).await;
    let dns = &env.edge().dns;
    let ready = || {
        dns.certs.slot("lan-doh").is_some_and(|s| s.has_cert())
            && !dns.listeners.local_addrs("lan-doh").is_empty()
    };
    assert!(wait_until(T, ready).await, "the DoH listener serves");
    (env, ca)
}

/// A config with `token` as the sensor's. No answer outlives its query, so a block needn't wait
/// for one given before it.
fn sensor_config(up: &FakeUpstream, token: Option<&str>) -> Value {
    let mut cfg = reached_config(up);
    let doh = json!({"id": "lan-doh", "proto": "doh", "bind": "127.0.0.1:0", "name": "dns.home.arpa"});
    cfg["listeners"].as_array_mut().unwrap().push(doh);
    for p in cfg["profiles"].as_object_mut().unwrap().values_mut() {
        p["ttl"] = json!({"max": 0});
    }
    if let Some(t) = token {
        cfg["sensor"] = json!({"token_blake3": blake3::hash(t.as_bytes()).to_hex().to_string()});
    }
    cfg
}

/// Runs [`sensor_config`].
async fn set_sensor(env: &Env, token: Option<&str>) {
    let cfg = sensor_config(&env.up, token);
    env.assign_with(&assignment(), 3600, cfg).await;
    reached_bundles(env.edge());
    env.edge().dns.interfaces.set(table());
}

/// A connection of the kid's to `name`, `ago` seconds ago.
fn sighting(name: &str, ago: i64) -> Value {
    let now = Timestamp::now(); // flaky-ok: the edge takes observations up to five minutes old
    let time = now - jiff::SignedDuration::from_secs(ago);
    json!({"time": time.to_string(), "client": "192.168.10.5", "server": "93.184.216.34",
           "port": 443, "kind": "tls", "name": name})
}

/// Posts `body` as a sensor with `token`: the status, and the reply's body.
async fn post(env: &Env, ca: &str, token: &str, body: &[u8]) -> (u16, Vec<u8>) {
    let addr = env.edge().dns.listeners.local_addrs("lan-doh")[0];
    let bearer = format!("Bearer {token}");
    let auth = [("authorization", bearer.as_str())];
    let path = picket_api::sensor::PATH;
    let (status, _, body) = doh(addr, "dns.home.arpa", ca, path, body, false, &auth).await;
    (status, body)
}

/// Sends `batch` and waits until all of it is judged.
async fn see(env: &Env, ca: &str, batch: &[Value]) {
    let body = serde_json::to_vec(batch).unwrap();
    // The last name is one that is counted, so all before it are judged once it is.
    let mut last = sighting("last.example", 0);
    last["server"] = "192.168.10.30".into();
    let last = serde_json::to_vec(&[last]).unwrap();
    let private = || {
        let stats = env.edge().dns.sensor.stats(env.edge()).unwrap();
        stats.uncertain.get("private_server").copied().unwrap_or(0)
    };
    let before = private();
    assert_eq!(post(env, ca, SENSOR_TOKEN, &body).await, (202, vec![]));
    assert_eq!(post(env, ca, SENSOR_TOKEN, &last).await, (202, vec![]));
    assert!(wait_until(T, || private() > before).await, "judged");
}

/// Sends what is held back, as an hour from now.
async fn an_hour_later(env: &Env) {
    let now = tokio::time::Instant::now() + Duration::from_secs(3600);
    env.edge().dns.sensor.flush(env.edge(), now, false).await;
}

/// The `blocked_name_reached` events so far, once every record logged before has arrived.
async fn name_events(env: &Env) -> Vec<Value> {
    // Records arrive in order.
    let marker = format!("marker-{}.example", env.records("q").len());
    env.ask("192.168.10.6", Some(LAN), Proto::Udp, None, &marker)
        .await;
    env.record("q", &marker).await;
    let events = env.records("event").into_iter();
    events.filter(|e| e["kind"] == "blocked_name_reached").collect()
}

/// Of the names a sensor sends, only the blocked ones are told of: one event at once, one an hour
/// later with the count. An allowed name is in nothing the edge sends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sensors_blocked_names_become_events_and_its_allowed_ones_vanish() {
    let (env, ca) = start_sensor().await;
    let batch = [
        sighting("secret-allowed.example", 0),
        sighting("WWW.Blocked.example.", 2),
        sighting("www.blocked.example", 1),
        sighting("blocked.example", 301),
        sighting("blocked.example", -40),
        sighting("192.0.2.1", 0),
        json!({"name": "blocked.example"}),
    ];
    see(&env, &ca, &batch).await;
    let events = name_events(&env).await;
    assert_eq!(events.len(), 1, "{events:?}");
    let e = &events[0];
    for (field, expected) in [
        ("source", json!("sensor")),
        ("source_addr", json!("192.168.10.5")),
        ("mac", json!(mac_text(1))),
        ("name", json!("www.blocked.example")),
        ("server", json!("93.184.216.34")),
        ("port", json!(443)),
        ("seen_in", json!("tls")),
        ("profile", json!("kids")),
        ("bundle", json!("b")),
        ("key", json!("blocked.example")),
        ("connections", json!(1)),
    ] {
        assert_eq!(e[field], expected, "{field}: {e}");
    }
    an_hour_later(&env).await;
    let events = name_events(&env).await;
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(events[1]["connections"], 1);

    let stats = env.edge().dns.sensor.stats(env.edge()).unwrap();
    assert_eq!(
        (stats.received, stats.blocked, stats.invalid, stats.late),
        (8, 2, 2, 2),
        "{stats:?}"
    );
    assert!(stats.last_at.is_some());
    let mut cpu = Default::default();
    let heartbeat = picket_edge::report::heartbeat(env.edge(), &mut cpu).await;
    assert_eq!(heartbeat.sensor, Some(stats));
    let sent = env.core.with(|s| format!("{:?}", s.logs));
    let told = format!("{sent}{}", serde_json::to_string(&heartbeat).unwrap());
    assert!(told.contains("www.blocked.example") && !told.contains("secret-allowed"));
    env.r.shutdown().await;
}

/// A rule longer than core takes in an event is cut, so its block is told of too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_name_blocked_by_a_very_long_rule_becomes_an_event_core_takes() {
    let (env, ca) = start_sensor().await;
    let names: Vec<String> = (0..440).map(|i| format!("long{i:04}")).collect();
    let rule = format!("/^({})\\.example$/", names.join("|"));
    let b = bundle("b", BundlePurpose::Block, &[&rule]);
    set_bundles(env.edge(), vec![("b", b)]);
    see(&env, &ca, &[sighting("long0001.example", 0)]).await;
    let events = name_events(&env).await;
    assert_eq!(events.len(), 1, "{events:?}");
    let key = events[0]["key"].as_str().unwrap();
    assert!(key.contains("long0000|long0001|") && key.ends_with('…'), "{key}");
    assert!(key.len() <= picket_api::logs::MAX_EVENT_TEXT, "{}", key.len());
    env.r.shutdown().await;
}

/// Allowing a name silences it: later connections raise nothing, and neither do those counted
/// before the allow.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_name_allowed_since_raises_no_further_event() {
    let (env, ca) = start_sensor().await;
    let kid = "192.168.10.5";
    // A temporary allow.
    see(
        &env,
        &ca,
        &[sighting("blocked.example", 0), sighting("blocked.example", 0)],
    )
    .await;
    assert_eq!(name_events(&env).await.len(), 1);
    let block = env
        .block(kid, Some(LAN), Proto::Udp, None, "blocked.example")
        .await;
    let allow = env.lift(1, kid, Some(LAN), &block).await.unwrap();
    see(&env, &ca, &[sighting("blocked.example", 0)]).await;
    an_hour_later(&env).await;
    assert_eq!(name_events(&env).await.len(), 1, "allowed for a while");
    // It ends.
    let ended = env
        .edge()
        .allows
        .end(&[allow], picket_api::logs::AllowAction::Expired, "expiry");
    assert_eq!(ended.len(), 1);
    see(
        &env,
        &ca,
        &[sighting("blocked.example", 0), sighting("www.blocked.example", 0)],
    )
    .await;
    see(
        &env,
        &ca,
        &[sighting("blocked.example", 0), sighting("www.blocked.example", 0)],
    )
    .await;
    assert_eq!(name_events(&env).await.len(), 3, "blocked again");
    // A lasting allow, made for the parent name.
    let ok = bundle("ok", BundlePurpose::Allow, &["||blocked.example^"]);
    let b = bundle("b", BundlePurpose::Block, &["||blocked.example^"]);
    set_bundles(env.edge(), vec![("ok", ok), ("b", b)]);
    an_hour_later(&env).await;
    see(
        &env,
        &ca,
        &[sighting("blocked.example", 0), sighting("www.blocked.example", 0)],
    )
    .await;
    assert_eq!(name_events(&env).await.len(), 3, "allowed for good");
    env.r.shutdown().await;
}

/// The intake is off without a token, takes only its own, and stays within its limits. What it
/// refuses, a full queue included, doesn't touch DNS.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_sensors_intake_takes_one_token_and_a_limited_amount() {
    let (env, ca) = start_sensor().await;
    let one = serde_json::to_vec(&[sighting("blocked.example", 0)]).unwrap();
    assert_eq!(post(&env, &ca, "another", &one).await, (401, vec![]));
    assert_eq!(post(&env, &ca, "", b"[]").await.0, 401);
    assert_eq!(post(&env, &ca, SENSOR_TOKEN, b"{").await.0, 400);
    let many = |n| vec![sighting("blocked.example", 0); n];
    let batch = serde_json::to_vec(&many(257)).unwrap();
    assert_eq!(post(&env, &ca, SENSOR_TOKEN, &batch).await.0, 413);
    let large = vec![b' '; picket_api::sensor::MAX_BODY + 1];
    assert_eq!(post(&env, &ca, SENSOR_TOKEN, &large).await.0, 413);
    let stats = env.edge().dns.sensor.stats(env.edge()).unwrap();
    assert_eq!((stats.refused, stats.received), (2, 0), "{stats:?}");

    // At most 200 names a second leave the queue.
    let batch = serde_json::to_vec(&many(256)).unwrap();
    let mut last = 202;
    for _ in 0..200 {
        last = post(&env, &ca, SENSOR_TOKEN, &batch).await.0;
        if last != 202 {
            break;
        }
    }
    assert_eq!(last, 503, "the queue fills up");
    let heard = env
        .ask("192.168.10.5", Some(LAN), Proto::Udp, None, "net.example")
        .await;
    assert_eq!(heard, Heard::Answered);

    // Another token, then none.
    set_sensor(&env, Some("the-next")).await;
    assert_eq!(post(&env, &ca, SENSOR_TOKEN, b"[]").await.0, 401);
    assert_eq!(post(&env, &ca, "the-next", b"[]").await.0, 202);
    set_sensor(&env, None).await;
    assert_eq!(post(&env, &ca, "the-next", b"[]").await.0, 404);
    assert_eq!(env.edge().dns.sensor.stats(env.edge()), None);
    env.r.shutdown().await;
}

/// [`sensor_config`] without a sensor, with the gateway's own reader on or off.
async fn set_reader(env: &Env, on: bool) {
    let mut cfg = sensor_config(&env.up, None);
    cfg["name_reader"] = on.into();
    env.assign_with(&assignment(), 3600, cfg).await;
    reached_bundles(env.edge());
    env.edge().dns.interfaces.set(table());
}

/// Starts the real reader as systemd does once the socket is there. In Suricata's place a script
/// prints what Suricata printed for the connections in fixtures/suricata/names.pcap, between the
/// kid and one public server here, then its own process id as the counter of packets.
fn start_reader(socket: &std::path::Path, dir: &std::path::Path) -> std::thread::JoinHandle<bool> {
    let events = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/suricata/names.json"
    ))
    .unwrap()
    .replace("192.0.2.10", "192.168.10.5")
    .replace("198.51.100.20", "93.184.216.34")
    .replace("tls.example.com", "www.blocked.example");
    std::fs::write(dir.join("events"), events).unwrap();
    let script = format!(
        "#!/bin/sh\ncat {0}/events\necho '{{\"event_type\":\"stats\",\"stats\":{{\"decoder\":{{\"pkts\":'$$'}}}}}}'\n\
         exec sleep 1000",
        dir.display()
    );
    let program = dir.join("suricata");
    // By another process: no child of another test can hold it open for writing.
    let made = std::process::Command::new("sh")
        .args(["-c", r#"printf '%s\n' "$1" > "$0" && chmod 700 "$0""#])
        .arg(&program)
        .arg(script)
        .status();
    assert!(made.unwrap().success());
    let options = picket_edge_helper::names::Options {
        socket: socket.to_owned(),
        edge_uid: rustix::process::geteuid().as_raw(),
        suricata: program,
        dir: dir.to_owned(),
        frozen: Duration::from_secs(600),
    };
    std::thread::spawn(move || picket_edge_helper::names::run(&options).is_ok())
}

/// The gateway's own reader, from recorded connections to the event: with the real helper on a
/// kernel in memory, and the real reader. A name that isn't blocked leaves no trace, a reader that
/// dies is noticed and may come back, and switched off nothing is left.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_gateways_reader_reports_blocked_names_while_it_is_on() {
    let wait = Duration::from_secs(60);
    let h = helperkit::start();
    let env = start_config(json!({}), Some(&h.path), |up| sensor_config(up, None)).await;
    let edge = Arc::clone(env.edge());
    let sensor = &edge.dns.sensor;
    let socket = edge.runtime_dir.join(picket_edge::sensor::SOCKET);
    let rule = || {
        h.b.table(Family::V4, TableName::Mangle)
            .chain("PICKET-NAMES")
            .is_some()
    };
    let reason = || sensor.local.status(&edge).and_then(|s| s.reason);
    assert_eq!(
        (sensor.local.status(&edge), socket.exists(), rule()),
        (None, false, false)
    );

    // Without the kernel's counting it stays off and says why.
    h.b.st().conntrack_accounting = false;
    set_reader(&env, true).await;
    assert!(wait_until(wait, || reason().as_deref() == Some("accounting_off")).await);
    assert!(!socket.exists() && !rule());
    h.b.st().conntrack_accounting = true;
    assert!(wait_until(wait, || socket.exists()).await);
    assert!(rule());
    assert_eq!(reason().as_deref(), Some("not_running"));

    let dir = tempfile::tempdir().unwrap();
    let reader = start_reader(&socket, dir.path());
    let working = || {
        let status = sensor.local.status(&edge).unwrap();
        (status.reason.is_none() && status.packets != 27).then_some(status)
    };
    assert!(wait_until(wait, || working().is_some()).await);
    let status = working().unwrap();
    assert_eq!((status.names, status.dropped, status.lost), (5, 0, 0));
    let judged = || {
        let s = sensor.stats(&edge).unwrap();
        // The server of the connection over IPv6 has an address for documentation.
        s.received == 5 && s.blocked == 1 && s.uncertain.get("private_server") == Some(&1)
    };
    assert!(wait_until(wait, judged).await, "{:?}", sensor.stats(&edge));
    let events = name_events(&env).await;
    assert_eq!(events.len(), 1, "{events:?}");
    for (field, expected) in [
        ("source", json!("gateway")),
        ("source_addr", json!("192.168.10.5")),
        ("mac", json!(mac_text(1))),
        ("name", json!("www.blocked.example")),
        ("server", json!("93.184.216.34")),
        ("seen_in", json!("tls")),
        ("key", json!("blocked.example")),
    ] {
        assert_eq!(events[0][field], expected, "{field}: {}", events[0]);
    }
    let heartbeat = picket_edge::report::heartbeat(&edge, &mut Default::default()).await;
    assert_eq!(heartbeat.name_reader.as_ref(), Some(&status));
    let told = format!(
        "{}{}",
        env.core.with(|s| format!("{:?}", s.logs)),
        serde_json::to_string(&heartbeat).unwrap()
    );
    for allowed in [
        "again.example.com",
        "http.example.com",
        "tls6.example.com",
        "/private",
    ] {
        assert!(!told.contains(allowed), "{allowed}");
    }

    // Suricata dies. The next reader finds the socket still there.
    let suricata = rustix::process::Pid::from_raw(i32::try_from(status.packets).unwrap()).unwrap();
    rustix::process::kill_process(suricata, rustix::process::Signal::KILL).unwrap();
    assert!(wait_until(wait, || reason().as_deref() == Some("not_running")).await);
    assert!(!reader.join().unwrap(), "systemd starts it again after a failure");
    let reader = start_reader(&socket, dir.path());
    assert!(wait_until(wait, || working().is_some()).await);

    set_reader(&env, false).await;
    assert!(
        wait_until(wait, || !socket.exists() && !rule()).await,
        "nothing is left"
    );
    assert!(reader.join().unwrap(), "it ended by itself");
    assert_eq!((sensor.local.status(&edge), sensor.stats(&edge)), (None, None));
    env.r.shutdown().await;
}

/// After a start nothing is reported for a while, and the totals say so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sensors_names_are_uncertain_right_after_a_start() {
    let (env, _) = start_sensor().await;
    let env = env
        .restart_with(
            |_| {},
            |d| {
                let mut t = tuning(d);
                t.dns.sensor_hold = picket_edge::sensor::HOLD;
                t
            },
        )
        .await;
    let dns = Arc::clone(&env.edge().dns);
    let ready = || {
        dns.certs.slot("lan-doh").is_some_and(|s| s.has_cert())
            && !dns.listeners.local_addrs("lan-doh").is_empty()
            && dns.interfaces.available()
    };
    assert!(wait_until(T, ready).await, "the DoH listener serves");
    let ca = env
        .core
        .with(|s| s.csr_signer.as_ref().unwrap().ca_cert_pem.clone());
    set_sensor(&env, Some(SENSOR_TOKEN)).await;
    let ip = "192.168.10.5".parse().unwrap();
    env.edge()
        .neighbours
        .apply_on(&[(Change::Upsert { ip, mac: mac(1) }, LAN)]);
    see(&env, &ca, &[sighting("blocked.example", 0)]).await;
    let stats = env.edge().dns.sensor.stats(env.edge()).unwrap();
    assert_eq!(stats.uncertain.get("recent_change"), Some(&1), "{stats:?}");
    assert!(stats.blocked == 0 && stats.settling_s > 0, "{stats:?}");
    assert_eq!(name_events(&env).await, [] as [Value; 0]);
    env.r.shutdown().await;
}

/// Every row of the assignment matrix through the pipeline, with its record: network and group
/// profiles, conflicts with their alert, infrastructure by tags, named requests over DoT and DoH,
/// unknown and unresolved sources (always refused), per-link identity for an address on two links, `$client`/`$ctag`, and the cache
/// shared by profiles without one profile's answer passing another's block.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_assignment_matrix_decides_every_source() {
    use Heard::*;
    let env = start().await;
    let edge = Arc::clone(env.edge());
    // No assignment yet: refused.
    assert_eq!(
        env.ask("192.168.10.8", Some(LAN), Proto::Udp, None, "early.example")
            .await,
        Refused
    );
    let early = env.record("q", "early.example").await;
    assert_eq!(early["refusal"], "assignment_missing");
    assert!(early.get("profile").is_none() || early["profile"].is_null());

    let id = env.assign(&assignment(), 3600).await;
    let udp = |from: &'static str, link: u32, name: &'static str| {
        let env = &env;
        async move { env.ask(from, Some(link), Proto::Udp, None, name).await }
    };

    // An ungrouped client: its network's profile, recorded with its MAC, network and assignment.
    assert_eq!(udp("192.168.10.8", LAN, "net.example").await, Answered);
    let r = env.record("q", "net.example").await;
    assert_eq!(r["profile"], "home");
    assert_eq!(r["selected"], "network_profile");
    assert_eq!(r["mac"], mac_text(50));
    assert_eq!(r["device"], mac_text(50), "the verified MAC");
    assert_eq!(r["network"], "lan");
    assert_eq!(r["assignment"], id.as_str());
    // The key the edge counts the device by.
    assert_eq!(r["device_key"], format!("mac:{}", mac_text(50)));
    // A blocked network refuses.
    assert_eq!(udp("192.168.20.8", IOT, "iot.example").await, Refused);
    let r = env.record("q", "iot.example").await;
    assert_eq!(r["refusal"], "network_unassigned");
    assert_eq!(r["network"], "iot");
    // One group: its profile.
    assert_eq!(udp("192.168.10.5", LAN, "blocked.example").await, Blocked);
    let r = env.record("q", "blocked.example").await;
    assert_eq!(
        (r["profile"].as_str(), r["selected"].as_str()),
        (Some("kids"), Some("group_profile"))
    );
    // A Profile group with another profile allowed: plain DNS is the Profile group's.
    assert_eq!(udp("192.168.10.6", LAN, "both.example").await, Answered);
    let r = env.record("q", "both.example").await;
    assert_eq!(
        (r["profile"].as_str(), r["selected"].as_str()),
        (Some("home"), Some("group_profile"))
    );
    // Explaining a conflict must find it without creating an alert for a simulated query.
    let key = format!("group:{}", mac_text(3));
    let explained = picket_edge::dns::explain::explain(
        Arc::clone(&edge),
        json!({"name":"conflict.example","client":"192.168.10.7"}),
    )
    .await
    .unwrap();
    assert_eq!(explained["decision"], "refused", "{explained}");
    assert_eq!(explained["refusal"], "group_conflict", "{explained}");
    assert_eq!(explained["device"]["key"], mac_text(3), "{explained}");
    assert!(!edge.conditions.is_set(CONFLICT, Some(&key)));
    // Several without it: refused, and alerted once per client.
    assert_eq!(udp("192.168.10.7", LAN, "conflict.example").await, Refused);
    assert_eq!(
        env.record("q", "conflict.example").await["refusal"],
        "group_conflict"
    );
    assert!(edge.conditions.is_set(CONFLICT, Some(&key)));

    // Infrastructure by its tags, before any client or network rule.
    assert_eq!(udp("192.168.20.10", IOT, "infra.example").await, Answered);
    let r = env.record("q", "infra.example").await;
    assert_eq!(
        (r["profile"].as_str(), r["selected"].as_str()),
        (Some("infra"), Some("device_tag"))
    );
    assert_eq!(udp("192.168.20.11", IOT, "tags.example").await, Refused);
    assert_eq!(env.record("q", "tags.example").await["refusal"], "tag_conflict");
    assert!(
        edge.conditions
            .is_set(CONFLICT, Some(&format!("tag:{}", mac_text(11))))
    );
    assert_eq!(udp("192.168.20.13", IOT, "pending.example").await, Refused);
    assert_eq!(
        env.record("q", "pending.example").await["refusal"],
        "pending_adoption"
    );

    // Named requests: DoT and DoH carry no ingress; the link of the route back decides.
    assert_eq!(
        env.ask("192.168.10.8", None, Proto::Dot, Some("adults"), "named.example")
            .await,
        Answered
    );
    let r = env.record("q", "named.example").await;
    assert_eq!(
        (r["profile"].as_str(), r["selected"].as_str()),
        (Some("adults"), Some("named_network"))
    );
    assert_eq!(
        env.ask(
            "192.168.10.5",
            None,
            Proto::Dot,
            Some("adults"),
            "named-dot.example"
        )
        .await,
        Refused,
        "a group member may name only its group profiles"
    );
    assert_eq!(
        env.record("q", "named-dot.example").await["refusal"],
        "named_not_permitted"
    );
    assert_eq!(
        env.ask(
            "192.168.10.5",
            None,
            Proto::Doh,
            Some("adults"),
            "named-doh.example"
        )
        .await,
        Forbidden
    );
    assert_eq!(
        env.ask(
            "192.168.10.5",
            None,
            Proto::Doh,
            Some("kids"),
            "named-kids.example"
        )
        .await,
        Answered
    );
    assert_eq!(
        env.record("q", "named-kids.example").await["selected"],
        "named_group"
    );

    // Unknown and unresolved sources: refused pending verification.
    assert_eq!(udp("192.168.10.77", LAN, "nomac.example").await, Refused);
    assert_eq!(
        env.record("q", "nomac.example").await["refusal"],
        "unresolved_identity"
    );
    assert_eq!(udp("172.16.5.5", LAN, "offnet.example").await, Refused);
    assert_eq!(
        env.record("q", "offnet.example").await["refusal"],
        "unknown_network"
    );
    assert_eq!(
        env.ask("127.0.0.1", Some(1), Proto::Udp, Some("infra"), "local.example")
            .await,
        Refused,
        "a loopback source never gets the gateway's privileges"
    );
    // One address on two links: each link's own device. A stream's is the route back's (lan's),
    // never the entry another link holds for the address (a roamed device, a reused address).
    assert_eq!(udp("192.168.10.9", LAN, "overlap-lan.example").await, Answered);
    assert_eq!(env.record("q", "overlap-lan.example").await["mac"], mac_text(52));
    assert_eq!(udp("192.168.10.9", IOT, "overlap-iot.example").await, Refused);
    let r = env.record("q", "overlap-iot.example").await;
    assert_eq!(
        (r["mac"].as_str(), r["refusal"].as_str()),
        (Some(mac_text(53).as_str()), Some("unknown_network"))
    );
    assert_eq!(
        env.ask("192.168.10.9", None, Proto::Dot, None, "overlap-tcp.example")
            .await,
        Answered
    );
    assert_eq!(env.record("q", "overlap-tcp.example").await["mac"], mac_text(52));
    // Without lan's entry, the stream waits for verification; iot's entry never stands in.
    edge.neighbours.apply_on(&[(
        Change::Remove {
            ip: "192.168.10.9".parse().unwrap(),
        },
        LAN,
    )]);
    assert_eq!(
        env.ask("192.168.10.9", None, Proto::Dot, None, "roamed-tcp.example")
            .await,
        Closed
    );
    let r = env.record("q", "roamed-tcp.example").await;
    assert_eq!(r["refusal"], "unresolved_identity");
    assert!(r.get("mac").is_none_or(Value::is_null), "{r}");

    // The gateway's MAC gets nothing: a resolver there forwards any client's query.
    assert_eq!(udp("192.168.10.254", LAN, "gateway.example").await, Refused);
    assert_eq!(
        env.record("q", "gateway.example").await["refusal"],
        "gateway_unverified"
    );
    assert_eq!(
        env.ask(
            "192.168.10.254",
            None,
            Proto::Doh,
            Some("infra"),
            "gateway-doh.example"
        )
        .await,
        Forbidden
    );
    // Another site's client comes through its tunnel: over a stream by the route back, over UDP by the
    // link. A datagram's source address alone never places it.
    assert_eq!(
        env.ask("10.50.3.4", None, Proto::Dot, None, "s2s-tcp.example")
            .await,
        Answered
    );
    let r = env.record("q", "s2s-tcp.example").await;
    assert_eq!(
        (
            r["profile"].as_str(),
            r["selected"].as_str(),
            r["network"].as_str()
        ),
        (Some("adults"), Some("routed_network"), Some("s2s"))
    );
    assert_eq!(udp("10.50.3.4", VTI, "s2s-vti.example").await, Answered);
    assert_eq!(udp("10.50.3.4", IOT, "s2s-udp.example").await, Refused);
    assert_eq!(
        env.record("q", "s2s-udp.example").await["refusal"],
        "unknown_network"
    );

    // `$ctag` is the profile that answers, `$client` the verified MAC.
    assert_eq!(udp("192.168.10.5", LAN, "tagged.example").await, Blocked);
    let r = env.record("q", "tagged.example").await;
    assert_eq!(r["device_key"], format!("mac:{}", mac_text(1)));
    assert_eq!(udp("192.168.10.8", LAN, "tagged.example").await, Answered);
    assert_eq!(udp("192.168.10.8", LAN, "client.example").await, Blocked);
    assert_eq!(udp("192.168.10.6", LAN, "client.example").await, Answered);

    // The answer cache is shared, the policy isn't: home caches what kids still blocks.
    let before = env.up.count();
    assert_eq!(udp("192.168.10.8", LAN, "blocked.example").await, Answered);
    assert_eq!(udp("192.168.10.8", LAN, "blocked.example").await, Answered);
    assert_eq!(
        env.up.count(),
        before + 1,
        "the second answer came from the cache"
    );
    assert_eq!(udp("192.168.10.5", LAN, "blocked.example").await, Blocked);

    // During an update the check still gets the identity inputs for replay once. Neither
    // query gets an ordinary log record.
    assert_eq!(udp("192.168.10.4", LAN, "quiet.example").await, Answered);
    set_attempt(&edge, Some("attempt-1"));
    assert_eq!(udp("192.168.10.4", LAN, "replay.example").await, Answered);
    set_attempt(&edge, None);
    let t = env.record("transition", "replay.example").await;
    assert_eq!(t["assignment"], id.as_str());
    assert_eq!(t["profile"], "quiet");
    assert!(t["device"].is_null(), "{t}");
    assert_eq!(t["device_key"], format!("mac:{}", mac_text(4)));
    assert!(["mac", "network"].iter().all(|k| t.get(*k).is_none()), "{t}");
    assert!(
        env.records("q")
            .iter()
            .all(|r| r["qname"] != "quiet.example" && r["qname"] != "replay.example")
    );

    // Taken out of one of its two Profile groups.
    let mut resolved = assignment();
    resolved.clients[2].profiles = vec!["kids".into()];
    env.assign(&resolved, 3600).await;
    assert!(wait_until(T, || !edge.conditions.is_set(CONFLICT, Some(&key))).await);
    assert_eq!(udp("192.168.10.7", LAN, "resolved.example").await, Answered);
    env.assign(&assignment(), 3600).await;
    assert_eq!(udp("192.168.10.7", LAN, "again.example").await, Refused);
    assert!(edge.conditions.is_set(CONFLICT, Some(&key)));

    // An ended lease grants nothing, and nothing falls back.
    env.assign(&assignment(), -1).await;
    assert_eq!(udp("192.168.10.8", LAN, "expired.example").await, Refused);
    assert_eq!(
        env.record("q", "expired.example").await["refusal"],
        "assignment_expired"
    );
    assert!(
        wait_until(T, || !edge.conditions.is_set(CONFLICT, Some(&key))).await,
        "conflicts of an assignment no longer in use clear"
    );
    env.r.shutdown().await;
}

fn allow(id: &str, device: u8, profile: &str, source: &str) -> StoredAllow {
    let now = Timestamp::now();
    StoredAllow {
        allow_id: id.into(),
        kind: AllowKind::Dns,
        device: mac_text(device),
        device_name: None,
        source_addr: source.into(),
        target: "blocked.example".into(),
        subdomains: None,
        block_id: Some("k3j9q2".into()),
        profile: Some(profile.into()),
        block_time: None,
        block_ttl: None,
        addresses: vec![],
        created_at: now,
        expires_at: now + jiff::SignedDuration::from_secs(3600),
        extra: Default::default(),
    }
}

/// Temporary allows hold for their device under the profile they were made for: another
/// device's or another profile's allow lifts nothing, and a new assignment that takes the
/// profile away from the device ends its allow while one it may still use stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn temporary_allows_hold_per_device_and_authorised_profile() {
    use Heard::*;
    let env = start().await;
    let edge = Arc::clone(env.edge());
    env.assign(&assignment(), 3600).await;
    let ask = |from: &'static str, name: &'static str| {
        let env = &env;
        async move { env.ask(from, Some(LAN), Proto::Udp, None, name).await }
    };
    assert_eq!(ask("192.168.10.5", "blocked.example").await, Blocked);
    // Another device's allow, and this device's under another profile: still blocked.
    edge.allows
        .upsert(allow("other-device", 2, "kids", "192.168.10.6"))
        .unwrap();
    edge.allows
        .upsert(allow("other-profile", 1, "home", "192.168.10.5"))
        .unwrap();
    assert_eq!(ask("192.168.10.5", "blocked.example").await, Blocked);
    // The extension's probe reports the block as the data path keeps it.
    assert_eq!(env.probe("192.168.10.5", "blocked.example").await, Blocked);
    // Its own, under kids: lifted, and the record names the allow.
    edge.allows
        .upsert(allow("own", 1, "kids", "192.168.10.5"))
        .unwrap();
    assert_eq!(ask("192.168.10.5", "blocked.example").await, Answered);
    assert_eq!(
        env.probe("192.168.10.5", "blocked.example").await,
        Answered,
        "no block to report"
    );
    assert!(
        wait_until(T, || env.records("q").iter().any(|r| r["qname"]
            == "blocked.example"
            && r["reason"]["allow_id"] == "own"))
        .await,
        "the record names the allow"
    );

    // A new assignment takes kids from devices 1 and 2: their kids allows end, device 2's
    // home allow (its ordinary profile before and after) stays.
    edge.allows
        .upsert(allow("home-2", 2, "home", "192.168.10.6"))
        .unwrap();
    let mut next = assignment();
    next.clients.retain(|c| c.mac != mac_text(1));
    assert_eq!(next.clients[0].mac, mac_text(2));
    next.clients[0].allowed.clear();
    env.assign(&next, 3600).await;
    assert!(
        wait_until(T, || {
            let ids: Vec<String> = edge.allows.list().into_iter().map(|a| a.allow_id).collect();
            !ids.contains(&"own".to_string())
                && !ids.contains(&"other-device".to_string())
                && ids.contains(&"home-2".to_string())
        })
        .await,
        "{:?}",
        edge.allows.list().iter().map(|a| &a.allow_id).collect::<Vec<_>>()
    );
    env.r.shutdown().await;
}

/// Renaming a profile's `dns_name` switches DoH/DoT named requests to the new DNS label and
/// refuses the old one while keeping internal-ID plain DNS, `$ctag` matching, and active
/// temporary allows for devices still authorised for that profile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn renaming_a_profile_dns_name_switches_named_queries_and_keeps_allows() {
    use Heard::*;
    let env = start().await;
    let edge = Arc::clone(env.edge());
    let base = assignment();
    env.assign(&base, 3600).await;

    // Client 2 (192.168.10.6) has ordinary profile `home` and may name `kids`.
    assert_eq!(
        env.ask("192.168.10.6", None, Proto::Doh, Some("kids"), "blocked.example")
            .await,
        Blocked
    );
    edge.allows
        .upsert(allow("named-kids", 2, "kids", "192.168.10.6"))
        .unwrap();
    assert_eq!(
        env.ask("192.168.10.6", None, Proto::Doh, Some("kids"), "blocked.example")
            .await,
        Answered
    );

    // Rename `kids`'s DNS name to `children` while keeping its internal ID `kids`.
    let mut cfg = config(&env.up, None);
    cfg["profiles"]["kids"]["dns_name"] = json!("children");
    env.assign_with(&base, 3600, cfg.clone()).await;
    // Wait for the allow re-check to finish synchronously rather than racing it.
    edge.bypass.recheck_all(&edge).await;

    // Old DNS name is refused over DoH and DoT; the new DNS name routes to `kids` and keeps the
    // existing temporary allow active.
    assert_eq!(
        env.ask("192.168.10.6", None, Proto::Doh, Some("kids"), "old.example")
            .await,
        Forbidden
    );
    assert_eq!(
        env.ask("192.168.10.6", None, Proto::Dot, Some("kids"), "old-dot.example")
            .await,
        Refused
    );
    assert_eq!(
        env.ask(
            "192.168.10.6",
            None,
            Proto::Doh,
            Some("children"),
            "blocked.example"
        )
        .await,
        Answered,
        "temporary allow for internal profile id stays authorised after dns_name rename"
    );
    assert!(
        edge.allows.list().iter().any(|a| a.allow_id == "named-kids"),
        "config recheck kept the allow"
    );
    // `$ctag` and plain DNS group assignment continue to use the immutable internal ID `kids`.
    assert_eq!(
        env.ask(
            "192.168.10.6",
            None,
            Proto::Doh,
            Some("children"),
            "tagged.example"
        )
        .await,
        Blocked
    );
    assert_eq!(
        env.ask("192.168.10.5", Some(LAN), Proto::Udp, None, "blocked.example")
            .await,
        Blocked
    );

    // Taking `kids` away from client 2 revokes its temporary allow even under the renamed dns_name.
    let mut revoked = base;
    let c2 = revoked.clients.iter_mut().find(|c| c.mac == mac_text(2)).unwrap();
    c2.allowed.clear();
    env.assign_with(&revoked, 3600, cfg).await;
    assert!(
        wait_until(T, || !edge
            .allows
            .list()
            .iter()
            .any(|a| a.allow_id == "named-kids"))
        .await,
        "loss of authorisation revokes the allow"
    );
    env.r.shutdown().await;
}

/// What stops granting ends what it granted: a lease that lapses while held revokes the
/// device's allows and clears conflicts (without a new manifest), an assignment the active
/// config's site doesn't match grants nothing, and an assignment whose profiles the running
/// config doesn't serve yet is never reported as applied.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn assignments_that_stop_granting_end_their_allows() {
    use Heard::*;
    let env = start().await;
    let edge = Arc::clone(env.edge());
    let ask = |from: &'static str, name: &'static str| {
        let env = &env;
        async move { env.ask(from, Some(LAN), Proto::Udp, None, name).await }
    };
    let held = |id: &str| {
        let ids: Vec<String> = edge.allows.list().into_iter().map(|a| a.allow_id).collect();
        ids.iter().any(|i| i == id)
    };

    // A lease that lapses while held: refused at its end, allows revoked, conflicts cleared.
    let id = env.assign(&assignment(), 3600).await;
    assert_eq!(
        picket_edge::assignment::have(&edge)
            .as_ref()
            .map(|l| l.id.as_str()),
        Some(id.as_str())
    );
    edge.allows
        .upsert(allow("own", 1, "kids", "192.168.10.5"))
        .unwrap();
    assert_eq!(ask("192.168.10.5", "blocked.example").await, Answered);
    assert_eq!(ask("192.168.10.7", "conflict.example").await, Refused);
    let key = format!("group:{}", mac_text(3));
    assert!(edge.conditions.is_set(CONFLICT, Some(&key)));
    // The same assignment again, ending soon: what is asked above needs no part of that time, and
    // the revocation has its own from the lease's end.
    env.assign(&assignment(), 2).await;
    assert!(
        wait_until(T, || picket_edge::assignment::have(&edge).is_none()).await,
        "the lease ends"
    );
    assert!(
        wait_until(T, || !held("own")).await,
        "the lapsed lease's allow is revoked: {:?}",
        edge.assignment.held().map(|h| h.lease.clone())
    );
    assert!(wait_until(T, || !edge.conditions.is_set(CONFLICT, Some(&key))).await);
    assert!(picket_edge::assignment::have(&edge).is_none());
    assert_eq!(ask("192.168.10.5", "lapsed.example").await, Refused);
    assert_eq!(
        env.record("q", "lapsed.example").await["refusal"],
        "assignment_expired"
    );

    // Renewed by a later read: grants again; the allow stays revoked.
    env.assign(&assignment(), 3600).await;
    assert_eq!(ask("192.168.10.5", "blocked.example").await, Blocked);

    // The same assignment under a config for another site: nothing granted, the allow made
    // meanwhile revoked.
    edge.allows
        .upsert(allow("own-2", 1, "kids", "192.168.10.5"))
        .unwrap();
    assert_eq!(ask("192.168.10.5", "blocked.example").await, Answered);
    let now = jiff::Timestamp::now().as_second();
    let mut other = config(
        &env.up,
        Some(json!({"id": id, "observed_at": now - 5, "expires_at": now + 3600})),
    );
    other["unifi"]["controller"]["generation"] = "g2".into();
    let m = env.core.set_config(&other);
    env.core.changed(&m);
    assert!(
        wait_until(T, || edge.active().object_id.as_deref() == Some(m.as_str())).await,
        "config goes live"
    );
    env.bundles();
    assert!(
        wait_until(T, || !held("own-2")).await,
        "revoked on the site change"
    );
    assert_eq!(ask("192.168.10.5", "other-site.example").await, Refused);
    assert_eq!(
        env.record("q", "other-site.example").await["refusal"],
        "assignment_missing"
    );
    assert!(picket_edge::assignment::have(&edge).is_none());

    // Back on s1 with an assignment naming a profile the config doesn't serve: it grants what
    // the config serves, but isn't reported applied.
    let mut ahead = assignment();
    ahead.clients.push(client(60, &["teens"]));
    let ahead_id = env.assign(&ahead, 3600).await;
    assert!(edge.assignment.held().is_some_and(|h| h.lease.id == ahead_id));
    assert_eq!(ask("192.168.10.8", "ahead.example").await, Answered);
    assert!(picket_edge::assignment::have(&edge).is_none());
    env.r.shutdown().await;
}

/// A new assignment replaces the one in use in one swap: an authorised client asking without
/// pause while an unrelated group gains a binding (its fetch slowed down) is never refused, the
/// assignment is never reported missing, and allows the new one still authorises stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replaced_assignment_grants_without_a_gap() {
    use Heard::*;
    let env = Arc::new(start().await);
    let edge = Arc::clone(env.edge());
    let first = env.assign(&assignment(), 3600).await;
    edge.allows
        .upsert(allow("own", 1, "kids", "192.168.10.5"))
        .unwrap();
    assert_eq!(
        env.ask("192.168.10.5", Some(LAN), Proto::Udp, None, "blocked.example")
            .await,
        Answered
    );

    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let asker = spawn_lan_asker(&env, &stop, "ok.example");
    asker.answered().await;
    let watcher = {
        let (edge, stop) = (Arc::clone(&edge), Arc::clone(&stop));
        tokio::spawn(async move {
            let mut missing = false;
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                missing |= edge.conditions.is_set("unifi_assignment", Some("missing"))
                    || edge.assignment.held().is_none();
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            missing
        })
    };
    let mut next = assignment();
    next.clients.push(client(60, &["adults"]));
    let (id, _, _) = env.publish(
        &next,
        3600,
        config(&env.up, None),
        Some(Duration::from_millis(500)),
    );
    assert!(
        wait_until(T, || edge.assignment.held().is_some_and(|h| h.lease.id == id)).await,
        "the edge holds the new assignment"
    );
    asker.answered().await;
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let heard = asker.task.await.unwrap();
    assert!(!watcher.await.unwrap(), "never missing");
    assert_ne!(first, id);
    assert_eq!(heard.get(&Refused), None, "{heard:?}");
    assert!(
        edge.allows.list().iter().any(|a| a.allow_id == "own"),
        "an allow the new assignment authorises stays"
    );
    assert_eq!(
        env.ask("192.168.10.5", Some(LAN), Proto::Udp, None, "blocked.example")
            .await,
        Answered
    );
    let env = Arc::into_inner(env).expect("the tasks are done");
    env.r.shutdown().await;
}

/// An earlier end holds as soon as a manifest names it, even while `state.json` can't be written;
/// it is saved once it can.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_earlier_lease_end_holds_before_it_is_saved() {
    let env = start().await;
    let edge = Arc::clone(env.edge());
    env.assign(&assignment(), 3600).await;
    let state = crate::support::block_state_writes(&edge);
    // Only the end changes, as with a shorter maximum age.
    let lease = edge.assignment.held().unwrap().lease.clone();
    let end = lease.expires_at - 3000;
    let mut cfg = config(&env.up, None);
    cfg["assignment"] = json!({"id": lease.id, "observed_at": lease.observed_at, "expires_at": end});
    env.core.changed(&env.core.set_config(&cfg));
    let ends = || edge.assignment.held().map(|h| h.lease.expires_at);
    let stored = || edge.state.get().unifi_assignment.as_ref().map(|l| l.expires_at);
    let early = wait_until(T, || ends() == Some(end)).await;
    let unsaved = stored();
    std::fs::remove_dir(&state).unwrap();
    assert!(early, "{:?}", ends());
    assert_ne!(unsaved, Some(end));
    // The next round saves it.
    edge.fetch_now.notify_one();
    assert!(wait_until(T, || stored() == Some(end)).await, "saved later");
    env.r.shutdown().await;
}

/// The assignment in use bridges its replacement's fetch, only under the config it was confirmed with: a
/// combined config and assignment update keeps the old pair answering, also after a restart, and publishes the
/// new pair together without cross-pairing or refusal. A replacement that can't be fetched leaves the old one
/// and its allows in use, also after a restart, and is reported until it can.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replacement_never_pairs_the_old_assignment_with_a_new_config_and_bridges_a_failure() {
    use Heard::*;
    use picket_edge::assignment::Paired;
    let env = start().await;
    let edge = Arc::clone(env.edge());
    let ask = |from: &'static str, name: &'static str| {
        let env = &env;
        async move { env.ask(from, Some(LAN), Proto::Udp, None, name).await }
    };
    let a1 = env.assign(&assignment(), 3600).await;
    let c1 = edge.active().config_version.clone().unwrap();
    assert_eq!(ask("192.168.10.5", "ok.example").await, Answered);

    // A config that changed with the assignment: the old config keeps serving the old assignment
    // while the new assignment is fetched, and both publish
    // together without pairing the old assignment with the new config.
    let mut cfg = config(&env.up, None);
    cfg["logging"]["spool_after_s"] = 2.into();
    let mut next = assignment();
    next.clients.push(client(60, &["adults"]));
    // Its fetch is held until the state meanwhile is checked.
    let gate = Arc::new(tokio::sync::Notify::new());
    let next_id = picket_api::ids::object_id(&serde_json::to_vec(&next).unwrap());
    let key = format!("assignments/{}/{next_id}.json", edge.identity.fp_path());
    env.core
        .with(|s| s.object_gates.insert(key.clone(), Arc::clone(&gate)));
    let (id, _, m) = env.publish(&next, 3600, cfg.clone(), None);
    let c2 = env.core.config_id();
    assert!(
        wait_until(T, || env
            .core
            .with(|s| s.object_gets.keys().any(|k| k.contains(&id))))
        .await,
        "the replacement assignment fetch started"
    );
    assert_eq!(
        edge.active().config_version.as_deref(),
        Some(c1.as_str()),
        "the new config waits for its replacement assignment"
    );
    assert!(
        edge.assignment
            .held()
            .is_some_and(|h| h.lease.id == a1 && h.paired == Paired::with(&c1)),
        "the old assignment stays paired only with the old config"
    );
    assert!(
        edge.state
            .get()
            .unifi_assignment
            .as_ref()
            .is_some_and(|l| l.id == a1),
        "a restart now would start with the old pair"
    );
    assert_eq!(ask("192.168.10.5", "during-stage.example").await, Answered);
    env.core.with(|s| s.object_gates.remove(&key));
    gate.notify_one();
    assert!(
        wait_until(T, || edge.active().object_id.as_deref() == Some(m.as_str())).await,
        "then the new config activates"
    );
    // Read from the state that runs: `held` follows it a moment later.
    assert!(
        edge.assignment
            .held_in(&edge.active())
            .is_some_and(|h| h.lease.id == id && h.paired == Paired::with(&c2)),
        "the new assignment published atomically with the new config"
    );
    assert_eq!(
        edge.state.get().unifi_assignment.as_ref().map(|l| l.id.as_str()),
        Some(id.as_str())
    );
    assert_eq!(edge.state.get().unifi_assignment_paired, Some(Paired::with(&c2)));
    env.bundles();
    assert_eq!(ask("192.168.10.5", "ok.example").await, Answered);

    // A fetch that fails: the old one goes on, and so does the allow.
    edge.allows
        .upsert(allow("own", 1, "kids", "192.168.10.5"))
        .unwrap();
    // It gives the device another profile, which core judged an allow by.
    let mut failing = next.clone();
    failing.clients[0] = client(1, &["home"]);
    cfg["granted_allows"] = json!([{
        "id": "g-1", "device": mac_text(1), "source_addr": "192.168.10.5", "link": LAN,
        "target": "blocked.example", "subdomains": false, "profile": "home",
        "expires_at": Timestamp::now().as_second() + 600, "duration_s": 600,
    }]);
    let (bad, _, _) = env.publish(&failing, 3600, cfg, Some(Duration::MAX));
    assert!(
        wait_until(T, || failed_on(&edge, "assignment")
            .is_some_and(|f| f.attempts > 2))
        .await
    );
    let failure = failed_on(&edge, "assignment").unwrap();
    assert_eq!(
        (failure.head.as_deref(), failure.stage.as_str()),
        (Some(bad.as_str()), "fetch")
    );
    assert_eq!(
        picket_edge::assignment::have(&edge).map(|l| l.id),
        Some(id.clone())
    );
    assert_eq!(ask("192.168.10.5", "failed.example").await, Answered);
    assert!(edge.allows.list().iter().any(|a| a.allow_id == "own"));
    let granted = |edge: &Edge| edge.state.get().applied.grants.get("g-1").cloned();
    assert_eq!(granted(&edge), None, "the allow waits, it isn't refused");

    // Also after a restart, until the replacement can be fetched.
    drop(edge);
    let env = env.restart().await;
    let edge = Arc::clone(env.edge());
    assert!(
        wait_until(T, || failed_on(&edge, "assignment").is_some()
            && edge.dns.interfaces.available())
        .await
    );
    on_lan(&edge);
    env.bundles();
    assert_eq!(ask_lan(&env, "restarted.example").await, Answered);
    env.core.with(|s| s.unavailable.clear());
    let held = |id: &str| edge.assignment.held().is_some_and(|h| h.lease.id == id);
    assert!(wait_until(T, || held(&bad) && failed_on(&edge, "assignment").is_none()).await);
    let status = edge.convergence.load().activation.clone().unwrap();
    assert_eq!(status.state, picket_api::session::ActivationState::Applied);
    assert!(wait_until(T, || granted(&edge).as_deref() == Some("made")).await);
    assert_eq!(
        edge.state.get().unifi_assignment.as_ref().map(|l| l.id.clone()),
        Some(bad)
    );
    env.r.shutdown().await;
}

/// A query is judged under the config that served it: the assignment counts only when it is
/// paired with that config, whatever runs by the time the query is resolved.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_query_uses_only_an_assignment_paired_with_its_own_config() {
    use picket_edge::dns::assigned::resolve_arrived;
    use picket_edge::dns::profiles::Choice;
    let env = start().await;
    env.assign(&assignment(), 3600).await;
    let edge = Arc::clone(env.edge());
    edge.dns.interfaces.set(table());
    let active = edge.active();
    let rt = active.dns.clone().unwrap();
    let ip: IpAddr = "192.168.10.5".parse().unwrap();
    let own = active.config_version.as_deref();
    let r = resolve_arrived(&edge, &rt, own, ip, Some(LAN), None, None);
    assert_eq!(r.choice, Choice::Profile("kids".into()), "{:?}", r.refusal);
    let r = resolve_arrived(&edge, &rt, Some("another-config"), ip, Some(LAN), None, None);
    assert_eq!(r.choice, Choice::Refused);
    assert_eq!(r.refusal, Some(picket_api::logs::Refusal::AssignmentMissing));
    env.r.shutdown().await;
}

/// A combined config and assignment update answers queries continuously with no refusal gap,
/// never drops the active assignment or raises `unifi_assignment`, keeps still-valid allows,
/// and preserves an authorized destination grant with its original kernel expiry across the swap
/// and offline restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn combined_config_and_assignment_update_grants_without_a_gap() {
    use Heard::*;
    use picket_api::session::condition_kind::UNIFI_ASSIGNMENT;
    use picket_edge::assignment::Paired;
    const GRANT_DST: &str = "93.184.216.35";
    let h = Arc::new(helperkit::start());
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let make_cfg = |up: &FakeUpstream| {
        let mut cfg = config(up, None);
        cfg["unifi"]["networks"] = json!([{
            "network": "lan",
            "destination": "enforce",
            "add_entries": true,
            "granularity": "per_device"
        }]);
        cfg["firewall"] = json!({"grace_s": 120});
        cfg
    };
    let r = start_on_links(&d, &h).await;
    let env = Arc::new(Env { core, up, _d: d, r });
    let edge = Arc::clone(env.edge());
    let (_, _, m1) = env.publish(&assignment(), 3600, make_cfg(&env.up), None);
    let enforcing = |edge: &Arc<Edge>| {
        edge.fw.view().active
            && edge.fw.view().modes.contains_key("br10")
            && edge.fw.state.load().rules_ok
            && edge.assignment.held().is_some()
    };
    assert!(
        wait_until(2 * T, || {
            edge.active().object_id.as_deref() == Some(m1.as_str()) && enforcing(&edge)
        })
        .await,
        "initial enforced config and assignment active"
    );
    env.bundles();
    edge.allows
        .upsert(allow("own", 1, "kids", "192.168.10.5"))
        .unwrap();

    // Establish an authorized destination grant for a distinct IP that the background asker
    // (`ok.example` -> 93.184.216.34) will not refresh, and record its exact kernel expiry.
    assert_eq!(
        env.ask("192.168.10.5", Some(LAN), Proto::Udp, None, "grant.alt.example")
            .await,
        Answered
    );
    assert!(
        wait_until(T, || h.has("picket4-br10", Some("192.168.10.5"), GRANT_DST)).await,
        "initial destination grant present on br10: {:?}",
        h.members("picket4-br10")
    );
    let grant_elem = picket_edge_helper::ipset::Elem::host_pair(
        "192.168.10.5".parse().unwrap(),
        GRANT_DST.parse().unwrap(),
    );
    let grant_expiry = || {
        h.b.st()
            .sets
            .get("picket4-br10")
            .and_then(|s| s.members.get(&grant_elem).copied())
            .flatten()
    };
    let original_expiry = grant_expiry().expect("initial monotonic kernel expiry");
    let created_before = h.b.st().created.len();

    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let asker = spawn_lan_asker(&env, &stop, "ok.example");
    asker.answered().await;
    let watcher = {
        let (edge, stop, h) = (Arc::clone(&edge), Arc::clone(&stop), Arc::clone(&h));
        tokio::spawn(async move {
            let mut saw_none = false;
            let mut saw_cond = false;
            let mut saw_grant_missing = false;
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                if edge.assignment.held().is_none() {
                    saw_none = true;
                }
                if edge
                    .conditions
                    .snapshot()
                    .iter()
                    .any(|c| c.kind == UNIFI_ASSIGNMENT)
                {
                    saw_cond = true;
                }
                if !h.has("picket4-br10", Some("192.168.10.5"), GRANT_DST) {
                    saw_grant_missing = true;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            (saw_none, saw_cond, saw_grant_missing)
        })
    };

    let mut cfg = make_cfg(&env.up);
    cfg["logging"]["spool_after_s"] = 2.into();
    let mut next = assignment();
    next.clients.push(client(60, &["adults"]));
    let (id, _, m) = env.publish(&next, 3600, cfg, Some(Duration::from_millis(400)));
    let c2 = env.core.config_id();
    assert!(
        wait_until(T, || edge.active().object_id.as_deref() == Some(m.as_str())
            && edge
                .assignment
                .held()
                .is_some_and(|h| h.lease.id == id && h.paired == Paired::with(&c2)))
        .await,
        "combined config and assignment published together"
    );
    asker.answered().await;
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let heard = asker.task.await.unwrap();
    let (saw_none, saw_cond, saw_grant_missing) = watcher.await.unwrap();
    assert_eq!(heard.get(&Refused), None, "{heard:?}");
    assert!(!saw_none, "held assignment was never absent across the swap");
    assert!(!saw_cond, "unifi_assignment condition was never raised");
    assert!(
        !saw_grant_missing,
        "destination grant vanished from picket4-br10 during the combined swap"
    );
    assert_eq!(
        grant_expiry(),
        Some(original_expiry),
        "destination grant must keep its original kernel expiry across the combined swap"
    );
    assert_eq!(
        h.b.st().created.len(),
        created_before,
        "picket4-br10 must not be recreated during the combined swap"
    );
    assert!(
        edge.allows.list().iter().any(|a| a.allow_id == "own"),
        "still-valid allow survived the atomic swap"
    );
    let env = Arc::into_inner(env).expect("tasks finished");
    // A restart without core keeps the atomically committed (C2, A2) pair from disk and
    // preserves the authorized destination grant with its original kernel expiry.
    drop(edge);
    let env = env
        .restart_with(
            |core| core.with(|s| s.forbid_config = true),
            |d| links_tuning(d, &h),
        )
        .await;
    let edge = Arc::clone(env.edge());
    let held = edge.assignment.held().expect("held after restart");
    assert_eq!(held.lease.id, id);
    assert_eq!(held.paired, Paired::with(&c2));
    assert!(wait_until(T, || edge.active().config_version.as_deref() == Some(c2.as_str())).await);
    assert!(wait_until(2 * T, || enforcing(&edge)).await);
    assert_eq!(
        grant_expiry(),
        Some(original_expiry),
        "destination grant kept its original kernel expiry across offline restart"
    );
    env.bundles();
    assert_eq!(ask_lan(&env, "after-atomic-restart.example").await, Answered);
    env.r.shutdown().await;
}

/// A query that captured `ActiveState` before a combined config + assignment swap continues to
/// resolve against its own config's assignment slot after the new config and assignment publish.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn captured_query_uses_its_own_config_assignment_across_combined_swap() {
    use picket_edge::assignment::Paired;
    use picket_edge::dns::assigned::resolve_arrived_in;
    use picket_edge::dns::profiles::Choice;
    let env = start().await;
    let edge = Arc::clone(env.edge());
    env.assign(&assignment(), 3600).await;
    edge.dns.interfaces.set(table());
    let c1_active = edge.active();
    let c1_rt = c1_active.dns.clone().unwrap();
    let c1_ver = c1_active.config_version.as_deref();

    let mut cfg = config(&env.up, None);
    cfg["logging"]["spool_after_s"] = 2.into();
    let mut next = assignment();
    // Move client 1 from kids to adults in the replacement assignment.
    next.clients[0] = client(1, &["adults"]);
    let (id, _, m) = env.publish(&next, 3600, cfg, None);
    let c2 = env.core.config_id();
    assert!(
        wait_until(T, || edge.active().object_id.as_deref() == Some(m.as_str())
            && edge
                .assignment
                .held()
                .is_some_and(|h| h.lease.id == id && h.paired == Paired::with(&c2)))
        .await
    );
    let c2_active = edge.active();
    let c2_rt = c2_active.dns.clone().unwrap();
    let c2_ver = c2_active.config_version.as_deref();
    let ip: IpAddr = "192.168.10.5".parse().unwrap();

    // The suspended query captured on C1 still sees C1's slot (kids).
    let r1 = resolve_arrived_in(&edge, &c1_active, &c1_rt, c1_ver, ip, Some(LAN), None, None);
    assert_eq!(r1.choice, Choice::Profile("kids".into()), "{:?}", r1.refusal);
    // Queries on C2 see C2's slot (adults).
    let r2 = resolve_arrived_in(&edge, &c2_active, &c2_rt, c2_ver, ip, Some(LAN), None, None);
    assert_eq!(r2.choice, Choice::Profile("adults".into()), "{:?}", r2.refusal);
    // Mismatched config version still fails closed.
    let mismatch = resolve_arrived_in(&edge, &c1_active, &c1_rt, c2_ver, ip, Some(LAN), None, None);
    assert_eq!(mismatch.choice, Choice::Refused);
    assert_eq!(
        mismatch.refusal,
        Some(picket_api::logs::Refusal::AssignmentMissing)
    );
    env.r.shutdown().await;
}

/// A combined config and assignment update that can't fetch the new assignment leaves the old pair in use while
/// the old assignment's lease holds. Then the new config activates fail-closed, the allows end, a restart
/// finds nothing to grant, and restoring the assignment recovers cleanly.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn combined_update_with_failed_assignment_fetch_fails_closed() {
    use Heard::*;
    use picket_api::session::condition_kind::UNIFI_ASSIGNMENT;
    use picket_edge::assignment::Paired;
    let env = start().await;
    let edge = Arc::clone(env.edge());
    let old = env.assign(&assignment(), 3600).await;
    let c1 = env.core.config_id();
    edge.allows
        .upsert(allow("own", 1, "kids", "192.168.10.5"))
        .unwrap();

    let mut cfg = config(&env.up, None);
    cfg["logging"]["spool_after_s"] = 2.into();
    let mut next = assignment();
    next.clients.push(client(60, &["adults"]));
    let (bad, _, _) = env.publish(&next, 3600, cfg.clone(), Some(Duration::MAX));
    let c2 = env.core.config_id();
    let fp = edge.identity.fp_path();
    let key = format!("assignments/{fp}/{bad}.json");

    assert!(
        wait_until(T, || failed_on(&edge, "assignment")
            .is_some_and(|f| f.attempts > 2))
        .await
    );
    assert_eq!(edge.active().config_version.as_deref(), Some(c1.as_str()));
    assert_eq!(picket_edge::assignment::have(&edge).map(|l| l.id), Some(old));
    assert_eq!(ask_lan(&env, "bridged.example").await, Answered);

    // Its lease ends, and the new pair is named again.
    env.assign(&assignment(), -1).await;
    let (_, _, m) = env.publish(&next, 3600, cfg, Some(Duration::MAX));
    assert!(
        wait_until(T, || edge.active().object_id.as_deref() == Some(m.as_str())
            && edge.assignment.held().is_none())
        .await,
        "new config activates fail-closed without the old assignment"
    );
    assert_eq!(ask_lan(&env, "failed-combined.example").await, Refused);
    assert_eq!(
        env.record("q", "failed-combined.example").await["refusal"],
        "assignment_missing"
    );
    assert!(
        wait_until(T, || !edge.allows.list().iter().any(|a| a.allow_id == "own")).await,
        "superseded assignment's allows end"
    );
    assert!(edge.conditions.is_set(UNIFI_ASSIGNMENT, Some("missing")));
    assert!(edge.state.get().unifi_assignment.is_none());

    // Restart with the replacement still unavailable: nothing stored to grant.
    drop(edge);
    let env = env.restart().await;
    let edge = Arc::clone(env.edge());
    assert!(edge.assignment.held().is_none());
    assert!(wait_until(T, || edge.dns.interfaces.available()).await);
    on_lan(&edge);
    assert_eq!(ask_lan(&env, "restarted-failed.example").await, Refused);

    // Once the replacement becomes available, the active config recovers cleanly.
    env.core.with(|s| {
        s.unavailable.remove(&key);
    });
    edge.fetch_now.notify_one();
    assert!(
        wait_until(T, || edge
            .assignment
            .held()
            .is_some_and(|h| h.lease.id == bad && h.paired == Paired::with(&c2)))
        .await,
        "assignment recovered for the active config"
    );
    env.bundles();
    assert_eq!(ask_lan(&env, "recovered.example").await, Answered);
    env.r.shutdown().await;
}

/// An allow core grants with the first assignment is made in the round that takes both, though
/// requests come before the config that the assignment is for. The next fetch never gets an answer
/// here, so nothing later makes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_grant_that_arrives_with_the_first_assignment_is_made_with_it() {
    let env = start().await;
    let edge = env.edge();
    let mut cfg = config(&env.up, None);
    cfg["logging"]["spool_after_s"] = 2.into();
    cfg["granted_allows"] = json!([{
        "id": "g-1", "device": mac_text(1), "source_addr": "192.168.10.5", "link": LAN,
        "target": "blocked.example", "subdomains": false, "profile": "kids",
        "expires_at": Timestamp::now().as_second() + 600, "duration_s": 600,
    }]);
    let mut fetches = env.core.step_config_fetches();
    env.publish(&assignment(), 3600, cfg, None);
    let fetch = tokio::time::timeout(T, fetches.recv()).await.unwrap();
    fetch.unwrap().1.send(()).unwrap();
    assert!(
        wait_until(T, || edge
            .state
            .get()
            .applied
            .grants
            .get("g-1")
            .is_some_and(|g| g == "made"))
        .await,
        "{:?}",
        edge.state.get().applied.grants
    );
    assert_eq!(edge.allows.list().len(), 1);
    drop(fetches);
    env.r.shutdown().await;
}

/// While the old lease can't be taken out of `state.json`, nor its file deleted, a replacement under the same
/// config serves from memory, also after core had withdrawn the old one. It is stored once the disk takes that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_disk_that_takes_nothing_doesnt_stop_a_new_assignment() {
    use Heard::*;
    let env = start().await;
    let edge = Arc::clone(env.edge());
    env.assign(&assignment(), 3600).await;
    assert_eq!(ask_lan(&env, "ok.example").await, Answered);
    let assignments = |mode: u32| {
        let dir = picket_edge::assignment::dir(&edge.layout);
        std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(mode)).unwrap();
    };
    assignments(0o500);
    let state = crate::support::block_state_writes(&edge);
    let mut next = assignment();
    next.clients.push(client(60, &["adults"]));
    let (id, _, _) = env.publish(&next, 3600, config(&env.up, None), None);
    let holds = |id: &str| edge.assignment.held().is_some_and(|h| h.lease.id == id);
    assert!(wait_until(T, || holds(&id)).await, "the new one is in");
    assert_eq!(ask_lan(&env, "unstored.example").await, Answered);
    // Withdrawn, and then another one: neither waits for the disk.
    env.core.changed(&env.core.set_config(&config(&env.up, None)));
    assert!(wait_until(T, || edge.assignment.held().is_none()).await);
    assert_eq!(ask_lan(&env, "withdrawn.example").await, Refused);
    next.clients.push(client(61, &["adults"]));
    let (id, _, _) = env.publish(&next, 3600, config(&env.up, None), None);
    assert!(wait_until(T, || holds(&id)).await);
    assert_eq!(ask_lan(&env, "again.example").await, Answered);
    assignments(0o700);
    std::fs::remove_dir(&state).unwrap();
    let on_disk = || picket_edge::state::StateStore::load(&state).unwrap().get();
    let stored = || on_disk().unifi_assignment.as_ref().is_some_and(|l| l.id == id);
    assert!(
        wait_until(T, || state.is_file() && stored()).await,
        "stored once it can be"
    );
    assert_eq!(ask_lan(&env, "replaced.example").await, Answered);
    env.r.shutdown().await;
}

/// On a disk that takes neither writes nor deletions, an assignment that core withdraws, or that another
/// controller ends, stops at once. A restart finds the old one, which ends as soon as core says so again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ended_assignment_ends_on_a_disk_that_takes_nothing() {
    use Heard::*;
    for by_controller in [false, true] {
        let env = start().await;
        let old = env.assign(&assignment(), 3600).await;
        assert_eq!(ask_lan(&env, "ok.example").await, Answered);
        let (data, files) = (
            env.edge().layout.state_json().parent().unwrap().to_owned(),
            picket_edge::assignment::dir(&env.edge().layout),
        );
        let mode = |m: u32| {
            for dir in [&files, &data] {
                std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(m)).unwrap();
            }
        };
        mode(0o500);
        let mut cfg = config(&env.up, None);
        if by_controller {
            // Its own assignment never comes.
            cfg["unifi"]["controller"]["generation"] = "g2".into();
            env.publish(&assignment(), 3600, cfg, Some(Duration::from_secs(3600)));
        } else {
            env.core.changed(&env.core.set_config(&cfg));
        }
        let ended = async |env: &Env| {
            let gone = wait_until(T, || env.edge().assignment.held().is_none()).await;
            gone && ask_lan(env, "ended.example").await == Refused
        };
        let first = ended(&env).await;
        // The files are still there.
        let layout = picket_edge::paths::DataLayout::new(&data);
        let state = picket_edge::state::StateStore::load(&layout.state_json()).unwrap();
        let found = picket_edge::assignment::Assignments::load(&layout, &state.get()).held();
        let env = env.restart().await;
        assert!(wait_until(T, || env.edge().dns.interfaces.available()).await);
        on_lan(env.edge());
        let second = ended(&env).await;
        mode(0o700);
        assert_eq!(found.map(|h| h.lease.id.clone()), Some(old));
        assert!(
            first && second,
            "by another controller: {by_controller}: {first}, {second}"
        );
        env.r.shutdown().await;
    }
}

/// A device's temporary allows follow it on its link: a link-local address (on every link, and
/// another device's on another) neither ends its allows when the assignment changes nor hides
/// it from a request that came in on its link, while the same address without its link is no
/// device. An allow needs the device authorised for the block's profile now: one its groups no
/// longer give it is refused, one it may only name (its groups conflict) is held to that name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn temporary_allows_keep_the_device_and_its_link() {
    use Heard::*;
    let env = start().await;
    let edge = Arc::clone(env.edge());
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    // Device 51's entry first: the table's owner of fe80::5 is the last one seen.
    edge.neighbours.apply_on(&[
        (
            Change::Upsert {
                ip: ip("fe80::5"),
                mac: mac(51),
            },
            IOT,
        ),
        (
            Change::Upsert {
                ip: ip("fe80::5"),
                mac: mac(1),
            },
            LAN,
        ),
    ]);
    env.assign(&assignment(), 3600).await;
    let held = |id: &str| edge.allows.list().iter().any(|a| a.allow_id == id);

    // Device 1 (kids) asks from its link-local address on its link.
    let block = env
        .block("fe80::5", Some(LAN), Proto::Udp, None, "blocked.example")
        .await;
    let err = env.lift(1, "fe80::5", None, &block).await.unwrap_err();
    assert!(err.contains("another device"), "no link, no device: {err}");
    // An allow of the same name under another profile isn't this block's.
    edge.allows
        .upsert(StoredAllow {
            block_id: Some("k3j9q3".into()),
            ..allow("other-profile", 1, "home", "192.168.10.5")
        })
        .unwrap();
    let own = env.lift(1, "fe80::5", Some(LAN), &block).await.unwrap();
    assert_ne!(own, "other-profile");
    assert_eq!(
        env.ask("192.168.10.5", Some(LAN), Proto::Udp, None, "blocked.example")
            .await,
        Answered
    );
    // An unrelated change keeps it: the device is itself at each address on its own link.
    let mut next = assignment();
    next.clients.push(client(60, &["adults"]));
    env.assign(&next, 3600).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(held(&own), "{:?}", edge.allows.list());

    // Device 50 (no groups: home, may name adults) is blocked under home, then joins kids: home
    // is no longer its to lift.
    let block = env
        .block("192.168.10.8", Some(LAN), Proto::Udp, None, "client.example")
        .await;
    let mut kids = next.clone();
    kids.clients.push(client(50, &["kids"]));
    env.assign(&kids, 3600).await;
    let err = env.lift(50, "192.168.10.8", None, &block).await.unwrap_err();
    assert!(err.contains("may not use the block's profile"), "{err}");

    // Device 3 (adults and kids: ordinary DNS refused) names kids: an allow under kids, held to
    // that name.
    assert_eq!(
        env.ask("192.168.10.7", None, Proto::Doh, Some("kids"), "blocked.example")
            .await,
        Blocked
    );
    let block = env
        .block("192.168.10.7", None, Proto::Doh, Some("kids"), "blocked.example")
        .await;
    let named = env.lift(3, "192.168.10.7", None, &block).await.unwrap();
    assert_eq!(
        env.ask("192.168.10.7", None, Proto::Doh, Some("kids"), "blocked.example")
            .await,
        Answered
    );
    assert_eq!(
        env.ask(
            "192.168.10.7",
            None,
            Proto::Doh,
            Some("adults"),
            "blocked.example"
        )
        .await,
        Answered,
        "adults blocks nothing"
    );
    assert_eq!(
        env.ask("192.168.10.7", Some(LAN), Proto::Udp, None, "blocked.example")
            .await,
        Refused
    );
    // Rechecked on the next change: it stays while kids may be named, and ends once it can't.
    let mut more = kids.clone();
    more.clients.push(client(61, &["adults"]));
    env.assign(&more, 3600).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(held(&named) && held(&own));
    let mut only_adults = more.clone();
    for c in &mut only_adults.clients {
        if c.mac == mac_text(3) {
            c.profiles = vec!["adults".into()];
        }
    }
    env.assign(&only_adults, 3600).await;
    assert!(wait_until(T, || !held(&named)).await, "kids withdrawn ends it");
    assert!(held(&own));

    // With no neighbour known (a restart, before the first read) no device can be judged: its
    // allow waits, and ends only once the device is seen and may no longer use kids.
    edge.neighbours.replace_on(&[]);
    let mut without = only_adults.clone();
    without.clients.retain(|c| c.mac != mac_text(1));
    env.assign(&without, 3600).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(held(&own));
    assert_eq!(
        env.ask("192.168.10.5", Some(LAN), Proto::Udp, None, "blocked.example")
            .await,
        Refused
    );
    edge.neighbours.apply_on(&[(
        Change::Upsert {
            ip: ip("192.168.10.5"),
            mac: mac(1),
        },
        LAN,
    )]);
    assert!(wait_until(T, || !held(&own)).await, "seen, and kids withdrawn");

    // An assignment that ended grants nothing, so nothing waits for its device.
    edge.neighbours.replace_on(&[]);
    edge.allows
        .upsert(allow("waiting", 1, "kids", "192.168.10.5"))
        .unwrap();
    env.assign(&without, -5).await;
    assert!(wait_until(T, || !held("waiting")).await, "the lease ended");
    env.r.shutdown().await;
}

/// A client in no group is nowhere in the assignment, so whether the inventory lists it makes no
/// difference: it gets its network's profile, keeps its temporary allow at another address, and is
/// refused where its network has no profile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_the_inventory_leaves_out_is_served_as_any_other() {
    use Heard::*;
    let env = start().await;
    let edge = Arc::clone(env.edge());
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    let a = assignment();
    assert!(!serde_json::to_string(&a).unwrap().contains(&mac_text(50)));
    env.assign(&a, 3600).await;
    let ask =
        async |from: &str, link: u32, name: &str| env.ask(from, Some(link), Proto::Udp, None, name).await;
    assert_eq!(ask("192.168.10.8", LAN, "fine.example").await, Answered);
    let block = env
        .block("192.168.10.8", Some(LAN), Proto::Udp, None, "client.example")
        .await;
    env.lift(50, "192.168.10.8", Some(LAN), &block).await.unwrap();
    assert_eq!(ask("192.168.10.8", LAN, "client.example").await, Answered);
    let at = |addr: &str| Change::Upsert {
        ip: ip(addr),
        mac: mac(50),
    };
    edge.neighbours.apply_on(&[(at("192.168.10.88"), LAN)]);
    assert_eq!(ask("192.168.10.88", LAN, "fine.example").await, Answered);
    assert_eq!(
        ask("192.168.10.88", LAN, "client.example").await,
        Answered,
        "its allow came along"
    );
    edge.neighbours.apply_on(&[(at("192.168.20.88"), IOT)]);
    assert_eq!(ask("192.168.20.88", IOT, "fine.example").await, Refused);
    env.r.shutdown().await;
}

/// A device that is asleep or away keeps its allow through config and assignment changes
/// (#758), while other devices are known: it can't be judged until it is seen. Once it is, the
/// allow lifts its block again, or ends if the device may no longer use the profile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_allow_waits_while_its_device_is_away() {
    let env = start().await;
    let edge = Arc::clone(env.edge());
    let held = || edge.allows.list().iter().any(|a| a.allow_id == "own");
    let ip = "192.168.10.5".parse().unwrap();
    let away = || edge.neighbours.apply_on(&[(Change::Remove { ip }, LAN)]);
    let back = || {
        edge.neighbours
            .apply_on(&[(Change::Upsert { ip, mac: mac(1) }, LAN)]);
    };
    let ask = || env.ask("192.168.10.5", Some(LAN), Proto::Udp, None, "blocked.example");
    env.assign(&assignment(), 3600).await;
    edge.allows
        .upsert(allow("own", 1, "kids", "192.168.10.5"))
        .unwrap();
    assert_eq!(ask().await, Heard::Answered);

    away();
    let mut next = assignment();
    next.clients.push(client(60, &["adults"]));
    env.assign(&next, 3600).await;
    edge.bypass.recheck_all(&edge).await;
    assert!(held(), "the device can't be judged while it is away");
    assert_eq!(ask().await, Heard::Refused, "nor may anyone use its address");
    back();
    edge.bypass.recheck_all(&edge).await;
    assert!(held());
    assert_eq!(ask().await, Heard::Answered);

    // Its profile is withdrawn while it is away: the allow ends as it returns.
    away();
    next.clients.retain(|c| c.mac != mac_text(1));
    env.assign(&next, 3600).await;
    edge.bypass.recheck_all(&edge).await;
    assert!(held());
    back();
    assert!(wait_until(T, || !held()).await, "seen, and kids withdrawn");
    env.r.shutdown().await;
}

/// An allow stays while its device's network has no address yet (#1920), its queries refused, and
/// lifts its block once the address comes. It ends if the address goes away again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_allow_waits_for_its_networks_address() {
    const LATE: u32 = 30;
    let env = start().await;
    let edge = Arc::clone(env.edge());
    let held = || edge.allows.list().iter().any(|a| a.allow_id == "own");
    let ip: IpAddr = "192.168.30.5".parse().unwrap();
    let ask = || {
        let client = SocketAddr::new(ip, 53_000);
        serve_keeping_table(&edge, client, Some(LATE), Proto::Udp, "blocked.example")
    };
    let mut a = assignment();
    a.networks.push(net("late", "192.168.30.1/24", Some("kids"), &[]));
    env.assign(&a, 3600).await;
    edge.allows
        .upsert(allow("own", 60, "kids", "192.168.30.5"))
        .unwrap();
    let seen = Change::Upsert { ip, mac: mac(60) };
    edge.neighbours.apply_on(&[(seen, LATE)]);
    edge.bypass.recheck_all(&edge).await;
    assert!(held(), "its network has no address yet");
    // Set again: a refused query asks for a kernel read, but not this soon after a table.
    edge.dns.interfaces.set(table());
    assert_eq!(ask().await, Heard::Refused);

    let mut with_late = table();
    with_late.names.insert(LATE, "br30".into());
    with_late.addrs.insert("192.168.30.1".parse().unwrap(), LATE);
    with_late.nets.push(("192.168.30.0/24".parse().unwrap(), LATE));
    edge.dns.interfaces.set(with_late);
    edge.bypass.recheck_all(&edge).await;
    assert!(held());
    assert_eq!(ask().await, Heard::Answered);

    edge.dns.interfaces.set(table());
    edge.bypass.recheck_all(&edge).await;
    assert!(!held(), "its network is gone");
    env.r.shutdown().await;
}

/// An assignment grants only under a config a manifest paired it with. The same assignment
/// named with a new config keeps granting without a gap while that config activates. Another
/// assignment named with a config that can't be fetched is never fetched or paired with the
/// config that runs: the held one goes on under that one, also after a restart. Once the config runs, the new
/// assignment grants under it, and a restart grants it under that config only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_assignment_grants_only_under_the_config_it_was_paired_with() {
    use Heard::*;
    use picket_edge::assignment::Paired;
    let env = Arc::new(start().await);
    let edge = Arc::clone(env.edge());
    let first = env.assign(&assignment(), 3600).await;
    let x = env.core.config_id();
    assert_eq!(edge.assignment.held().unwrap().paired, Paired::with(&x));

    // The same assignment with a new config: asked without pause, never refused.
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let asker = spawn_lan_asker(&env, &stop, "ok.example");
    asker.answered().await;
    let mut cfg = config(&env.up, None);
    cfg["logging"]["spool_after_s"] = 2.into();
    let (same, _, m) = env.publish(&assignment(), 3600, cfg, None);
    assert_eq!(same, first);
    let y = env.core.config_id();
    assert_ne!(x, y);
    assert!(
        wait_until(T, || edge.active().object_id.as_deref() == Some(m.as_str())
            && edge
                .assignment
                .held()
                .is_some_and(|h| h.paired == Paired::with(&y)))
        .await,
        "the new config runs with the same assignment, paired with it"
    );
    asker.answered().await;
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let heard = asker.task.await.unwrap();
    assert_eq!(heard.get(&Refused), None, "{heard:?}");

    // Another assignment with a config the edge can't fetch.
    let mut cfg = config(&env.up, None);
    cfg["logging"]["spool_after_s"] = 3.into();
    let mut next = assignment();
    next.clients.push(client(60, &["adults"]));
    let bytes = serde_json::to_vec(&next).unwrap();
    let next_id = picket_api::ids::object_id(&bytes);
    let fp = edge.identity.fp_path();
    let key = format!("assignments/{fp}/{next_id}.json");
    env.core.with(|s| {
        s.objects.insert(key.clone(), bytes);
    });
    let now = jiff::Timestamp::now().as_second();
    cfg["assignment"] = json!({"id": next_id, "observed_at": now - 10, "expires_at": now + 3600});
    let m = env.core.set_config(&cfg);
    let z = env.core.config_id();
    let z_bytes = env.core.with(|s| s.by_id.remove(&z)).expect("the config");
    env.core.changed(&m);
    assert!(
        wait_until(T, || failed_on(&edge, "config").is_some_and(|f| f.attempts > 2)).await,
        "the new config can't be fetched"
    );
    let held = |edge: &Edge| {
        edge.assignment
            .held()
            .map(|h| (h.lease.id.clone(), h.paired.clone()))
    };
    let old = Some((first.clone(), Paired::with(&y)));
    assert_eq!(held(&edge), old, "the held one goes on");
    assert_eq!(edge.active().config_version.as_deref(), Some(y.as_str()));
    assert_eq!(
        env.core.with(|s| s.object_gets.get(&key).copied().unwrap_or(0)),
        0,
        "an assignment for a config that doesn't run isn't fetched"
    );
    assert_eq!(ask_lan(&env, "failed.example").await, Answered);

    // Also after a restart while that config still can't be fetched.
    let env = Arc::into_inner(env).expect("the tasks are done");
    drop(edge);
    let env = env.restart().await;
    let edge = Arc::clone(env.edge());
    assert!(
        wait_until(T, || failed_on(&edge, "config").is_some()
            && edge.dns.interfaces.available())
        .await
    );
    assert_eq!(held(&edge), old);
    on_lan(&edge);
    env.bundles();
    assert_eq!(ask_lan(&env, "restarted.example").await, Answered);

    // The config comes: its assignment is staged and both publish together, paired with it alone.
    env.core.with(|s| s.by_id.insert(z.clone(), z_bytes));
    assert!(
        wait_until(T, || edge.active().config_version.as_deref() == Some(z.as_str())
            && edge.assignment.held().is_some_and(
                |h| h.lease.id == next_id && h.paired == Paired::with(&z)
            ))
        .await,
        "the new assignment, paired with the new config"
    );
    env.bundles();
    assert_eq!(ask_lan(&env, "ok.example").await, Answered);
    assert_eq!(
        edge.state.get().unifi_assignment_paired,
        Some(Paired::with(&z)),
        "stored with its pairing"
    );

    // A restart grants it under that config only: the pairing comes back from state.json.
    drop(edge);
    let env = env
        .restart_with(|core| core.with(|s| s.forbid_config = true), tuning)
        .await;
    let edge = Arc::clone(env.edge());
    let held = edge.assignment.held().expect("held after a restart");
    assert_eq!(held.lease.id, next_id);
    assert_eq!(held.paired, Paired::with(&z));
    assert!(wait_until(T, || edge.active().config_version.as_deref() == Some(z.as_str())).await);
    assert!(wait_until(T, || edge.dns.interfaces.available()).await);
    on_lan(&edge);
    env.bundles();
    assert_eq!(ask_lan(&env, "after-restart.example").await, Answered);
    env.r.shutdown().await;
}

/// The edge stops on either side of the write that stores a new config with its assignment, and
/// starts again without core: before it, on the old config with its own bundle and assignment; after it, on the
/// new config with its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_around_a_combined_commit_starts_the_config_it_stored() {
    use crate::bundlekit::{build_bundle, publish};
    use Heard::*;
    use picket_edge::assignment::Paired;
    use picket_edge::bundles::record::Record;
    let env = start().await;
    let edge = Arc::clone(env.edge());
    let with_bundle = |rule: &str| {
        let b = build_bundle("b", &[rule], None);
        let id = publish(&env.core, &b.head, &b.blobs);
        let mut cfg = config(&env.up, None);
        cfg["bundles"] = json!({"b": id});
        (cfg, id)
    };
    let (cfg, old_head) = with_bundle("||old.example^");
    let old_id = env.assign_with(&assignment(), 3600, cfg).await;
    let old = env.core.config_id();
    // The attempt is over: nothing of it writes any more.
    assert!(wait_until(T, || edge.state.get().attempt.is_none()).await);

    // Another assignment with a new config and head. While its fetch waits, the test takes the
    // lock every write of state.json needs, so the activation goes on up to its commit.
    let (mut cfg, new_head) = with_bundle("||new.example^");
    cfg["logging"]["spool_after_s"] = 2.into();
    let mut next = assignment();
    next.clients.push(client(60, &["adults"]));
    let next_id = picket_api::ids::object_id(&serde_json::to_vec(&next).unwrap());
    let key = format!("assignments/{}/{next_id}.json", edge.identity.fp_path());
    let gate = Arc::new(tokio::sync::Notify::new());
    env.core
        .with(|s| s.object_gates.insert(key.clone(), Arc::clone(&gate)));
    let (_, _, m) = env.publish(&next, 3600, cfg, None);
    let new = env.core.config_id();
    assert!(
        wait_until(T, || env.core.with(|s| s.object_gets.contains_key(&key))).await,
        "the assignment is asked for"
    );
    let (held, is_held) = tokio::sync::oneshot::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let hold = tokio::task::spawn_blocking({
        let edge = Arc::clone(&edge);
        move || {
            edge.state.update(|_| {
                held.send(()).unwrap();
                // Ends when the test drops the sender, a failed one too.
                assert!(released.recv().is_err());
            })
        }
    });
    is_held.await.unwrap();
    env.core.with(|s| s.object_gates.remove(&key));
    gate.notify_one();

    // The heads are on disk before the config that needs them is stored.
    let (bundles, state_json) = (edge.layout.bundles_dir(), edge.layout.state_json());
    assert!(
        wait_until(T, || Record::load(&bundles)
            .and_then(|r| r.maps_for(&new).map(|c| c.bundles["b"] == new_head))
            .unwrap_or(false))
        .await,
        "active.json has the new config's heads while state.json can't be written"
    );
    let active_json = std::fs::read(bundles.join("active.json")).unwrap();
    let before = std::fs::read(&state_json).unwrap();
    // Deleted only once `state.json` names the new one.
    let old_file = edge.layout.config_dir().join(format!("{old}.json"));
    let old_config = std::fs::read(&old_file).unwrap();
    let old_assignment = picket_edge::assignment::dir(&edge.layout).join(format!("{old_id}.json"));
    let old_bytes = std::fs::read(&old_assignment).unwrap();
    let stored: picket_edge::state::State = serde_json::from_slice(&before).unwrap();
    assert!(stored.configs.iter().all(|c| c.hash != new), "not committed yet");
    assert_eq!(
        (
            stored.unifi_assignment.map(|l| l.id),
            stored.unifi_assignment_paired
        ),
        (Some(old_id.clone()), Some(Paired::with(&old)))
    );
    for head in [&old_head, &new_head] {
        assert!(bundles.join(format!("b/heads/{head}.json")).exists(), "{head}");
    }
    assert_eq!(edge.active().config_version.as_deref(), Some(old.as_str()));
    drop(release);
    hold.await.unwrap().unwrap();
    assert!(
        wait_until(T, || edge.active().object_id.as_deref() == Some(m.as_str())
            && edge.state.get().attempt.is_none())
        .await,
        "the new config runs and its attempt is over"
    );
    drop(edge);

    // Stopped after the commit, the heads as they were saved before it.
    let offline = |core: &MockCore| {
        core.with(|s| {
            s.forbid_config = true;
            s.objects.clear();
        });
    };
    let env = env
        .restart_with(offline, |d| {
            std::fs::write(bundles.join("active.json"), &active_json).unwrap();
            tuning(d)
        })
        .await;
    let runs = |env: &Env, config: &str, head: &str| {
        let active = env.edge().active();
        active.config_version.as_deref() == Some(config)
            && active.bundles.bundles.get("b").is_some_and(|b| b.head() == head)
            && env.edge().dns.interfaces.available()
    };
    assert!(
        wait_until(T, || runs(&env, &new, &new_head)).await,
        "the new config"
    );
    let pair = env.edge().assignment.held().expect("held after a restart");
    assert_eq!((&pair.lease.id, &pair.paired), (&next_id, &Paired::with(&new)));
    on_lan(env.edge());
    assert_eq!(ask_lan(&env, "ok.example").await, Answered);

    // Stopped before it.
    let env = env
        .restart_with(offline, |d| {
            std::fs::write(bundles.join("active.json"), &active_json).unwrap();
            std::fs::write(&state_json, &before).unwrap();
            std::fs::write(&old_file, &old_config).unwrap();
            std::fs::write(&old_assignment, &old_bytes).unwrap();
            tuning(d)
        })
        .await;
    assert!(
        wait_until(T, || runs(&env, &old, &old_head)).await,
        "the old config"
    );
    let pair = env.edge().assignment.held().expect("held after a restart");
    assert_eq!((&pair.lease.id, &pair.paired), (&old_id, &Paired::with(&old)));
    on_lan(env.edge());
    assert_eq!(ask_lan(&env, "ok.example").await, Answered);
    env.r.shutdown().await;
}

/// The last failed activation, if it is of `component`.
fn failed_on(edge: &Edge, component: &str) -> Option<picket_api::session::ActivationFailure> {
    let status = edge.convergence.load().activation.clone()?;
    status.failure.filter(|f| f.component == component)
}

/// A new configuration that can't be activated, whatever the reason, leaves the old one and its assignment in
/// use (#2870): DNS answers all the while, also after a restart, and when UniFi makes another assignment
/// later. A manifest without an assignment, or one of another controller, still ends it at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_config_that_cant_run_leaves_the_old_assignment_in_use() {
    use Heard::*;
    use picket_api::session::ActivationState;
    use picket_edge::oom::{KilledAttempts, cause, target_key};
    for (why, ends) in [
        ("refused", "withdrawn"),
        ("list missing", "another controller"),
        ("killed", "withdrawn"),
    ] {
        let env = start().await;
        let first = env.assign(&assignment(), 3600).await;
        let old = env.core.config_id();
        let mut cfg = config(&env.up, None);
        cfg["logging"]["spool_after_s"] = 2.into();
        match why {
            "refused" => cfg["profiles"] = 5.into(),
            "list missing" => cfg["bundles"] = json!({"gone": "ab".repeat(32)}),
            _ => {}
        }
        let another = |n: u8| {
            let mut a = assignment();
            a.clients.push(client(n, &["adults"]));
            a
        };
        // The edge starts again after a kill while it activated the new one.
        let env = if why == "killed" {
            let up = cfg.clone();
            let state = env.edge().layout.state_json();
            let mut a = serde_json::to_value(another(60)).unwrap();
            a["generation"] = "g1".into();
            env.restart_with(
                |core| {
                    let bytes = serde_json::to_vec(&a).unwrap();
                    let id = picket_api::ids::object_id(&bytes);
                    let now = Timestamp::now().as_second();
                    let mut up = up;
                    up["assignment"] = json!({"id": id, "observed_at": now - 10, "expires_at": now + 3600});
                    core.set_config(&up);
                    let config = core.config_id();
                    let killed = KilledAttempts {
                        target: target_key(&config, &Default::default(), &Default::default()),
                        object: config.clone(),
                        config,
                        kills: 1,
                        cause: cause::OOM_KILL.into(),
                        at: Timestamp::now(),
                        served: false,
                        version: picket_api::release_version().to_owned(),
                    };
                    let stored = picket_edge::state::StateStore::load(&state).unwrap();
                    stored.update(|s| s.killed = Some(killed)).unwrap();
                },
                |d| {
                    let mut t = tuning(d);
                    t.convergence.killed_wait = Duration::from_secs(3600);
                    t
                },
            )
            .await
        } else {
            env.publish(&another(60), 3600, cfg.clone(), None);
            env
        };
        let failing = |edge: &Edge| {
            let status = edge.convergence.load().activation.clone();
            status.is_some_and(|a| matches!(a.state, ActivationState::Retrying | ActivationState::Blocked))
        };
        let old_goes_on = async |env: &Env, name: &str| {
            let edge = env.edge();
            assert!(
                wait_until(T, || failing(edge) && edge.dns.interfaces.available()).await,
                "{why}: {:?}",
                edge.convergence.load().activation
            );
            on_lan(edge);
            env.bundles();
            assert_eq!(ask_lan(env, name).await, Answered, "{why}: {name}");
            assert_eq!(
                edge.active().config_version.as_deref(),
                Some(old.as_str()),
                "{why}"
            );
            let have = picket_edge::assignment::have(edge).map(|l| l.id);
            assert_eq!(have.as_ref(), Some(&first), "{why}: {name}");
        };
        old_goes_on(&env, "failed.example").await;
        let env = env
            .restart_with(
                |_| {},
                |d| {
                    let mut t = tuning(d);
                    t.convergence.killed_wait = Duration::from_secs(3600);
                    t
                },
            )
            .await;
        old_goes_on(&env, "restarted.example").await;

        // UniFi makes another assignment, for the same configuration.
        let (_, _, m) = env.publish(&another(61), 3600, cfg.clone(), None);
        let target = || {
            env.edge()
                .convergence
                .load()
                .activation
                .as_ref()
                .and_then(|a| a.target.clone())
        };
        assert!(
            wait_until(T, || target().as_deref() == Some(m.as_str())).await,
            "{why}"
        );
        old_goes_on(&env, "later.example").await;

        if ends == "withdrawn" {
            let m = env.core.set_config(&cfg);
            env.core.changed(&m);
        } else {
            // Its own assignment never comes, and no later round either.
            cfg["unifi"]["controller"]["generation"] = "g2".into();
            env.publish(&another(62), 3600, cfg, Some(Duration::from_secs(3600)));
        }
        assert!(
            wait_until(T, || env.edge().assignment.held().is_none()).await,
            "{why}: {ends}"
        );
        let stored = || env.edge().state.get().unifi_assignment.is_some();
        assert!(wait_until(T, || !stored()).await, "{why}: {ends}");
        assert_eq!(ask_lan(&env, "ended.example").await, Refused, "{why}: {ends}");
        env.r.shutdown().await;
    }
}

async fn ask_lan(env: &Env, name: &str) -> Heard {
    env.ask("192.168.10.5", Some(LAN), Proto::Udp, None, name).await
}

/// Client 1 at 192.168.10.5 on the LAN link.
fn on_lan(edge: &Edge) {
    edge.neighbours.apply_on(&[(
        Change::Upsert {
            ip: "192.168.10.5".parse().unwrap(),
            mac: mac(1),
        },
        LAN,
    )]);
}

/// A local sender as a listener would see it: its socket, kept open, and its address and the
/// address it reached.
enum Sender {
    Udp {
        _server: std::net::UdpSocket,
        _client: std::net::UdpSocket,
    },
    Tcp {
        _conn: std::net::TcpStream,
        _client: std::net::TcpStream,
    },
}

impl Sender {
    fn open(host: &str, proto: Proto) -> (Self, SocketAddr, SocketAddr) {
        if proto == Proto::Udp {
            let server = std::net::UdpSocket::bind((host, 0)).unwrap();
            let client = std::net::UdpSocket::bind((host, 0)).unwrap();
            let (peer, ours) = (client.local_addr().unwrap(), server.local_addr().unwrap());
            (
                Self::Udp {
                    _server: server,
                    _client: client,
                },
                peer,
                ours,
            )
        } else {
            let listener = std::net::TcpListener::bind((host, 0)).unwrap();
            let ours = listener.local_addr().unwrap();
            let client = std::net::TcpStream::connect(ours).unwrap();
            let (conn, peer) = listener.accept().unwrap();
            (
                Self::Tcp {
                    _conn: conn,
                    _client: client,
                },
                peer,
                ours,
            )
        }
    }
}

/// The gateway's own queries get its sole tag profile only when the kernel names their socket's
/// owner, that owner is trusted and serves no DNS: over UDP and TCP (DoT, DoH), from IPv4 and
/// IPv6 loopback. A loopback address alone, a sender whose socket is gone and a trusted owner
/// that also serves DNS (a resolver forwarding a client's query) get nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_a_proven_local_origin_gets_the_gateways_profile() {
    use Heard::*;
    use picket_proxy::testkit::ports::hold_idle_port;
    let me = rustix::process::geteuid().as_raw();
    // A port no resolver holds yet, bound below as a "resolver".
    let (_hold, resolver_port) = hold_idle_port("127.0.0.1");
    let env = start_with(json!({"gateway_origin": {
        "trusted": [{"uid": me}],
        "resolver_ports": [resolver_port],
    }}))
    .await;
    env.assign(&assignment(), 3600).await;
    let cases = [
        ("127.0.0.1", Proto::Udp),
        ("127.0.0.1", Proto::Tcp),
        ("127.0.0.1", Proto::Dot),
        ("::1", Proto::Udp),
        ("::1", Proto::Tcp),
        ("::1", Proto::Doh),
    ];
    for (i, (host, proto)) in cases.into_iter().enumerate() {
        let (_s, peer, ours) = Sender::open(host, proto);
        let name = format!("gw{i}.example");
        assert_eq!(
            env.ask_at(peer, Some(ours), None, proto, None, &name).await,
            Answered,
            "{host} {proto:?}"
        );
        let r = env.record("q", &name).await;
        assert_eq!(r["profile"], "infra", "{host} {proto:?}: {r}");
        assert_eq!(r["mac"], mac_text(15));
        assert_eq!(r["device_key"], format!("mac:{}", mac_text(15)));
        assert!(r["refusal"].is_null(), "{r}");
        if proto != Proto::Udp {
            // Named: only the gateway's own profile.
            assert_eq!(
                env.ask_at(peer, Some(ours), None, proto, Some("infra"), &format!("n{name}"))
                    .await,
                Answered
            );
            let other = env
                .ask_at(peer, Some(ours), None, proto, Some("home"), &format!("o{name}"))
                .await;
            assert!(matches!(other, Refused | Forbidden), "{other:?}");
        }
    }

    // A loopback address with nothing to look up, or whose socket is gone: unproven.
    assert_eq!(
        env.ask("127.0.0.1", None, Proto::Udp, None, "nolookup.example")
            .await,
        Refused
    );
    assert_eq!(
        env.record("q", "nolookup.example").await["refusal"],
        "gateway_unverified"
    );
    let (_s, _, ours) = Sender::open("127.0.0.1", Proto::Udp);
    // On a held port, so no other socket gets the address it leaves.
    let (_gone_hold, port) = hold_idle_port("127.0.0.1");
    let peer = SocketAddr::from(([127, 0, 0, 1], port));
    drop(std::net::UdpSocket::bind(peer).unwrap());
    assert_eq!(
        env.ask_at(peer, Some(ours), None, Proto::Udp, None, "gone.example")
            .await,
        Refused
    );
    assert_eq!(
        env.record("q", "gone.example").await["refusal"],
        "gateway_unverified"
    );

    let mut conflicting = assignment();
    let gw = conflicting.devices.iter_mut().find(|d| d.is_gateway).unwrap();
    gw.profiles.push("home".into());
    let key = format!("tag:{}", gw.mac);
    env.assign(&conflicting, 3600).await;
    let (_sender, peer, ours) = Sender::open("127.0.0.1", Proto::Udp);
    assert_eq!(
        env.ask_at(peer, Some(ours), None, Proto::Udp, None, "conflict.example")
            .await,
        Refused
    );
    assert!(env.edge().conditions.is_set(CONFLICT, Some(&key)));
    env.assign(&assignment(), 3600).await;
    assert!(wait_until(T, || !env.edge().conditions.is_set(CONFLICT, Some(&key))).await);

    // The same owner starts serving DNS: from its very next query on, though the last read of
    // bound sockets is only a moment old, its queries may be someone else's.
    let (_s, peer, ours) = Sender::open("127.0.0.1", Proto::Udp);
    assert_eq!(
        env.ask_at(peer, Some(ours), None, Proto::Udp, None, "before.example")
            .await,
        Answered
    );
    let _resolver = std::net::UdpSocket::bind(("127.0.0.1", resolver_port)).unwrap();
    for (i, (host, proto)) in cases.into_iter().enumerate() {
        let (_s, peer, ours) = Sender::open(host, proto);
        let name = format!("shared-{i}.example");
        assert_eq!(
            env.ask_at(peer, Some(ours), None, proto, None, &name).await,
            if proto == Proto::Dot { Closed } else { Refused }
        );
        assert_eq!(env.record("q", &name).await["refusal"], "shared_resolver");
    }
    env.r.shutdown().await;
}

/// Without `gateway_origin` nothing local is the gateway's, whatever the kernel says.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_a_trusted_owner_no_local_query_is_the_gateways() {
    use Heard::*;
    let env = start().await;
    env.assign(&assignment(), 3600).await;
    for (host, proto) in [("127.0.0.1", Proto::Udp), ("::1", Proto::Tcp)] {
        let (_s, peer, ours) = Sender::open(host, proto);
        let name = format!("untrusted-{}.example", proto as u8);
        assert_eq!(
            env.ask_at(peer, Some(ours), None, proto, None, &name).await,
            Refused
        );
        assert_eq!(env.record("q", &name).await["refusal"], "gateway_unverified");
    }
    env.r.shutdown().await;
}

/// A config is checked for loops against the assignment it may use, not one paired with another
/// config: a replacement that drops a network may use that network's former gateway as an
/// upstream, and its own assignment is checked once fetched.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_config_is_checked_against_its_own_assignment() {
    let env = start().await;
    let mut old = assignment();
    old.networks.push(net("remote-lan", "192.0.2.1/24", None, &[]));
    env.assign(&old, 3600).await;
    let edge = Arc::clone(env.edge());
    let mut cfg = config(&env.up, None);
    cfg["upstreams"]["remote"] = json!({"protocol": "udp", "ip": "192.0.2.1", "port": 53});
    let (id, _, m) = env.publish(&assignment(), 3600, cfg, None);
    assert!(
        wait_until(T, || edge.active().object_id.as_deref() == Some(&m)
            && edge.assignment.held().is_some_and(|h| h.lease.id == id))
        .await,
        "the new config runs with its assignment: {:?}",
        edge.convergence.load().activation
    );
    env.r.shutdown().await;
}

/// A config whose upstream or forward zone leads back to the edge's own listener is refused
/// before it activates: the running config and its assignment keep serving, and the refusal says
/// which upstream and zone loop.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_config_that_loops_back_to_the_edge_never_activates() {
    use Heard::*;
    let env = start().await;
    env.assign(&assignment(), 3600).await;
    let running = env.edge().active().object_id.clone();
    let port = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut cfg = config(&env.up, None);
    cfg["listeners"] = json!([
        {"id": "lan-dns", "proto": "dns", "bind": "127.0.0.1:0"},
        {"id": "own", "proto": "dns", "bind": format!("0.0.0.0:{port}")},
    ]);
    cfg["upstreams"]["self"] = json!({"protocol": "udp", "ip": "127.0.0.1", "port": port});
    cfg["upstream_groups"]["loop"] = json!({"upstreams": ["self"], "strategy": "failover"});
    cfg["forward_zones"] = json!({"corp": {"zone": "corp.example", "group": "loop"}});
    cfg["profiles"]["home"]["forward_zones"] = json!(["corp"]);
    let held = env.edge().assignment.held().unwrap();
    cfg["assignment"] = serde_json::to_value(&held.lease).unwrap();
    let m = env.core.set_config(&cfg);
    env.core.changed(&m);
    let edge = Arc::clone(env.edge());
    let mut reason = String::new();
    assert!(
        wait_until(T, || {
            let st = edge.convergence.load();
            let f = st.activation.as_ref().and_then(|a| a.failure.as_ref());
            if let Some(f) = f.filter(|f| f.stage == "resolver loop") {
                reason = f.reason.to_string();
                true
            } else {
                false
            }
        })
        .await,
        "refused before activation"
    );
    assert!(reason.contains("upstream \"self\""), "{reason}");
    assert!(reason.contains("forward zone \"corp\""), "{reason}");
    assert_eq!(edge.active().object_id, running, "the running config stays");
    assert_eq!(
        env.ask("192.168.10.5", Some(LAN), Proto::Udp, None, "still.example")
            .await,
        Answered
    );
    env.r.shutdown().await;
}

/// The gateway's own DNS answers never enter client firewall sets or trigger client
/// `confirm_before_answer`, even when the gateway's tag profile has `firewall.add_entries`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gateways_own_answers_never_enter_client_firewall_sets() {
    use Heard::*;
    let h = helperkit::start();
    let me = rustix::process::geteuid().as_raw();
    let env = start_at(
        json!({"gateway_origin": {"trusted": [{"uid": me}], "resolver_ports": [1]}}),
        Some(&h.path),
    )
    .await;
    let edge = Arc::clone(env.edge());
    edge.dns.interfaces.set(table());
    let mut cfg = config(&env.up, None);
    cfg["unifi"]["networks"] = json!([{
        "network": "lan",
        "destination": "enforce",
        "add_entries": true,
        "granularity": "per_device",
        "confirm_before_answer": true
    }]);
    cfg["firewall"] = json!({"ack_wait_ms": 1000});
    let (id, _, m) = env.publish(&assignment(), 3600, cfg, None);
    assert!(
        wait_until(T, || edge.active().object_id.as_deref() == Some(m.as_str())
            && edge.assignment.held().is_some_and(|x| x.lease.id == id))
        .await
    );
    env.bundles();
    assert!(
        wait_until(T, || edge.dns.hooks.firewall.load().enabled()
            && edge.fw.view().modes.contains_key("br10")
            && edge.fw.state.load().rules_ok
            && h.shared.snapshot().rules_ok
            && h.b.st().sets.contains_key("picket4-br10"))
        .await
    );

    // Client enforcement still writes to client sets.
    assert_eq!(
        env.ask("192.168.10.5", Some(LAN), Proto::Udp, None, "client.example")
            .await,
        Answered
    );
    assert!(
        wait_until(T, || h.has("picket4-br10", Some("192.168.10.5"), "93.184.216.34")).await,
        "client answer opens client set: {:?}",
        h.members("picket4-br10")
    );

    // The gateway's own answer succeeds without touching client sets.
    let (_s, peer, ours) = Sender::open("127.0.0.1", Proto::Udp);
    assert_eq!(
        env.ask_at(peer, Some(ours), None, Proto::Udp, None, "gw.alt.example")
            .await,
        Answered
    );
    let r = env.record("q", "gw.alt.example").await;
    assert_eq!(r["profile"], "infra", "{r}");
    let gw_ip: IpAddr = "93.184.216.35".parse().unwrap();
    let lo_ip: IpAddr = "127.0.0.1".parse().unwrap();
    assert!(
        !h.members("picket4-br10")
            .iter()
            .any(|(src, dst, _)| *src == lo_ip || *dst == Some(gw_ip) || *src == gw_ip),
        "gateway answer leaked into client set: {:?}",
        h.members("picket4-br10")
    );
    assert!(
        h.members("picket-g4").is_empty(),
        "gateway answer leaked into global set: {:?}",
        h.members("picket-g4")
    );
    env.r.shutdown().await;
}

fn links_tuning(d: &Dirs, helper: &helperkit::Helper) -> Tuning {
    let mut t = tuning(d);
    t.firewall.socket = helper.path.clone();
    t.interfaces = Some(picket_edge::dns::interfaces::Interfaces::simulated(table()));
    t.neighbours.as_ref().unwrap().apply_on(&[(
        Change::Upsert {
            ip: "192.168.10.5".parse().unwrap(),
            mac: mac(1),
        },
        LAN,
    )]);
    t
}

/// The edge of `d` on [`table`]'s links, its helper at `helper`.
async fn start_on_links(d: &Dirs, helper: &helperkit::Helper) -> Running {
    start_service(d, links_tuning(d, helper)).await
}

/// A supervised allow recheck must be gone before shutdown makes a valid lease refuse.
#[tokio::test]
async fn shutdown_cancels_rechecks_before_stopping_lease_judgements() {
    use picket_edge::assignment::have;
    use picket_edge::supervisor::Kind;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::Notify;

    struct OnCancel(Arc<Edge>, Arc<AtomicBool>);
    impl Drop for OnCancel {
        fn drop(&mut self) {
            self.1.store(have(&self.0).is_some(), Ordering::Relaxed);
        }
    }

    let env = start().await;
    env.assign(&assignment(), 3600).await;
    let edge = Arc::clone(env.edge());
    let started = Arc::new(Notify::new());
    let ready = Arc::clone(&started);
    let e = Arc::clone(&edge);
    let valid_at_cancel = Arc::new(AtomicBool::new(false));
    let observed = Arc::clone(&valid_at_cancel);
    edge.supervisor.spawn("lease-check", Kind::Background, move || {
        let guard = OnCancel(Arc::clone(&e), Arc::clone(&observed));
        let ready = Arc::clone(&ready);
        async move {
            let _guard = guard;
            ready.notify_one();
            std::future::pending().await
        }
    });
    tokio::time::timeout(T, started.notified()).await.unwrap();
    // Leave no listener for shutdown to await before it stores the lease clock floor.
    edge.dns.listeners.stop_all().await;
    env.r.shutdown().await;
    assert!(
        valid_at_cancel.load(Ordering::Relaxed),
        "lease still valid at cancellation"
    );
    assert!(have(&edge).is_none(), "lease refused after shutdown");
}

/// A restarted edge asks its helper for the same rules at once (#746): the jumps of a network in
/// Enforce are never taken out, its set is never emptied, and what a DNS answer and a temporary
/// IP allow opened before the restart stays open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_keeps_an_enforced_network_and_what_it_opened() {
    const DST: &str = "93.184.216.34";
    const ALLOWED: &str = "203.0.113.9";
    let h = helperkit::start();
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let mut cfg = config(&up, None);
    cfg["profiles"]["kids"]["temporary_allows"]["ips"] = true.into();
    cfg["unifi"]["networks"] = json!([{"network": "lan", "destination": "enforce"}]);
    let r = start_on_links(&d, &h).await;
    let env = Env { core, up, _d: d, r };
    let (_, _, m) = env.publish(&assignment(), 3600, cfg, None);
    let enforcing = |edge: &Arc<Edge>| {
        edge.fw.view().active
            && edge.fw.view().modes.contains_key("br10")
            && edge.fw.state.load().rules_ok
            && edge.assignment.held().is_some()
    };
    let edge = Arc::clone(env.edge());
    assert!(
        wait_until(2 * T, || edge.active().object_id.as_deref() == Some(m.as_str())
            && enforcing(&edge))
        .await,
        "the network is in Enforce"
    );
    env.bundles();
    assert_eq!(
        env.ask("192.168.10.5", Some(LAN), Proto::Udp, None, "open.example")
            .await,
        Heard::Answered
    );
    let rt = edge.active().dns.clone().unwrap();
    edge.bypass
        .change(
            &edge,
            &rt,
            &DeviceKey::Mac(mac(1)),
            ("192.168.10.5".parse().unwrap(), Some(LAN)),
            vec![AllowEntry {
                block_id: None,
                ip: Some(ALLOWED.parse().unwrap()),
                allow_id: None,
                expires_at: jiff::Timestamp::now().as_second() + 3600,
                subdomains: None,
            }],
            false,
            "extension",
        )
        .await
        .unwrap();
    let open = || {
        [DST, ALLOWED]
            .iter()
            .all(|dst| h.has("picket4-br10", Some("192.168.10.5"), dst))
    };
    assert!(wait_until(T, open).await, "{:?}", h.members("picket4-br10"));
    let chains = h.b.table(Family::V4, TableName::Filter).render("filter", false);
    assert!(
        chains.contains("br10") && chains.contains("picket4-br10"),
        "{chains}"
    );
    drop((edge, rt));
    let Env {
        core: _core, _d, r, ..
    } = env;
    assert!(wait_until(T, || r.edge.state.get().unifi_assignment.is_some()).await);
    r.shutdown().await;

    let before = {
        let st = h.b.st();
        (st.created.len(), st.restores.len())
    };
    let r = start_on_links(&_d, &h).await;
    assert!(wait_until(2 * T, || enforcing(&r.edge)).await, "in Enforce again");
    let key = |dst: &str| picket_edge::firewall::shadow::FwKey {
        set: picket_edge::firewall::shadow::SetId::pair(true),
        src: Some("192.168.10.5".parse().unwrap()),
        dst: dst.parse().unwrap(),
        ingress: picket_api::helper::IfName::new("br10"),
    };
    assert!(
        wait_until(T, || r.edge.fw.holds_allow(&mac_text(1), &key(ALLOWED))).await,
        "the allow is the device's again"
    );
    assert!(
        r.edge.fw.live_exp(&key(DST)).is_some(),
        "the edge knows the grant"
    );
    assert!(open(), "{:?}", h.members("picket4-br10"));
    let after = {
        let st = h.b.st();
        (st.created.len(), st.restores.len())
    };
    assert_eq!(after, before, "no set was made again and no rule changed");
    r.shutdown().await;
}

/// An edge whose assignment core withdraws closes its networks (#2413), also on a disk that takes neither
/// writes nor deletions. DNS refuses, UniFi's block refuses every destination again, those a
/// lookup had opened too, and the helper goes on rejecting IPv6 DNS. A config without a profile for
/// the network ends that, and one that gives it a profile again brings the reject back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_edge_that_loses_its_assignment_closes_its_networks() {
    let h = helperkit::start();
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let mut tune = links_tuning(&d, &h);
    // The config's listener is on every address, as core gives it; the test's is on a free port.
    let bind = "127.0.0.1:0".parse().unwrap();
    tune.dns.binds.insert("lan-dns", bind);
    let r = start_service(&d, tune).await;
    let env = Env { core, up, _d: d, r };
    let edge = Arc::clone(env.edge());
    let cfg = |n: u32, profile: bool| {
        let mut c = config(&env.up, None);
        c["listeners"][0]["bind"] = "[::]:5335".into();
        c["logging"]["spool_after_s"] = n.into();
        let lan = json!({"network": "lan", "destination": "enforce", "redirect": true});
        c["unifi"]["networks"] = if profile { json!([lan]) } else { json!([]) };
        c
    };
    let site = |n: u8| {
        let mut a = assignment();
        a.clients.push(client(100 + n, &["kids"]));
        a
    };
    // What the helper has in a table, by the chain it jumps to.
    let jumps = |f, to: &str| {
        let table = h.b.table(f, TableName::Filter).render("filter", false);
        let to = format!(" -j {to}");
        let lines = table.lines().filter(|l| l.ends_with(&to));
        lines.map(str::to_owned).collect::<Vec<_>>()
    };
    let opens = || [Family::V4, Family::V6].map(|f| jumps(f, "PICKET-FWD").len());
    let rejects = || jumps(Family::V6, "PICKET-DNS6");
    let live = async |m: &str| {
        let applied = |a: &picket_api::session::ActivationStatus| {
            a.target.as_deref() == Some(m) && a.state == picket_api::session::ActivationState::Applied
        };
        let done = || edge.convergence.load().activation.as_ref().is_some_and(applied);
        assert!(wait_until(T, done).await, "live, its firewall rules asked for");
    };
    let served = async |m: &str| {
        live(m).await;
        assert!(
            wait_until(T, || edge.assignment.held().is_some() && {
                let st = edge.fw.state.load();
                st.connected && st.apply_error.is_none()
            })
            .await
        );
        env.bundles();
        assert_eq!(ask_lan(&env, "open.example").await, Heard::Answered);
    };
    on_lan(&edge);
    let (_, _, m) = env.publish(&site(0), 3600, cfg(1, true), None);
    served(&m).await;
    let open = || h.has("picket4-br10", Some("192.168.10.5"), "93.184.216.34");
    assert!(wait_until(T, open).await);
    let (opened, rejected) = (opens(), rejects());
    assert_eq!(opened, [1, 1]);
    assert!(
        rejected
            .iter()
            .any(|l| l.contains("-i br10 -p udp") && l.contains("--dport 53 ")),
        "{rejected:?}"
    );
    // What refuses a destination no rule of the helper lets through.
    let block = h.b.table(Family::V4, TableName::Filter).render("filter", false);
    assert!(block.contains("Block All\" -j REJECT"), "{block}");

    let assignments = |mode: u32| {
        let dir = picket_edge::assignment::dir(&edge.layout);
        std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(mode)).unwrap();
    };
    for (n, way) in (1u8..).zip(["healthy disk", "disk that takes nothing"]) {
        let blocked = (n == 2).then(|| {
            assignments(0o500);
            crate::support::block_state_writes(&edge)
        });
        let m = env.core.set_config(&cfg(1 + u32::from(n), true));
        env.core.changed(&m);
        live(&m).await;
        assert!(
            wait_until(T, || edge.assignment.held().is_none()).await,
            "{way}: lost"
        );
        assert_eq!(ask_lan(&env, "open.example").await, Heard::Refused, "{way}");
        // Nothing is let through any more.
        assert!(wait_until(T, || opens() == [0, 0]).await, "{way}: {:?}", opens());
        assert_eq!(rejects(), rejected, "{way}: IPv6 DNS stays rejected");
        if let Some(path) = blocked {
            std::fs::remove_dir(path).unwrap();
            assignments(0o700);
        }
        // Another assignment: it serves again, by the same rules.
        let (_, _, m) = env.publish(&site(10 + n), 3600, cfg(10 + u32::from(n), true), None);
        served(&m).await;
        assert_eq!(
            (opens(), rejects()),
            (opened, rejected.clone()),
            "{way}: and after"
        );
    }

    // An administrator takes the network's profile away while there is no assignment, and gives it
    // one again.
    let m = env.core.set_config(&cfg(30, true));
    env.core.changed(&m);
    live(&m).await;
    assert!(wait_until(T, || edge.assignment.held().is_none()).await);
    assert!(wait_until(T, || opens() == [0, 0]).await, "{:?}", opens());
    assert_eq!(rejects(), rejected);
    let m = env.core.set_config(&cfg(31, false));
    env.core.changed(&m);
    live(&m).await;
    assert!(wait_until(T, || rejects().is_empty()).await, "{:?}", rejects());
    let m = env.core.set_config(&cfg(32, true));
    env.core.changed(&m);
    live(&m).await;
    assert!(wait_until(T, || rejects() == rejected).await, "{:?}", rejects());
    assert_eq!(opens(), [0, 0]);
    drop(edge);
    env.r.shutdown().await;
}

/// A client whose conflicting groups span queries on multiple networks produces one device-scoped
/// warning whose detail does not pin the conflict to whichever network queried first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shared_conflict_across_networks_keeps_device_scoped_warning() {
    use Heard::*;
    let env = start().await;
    let edge = Arc::clone(env.edge());
    env.assign(&assignment(), 3600).await;
    // Register the same conflicting MAC (`mac(3)`) on both LAN and IOT.
    edge.neighbours.replace_on(&[
        ("192.168.10.7".parse().unwrap(), mac(3), LAN),
        ("192.168.20.7".parse().unwrap(), mac(3), IOT),
    ]);
    assert_eq!(
        env.ask(
            "192.168.10.7",
            Some(LAN),
            Proto::Udp,
            None,
            "lan-conflict.example"
        )
        .await,
        Refused
    );
    assert_eq!(
        env.ask(
            "192.168.20.7",
            Some(IOT),
            Proto::Udp,
            None,
            "iot-conflict.example"
        )
        .await,
        Refused
    );
    let key = format!("group:{}", mac_text(3));
    let conflicts: Vec<_> = edge
        .conditions
        .snapshot()
        .into_iter()
        .filter(|c| c.kind == CONFLICT)
        .collect();
    assert_eq!(
        conflicts.len(),
        1,
        "one site-wide warning per conflicting MAC: {conflicts:?}"
    );
    assert_eq!(conflicts[0].key.as_deref(), Some(key.as_str()));
    let detail = conflicts[0].detail.as_ref().expect("conflict detail");
    assert!(
        detail.get("network").is_none(),
        "conflict detail must not claim only the first network: {detail}"
    );
    assert_eq!(detail["profiles"], json!(["adults", "kids"]));
    env.r.shutdown().await;
}

/// Startup loop detection waits for the first usable interface inventory before loading from
/// disk, and `Interfaces::first_read` resolves as soon as the first table arrives.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn startup_loop_detection_waits_for_first_interface_inventory() {
    let ifs = picket_edge::dns::interfaces::Interfaces::new();
    assert!(!ifs.has_inventory());
    assert!(!ifs.first_read(Duration::from_millis(20)).await);
    let bg = Arc::clone(&ifs);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(20)).await;
        bg.set(table());
    });
    assert!(ifs.first_read(Duration::from_secs(2)).await);
    assert!(ifs.has_inventory());

    // A transient failed refresh does not abort `first_read` early: it keeps waiting within the
    // budget until a fresh complete table arrives.
    let retry_ifs = picket_edge::dns::interfaces::Interfaces::new();
    let bg_retry = Arc::clone(&retry_ifs);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(20)).await;
        bg_retry.mark_unavailable();
        tokio::time::sleep(Duration::from_millis(30)).await;
        bg_retry.set(table());
    });
    assert!(retry_ifs.first_read(Duration::from_secs(2)).await);
    assert!(retry_ifs.has_inventory());

    // A normal start with default host `Interfaces::new()` spawns `dns-interfaces` before
    // `start_from_disk`, so the first interface inventory is ready by the time `start` returns.
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    core.set_config(&json!({}));
    let r = start_service(&d, Tuning::default()).await;
    assert!(
        r.edge.dns.interfaces.has_inventory(),
        "dns-interfaces must populate interface inventory during startup"
    );
    r.shutdown().await;
}

/// A failed interface refresh (`mark_unavailable`) wakes `network_dns::run`, invalidates ingress,
/// and clears stale proven targets instead of leaving earlier ingress targets in place.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_interface_refresh_clears_stale_proven_targets() {
    let h = helperkit::start();
    let up = FakeUpstream::plain(ok_upstream()).await;
    let core = MockCore::start().await;
    let d = dirs();
    write_edge_json(&d.config, Some(&core), json!({}));
    let mut cfg = config(&up, None);
    cfg["unifi"]["networks"] = json!([{
        "network": "lan",
        "redirect": true,
        "destination": "off"
    }]);
    let r = start_on_links(&d, &h).await;
    let env = Env { core, up, _d: d, r };
    let edge = Arc::clone(env.edge());
    env.assign_with(&assignment(), 3600, cfg).await;
    // Wait for config_active + refresh_ingress to resolve `lan` on a fresh interface table.
    assert!(
        wait_until(T, || {
            let ing = edge.fw.ingress();
            edge.fw.view().active && !ing.stale && ing.networks.get("lan").is_some_and(Result::is_ok)
        })
        .await,
        "lan ingress must resolve on the fresh interface table"
    );

    // Wait for `network_dns::run`'s initial activation-triggered probe pass to complete before
    // seeding the target, so an earlier pass cannot race and overwrite our seeded target.
    let sentinel: std::net::SocketAddr = "192.0.2.1:5353".parse().unwrap();
    edge.dns
        .listeners
        .set_proven_targets(std::collections::BTreeSet::from([sentinel]));
    edge.dns.listeners.probe.notify_one();
    assert!(
        wait_until(T, || edge.dns.listeners.proven_targets().is_empty()).await,
        "initial network_dns probe pass must settle before seeding the failure test target"
    );

    // Seed a proven target, then mark interfaces unavailable and verify the live `network_dns`
    // loop wakes up, marks ingress stale, and clears proven targets without a manual step call.
    let target: std::net::SocketAddr = "192.168.10.1:5335".parse().unwrap();
    edge.dns
        .listeners
        .set_proven_targets(std::collections::BTreeSet::from([target]));
    assert!(!edge.dns.listeners.proven_targets().is_empty());

    edge.dns.interfaces.mark_unavailable();
    assert!(
        wait_until(T, || {
            edge.fw.ingress().stale && edge.dns.listeners.proven_targets().is_empty()
        })
        .await,
        "failed interface refresh must mark ingress stale and clear proven targets"
    );
    env.r.shutdown().await;
}

/// When a renewed assignment lease and a `granted_allows` request arrive in the same manifest
/// after the previous lease expired, convergence applies the assignment before running requests
/// so the grant is made rather than refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn granted_allow_arriving_with_renewed_lease_is_made_not_refused() {
    use picket_api::edge_config::GRANT_MADE;
    use picket_api::session::condition_kind::UNIFI_ASSIGNMENT;

    let env = start().await;
    let edge = Arc::clone(env.edge());
    edge.dns.interfaces.set(table());
    let src: IpAddr = "192.168.10.5".parse().unwrap();
    edge.neighbours.replace_on(&[(src, mac(1), LAN)]);

    // 1. Install a valid assignment, then expire its lease so `unifi_assignment: expired` is raised.
    let mut cfg = config(&env.up, None);
    cfg["profiles"]["kids"]["temporary_allows"] = json!({"self_service": true, "max_duration": "1h"});
    let a = assignment();
    env.assign_with(&a, 3600, cfg.clone()).await;
    let (_, _, m1) = env.publish(&a, -1, cfg.clone(), None);
    assert!(
        wait_until(T, || {
            edge.active().object_id.as_deref() == Some(m1.as_str())
                && edge.conditions.is_set(UNIFI_ASSIGNMENT, Some("expired"))
        })
        .await,
        "expired assignment observed: {:?}",
        edge.conditions.snapshot()
    );

    // 2. Publish a single manifest containing BOTH a renewed lease AND a granted_allow.
    let now = jiff::Timestamp::now().as_second();
    cfg["granted_allows"] = json!([{
        "id": "g-renewed00001",
        "source_addr": src.to_string(),
        "link": LAN,
        "device": picket_edge::neighbours::format_mac(&mac(1)),
        "target": "allowed.example",
        "subdomains": false,
        "profile": "kids",
        "block_time": now - 5,
        "expires_at": now + 1800,
        "duration_s": 1800
    }]);
    let (_, _, m2) = env.publish(&a, 3600, cfg, None);
    assert!(
        wait_until(T, || {
            edge.active().object_id.as_deref() == Some(m2.as_str())
                && edge
                    .state
                    .get()
                    .applied
                    .grants
                    .get("g-renewed00001")
                    .map(String::as_str)
                    == Some(GRANT_MADE)
        })
        .await,
        "grant must be made once renewed assignment is applied first: {:?}",
        edge.state.get().applied.grants
    );
    assert!(
        edge.allows
            .list()
            .iter()
            .any(|x| x.allow_id == "g-renewed00001" && x.target == "allowed.example")
    );
    env.r.shutdown().await;
}

async fn serve_keeping_table(
    edge: &Edge,
    client: SocketAddr,
    ingress: Option<u32>,
    proto: Proto,
    name: &str,
) -> Heard {
    let out = serve_raw(edge, client, None, ingress, proto, None, name, 1, false).await;
    classify_heard(out, proto, name)
}

/// A known MAC arriving on an unknown ingress (new VLAN) reaches `UnknownNetwork` and requests a
/// rate-limited on-demand interface refresh instead of waiting for the 30 s periodic read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unknown_network_for_known_mac_requests_rate_limited_interface_refresh() {
    let env = start().await;
    let mut a = assignment();
    a.networks[1].profile = Some("kids".into());
    env.assign(&a, 3600).await;
    let edge = env.edge();
    assert!(
        wait_until(T, || edge.dns.interfaces.report().is_some()).await,
        "initial interface dump completes"
    );
    let mut complete = edge.dns.interfaces.subscribe_complete_inventory();
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    // Table currently knows only LAN (br10), not a newly added VLAN on link 999.
    edge.dns.interfaces.set(Table {
        names: HashMap::from([(LAN, "br10".into())]),
        addrs: HashMap::from([(ip("192.168.10.1"), LAN)]),
        nets: vec![("192.168.10.1/24".parse().unwrap(), LAN)],
        ..Default::default()
    });
    edge.neighbours.replace_on(&[
        (ip("198.51.100.5"), mac(1), 999),
        (ip("192.168.20.5"), mac(1), IOT),
    ]);
    // Wait past the 2 s on-demand rate limit after `set()` updated `last_attempt_ms`
    // (still ~28 s ahead of the 30 s periodic refresh).
    tokio::time::sleep(Duration::from_millis(2200)).await;
    complete.mark_unchanged();

    // Known MAC on unknown ingress link -> UnknownNetwork -> triggers on-demand refresh immediately.
    let c999 = SocketAddr::new(ip("198.51.100.5"), 53_000);
    assert_eq!(
        serve_keeping_table(edge, c999, Some(999), Proto::Udp, "newvlan.example").await,
        Heard::Refused
    );
    assert_eq!(
        env.record("q", "newvlan.example").await["refusal"],
        "unknown_network"
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(3), complete.changed())
            .await
            .is_ok(),
        "UnknownNetwork must trigger an on-demand interface refresh before the 30 s periodic tick"
    );

    // A second miss immediately after is rate-limited (no immediate back-to-back dump).
    edge.dns.interfaces.set(Table {
        names: HashMap::from([(LAN, "br10".into())]),
        addrs: HashMap::from([(ip("192.168.10.1"), LAN)]),
        nets: vec![("192.168.10.1/24".parse().unwrap(), LAN)],
        ..Default::default()
    });
    complete.mark_unchanged();
    assert_eq!(
        serve_keeping_table(edge, c999, Some(999), Proto::Udp, "newvlan2.example").await,
        Heard::Refused
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(400), complete.changed())
            .await
            .is_err(),
        "on-demand refresh must remain rate-limited"
    );

    // Once the refreshed table includes the new VLAN (IOT / br20), the client resolves cleanly.
    edge.dns.interfaces.set(table());
    let c20 = SocketAddr::new(ip("192.168.20.5"), 53_000);
    assert_eq!(
        serve_keeping_table(edge, c20, Some(IOT), Proto::Udp, "vlan-ready.example").await,
        Heard::Answered
    );
    assert_eq!(env.record("q", "vlan-ready.example").await["profile"], "kids");
    env.r.shutdown().await;
}

/// A client's IPv6 link-local address on another VLAN is not mistaken for the edge's own same
/// link-local address on `br10`, and `explain` accepts the ingress link via `%zone` or `--interface`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ipv6_link_local_ownership_is_scoped_and_explain_accepts_ingress() {
    let env = start().await;
    let mut a = assignment();
    a.networks[1].profile = Some("kids".into());
    env.assign(&a, 3600).await;
    let edge = Arc::clone(env.edge());
    let v6_ll: std::net::Ipv6Addr = "fe80::1".parse().unwrap();

    // Edge owns fe80::1 on br10 (LAN) and br30 (30), NOT on br20 (IOT).
    let mut t = table();
    t.names.insert(30, "br30".into());
    t.addrs.insert(IpAddr::V6(v6_ll), LAN);
    t.link_local_links
        .insert(v6_ll, std::collections::HashSet::from([LAN, 30]));
    edge.dns.interfaces.set(t);
    // Client with MAC 2 (home profile) uses fe80::1 on br20 (IOT).
    edge.neighbours.replace_on(&[(IpAddr::V6(v6_ll), mac(2), IOT)]);
    let client_unscoped = SocketAddr::new(IpAddr::V6(v6_ll), 53_000);

    // UDP query from fe80::1 arriving on br20 is identified as client mac(2), not the edge.
    assert_eq!(
        serve_keeping_table(&edge, client_unscoped, Some(IOT), Proto::Udp, "ll-udp.example").await,
        Heard::Answered
    );
    let rec = env.record("q", "ll-udp.example").await;
    assert_eq!(rec["profile"], "home");
    assert_eq!(rec["network"], "iot");

    // Scoped stream peer (fe80::1 on br20) extracts ingress via peer_ingress and also succeeds.
    let scoped = SocketAddr::V6(std::net::SocketAddrV6::new(v6_ll, 53_000, 0, IOT));
    assert_eq!(picket_edge::dns::assigned::peer_ingress(&scoped), Some(IOT));
    assert_eq!(
        serve_keeping_table(&edge, scoped, Some(IOT), Proto::Dot, "ll-dot.example").await,
        Heard::Answered
    );
    assert_eq!(env.record("q", "ll-dot.example").await["profile"], "home");

    // On br10 (where the edge owns fe80::1) and without ingress scope, fe80::1 stays local
    // (fail closed without gateway origin proof).
    assert_eq!(
        serve_keeping_table(&edge, client_unscoped, Some(LAN), Proto::Udp, "ll-own.example").await,
        Heard::Refused
    );
    assert_eq!(
        env.record("q", "ll-own.example").await["refusal"],
        "gateway_unverified"
    );
    // Over DoT with no profile named, a refused query closes the connection (and logs gateway_unverified).
    assert_eq!(
        serve_keeping_table(&edge, client_unscoped, None, Proto::Dot, "ll-unscoped.example").await,
        Heard::Closed
    );
    assert_eq!(
        env.record("q", "ll-unscoped.example").await["refusal"],
        "gateway_unverified"
    );

    // `explain` without ingress fails closed; with %br20, its index, or interface: "br20" it resolves.
    let unscoped = picket_edge::dns::explain::explain(
        Arc::clone(&edge),
        json!({"name": "example.com", "client": "fe80::1"}),
    )
    .await
    .unwrap();
    assert_eq!(unscoped["decision"], "refused");
    assert_eq!(unscoped["refusal"], "gateway_unverified");

    for args in [
        json!({"name": "example.com", "client": "fe80::1%br20"}),
        json!({"name": "example.com", "client": format!("fe80::1%{IOT}")}),
        json!({"name": "example.com", "client": "fe80::1", "interface": "br20"}),
        json!({"name": "example.com", "client": "fe80::1", "interface": IOT.to_string()}),
        json!({"name": "example.com", "client": "fe80::1%br20", "interface": "br20"}),
    ] {
        let ex = picket_edge::dns::explain::explain(Arc::clone(&edge), args.clone())
            .await
            .unwrap_or_else(|e| panic!("explain {args} failed: {e:?}"));
        assert_eq!(ex["profile"], "home", "{args} -> {ex}");
        assert_eq!(ex["network"], "iot", "{args} -> {ex}");
        assert_eq!(ex["ingress"], IOT, "{args} -> {ex}");
        assert_eq!(ex["interface"], "br20", "{args} -> {ex}");
    }

    let own_ex = picket_edge::dns::explain::explain(
        Arc::clone(&edge),
        json!({"name": "example.com", "client": "fe80::1%br10"}),
    )
    .await
    .unwrap();
    assert_eq!(own_ex["decision"], "refused");
    assert_eq!(own_ex["refusal"], "gateway_unverified");

    // Bad ingress arguments are rejected with bad_args.
    for bad in [
        json!({"name": "example.com", "client": "192.168.10.5%br10"}),
        json!({"name": "example.com", "client": "fe80::1%"}),
        json!({"name": "example.com", "client": "fe80::1%no-such-if"}),
        json!({"name": "example.com", "client": "fe80::1%999"}),
        json!({"name": "example.com", "client": "fe80::1", "interface": "no-such-if"}),
        json!({"name": "example.com", "client": "fe80::1", "interface": "999"}),
        json!({"name": "example.com", "client": "fe80::1", "interface": "0"}),
        json!({"name": "example.com", "client": "fe80::1%br10", "interface": "br20"}),
    ] {
        let err = picket_edge::dns::explain::explain(Arc::clone(&edge), bad.clone())
            .await
            .expect_err(&format!("expected bad_args for {bad}"));
        assert_eq!(err.code, "bad_args", "{bad} -> {err:?}");
    }

    env.r.shutdown().await;
}

/// The clock was ahead for a moment, and the edge has no controller read of this boot for its assignment:
/// it reads the controller as soon as the clock is right, not when the next read is due.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_clock_put_right_has_the_controller_read_at_once() {
    use picket_edge::assignment::Now;
    use picket_unifi::testkit::{KEY, Server, Site};

    let site = Site {
        id: "s1".into(),
        name: "default".into(),
        role: "admin".into(),
        ..Default::default()
    };
    let controller = Server::start(vec![site], Duration::ZERO).await;
    let env = start().await;
    let env = env
        .restart_with(
            |_| {},
            |d| {
                let mut t = tuning(d);
                t.controller.tick = Duration::from_millis(50);
                t.controller.min_gap = Duration::from_millis(50);
                t
            },
        )
        .await;
    let edge = Arc::clone(env.edge());
    edge.neighbours
        .replace_on(&[("192.168.10.5".parse().unwrap(), mac(1), LAN)]);
    assert!(wait_until(T, || env.core.edge_secrets_key().is_some()).await);
    // A new session asks for a read as well: this one is there before the controller is.
    assert!(
        wait_until(T, || edge.session.load().state
            == picket_edge::edge::CoreState::Connected)
        .await
    );
    let sealed = env
        .core
        .seal_secrets(&env.core.edge_secrets_key().unwrap(), &[("unifi_key", "r1", KEY)]);
    let mut cfg = config(&env.up, None);
    cfg["secrets"] = json!({"id": sealed});
    cfg["unifi"]["controller"] = json!({
        "generation": "g1", "url": controller.url(), "api_key": "${secret:unifi_key}",
        "api_key_revision": "r1", "refresh_s": 3600,
        "pin_sha256": controller.leaf_sha256.iter().map(|b| format!("{b:02x}")).collect::<String>(),
    });
    // Its lease names no read of this boot, as one from before a reboot.
    env.assign_with(&assignment(), 3600, cfg).await;
    let ask = || env.ask("192.168.10.5", Some(LAN), Proto::Udp, None, "time.example");
    let reads = || {
        env.core
            .with(|s| s.inventories.iter().filter(|i| i.complete).count())
    };
    assert!(wait_until(T, || reads() > 0).await);
    assert_eq!(ask().await, Heard::Answered);

    let before = reads();
    // What a query judges by a clock that is two days ahead.
    let now = Now::read();
    let ahead = Now {
        wall: now.wall + 2 * 86_400,
        ..now
    };
    assert!(edge.assignment.usable_in(&edge.active(), true, ahead).is_err());
    assert_eq!(ask().await, Heard::Refused);
    // Its time servers put it right.
    edge.clock.set(false);
    edge.clock.set(true);
    assert!(
        wait_until(T, || reads() > before).await,
        "no read before the next one due"
    );
    env.r.shutdown().await;
}

/// The edge's half of #1870: with its assignment expired it refuses DNS while core refuses its
/// reads for core's unsynchronised clock, which it logs once however often it retries. Once core
/// takes a read and issues the assignment again, DNS is answered.
///
/// On one thread, so the log lines of the edge's tasks reach this test's subscriber.
#[tokio::test]
async fn dns_returns_once_core_takes_a_read_it_refused_for_its_clock() {
    use picket_unifi::testkit::{KEY, Server, Site};

    let lines = Lines::default();
    let l = lines.clone();
    let _log = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .with_writer(move || l.clone())
            .finish(),
    );
    let warnings = || lines.containing("core's clock isn't synchronised").len();
    let controller = Server::start(
        vec![Site {
            id: "s1".into(),
            name: "default".into(),
            role: "admin".into(),
            ..Default::default()
        }],
        Duration::ZERO,
    )
    .await;
    let env = start().await;
    let env = env
        .restart_with(
            |_| {},
            |d| {
                let mut t = tuning(d);
                t.controller.tick = Duration::from_millis(50);
                t.controller.min_gap = Duration::from_millis(50);
                t.controller.retry = Duration::from_millis(50);
                t
            },
        )
        .await;
    let edge = Arc::clone(env.edge());
    edge.neighbours
        .replace_on(&[("192.168.10.5".parse().unwrap(), mac(1), LAN)]);
    assert!(wait_until(T, || env.core.edge_secrets_key().is_some()).await);
    let sealed = env
        .core
        .seal_secrets(&env.core.edge_secrets_key().unwrap(), &[("unifi_key", "r1", KEY)]);
    let mut cfg = config(&env.up, None);
    cfg["secrets"] = json!({"id": sealed});
    cfg["unifi"]["controller"] = json!({
        "generation": "g1", "url": controller.url(), "api_key": "${secret:unifi_key}",
        "api_key_revision": "r1", "refresh_s": 300,
        "pin_sha256": controller.leaf_sha256.iter().map(|b| format!("{b:02x}")).collect::<String>(),
    });

    env.core.with(|s| s.clock_refusals = u32::MAX);
    let a = assignment();
    env.assign_with(&a, -1, cfg.clone()).await;
    let ask = || env.ask("192.168.10.5", Some(LAN), Proto::Udp, None, "time.example");
    let refusals = || u32::MAX - env.core.with(|s| s.clock_refusals);
    assert!(
        wait_until(T, || refusals() >= 3).await,
        "reads are retried: {:?}",
        edge.conditions.snapshot()
    );
    assert_eq!(ask().await, Heard::Refused);
    assert_eq!(warnings(), 1, "said once in {} refusals", refusals());

    env.core.with(|s| s.clock_refusals = 0);
    assert!(wait_until(T, || env.core.with(|s| s.inventories.iter().any(|i| i.complete))).await);
    assert_eq!(ask().await, Heard::Refused, "a read alone extends nothing");
    env.assign_with(&a, 3600, cfg).await;
    assert_eq!(ask().await, Heard::Answered);
    env.r.shutdown().await;
}
