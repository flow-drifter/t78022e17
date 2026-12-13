#![allow(
    dead_code,
    reason = "shared test helpers: each test binary that includes them uses only part"
)]

use std::sync::Arc;

use picket_api::edge_config::FwMode;
use picket_api::helper::{ApplyRequest, ApplyResponse, IfName, InterfaceMode, RedirectCheck};
use picket_edge_helper::engine::Engine;
use picket_edge_helper::fake::FakeBackend;
use picket_edge_helper::iptables::exec::parse_ip_addr_json;
use picket_edge_helper::iptables::{Family, Platform, TableName};
use picket_edge_helper::shared::{Mailbox, Pending, Shared};

pub fn fx(name: &str) -> String {
    let p = format!("{}/../../fixtures/unifi/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
}

pub struct Env {
    pub b: Arc<FakeBackend>,
    pub shared: Arc<Shared>,
    pub e: Engine<FakeBackend>,
    pub events: Arc<Mailbox>,
}

/// A fake gateway with these filter tables, after start-up step 1.
pub fn env(platform: Platform, f4: &str, f6: &str) -> Env {
    env_with(platform, f4, f6, "ip-addr.json")
}

/// The second rendering of the UniFi layouts (`fixtures/unifi/id-tags/`): the same layout in
/// iptables and ip6tables, and that gateway's addresses.
pub fn ids(f: &str) -> Env {
    let f = format!("id-tags/{f}");
    env_with(Platform::Unifi, &f, &f, "id-tags/ip-addr.json")
}

/// UCG-Fiber 6.0.19 layouts reconstructed from issue #254 excerpts (`fixtures/unifi/ucgf-6.0.19/`).
pub fn ucgf(f4: &str, f6: &str) -> Env {
    let f4 = format!("ucgf-6.0.19/{f4}");
    let f6 = format!("ucgf-6.0.19/{f6}");
    env_with(Platform::Unifi, &f4, &f6, "ucgf-6.0.19/ip-addr.json")
}

/// Loads a minimal `ipset save` fixture (`create <name> hash:net family inet|inet6 ...` /
/// `create <name> list:set ...` and `add <name> <member>`) into `FakeBackend`.
pub fn load_ipset_save(b: &FakeBackend, text: &str) {
    use picket_edge_helper::ipset::{Elem, SetFamily, SetType};
    use std::collections::BTreeMap;
    use std::net::IpAddr;

    enum Kind {
        HashNet(SetFamily),
        ListSet,
    }

    let mut kinds: BTreeMap<String, Kind> = BTreeMap::new();
    let mut ip_members: BTreeMap<String, Vec<(Elem, bool)>> = BTreeMap::new();
    let mut list_members: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let toks: Vec<&str> = line.split_whitespace().collect();
        match toks.as_slice() {
            ["create", name, "hash:net", "family", fam, ..] => {
                let family = match *fam {
                    "inet" => SetFamily::Inet,
                    "inet6" => SetFamily::Inet6,
                    other => panic!("unexpected family {other}"),
                };
                kinds.insert((*name).to_string(), Kind::HashNet(family));
                ip_members.entry((*name).to_string()).or_default();
            }
            ["create", name, "list:set", ..] => {
                kinds.insert((*name).to_string(), Kind::ListSet);
                list_members.entry((*name).to_string()).or_default();
            }
            ["add", name, val] => match kinds.get(*name) {
                Some(Kind::ListSet) => {
                    list_members
                        .entry((*name).to_string())
                        .or_default()
                        .push((*val).to_string());
                }
                Some(Kind::HashNet(_)) => {
                    let (addr_s, prefix_s) = val.split_once('/').expect("cidr");
                    let elem = Elem::net(addr_s.parse::<IpAddr>().expect("ip"), prefix_s.parse().unwrap());
                    ip_members
                        .entry((*name).to_string())
                        .or_default()
                        .push((elem, false));
                }
                None => panic!("add for unknown set {name}"),
            },
            _ => panic!("unrecognized ipset save line: {line}"),
        }
    }
    for (name, kind) in kinds {
        match kind {
            Kind::HashNet(fam) => b.put_set(
                &name,
                SetType::HashNet,
                fam,
                ip_members.get(&name).map_or(&[], Vec::as_slice),
            ),
            Kind::ListSet => {
                let refs: Vec<&str> = list_members
                    .get(&name)
                    .map(|v| v.iter().map(String::as_str).collect())
                    .unwrap_or_default();
                b.put_list_set(&name, &refs);
            }
        }
    }
}

fn env_with(platform: Platform, f4: &str, f6: &str, addrs: &str) -> Env {
    let b = Arc::new(FakeBackend::new());
    b.set_table(Family::V4, TableName::Filter, &fx(f4));
    b.set_table(Family::V6, TableName::Filter, &fx(f6));
    b.st().addrs = parse_ip_addr_json(fx(addrs).as_bytes()).unwrap();
    let shared = Shared::new();
    let events = shared.subscribe();
    let mut e = Engine::new(b.clone(), shared.clone(), platform);
    e.startup();
    Env { b, shared, e, events }
}

pub fn unifi(f4: &str) -> Env {
    env(Platform::Unifi, f4, "filter6-block-all-reject.rules")
}

pub fn ifs(list: &[(&str, FwMode)]) -> Vec<InterfaceMode> {
    list.iter()
        .map(|(n, m)| InterfaceMode {
            name: n.to_string(),
            mode: *m,
        })
        .collect()
}

pub fn req(list: &[(&str, FwMode)]) -> ApplyRequest {
    ApplyRequest {
        interfaces: ifs(list),
        redirect: vec![],
    }
}

pub fn lan() -> ApplyRequest {
    req(&[("br0", FwMode::Enforce), ("br10", FwMode::Monitor)])
}

pub fn ifn(s: &str) -> IfName {
    IfName::new(s).unwrap()
}

/// The interfaces [`lan`] gives per-device sets.
pub fn lan_pairs() -> Vec<IfName> {
    vec![ifn("br0"), ifn("br10")]
}

/// The kernel set of `picket4`/`picket6` entries granted on `iface`.
pub fn pair(v4: bool, iface: &str) -> String {
    picket_api::helper::sets::pair_set(v4, &ifn(iface))
}

pub fn redirect(ipv6: bool) -> RedirectCheck {
    RedirectCheck {
        interfaces: vec!["br0".into(), "br10".into()],
        port: 5335,
        addr: None,
        ipv6,
        ipv6_listener: None,
    }
}

impl Env {
    pub fn apply(&mut self, r: &ApplyRequest) -> ApplyResponse {
        self.e.apply(r).expect("valid apply")
    }
    pub fn chain(&self, f: Family, c: &str) -> Vec<String> {
        self.b.rules(f, c)
    }
    pub fn restores(&self) -> usize {
        self.b.st().restores.len()
    }
    pub fn take_events(&self) -> Pending {
        self.events.take()
    }
}

/// Index of the first rule containing `needle`.
pub fn pos(rules: &[String], needle: &str) -> usize {
    rules
        .iter()
        .position(|r| r.contains(needle))
        .unwrap_or_else(|| panic!("{needle} not in {rules:#?}"))
}
