//! UniFi network DNS redirection and destination access on an integrated edge (#729).
//!
//! An integrated edge's config lists network policies by controller network id
//! ([`picket_api::unifi_nat::NetworkPolicy`]); a non-empty list replaces `firewall.interfaces`
//! and `unifi.redirect`, which keep serving standalone edges and integrated edges without one. This module turns them into what the helper
//! enforces and reports what it proved:
//!
//! - **Ingress** ([`ingress`]): a network's interface is the one link holding the gateway
//!   addresses its subnets name in the assignment, from a fresh interface read. A network whose
//!   addresses are on no link, on several, or on a link another policy's network also resolves
//!   to, gets no interface, and nothing is applied for it. A controller location never decides,
//!   and while no fresh read is at hand the last resolution stays (the jumps and IPv6 reject in
//!   force stay in force).
//! - **Helper** ([`apply_parts`]): each resolved network's destination mode becomes its
//!   interface's [`FwMode`]; each network that checks or manages its redirect gets a redirect
//!   check toward the `dns` listener that serves its interface, with an IPv6 redirect or reject
//!   as its policy says. The helper alone decides whether an Enforce network gets an accepting
//!   jump: never without a verified UniFi block.
//! - **Status** ([`status`]): per network and family, what the helper proved on its last pass
//!   (never a remembered result), and the listener a redirect must reach. A missing helper, an
//!   unresolved interface and a failed read are reported as such, never as protection.
//! - **Targets** ([`step`]): a listener is a redirect's target only once it answers there: the
//!   internal test query over UDP and a TCP connection, at the network's gateway address and
//!   the listener's port ([`crate::dns::pipeline::probe_listener`]). Core moves a managed
//!   redirect to a new listener only once the edge reports it, so a redirect never points at a
//!   listener that doesn't work yet.
//! - **Listener replacement** ([`run`]): a redirect's proven port is held
//!   ([`crate::dns::listeners::ListenerManager::hold_ports`]), so a `dns` listener a new config
//!   moves keeps serving its old port until the helper proves every redirect reaches the new one.
//!   The held ports and the listeners kept on them are in `state.json`: a restart binds them
//!   again. While the helper can't be asked, nothing is proven and the held ports stay held.
//! - **Planned stop** ([`warn_stop`]): a clean stop with managed redirects in place warns that
//!   those networks' DNS fails until the edge returns. The redirects stay, so queries fail
//!   closed; `picket-edge-helper dns-bypass on` restores DNS locally without core or the
//!   controller.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use picket_api::edge_config::{EdgeConfig, FwMode, ListenerProto};
use picket_api::helper::{Conditions as HelperConditions, InterfaceMode, RedirectCheck};
use picket_api::unifi::Assignment;
use picket_api::unifi_nat::{
    DestinationState, DnsState, Family, FamilyStatus, Ipv6Dns, NetworkPolicy, NetworkStatus, RedirectMode,
};

use crate::dns::interfaces::Table;
use crate::dns::listeners::{ListenerState, ListenerStatus};
use crate::edge::Edge;

/// The link carrying one network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    pub interface: String,
    /// The network's gateway addresses configured on it.
    pub gateways: Vec<IpAddr>,
}

/// Each policy network's link, or why it has none.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ingress {
    pub networks: BTreeMap<String, Result<Link, String>>,
}

impl Ingress {
    pub fn link(&self, network: &str) -> Result<&Link, String> {
        match self.networks.get(network) {
            Some(Ok(l)) => Ok(l),
            Some(Err(e)) => Err(e.clone()),
            None => Err("not resolved yet".into()),
        }
    }
}

/// The policies that ask anything of the helper, while the config is an integrated edge's.
pub fn policies(cfg: &EdgeConfig) -> impl Iterator<Item = &NetworkPolicy> {
    cfg.unifi
        .networks
        .iter()
        .filter(|p| cfg.unifi.site.is_some() && p.needs_helper())
}

/// The gateway address a subnet of the assignment names (`192.168.10.1/24` → `192.168.10.1`).
fn gateway(subnet: &str) -> Option<IpAddr> {
    picket_api::unifi::parse_subnet(subnet).map(|(a, _)| a.to_canonical())
}

/// Resolves each policy's network to the link holding its gateway addresses in `table` (a
/// fresh read). `assignment`: the site's last complete read, lease or not (its subnets map the
/// network; it grants nothing here).
pub fn ingress(cfg: &EdgeConfig, assignment: Option<&Assignment>, table: &Table) -> Ingress {
    let mut out = Ingress::default();
    let mut by_link: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for p in policies(cfg) {
        let r = (|| {
            let a = assignment.ok_or("no UniFi assignment yet")?;
            let n = a
                .network(&p.network)
                .ok_or("the network isn't in the site's last complete read")?;
            if n.routed {
                return Err("a routed (VPN) network has no local ingress to redirect");
            }
            let mut links: BTreeMap<u32, Vec<IpAddr>> = BTreeMap::new();
            for gw in n.subnets.iter().filter_map(|s| gateway(s)) {
                if let Some(&l) = table.addrs.get(&gw) {
                    links.entry(l).or_default().push(gw);
                }
            }
            let mut it = links.into_iter();
            let (index, gateways) = it
                .next()
                .ok_or("none of the network's gateway addresses is configured on this edge")?;
            if it.next().is_some() {
                return Err("the network's gateway addresses are on several interfaces");
            }
            let interface = table
                .names
                .get(&index)
                .map(|n| n.to_string())
                .ok_or("the interface holding the gateway address has no name")?;
            Ok(Link { interface, gateways })
        })()
        .map_err(str::to_string);
        if let Ok(l) = &r {
            by_link
                .entry(l.interface.clone())
                .or_default()
                .push(p.network.clone());
        }
        out.networks.insert(p.network.clone(), r);
    }
    // Two policies on one link can't each have their way there: neither applies.
    for (iface, nets) in by_link.into_iter().filter(|(_, n)| n.len() > 1) {
        for n in &nets {
            out.networks.insert(
                n.clone(),
                Err(format!(
                    "interface {iface} carries several configured networks ({})",
                    nets.join(", ")
                )),
            );
        }
    }
    out
}

/// The address of the `dns` listener that serves `iface`: its bind.
fn dns_bind(cfg: &EdgeConfig, iface: &str) -> Option<SocketAddr> {
    cfg.listeners
        .iter()
        .filter(|l| l.proto == ListenerProto::Dns)
        .filter(|l| l.interfaces.is_empty() || l.interfaces.iter().any(|i| i == iface))
        .find_map(|l| l.bind.parse::<SocketAddr>().ok())
}

fn specific(a: SocketAddr) -> Option<IpAddr> {
    let ip = a.ip().to_canonical();
    (!picket_api::is_unspecified(ip)).then_some(ip)
}

/// What the helper applies for an integrated config: interface modes and redirect checks.
pub fn apply_parts(cfg: &EdgeConfig, ing: &Ingress) -> (Vec<InterfaceMode>, Vec<RedirectCheck>) {
    let mut modes = Vec::new();
    let mut checks: BTreeMap<(u16, Option<IpAddr>, bool), BTreeSet<String>> = BTreeMap::new();
    for p in policies(cfg) {
        let Ok(link) = ing.link(&p.network) else { continue };
        if p.destination != FwMode::Off {
            modes.push(InterfaceMode {
                name: link.interface.clone(),
                mode: p.destination,
            });
        }
        if p.redirect != RedirectMode::Off
            && let Some(bind) = dns_bind(cfg, &link.interface)
        {
            checks
                .entry((bind.port(), specific(bind), p.ipv6 == Ipv6Dns::Redirect))
                .or_default()
                .insert(link.interface.clone());
        }
    }
    let checks = checks
        .into_iter()
        .map(|((port, addr, ipv6), ifs)| RedirectCheck {
            interfaces: ifs.into_iter().collect(),
            port,
            addr,
            ipv6,
        })
        .collect();
    (modes, checks)
}

/// Where a redirect of `family` on `link` must go: the bound `dns` listener serving the
/// interface, at the network's gateway address when it binds a wildcard. `None` while none is
/// bound, or a specific bind is of the other family.
pub fn target(
    cfg: &EdgeConfig,
    listeners: &[ListenerStatus],
    link: &Link,
    family: Family,
) -> Option<SocketAddr> {
    let l = cfg
        .listeners
        .iter()
        .filter(|l| l.proto == ListenerProto::Dns)
        .find(|l| l.interfaces.is_empty() || l.interfaces.contains(&link.interface))?;
    let st = listeners
        .iter()
        .find(|s| s.id == l.id && s.bind == l.bind && s.state == ListenerState::Bound)?;
    let local = st.local.as_ref()?.first().copied()?;
    match specific(local) {
        Some(ip) => (Family::of(ip) == family).then_some(SocketAddr::new(ip, local.port())),
        None => {
            let gw = link
                .gateways
                .iter()
                .copied()
                .filter(|g| Family::of(*g) == family)
                // A link-local gateway address is no DNAT target for routed clients.
                .find(|g| !matches!(g, IpAddr::V6(v6) if v6.is_unicast_link_local()))?;
            Some(SocketAddr::new(gw, local.port()))
        }
    }
}

fn helper_family(f: Family) -> &'static str {
    f.as_str()
}

/// Each policy's status, from the helper's last report. `connected`: the helper answers now.
pub fn status(
    cfg: &EdgeConfig,
    ing: &Ingress,
    helper: &HelperConditions,
    connected: bool,
    listeners: &[ListenerStatus],
    proven: &BTreeSet<SocketAddr>,
) -> Vec<NetworkStatus> {
    let mut out = Vec::new();
    for p in cfg.unifi.networks.iter().filter(|_| cfg.unifi.site.is_some()) {
        let mut s = NetworkStatus {
            network: p.network.clone(),
            redirect: p.redirect,
            ipv6: p.ipv6,
            destination: p.destination,
            ..Default::default()
        };
        let link = if p.needs_helper() {
            match ing.link(&p.network) {
                Ok(l) => {
                    s.interface = Some(l.interface.clone());
                    Some(l)
                }
                Err(e) => {
                    s.ingress_reason = Some(e);
                    None
                }
            }
        } else {
            None
        };
        // Why nothing can be proven for this network now, if so.
        let blocked = if !p.needs_helper() {
            None
        } else if !connected {
            Some("the firewall helper is unreachable".to_string())
        } else if helper.helper_disabled {
            Some("the firewall helper is disabled".to_string())
        } else {
            s.ingress_reason.clone()
        };
        for f in Family::BOTH {
            let mut fs = FamilyStatus {
                family: f,
                ..Default::default()
            };
            if p.redirect != RedirectMode::Off {
                if let Some(why) = &blocked {
                    fs.dns = DnsState::Unavailable;
                    fs.dns_reason = Some(why.clone());
                } else if let Some(l) = link {
                    match helper
                        .dns_coverage
                        .iter()
                        .find(|d| d.interface == l.interface && d.family == helper_family(f))
                    {
                        Some(d) => {
                            fs.dns = match d.coverage.as_str() {
                                "redirect" => DnsState::Redirect,
                                "reject" => DnsState::Reject,
                                _ => DnsState::Missing,
                            };
                            fs.dns_reason.clone_from(&d.reason);
                        }
                        None if dns_bind(cfg, &l.interface).is_none() => {
                            fs.dns = DnsState::Missing;
                            fs.dns_reason = Some("no dns listener serves the network's interface".into());
                        }
                        None => {
                            fs.dns = DnsState::Missing;
                            fs.dns_reason = Some("not checked yet".into());
                        }
                    }
                    if p.redirected().contains(&f) {
                        let bound = target(cfg, listeners, l, f);
                        fs.target = bound.filter(|t| proven.contains(t));
                        if fs.target.is_none() && fs.dns_reason.is_none() && fs.dns != DnsState::Redirect {
                            fs.dns_reason = Some(match (bound, f) {
                                (Some(t), _) => format!("the listener at {t} hasn't answered a probe yet"),
                                (None, Family::Ipv6) => {
                                    "no bound listener or IPv6 gateway address to redirect to".into()
                                }
                                (None, Family::Ipv4) => "no bound listener to redirect to".into(),
                            });
                        }
                    }
                }
            }
            if p.destination != FwMode::Off {
                if let Some(why) = &blocked {
                    fs.destination = DestinationState::Unavailable;
                    fs.destination_reason = Some(why.clone());
                } else if let Some(l) = link {
                    match helper
                        .fw_networks
                        .iter()
                        .find(|n| n.interface == l.interface && n.family == helper_family(f))
                    {
                        Some(n) => {
                            fs.destination = match n.state.as_str() {
                                "active" => DestinationState::Active,
                                "no_block" => DestinationState::NoBlock,
                                "partial" => DestinationState::Partial,
                                _ => DestinationState::Unavailable,
                            };
                            fs.destination_reason.clone_from(&n.reason);
                        }
                        None => {
                            fs.destination = DestinationState::Unavailable;
                            fs.destination_reason = Some("not checked yet".into());
                        }
                    }
                }
            }
            s.families.push(fs);
        }
        out.push(s);
    }
    out
}

/// The heartbeat's `unifi_networks`.
pub fn report(edge: &Edge) -> Vec<NetworkStatus> {
    let active = edge.active();
    let Some(cfg) = active.config.as_ref() else {
        return Vec::new();
    };
    let st = edge.fw.state.load();
    let generation = edge
        .assignment
        .held()
        .map(|h| h.assignment.generation.clone())
        .unwrap_or_default();
    let mut out = status(
        &cfg.policy,
        &edge.fw.ingress(),
        &st.conditions,
        st.connected && edge.fw.needed(),
        &edge.dns.listeners.status(),
        &edge.dns.listeners.proven_targets(),
    );
    for n in &mut out {
        n.generation.clone_from(&generation);
    }
    out
}

/// The targets redirects would reach now: each resolved network's bound `dns` listener, per
/// redirected family ([`target`]).
pub fn candidates(cfg: &EdgeConfig, ing: &Ingress, listeners: &[ListenerStatus]) -> BTreeSet<SocketAddr> {
    let mut out = BTreeSet::new();
    for p in policies(cfg).filter(|p| p.redirect != RedirectMode::Off) {
        let Ok(l) = ing.link(&p.network) else { continue };
        for f in p.redirected() {
            out.extend(target(cfg, listeners, l, *f));
        }
    }
    out
}

/// The redirect ports the helper proved on its last report: a port whose every redirect
/// interface's IPv4 traffic is proven to reach it. Empty when none is.
pub fn proven_ports(cfg: &EdgeConfig, ing: &Ingress, helper: &HelperConditions) -> BTreeSet<u16> {
    let (_, checks) = apply_parts(cfg, ing);
    checks
        .iter()
        .filter(|c| {
            !c.interfaces.is_empty()
                && c.interfaces.iter().all(|i| {
                    helper
                        .dns_coverage
                        .iter()
                        .any(|d| d.interface == *i && d.family == "ipv4" && d.coverage == "redirect")
                })
        })
        .map(|c| c.port)
        .collect()
}

/// How often ingress is re-resolved without a change notice.
const EVERY: Duration = Duration::from_secs(10);

/// Keeps the helper's networks on the current ingress, and the listener ports redirects reach
/// held until a replacement is proven.
pub async fn run(edge: Arc<Edge>) -> anyhow::Result<()> {
    let mut inventory = edge.dns.interfaces.subscribe_complete_inventory();
    // What the edge held when it stopped: kept until a replacement is proven.
    let mut held: BTreeSet<u16> = edge.state.get().dns_held_ports.iter().copied().collect();
    loop {
        tokio::select! {
            // Not `assignment.changed`: that wakes one waiter, the assignment's own task.
            () = tokio::time::sleep(EVERY) => {}
            r = inventory.changed() => {
                if r.is_err() {
                    inventory = edge.dns.interfaces.subscribe_complete_inventory();
                }
            }
        }
        step(&edge, &mut held).await;
    }
}

/// One pass of [`run`].
pub async fn step(edge: &Arc<Edge>, held: &mut BTreeSet<u16>) {
    let active = edge.active();
    let Some(cfg) = active.config.as_ref().map(|c| &c.policy) else {
        return;
    };
    if cfg.unifi.site.is_some() {
        let snap = edge.dns.interfaces.snapshot();
        if let Some(table) = snap.fresh_table() {
            let held_a = edge.assignment.held();
            let ing = ingress(cfg, held_a.as_ref().map(|h| h.assignment.as_ref()), table);
            edge.fw.set_ingress(ing);
        }
    }
    // Targets: a listener a redirect would reach counts once it answers there.
    let wanted = candidates(cfg, &edge.fw.ingress(), &edge.dns.listeners.status());
    let mut proven = BTreeSet::new();
    for t in wanted {
        if crate::dns::pipeline::probe_listener(edge, t).await {
            proven.insert(t);
        } else {
            tracing::debug!(target = %t, "the listener doesn't answer there yet");
        }
    }
    edge.dns.listeners.set_proven_targets(proven);
    // Listener replacement: hold the ports proven now; with none proven, keep holding the last.
    let wants_redirect = policies(cfg).any(|p| p.redirect != RedirectMode::Off);
    if !wants_redirect && held.is_empty() {
        return;
    }
    let st = edge.fw.state.load();
    let proven = if st.connected {
        proven_ports(cfg, &edge.fw.ingress(), &st.conditions)
    } else {
        BTreeSet::new()
    };
    if !wants_redirect {
        held.clear();
    } else if !proven.is_empty() {
        *held = proven;
    }
    edge.dns.listeners.hold_ports(held.iter().copied().collect());
    if edge.dns.listeners.release_unheld().await > 0 {
        tracing::info!(ports = ?held, "the redirect reaches the replacement listener: the old one is closed");
    }
    crate::dns::listeners::persist_retained(edge).await;
}

/// A clean stop: warns when networks' DNS is redirected to this edge by rules Picket manages,
/// as those queries fail until it returns.
pub fn warn_stop(edge: &Edge) {
    let active = edge.active();
    let Some(cfg) = active.config.as_ref().map(|c| &c.policy) else {
        return;
    };
    let managed: Vec<&str> = policies(cfg)
        .filter(|p| p.redirect == RedirectMode::Manage)
        .map(|p| p.network.as_str())
        .collect();
    if managed.is_empty() {
        return;
    }
    tracing::warn!(
        networks = ?managed,
        "stopping with Picket's DNS redirects in place: DNS on these networks fails until the edge \
         returns (`picket-edge-helper dns-bypass on` restores it locally)"
    );
    edge.logs.event(
        picket_api::logs::event_kind::UNIFI_REDIRECT_STOP,
        crate::logs::fields(&[(
            "networks",
            serde_json::Value::from(
                managed
                    .iter()
                    .map(|n| crate::diag::truncate(n, 64))
                    .collect::<Vec<_>>(),
            ),
        )]),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use picket_api::edge_config::Listener;
    use picket_api::helper::{DnsCoverage, FwNetwork};
    use picket_api::unifi::NetworkAssignment;
    use std::collections::HashMap;

    fn table(addrs: &[(&str, u32)], names: &[(u32, &str)]) -> Table {
        Table {
            names: names.iter().map(|(i, n)| (*i, Arc::from(*n))).collect(),
            addrs: addrs
                .iter()
                .map(|(a, i)| (a.parse().unwrap(), *i))
                .collect::<HashMap<_, _>>(),
            ..Default::default()
        }
    }

    fn net(id: &str, subnets: &[&str]) -> NetworkAssignment {
        NetworkAssignment {
            id: id.into(),
            subnets: subnets.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    fn cfg(policies: Vec<NetworkPolicy>, bind: &str) -> EdgeConfig {
        let mut c = EdgeConfig::default();
        c.unifi.site = Some("s1".into());
        c.unifi.networks = policies;
        c.listeners = vec![Listener {
            id: "dns".into(),
            proto: ListenerProto::Dns,
            bind: bind.into(),
            interfaces: vec!["br10".into(), "br20".into()],
            ..Default::default()
        }];
        c
    }

    fn pol(n: &str, redirect: RedirectMode, ipv6: Ipv6Dns, destination: FwMode) -> NetworkPolicy {
        NetworkPolicy {
            network: n.into(),
            redirect,
            ipv6,
            destination,
        }
    }

    fn assignment() -> Assignment {
        Assignment {
            site: "s1".into(),
            networks: vec![
                net("n10", &["192.168.10.1/24", "fd10::1/64"]),
                net("n20", &["192.168.20.1/24"]),
                net("n30", &["192.168.30.1/24"]),
                NetworkAssignment {
                    routed: true,
                    ..net("vpn", &["10.8.0.1/24"])
                },
            ],
            ..Default::default()
        }
    }

    #[test]
    fn ingress_comes_from_the_link_holding_the_gateway_address() {
        let t = table(
            &[("192.168.10.1", 10), ("fd10::1", 10), ("192.168.20.1", 20)],
            &[(10, "br10"), (20, "br20")],
        );
        let c = cfg(
            vec![
                pol("n10", RedirectMode::Manage, Ipv6Dns::Redirect, FwMode::Enforce),
                pol("n20", RedirectMode::Check, Ipv6Dns::Reject, FwMode::Off),
                pol("n30", RedirectMode::Check, Ipv6Dns::Reject, FwMode::Off),
                pol("vpn", RedirectMode::Check, Ipv6Dns::Reject, FwMode::Off),
                pol("gone", RedirectMode::Check, Ipv6Dns::Reject, FwMode::Off),
                pol("idle", RedirectMode::Off, Ipv6Dns::Reject, FwMode::Off),
            ],
            "0.0.0.0:53",
        );
        let a = assignment();
        let ing = ingress(&c, Some(&a), &t);
        let l = ing.link("n10").unwrap();
        assert_eq!(l.interface, "br10");
        assert_eq!(l.gateways.len(), 2);
        assert_eq!(ing.link("n20").unwrap().interface, "br20");
        assert!(ing.link("n30").unwrap_err().contains("configured on this edge"));
        assert!(ing.link("vpn").unwrap_err().contains("routed"));
        assert!(ing.link("gone").unwrap_err().contains("last complete read"));
        assert!(!ing.networks.contains_key("idle"));
        assert!(
            ingress(&c, None, &t)
                .link("n10")
                .unwrap_err()
                .contains("no UniFi assignment")
        );

        let (modes, checks) = apply_parts(&c, &ing);
        assert_eq!(
            modes,
            vec![InterfaceMode {
                name: "br10".into(),
                mode: FwMode::Enforce
            }]
        );
        // One check per IPv6 choice: br10 redirects IPv6, br20 rejects it.
        assert_eq!(checks.len(), 2);
        assert!(
            checks
                .iter()
                .any(|c| c.ipv6 && c.interfaces == ["br10"] && c.port == 53 && c.addr.is_none())
        );
        assert!(checks.iter().any(|c| !c.ipv6 && c.interfaces == ["br20"]));
    }

    #[test]
    fn two_networks_on_one_link_apply_neither() {
        let t = table(&[("192.168.10.1", 10), ("192.168.20.1", 10)], &[(10, "br10")]);
        let c = cfg(
            vec![
                pol("n10", RedirectMode::Check, Ipv6Dns::Reject, FwMode::Monitor),
                pol("n20", RedirectMode::Check, Ipv6Dns::Reject, FwMode::Enforce),
            ],
            "0.0.0.0:53",
        );
        let ing = ingress(&c, Some(&assignment()), &t);
        assert!(
            ing.link("n10")
                .unwrap_err()
                .contains("several configured networks")
        );
        let (modes, checks) = apply_parts(&c, &ing);
        assert!(modes.is_empty() && checks.is_empty());
    }

    #[test]
    fn a_standalone_config_has_no_network_policies() {
        let mut c = cfg(
            vec![pol("n10", RedirectMode::Manage, Ipv6Dns::Reject, FwMode::Enforce)],
            "0.0.0.0:53",
        );
        c.unifi.site = None;
        assert_eq!(policies(&c).count(), 0);
        assert!(
            status(
                &c,
                &Ingress::default(),
                &HelperConditions::default(),
                true,
                &[],
                &BTreeSet::new()
            )
            .is_empty()
        );
    }

    fn bound(bind: &str, local: &str) -> ListenerStatus {
        ListenerStatus {
            id: "dns".into(),
            proto: ListenerProto::Dns,
            bind: bind.into(),
            local: Some(vec![local.parse().unwrap()]),
            state: ListenerState::Bound,
            error: None,
            interfaces: vec![],
            api: false,
            tls: None,
        }
    }

    #[test]
    fn each_family_reports_what_the_helper_proved() {
        let c = cfg(
            vec![pol(
                "n10",
                RedirectMode::Manage,
                Ipv6Dns::Redirect,
                FwMode::Enforce,
            )],
            "0.0.0.0:5353",
        );
        let mut ing = Ingress::default();
        ing.networks.insert(
            "n10".into(),
            Ok(Link {
                interface: "br10".into(),
                gateways: vec!["192.168.10.1".parse().unwrap(), "fe80::1".parse().unwrap()],
            }),
        );
        let helper = HelperConditions {
            dns_coverage: vec![
                DnsCoverage {
                    interface: "br10".into(),
                    family: "ipv4".into(),
                    coverage: "redirect".into(),
                    reason: None,
                },
                DnsCoverage {
                    interface: "br10".into(),
                    family: "ipv6".into(),
                    coverage: "missing".into(),
                    reason: Some("the ipv6 nat table can't be read (lock_timeout)".into()),
                },
            ],
            fw_networks: vec![
                FwNetwork {
                    interface: "br10".into(),
                    family: "ipv4".into(),
                    mode: FwMode::Enforce,
                    state: "active".into(),
                    ..Default::default()
                },
                FwNetwork {
                    interface: "br10".into(),
                    family: "ipv6".into(),
                    mode: FwMode::Enforce,
                    state: "unavailable".into(),
                    reason: Some("source set S: read:no_set".into()),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let l = [bound("0.0.0.0:5353", "0.0.0.0:5353")];
        let target: SocketAddr = "192.168.10.1:5353".parse().unwrap();
        assert_eq!(candidates(&c, &ing, &l), BTreeSet::from([target]));
        // Bound, but no probe answered there yet: no target, and why.
        let s = status(&c, &ing, &helper, true, &l, &BTreeSet::new());
        assert_eq!(s[0].families[0].target, None);
        assert_eq!(s[0].families[0].dns, DnsState::Redirect);
        let s = status(&c, &ing, &helper, true, &l, &BTreeSet::from([target]));
        let f4 = &s[0].families[0];
        assert_eq!(
            (f4.dns, f4.destination),
            (DnsState::Redirect, DestinationState::Active)
        );
        assert_eq!(f4.target, Some("192.168.10.1:5353".parse().unwrap()));
        let f6 = &s[0].families[1];
        // The IPv6 read failed: missing, with why; no link-local target; Enforce never claimed.
        assert_eq!(f6.dns, DnsState::Missing);
        assert!(f6.dns_reason.as_deref().unwrap().contains("nat table"));
        assert_eq!(f6.target, None);
        assert_eq!(f6.destination, DestinationState::Unavailable);
        assert!(f6.destination_reason.as_deref().unwrap().contains("source set"));
        assert_eq!(
            proven_ports(&c, &ing, &helper),
            BTreeSet::from([5353]),
            "the IPv4 redirect proves the port"
        );

        // No helper: nothing proven, whatever its last report said.
        let s = status(&c, &ing, &helper, false, &l, &BTreeSet::from([target]));
        assert!(s[0].families.iter().all(|f| f.dns == DnsState::Unavailable
            && f.destination == DestinationState::Unavailable
            && f.dns_reason.as_deref() == Some("the firewall helper is unreachable")));

        // A listener that isn't bound is no target.
        let s = status(&c, &ing, &helper, true, &[], &BTreeSet::from([target]));
        assert_eq!(s[0].families[0].target, None);
    }
}
