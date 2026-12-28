//! UniFi network DNS redirection and destination access (#729).
//!
//! The edge's config lists networks by controller id
//! ([`picket_api::unifi_nat::AppliedNetwork`]). This module turns them into what the helper
//! enforces and reports what it proved:
//!
//! - **Ingress** ([`ingress`]): a network's interface is the one link holding the gateway
//!   addresses its subnets name in the assignment, from a fresh interface read. A network whose
//!   addresses are on no link, on several, or on a link another policy's network also resolves
//!   to, gets no interface, and nothing is applied for it. Networks are resolved as their config
//!   goes live, and again when the interfaces or the assignment change; until the first
//!   resolution after a start the helper is asked for nothing, so it keeps the rules the edge's
//!   last run left. A controller location never decides,
//!   and while no fresh read is at hand the last resolution stays (the jumps and IPv6 reject in
//!   force stay in force), but it proves nothing: no network is reported verified and no
//!   target is offered until a fresh read resolves it again. Without an assignment only the IPv6
//!   reject stays ([`Ingress::unassigned`]). An IPsec tunnel's interface has no such address: UniFi names it
//!   ([`crate::dns::assigned::tunnels`]), and its redirect goes to the address of a LAN.
//! - **Helper** ([`apply_parts`]): each resolved network's destination mode becomes its
//!   interface's [`FwMode`]; each redirected network gets a redirect check toward the port of the
//!   edge's `dns` listener, for its IPv4 DNS, and the reject of its IPv6 DNS. The helper alone
//!   decides whether an Enforce network gets an accepting jump: never without a verified UniFi
//!   block.
//! - **Status** ([`status`]): per network and family, what the helper proved on its last pass
//!   (never a remembered result), and the listener a redirect must reach. A missing helper, an
//!   unresolved interface and a failed read are reported as such, never as protection.
//! - **Targets** ([`run`]): a listener is a redirect's target only once it answers there: the
//!   internal test query over UDP and a TCP connection, at the network's gateway address and
//!   the listener's port ([`crate::dns::pipeline::probe_listener`]). Core moves a managed
//!   redirect to a new listener only once the edge reports it, so a redirect never points at a
//!   listener that doesn't work yet.
//! - **Planned stop** ([`warn_stop`]): a clean stop with managed redirects in place warns that
//!   those networks' DNS fails until the edge returns. The redirects stay, so queries fail
//!   closed; `picket-edge-helper dns-bypass on` restores DNS locally without core or the
//!   controller.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use picket_api::edge_config::{EdgeConfig, FwMode, Listener, ListenerProto};
use picket_api::helper::{
    AFTER_SIGN_IN, Conditions as HelperConditions, DnsCoverage, InterfaceMode, RedirectCheck, RemoteNets,
};
use picket_api::unifi::Assignment;
use picket_api::unifi_nat::{
    AppliedNetwork, DestinationState, DnsState, Family, FamilyStatus, NetworkStatus,
};

use crate::dns::interfaces::Table;
use crate::dns::listeners::{ListenerState, ListenerStatus};
use crate::edge::Edge;

/// The link carrying one network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    pub interface: String,
    /// The network's gateway addresses configured on it. For an IPsec tunnel, whose interface has none, the
    /// address of a LAN here that its DNS is redirected to.
    pub gateways: Vec<IpAddr>,
    /// The networks behind the tunnel.
    pub remote: Vec<String>,
}

/// Each policy network's link, or why it has none.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ingress {
    pub networks: BTreeMap<String, Result<Link, String>>,
    /// The last interface read failed: the links are the last resolution, kept for what the
    /// helper enforces but proving nothing ([`Self::verified`]).
    pub stale: bool,
    /// While the edge has no assignment, the interface each network was last found on
    /// ([`Self::unassigned`]). Only the redirect checks go by it, for the reject of IPv6 DNS.
    pub kept: BTreeMap<String, String>,
}

impl Ingress {
    /// The network's link as last resolved: what the helper keeps enforcing.
    pub fn link(&self, network: &str) -> Result<&Link, String> {
        match self.networks.get(network) {
            Some(Ok(l)) => Ok(l),
            Some(Err(e)) => Err(e.clone()),
            None => Err("not resolved yet".into()),
        }
    }

    /// The network's link from a fresh interface read: what may be reported or proven.
    pub fn verified(&self, network: &str) -> Result<&Link, String> {
        if self.stale {
            return Err(
                "the edge's interfaces can't be read now: the network's ingress isn't verified".into(),
            );
        }
        self.link(network)
    }

    /// What follows once the edge has no assignment: no network is found, so the jumps that let
    /// through what lookups opened go, and UniFi's block refuses every destination again. The reject
    /// of IPv6 DNS is the helper's own, so it stays on the interfaces last found.
    pub fn unassigned(&self, cfg: &EdgeConfig) -> Self {
        let found = self
            .networks
            .iter()
            .filter_map(|(n, r)| Some((n, r.as_ref().ok()?)));
        let mut kept = self.kept.clone();
        kept.extend(found.map(|(n, l)| (n.clone(), l.interface.clone())));
        Self {
            kept,
            ..ingress(cfg, None, &Table::default())
        }
    }
}

/// The policies that ask anything of the helper.
pub fn policies(cfg: &EdgeConfig) -> impl Iterator<Item = &AppliedNetwork> {
    cfg.unifi.networks.iter().filter(|p| p.needs_helper())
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
    let tunnels = assignment
        .map(|a| crate::dns::assigned::tunnels(a, table))
        .unwrap_or_default();
    let mut by_link: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for p in policies(cfg) {
        let r = (|| {
            let a = assignment.ok_or("no UniFi assignment yet")?;
            let n = a
                .network(&p.network)
                .ok_or("the network isn't in the site's last complete read")?;
            if n.routed && p.destination != FwMode::Off {
                return Err("Picket can't limit the destinations of a VPN network");
            }
            if let Some(tunnel) = a
                .networks
                .iter()
                .position(|x| x.id == n.id)
                .and_then(|i| tunnels.get(&i))
            {
                let link = (*tunnel)?;
                let here = |ip: &&IpAddr| table.addrs.contains_key(*ip) && !table.shared.contains(*ip);
                let target = n.dns_targets.iter().find(here);
                let name = table
                    .names
                    .get(&link)
                    .ok_or("the tunnel's interface has no name")?;
                return Ok(Link {
                    interface: name.to_string(),
                    gateways: vec![
                        *target.ok_or("no LAN has an address here that the VPN's DNS could go to")?,
                    ],
                    remote: n.tunnel.iter().flat_map(|t| t.remote.clone()).collect(),
                });
            }
            let mut links: BTreeMap<u32, Vec<IpAddr>> = BTreeMap::new();
            for gw in n.subnets.iter().filter_map(|s| gateway(s)) {
                // The interface `addrs` keeps for an address on several is just the last read.
                if table.shared.contains(&gw) {
                    return Err("a gateway address of the network is on several interfaces");
                }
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
            Ok(Link {
                interface,
                gateways,
                remote: Vec::new(),
            })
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

/// The `dns` listener redirects go to, and its port. Core gives every edge one, on every address
/// over IPv4 and IPv6; a listener on anything less would not take every redirected query.
fn dns_listener(cfg: &EdgeConfig) -> Option<(&Listener, u16)> {
    cfg.listeners
        .iter()
        .filter(|l| l.proto == ListenerProto::Dns)
        .find_map(|l| {
            let bind: SocketAddr = l.bind.parse().ok()?;
            (bind.ip() == Ipv6Addr::UNSPECIFIED).then_some((l, bind.port()))
        })
}

/// The helper's last coverage of `family` on `iface`, if any.
fn coverage<'a>(helper: &'a HelperConditions, iface: &str, family: Family) -> Option<&'a DnsCoverage> {
    helper
        .dns_coverage
        .iter()
        .find(|d| d.interface == iface && d.family == family.as_str())
}

/// Whether `d` is a redirect: of every query, or of all but those of guests who haven't signed in
/// at UniFi's hotspot portal. UniFi answers the latter, so they never need a listener here.
fn is_redirect(d: &DnsCoverage) -> bool {
    matches!(d.coverage.as_str(), "redirect" | AFTER_SIGN_IN)
}

/// Whether `d` proves a redirect reaching the port the config names now (a proof of an earlier
/// check names another).
fn redirect_proven(cfg: &EdgeConfig, d: &DnsCoverage) -> bool {
    let port = dns_listener(cfg).map(|(_, port)| port);
    is_redirect(d) && port.is_some() && d.listener.map(|l| l.port) == port
}

/// What the helper applies for the config's networks: interface modes and redirect checks.
///
/// `Enforce` blocks nothing: UniFi's own `Block All` does, and the helper's jump above it only lets
/// through what a lookup or an allow opened. So leaving a mode out closes the network. A redirect
/// check left out takes the reject of IPv6 DNS away, which opens it.
pub fn apply_parts(cfg: &EdgeConfig, ing: &Ingress) -> (Vec<InterfaceMode>, Vec<RedirectCheck>) {
    let mut modes = Vec::new();
    let port = dns_listener(cfg).map(|(_, port)| port);
    let mut redirected = BTreeSet::new();
    let mut remote = Vec::new();
    for p in policies(cfg) {
        let link = ing.link(&p.network).ok();
        if p.destination != FwMode::Off
            && let Some(link) = link
        {
            modes.push(InterfaceMode {
                name: link.interface.clone(),
                mode: p.destination,
            });
        }
        if p.redirect
            && let Some(interface) = link.map(|l| &l.interface).or_else(|| ing.kept.get(&p.network))
        {
            redirected.insert(interface.clone());
            if let Some(l) = link.filter(|l| !l.remote.is_empty()) {
                remote.push(RemoteNets {
                    interface: interface.clone(),
                    nets: l.remote.clone(),
                });
            }
        }
    }
    let checks = port
        .filter(|_| !redirected.is_empty())
        .map(|port| RedirectCheck {
            interfaces: redirected.into_iter().collect(),
            port,
            remote,
        })
        .into_iter()
        .collect();
    (modes, checks)
}

/// Where a redirect on `link` must go: the bound `dns` listener's port at the network's IPv4
/// gateway address. `None` while it isn't bound.
pub fn target(cfg: &EdgeConfig, listeners: &[ListenerStatus], link: &Link) -> Option<SocketAddr> {
    let (l, _) = dns_listener(cfg)?;
    let st = listeners
        .iter()
        .find(|s| s.id == l.id && s.bind == l.bind && s.state == ListenerState::Bound)?;
    let port = st.local.as_ref()?.first()?.port();
    let gateway = link.gateways.iter().copied().find(IpAddr::is_ipv4)?;
    Some(SocketAddr::new(gateway, port))
}

fn status_link<'a>(
    ing: &'a Ingress,
    policy: &AppliedNetwork,
    status: &mut NetworkStatus,
) -> Option<&'a Link> {
    if !policy.needs_helper() {
        return None;
    }
    match ing.verified(&policy.network) {
        Ok(link) => {
            status.interface = Some(link.interface.clone());
            Some(link)
        }
        Err(reason) => {
            status.ingress_reason = Some(reason);
            None
        }
    }
}

/// Each policy's status, from the helper's last report.
pub fn status(
    cfg: &EdgeConfig,
    ing: &Ingress,
    helper: &HelperConditions,
    unavailable: Option<&str>,
    listeners: &[ListenerStatus],
    proven: &BTreeSet<SocketAddr>,
) -> Vec<NetworkStatus> {
    let mut out = Vec::new();
    for p in &cfg.unifi.networks {
        let mut s = NetworkStatus {
            network: p.network.clone(),
            redirect: p.redirect,
            destination: p.destination,
            ..Default::default()
        };
        let link = status_link(ing, p, &mut s);
        // Why nothing can be proven for this network now, if so.
        let blocked = if !p.needs_helper() {
            None
        } else if let Some(reason) = unavailable {
            Some(reason.to_owned())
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
            if let Some(why) = &blocked {
                if p.redirect {
                    fs.dns = DnsState::Unavailable;
                    fs.dns_reason = Some(why.clone());
                }
                if p.destination != FwMode::Off {
                    fs.destination = DestinationState::Unavailable;
                    fs.destination_reason = Some(why.clone());
                }
            } else if let Some(l) = link {
                if p.redirect {
                    dns_status(&mut fs, cfg, helper, l, listeners, proven);
                }
                if p.destination != FwMode::Off {
                    destination_status(&mut fs, helper, l);
                }
            }
            s.families.push(fs);
        }
        out.push(s);
    }
    out
}

fn dns_status(
    fs: &mut FamilyStatus,
    cfg: &EdgeConfig,
    helper: &HelperConditions,
    l: &Link,
    listeners: &[ListenerStatus],
    proven: &BTreeSet<SocketAddr>,
) {
    let f = fs.family;
    // IPv6 is rejected.
    let redirected = f == Family::Ipv4;
    match coverage(helper, &l.interface, f) {
        Some(d) => {
            fs.dns = match d.coverage.as_str() {
                "redirect" if redirected && redirect_proven(cfg, d) => DnsState::Redirect,
                AFTER_SIGN_IN if redirected && redirect_proven(cfg, d) => DnsState::RedirectAfterSignIn,
                "redirect" | AFTER_SIGN_IN => {
                    fs.dns_reason =
                        Some("the redirect isn't proven to reach the current listener yet".into());
                    DnsState::Missing
                }
                "reject" if !redirected => DnsState::Reject,
                _ => DnsState::Missing,
            };
            if fs.dns_reason.is_none() {
                fs.dns_reason.clone_from(&d.reason);
            }
        }
        None if dns_listener(cfg).is_none() => {
            fs.dns = DnsState::Missing;
            fs.dns_reason = Some("the edge has no dns listener on every address".into());
        }
        None => {
            fs.dns = DnsState::Missing;
            fs.dns_reason = Some("not checked yet".into());
        }
    }
    if redirected {
        let bound = target(cfg, listeners, l);
        fs.target = bound.filter(|t| proven.contains(t));
        if fs.target.is_none() && fs.dns_reason.is_none() && !fs.dns.redirected() {
            fs.dns_reason = Some(match bound {
                Some(t) => format!("the listener at {t} hasn't answered a probe yet"),
                None => "no bound listener to redirect to".into(),
            });
        }
    }
}

fn destination_status(fs: &mut FamilyStatus, helper: &HelperConditions, l: &Link) {
    let f = fs.family;
    match helper
        .fw_networks
        .iter()
        .find(|n| n.interface == l.interface && n.family == f.as_str())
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

/// The heartbeat's `unifi_networks`, kept as what core was last told ([`wake_if_changed`]). The
/// lock spans the sample, so [`run`] compares either with this one or before it was taken.
pub fn report_heartbeat(edge: &Edge, active: &crate::edge::ActiveState) -> Vec<NetworkStatus> {
    let mut reported = edge
        .reported_networks
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let current = report_in(edge, active);
    reported.clone_from(&current);
    current
}

/// Wakes a heartbeat when the networks' status differs from what core was last told, and counts
/// it as told, so that it wakes only one. That heartbeat samples again, and replaces it with what
/// it carries: if that was a passing state, the next pass wakes another.
fn wake_if_changed(edge: &Edge) {
    let mut reported = edge
        .reported_networks
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let current = report(edge);
    if *reported != current {
        *reported = current;
        edge.heartbeat_now.notify_one();
    }
}

/// The networks' status now.
pub fn report(edge: &Edge) -> Vec<NetworkStatus> {
    report_in(edge, &edge.active())
}

/// [`report`] evaluated against a specific [`crate::edge::ActiveState`] so the reported controller
/// generation always belongs to the same active state as the policy being reported.
pub fn report_in(edge: &Edge, active: &crate::edge::ActiveState) -> Vec<NetworkStatus> {
    report_with(edge, active, true)
}

/// [`report`] as proof of the redirects alone: the coverage the connected helper last read,
/// even while a firewall policy of Picket's own is still being applied, or failed to apply. The
/// helper only reads the nat table, so no policy of Picket's changes a redirect; each one is
/// still checked against the listener and target in force. An unreachable or disabled helper
/// proves nothing.
pub(crate) fn redirects(edge: &Edge) -> Vec<NetworkStatus> {
    report_with(edge, &edge.active(), false)
}

fn report_with(edge: &Edge, active: &crate::edge::ActiveState, policy: bool) -> Vec<NetworkStatus> {
    let Some(cfg) = active.config.as_ref() else {
        return Vec::new();
    };
    let st = edge.fw.state.load();
    let generation = edge
        .assignment
        .held_in(active)
        .map(|h| h.assignment.generation.clone())
        .unwrap_or_default();
    let mut out = status(
        &cfg.policy,
        &edge.fw.ingress(),
        &st.conditions,
        if st.connected && edge.fw.needed() {
            st.apply_error.as_deref().filter(|_| policy)
        } else {
            Some("the firewall helper is unreachable")
        },
        &edge.dns.listeners.status(),
        &edge.dns.listeners.proven_targets(),
    );
    for n in &mut out {
        n.generation.clone_from(&generation);
    }
    out
}

/// The targets redirects would reach now: each resolved network's bound `dns` listener
/// ([`target`]).
pub fn candidates(cfg: &EdgeConfig, ing: &Ingress, listeners: &[ListenerStatus]) -> BTreeSet<SocketAddr> {
    let mut out = BTreeSet::new();
    for p in policies(cfg).filter(|p| p.redirect) {
        let Ok(l) = ing.verified(&p.network) else { continue };
        out.extend(target(cfg, listeners, l));
    }
    out
}

/// The redirect endpoints proven now, and whether every redirected network's is: its
/// ingress verified by a fresh read, the helper's last report proving its redirect reaches the
/// listener the config names now ([`redirect_proven`]) with no port-53 conntrack flush pending,
/// and that listener answering at its target (`probed`). A port only some networks reach is returned with `false`, keeping previously held ports open until all move.
pub fn proven_redirects(
    cfg: &EdgeConfig,
    ing: &Ingress,
    helper: &HelperConditions,
    listeners: &[ListenerStatus],
    probed: &BTreeSet<SocketAddr>,
) -> (BTreeSet<SocketAddr>, bool) {
    let mut endpoints = BTreeSet::new();
    let mut all = !cfg.dns_cleanup_pending;
    for p in policies(cfg).filter(|p| p.redirect) {
        let Ok(l) = ing.verified(&p.network) else {
            all = false;
            continue;
        };
        let cov = coverage(helper, &l.interface, Family::Ipv4);
        match target(cfg, listeners, l) {
            Some(t)
                if probed.contains(&t)
                    && cov.is_some_and(|d| redirect_proven(cfg, d) && !d.conntrack_pending) =>
            {
                endpoints.insert(t);
            }
            _ => all = false,
        }
    }
    (endpoints, all)
}

/// The networks whose IPv4 redirect the helper's last report doesn't find.
pub fn missing_redirects(edge: &Edge) -> BTreeSet<String> {
    let active = edge.active();
    let Some(cfg) = active.config.as_ref().map(|c| &c.policy) else {
        return BTreeSet::new();
    };
    let ing = edge.fw.ingress();
    let st = edge.fw.state.load();
    let missing = |network: &str| {
        let link = ing.link(network).ok()?;
        Some(coverage(&st.conditions, &link.interface, Family::Ipv4)?.coverage == "missing")
    };
    policies(cfg)
        .filter(|p| p.redirect && missing(&p.network) == Some(true))
        .map(|p| p.network.clone())
        .collect()
}

/// The redirected networks' firewall zones, as the chains that the helper last found them in.
pub fn zone_chains(edge: &Edge) -> BTreeMap<String, String> {
    let active = edge.active();
    let Some(cfg) = active.config.as_ref().map(|c| &c.policy) else {
        return BTreeMap::new();
    };
    let ing = edge.fw.ingress();
    let st = edge.fw.state.load();
    let chain = |network: &str| {
        let link = ing.link(network).ok()?;
        st.conditions.zone_chains.get(&link.interface).cloned()
    };
    policies(cfg)
        .filter(|p| p.redirect)
        .filter_map(|p| Some((p.network.clone(), chain(&p.network)?)))
        .collect()
}

/// How often ingress is re-resolved without a change notice.
const EVERY: Duration = Duration::from_secs(10);

/// Keeps the helper's networks on the current ingress, probes redirect targets, and retains
/// previous plain DNS listeners until the helper confirms every redirect has moved off them.
pub async fn run(edge: Arc<Edge>) -> anyhow::Result<()> {
    let mut inventory = edge.dns.interfaces.subscribe_changes();
    let mut next_probe = tokio::time::Instant::now() + EVERY;
    loop {
        let mut probed = false;
        tokio::select! {
            // Not `assignment.changed`: that wakes one waiter, the assignment's own task.
            () = tokio::time::sleep_until(next_probe) => { probed = true; }
            () = edge.dns.listeners.probe.notified() => { probed = true; }
            () = edge.fw.status_changed.notified() => {}
            r = inventory.changed() => {
                if r.is_err() {
                    inventory = edge.dns.interfaces.subscribe_changes();
                }
                probed = true;
            }
        }
        if probed {
            step_inner(&edge).await;
            next_probe = tokio::time::Instant::now() + EVERY;
        } else {
            sync_handover(&edge, None).await;
        }
        wake_if_changed(&edge);
    }
}

/// Whether `cfg` still needs previous plain DNS listeners held for redirects or pending rule
/// removals.
pub(crate) fn retains_redirect_ports(cfg: &EdgeConfig) -> bool {
    policies(cfg).any(|p| p.redirect) || cfg.dns_cleanup_pending
}

/// Synchronises held/retained plain DNS listeners with the active config and helper proof.
/// When `newly_probed` is provided, those targets are held and persisted before they can be
/// reported to Core so a second port change before confirmation keeps every reported target open.
async fn sync_handover(edge: &Edge, newly_probed: Option<&BTreeSet<SocketAddr>>) {
    let active = edge.active();
    let Some(cfg) = active.config.as_ref().map(|c| &c.policy) else {
        return;
    };
    if !retains_redirect_ports(cfg) {
        edge.dns.listeners.clear_held_targets();
        edge.dns.listeners.release_unheld(edge).await;
        edge.dns.listeners.persist_retained(edge).await;
        return;
    }
    if let Some(probed) = newly_probed
        && !probed.is_empty()
    {
        edge.dns.listeners.add_held_targets(probed);
        edge.dns.listeners.persist_retained(edge).await;
    }
    let st = edge.fw.state.load();
    let helper_ready = st.connected
        && edge.fw.needed()
        && st.apply_error.is_none()
        && !st.conditions.helper_disabled
        && !st.conditions.dns_bypass;
    if !helper_ready {
        return;
    }
    let listeners = edge.dns.listeners.status();
    let probed_store = edge.dns.listeners.proven_targets();
    let effective_probed: &BTreeSet<SocketAddr> = newly_probed.unwrap_or(&probed_store);
    let (confirmed, all_moved) = proven_redirects(
        cfg,
        &edge.fw.ingress(),
        &st.conditions,
        &listeners,
        effective_probed,
    );
    if all_moved {
        edge.dns.listeners.set_confirmed_handover(confirmed);
        edge.dns.listeners.release_unheld(edge).await;
        edge.dns.listeners.persist_retained(edge).await;
    } else if !confirmed.is_empty() {
        edge.dns.listeners.note_confirmed_targets(&confirmed);
        edge.dns.listeners.persist_retained(edge).await;
    }
}

/// Looks the active config's networks up again ([`crate::firewall::FwClient::refresh_ingress`]).
pub(crate) fn refresh_ingress(edge: &Edge) {
    edge.fw.refresh_ingress(&edge.assignment);
}

/// One pass of [`run`]; returns whether the proven targets changed.
async fn step_inner(edge: &Arc<Edge>) -> bool {
    // Not every refresh: one that only confirms the table would starve a pass slower than the
    // refresh period.
    let mut updates = edge.dns.interfaces.subscribe_table_changes();
    refresh_ingress(edge);
    let active = edge.active();
    let Some(cfg) = active.config.as_ref().map(|c| &c.policy) else {
        return false;
    };
    // Targets: a listener a redirect would reach counts once it answers there.
    let wanted = candidates(cfg, &edge.fw.ingress(), &edge.dns.listeners.status());
    let mut proven = BTreeSet::new();
    for t in wanted {
        // A slow probe must not hold up enforcement on a changed or failed link read.
        // Discard incomplete proofs and let the outer subscription restart.
        let answered = tokio::select! {
            _ = updates.changed() => {
                refresh_ingress(edge);
                if edge.fw.ingress().stale || !edge.dns.interfaces.available() {
                    edge.dns.listeners.set_proven_targets(BTreeSet::new());
                }
                return false;
            }
            ok = crate::dns::pipeline::probe_listener(edge, t) => ok,
        };
        if answered {
            proven.insert(t);
        } else {
            tracing::debug!(target = %t, "the listener doesn't answer there yet");
        }
    }
    if updates.has_changed().unwrap_or(true) || !edge.dns.interfaces.available() {
        refresh_ingress(edge);
        if edge.fw.ingress().stale || !edge.dns.interfaces.available() {
            edge.dns.listeners.set_proven_targets(BTreeSet::new());
        }
        return false;
    }
    if edge.active().config_version != active.config_version {
        // These proofs are the last config's: probe again for the one in force.
        edge.dns.listeners.probe.notify_one();
        return false;
    }
    // Hold newly probed targets before advertising them to Core, and release obsolete ports once
    // every redirect is confirmed on the replacement.
    sync_handover(edge, Some(&proven)).await;
    let changed = edge.dns.listeners.set_proven_targets(proven);
    if changed {
        // UniFi's firewall lets a new port through before core moves the redirects to it.
        edge.controller.wake();
    }
    changed
}

/// Configured redirect networks that actually have an active redirect (reported by the helper's
/// `dns_coverage` or tracked as an active managed UniFi NAT rule).
fn active_redirect_networks<'a>(
    cfg: &'a EdgeConfig,
    ing: &Ingress,
    helper_conditions: &HelperConditions,
    state: &crate::state::State,
) -> Vec<&'a str> {
    let rule_active = |r: &picket_api::unifi_nat::NatRule| {
        use picket_api::unifi_nat::RuleState;
        // Conservatively include unresolved creates (`Creating` / `Unknown`) and earlier
        // generations: a redirect whose POST reply was lost or whose controller was replaced may
        // still be redirecting client traffic on the gateway.
        matches!(
            r.state,
            RuleState::Owned | RuleState::Creating | RuleState::Unknown
        )
    };
    policies(cfg)
        .filter(|p| p.redirect)
        .filter(|p| {
            let helper_redirect = ing.link(&p.network).is_ok_and(|l| {
                helper_conditions
                    .dns_coverage
                    .iter()
                    .any(|d| d.interface == l.interface && is_redirect(d))
            });
            let nat_redirect = state
                .applied
                .controller_nat_rules
                .values()
                .chain(state.unifi_nat.values())
                .any(|r| r.network == p.network && rule_active(r));
            helper_redirect || nat_redirect
        })
        .map(|p| p.network.as_str())
        .collect()
}

/// A clean stop: warns when networks' DNS is redirected to this edge by rules Picket manages,
/// as those queries fail until it returns.
pub fn warn_stop(edge: &Edge) {
    let active = edge.active();
    let Some(cfg) = active.config.as_ref().map(|c| &c.policy) else {
        return;
    };
    let ing = edge.fw.ingress();
    let fw_state = edge.fw.state.load();
    let st = edge.state.get();
    let managed = active_redirect_networks(cfg, &ing, &fw_state.conditions, &st);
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
    use picket_api::helper::{FwNetwork, ListenerTarget};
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

    fn cfg(policies: Vec<AppliedNetwork>, bind: &str) -> EdgeConfig {
        let mut c = EdgeConfig::default();
        c.unifi.controller = Some(picket_api::unifi::ControllerConfig::default());
        c.unifi.networks = policies;
        c.listeners = vec![Listener {
            id: "dns".into(),
            proto: ListenerProto::Dns,
            bind: bind.into(),
            ..Default::default()
        }];
        c
    }

    fn pol(n: &str, redirect: bool, destination: FwMode) -> AppliedNetwork {
        AppliedNetwork {
            network: n.into(),
            redirect,
            destination,
            add_entries: true,
            granularity: picket_api::edge_config::FwGranularity::PerDevice,
            on_full: picket_api::edge_config::OnFull::ReplyAnyway,
            confirm_before_answer: false,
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
                NetworkAssignment {
                    routed: true,
                    ..net("vpn-enforced", &["10.9.0.1/24"])
                },
            ],
            ..Default::default()
        }
    }

    /// Its DNS goes to the first address Core prefers that is on one interface here. Without the tunnel or
    /// such an address nothing is redirected.
    #[test]
    fn an_ipsec_tunnels_dns_goes_to_a_lans_address() {
        let targets = ["192.168.20.1", "192.168.10.1"]
            .map(|a| a.parse().unwrap())
            .to_vec();
        let mut a = assignment();
        a.networks.push(NetworkAssignment {
            routed: true,
            tunnel: Some(picket_api::unifi::Tunnel {
                interface: "vti64".into(),
                remote: vec!["203.0.113.0/24".into()],
            }),
            dns_targets: targets,
            ..net("site", &[])
        });
        let c = cfg(vec![pol("site", true, FwMode::Off)], "[::]:53");
        let both = [("192.168.10.1", 10), ("192.168.20.1", 20)];
        let names = [(10, "br10"), (20, "br20"), (64, "vti64")];
        let at = |t: &Table| {
            let ing = ingress(&c, Some(&a), t);
            let l = ing.link("site")?.clone();
            assert_eq!(l.interface, "vti64");
            let remote = RemoteNets {
                interface: "vti64".into(),
                nets: vec!["203.0.113.0/24".into()],
            };
            assert_eq!(apply_parts(&c, &ing).1[0].remote, [remote]);
            Ok::<_, String>(l.gateways[0].to_string())
        };
        assert_eq!(at(&table(&both, &names)).unwrap(), "192.168.20.1");
        assert_eq!(at(&table(&both[..1], &names)).unwrap(), "192.168.10.1");
        let mut shared = table(&both, &names);
        shared.shared.insert("192.168.20.1".parse().unwrap());
        assert_eq!(at(&shared).unwrap(), "192.168.10.1");
        assert!(at(&table(&[], &names)).unwrap_err().contains("no LAN"));
        assert!(
            at(&table(&both, &names[..2]))
                .unwrap_err()
                .contains("isn't on this gateway")
        );
    }

    #[test]
    fn ingress_comes_from_the_link_holding_the_gateway_address() {
        let t = table(
            &[
                ("192.168.10.1", 10),
                ("fd10::1", 10),
                ("192.168.20.1", 20),
                ("10.8.0.1", 30),
                ("10.9.0.1", 31),
            ],
            &[(10, "br10"), (20, "br20"), (30, "wgsrv1"), (31, "wgsrv2")],
        );
        let c = cfg(
            vec![
                pol("n10", true, FwMode::Enforce),
                pol("n20", true, FwMode::Off),
                pol("n30", true, FwMode::Off),
                pol("vpn", true, FwMode::Off),
                pol("vpn-enforced", true, FwMode::Enforce),
                pol("gone", true, FwMode::Off),
                pol("idle", false, FwMode::Off),
            ],
            "[::]:53",
        );
        let a = assignment();
        let ing = ingress(&c, Some(&a), &t);
        let l = ing.link("n10").unwrap();
        assert_eq!(l.interface, "br10");
        assert_eq!(l.gateways.len(), 2);
        assert_eq!(ing.link("n20").unwrap().interface, "br20");
        assert!(ing.link("n30").unwrap_err().contains("configured on this edge"));
        assert_eq!(ing.link("vpn").unwrap().interface, "wgsrv1");
        assert!(ing.link("vpn-enforced").unwrap_err().contains("destinations"));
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
        assert_eq!(
            checks,
            [RedirectCheck {
                interfaces: vec!["br10".into(), "br20".into(), "wgsrv1".into()],
                port: 53,
                remote: vec![],
            }]
        );
    }

    /// A gateway address on two interfaces names neither: the network's policy goes to no
    /// interface rather than to the last one read.
    #[test]
    fn a_gateway_address_on_two_interfaces_resolves_to_none() {
        let mut t = table(
            &[("192.168.10.1", 20), ("192.168.20.1", 20)],
            &[(10, "br10"), (20, "br20")],
        );
        t.shared.insert("192.168.10.1".parse().unwrap());
        let c = cfg(
            vec![
                pol("n10", true, FwMode::Enforce),
                pol("n20", true, FwMode::Monitor),
            ],
            "[::]:53",
        );
        let ing = ingress(&c, Some(&assignment()), &t);
        assert!(ing.link("n10").unwrap_err().contains("several interfaces"));
        assert_eq!(ing.link("n20").unwrap().interface, "br20");
        let (modes, _) = apply_parts(&c, &ing);
        assert_eq!(
            modes,
            vec![InterfaceMode {
                name: "br20".into(),
                mode: FwMode::Monitor
            }]
        );
    }

    #[test]
    fn two_networks_on_one_link_apply_neither() {
        let t = table(&[("192.168.10.1", 10), ("192.168.20.1", 10)], &[(10, "br10")]);
        let c = cfg(
            vec![
                pol("n10", true, FwMode::Monitor),
                pol("n20", true, FwMode::Enforce),
            ],
            "[::]:53",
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

    /// The helper's coverage of `family` on `iface`: `port` set, a redirect proven to reach the
    /// listener at that port; `None`, nothing proven.
    fn cov(iface: &str, family: &str, port: Option<u16>) -> DnsCoverage {
        DnsCoverage {
            interface: iface.into(),
            family: family.into(),
            coverage: if port.is_some() { "redirect" } else { "missing" }.into(),
            listener: port.map(|port| ListenerTarget { port }),
            conntrack_pending: false,
            reason: None,
        }
    }

    fn bound(bind: &str, local: &str) -> ListenerStatus {
        ListenerStatus {
            id: "dns".into(),
            proto: ListenerProto::Dns,
            bind: bind.into(),
            local: Some(vec![local.parse().unwrap()]),
            state: ListenerState::Bound,
            error: None,
        }
    }

    #[test]
    fn each_family_reports_what_the_helper_proved() {
        let c = cfg(vec![pol("n10", true, FwMode::Enforce)], "[::]:5353");
        let mut ing = Ingress::default();
        ing.networks.insert(
            "n10".into(),
            Ok(Link {
                interface: "br10".into(),
                gateways: vec!["fd10::1".parse().unwrap(), "192.168.10.1".parse().unwrap()],
                remote: vec![],
            }),
        );
        let helper = HelperConditions {
            dns_coverage: vec![
                cov("br10", "ipv4", Some(5353)),
                DnsCoverage {
                    reason: Some("the ipv6 filter table can't be read (lock_timeout)".into()),
                    ..cov("br10", "ipv6", None)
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
        let l = [bound("[::]:5353", "[::]:5353")];
        let target: SocketAddr = "192.168.10.1:5353".parse().unwrap();
        assert_eq!(candidates(&c, &ing, &l), BTreeSet::from([target]));
        // Bound, but no probe answered there yet: no target, and why.
        let s = status(&c, &ing, &helper, None, &l, &BTreeSet::new());
        assert_eq!(s[0].families[0].target, None);
        assert_eq!(s[0].families[0].dns, DnsState::Redirect);
        let s = status(&c, &ing, &helper, None, &l, &BTreeSet::from([target]));
        let f4 = &s[0].families[0];
        assert_eq!(
            (f4.dns, f4.destination),
            (DnsState::Redirect, DestinationState::Active)
        );
        assert_eq!(f4.target, Some("192.168.10.1:5353".parse().unwrap()));
        let f6 = &s[0].families[1];
        // The IPv6 read failed: missing, with why; no target; Enforce never claimed.
        assert_eq!(f6.dns, DnsState::Missing);
        assert!(f6.dns_reason.as_deref().unwrap().contains("filter table"));
        assert_eq!(f6.target, None);
        assert_eq!(f6.destination, DestinationState::Unavailable);
        assert!(f6.destination_reason.as_deref().unwrap().contains("source set"));

        // No helper: nothing proven, whatever its last report said.
        let s = status(
            &c,
            &ing,
            &helper,
            Some("the firewall helper is unreachable"),
            &l,
            &BTreeSet::from([target]),
        );
        assert!(s[0].families.iter().all(|f| f.dns == DnsState::Unavailable
            && f.destination == DestinationState::Unavailable
            && f.dns_reason.as_deref() == Some("the firewall helper is unreachable")));

        // A listener that isn't bound is no target.
        let s = status(&c, &ing, &helper, None, &[], &BTreeSet::from([target]));
        assert_eq!(s[0].families[0].target, None);
    }

    fn link10() -> Ingress {
        let mut ing = Ingress::default();
        ing.networks.insert(
            "n10".into(),
            Ok(Link {
                interface: "br10".into(),
                gateways: vec!["192.168.10.1".parse().unwrap(), "fd10::1".parse().unwrap()],
                remote: vec![],
            }),
        );
        ing
    }

    fn helper(dns_coverage: Vec<DnsCoverage>) -> HelperConditions {
        HelperConditions {
            dns_coverage,
            ..Default::default()
        }
    }

    /// A listener moves from port 53 to 5353. The redirect counts once it reaches the new port: a coverage report of the earlier check (port 53) never proves the new
    /// listener, nor does an ingress the last interface read couldn't confirm.
    #[test]
    fn a_redirect_counts_only_once_it_reaches_the_current_listener() {
        let c = cfg(vec![pol("n10", true, FwMode::Off)], "[::]:5353");
        let ing = link10();
        let l = [bound("[::]:5353", "[::]:5353")];
        let t4: SocketAddr = "192.168.10.1:5353".parse().unwrap();
        assert_eq!(candidates(&c, &ing, &l), BTreeSet::from([t4]));
        let probed = BTreeSet::from([t4]);
        let (_, checks) = apply_parts(&c, &ing);
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].port, 5353);

        // The redirect is still proven to the old port only.
        let old = helper(vec![cov("br10", "ipv4", Some(53))]);
        let s = status(&c, &ing, &old, None, &l, &probed);
        assert_eq!(s[0].families[0].dns, DnsState::Missing, "{:?}", s[0].families[0]);
        assert!(
            s[0].families[0]
                .dns_reason
                .as_deref()
                .unwrap()
                .contains("current listener")
        );
        let moved = helper(vec![cov("br10", "ipv4", Some(5353))]);
        let s = status(&c, &ing, &moved, None, &l, &probed);
        assert_eq!(s[0].families[0].dns, DnsState::Redirect);
        // The last interface read failed: the helper keeps the last resolution, but nothing is
        // proven, reported verified or offered as a target.
        let mut stale_ing = ing.clone();
        stale_ing.stale = true;
        assert_eq!(apply_parts(&c, &stale_ing), apply_parts(&c, &ing));
        assert!(candidates(&c, &stale_ing, &l).is_empty());
        let s = status(&c, &stale_ing, &moved, None, &l, &probed);
        assert_eq!(s[0].interface, None);
        assert!(
            s[0].ingress_reason
                .as_deref()
                .unwrap()
                .contains("interfaces can't be read")
        );
        assert!(
            s[0].families
                .iter()
                .all(|f| f.dns == DnsState::Unavailable && f.target.is_none())
        );
    }

    /// Only IPv4 is redirected and targeted; IPv6 is rejected. A listener that isn't on every
    /// address takes no redirect, and nothing is asked of the helper for one.
    #[test]
    fn only_the_families_and_listener_that_serve_are_targeted() {
        let ing = link10();
        let l = [bound("[::]:53", "[::]:53")];
        let t4: SocketAddr = "192.168.10.1:53".parse().unwrap();
        let c = cfg(vec![pol("n10", true, FwMode::Off)], "[::]:53");
        assert_eq!(candidates(&c, &ing, &l), BTreeSet::from([t4]));
        let h = helper(vec![
            cov("br10", "ipv4", Some(53)),
            DnsCoverage {
                coverage: "reject".into(),
                ..cov("br10", "ipv6", None)
            },
        ]);
        let s = status(&c, &ing, &h, None, &l, &BTreeSet::from([t4]));
        assert_eq!(
            (s[0].families[1].dns, s[0].families[1].target),
            (DnsState::Reject, None)
        );

        for bind in ["192.168.10.1:53", "0.0.0.0:53"] {
            let c = cfg(vec![pol("n10", true, FwMode::Off)], bind);
            assert!(apply_parts(&c, &ing).1.is_empty(), "{bind}");
            assert!(candidates(&c, &ing, &[bound(bind, bind)]).is_empty(), "{bind}");
        }
    }

    #[test]
    fn warn_stop_includes_only_networks_with_active_redirects() {
        use picket_api::unifi_nat::{Family, NatRule, RuleState};
        let ing = link10();
        let c = cfg(
            vec![
                pol("n10", true, FwMode::Off),
                pol("n20", true, FwMode::Off),
                pol("n30", false, FwMode::Off),
            ],
            "[::]:53",
        );
        let empty_conds = HelperConditions::default();
        let mut st = crate::state::State::default();
        // Configured redirects that were never active (and non-active rule states) are omitted.
        assert!(active_redirect_networks(&c, &ing, &empty_conds, &st).is_empty());
        st.applied.controller_nat_rules.insert(
            "fedcba9876543210".into(),
            NatRule {
                marker: "fedcba9876543210".into(),
                key: "k20-removed".into(),
                generation: String::new(),
                edge: "e1".into(),
                network: "n20".into(),
                family: Family::Ipv4,
                rule_id: Some("r-gone".into()),
                target: None,
                state: RuleState::Removed,
                remove: false,
                error: None,
                at: 1,
            },
        );
        assert!(active_redirect_networks(&c, &ing, &empty_conds, &st).is_empty());

        // Helper reporting `redirect` activates n10; an unresolved `Creating` NAT rule (even
        // without rule_id or from an earlier generation) conservatively activates n20.
        let conds = helper(vec![cov("br10", "ipv4", Some(53))]);
        assert_eq!(active_redirect_networks(&c, &ing, &conds, &st), vec!["n10"]);

        st.unifi_nat.insert(
            "0123456789abcdef".into(),
            NatRule {
                marker: "0123456789abcdef".into(),
                key: "k20".into(),
                generation: "old-gen".into(),
                edge: "e1".into(),
                network: "n20".into(),
                family: Family::Ipv4,
                rule_id: None,
                target: None,
                state: RuleState::Creating,
                remove: false,
                error: None,
                at: 1,
            },
        );
        assert_eq!(active_redirect_networks(&c, &ing, &empty_conds, &st), vec!["n20"]);
        assert_eq!(
            active_redirect_networks(&c, &ing, &conds, &st),
            vec!["n10", "n20"]
        );
    }

    #[tokio::test]
    async fn report_in_uses_controller_generation_from_the_given_active_state() {
        use crate::assignment::{Held, Slot};
        use crate::dns::interfaces::{Interfaces, Table};
        use crate::service::{Options, Tuning, start};
        use picket_api::unifi::{Assignment, AssignmentLease};

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("edge.json");
        let data_dir = dir.path().join("data");
        let run_dir = dir.path().join("run");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&run_dir).unwrap();
        std::fs::write(&cfg_path, b"{}").unwrap();

        let ifs = Interfaces::simulated(Table::default());
        let tuning = Tuning {
            interfaces: Some(Arc::clone(&ifs)),
            ..Default::default()
        };
        let r = start(
            Options {
                config: Some(cfg_path),
                data_dir: Some(data_dir),
                runtime_dir: run_dir,
            },
            tuning,
            |_| {},
        )
        .await
        .unwrap();

        let mk_active = |gen_id: &str| {
            let a = Assignment {
                generation: gen_id.into(),
                ..Default::default()
            };
            let now = jiff::Timestamp::now().as_second();
            let slot = Arc::new(Slot::new(Some(Arc::new(Held {
                lease: AssignmentLease {
                    id: format!("asgn-{gen_id}"),
                    read_id: Some(format!("read-{gen_id}")),
                    observed_at: now,
                    expires_at: now + 3600,
                },
                assignment: Arc::new(a),
                paired: crate::assignment::Paired {
                    config: None,
                    next: None,
                },
                boot_expires: None,
            }))));
            let desired = crate::desired::Desired {
                policy: Arc::new(cfg(vec![pol("n10", true, FwMode::Off)], "[::]:53")),
                ..Default::default()
            };
            Arc::new(crate::edge::ActiveState {
                config: Some(Arc::new(desired)),
                assignment: Some(slot),
                ..Default::default()
            })
        };

        let first = mk_active("gen-1");
        r.edge.publish_active(first);
        let old_active = r.edge.active();
        // Publish a second active state with generation gen-2.
        let second = mk_active("gen-2");
        r.edge.publish_active(second);

        let old_rows = report_in(&r.edge, &old_active);
        assert_eq!(old_rows.len(), 1);
        assert_eq!(
            old_rows[0].generation, "gen-1",
            "report_in must read controller generation from the active state being reported"
        );
        let new_rows = report(&r.edge);
        assert_eq!(new_rows.len(), 1);
        assert_eq!(new_rows[0].generation, "gen-2");
        r.shutdown().await;
    }

    #[test]
    fn proven_redirects_wait_for_the_conntrack_flush_and_cleanup() {
        let ing = link10();
        let l = [bound("[::]:5353", "[::]:5353")];
        let t4: SocketAddr = "192.168.10.1:5353".parse().unwrap();
        let probed = BTreeSet::from([t4]);
        let none = BTreeSet::new();
        // What the IPv6 reject reports doesn't matter: it sends nothing to a listener.
        let v4 = |d: DnsCoverage| helper(vec![d, cov("br10", "ipv6", None)]);

        let c = cfg(vec![pol("n10", true, FwMode::Off)], "[::]:5353");
        let old = v4(cov("br10", "ipv4", Some(53)));
        assert_eq!(
            proven_redirects(&c, &ing, &old, &l, &probed),
            (none.clone(), false)
        );
        let flushing = v4(DnsCoverage {
            conntrack_pending: true,
            ..cov("br10", "ipv4", Some(5353))
        });
        assert_eq!(
            proven_redirects(&c, &ing, &flushing, &l, &probed),
            (none.clone(), false)
        );
        let moved = v4(cov("br10", "ipv4", Some(5353)));
        assert_eq!(
            proven_redirects(&c, &ing, &moved, &l, &probed),
            (probed.clone(), true)
        );

        // A guest network where UniFi answers guests who haven't signed in has moved too: those
        // queries reach no Picket port, old or new.
        let guest = |port| {
            v4(DnsCoverage {
                coverage: AFTER_SIGN_IN.into(),
                ..cov("br10", "ipv4", Some(port))
            })
        };
        assert_eq!(
            proven_redirects(&c, &ing, &guest(5353), &l, &probed),
            (probed.clone(), true)
        );
        assert_eq!(proven_redirects(&c, &ing, &guest(53), &l, &probed), (none, false));
        let s = status(&c, &ing, &guest(5353), None, &l, &probed);
        assert_eq!(s[0].families[0].dns, DnsState::RedirectAfterSignIn);
        assert_eq!(s[0].families[0].target, Some(t4));
        let s = status(&c, &ing, &guest(53), None, &l, &probed);
        assert_eq!(s[0].families[0].dns, DnsState::Missing);

        // Cleanup pending for a removed network holds release until cleared.
        let mut pending = c.clone();
        pending.dns_cleanup_pending = true;
        assert_eq!(
            proven_redirects(&pending, &ing, &moved, &l, &probed),
            (probed.clone(), false)
        );
    }
}
