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
//!   force stay in force), but it proves nothing: no network is reported verified, no target
//!   is offered and no held port is released until a fresh read resolves it again.
//! - **Helper** ([`apply_parts`]): each resolved network's destination mode becomes its
//!   interface's [`FwMode`]; each network that checks or manages its redirect gets a redirect
//!   check toward the `dns` listener that serves its interface in each family (one listener
//!   for both, or one per family), with an IPv6 redirect or reject as its policy says. The
//!   helper alone decides whether an Enforce network gets an accepting jump: never without a
//!   verified UniFi block.
//! - **Status** ([`status`]): per network and family, what the helper proved on its last pass
//!   (never a remembered result), and the listener a redirect must reach. A missing helper, an
//!   unresolved interface and a failed read are reported as such, never as protection.
//! - **Targets** ([`step`]): a listener is a redirect's target only once it answers there: the
//!   internal test query over UDP and a TCP connection, at the network's gateway address and
//!   the listener's port ([`crate::dns::pipeline::probe_listener`]). Core moves a managed
//!   redirect to a new listener only once the edge reports it, so a redirect never points at a
//!   listener that doesn't work yet.
//! - **Listener replacement** ([`run`]): a redirect's proven port is held
//!   ([`crate::dns::listeners::ListenerManager::hold_targets`]), so a `dns` listener a new config
//!   moves keeps serving its old port until every redirected network and family is proven to
//!   reach its current target: the helper's coverage names the listener the config names now
//!   (never a proof of an earlier check), and that listener answers there. Until then, ports
//!   proven now are added to the held ones and none is released. The held endpoints and the
//!   listeners kept on them are in `state.json`: a restart binds them again. While the helper
//!   can't be asked, or the interfaces can't be read, nothing is proven and the held endpoints stay
//!   held.
//! - **Planned stop** ([`warn_stop`]): a clean stop with managed redirects in place warns that
//!   those networks' DNS fails until the edge returns. The redirects stay, so queries fail
//!   closed; `picket-edge-helper dns-bypass on` restores DNS locally without core or the
//!   controller.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use picket_api::edge_config::{EdgeConfig, FwMode, Listener, ListenerProto};
use picket_api::helper::{
    Conditions as HelperConditions, DnsCoverage, InterfaceMode, ListenerTarget, RedirectCheck,
};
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
    /// The last interface read failed: the links are the last resolution, kept for what the
    /// helper enforces but proving nothing ([`Self::verified`]).
    pub stale: bool,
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
}

/// The policies that ask anything of the helper, while the config is an integrated edge's.
pub fn policies(cfg: &EdgeConfig) -> impl Iterator<Item = &NetworkPolicy> {
    cfg.unifi
        .networks
        .iter()
        .filter(|p| cfg.unifi.integrated() && p.needs_helper())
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

fn specific(a: SocketAddr) -> Option<IpAddr> {
    let ip = a.ip().to_canonical();
    (!picket_api::is_unspecified(ip)).then_some(ip)
}

/// Whether a `dns` listener bound at `bind` takes `family`'s queries: a specific address of that
/// family; an IPv4 wildcard, IPv4 only; an IPv6 wildcard, both (it is dual-stack).
fn serves(bind: SocketAddr, family: Family) -> bool {
    match specific(bind) {
        Some(ip) => Family::of(ip) == family,
        None => family == Family::Ipv4 || bind.ip().to_canonical().is_ipv6(),
    }
}

/// The `dns` listener that serves `family` on `link`, and its bind: the first in config order
/// whose bind takes the family, one bound to every address or to the network's own gateway
/// address before one bound to another network's.
fn dns_listener<'a>(cfg: &'a EdgeConfig, link: &Link, family: Family) -> Option<(&'a Listener, SocketAddr)> {
    let serving = || {
        cfg.listeners
            .iter()
            .filter(|l| l.proto == ListenerProto::Dns)
            .filter(|l| l.interfaces.is_empty() || l.interfaces.contains(&link.interface))
            .filter_map(|l| l.bind.parse::<SocketAddr>().ok().map(|b| (l, b)))
            .filter(|(_, b)| serves(*b, family))
    };
    serving()
        .find(|(_, b)| specific(*b).is_none_or(|ip| link.gateways.contains(&ip)))
        .or_else(|| serving().next())
}

/// The listener a redirect of `family` on `link` must target, as the config names it.
fn listener_target(cfg: &EdgeConfig, link: &Link, family: Family) -> Option<ListenerTarget> {
    dns_listener(cfg, link, family).map(|(_, b)| ListenerTarget {
        port: b.port(),
        addr: specific(b),
    })
}

/// The helper's last coverage of `family` on `iface`, if any.
fn coverage<'a>(helper: &'a HelperConditions, iface: &str, family: Family) -> Option<&'a DnsCoverage> {
    helper
        .dns_coverage
        .iter()
        .find(|d| d.interface == iface && d.family == family.as_str())
}

/// Whether the helper's last report proves `family`'s redirect on `link` reaching the listener
/// the config names now (a proof of an earlier check names another).
fn redirect_proven(cfg: &EdgeConfig, helper: &HelperConditions, link: &Link, family: Family) -> bool {
    let want = listener_target(cfg, link, family);
    coverage(helper, &link.interface, family)
        .is_some_and(|d| d.coverage == "redirect" && want.is_some() && d.listener == want)
}

/// What the helper applies for an integrated config: interface modes and redirect checks.
pub fn apply_parts(cfg: &EdgeConfig, ing: &Ingress) -> (Vec<InterfaceMode>, Vec<RedirectCheck>) {
    let mut modes = Vec::new();
    type Key = (ListenerTarget, bool, Option<ListenerTarget>);
    let mut checks: BTreeMap<Key, BTreeSet<String>> = BTreeMap::new();
    for p in policies(cfg) {
        let Ok(link) = ing.link(&p.network) else { continue };
        if p.destination != FwMode::Off {
            modes.push(InterfaceMode {
                name: link.interface.clone(),
                mode: p.destination,
            });
        }
        if p.redirect != RedirectMode::Off
            && let Some(v4) = listener_target(cfg, link, Family::Ipv4)
        {
            let ipv6 = p.ipv6 == Ipv6Dns::Redirect;
            // IPv6's own listener when it isn't IPv4's. With none serving IPv6 the check names
            // IPv4's, and the status never takes its coverage for IPv6 ([`redirect_proven`]).
            let v6 = ipv6
                .then(|| listener_target(cfg, link, Family::Ipv6))
                .flatten()
                .filter(|l| *l != v4);
            checks
                .entry((v4, ipv6, v6))
                .or_default()
                .insert(link.interface.clone());
        }
    }
    let checks = checks
        .into_iter()
        .map(|((v4, ipv6, ipv6_listener), ifs)| RedirectCheck {
            interfaces: ifs.into_iter().collect(),
            port: v4.port,
            addr: v4.addr,
            ipv6,
            ipv6_listener,
        })
        .collect();
    (modes, checks)
}

/// Where a redirect of `family` on `link` must go: the bound `dns` listener serving the
/// interface in that family ([`dns_listener`]), at the network's gateway address when it binds a
/// wildcard. `None` while none is bound.
pub fn target(
    cfg: &EdgeConfig,
    listeners: &[ListenerStatus],
    link: &Link,
    family: Family,
) -> Option<SocketAddr> {
    let (l, _) = dns_listener(cfg, link, family)?;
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

fn status_link<'a>(ing: &'a Ingress, policy: &NetworkPolicy, status: &mut NetworkStatus) -> Option<&'a Link> {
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
    for p in cfg.unifi.networks.iter().filter(|_| cfg.unifi.integrated()) {
        let mut s = NetworkStatus {
            network: p.network.clone(),
            redirect: p.redirect,
            ipv6: p.ipv6,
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
                if p.redirect != RedirectMode::Off {
                    fs.dns = DnsState::Unavailable;
                    fs.dns_reason = Some(why.clone());
                }
                if p.destination != FwMode::Off {
                    fs.destination = DestinationState::Unavailable;
                    fs.destination_reason = Some(why.clone());
                }
            } else if let Some(l) = link {
                if p.redirect != RedirectMode::Off {
                    dns_status(&mut fs, cfg, p, helper, l, listeners, proven);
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
    p: &NetworkPolicy,
    helper: &HelperConditions,
    l: &Link,
    listeners: &[ListenerStatus],
    proven: &BTreeSet<SocketAddr>,
) {
    let f = fs.family;
    let redirected = p.redirected().contains(&f);
    match coverage(helper, &l.interface, f) {
        Some(d) if redirected && d.reason.is_none() && listener_target(cfg, l, f).is_none() => {
            fs.dns = DnsState::Missing;
            fs.dns_reason = Some(format!(
                "no dns listener serves {} on the network's interface",
                f.as_str()
            ));
        }
        Some(d) => {
            fs.dns = match d.coverage.as_str() {
                "redirect" if redirected && redirect_proven(cfg, helper, l, f) => DnsState::Redirect,
                "redirect" => {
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
        None if listener_target(cfg, l, Family::Ipv4).is_none() => {
            fs.dns = DnsState::Missing;
            fs.dns_reason = Some("no dns listener serves the network's interface".into());
        }
        None => {
            fs.dns = DnsState::Missing;
            fs.dns_reason = Some("not checked yet".into());
        }
    }
    if redirected {
        let bound = target(cfg, listeners, l, f);
        fs.target = bound.filter(|t| proven.contains(t));
        if fs.target.is_none() && fs.dns_reason.is_none() && fs.dns != DnsState::Redirect {
            fs.dns_reason = Some(match (bound, f) {
                (Some(t), _) => format!("the listener at {t} hasn't answered a probe yet"),
                (None, Family::Ipv6) => "no bound listener or IPv6 gateway address to redirect to".into(),
                (None, Family::Ipv4) => "no bound listener to redirect to".into(),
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
        if st.connected && edge.fw.needed() {
            st.apply_error.as_deref()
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

/// The targets redirects would reach now: each resolved network's bound `dns` listener, per
/// redirected family ([`target`]).
pub fn candidates(cfg: &EdgeConfig, ing: &Ingress, listeners: &[ListenerStatus]) -> BTreeSet<SocketAddr> {
    let mut out = BTreeSet::new();
    for p in policies(cfg).filter(|p| p.redirect != RedirectMode::Off) {
        let Ok(l) = ing.verified(&p.network) else { continue };
        for f in p.redirected() {
            out.extend(target(cfg, listeners, l, *f));
        }
    }
    out
}

/// The redirect endpoints proven now, and whether every redirected network and family is: its
/// ingress verified by a fresh read, the helper's last report proving its redirect reaches the
/// listener the config names now ([`redirect_proven`]), and that listener answering at its
/// target (`probed`). A port only some networks or families are proven to reach is in the set,
/// with `false`: the ports redirects reached before stay held.
pub fn proven_redirects(
    cfg: &EdgeConfig,
    ing: &Ingress,
    helper: &HelperConditions,
    listeners: &[ListenerStatus],
    probed: &BTreeSet<SocketAddr>,
) -> (BTreeSet<SocketAddr>, bool) {
    let mut endpoints = BTreeSet::new();
    let mut all = !cfg.dns_cleanup_pending;
    for p in policies(cfg).filter(|p| p.redirect != RedirectMode::Off) {
        let Ok(l) = ing.verified(&p.network) else {
            all = false;
            continue;
        };
        for f in p.redirected() {
            match target(cfg, listeners, l, *f) {
                Some(t) if probed.contains(&t) && redirect_proven(cfg, helper, l, *f) => {
                    endpoints.insert(t);
                }
                _ => all = false,
            }
        }
    }
    (endpoints, all)
}

/// How often ingress is re-resolved without a change notice.
const EVERY: Duration = Duration::from_secs(10);

/// Keeps the helper's networks on the current ingress, and the listener endpoints redirects reach
/// held until a replacement is proven.
pub async fn run(edge: Arc<Edge>) -> anyhow::Result<()> {
    let mut inventory = edge.dns.interfaces.subscribe_complete_inventory();
    // What the edge held when it stopped: kept until a replacement is proven.
    let mut held: BTreeSet<SocketAddr> = edge.state.get().dns_held_targets.iter().copied().collect();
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

fn refresh_ingress(edge: &Edge) {
    let active = edge.active();
    let Some(cfg) = active.config.as_ref().map(|c| &c.policy) else {
        return;
    };
    if cfg.unifi.integrated() {
        let snap = edge.dns.interfaces.snapshot();
        if let Some(table) = snap.fresh_table() {
            let held_a = edge.assignment.held();
            let ing = ingress(cfg, held_a.as_ref().map(|h| h.assignment.as_ref()), table);
            edge.fw.set_ingress(ing);
        } else {
            // The helper keeps the last resolution; nothing is proven from it.
            let mut ing = (*edge.fw.ingress()).clone();
            ing.stale = true;
            edge.fw.set_ingress(ing);
        }
    }
}

/// One pass of [`run`].
pub async fn step(edge: &Arc<Edge>, held: &mut BTreeSet<SocketAddr>) {
    refresh_ingress(edge);
    let mut updates = edge.dns.interfaces.subscribe_complete_inventory();
    let active = edge.active();
    let Some(cfg) = active.config.as_ref().map(|c| &c.policy) else {
        return;
    };
    // Targets: a listener a redirect would reach counts once it answers there.
    let wanted = candidates(cfg, &edge.fw.ingress(), &edge.dns.listeners.status());
    let mut proven = BTreeSet::new();
    for t in wanted {
        // A slow probe must not hold up enforcement on a changed link.
        // Discard incomplete proofs and let the outer subscription restart.
        let answered = tokio::select! {
            _ = updates.changed() => {
                refresh_ingress(edge);
                return;
            }
            ok = crate::dns::pipeline::probe_listener(edge,t) => ok,
        };
        if answered {
            proven.insert(t);
        } else {
            tracing::debug!(target = %t, "the listener doesn't answer there yet");
        }
    }
    if edge.active().config_version != active.config_version {
        return;
    }
    // Listener replacement: once every redirect is proven to reach its current target, hold
    // just those endpoints; until then, add the ones proven now and release nothing.
    let wants_redirect = policies(cfg).any(|p| p.redirect != RedirectMode::Off);
    if !wants_redirect && held.is_empty() {
        edge.dns.listeners.set_proven_targets(proven);
        return;
    }
    let st = edge.fw.state.load();
    let (endpoints, all) = if st.connected && st.apply_error.is_none() {
        proven_redirects(
            cfg,
            &edge.fw.ingress(),
            &st.conditions,
            &edge.dns.listeners.status(),
            &proven,
        )
    } else {
        (BTreeSet::new(), false)
    };
    edge.dns.listeners.set_proven_targets(proven);
    if !wants_redirect && !cfg.dns_cleanup_pending {
        held.clear();
    } else if all {
        *held = endpoints;
    } else {
        held.extend(endpoints);
    }
    edge.dns.listeners.hold_targets(held.iter().copied().collect());
    if edge.dns.listeners.release_unheld().await > 0 {
        tracing::info!(endpoints = ?held, "the redirect reaches the replacement listener: the old one is closed");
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
        c.unifi.controller = Some(picket_api::unifi::ControllerConfig::default());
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
                pol("n10", RedirectMode::Manage, Ipv6Dns::Reject, FwMode::Enforce),
                pol("n20", RedirectMode::Check, Ipv6Dns::Reject, FwMode::Monitor),
            ],
            "0.0.0.0:53",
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
        c.unifi.controller = None;
        assert_eq!(policies(&c).count(), 0);
        assert!(
            status(
                &c,
                &Ingress::default(),
                &HelperConditions::default(),
                None,
                &[],
                &BTreeSet::new()
            )
            .is_empty()
        );
    }

    /// The helper's coverage of `family` on `iface`: `port` set, a redirect proven to reach the
    /// listener at that port (and `addr`); `None`, nothing proven.
    fn cov(iface: &str, family: &str, port: Option<u16>, addr: Option<&str>) -> DnsCoverage {
        DnsCoverage {
            interface: iface.into(),
            family: family.into(),
            coverage: if port.is_some() { "redirect" } else { "missing" }.into(),
            listener: port.map(|port| ListenerTarget {
                port,
                addr: addr.map(|a| a.parse().unwrap()),
            }),
            reason: None,
        }
    }

    fn bound(bind: &str, local: &str) -> ListenerStatus {
        bound_as("dns", bind, local)
    }

    fn bound_as(id: &str, bind: &str, local: &str) -> ListenerStatus {
        ListenerStatus {
            id: id.into(),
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
            "[::]:5353",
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
                cov("br10", "ipv4", Some(5353), None),
                DnsCoverage {
                    reason: Some("the ipv6 nat table can't be read (lock_timeout)".into()),
                    ..cov("br10", "ipv6", None, None)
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
        // The IPv6 read failed: missing, with why; no link-local target; Enforce never claimed.
        assert_eq!(f6.dns, DnsState::Missing);
        assert!(f6.dns_reason.as_deref().unwrap().contains("nat table"));
        assert_eq!(f6.target, None);
        assert_eq!(f6.destination, DestinationState::Unavailable);
        assert!(f6.destination_reason.as_deref().unwrap().contains("source set"));
        assert_eq!(
            proven_redirects(&c, &ing, &helper, &l, &BTreeSet::from([target])),
            (BTreeSet::from([target]), false),
            "the IPv4 redirect proves the port; IPv6's isn't proven"
        );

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

    /// Each network with a listener of its own at its gateway address redirects to that one,
    /// whatever their order.
    #[test]
    fn a_network_takes_the_listener_at_its_own_gateway() {
        let mut c = cfg(vec![], "192.168.20.1:53");
        let mut own = c.listeners[0].clone();
        own.id = "dns10".into();
        own.bind = "192.168.10.1:53".into();
        c.listeners.push(own);
        let l = [
            bound("192.168.20.1:53", "192.168.20.1:53"),
            bound_as("dns10", "192.168.10.1:53", "192.168.10.1:53"),
        ];
        let at = |gateway: &str| {
            let link = Link {
                interface: "br10".into(),
                gateways: vec![gateway.parse().unwrap()],
            };
            target(&c, &l, &link, Family::Ipv4).map(|t| t.to_string())
        };
        assert_eq!(at("192.168.10.1").as_deref(), Some("192.168.10.1:53"));
        assert_eq!(at("192.168.20.1").as_deref(), Some("192.168.20.1:53"));
        assert_eq!(
            at("192.168.30.1").as_deref(),
            Some("192.168.20.1:53"),
            "none of its own"
        );
    }

    /// A dual-stack listener moves from port 53 to 5353. IPv4's redirect reaches the new port,
    /// IPv6's still the old: port 5353 is proven, but not every family is, so port 53 stays
    /// held. A coverage report of the earlier check (port 53) never proves the new listener,
    /// nor does a listener that doesn't answer, nor an ingress the last interface read couldn't
    /// confirm.
    #[test]
    fn a_port_is_released_only_once_every_family_reaches_the_current_listener() {
        let c = cfg(
            vec![pol("n10", RedirectMode::Manage, Ipv6Dns::Redirect, FwMode::Off)],
            "[::]:5353",
        );
        let ing = link10();
        let l = [bound("[::]:5353", "[::]:5353")];
        let t4: SocketAddr = "192.168.10.1:5353".parse().unwrap();
        let t6: SocketAddr = "[fd10::1]:5353".parse().unwrap();
        assert_eq!(candidates(&c, &ing, &l), BTreeSet::from([t4, t6]));
        let probed = BTreeSet::from([t4, t6]);
        let (_, checks) = apply_parts(&c, &ing);
        assert_eq!(checks.len(), 1);
        assert_eq!(
            (checks[0].port, checks[0].addr, checks[0].ipv6),
            (5353, None, true)
        );
        assert_eq!(checks[0].ipv6_listener, None, "one listener serves both families");

        // IPv6's redirect is still proven to the old port only.
        let partial = helper(vec![
            cov("br10", "ipv4", Some(5353), None),
            cov("br10", "ipv6", Some(53), None),
        ]);
        assert_eq!(
            proven_redirects(&c, &ing, &partial, &l, &probed),
            (BTreeSet::from([t4]), false)
        );
        let s = status(&c, &ing, &partial, None, &l, &probed);
        assert_eq!(s[0].families[0].dns, DnsState::Redirect);
        assert_eq!(s[0].families[1].dns, DnsState::Missing, "{:?}", s[0].families[1]);
        assert!(
            s[0].families[1]
                .dns_reason
                .as_deref()
                .unwrap()
                .contains("current listener")
        );
        // The proof of the earlier check, both families: nothing proven.
        let stale = helper(vec![
            cov("br10", "ipv4", Some(53), None),
            cov("br10", "ipv6", Some(53), None),
        ]);
        assert_eq!(
            proven_redirects(&c, &ing, &stale, &l, &probed),
            (BTreeSet::new(), false)
        );
        // Both families reach the current listener: proven, unless it doesn't answer.
        let both = helper(vec![
            cov("br10", "ipv4", Some(5353), None),
            cov("br10", "ipv6", Some(5353), None),
        ]);
        assert_eq!(
            proven_redirects(&c, &ing, &both, &l, &probed),
            (probed.clone(), true)
        );
        assert!(!proven_redirects(&c, &ing, &both, &l, &BTreeSet::from([t4])).1);
        // A removed network can still redirect to a different listener.
        let mut pending = c.clone();
        pending.dns_cleanup_pending = true;
        assert!(!proven_redirects(&pending, &ing, &both, &l, &probed).1);
        pending.unifi.networks.clear();
        assert!(!proven_redirects(&pending, &ing, &both, &l, &probed).1);
        // A redirect proven to a specific address isn't one to any of the gateway's.
        let pinned = helper(vec![
            cov("br10", "ipv4", Some(5353), Some("192.168.10.1")),
            cov("br10", "ipv6", Some(5353), None),
        ]);
        assert!(!proven_redirects(&c, &ing, &pinned, &l, &probed).1);

        // The last interface read failed: the helper keeps the last resolution, but nothing is
        // proven, reported verified or offered as a target.
        let mut stale_ing = ing.clone();
        stale_ing.stale = true;
        assert_eq!(apply_parts(&c, &stale_ing), apply_parts(&c, &ing));
        assert_eq!(
            proven_redirects(&c, &stale_ing, &both, &l, &probed),
            (BTreeSet::new(), false)
        );
        assert!(candidates(&c, &stale_ing, &l).is_empty());
        let s = status(&c, &stale_ing, &both, None, &l, &probed);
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

    /// Separate `dns` listeners per family, on the network's IPv4 and IPv6 gateway addresses:
    /// each family's redirect targets its own, at its own port, and is checked and proven
    /// against it.
    #[test]
    fn each_family_targets_the_listener_that_serves_it() {
        let mut c = cfg(
            vec![pol("n10", RedirectMode::Manage, Ipv6Dns::Redirect, FwMode::Off)],
            "192.168.10.1:53",
        );
        c.listeners.push(Listener {
            id: "dns6".into(),
            proto: ListenerProto::Dns,
            bind: "[fd10::1]:5300".into(),
            interfaces: vec!["br10".into()],
            ..Default::default()
        });
        let ing = link10();
        let l = [
            bound("192.168.10.1:53", "192.168.10.1:53"),
            bound_as("dns6", "[fd10::1]:5300", "[fd10::1]:5300"),
        ];
        let link = ing.link("n10").unwrap();
        let t4: SocketAddr = "192.168.10.1:53".parse().unwrap();
        let t6: SocketAddr = "[fd10::1]:5300".parse().unwrap();
        assert_eq!(target(&c, &l, link, Family::Ipv4), Some(t4));
        assert_eq!(target(&c, &l, link, Family::Ipv6), Some(t6));
        let (_, checks) = apply_parts(&c, &ing);
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].listener(false).addr, Some(t4.ip()));
        assert_eq!(
            checks[0].listener(true),
            ListenerTarget {
                port: 5300,
                addr: Some(t6.ip())
            }
        );
        let h = helper(vec![
            cov("br10", "ipv4", Some(53), Some("192.168.10.1")),
            cov("br10", "ipv6", Some(5300), Some("fd10::1")),
        ]);
        let probed = BTreeSet::from([t4, t6]);
        let s = status(&c, &ing, &h, None, &l, &probed);
        let f = &s[0].families;
        assert_eq!((f[0].dns, f[0].target), (DnsState::Redirect, Some(t4)));
        assert_eq!((f[1].dns, f[1].target), (DnsState::Redirect, Some(t6)));
        assert_eq!(
            proven_redirects(&c, &ing, &h, &l, &probed),
            (probed.clone(), true)
        );
        // IPv6's coverage of IPv4's listener proves nothing for IPv6.
        let wrong = helper(vec![
            cov("br10", "ipv4", Some(53), Some("192.168.10.1")),
            cov("br10", "ipv6", Some(53), Some("192.168.10.1")),
        ]);
        assert_eq!(
            status(&c, &ing, &wrong, None, &l, &probed)[0].families[1].dns,
            DnsState::Missing
        );

        // An IPv4 wildcard serves no IPv6: no IPv6 target, and a redirect proven to its port
        // isn't IPv6 coverage.
        let c = cfg(
            vec![pol("n10", RedirectMode::Check, Ipv6Dns::Redirect, FwMode::Off)],
            "0.0.0.0:53",
        );
        let l = [bound("0.0.0.0:53", "0.0.0.0:53")];
        assert_eq!(target(&c, &l, link, Family::Ipv6), None);
        let h = helper(vec![
            cov("br10", "ipv4", Some(53), None),
            cov("br10", "ipv6", Some(53), None),
        ]);
        let s = status(&c, &ing, &h, None, &l, &BTreeSet::from([t4]));
        assert_eq!(s[0].families[1].dns, DnsState::Missing);
        assert!(
            s[0].families[1]
                .dns_reason
                .as_deref()
                .unwrap()
                .contains("no dns listener serves ipv6")
        );
        assert!(!proven_redirects(&c, &ing, &h, &l, &BTreeSet::from([t4])).1);

        // IPv6 rejected: only IPv4 is redirected and targeted.
        let c = cfg(
            vec![pol("n10", RedirectMode::Check, Ipv6Dns::Reject, FwMode::Off)],
            "0.0.0.0:53",
        );
        assert_eq!(candidates(&c, &ing, &l), BTreeSet::from([t4]));
        let h = helper(vec![
            cov("br10", "ipv4", Some(53), None),
            DnsCoverage {
                coverage: "reject".into(),
                ..cov("br10", "ipv6", None, None)
            },
        ]);
        let s = status(&c, &ing, &h, None, &l, &BTreeSet::from([t4]));
        assert_eq!(
            (s[0].families[1].dns, s[0].families[1].target),
            (DnsState::Reject, None)
        );
        assert_eq!(
            proven_redirects(&c, &ing, &h, &l, &BTreeSet::from([t4])),
            (BTreeSet::from([t4]), true)
        );
    }
}
