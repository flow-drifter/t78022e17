//! Resolver loops a config would run into, refused before it activates (#729).
//!
//! The edge resolves through its upstreams (by profile or forward zone) and, for a controller
//! named by host name, through the host's own resolver (`/etc/resolv.conf`: the bootstrap
//! path). Each of these loops when it leads back to Picket:
//!
//! - **Directly:** the endpoint is one of Picket's own listeners (a local address, or any local
//!   address for a wildcard bind, on its port).
//! - **Through a local resolver:** the endpoint is a resolver on this host (port 53 on a local
//!   address) whose configured forwarders (dnsmasq's `server=` lines) include one of Picket's
//!   listeners. That resolver is shared: Picket refuses what
//!   it forwards without the client's identity, so the edge's own lookups would fail too.
//!
//! Only what can be shown from this host counts. A listener on port 0 has no known port and
//! matches nothing; an unreadable resolver config shows no forwarders. The bootstrap path
//! counts only when the controller URL names a host, the one lookup the
//! edge makes through the host's resolver.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;

use picket_api::edge_config::{EdgeConfig, ListenerProto, ProxyProtocol, UpstreamGroup, UpstreamProtocol};
use picket_api::reason::{Reason, ResourceKind};

/// Most bytes read from `/etc/resolv.conf` or one resolver config file, and files per
/// directory.
const MAX_FILE: u64 = 1 << 20;
const MAX_DIR_ENTRIES: usize = 256;
pub const RESOLV_CONF: &str = "/etc/resolv.conf";

/// Which domain(s) a dnsmasq `server=` / `local=` line applies to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ForwardScope {
    /// Applies to all names (`server=ip` or `server=/#/ip`).
    Default,
    /// Applies to unqualified names without a dot (`server=//ip` or `local=//`).
    Unqualified,
    /// Applies to this lowercased domain and its subdomains (`server=/corp.lan/ip`).
    Domain(String),
}

/// What a matching dnsmasq rule does with a query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwardTarget {
    /// Forwards plain DNS to this address.
    Addr(SocketAddr),
    /// Answers locally without forwarding (`local=/domain/` or `server=/domain/`).
    Local,
    /// Uses the default upstream servers (`server=/domain/#`).
    UseDefault,
}

/// One parsed dnsmasq forwarding rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Forwarder {
    pub scope: ForwardScope,
    pub target: ForwardTarget,
}

/// What this host shows about where DNS goes.
#[derive(Clone, Debug, Default)]
pub struct Context {
    /// The host's own addresses (loopback always counts as local).
    pub local: HashSet<IpAddr>,
    /// The host resolver's nameservers (`/etc/resolv.conf`).
    pub nameservers: Vec<IpAddr>,
    /// Where the local resolver (dnsmasq) forwards to.
    pub forwarders: Vec<Forwarder>,
}

impl Context {
    fn is_local(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        ip.is_loopback() || self.local.contains(&ip)
    }
}

fn listener_proto_for(p: UpstreamProtocol) -> ListenerProto {
    match p {
        UpstreamProtocol::Udp | UpstreamProtocol::Tcp => ListenerProto::Dns,
        UpstreamProtocol::Dot => ListenerProto::Dot,
        UpstreamProtocol::Doh => ListenerProto::Doh,
    }
}

fn norm_domain(s: &str) -> String {
    s.trim().trim_matches('.').to_ascii_lowercase()
}

fn domain_matches(query: &str, rule: &str) -> bool {
    query == rule
        || query
            .strip_suffix(rule)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

/// A specific bind is a loop even before the first interface read. Only the IPv6
/// wildcard is dual stack. For either wildcard the destination must also be local.
fn is_picket(
    ctx: &Context,
    own: &[(ListenerProto, SocketAddr)],
    proto: ListenerProto,
    to: SocketAddr,
) -> bool {
    let ip = to.ip().to_canonical();
    own.iter().any(|(lproto, bind)| {
        let addr = bind.ip().to_canonical();
        *lproto == proto
            && bind.port() != 0
            && bind.port() == to.port()
            && (addr == ip
                || (picket_api::is_unspecified(addr) && (addr.is_ipv6() || ip.is_ipv4()) && ctx.is_local(ip)))
    })
}

fn default_forwards_to_picket(ctx: &Context, own: &[(ListenerProto, SocketAddr)]) -> bool {
    ctx.forwarders.iter().any(|f| {
        f.scope == ForwardScope::Default
            && matches!(f.target, ForwardTarget::Addr(a) if is_picket(ctx, own, ListenerProto::Dns, a))
    })
}

/// Whether dnsmasq forwards `domain` (a concrete host or zone apex) to one of Picket's plain DNS
/// listeners under longest-suffix matching.
fn domain_forwards_to_picket(ctx: &Context, own: &[(ListenerProto, SocketAddr)], domain: &str) -> bool {
    let q = norm_domain(domain);
    if q.is_empty() {
        return default_forwards_to_picket(ctx, own);
    }
    let specificity = |f: &Forwarder| match &f.scope {
        ForwardScope::Default => Some(0),
        ForwardScope::Unqualified if !q.contains('.') => Some(1),
        ForwardScope::Domain(d) if domain_matches(&q, d) => Some(d.len() + 2),
        _ => None,
    };
    let Some(best) = ctx.forwarders.iter().filter_map(specificity).max() else {
        return false;
    };
    ctx.forwarders.iter().any(|f| {
        if specificity(f) != Some(best) {
            return false;
        }
        match f.target {
            ForwardTarget::Addr(a) => is_picket(ctx, own, ListenerProto::Dns, a),
            ForwardTarget::UseDefault => default_forwards_to_picket(ctx, own),
            ForwardTarget::Local => false,
        }
    })
}

/// Whether dnsmasq forwards `zone` or any subdomain strictly inside `zone` to Picket.
fn zone_forwards_to_picket(ctx: &Context, own: &[(ListenerProto, SocketAddr)], zone: &str) -> bool {
    let z = norm_domain(zone);
    if domain_forwards_to_picket(ctx, own, &z) {
        return true;
    }
    if z.is_empty() {
        return ctx.forwarders.iter().any(
            |f| matches!(f.target, ForwardTarget::Addr(a) if is_picket(ctx, own, ListenerProto::Dns, a)),
        );
    }
    let default_hits = default_forwards_to_picket(ctx, own);
    ctx.forwarders.iter().any(|f| {
        let ForwardScope::Domain(d) = &f.scope else {
            return false;
        };
        if d == &z || !domain_matches(d, &z) {
            return false;
        }
        match f.target {
            ForwardTarget::Addr(a) => is_picket(ctx, own, ListenerProto::Dns, a),
            ForwardTarget::UseDefault => default_hits,
            ForwardTarget::Local => false,
        }
    })
}

fn any_forwarder_hits_picket(ctx: &Context, own: &[(ListenerProto, SocketAddr)]) -> bool {
    ctx.forwarders
        .iter()
        .any(|f| matches!(f.target, ForwardTarget::Addr(a) if is_picket(ctx, own, ListenerProto::Dns, a)))
}

/// Why `to` over `proto` loops back to Picket, if it does.
fn why_direct(
    ctx: &Context,
    own: &[(ListenerProto, SocketAddr)],
    proto: ListenerProto,
    to: SocketAddr,
) -> Option<&'static str> {
    is_picket(ctx, own, proto, to).then_some("one of this edge's own listeners")
}

fn why_local(
    ctx: &Context,
    proto: ListenerProto,
    to: SocketAddr,
    forwards_here: bool,
) -> Option<&'static str> {
    let ip = to.ip().to_canonical();
    (proto == ListenerProto::Dns && ctx.is_local(ip) && to.port() == 53 && forwards_here)
        .then_some("this host's resolver, which forwards to this edge")
}

fn group_uses_mtls_tunnel(cfg: &EdgeConfig, g: &UpstreamGroup) -> bool {
    g.proxy
        .as_deref()
        .and_then(|id| cfg.proxies.get(id))
        .is_some_and(|p| p.protocol == ProxyProtocol::MtlsTunnel)
}

/// Every loop `cfg` would run into here, one line each; empty when there is none.
pub fn find(cfg: &EdgeConfig, ctx: &Context) -> Vec<Reason> {
    let own: Vec<(ListenerProto, SocketAddr)> = cfg
        .listeners
        .iter()
        .filter_map(|l| Some((l.proto, l.bind.parse().ok()?)))
        .collect();
    let zone_groups: HashSet<&str> = cfg.forward_zones.values().map(|z| z.group.as_str()).collect();
    let default_lookup_group = crate::dns::lookups::default_group(cfg);
    let mut general_groups: HashSet<&str> = cfg
        .profiles
        .values()
        .map(|p| p.upstream_group.as_str())
        .filter(|g| !g.is_empty())
        .collect();
    for p in cfg.lookup_providers.values() {
        let group = if p.module == picket_lookup_dns::ID {
            // It asks the servers in its own config, which can be a group's, and resolves no host name.
            p.config.get("group").and_then(|g| g.as_str())
        } else if p.proxy.is_none() {
            p.dns_group.as_deref().or(default_lookup_group)
        } else {
            None
        };
        general_groups.extend(group);
    }

    let mut out = Vec::new();
    let any_fwd = any_forwarder_hits_picket(ctx, &own);
    for (id, u) in &cfg.upstreams {
        let mut refs: Vec<(&str, &UpstreamGroup)> = cfg
            .upstream_groups
            .iter()
            .filter(|(_, g)| g.upstreams.iter().any(|name| name == id))
            .map(|(gid, g)| (gid.as_str(), g))
            .collect();
        // An mTLS tunnel ignores the upstream's ip:port and connects to a fixed origin.
        if !refs.is_empty() && refs.iter().all(|(_, g)| group_uses_mtls_tunnel(cfg, g)) {
            continue;
        }
        refs.retain(|(_, g)| !group_uses_mtls_tunnel(cfg, g));
        let zone_only = !refs.is_empty()
            && refs
                .iter()
                .all(|(gid, _)| zone_groups.contains(gid) && !general_groups.contains(gid));
        let proto = listener_proto_for(u.protocol);
        let to = SocketAddr::new(u.ip, u.port);
        if let Some(w) = why_direct(ctx, &own, proto, to)
            .or_else(|| (!zone_only).then(|| why_local(ctx, proto, to, any_fwd)).flatten())
        {
            out.push(
                Reason::from("upstream \"")
                    .resource(ResourceKind::Upstream, id)
                    .text(format!("\" ({to}) is {w}")),
            );
        }
    }
    for (id, z) in &cfg.forward_zones {
        let Some(g) = cfg.upstream_groups.get(&z.group) else {
            continue;
        };
        if group_uses_mtls_tunnel(cfg, g) {
            continue;
        }
        let zone_fwd = zone_forwards_to_picket(ctx, &own, &z.zone);
        for u in g.upstreams.iter().filter_map(|u| cfg.upstreams.get(u)) {
            let proto = listener_proto_for(u.protocol);
            let to = SocketAddr::new(u.ip, u.port);
            if let Some(w) = why_direct(ctx, &own, proto, to).or_else(|| why_local(ctx, proto, to, zone_fwd))
            {
                out.push(
                    Reason::from("forward zone \"")
                        .resource(ResourceKind::ForwardZone, id)
                        .text(format!("\" goes through {to}, {w}")),
                );
            }
        }
    }
    if let Some(host) = cfg
        .unifi
        .controller
        .as_ref()
        .and_then(|c| controller_host_name(&c.url))
    {
        let host_fwd = domain_forwards_to_picket(ctx, &own, host);
        for ns in &ctx.nameservers {
            let to = SocketAddr::new(*ns, 53);
            if let Some(w) = why_direct(ctx, &own, ListenerProto::Dns, to)
                .or_else(|| why_local(ctx, ListenerProto::Dns, to, host_fwd))
            {
                out.push(
                    format!("the controller's host name resolves through nameserver {ns}, which is {w}")
                        .into(),
                );
            }
        }
    }
    out
}

/// The host name of a controller URL (`https://host[:port]`), or `None` when it is an IP address.
fn controller_host_name(url: &str) -> Option<&str> {
    let rest = url.strip_prefix("https://").unwrap_or(url);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = match authority.strip_prefix('[') {
        Some(v6) => {
            let inner = v6.split(']').next().unwrap_or("");
            return inner.parse::<IpAddr>().is_err().then_some(inner);
        }
        None => authority.rsplit_once(':').map_or(authority, |(h, _)| h),
    };
    (!host.is_empty() && host.parse::<IpAddr>().is_err()).then_some(host)
}

/// Nameservers in resolv.conf text.
pub fn parse_resolv_conf(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            (w.next()? == "nameserver").then_some(())?;
            // A scoped link-local address: the scope doesn't matter here.
            w.next()?.split('%').next()?.parse().ok()
        })
        .collect()
}

fn parse_dnsmasq_addr(spec: &str) -> Option<SocketAddr> {
    let v = spec.split('@').next()?;
    let (ip, port) = match v.split_once('#') {
        Some((ip, port)) => (ip, port.parse().ok()?),
        None => (v, 53),
    };
    Some(SocketAddr::new(ip.parse::<IpAddr>().ok()?.to_canonical(), port))
}

fn parse_dnsmasq_target(is_local: bool, target_part: &str) -> Option<ForwardTarget> {
    if is_local || target_part.is_empty() {
        Some(ForwardTarget::Local)
    } else if target_part == "#" {
        Some(ForwardTarget::UseDefault)
    } else {
        parse_dnsmasq_addr(target_part).map(ForwardTarget::Addr)
    }
}

fn parse_dnsmasq_scope(raw: &str) -> ForwardScope {
    if raw.is_empty() {
        return ForwardScope::Unqualified;
    }
    if raw == "#" {
        return ForwardScope::Default;
    }
    let d = norm_domain(raw);
    if d.is_empty() {
        ForwardScope::Unqualified
    } else {
        ForwardScope::Domain(d)
    }
}

fn parse_dnsmasq_line(line: &str, out: &mut Vec<Forwarder>) {
    let line = line.trim();
    let (is_local, val) = if let Some(v) = line.strip_prefix("server=") {
        (false, v.trim())
    } else if let Some(v) = line.strip_prefix("local=") {
        (true, v.trim())
    } else {
        return;
    };
    let Some(rest) = val.strip_prefix('/') else {
        if !is_local && let Some(addr) = parse_dnsmasq_addr(val) {
            out.push(Forwarder {
                scope: ForwardScope::Default,
                target: ForwardTarget::Addr(addr),
            });
        }
        return;
    };
    let Some((domains_part, target_part)) = rest.rsplit_once('/') else {
        return;
    };
    let Some(target) = parse_dnsmasq_target(is_local, target_part) else {
        return;
    };
    if domains_part.is_empty() {
        out.push(Forwarder {
            scope: ForwardScope::Unqualified,
            target,
        });
        return;
    }
    for raw in domains_part.split('/') {
        out.push(Forwarder {
            scope: parse_dnsmasq_scope(raw),
            target,
        });
    }
}

/// Forwarders in dnsmasq config text: `server=[/domain/…/][ip[#port][@…]|#]` and `local=/domain/…/`.
pub fn parse_dnsmasq(text: &str) -> Vec<Forwarder> {
    let mut out = Vec::new();
    for line in text.lines() {
        parse_dnsmasq_line(line, &mut out);
    }
    out
}

fn read(path: &Path) -> Option<String> {
    let b = crate::fsutil::read_nofollow_bounded(path, MAX_FILE).ok()?;
    String::from_utf8(b).ok()
}

/// The forwarders of every dnsmasq config file under `paths` (files, or directories read one
/// level deep).
pub fn read_dnsmasq(paths: &[&str]) -> Vec<Forwarder> {
    let mut out = Vec::new();
    for p in paths.iter().map(Path::new) {
        // Unreadable metadata shows no forwarders, as an unreadable file does.
        let Ok(meta) = std::fs::symlink_metadata(p) else {
            continue;
        };
        if meta.is_dir() {
            let Ok(rd) = std::fs::read_dir(p) else { continue };
            for e in rd.flatten().take(MAX_DIR_ENTRIES) {
                if let Some(t) = read(&e.path()) {
                    out.extend(parse_dnsmasq(&t));
                }
            }
        } else if let Some(t) = read(p) {
            out.extend(parse_dnsmasq(&t));
        }
    }
    out
}

/// System resolvers commonly manage /etc/resolv.conf through a symbolic link.
/// Follow that trusted path with the same byte and regular-file limits.
fn nameservers(path: &Path) -> Vec<IpAddr> {
    crate::fsutil::read_bounded(path, MAX_FILE)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .map(|text| parse_resolv_conf(&text))
        .unwrap_or_default()
}

fn check_with_local(cfg: &EdgeConfig, local: HashSet<IpAddr>) -> Result<(), Reason> {
    let ctx = Context {
        local,
        nameservers: nameservers(Path::new(RESOLV_CONF)),
        forwarders: read_dnsmasq(&crate::unifi::DNSMASQ_CONFIG),
    };
    let found = find(cfg, &ctx);
    if found.is_empty() {
        Ok(())
    } else {
        Err(Reason::from("resolver loop: ").then(&Reason::join(found, "; ")))
    }
}

/// Refuses `cfg` when it would loop here (the activation's reason). Blocking I/O: call from a
/// blocking thread (see [`check_async`] for async callers).
pub fn check(edge: &crate::edge::Edge, cfg: &EdgeConfig) -> Result<(), Reason> {
    check_with_interfaces(&edge.dns.interfaces, cfg)
}

fn check_with_interfaces(
    interfaces: &crate::dns::interfaces::Interfaces,
    cfg: &EdgeConfig,
) -> Result<(), Reason> {
    let explicit = find(cfg, &Context::default());
    if !explicit.is_empty() {
        return Err(Reason::from("resolver loop: ").then(&Reason::join(explicit, "; ")));
    }
    let snap = interfaces.snapshot();
    let local = snap.last_table().addrs.keys().copied().collect();
    check_with_local(cfg, local)?;
    if !snap.is_fresh_complete() {
        return Err("interface inventory is not fresh and complete yet".into());
    }
    Ok(())
}

/// Async counterpart to [`check`]: reads host resolver files on a blocking worker thread so
/// Tokio worker threads never block on filesystem I/O.
pub async fn check_async(edge: &crate::edge::Edge, cfg: &Arc<EdgeConfig>) -> Result<(), Reason> {
    let interfaces = Arc::clone(&edge.dns.interfaces);
    let cfg = Arc::clone(cfg);
    tokio::task::spawn_blocking(move || check_with_interfaces(&interfaces, &cfg))
        .await
        .map_err(|e| format!("resolver loop check failed: {e}"))?
}

/// An explicit self-reference needs a config edit. A loop that depends on the
/// current addresses or resolver files can disappear on the next read.
pub fn activation_failure(cfg: &EdgeConfig, reason: Reason) -> crate::hooks::Activation {
    use crate::hooks::{Activation, Component};
    let at = Box::new(Component::config());
    let stage = "resolver loop".into();
    if find(cfg, &Context::default()).is_empty() {
        Activation::Retry { at, stage, reason }
    } else {
        Activation::Failed {
            at,
            stage,
            reason,
            lost: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use picket_api::edge_config::{ForwardZone, Listener, Profile, Proxy, Upstream};
    use picket_api::unifi::ControllerConfig;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn cfg(listeners: &[&str], upstreams: &[(&str, &str, u16)]) -> EdgeConfig {
        let mut c = EdgeConfig {
            listeners: listeners
                .iter()
                .map(|b| Listener {
                    id: (*b).into(),
                    proto: ListenerProto::Dns,
                    bind: (*b).into(),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        };
        for (id, a, p) in upstreams {
            c.upstreams.insert(
                (*id).into(),
                Upstream {
                    protocol: UpstreamProtocol::Udp,
                    ip: ip(a),
                    port: *p,
                    ..Default::default()
                },
            );
        }
        c
    }

    fn ctx() -> Context {
        Context {
            local: HashSet::from([ip("192.168.1.1"), ip("fd00::1")]),
            nameservers: vec![],
            forwarders: vec![],
        }
    }

    #[test]
    fn an_upstream_at_a_listener_loops() {
        let c = cfg(
            &["0.0.0.0:53", "192.168.1.1:853"],
            &[
                ("lo", "127.0.0.1", 53),
                ("own", "192.168.1.1", 853),
                ("v6", "fd00::1", 53),
                ("out", "9.9.9.9", 53),
                ("lo-other", "127.0.0.1", 5335),
            ],
        );
        let f = find(&c, &ctx());
        assert_eq!(f.len(), 2, "{f:?}");
        assert!(!f.iter().any(|l| l.contains("\"v6\"")));
        assert_eq!(
            find(
                &cfg(&["[::]:53"], &[("v6", "fd00::1", 53), ("v4", "127.0.0.1", 53)]),
                &ctx()
            )
            .len(),
            2
        );
        assert_eq!(
            find(
                &cfg(&["192.0.2.1:53"], &[("at_boot", "192.0.2.1", 53)]),
                &Context::default()
            )
            .len(),
            1
        );
        assert!(f.iter().all(|l| l.contains("own listeners")), "{f:?}");
        assert!(!f.iter().any(|l| l.contains("\"out\"") || l.contains("lo-other")));
        // A specific bind loops only at its own address; port 0 matches nothing.
        let c = cfg(
            &["192.168.1.1:53", "[::1]:0"],
            &[("lo", "127.0.0.1", 53), ("z", "::1", 0)],
        );
        assert!(find(&c, &ctx()).is_empty());
    }

    #[test]
    fn transport_must_match_to_loop() {
        let mut c = EdgeConfig {
            listeners: vec![
                Listener {
                    id: "dns".into(),
                    proto: ListenerProto::Dns,
                    bind: "192.168.1.1:5300".into(),
                    ..Default::default()
                },
                Listener {
                    id: "dot".into(),
                    proto: ListenerProto::Dot,
                    bind: "192.168.1.1:853".into(),
                    ..Default::default()
                },
                Listener {
                    id: "doh".into(),
                    proto: ListenerProto::Doh,
                    bind: "192.168.1.1:9853".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        // Mismatched transports do not loop.
        c.upstreams.insert(
            "dot-to-dns".into(),
            Upstream {
                protocol: UpstreamProtocol::Dot,
                ip: ip("192.168.1.1"),
                port: 5300,
                ..Default::default()
            },
        );
        c.upstreams.insert(
            "udp-to-dot".into(),
            Upstream {
                protocol: UpstreamProtocol::Udp,
                ip: ip("192.168.1.1"),
                port: 853,
                ..Default::default()
            },
        );
        c.upstreams.insert(
            "dot-to-doh".into(),
            Upstream {
                protocol: UpstreamProtocol::Dot,
                ip: ip("192.168.1.1"),
                port: 9853,
                ..Default::default()
            },
        );
        // DoT to local port 53 (dnsmasq speaks plain DNS, not DoT) does not loop either.
        c.upstreams.insert(
            "dot-to-dnsmasq".into(),
            Upstream {
                protocol: UpstreamProtocol::Dot,
                ip: ip("127.0.0.1"),
                port: 53,
                ..Default::default()
            },
        );
        let mut x = ctx();
        // Dnsmasq pointing at a DoT listener is not a plain-DNS loop.
        x.forwarders = parse_dnsmasq("server=192.168.1.1#853\n");
        c.upstreams.insert(
            "udp-to-dnsmasq".into(),
            Upstream {
                protocol: UpstreamProtocol::Udp,
                ip: ip("127.0.0.1"),
                port: 53,
                ..Default::default()
            },
        );
        assert!(find(&c, &x).is_empty(), "{:?}", find(&c, &x));

        // Matching transports do loop.
        c.upstreams.insert(
            "dot-self".into(),
            Upstream {
                protocol: UpstreamProtocol::Dot,
                ip: ip("192.168.1.1"),
                port: 853,
                ..Default::default()
            },
        );
        let f = find(&c, &x);
        assert_eq!(f.len(), 1, "{f:?}");
        assert!(f[0].contains("\"dot-self\""), "{f:?}");
    }

    #[test]
    fn mtls_tunnel_ignores_unused_upstream_destination() {
        let mut c = cfg(&["192.168.1.1:853"], &[]);
        c.listeners[0].proto = ListenerProto::Dot;
        c.proxies.insert(
            "relay".into(),
            Proxy {
                protocol: ProxyProtocol::MtlsTunnel,
                address: "198.51.100.10:8443".parse().unwrap(),
                ..Default::default()
            },
        );
        c.upstreams.insert(
            "tunneled".into(),
            Upstream {
                protocol: UpstreamProtocol::Dot,
                ip: ip("192.168.1.1"),
                port: 853,
                ..Default::default()
            },
        );
        c.upstream_groups.insert(
            "g-tunnel".into(),
            UpstreamGroup {
                upstreams: vec!["tunneled".into()],
                proxy: Some("relay".into()),
                ..Default::default()
            },
        );
        c.forward_zones.insert(
            "fz".into(),
            ForwardZone {
                zone: "corp.example".into(),
                group: "g-tunnel".into(),
                ..Default::default()
            },
        );
        assert!(find(&c, &ctx()).is_empty(), "mTLS tunnel ignores ip:port");

        // Adding a direct group referencing the same upstream restores the loop detection.
        c.upstream_groups.insert(
            "g-direct".into(),
            UpstreamGroup {
                upstreams: vec!["tunneled".into()],
                proxy: None,
                ..Default::default()
            },
        );
        assert_eq!(find(&c, &ctx()).len(), 1);
    }

    #[test]
    fn domain_specific_dnsmasq_forwarding_is_scoped() {
        let mut c = cfg(&["192.168.1.1:5300"], &[("dnsmasq", "127.0.0.1", 53)]);
        c.upstreams.insert(
            "pub".into(),
            Upstream {
                protocol: UpstreamProtocol::Udp,
                ip: ip("9.9.9.9"),
                port: 53,
                ..Default::default()
            },
        );
        c.upstream_groups.insert(
            "default-g".into(),
            UpstreamGroup {
                upstreams: vec!["pub".into()],
                ..Default::default()
            },
        );
        c.upstream_groups.insert(
            "lan-g".into(),
            UpstreamGroup {
                upstreams: vec!["dnsmasq".into()],
                ..Default::default()
            },
        );
        c.profiles.insert(
            "default".into(),
            Profile {
                upstream_group: "default-g".into(),
                forward_zones: vec!["home".into()],
                ..Default::default()
            },
        );
        c.forward_zones.insert(
            "home".into(),
            ForwardZone {
                zone: "home.arpa".into(),
                group: "lan-g".into(),
                ..Default::default()
            },
        );
        c.unifi.controller = Some(ControllerConfig {
            url: "https://console.example:8443".into(),
            ..Default::default()
        });
        let mut x = ctx();
        x.nameservers = vec![ip("127.0.0.1")];
        // dnsmasq only forwards `corp.lan` to Picket; neither `home.arpa` nor `console.example`
        // matches `corp.lan`.
        x.forwarders = parse_dnsmasq("server=1.1.1.1\nserver=/corp.lan/192.168.1.1#5300\n");
        assert!(find(&c, &x).is_empty(), "{:?}", find(&c, &x));

        // A controller host inside `corp.lan` DOES loop.
        c.unifi.controller = Some(ControllerConfig {
            url: "https://console.corp.lan:8443".into(),
            ..Default::default()
        });
        let f = find(&c, &x);
        assert_eq!(f.len(), 1, "{f:?}");
        assert!(f[0].contains("controller's host name"), "{f:?}");
        c.unifi.controller = None;

        // A forward zone whose apex or subdomain is forwarded to Picket DOES loop.
        x.forwarders = parse_dnsmasq("server=/sub.home.arpa/192.168.1.1#5300\n");
        let f = find(&c, &x);
        assert_eq!(f.len(), 1, "{f:?}");
        assert!(f[0].contains("forward zone \"home\""), "{f:?}");

        // `local=/home.arpa/` overrides a default forwarder to Picket for `home.arpa`.
        x.forwarders = parse_dnsmasq("server=192.168.1.1#5300\nlocal=/home.arpa/\n");
        assert!(find(&c, &x).is_empty(), "{:?}", find(&c, &x));
    }

    #[test]
    fn a_loop_caused_by_a_local_address_is_retried_when_the_address_moves() {
        use crate::hooks::Activation;
        let to = [("out", "192.0.2.1", 53)];
        let c = cfg(&["0.0.0.0:53"], &to);
        let mut x = Context::default();
        x.local.insert(ip("192.0.2.1"));
        let reasons = find(&c, &x);
        assert_eq!(reasons.len(), 1);
        assert!(matches!(
            activation_failure(&c, reasons[0].clone()),
            Activation::Retry { .. }
        ));
        x.local.clear();
        assert!(find(&c, &x).is_empty());
        let c = cfg(&["192.0.2.1:53"], &to);
        assert!(matches!(
            activation_failure(&c, find(&c, &x)[0].clone()),
            Activation::Failed { .. }
        ));
    }

    #[test]
    fn a_local_resolver_loops_only_when_it_forwards_here() {
        let c = cfg(&["192.168.1.1:5300"], &[("dnsmasq", "127.0.0.1", 53)]);
        assert!(find(&c, &ctx()).is_empty(), "forwarding elsewhere");
        let mut x = ctx();
        x.forwarders = parse_dnsmasq("server=1.1.1.1\nserver=/corp/192.168.1.1#5300\n");
        let f = find(&c, &x);
        assert_eq!(f.len(), 1);
        assert!(f[0].contains("forwards to this edge"), "{f:?}");
    }

    #[test]
    fn the_system_nameserver_file_may_be_a_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("resolv.conf");
        let stub = dir.path().join("stub.conf");
        std::os::unix::fs::symlink(&stub, &path).unwrap();
        std::fs::write(&stub, "nameserver 127.0.0.53\n").unwrap();
        assert_eq!(nameservers(&path), [ip("127.0.0.53")]);
        std::fs::write(
            &stub,
            format!("nameserver 127.0.0.53\n{}", " ".repeat(MAX_FILE as usize)),
        )
        .unwrap();
        assert!(nameservers(&path).is_empty());
    }

    #[test]
    fn the_bootstrap_path_counts_for_a_controller_named_by_host() {
        let mut c = cfg(&["0.0.0.0:53"], &[("out", "9.9.9.9", 853)]);
        let x = Context {
            nameservers: parse_resolv_conf("# x\nnameserver 127.0.0.1\nnameserver fe80::1%eth0\n"),
            ..ctx()
        };
        assert_eq!(x.nameservers, vec![ip("127.0.0.1"), ip("fe80::1")]);
        assert!(find(&c, &x).is_empty(), "no controller");
        c.unifi.controller = Some(ControllerConfig {
            url: "https://192.168.1.10".into(),
            ..Default::default()
        });
        assert!(find(&c, &x).is_empty(), "an address needs no lookup");
        c.unifi.controller = Some(ControllerConfig {
            url: "https://console.example:8443".into(),
            ..Default::default()
        });
        let f = find(&c, &x);
        assert_eq!(f.len(), 1, "{f:?}");
        assert!(
            f[0].contains("nameserver 127.0.0.1, which is one of this edge's own listeners"),
            "{f:?}"
        );
        assert_eq!(controller_host_name("https://unifi.local/"), Some("unifi.local"));
        assert_eq!(controller_host_name("https://[fd00::2]:443"), None);
        assert_eq!(controller_host_name("https://192.168.1.10:8443/x"), None);
    }

    #[test]
    fn check_retries_until_first_interface_inventory_is_usable() {
        use crate::dns::interfaces::{Interfaces, Table};
        use crate::hooks::Activation;

        let ifs = Interfaces::new();
        assert!(!ifs.has_inventory());

        // Wildcard listener + non-loopback upstream cannot be cleared before first interface read.
        let wild = cfg(&["0.0.0.0:5300"], &[("local_ip", "192.0.2.5", 5300)]);
        let reason = check_with_interfaces(&ifs, &wild).unwrap_err();
        assert!(reason.contains("interface inventory"), "{reason}");
        assert!(matches!(
            activation_failure(&wild, reason),
            Activation::Retry { .. }
        ));

        // Explicit self-loop still fails immediately without waiting for interface inventory.
        let explicit = cfg(&["192.0.2.5:5300"], &[("local_ip", "192.0.2.5", 5300)]);
        let reason = check_with_interfaces(&ifs, &explicit).unwrap_err();
        assert!(reason.contains("resolver loop:"), "{reason}");
        assert!(matches!(
            activation_failure(&explicit, reason),
            Activation::Failed { .. }
        ));

        // Once the interface inventory arrives with 192.0.2.5, the wildcard loop is detected.
        let mut t = Table::default();
        t.addrs.insert(ip("192.0.2.5"), 2);
        ifs.set(t);
        assert!(ifs.has_inventory());
        let reason = check_with_interfaces(&ifs, &wild).unwrap_err();
        assert!(reason.contains("resolver loop:"), "{reason}");
        assert!(reason.contains("\"local_ip\""), "{reason}");

        // A truncated or stale table still catches known local loops immediately, but refuses to
        // clear a host-dependent config whose upstreams miss the uncertain table.
        let remote = cfg(&["0.0.0.0:5300"], &[("remote", "198.51.100.9", 5300)]);
        assert!(check_with_interfaces(&ifs, &remote).is_ok());

        let mut trunc = Table::default();
        trunc.addrs.insert(ip("192.0.2.5"), 2);
        ifs.set_with_local_uncertainty(trunc, true);
        let reason = check_with_interfaces(&ifs, &wild).unwrap_err();
        assert!(reason.contains("resolver loop:"), "{reason}");
        let reason = check_with_interfaces(&ifs, &remote).unwrap_err();
        assert!(reason.contains("interface inventory"), "{reason}");

        let mut fresh = Table::default();
        fresh.addrs.insert(ip("192.0.2.5"), 2);
        ifs.set(fresh);
        ifs.mark_unavailable();
        let reason = check_with_interfaces(&ifs, &remote).unwrap_err();
        assert!(reason.contains("interface inventory"), "{reason}");
    }

    #[test]
    fn direct_lookup_provider_default_group_is_not_zone_only() {
        use picket_api::edge_config::{ForwardZone, LookupProviderConfig, UpstreamGroup};
        use serde_json::json;
        let mut c = cfg(&["0.0.0.0:5300"], &[("local_dns", "192.168.1.1", 53)]);
        c.upstream_groups.insert(
            "only_zone".into(),
            UpstreamGroup {
                upstreams: vec!["local_dns".into()],
                ..Default::default()
            },
        );
        c.forward_zones.insert(
            "corp".into(),
            ForwardZone {
                zone: "corp.example".into(),
                group: "only_zone".into(),
                ..Default::default()
            },
        );
        let mut x = ctx();
        // Dnsmasq forwards `other.example` to Picket, NOT `corp.example`.
        x.forwarders = parse_dnsmasq("server=1.1.1.1\nserver=/other.example/192.168.1.1#5300\n");
        assert!(
            find(&c, &x).is_empty(),
            "without lookup providers, `only_zone` is exempt from unrelated domain forwarders"
        );
        let mut with = |module: &str, config: serde_json::Value| {
            let provider = LookupProviderConfig {
                module: module.into(),
                config,
                ..Default::default()
            };
            c.lookup_providers.insert("lp".into(), provider);
            find(&c, &x)
        };
        // A `dns` provider asks its own servers, so the group stays zone-only.
        assert!(with("dns", json!({"servers": []})).is_empty());
        // Unless those are the group's.
        let f = with("dns", json!({"servers": [], "group": "only_zone"}));
        assert_eq!(f.len(), 1, "{f:?}");
        assert!(f[0].contains("forwards to this edge"), "{f:?}");
        // Adding a direct HTTP lookup provider inherits the first group (`only_zone`) for
        // provider hostname resolution, so it is no longer zone-only. Nor is it with a module that
        // this edge doesn't know.
        for module in ["http_json", "newer_module"] {
            let f = with(module, json!({}));
            assert_eq!(f.len(), 1, "{module}: {f:?}");
            assert!(f[0].contains("forwards to this edge"), "{module}: {f:?}");
        }
    }
}
