//! Resolver loops a config would run into, refused before it activates (#729).
//!
//! The edge resolves through its upstreams (by profile or forward zone) and, for a controller
//! named by host name, through the host's own resolver (`/etc/resolv.conf`: the bootstrap
//! path). Each of these loops when it leads back to Picket:
//!
//! - **Directly:** the endpoint is one of Picket's own listeners (a local address, or any local
//!   address for a wildcard bind, on its port).
//! - **Through a local resolver:** the endpoint is a resolver on this host (port 53 on a local
//!   address) whose configured forwarders (dnsmasq's `server=` lines, read on UniFi) include
//!   one of Picket's listeners. On a UniFi gateway that resolver is shared: Picket refuses what
//!   it forwards without the client's identity, so the edge's own lookups would fail too.
//! - **Through the gateway:** on an integrated edge, the endpoint is port 53 on the UniFi gateway of one of
//!   the site's networks, reached from another host. That gateway's DNS serves the clients
//!   Picket filters: it is intercepted to or forwarded through Picket, so it can't be the
//!   edge's own upstream.
//!
//! Only what can be shown from this host counts. A listener on port 0 has no known port and
//! matches nothing; an unreadable resolver config shows no forwarders. The bootstrap path
//! counts only for an integrated edge whose controller URL names a host, the one lookup the
//! edge makes through the host's resolver.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use picket_api::edge_config::EdgeConfig;

/// Most bytes read from `/etc/resolv.conf` or one resolver config file, and files per
/// directory.
const MAX_FILE: u64 = 1 << 20;
const MAX_DIR_ENTRIES: usize = 256;
pub const RESOLV_CONF: &str = "/etc/resolv.conf";

/// What this host shows about where DNS goes.
#[derive(Clone, Debug, Default)]
pub struct Context {
    /// The host's own addresses (loopback always counts as local).
    pub local: HashSet<IpAddr>,
    /// The gateway addresses of the site's networks (from the held assignment).
    pub gateways: HashSet<IpAddr>,
    /// The host resolver's nameservers (`/etc/resolv.conf`).
    pub nameservers: Vec<IpAddr>,
    /// Where the local resolver (dnsmasq) forwards to.
    pub forwarders: Vec<SocketAddr>,
}

impl Context {
    fn is_local(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        ip.is_loopback() || self.local.contains(&ip)
    }
}

/// A specific bind is a loop even before the first interface read. Only the IPv6
/// wildcard is dual stack. For either wildcard the destination must also be local.
fn is_picket(ctx: &Context, own: &[SocketAddr], to: SocketAddr) -> bool {
    let ip = to.ip().to_canonical();
    own.iter().any(|bind| {
        let addr = bind.ip().to_canonical();
        bind.port() != 0
            && bind.port() == to.port()
            && (addr == ip
                || (picket_api::is_unspecified(addr) && (addr.is_ipv6() || ip.is_ipv4()) && ctx.is_local(ip)))
    })
}

/// Why `to` loops back to Picket, if it does.
fn why(cfg: &EdgeConfig, ctx: &Context, own: &[SocketAddr], to: SocketAddr) -> Option<&'static str> {
    let ip = to.ip().to_canonical();
    if is_picket(ctx, own, to) {
        return Some("one of this edge's own listeners");
    }
    if ctx.is_local(ip) && to.port() == 53 && ctx.forwarders.iter().any(|f| is_picket(ctx, own, *f)) {
        return Some("this host's resolver, which forwards to this edge");
    }
    if cfg.unifi.integrated() && to.port() == 53 && !ctx.is_local(ip) && ctx.gateways.contains(&ip) {
        return Some("the UniFi gateway, whose DNS is intercepted to or forwarded through this edge");
    }
    None
}

/// Every loop `cfg` would run into here, one line each; empty when there is none.
pub fn find(cfg: &EdgeConfig, ctx: &Context) -> Vec<String> {
    let own: Vec<SocketAddr> = cfg.listeners.iter().filter_map(|l| l.bind.parse().ok()).collect();
    let mut out = Vec::new();
    for (id, u) in &cfg.upstreams {
        let to = SocketAddr::new(u.ip, u.port);
        if let Some(w) = why(cfg, ctx, &own, to) {
            out.push(format!("upstream {id:?} ({to}) is {w}"));
        }
    }
    for (id, z) in &cfg.forward_zones {
        let Some(g) = cfg.upstream_groups.get(&z.group) else {
            continue;
        };
        for u in g.upstreams.iter().filter_map(|u| cfg.upstreams.get(u)) {
            let to = SocketAddr::new(u.ip, u.port);
            if let Some(w) = why(cfg, ctx, &own, to) {
                out.push(format!("forward zone {id:?} ({}) goes through {to}, {w}", z.zone));
            }
        }
    }
    let by_name = cfg
        .unifi
        .controller
        .as_ref()
        .is_some_and(|c| controller_host_is_name(&c.url));
    if by_name {
        for ns in &ctx.nameservers {
            let to = SocketAddr::new(*ns, 53);
            if let Some(w) = why(cfg, ctx, &own, to) {
                out.push(format!(
                    "the controller's host name resolves through nameserver {ns}, which is {w}"
                ));
            }
        }
    }
    out
}

/// Whether a controller URL (`https://host[:port]`) names its host rather than an address.
fn controller_host_is_name(url: &str) -> bool {
    let rest = url.strip_prefix("https://").unwrap_or(url);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = match authority.strip_prefix('[') {
        Some(v6) => return v6.split(']').next().is_none_or(|h| h.parse::<IpAddr>().is_err()),
        None => authority.rsplit_once(':').map_or(authority, |(h, _)| h),
    };
    host.parse::<IpAddr>().is_err()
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

/// Forwarders in dnsmasq config text: `server=[/domain/…/]ip[#port][@…]`.
pub fn parse_dnsmasq(text: &str) -> Vec<SocketAddr> {
    text.lines()
        .filter_map(|l| {
            let v = l.trim().strip_prefix("server=")?;
            let v = v.rsplit('/').next()?;
            let v = v.split('@').next()?;
            let (ip, port) = match v.split_once('#') {
                Some((ip, port)) => (ip, port.parse().ok()?),
                None => (v, 53),
            };
            Some(SocketAddr::new(ip.parse::<IpAddr>().ok()?.to_canonical(), port))
        })
        .collect()
}

fn read(path: &Path) -> Option<String> {
    let b = crate::fsutil::read_nofollow_bounded(path, MAX_FILE).ok()?;
    String::from_utf8(b).ok()
}

/// The forwarders of every dnsmasq config file under `paths` (files, or directories read one
/// level deep).
pub fn read_dnsmasq(paths: &[&str]) -> Vec<SocketAddr> {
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

/// What this edge's host shows now.
fn context(edge: &crate::edge::Edge, assignment: Option<&picket_api::unifi::Assignment>) -> Context {
    let local = edge
        .dns
        .interfaces
        .snapshot()
        .last_table()
        .addrs
        .keys()
        .copied()
        .collect();
    let gateways = assignment
        .map(|a| {
            a.networks
                .iter()
                .flat_map(|n| &n.subnets)
                .filter_map(|s| s.trim().parse::<ipnet::IpNet>().ok())
                .map(|n| n.addr().to_canonical())
                .collect()
        })
        .unwrap_or_default();
    let nameservers = nameservers(Path::new(RESOLV_CONF));
    let forwarders = if edge.platform == crate::paths::HostPlatform::Unifi {
        read_dnsmasq(&crate::unifi::DNSMASQ_CONFIG)
    } else {
        Vec::new()
    };
    Context {
        local,
        gateways,
        nameservers,
        forwarders,
    }
}

/// Refuses `cfg`, config `config` (its id), when it would loop here (the activation's reason).
/// Only an assignment that may grant under that config counts: one paired with another config
/// never applies to it, and the one paired with it is checked once fetched ([`check_with`]).
pub fn check(edge: &crate::edge::Edge, cfg: &EdgeConfig, config: &str) -> Result<(), String> {
    let held = edge.assignment.held();
    let assignment = held
        .as_ref()
        .filter(|h| h.paired.grants_under(Some(config)))
        .map(|h| h.assignment.as_ref())
        .filter(|a| Some(a.generation.as_str()) == cfg.unifi.generation());
    check_with(edge, cfg, assignment)
}

/// An explicit self-reference needs a config edit. A loop that depends on the
/// current addresses, resolver files or gateway can disappear on the next read.
pub fn activation_failure(cfg: &EdgeConfig, reason: String) -> crate::hooks::Activation {
    use crate::hooks::{Activation, Component};
    let at = Box::new(Component::config());
    let stage = "resolver loop".into();
    if find(cfg, &Context::default()).is_empty() {
        Activation::Retry { at, stage, reason }
    } else {
        Activation::Failed { at, stage, reason }
    }
}

/// The first assignment and a site network change can introduce a gateway
/// that was absent when the resolver configuration was activated.
pub fn check_with(
    edge: &crate::edge::Edge,
    cfg: &EdgeConfig,
    assignment: Option<&picket_api::unifi::Assignment>,
) -> Result<(), String> {
    let found = find(cfg, &context(edge, assignment));
    if found.is_empty() {
        Ok(())
    } else {
        Err(format!("resolver loop: {}", found.join("; ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use picket_api::edge_config::{ForwardZone, Listener, Upstream, UpstreamGroup};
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
            gateways: HashSet::from([ip("192.168.1.1"), ip("192.168.20.1")]),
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
    fn the_gateway_loops_for_an_integrated_edge_on_another_host() {
        let mut c = cfg(
            &["10.0.0.5:53"],
            &[("gw", "192.168.20.1", 53), ("dot", "192.168.20.1", 853)],
        );
        let x = Context {
            local: HashSet::from([ip("10.0.0.5")]),
            ..ctx()
        };
        assert!(find(&c, &x).is_empty(), "standalone: nothing shows a loop");
        c.unifi.controller = Some(picket_api::unifi::ControllerConfig::default());
        let f = find(&c, &x);
        assert_eq!(f.len(), 1, "{f:?}");
        assert!(f[0].contains("UniFi gateway") && f[0].contains(":53)"));
        // A forward zone through it says so too.
        c.upstream_groups.insert(
            "g".into(),
            UpstreamGroup {
                upstreams: vec!["gw".into()],
                ..Default::default()
            },
        );
        c.forward_zones.insert(
            "corp".into(),
            ForwardZone {
                zone: "corp.example".into(),
                group: "g".into(),
                ..Default::default()
            },
        );
        let f = find(&c, &x);
        assert!(
            f.iter()
                .any(|l| l.starts_with("forward zone \"corp\" (corp.example)")),
            "{f:?}"
        );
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
        assert!(controller_host_is_name("https://unifi.local/"));
        assert!(!controller_host_is_name("https://[fd00::2]:443"));
        assert!(!controller_host_is_name("https://192.168.1.10:8443/x"));
    }
}
