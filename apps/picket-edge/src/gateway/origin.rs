//! Whether a query from this host is the gateway's own (#729): the only way a query gets the
//! gateway's tag profile.
//!
//! A loopback or own source address says only that some process here sent it. A resolver on
//! the gateway (dnsmasq, a stub) forwards any LAN client's query from the same addresses, and
//! the gateway's MAC fronts every query it forwards or translates. So neither counts. A local
//! query is the gateway's own only when all of these hold:
//!
//! 1. **The kernel names its socket.** The sending socket is looked up by its exact address and
//!    port pair in the host's socket table ([`super::sockdiag`]), giving its owner's UID and,
//!    where the kernel reports it, its cgroup. No socket found, or no answer, proves nothing.
//! 2. **The owner is trusted.** `edge.json`'s `gateway_origin.trusted` names it by UID, cgroup
//!    (v2 path, its sub-cgroups included) or both. Nothing is trusted by default, so without
//!    that setting no query gets the gateway's profile.
//! 3. **The owner serves no DNS.** An owner that also holds a TCP listener or a bound UDP
//!    socket on a resolver port (`gateway_origin.resolver_ports`, 53 and 853 by default) may be
//!    forwarding someone else's query: it is a shared resolver, and its queries are refused
//!    ([`Verdict::Shared`]), whether trusted or not. Owners compare by UID and, where both
//!    sides report one, cgroup; a missing cgroup on either side counts as the same owner.
//!    Picket's own listeners count like any other, so trusting Picket's owner proves nothing.
//!
//! The cgroups and the DNS-serving sockets are read at most every [`REFRESH`], and that read
//! may refuse a query. Granting the gateway's rights needs more: the DNS-serving sockets are
//! read again after the query arrived, so a resolver that started since the last read, and may
//! be forwarding this very query, is already seen. Only the gateway's own local queries pay for
//! that read; a client's query is never judged here.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use serde::Deserialize;

use super::sockdiag::{self, Owner, Transport};

/// How old the read of bound sockets and cgroups may be.
pub const REFRESH: Duration = Duration::from_secs(2);
/// Most trusted entries, resolver ports and sub-cgroups followed under one trusted cgroup.
pub const MAX_TRUSTED: usize = 64;
pub const MAX_PORTS: usize = 16;
pub const MAX_CGROUPS: usize = 4096;
/// Resolver ports by default: DNS and DoT.
pub const DEFAULT_RESOLVER_PORTS: [u16; 2] = [53, 853];

/// One trusted owner: a UID, a cgroup or both (both must match).
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Trusted {
    pub uid: Option<u32>,
    /// A cgroup v2 path from the hierarchy's root, e.g. `/system.slice/chrony.service`.
    pub cgroup: Option<String>,
}

/// `edge.json`'s `gateway_origin`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OriginConfig {
    pub trusted: Vec<Trusted>,
    pub resolver_ports: Vec<u16>,
}

impl Default for OriginConfig {
    fn default() -> Self {
        Self {
            trusted: Vec::new(),
            resolver_ports: DEFAULT_RESOLVER_PORTS.to_vec(),
        }
    }
}

impl OriginConfig {
    /// Checks the setting: bounded, every entry naming something, cgroups absolute and plain,
    /// and resolver ports never empty.
    pub fn validate(&self) -> Result<()> {
        if self.trusted.len() > MAX_TRUSTED {
            bail!("gateway_origin.trusted has more than {MAX_TRUSTED} entries");
        }
        for t in &self.trusted {
            if t.uid.is_none() && t.cgroup.is_none() {
                bail!("gateway_origin.trusted: an entry names neither a uid nor a cgroup");
            }
            if let Some(c) = &t.cgroup
                && (!c.starts_with('/') || c.split('/').any(|p| p == ".." || p == ".") || c.contains('\0'))
            {
                bail!(
                    "gateway_origin.trusted: cgroup {:?} must be an absolute path without . or ..",
                    crate::diag::cap(c)
                );
            }
        }
        if self.resolver_ports.is_empty() || self.resolver_ports.len() > MAX_PORTS {
            bail!("gateway_origin.resolver_ports must list 1 to {MAX_PORTS} ports");
        }
        if self.resolver_ports.contains(&0) {
            bail!("gateway_origin.resolver_ports: 0 isn't a port");
        }
        Ok(())
    }
}

/// What a local query is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Verdict {
    /// The gateway's own: a trusted owner that serves no DNS.
    Gateway,
    /// A process that also serves DNS here: it may be forwarding another client's query.
    Shared,
    /// Nothing proves where it came from.
    Unproven,
}

/// One read of what the kernel and the cgroup tree say.
#[derive(Debug, Default)]
pub struct Snapshot {
    /// Owners of DNS-serving sockets, Picket's included.
    pub resolvers: Vec<Owner>,
    /// Per trusted entry, the ids of its cgroup and every cgroup below it (none for an entry
    /// without a cgroup, or whose cgroup can't be found).
    pub cgroups: Vec<HashSet<u64>>,
    /// Why the read is incomplete, if it is: nothing is then proven.
    pub unavailable: Option<String>,
}

fn same_owner(a: &Owner, b: &Owner) -> bool {
    a.uid == b.uid && (a.cgroup.is_none() || b.cgroup.is_none() || a.cgroup == b.cgroup)
}

/// The verdict for a socket owned by `o`, under `cfg` and the read `snap`.
pub fn judge(cfg: &OriginConfig, snap: &Snapshot, o: &Owner) -> Verdict {
    if snap.unavailable.is_some() {
        return Verdict::Unproven;
    }
    if snap.resolvers.iter().any(|r| same_owner(r, o)) {
        return Verdict::Shared;
    }
    let trusted = cfg.trusted.iter().enumerate().any(|(i, t)| {
        t.uid.is_none_or(|u| u == o.uid)
            && match &t.cgroup {
                None => true,
                Some(_) => o
                    .cgroup
                    .is_some_and(|id| snap.cgroups.get(i).is_some_and(|ids| ids.contains(&id))),
            }
    });
    if trusted {
        Verdict::Gateway
    } else {
        Verdict::Unproven
    }
}

/// The cgroup v2 hierarchy's mount point, from `/proc/self/mountinfo`.
fn cgroup2_root() -> Option<PathBuf> {
    let text = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
    text.lines().find_map(|l| {
        let (pre, post) = l.split_once(" - ")?;
        if post.split_whitespace().next()? != "cgroup2" {
            return None;
        }
        pre.split_whitespace().nth(4).map(PathBuf::from)
    })
}

/// The ids of cgroup `dir` and every cgroup below it (a cgroup v2 id is its directory's inode
/// number), at most [`MAX_CGROUPS`]: more leave the entry unusable.
fn cgroup_ids(dir: &Path) -> Option<HashSet<u64>> {
    use std::os::unix::fs::MetadataExt;
    let mut ids = HashSet::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        let meta = std::fs::symlink_metadata(&d).ok()?;
        if !meta.is_dir() {
            return None;
        }
        ids.insert(meta.ino());
        if ids.len() > MAX_CGROUPS {
            return None;
        }
        for e in std::fs::read_dir(&d).ok()?.flatten() {
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                todo.push(e.path());
            }
        }
    }
    Some(ids)
}

/// The owners of DNS-serving sockets: TCP listeners and bound UDP sockets on a resolver port.
fn resolvers(cfg: &OriginConfig) -> Result<Vec<Owner>, String> {
    Ok(sockdiag::bound()
        .map_err(|e| e.0)?
        .into_iter()
        .filter(|b| cfg.resolver_ports.contains(&b.local.port()))
        .map(|b| b.owner)
        .collect())
}

/// Reads what [`judge`] needs: the owners of DNS-serving sockets and the trusted cgroups.
pub fn read(cfg: &OriginConfig) -> Snapshot {
    let mut snap = Snapshot::default();
    match resolvers(cfg) {
        Ok(r) => snap.resolvers = r,
        Err(e) => snap.unavailable = Some(e),
    }
    let root = cfg
        .trusted
        .iter()
        .any(|t| t.cgroup.is_some())
        .then(cgroup2_root)
        .flatten();
    snap.cgroups = cfg
        .trusted
        .iter()
        .map(|t| {
            t.cgroup
                .as_deref()
                .and_then(|c| root.as_ref().map(|r| r.join(c.trim_start_matches('/'))))
                .and_then(|p| cgroup_ids(&p))
                .unwrap_or_default()
        })
        .collect();
    snap
}

/// The judge of local queries an edge keeps: its setting and its latest read.
pub struct Origins {
    cfg: OriginConfig,
    snap: Mutex<Option<(Instant, std::sync::Arc<Snapshot>)>>,
}

impl Default for Origins {
    fn default() -> Self {
        Self::new(OriginConfig::default())
    }
}

impl Origins {
    pub fn new(cfg: OriginConfig) -> Self {
        Self {
            cfg,
            snap: Mutex::new(None),
        }
    }

    /// Whether anything is trusted at all: without it, nothing is looked up.
    pub fn enabled(&self) -> bool {
        !self.cfg.trusted.is_empty()
    }

    fn snapshot(&self) -> std::sync::Arc<Snapshot> {
        let mut g = self
            .snap
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((at, s)) = &*g
            && at.elapsed() < REFRESH
        {
            return std::sync::Arc::clone(s);
        }
        let s = std::sync::Arc::new(read(&self.cfg));
        *g = Some((Instant::now(), std::sync::Arc::clone(&s)));
        s
    }

    /// The verdict for a query from `peer` that arrived at `ours` over `transport`, both
    /// addresses on this host.
    pub fn judge(&self, transport: Transport, peer: SocketAddr, ours: SocketAddr) -> Verdict {
        if !self.enabled() {
            return Verdict::Unproven;
        }
        let owner = match sockdiag::owner_of(transport, peer, ours) {
            Ok(Some(o)) => o,
            Ok(None) => return Verdict::Unproven,
            Err(e) => {
                tracing::debug!("gateway origin: {}", e.0);
                return Verdict::Unproven;
            }
        };
        let v = judge(&self.cfg, &self.snapshot(), &owner);
        if v != Verdict::Gateway {
            return v;
        }
        // The read may predate a resolver this owner started since: the sockets as they are now.
        match resolvers(&self.cfg) {
            Ok(r) if r.iter().any(|x| same_owner(x, &owner)) => Verdict::Shared,
            Ok(_) => Verdict::Gateway,
            Err(e) => {
                tracing::debug!("gateway origin: {e}");
                Verdict::Unproven
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner(uid: u32, cgroup: Option<u64>) -> Owner {
        Owner {
            uid,
            inode: 1,
            cgroup,
        }
    }

    fn cfg(trusted: Vec<Trusted>) -> OriginConfig {
        OriginConfig {
            trusted,
            ..Default::default()
        }
    }

    #[test]
    fn only_a_trusted_owner_that_serves_no_dns_is_the_gateway() {
        let uid0 = Trusted {
            uid: Some(0),
            cgroup: None,
        };
        let by_cgroup = Trusted {
            uid: None,
            cgroup: Some("/system.slice/chrony.service".into()),
        };
        let c = cfg(vec![uid0.clone(), by_cgroup]);
        let snap = Snapshot {
            resolvers: vec![],
            cgroups: vec![HashSet::new(), HashSet::from([7, 8])],
            unavailable: None,
        };
        assert_eq!(judge(&c, &snap, &owner(0, None)), Verdict::Gateway);
        assert_eq!(
            judge(&c, &snap, &owner(5, Some(8))),
            Verdict::Gateway,
            "a trusted cgroup"
        );
        assert_eq!(judge(&c, &snap, &owner(5, Some(9))), Verdict::Unproven);
        assert_eq!(
            judge(&c, &snap, &owner(5, None)),
            Verdict::Unproven,
            "no cgroup said"
        );
        assert_eq!(
            judge(&cfg(vec![]), &snap, &owner(0, None)),
            Verdict::Unproven,
            "nothing trusted by default"
        );
        // An owner that also serves DNS is a shared resolver, trusted or not.
        let shared = Snapshot {
            resolvers: vec![owner(0, Some(3))],
            ..snap
        };
        assert_eq!(judge(&c, &shared, &owner(0, Some(3))), Verdict::Shared);
        assert_eq!(
            judge(&c, &shared, &owner(0, None)),
            Verdict::Shared,
            "an unknown cgroup is the same owner"
        );
        assert_eq!(
            judge(&c, &shared, &owner(0, Some(4))),
            Verdict::Gateway,
            "another cgroup of the same UID isn't"
        );
        assert_eq!(judge(&c, &shared, &owner(7, None)), Verdict::Unproven);
        // An incomplete read proves nothing.
        let broken = Snapshot {
            unavailable: Some("x".into()),
            ..Default::default()
        };
        assert_eq!(judge(&c, &broken, &owner(0, None)), Verdict::Unproven);
    }

    #[test]
    fn the_setting_is_checked() {
        assert!(OriginConfig::default().validate().is_ok());
        let bad = |t: Trusted| cfg(vec![t]).validate().is_err();
        assert!(bad(Trusted::default()));
        assert!(bad(Trusted {
            uid: None,
            cgroup: Some("system.slice".into())
        }));
        assert!(bad(Trusted {
            uid: None,
            cgroup: Some("/a/../b".into())
        }));
        let no_ports = OriginConfig {
            resolver_ports: vec![],
            ..Default::default()
        };
        assert!(no_ports.validate().is_err());
        let p: OriginConfig =
            serde_json::from_str(r#"{"trusted":[{"uid":0,"cgroup":"/system.slice/x.service"}]}"#).unwrap();
        assert_eq!(p.resolver_ports, DEFAULT_RESOLVER_PORTS);
        assert!(serde_json::from_str::<OriginConfig>(r#"{"trusted":[{"pid":1}]}"#).is_err());
    }

    /// The real kernel: this process's UDP socket on loopback is the gateway's when its UID is
    /// trusted, a shared resolver once the same UID binds a resolver port, and unproven when
    /// nothing is trusted.
    #[test]
    fn local_senders_are_judged_by_their_owner() {
        let me = rustix::process::geteuid().as_raw();
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let ours = server.local_addr().unwrap();
        let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer = client.local_addr().unwrap();
        let trusted = OriginConfig {
            trusted: vec![Trusted {
                uid: Some(me),
                cgroup: None,
            }],
            resolver_ports: vec![1],
        };
        let o = Origins::new(trusted.clone());
        assert_eq!(o.judge(Transport::Udp, peer, ours), Verdict::Gateway);
        let resolver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let shared = Origins::new(OriginConfig {
            resolver_ports: vec![resolver.local_addr().unwrap().port()],
            ..trusted
        });
        assert_eq!(shared.judge(Transport::Udp, peer, ours), Verdict::Shared);
        assert_eq!(
            Origins::new(OriginConfig::default()).judge(Transport::Udp, peer, ours),
            Verdict::Unproven
        );
    }

    /// A UDP port free on loopback just now.
    fn free_port() -> u16 {
        std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    /// The real kernel: once the trusted owner binds a resolver port, its very next query is a
    /// shared resolver's, over UDP and TCP and from either family, though the last read, a
    /// moment old, showed no resolver.
    #[test]
    fn a_resolver_started_since_the_last_read_shares_at_once() {
        let me = rustix::process::geteuid().as_raw();
        // Always test both UDP and TCP resolver listeners on IPv4; also test IPv6 loopback when
        // available on the host.
        let mut cases = vec![(true, "127.0.0.1"), (false, "127.0.0.1")];
        if std::net::UdpSocket::bind(("::1", 0)).is_ok() {
            cases.push((false, "::1"));
        }
        for (bind_udp, host) in cases {
            let (o, resolver) = loop {
                let port = free_port();
                let o = Origins::new(OriginConfig {
                    trusted: vec![Trusted {
                        uid: Some(me),
                        cgroup: None,
                    }],
                    resolver_ports: vec![port],
                });
                // A sender before the resolver starts: the gateway's, and the read is taken.
                let server = std::net::UdpSocket::bind((host, 0)).unwrap();
                let client = std::net::UdpSocket::bind((host, 0)).unwrap();
                let v = o.judge(
                    Transport::Udp,
                    client.local_addr().unwrap(),
                    server.local_addr().unwrap(),
                );
                assert_eq!(v, Verdict::Gateway);
                // The same owner starts serving DNS (another test may have taken the port:
                // try another).
                let r: Result<Box<dyn std::any::Any>, _> = if bind_udp {
                    std::net::UdpSocket::bind(("127.0.0.1", port)).map(|s| Box::new(s) as _)
                } else {
                    std::net::TcpListener::bind(("127.0.0.1", port)).map(|s| Box::new(s) as _)
                };
                if let Ok(r) = r {
                    break (o, r);
                }
            };
            // Its next queries, by either transport: shared, within the read's lifetime.
            let server = std::net::UdpSocket::bind((host, 0)).unwrap();
            let client = std::net::UdpSocket::bind((host, 0)).unwrap();
            assert_eq!(
                o.judge(
                    Transport::Udp,
                    client.local_addr().unwrap(),
                    server.local_addr().unwrap()
                ),
                Verdict::Shared,
                "UDP from {host}"
            );
            let l = std::net::TcpListener::bind((host, 0)).unwrap();
            let c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
            let (_accepted, peer) = l.accept().unwrap();
            assert_eq!(peer, c.local_addr().unwrap());
            assert_eq!(
                o.judge(Transport::Tcp, peer, l.local_addr().unwrap()),
                Verdict::Shared,
                "TCP from {host}"
            );
            drop(resolver);
        }
    }
}
