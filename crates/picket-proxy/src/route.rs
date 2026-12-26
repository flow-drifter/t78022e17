//! Sender-specific kernel route checks with netlink invalidation.
//!
//! Queries the host's actual routing decision (`RTM_GETROUTE` for a specific destination IP)
//! rather than guessing from WAN address families, so local LAN, ULA, loopback, VPN and policy
//! routes are respected. Only confirmed-unreachable destinations are skipped; when the routing
//! table cannot be queried or returns an ambiguous error, [`RouteStatus::Unknown`] is returned
//! so the caller preserves the destination instead of skipping it.

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

/// Maximum cached destination decisions per sender (bounded memory).
const MAX_CACHE_ENTRIES: usize = 4096;
/// Safety expiry while the netlink multicast watcher is connected.
const WATCHED_TTL: Duration = Duration::from_secs(60);
/// Short expiry when no netlink multicast watcher is active, so negative decisions cannot stick.
const UNWATCHED_TTL: Duration = Duration::from_secs(5);

/// Explicit reason a sender skipped dialing a direct destination or proxy next hop.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteSkipReason {
    NoIpv4Route,
    NoIpv6Route,
    DestinationUnreachable,
    RouteProhibited,
    RouteBlackholed,
    ProxyAccessDisabled,
    ProxyNoIpv4Route,
    ProxyNoIpv6Route,
    ProxyUnreachable,
}

impl RouteSkipReason {
    /// Converts a direct destination skip reason into the corresponding proxy next-hop reason.
    pub const fn for_proxy(self) -> Self {
        match self {
            Self::NoIpv4Route => Self::ProxyNoIpv4Route,
            Self::NoIpv6Route => Self::ProxyNoIpv6Route,
            Self::DestinationUnreachable | Self::RouteProhibited | Self::RouteBlackholed => {
                Self::ProxyUnreachable
            }
            other => other,
        }
    }

    /// Stable machine code matching serde serialization.
    pub const fn code(self) -> &'static str {
        match self {
            Self::NoIpv4Route => "no_ipv4_route",
            Self::NoIpv6Route => "no_ipv6_route",
            Self::DestinationUnreachable => "destination_unreachable",
            Self::RouteProhibited => "route_prohibited",
            Self::RouteBlackholed => "route_blackholed",
            Self::ProxyAccessDisabled => "proxy_access_disabled",
            Self::ProxyNoIpv4Route => "proxy_no_ipv4_route",
            Self::ProxyNoIpv6Route => "proxy_no_ipv6_route",
            Self::ProxyUnreachable => "proxy_unreachable",
        }
    }

    /// Human-readable explanation for status views and logs.
    pub const fn description(self) -> &'static str {
        match self {
            Self::NoIpv4Route => "No IPv4 route from this sender.",
            Self::NoIpv6Route => "No IPv6 route from this sender.",
            Self::DestinationUnreachable => "Destination is unreachable from this sender.",
            Self::RouteProhibited => "Route to destination is prohibited on this sender.",
            Self::RouteBlackholed => "Route to destination is blackholed on this sender.",
            Self::ProxyAccessDisabled => "Proxy access is disabled for this sender.",
            Self::ProxyNoIpv4Route => "No IPv4 route to the configured proxy.",
            Self::ProxyNoIpv6Route => "No IPv6 route to the configured proxy.",
            Self::ProxyUnreachable => "Configured proxy is unreachable from this sender.",
        }
    }
}

impl fmt::Display for RouteSkipReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.description())
    }
}

/// Outcome of querying this sender's route to an IP address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteStatus {
    /// Kernel confirmed a usable route exists for this IP.
    Routable,
    /// Kernel confirmed no usable route exists; callers skip dialing without counting a failure.
    Unreachable(RouteSkipReason),
    /// Route could not be determined; callers preserve and attempt the destination normally.
    Unknown,
}

impl RouteStatus {
    /// Explicit skip reason when the destination is confirmed unreachable, else `None`.
    pub const fn skip_reason(self) -> Option<RouteSkipReason> {
        match self {
            Self::Unreachable(reason) => Some(reason),
            Self::Routable | Self::Unknown => None,
        }
    }

    /// True only when the route is confirmed unreachable.
    pub const fn is_confirmed_unreachable(self) -> bool {
        matches!(self, Self::Unreachable(_))
    }

    /// Maps direct skip reasons to proxy next-hop reasons.
    pub const fn for_proxy(self) -> Self {
        match self {
            Self::Unreachable(r) => Self::Unreachable(r.for_proxy()),
            other => other,
        }
    }
}

/// Pluggable destination route probe (OS netlink in production; deterministic probes in tests).
pub trait RouteProbe: Send + Sync + fmt::Debug {
    fn probe(&self, ip: IpAddr) -> RouteStatus;
}

#[derive(Clone, Copy, Debug)]
struct CacheEntry {
    status: RouteStatus,
    cached_at: Instant,
    epoch: u64,
}

/// Cached per-sender route selector with netlink invalidation on route, interface, address or
/// policy-rule changes.
pub struct RouteSelector {
    probe: Arc<dyn RouteProbe>,
    cache: RwLock<HashMap<IpAddr, CacheEntry>>,
    watcher_active: AtomicBool,
    epoch: AtomicU64,
    changes: watch::Sender<u64>,
}

impl fmt::Debug for RouteSelector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RouteSelector")
            .field("probe", &self.probe)
            .field("watcher_active", &self.watcher_active.load(Ordering::Relaxed))
            .field("epoch", &self.epoch.load(Ordering::Relaxed))
            .finish()
    }
}

impl RouteSelector {
    /// Creates a route selector backed by the host kernel's routing table.
    pub fn system() -> Arc<Self> {
        Self::with_probe(Arc::new(SystemRouteProbe::new()))
    }

    /// Creates a route selector backed by `probe`.
    pub fn with_probe(probe: Arc<dyn RouteProbe>) -> Arc<Self> {
        let (changes, _) = watch::channel(0);
        Arc::new(Self {
            probe,
            cache: RwLock::new(HashMap::new()),
            watcher_active: AtomicBool::new(false),
            epoch: AtomicU64::new(0),
            changes,
        })
    }

    /// Subscribes to route, interface or address invalidation epochs.
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }

    /// Invalidates all cached route decisions immediately and notifies subscribers.
    pub fn invalidate(&self) {
        let next = self.epoch.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
        if let Ok(mut cache) = self.cache.write() {
            cache.clear();
        }
        #[expect(clippy::let_underscore_must_use, reason = "no active subscribers is fine")]
        let _ = self.changes.send(next);
    }

    /// Checks whether this sender has a usable route to `ip`.
    pub fn check(&self, ip: IpAddr) -> RouteStatus {
        let ip = ip.to_canonical();
        let now = Instant::now();
        let epoch = self.epoch.load(Ordering::Acquire);
        let ttl = if self.watcher_active.load(Ordering::Acquire) {
            WATCHED_TTL
        } else {
            UNWATCHED_TTL
        };
        if let Ok(cache) = self.cache.read()
            && let Some(entry) = cache.get(&ip)
            && entry.epoch == epoch
            && now.saturating_duration_since(entry.cached_at) < ttl
        {
            return entry.status;
        }
        let status = self.probe.probe(ip);
        // Never cache `Unknown` longer than necessary, and re-read epoch so an invalidation that
        // raced with `probe` is not overwritten by a stale result.
        let post_epoch = self.epoch.load(Ordering::Acquire);
        if post_epoch == epoch
            && status != RouteStatus::Unknown
            && let Ok(mut cache) = self.cache.write()
        {
            if cache.len() >= MAX_CACHE_ENTRIES {
                cache
                    .retain(|_, e| e.epoch == post_epoch && now.saturating_duration_since(e.cached_at) < ttl);
                if cache.len() >= MAX_CACHE_ENTRIES {
                    cache.clear();
                }
            }
            cache.insert(
                ip,
                CacheEntry {
                    status,
                    cached_at: now,
                    epoch: post_epoch,
                },
            );
        }
        status
    }

    /// Checks proxy access (`allowed`) and this sender's route to `proxy_ip` (the next hop).
    pub fn check_proxy(&self, proxy_ip: IpAddr, allowed: bool) -> RouteStatus {
        if !allowed {
            return RouteStatus::Unreachable(RouteSkipReason::ProxyAccessDisabled);
        }
        self.check(proxy_ip).for_proxy()
    }

    /// Filters `ips` to those not confirmed unreachable, preserving order and unknown routes.
    /// Returns `Err(reason)` only when `ips` was non-empty and every IP was confirmed unreachable.
    pub fn filter_ips(&self, ips: impl IntoIterator<Item = IpAddr>) -> Result<Vec<IpAddr>, RouteSkipReason> {
        let mut kept = Vec::new();
        let mut first_skip = None;
        for ip in ips {
            match self.check(ip) {
                RouteStatus::Routable | RouteStatus::Unknown => kept.push(ip),
                RouteStatus::Unreachable(reason) => {
                    first_skip.get_or_insert(reason);
                }
            }
        }
        if !kept.is_empty() {
            Ok(kept)
        } else if let Some(reason) = first_skip {
            Err(reason)
        } else {
            Ok(Vec::new())
        }
    }

    /// Spawns a Linux `NETLINK_ROUTE` multicast watcher that invalidates cached route decisions
    /// immediately on route, interface, address or policy-rule changes.
    pub fn spawn_netlink_watcher(self: &Arc<Self>, shutdown: CancellationToken) {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            this.watch_netlink(shutdown).await;
        });
    }

    /// Runs the Linux `NETLINK_ROUTE` multicast watcher until `shutdown` is cancelled (or this
    /// future is dropped).
    pub async fn watch_netlink(self: Arc<Self>, shutdown: CancellationToken) {
        #[cfg(target_os = "linux")]
        {
            self.run_netlink_watcher(shutdown).await;
        }
        #[cfg(not(target_os = "linux"))]
        {
            shutdown.cancelled().await;
        }
    }

    #[cfg(target_os = "linux")]
    async fn run_netlink_watcher(self: Arc<Self>, shutdown: CancellationToken) {
        use futures_util::StreamExt;
        use rtnetlink::MulticastGroup;

        const GROUPS: &[MulticastGroup] = &[
            MulticastGroup::Link,
            MulticastGroup::Ipv4Ifaddr,
            MulticastGroup::Ipv6Ifaddr,
            MulticastGroup::Ipv4Route,
            MulticastGroup::Ipv6Route,
            MulticastGroup::Ipv4Rule,
            MulticastGroup::Ipv6Rule,
        ];

        struct WatcherGuard<'a> {
            conn_task: tokio::task::JoinHandle<()>,
            active: &'a AtomicBool,
        }
        impl Drop for WatcherGuard<'_> {
            fn drop(&mut self) {
                self.active.store(false, Ordering::Release);
                self.conn_task.abort();
            }
        }

        let mut backoff = Duration::from_secs(1);
        loop {
            if shutdown.is_cancelled() {
                return;
            }
            match rtnetlink::new_multicast_connection(GROUPS) {
                Ok((conn, _handle, mut messages)) => {
                    backoff = Duration::from_secs(1);
                    let conn_task = tokio::spawn(conn);
                    self.watcher_active.store(true, Ordering::Release);
                    let _guard = WatcherGuard {
                        conn_task,
                        active: &self.watcher_active,
                    };
                    self.invalidate();
                    loop {
                        tokio::select! {
                            _ = shutdown.cancelled() => {
                                return;
                            }
                            msg = messages.next() => {
                                if msg.is_none() {
                                    break;
                                }
                                // Drain any burst queued right behind this event before notifying.
                                for _ in 0..256 {
                                    match tokio::time::timeout(Duration::ZERO, messages.next()).await {
                                        Ok(Some(_)) => {}
                                        Ok(None) => {
                                            self.invalidate();
                                            break;
                                        }
                                        Err(_) => break,
                                    }
                                }
                                self.invalidate();
                            }
                        }
                    }
                    drop(_guard);
                    self.invalidate();
                }
                Err(e) => {
                    self.watcher_active.store(false, Ordering::Release);
                    tracing::debug!(error = %e, "netlink route watcher unavailable; using short TTL");
                }
            }
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tokio::time::sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(Duration::from_secs(30));
        }
    }
}

/// Safe-Rust Linux `RTM_GETROUTE` probe using a `NETLINK_ROUTE` socket.
#[derive(Debug)]
pub struct SystemRouteProbe {
    #[cfg(target_os = "linux")]
    seq: AtomicU64,
}

impl SystemRouteProbe {
    pub fn new() -> Self {
        Self {
            #[cfg(target_os = "linux")]
            seq: AtomicU64::new(1),
        }
    }
}

impl Default for SystemRouteProbe {
    fn default() -> Self {
        Self::new()
    }
}

impl RouteProbe for SystemRouteProbe {
    #[cfg(target_os = "linux")]
    fn probe(&self, ip: IpAddr) -> RouteStatus {
        let seq = u32::try_from(self.seq.fetch_add(1, Ordering::Relaxed) & 0xffff_ffff)
            .unwrap_or(1)
            .max(1);
        linux_get_route(ip.to_canonical(), seq)
    }

    #[cfg(not(target_os = "linux"))]
    fn probe(&self, _ip: IpAddr) -> RouteStatus {
        RouteStatus::Unknown
    }
}

#[cfg(target_os = "linux")]
fn linux_get_route(ip: IpAddr, seq: u32) -> RouteStatus {
    use netlink_packet_core::{NLM_F_REQUEST, NetlinkMessage};
    use netlink_packet_route::route::{RouteAddress, RouteAttribute, RouteMessage};
    use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
    use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};

    let Ok(mut sock) = Socket::new(NETLINK_ROUTE) else {
        return RouteStatus::Unknown;
    };
    if sock.bind_auto().is_err() {
        return RouteStatus::Unknown;
    }
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort receive buffer sizing on ephemeral netlink probe socket"
    )]
    let _ = sock.set_rx_buf_sz(64 * 1024);
    let kernel = SocketAddr::new(0, 0);

    let mut msg = RouteMessage::default();
    match ip {
        IpAddr::V4(v4) => {
            msg.header.address_family = AddressFamily::Inet;
            msg.header.destination_prefix_length = 32;
            msg.attributes
                .push(RouteAttribute::Destination(RouteAddress::Inet(v4)));
        }
        IpAddr::V6(v6) => {
            msg.header.address_family = AddressFamily::Inet6;
            msg.header.destination_prefix_length = 128;
            msg.attributes
                .push(RouteAttribute::Destination(RouteAddress::Inet6(v6)));
        }
    }

    let mut req = NetlinkMessage::from(RouteNetlinkMessage::GetRoute(msg));
    req.header.flags = NLM_F_REQUEST;
    req.header.sequence_number = seq;
    req.finalize();

    let mut tx = vec![0u8; req.buffer_len()];
    req.serialize(&mut tx);
    if sock.send_to(&tx, &kernel, 0).is_err() {
        return RouteStatus::Unknown;
    }

    // Linux handles RTM_GETROUTE synchronously during send_to, so the kernel reply is queued
    // immediately on the socket. Use non-blocking recv_from with a few short yields so a dropped
    // reply degrades to Unknown without sleeping on an async worker thread.
    if sock.set_non_blocking(true).is_err() {
        return RouteStatus::Unknown;
    }
    let mut rx = vec![0u8; 8192];
    let mut yields = 0u8;
    loop {
        match sock.recv_from(&mut &mut rx[..], 0) {
            Ok((len, addr)) => {
                if addr.port_number() != 0 {
                    continue;
                }
                let Ok(packet) = NetlinkMessage::<RouteNetlinkMessage>::deserialize(&rx[..len]) else {
                    return RouteStatus::Unknown;
                };
                if packet.header.sequence_number != seq {
                    continue;
                }
                return classify_route_reply(ip, packet.payload);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if yields >= 3 {
                    return RouteStatus::Unknown;
                }
                yields += 1;
                std::thread::yield_now();
            }
            Err(_) => return RouteStatus::Unknown,
        }
    }
}

#[cfg(target_os = "linux")]
fn classify_route_reply(
    ip: IpAddr,
    payload: netlink_packet_core::NetlinkPayload<netlink_packet_route::RouteNetlinkMessage>,
) -> RouteStatus {
    use netlink_packet_core::NetlinkPayload;
    use netlink_packet_route::RouteNetlinkMessage;
    use netlink_packet_route::route::RouteType;

    // Linux errno constants (consistent across x86_64 and aarch64).
    const ENETUNREACH: i32 = 101;
    const EHOSTUNREACH: i32 = 113;
    const EAFNOSUPPORT: i32 = 97;
    const EPROTONOSUPPORT: i32 = 93;

    match payload {
        NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(route)) => match route.header.kind {
            RouteType::Unicast
            | RouteType::Local
            | RouteType::Broadcast
            | RouteType::Anycast
            | RouteType::Multicast => RouteStatus::Routable,
            RouteType::Unreachable => RouteStatus::Unreachable(RouteSkipReason::DestinationUnreachable),
            RouteType::Prohibit => RouteStatus::Unreachable(RouteSkipReason::RouteProhibited),
            RouteType::BlackHole => RouteStatus::Unreachable(RouteSkipReason::RouteBlackholed),
            _ => RouteStatus::Unknown,
        },
        NetlinkPayload::Error(err) => {
            let code = err.raw_code().unsigned_abs().cast_signed();
            match code {
                ENETUNREACH | EAFNOSUPPORT | EPROTONOSUPPORT => RouteStatus::Unreachable(match ip {
                    IpAddr::V4(_) => RouteSkipReason::NoIpv4Route,
                    IpAddr::V6(_) => RouteSkipReason::NoIpv6Route,
                }),
                EHOSTUNREACH => RouteStatus::Unreachable(RouteSkipReason::DestinationUnreachable),
                _ => RouteStatus::Unknown,
            }
        }
        _ => RouteStatus::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;

    struct ScriptedProbe {
        rules: Mutex<Box<dyn Fn(IpAddr) -> RouteStatus + Send + Sync>>,
        calls: AtomicUsize,
    }

    impl fmt::Debug for ScriptedProbe {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("ScriptedProbe").finish_non_exhaustive()
        }
    }

    impl ScriptedProbe {
        fn new(f: impl Fn(IpAddr) -> RouteStatus + Send + Sync + 'static) -> Arc<Self> {
            Arc::new(Self {
                rules: Mutex::new(Box::new(f)),
                calls: AtomicUsize::new(0),
            })
        }

        fn set(&self, f: impl Fn(IpAddr) -> RouteStatus + Send + Sync + 'static) {
            *self.rules.lock().unwrap() = Box::new(f);
        }
    }

    impl RouteProbe for ScriptedProbe {
        fn probe(&self, ip: IpAddr) -> RouteStatus {
            self.calls.fetch_add(1, Ordering::Relaxed);
            (self.rules.lock().unwrap())(ip)
        }
    }

    #[test]
    fn preserves_unknown_and_local_vpn_routes_and_skips_confirmed_unreachable() {
        let probe = ScriptedProbe::new(|ip| match ip {
            // IPv4-only WAN + ULA VPN exception + unknown test range.
            IpAddr::V4(_) => RouteStatus::Routable,
            IpAddr::V6(v6) if (v6.segments()[0] & 0xfe00) == 0xfc00 => RouteStatus::Routable,
            IpAddr::V6(v6) if v6.segments()[0] == 0x2001 && v6.segments()[1] == 0x0db8 => {
                RouteStatus::Unknown
            }
            IpAddr::V6(_) => RouteStatus::Unreachable(RouteSkipReason::NoIpv6Route),
        });
        let routes = RouteSelector::with_probe(probe);

        let v4: IpAddr = "1.1.1.1".parse().unwrap();
        let vpn_v6: IpAddr = "fd00::53".parse().unwrap();
        let unknown_v6: IpAddr = "2001:db8::53".parse().unwrap();
        let wan_v6: IpAddr = "2606:4700:4700::1111".parse().unwrap();

        assert_eq!(routes.check(v4), RouteStatus::Routable);
        assert_eq!(routes.check(vpn_v6), RouteStatus::Routable);
        assert_eq!(routes.check(unknown_v6), RouteStatus::Unknown);
        assert_eq!(
            routes.check(wan_v6),
            RouteStatus::Unreachable(RouteSkipReason::NoIpv6Route)
        );
        // Preserves order, keeps Routable and Unknown, drops confirmed Unreachable.
        assert_eq!(
            routes.filter_ips([wan_v6, vpn_v6, unknown_v6, v4]),
            Ok(vec![vpn_v6, unknown_v6, v4])
        );
        // All confirmed unreachable returns explicit skipped reason.
        assert_eq!(routes.filter_ips([wan_v6]), Err(RouteSkipReason::NoIpv6Route));
        // Proxy checks access and next-hop IP.
        assert_eq!(
            routes.check_proxy(v4, false),
            RouteStatus::Unreachable(RouteSkipReason::ProxyAccessDisabled)
        );
        assert_eq!(routes.check_proxy(v4, true), RouteStatus::Routable);
        assert_eq!(
            routes.check_proxy(wan_v6, true),
            RouteStatus::Unreachable(RouteSkipReason::ProxyNoIpv6Route)
        );
    }

    #[test]
    fn invalidation_clears_cache_and_recovers_from_all_routes_unavailable() {
        let probe = ScriptedProbe::new(|_| RouteStatus::Unreachable(RouteSkipReason::NoIpv4Route));
        let routes = RouteSelector::with_probe(probe.clone() as Arc<dyn RouteProbe>);
        let dst: IpAddr = "1.1.1.1".parse().unwrap();

        assert_eq!(
            routes.check(dst),
            RouteStatus::Unreachable(RouteSkipReason::NoIpv4Route)
        );
        assert_eq!(probe.calls.load(Ordering::Relaxed), 1);
        // Cached hit avoids re-probing before invalidation.
        assert_eq!(
            routes.check(dst),
            RouteStatus::Unreachable(RouteSkipReason::NoIpv4Route)
        );
        assert_eq!(probe.calls.load(Ordering::Relaxed), 1);

        // Route recovers and netlink invalidates cache.
        probe.set(|_| RouteStatus::Routable);
        routes.invalidate();
        assert_eq!(routes.check(dst), RouteStatus::Routable);
        assert_eq!(probe.calls.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn a_result_without_an_answer_is_not_kept() {
        let probe = ScriptedProbe::new(|_| RouteStatus::Unknown);
        let routes = RouteSelector::with_probe(probe.clone() as Arc<dyn RouteProbe>);
        let dst: IpAddr = "192.0.2.1".parse().unwrap();
        assert_eq!(routes.check(dst), RouteStatus::Unknown);
        assert_eq!(routes.check(dst), RouteStatus::Unknown);
        assert_eq!(probe.calls.load(Ordering::Relaxed), 2);
    }

    /// Only routes the kernel says lead nowhere are skipped; anything else is tried.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_kernels_route_answers_are_told_apart() {
        use RouteSkipReason as Skip;
        use netlink_packet_core::{ErrorMessage, NetlinkPayload};
        use netlink_packet_route::{
            RouteNetlinkMessage,
            route::{RouteMessage, RouteType},
        };
        let (v4, v6): (IpAddr, IpAddr) = ("192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap());
        for (kind, want) in [
            (RouteType::Unicast, RouteStatus::Routable),
            (RouteType::Local, RouteStatus::Routable),
            (
                RouteType::Unreachable,
                RouteStatus::Unreachable(Skip::DestinationUnreachable),
            ),
            (
                RouteType::Prohibit,
                RouteStatus::Unreachable(Skip::RouteProhibited),
            ),
            (
                RouteType::BlackHole,
                RouteStatus::Unreachable(Skip::RouteBlackholed),
            ),
            (RouteType::Throw, RouteStatus::Unknown),
        ] {
            let mut route = RouteMessage::default();
            route.header.kind = kind;
            let reply = NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(route));
            assert_eq!(classify_route_reply(v4, reply), want, "{kind:?}");
        }
        for (errno, ip, want) in [
            (101, v4, RouteStatus::Unreachable(Skip::NoIpv4Route)),
            (101, v6, RouteStatus::Unreachable(Skip::NoIpv6Route)),
            (97, v6, RouteStatus::Unreachable(Skip::NoIpv6Route)),
            (113, v4, RouteStatus::Unreachable(Skip::DestinationUnreachable)),
            (1, v4, RouteStatus::Unknown),
        ] {
            let mut error = ErrorMessage::default();
            error.code = std::num::NonZeroI32::new(-errno);
            assert_eq!(
                classify_route_reply(ip, NetlinkPayload::Error(error)),
                want,
                "{errno}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn system_probe_finds_loopback_route() {
        let routes = RouteSelector::system();
        assert_eq!(routes.check("127.0.0.1".parse().unwrap()), RouteStatus::Routable);
    }
}
