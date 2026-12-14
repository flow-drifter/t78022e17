//! TLS handshakes on the DoT and DoH listeners, the bypass API's included (edge.md §5; api.md:
//! every interface speaks TLS 1.3).
//!
//! - **TLS 1.3 only** ([`crate::dns::certs::CertSlot::server_config`]): a client whose
//!   ClientHello offers no TLS 1.3 (no `supported_versions` extension listing 0x0304) is refused
//!   with a `protocol_version` alert.
//! - **Refusals are reported** as `tls_version_refused` events (api.md §5), so the admin sees
//!   which device can't connect. [`accept`] reads the ClientHello first (rustls's `Acceptor`,
//!   through `LazyConfigAcceptor`) for its SNI, then continues the handshake with the listener's
//!   config; both halves share one deadline. rustls decides every refusal and its error says why
//!   ([`refusal_reason`]): a version refusal after the hello was read (with the SNI), or a hello
//!   without `signature_algorithms`, which rustls refuses before it looks at versions, handing the
//!   edge only the error (no SNI, no versions). Every TLS 1.0 and 1.1 client sends such a hello
//!   (RFC 5246 §7.4.1.4.1), and so may a TLS 1.3 client offering only a PSK (RFC 8446 §9.2); both
//!   are refused alike, so it is reported as `no_signature_algorithms`, which claims no version
//!   (#157; decision record 0090). The edge reads no handshake bytes of its own: what rustls
//!   says is what is reported, so a `supported_versions` list without TLS 1.3 is `no_tls13`,
//!   whatever else it lists.
//! - **Rate limit** (README §2 Bounded): at most one event per listener and device (a device as
//!   the pipeline keys it, edge.md §5: its MAC, the client of a routed address, else the address)
//!   every [`REFUSAL_EVERY`]. Refusals in between are counted (`refused` in the next event); a
//!   sweep every [`SWEEP_EVERY`] reports the count of a device that stopped trying once its hour
//!   is over, and forgets devices with nothing to report. At most [`MAX_REFUSERS`] (listener,
//!   device) pairs are tracked, of which the addresses of one IPv6 /64 without a MAC or client
//!   hold at most [`MAX_PER_PREFIX`]; a refusal that finds no room is counted, and the next event
//!   carries the count (`unlogged`). So refusals cost at most about 2 × [`MAX_REFUSERS`] records
//!   an hour, whatever clients send.
//! - **Restarts:** a clean stop logs every pending count first ([`TlsRefusals::drain`], before
//!   the log buffer goes to the spool), and an `unlogged` count no pending event could carry as
//!   a `tls_refusals_unlogged` event of its own, which names no device. A crash loses the counts
//!   not yet in an event (at most an hour's per pair) and the `unlogged` count; after any
//!   restart the table starts empty, so a device still being refused gets its next event at once.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use picket_api::logs::{event_kind, tls_offered};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::LazyConfigAcceptor;
use tokio_rustls::server::TlsStream;

use crate::dns::profiles::DeviceKey;
use crate::edge::Edge;
use crate::logs::fields;

/// At most one `tls_version_refused` event per listener and device this often.
pub const REFUSAL_EVERY: Duration = Duration::from_secs(3600);
/// How often pending counts whose hour is over are reported.
pub const SWEEP_EVERY: Duration = Duration::from_secs(60);
/// (listener, device) pairs tracked for the rate limit.
pub const MAX_REFUSERS: usize = 1024;
/// Pairs the addresses of one IPv6 /64 hold when they have no MAC and no client (each is a
/// device of its own, edge.md §5): one host rotating addresses there can't fill the table.
pub const MAX_PER_PREFIX: usize = 16;
/// The longest DNS name (RFC 1035 §2.3.4, in presentation form without the trailing dot).
const MAX_SNI: usize = 253;

/// A TLS listener's transport, as `tls_version_refused` names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Dot,
    Doh,
}

impl Transport {
    pub fn as_str(self) -> &'static str {
        match self {
            Transport::Dot => "dot",
            Transport::Doh => "doh",
        }
    }
}

/// Why rustls refused a ClientHello that can't make a TLS 1.3 handshake (one of
/// [`picket_api::logs::tls_offered`]); `None` for any other handshake failure. rustls checks
/// these before it resolves a certificate, so a listener still waiting for its certificate
/// reports them too.
pub fn refusal_reason(e: &io::Error) -> Option<&'static str> {
    use rustls::PeerIncompatible as P;
    let rustls::Error::PeerIncompatible(p) = e.get_ref()?.downcast_ref::<rustls::Error>()? else {
        return None;
    };
    match p {
        // No supported_versions and a legacy version of TLS 1.2.
        P::SupportedVersionsExtensionRequired => Some(tls_offered::TLS12),
        // No supported_versions and a legacy version below TLS 1.2.
        P::Tls12NotOffered => Some(tls_offered::TLS11_OR_OLDER),
        // supported_versions without TLS 1.3 (rustls doesn't say what else it listed).
        P::Tls12NotOfferedOrEnabled => Some(tls_offered::NO_TLS13),
        // Checked before versions: TLS 1.1 and older clients, minimal TLS 1.2 ones, and TLS 1.3
        // hellos offering only a PSK.
        P::SignatureAlgorithmsExtensionRequired => Some(tls_offered::NO_SIGNATURE_ALGORITHMS),
        _ => None,
    }
}

/// An SNI as `tls_version_refused` reports it: lowercase, without a trailing dot, of `a-z`,
/// `0-9`, `.`, `-` and `_` only, at most 253 bytes, and a DNS name, not an address (RFC 6066
/// §3); anything else is `None`.
pub fn sni_text(name: &str) -> Option<String> {
    let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    let chars_ok = name
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_'));
    (chars_ok
        && !name.is_empty()
        && !name.ends_with('.')
        && name.len() <= MAX_SNI
        && name.parse::<IpAddr>().is_err()
        && rustls_pki_types::DnsName::try_from(name.as_str()).is_ok())
    .then_some(name)
}

/// The TLS side of one accepted connection on `listener`: the handshake under `config` within
/// `within` (the ClientHello and the rest share the deadline). `None` when it failed or timed
/// out; a client refused for want of TLS 1.3 is reported (module docs).
pub async fn accept<IO>(
    edge: &Edge,
    config: &Arc<rustls::ServerConfig>,
    io: IO,
    peer: SocketAddr,
    listener: &Arc<str>,
    transport: Transport,
    within: Duration,
) -> Option<TlsStream<IO>>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let report = |offered, sni| {
        let r = Refusal {
            transport,
            client: peer,
            sni,
            offered,
        };
        edge.dns.listeners.tls_refusals.report(edge, listener, r);
    };
    let deadline = tokio::time::Instant::now() + within;
    let hello = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), io);
    let start = match tokio::time::timeout_at(deadline, hello).await {
        Ok(Ok(start)) => start,
        Ok(Err(e)) => {
            // Refused at the ClientHello (no signature_algorithms). rustls read the SNI first but
            // hands the edge only the error, so the event carries none: "not reported", not "none
            // sent" (0090).
            if let Some(offered) = refusal_reason(&e) {
                report(offered, None);
            }
            return None;
        }
        Err(_) => return None,
    };
    let sni = start.client_hello().server_name().and_then(sni_text);
    match tokio::time::timeout_at(deadline, start.into_stream(Arc::clone(config))).await {
        Ok(Ok(tls)) => Some(tls),
        Ok(Err(e)) => {
            if let Some(offered) = refusal_reason(&e) {
                report(offered, sni);
            }
            None
        }
        Err(_) => None,
    }
}

/// One refused handshake, as its event reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub transport: Transport,
    pub client: SocketAddr,
    pub sni: Option<String>,
    pub offered: &'static str,
}

/// An event to log: the latest refusal of a (listener, device) pair, standing for `refused`
/// refusals, and carrying `unlogged` refusals no pair could take since the previous event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Due {
    pub listener: Arc<str>,
    pub refusal: Refusal,
    pub refused: u64,
    pub unlogged: u64,
}

/// One tracked (listener, device) pair.
struct Entry {
    /// When its last event was logged.
    logged: Instant,
    /// Refusals since then, not yet in an event.
    pending: u64,
    /// The latest of them, for the event that reports them.
    last: Refusal,
}

#[derive(Default)]
struct Table {
    seen: HashMap<(Arc<str>, DeviceKey), Entry>,
    /// Refusals no pair could take, not yet in an event.
    unlogged: u64,
}

impl Table {
    fn due(&mut self, listener: &Arc<str>, refusal: Refusal, refused: u64) -> Due {
        Due {
            listener: Arc::clone(listener),
            refusal,
            refused,
            unlogged: std::mem::take(&mut self.unlogged),
        }
    }

    /// Reports the pending counts of pairs whose hour is over (each starts a new hour) and
    /// forgets those with nothing pending.
    fn sweep(&mut self, now: Instant, out: &mut Vec<Due>) {
        let unlogged = &mut self.unlogged;
        self.seen.retain(|(listener, _), e| {
            if now.saturating_duration_since(e.logged) < REFUSAL_EVERY {
                return true;
            }
            if e.pending == 0 {
                return false;
            }
            out.push(Due {
                listener: Arc::clone(listener),
                refusal: e.last.clone(),
                refused: std::mem::take(&mut e.pending),
                unlogged: std::mem::take(unlogged),
            });
            e.logged = now;
            true
        });
    }

    /// True when `device` is an address without MAC or client in an IPv6 /64 whose addresses
    /// hold [`MAX_PER_PREFIX`] pairs already.
    fn prefix_full(&self, device: &DeviceKey) -> bool {
        let DeviceKey::Addr(IpAddr::V6(a)) = device else {
            return false;
        };
        let mine = &a.segments()[..4];
        self.seen
            .keys()
            .filter(|(_, d)| matches!(d, DeviceKey::Addr(IpAddr::V6(b)) if b.segments()[..4] == *mine))
            .count()
            >= MAX_PER_PREFIX
    }
}

/// The rate limit of `tls_version_refused` events (module docs).
#[derive(Default)]
pub struct TlsRefusals {
    table: Mutex<Table>,
}

impl TlsRefusals {
    fn table(&self) -> std::sync::MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Notes one refusal of `device` on `listener` at `now`; returns the events due.
    pub fn note(&self, listener: &Arc<str>, device: DeviceKey, r: Refusal, now: Instant) -> Vec<Due> {
        let mut t = self.table();
        let mut out = Vec::new();
        let key = (Arc::clone(listener), device);
        if let Some(e) = t.seen.get_mut(&key) {
            if now.saturating_duration_since(e.logged) < REFUSAL_EVERY {
                e.pending = e.pending.saturating_add(1);
                e.last = r;
                return out;
            }
            let refused = std::mem::take(&mut e.pending).saturating_add(1);
            e.logged = now;
            e.last = r.clone();
            out.push(t.due(listener, r, refused));
            return out;
        }
        if t.seen.len() >= MAX_REFUSERS {
            t.sweep(now, &mut out);
        }
        if t.seen.len() >= MAX_REFUSERS || t.prefix_full(&key.1) {
            t.unlogged = t.unlogged.saturating_add(1);
            return out;
        }
        t.seen.insert(
            key,
            Entry {
                logged: now,
                pending: 0,
                last: r.clone(),
            },
        );
        out.push(t.due(listener, r, 1));
        out
    }

    /// The pending counts of pairs whose hour is over at `now` (module docs).
    pub fn sweep(&self, now: Instant) -> Vec<Due> {
        let mut out = Vec::new();
        self.table().sweep(now, &mut out);
        out
    }

    /// Every pending count, whatever its hour (a clean stop), and the `unlogged` count none of
    /// them could carry (there was no pending count to report): it is reported on its own,
    /// attributed to no device. Nothing is held afterwards.
    pub fn drain(&self) -> (Vec<Due>, u64) {
        let mut t = self.table();
        let mut out = Vec::new();
        let mut unlogged = std::mem::take(&mut t.unlogged);
        for ((listener, _), e) in t.seen.iter_mut().filter(|(_, e)| e.pending > 0) {
            out.push(Due {
                listener: Arc::clone(listener),
                refusal: e.last.clone(),
                refused: std::mem::take(&mut e.pending),
                unlogged: std::mem::take(&mut unlogged),
            });
        }
        (out, unlogged)
    }

    /// Notes a refusal of the device behind its client address and logs the events due.
    pub fn report(&self, edge: &Edge, listener: &Arc<str>, r: Refusal) {
        let device = super::share::source_key(edge, r.client);
        log(edge, self.note(listener, device, r, Instant::now()));
    }

    /// [`Self::sweep`] now, logging what it found.
    pub fn sweep_and_log(&self, edge: &Edge) {
        log(edge, self.sweep(Instant::now()));
    }

    /// [`Self::drain`], logging what it found: an `unlogged` count left over as a
    /// `tls_refusals_unlogged` event.
    pub fn drain_and_log(&self, edge: &Edge) {
        let (dues, unlogged) = self.drain();
        log(edge, dues);
        if unlogged > 0 {
            edge.logs.event(
                event_kind::TLS_REFUSALS_UNLOGGED,
                fields(&[("unlogged", unlogged.into())]),
            );
        }
    }
}

/// Logs each due event: the listener, transport, client address, device (its name from
/// `clients`, else its MAC, else null, as on `q` records) and MAC as the edge knows them now,
/// the SNI when the client sent one, what it offered, and the counts.
fn log(edge: &Edge, dues: Vec<Due>) {
    if dues.is_empty() {
        return;
    }
    let active = edge.active();
    for d in dues {
        let ip = d.refusal.client.ip().to_canonical();
        // An integrated edge names a device only by the MAC verified on its link (#729).
        let (mac, device) = match active.dns.as_ref() {
            Some(rt) if crate::dns::assigned::integrated(rt) => {
                let mac = crate::dns::assigned::identity(
                    edge,
                    ip,
                    crate::dns::assigned::peer_ingress(&d.refusal.client),
                )
                .1
                .mac;
                (mac, mac.map(|m| crate::neighbours::format_mac(&m)))
            }
            Some(rt) => {
                let mac = edge.neighbours.mac_of(&ip);
                (mac, rt.clients.log_name(&rt.device(ip, mac)))
            }
            None => (edge.neighbours.mac_of(&ip), None),
        };
        let mut f = fields(&[
            ("listener", d.listener.to_string().into()),
            ("transport", d.refusal.transport.as_str().into()),
            ("source_addr", picket_wire::log::ip_text(ip).into()),
            ("device", device.into()),
            ("offered", d.refusal.offered.into()),
            ("refused", d.refused.into()),
        ]);
        if let Some(m) = mac {
            f.insert("mac".into(), crate::neighbours::format_mac(&m).into());
        }
        if let Some(s) = d.refusal.sni {
            f.insert("sni".into(), s.into());
        }
        if d.unlogged > 0 {
            f.insert("unlogged".into(), d.unlogged.into());
        }
        edge.logs.event(event_kind::TLS_VERSION_REFUSED, f);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn refusal(client: &str) -> Refusal {
        Refusal {
            transport: Transport::Dot,
            client: SocketAddr::new(ip(client), 0),
            sni: None,
            offered: tls_offered::TLS12,
        }
    }

    fn addr(s: &str) -> DeviceKey {
        DeviceKey::Addr(ip(s))
    }

    /// The (refused, unlogged) counts of `dues`.
    fn counts(dues: &[Due]) -> Vec<(u64, u64)> {
        dues.iter().map(|d| (d.refused, d.unlogged)).collect()
    }

    #[test]
    fn one_event_per_listener_and_device_an_hour_counting_the_refusals_between() {
        let r = TlsRefusals::default();
        let (dot, doh): (Arc<str>, Arc<str>) = ("lan-dot".into(), "lan-doh".into());
        let t0 = Instant::now();
        let tablet = DeviceKey::Mac([2, 0, 0, 0, 0, 9]);
        let at = |s| t0 + Duration::from_secs(s);
        assert_eq!(
            counts(&r.note(&dot, tablet.clone(), refusal("192.168.1.9"), t0)),
            [(1, 0)]
        );
        // The same device from another address (an IPv6 privacy address) is the same pair.
        assert!(r.note(&dot, tablet.clone(), refusal("fd00::9"), at(5)).is_empty());
        assert!(
            r.note(&dot, tablet.clone(), refusal("192.168.1.9"), at(6))
                .is_empty()
        );
        // Another listener or another device has its own hour.
        assert_eq!(
            counts(&r.note(&doh, tablet.clone(), refusal("192.168.1.9"), t0)),
            [(1, 0)]
        );
        assert_eq!(
            counts(&r.note(&dot, addr("192.168.1.10"), refusal("192.168.1.10"), t0)),
            [(1, 0)]
        );
        // After the hour: one event for the two counted and this one, naming the latest address.
        let late = r.note(&dot, tablet.clone(), refusal("fd00::9"), t0 + REFUSAL_EVERY);
        assert_eq!(counts(&late), [(3, 0)]);
        assert_eq!(late[0].refusal.client.ip(), ip("fd00::9"));
        assert!(
            r.note(
                &dot,
                tablet,
                refusal("fd00::9"),
                t0 + REFUSAL_EVERY + Duration::from_secs(1)
            )
            .is_empty()
        );
    }

    #[test]
    fn the_sweep_reports_a_device_that_stopped_and_forgets_idle_ones() {
        let r = TlsRefusals::default();
        let l: Arc<str> = "lan-dot".into();
        let t0 = Instant::now();
        let dev = addr("192.168.1.9");
        assert_eq!(r.note(&l, dev.clone(), refusal("192.168.1.9"), t0).len(), 1);
        for s in 1..=49 {
            assert!(
                r.note(
                    &l,
                    dev.clone(),
                    refusal("192.168.1.9"),
                    t0 + Duration::from_secs(s)
                )
                .is_empty()
            );
        }
        assert!(
            r.sweep(t0 + Duration::from_secs(1800)).is_empty(),
            "inside its hour"
        );
        let swept = r.sweep(t0 + REFUSAL_EVERY);
        assert_eq!(counts(&swept), [(49, 0)], "the 49 retries after the first event");
        // Its new hour passes with nothing pending: forgotten.
        assert!(r.sweep(t0 + 2 * REFUSAL_EVERY).is_empty());
        assert!(r.table().seen.is_empty());
    }

    #[test]
    fn a_full_table_loses_no_count() {
        // Every refusal ends up in an event's `refused` or `unlogged`, or is still held.
        let r = TlsRefusals::default();
        let l: Arc<str> = "lan-dot".into();
        let t0 = Instant::now();
        let mut dues = Vec::new();
        let mut noted = 0u64;
        let mut note = |dev: DeviceKey, at: Instant, dues: &mut Vec<Due>| {
            noted += 1;
            dues.extend(r.note(&l, dev, refusal("10.0.0.1"), at));
        };
        for i in 0..MAX_REFUSERS {
            let dev = DeviceKey::Addr(IpAddr::from([10, 0, (i >> 8) as u8, i as u8]));
            note(dev.clone(), t0, &mut dues);
            note(dev, t0, &mut dues); // one pending each
        }
        note(addr("10.9.9.9"), t0, &mut dues); // no room: unlogged
        note(addr("10.9.9.8"), t0, &mut dues);
        assert_eq!(dues.len(), MAX_REFUSERS);
        // An hour on, a new device: the sweep reports every pending count first, carrying the two
        // unlogged; the table stays full (each reported pair starts a new hour), so it waits.
        note(addr("10.9.9.7"), t0 + REFUSAL_EVERY, &mut dues);
        assert_eq!(dues.len(), 2 * MAX_REFUSERS);
        assert_eq!(dues[MAX_REFUSERS].unlogged, 2);
        // Another hour with nothing pending frees the table.
        note(addr("10.9.9.6"), t0 + 2 * REFUSAL_EVERY, &mut dues);
        assert_eq!(counts(&dues[2 * MAX_REFUSERS..]), [(1, 1)]);
        let (drained, left) = r.drain();
        let held = drained.iter().map(|d| d.refused + d.unlogged).sum::<u64>() + left;
        assert_eq!(r.table().unlogged, 0, "nothing held after a drain");
        let reported: u64 = dues.iter().map(|d| d.refused + d.unlogged).sum();
        assert_eq!(reported + held, noted);
        assert!(r.table().seen.len() <= MAX_REFUSERS);
    }

    #[test]
    fn one_ipv6_prefix_takes_a_capped_share() {
        let r = TlsRefusals::default();
        let l: Arc<str> = "lan-dot".into();
        let t0 = Instant::now();
        let mut logged = 0;
        for i in 0..100u16 {
            let a = std::net::Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 0, 0, i >> 8, i & 0xff);
            logged += r
                .note(&l, DeviceKey::Addr(IpAddr::V6(a)), refusal("2001:db8:1:2::1"), t0)
                .len();
        }
        assert_eq!(logged, MAX_PER_PREFIX);
        assert_eq!(r.table().unlogged, 100 - MAX_PER_PREFIX as u64);
        // Other devices still get their events, the first carrying the count.
        let other = r.note(&l, DeviceKey::Mac([2, 0, 0, 0, 0, 1]), refusal("192.168.1.5"), t0);
        assert_eq!(counts(&other), [(1, 100 - MAX_PER_PREFIX as u64)]);
        let next_prefix = std::net::Ipv6Addr::new(0x2001, 0xdb8, 1, 3, 0, 0, 0, 1);
        assert_eq!(
            r.note(
                &l,
                DeviceKey::Addr(IpAddr::V6(next_prefix)),
                refusal("2001:db8:1:3::1"),
                t0
            )
            .len(),
            1
        );
    }

    #[test]
    fn a_clean_stop_drains_every_pending_count() {
        let r = TlsRefusals::default();
        let l: Arc<str> = "lan-dot".into();
        let t0 = Instant::now();
        r.note(&l, addr("192.168.1.9"), refusal("192.168.1.9"), t0);
        r.note(&l, addr("192.168.1.9"), refusal("192.168.1.9"), t0);
        r.note(&l, addr("192.168.1.8"), refusal("192.168.1.8"), t0);
        let (dues, left) = r.drain();
        assert_eq!((counts(&dues), left), (vec![(1, 0)], 0));
        let (dues, left) = r.drain();
        assert!(dues.is_empty() && left == 0);
    }

    /// Issue #130: refusals no pair had room for are reported on a clean stop even when no pair
    /// has a pending count to carry them, as a count of their own: never attributed to a device.
    #[test]
    fn a_clean_stop_reports_the_unlogged_count_without_a_pending_pair() {
        let r = TlsRefusals::default();
        let l: Arc<str> = "lan-dot".into();
        let t0 = Instant::now();
        for i in 0..MAX_REFUSERS {
            let dev = DeviceKey::Addr(IpAddr::from([10, 0, (i >> 8) as u8, i as u8]));
            assert_eq!(r.note(&l, dev, refusal("10.0.0.1"), t0).len(), 1);
        }
        for i in 0..3u8 {
            assert!(
                r.note(&l, addr(&format!("10.9.9.{i}")), refusal("10.9.9.1"), t0)
                    .is_empty()
            );
        }
        let (dues, left) = r.drain();
        assert!(dues.is_empty(), "no pair has a pending count");
        assert_eq!(left, 3);
        assert_eq!(r.drain(), (vec![], 0), "reported once");
        // With a pending pair, the first one carries it, as an event would.
        r.note(&l, addr("10.9.9.9"), refusal("10.9.9.9"), t0);
        r.note(
            &l,
            DeviceKey::Addr(IpAddr::from([10, 0, 0, 0])),
            refusal("10.0.0.0"),
            t0,
        );
        let (dues, left) = r.drain();
        assert_eq!((counts(&dues), left), (vec![(1, 1)], 0));
    }

    #[test]
    fn only_refusals_for_want_of_tls13_are_classified() {
        use rustls::PeerIncompatible as P;
        let wrap = |e: rustls::Error| io::Error::new(io::ErrorKind::InvalidData, e);
        for (p, offered) in [
            (P::SupportedVersionsExtensionRequired, tls_offered::TLS12),
            (P::Tls12NotOffered, tls_offered::TLS11_OR_OLDER),
            (P::Tls12NotOfferedOrEnabled, tls_offered::NO_TLS13),
            (
                P::SignatureAlgorithmsExtensionRequired,
                tls_offered::NO_SIGNATURE_ALGORITHMS,
            ),
        ] {
            assert_eq!(refusal_reason(&wrap(p.into())), Some(offered), "{offered}");
        }
        assert_eq!(refusal_reason(&wrap(P::NoCipherSuitesInCommon.into())), None);
        assert_eq!(
            refusal_reason(&io::Error::from(io::ErrorKind::UnexpectedEof)),
            None
        );
    }

    #[test]
    fn snis_are_reported_as_dns_names_only() {
        assert_eq!(sni_text("DNS.Home.Arpa."), Some("dns.home.arpa".into()));
        assert_eq!(sni_text("_dns.resolver.arpa"), Some("_dns.resolver.arpa".into()));
        for bad in [
            "",
            ".",
            "192.0.2.1",
            "a b.example",
            "ex\u{e4}mple.com",
            "dns.home.arpa..",
            "*.dns.home.arpa",
        ] {
            assert_eq!(sni_text(bad), None, "{bad:?}");
        }
        assert_eq!(sni_text(&"a".repeat(254)), None, "254 bytes");
    }
}
