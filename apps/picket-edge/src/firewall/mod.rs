//! The firewall client (edge.md §9, edge-firewall.md §3–§5): the shadow map, and two connections to
//! picket-edge-helper over its Unix socket, each with at most one request in flight: **fast** for
//! `ensure` and `delete` only, **control** for `hello`, `apply`, `dump`, `status` and events.
//!
//! - **Ensure** ([`FwHook`], the data path's [`FirewallEnsure`]): per answer address,
//!   `fw_timeout = client_ttl + grace_s`. A key the shadow map holds until at least
//!   `desired − hysteresis` needs nothing; an absent or expired one is sent and its ack awaited
//!   (≤ `ack_wait_ms`, then `fw_ack_late`); one near expiry is refreshed fire-and-forget. Only ever
//!   extend: an `ensure` goes out only when the new expiry is later than the current one. An
//!   answer finding the key's `ensure` already out waits on that ack, and a longer expiry it wants
//!   follows as an extension once the ack lands.
//!   `per_device` keys are expanded across every address the client's MAC holds in the
//!   answer's family; `global` keys are the answer IP alone. Each client may hold at most a
//!   quarter of a set, keys whose `ensure` is still out included; over its share, or with the
//!   set full, the profile's `on_full` applies.
//! - **Confirm before answering** (#133, a profile's `firewall.confirm_before_answer`): where
//!   Picket's rules decide what the client reaches ([`FwClient::enforced_path`]), an answer
//!   leaves only once the helper has acked, for every key of every address that needs an entry,
//!   an expiry a second past the client's TTL for the answer (the whole seconds this and the
//!   kernel count in can be out by one; such a profile's entries are sent with that second on
//!   top of `grace_s`). A key the kernel is known to hold that long
//!   ([`shadow::Entry::held`]) needs nothing; any other is sent and awaited, an extension
//!   included, where other answers extend fire-and-forget. An address the client reaches
//!   without an entry (`always_reachable`, a local network, the edge's own) is never waited for
//!   more than any other answer's. A key that isn't admitted,
//!   that the helper refuses or can't be asked for, or that isn't acked within `ack_wait_ms`
//!   refuses the answer ([`FwOutcome::refusal`]: SERVFAIL), whatever `on_full` says. Nothing is
//!   taken back: the ops complete as for any answer, and a retry finds what was acked meanwhile.
//!   Other answers for the same key (a `global` key, a device between two profiles) join such a
//!   flight and wait for its ack as they do for any; they are never refused for it.
//! - **Batching:** with nothing in flight an op goes out at once; ops arriving meanwhile are
//!   coalesced (≤ 64, same kind, in order) into the next message.
//! - **Order:** an op that carries the shadow map's state goes into the fast queue while the map's
//!   lock is held, so the helper applies the ops for a key in the order the map changed and an
//!   older expiry never lands after a newer one. One the full queue refuses is failed (its key
//!   left unconfirmed, and marked so that no op still out vouches for it) only after the lock is
//!   released, and a reconcile follows once the queue has drained: an older op's ack may have
//!   confirmed the key meanwhile. Such reconciles keep `drop_reconcile_every` (30 s) apart: a
//!   reconcile's re-sends fill the queue themselves.
//! - **Every op completes in one place** (the fast task): an acked `ensure` from an answer goes
//!   into the shadow map there, so an answer dropped while it waits (a DoH stream reset) still
//!   leaves its key recorded and nothing stuck in flight. A key whose `ensure` failed (or whose
//!   set was recreated) is **unconfirmed**: answers treat it as absent, send `ensure` and wait,
//!   until one is acked. Nothing is taken into the shadow map before its ack.
//! - **Bulk re-sends** (a recreated set, the reconcile) go out with backpressure, a chunk (256)
//!   at a time, so they never overflow the fast queue; each key is confirmed by its own ack. Each
//!   chunk is built from the map as it is when it goes out: an `ensure` takes the key's current
//!   expiry (and is skipped for a key revoked or lapsed since), a `delete` is skipped for a key
//!   live again or with an answer's `ensure` out.
//! - **Startup** (edge-firewall.md §5): `hello` on both connections (protocol version checked:
//!   no `ensure` goes out on a connection that hasn't passed it; a mismatch on either connection
//!   makes the edge refuse to run, §4: see **Incompatible helper**), then a paged `dump` of
//!   the four timed sets seeds the shadow map (each expiry capped at now + the largest
//!   `ttl.max + grace_s`; a key an answer was acked for while the dump was out keeps what the
//!   map has), then, once the clock is synchronised, active IP allows from
//!   `allows.json` are re-sent where the kernel lacks them or holds them for less, then a
//!   reconcile. `apply` goes out once a config is active, and again after every reconnect.
//! - **Reconcile** every 10 minutes, and after every reconnect (ops may have failed, and a
//!   `rules_repaired` sent meanwhile is lost): missing or shorter kernel entries are ensured,
//!   unknown ones deleted (never adopted), longer ones ensured with the shadow map's expiry; a
//!   missing or shorter one is unconfirmed until its re-send is acked; keys
//!   changed after the dump began and differences within 5 s either way don't count (an entry the
//!   shadow map let lapse up to 5 s ago isn't unknown, nor one it holds for under 5 s more
//!   missing; pruning keeps a lapsed entry that long). Seeded entries count as unchanged, so the
//!   reconcile right after seeding trims entries over the cap. Any finding holds `fw_drift`.
//! - **Events:** `conditions` become the edge's conditions of the same names; `set_full` holds
//!   `fw_set_full`; `rules_repaired` re-sends every live key of each recreated set, each counting
//!   as absent until its own re-send is acked (and is logged as a `rules_repaired` event). An
//!   `ensure` queued before the event and acked after it may have gone into the set that is
//!   gone: its key stays unconfirmed and is sent again.
//! - **Address moves** (edge-firewall.md §1, edge.md §12): an address that moves to another MAC
//!   loses the old device's DNS grants and IP allows (the stored allow stops listing it) before
//!   the new owner's grants are backfilled, within its share and the set's room.
//! - **No helper:** a config with no firewall interfaces and no `unifi.redirect` runs without the
//!   helper: no connection, entries, seeding, reconcile or helper conditions. It replaces a config
//!   that used the helper only once the helper acks an `apply` with no interfaces. From the moment
//!   that `apply` is asked for, the running config's rules are held back ([`ReleaseHold`]): a
//!   re-apply still due (a wake taken late, a reconnect) can't put the jumps back behind it. If
//!   the empty `apply` fails, the running config's rules go out again.
//! - **Helper unreachable:** answers go out after `ack_wait_ms` (new IPs then hit the firewall,
//!   failing closed) and `helper_unreachable` holds while the helper can't be reached. It is
//!   temporary: the connections retry with backoff, a config still goes live after `seed_wait`
//!   ([`Seeding::Pending`]) and seeding happens once the helper answers.
//! - **Incompatible helper** (#69): the first connection whose `hello` shows another protocol
//!   version records why (once: the journal, a `helper_protocol_mismatch` event naming the
//!   connection) and ends its task, which as a critical task stops the edge. Waiting for the seed
//!   ends at once with [`Seeding::Incompatible`]: startup returns that error before binding
//!   anything ([`HelperIncompatible`]), and [`FwClient::prepare`] refuses the config, so a
//!   config that needs the helper never goes live and `ready_version` is never written
//!   ([`FwClient::incompatible`] guards that write too). A config without the helper never talks
//!   to it, so it runs whatever the helper speaks.

pub mod conn;
pub mod local_dst;
pub mod shadow;

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use ipnet::IpNet;
use tokio::sync::{Notify, mpsc, oneshot, watch};

use picket_api::edge_config::{EdgeConfig, FwGranularity, FwMode, ListenerProto, OnFull};
use picket_api::helper::{
    ApplyRequest, ApplyResponse, Conditions as HelperConditions, DeleteRequest, DumpRequest, DumpResponse,
    EnsureRequest, EnsureResponse, Frame, HelloRequest, HelloResponse, InterfaceMode, MAX_DUMP_LIMIT,
    MAX_TIMEOUT_S, PROTO_VERSION, RedirectCheck, RulesRepaired, SetFull, StatusResponse, error_code, kind,
    sets,
};
use picket_api::logs::event_kind;
use picket_api::session::{FwStats, condition_kind};
use picket_api::time::Timestamp;

use crate::allows::AllowsStore;
use crate::clock::Clock;
use crate::conditions::{Conditions, Source};
use crate::dns::interfaces::Interfaces;
use crate::dns::{FirewallEnsure, FwOutcome, FwRefusal, FwRequest};
use crate::edge::Edge;
use crate::hooks::{HelperProbe, HelperSeed, HelperSnapshot, SelfCheck};
use crate::logs::{LogProducer, fields};
use crate::neighbours::{Mac, NeighbourEvent, Neighbours};
use conn::{Conn, ConnError};
use local_dst::LocalNets;
use shadow::{FwKey, SetId, Shadow, owner_of, owner_of_mac};

/// Most ops coalesced into one `ensure` or `delete` (edge-firewall.md §3 "Batching").
pub const BATCH: usize = 64;
/// Seconds between replays asked for again while the last one left keys out for want of room
/// ([`FwClient::retry_short_replay`]).
const REPLAY_RETRY_S: u64 = 30;
/// Ops queued for the fast connection (README §2 Bounded).
pub const QUEUE: usize = 16_384;
/// A client's share of a set: a quarter of `maxelem` (edge-firewall.md §2 "Share per client").
pub const SHARE: u32 = sets::MAXELEM / 4;
/// `fw_set_full` at 80 % of a set; cleared below 75 %.
const FULL_AT: f64 = 0.8;
const FULL_CLEAR: f64 = 0.75;
/// Expiry differences the reconcile ignores.
const RECONCILE_SLACK: u64 = 5;
/// Bulk re-sends (a recreated set, the reconcile) go out this many ops at a time, each chunk
/// acked before the next, leaving the fast queue to answers. A chunk takes its places in the
/// queue together, and while it waits for them an answer's op finds the queue full as soon as
/// fewer than a chunk's worth are free: a small chunk keeps that to a queue that nearly is.
const RESEND_CHUNK: usize = 256;

/// The helper conditions the edge forwards (edge-firewall.md §4).
pub const HELPER_KINDS: [&str; 5] = [
    condition_kind::REDIRECT_MISSING,
    condition_kind::UNIFI_CONFLICT,
    condition_kind::FW_LAYOUT_UNKNOWN,
    condition_kind::FW_CATCH_ALL,
    condition_kind::HELPER_DISABLED,
];

/// Knobs tests shorten.
#[derive(Clone, Debug)]
pub struct FwTuning {
    pub socket: PathBuf,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    /// An `apply` may wait for the xtables lock (5 s per step, twice per family) and the
    /// helper's own engine timeout.
    pub apply_timeout: Duration,
    pub reconnect: (Duration, Duration),
    pub reconcile_every: Duration,
    /// How long the helper may be unreachable before `helper_unreachable`.
    pub unreachable_after: Duration,
    /// How long a config waits for the shadow map's seeding before going live anyway.
    pub seed_wait: Duration,
    /// An IP allow's wait for the helper's ack (edge.md §12: ≤ 2 s).
    pub allow_ack: Duration,
    /// The least time between two reconciles asked for because the full fast queue refused ops.
    /// A reconcile's own re-sends fill the queue, and what it refuses meanwhile would ask for
    /// the next one at once.
    pub drop_reconcile_every: Duration,
}

impl Default for FwTuning {
    fn default() -> Self {
        Self {
            socket: PathBuf::from(picket_api::helper::DEFAULT_SOCKET),
            connect_timeout: Duration::from_secs(2),
            request_timeout: Duration::from_secs(10),
            apply_timeout: Duration::from_secs(130),
            reconnect: (Duration::from_millis(500), Duration::from_secs(10)),
            reconcile_every: Duration::from_secs(600),
            unreachable_after: Duration::from_secs(5),
            seed_wait: Duration::from_secs(5),
            allow_ack: Duration::from_secs(2),
            drop_reconcile_every: Duration::from_secs(30),
        }
    }
}

/// What the active config asks of the firewall.
#[derive(Clone, Debug, Default)]
pub struct View {
    pub needed: bool,
    pub apply: ApplyRequest,
    pub modes: HashMap<String, FwMode>,
    pub exempt: Vec<IpNet>,
    pub always_reachable: Vec<IpNet>,
    /// The largest `ttl.max + grace_s` among the profiles: the cap on dumped expiries.
    pub cap_s: u64,
    /// The config is active (apply goes out).
    pub active: bool,
    pub redirect: bool,
    /// `firewall.ack_wait_ms`.
    pub ack_wait_ms: u32,
}

fn parse_nets(v: &[String]) -> Vec<IpNet> {
    v.iter()
        .take(picket_api::edge_limits::FIREWALL_NETS)
        .filter_map(|s| crate::dns::profiles::parse_range(s))
        .collect()
}

impl View {
    pub fn of(cfg: &EdgeConfig) -> View {
        let redirect = cfg.unifi.redirect.as_ref().map(|r| {
            // The `dns` listener covering the redirect interfaces gives the port (edge-firewall.md §4).
            let port = cfg
                .listeners
                .iter()
                .filter(|l| l.proto == ListenerProto::Dns)
                .filter(|l| l.interfaces.is_empty() || r.interfaces.iter().all(|i| l.interfaces.contains(i)))
                .find_map(|l| l.bind.parse::<std::net::SocketAddr>().ok().map(|a| a.port()))
                .unwrap_or(53);
            RedirectCheck {
                interfaces: r.interfaces.clone(),
                port,
                ipv6: r.ipv6,
            }
        });
        let cap_s = cfg
            .profiles
            .values()
            .map(|p| {
                // As [`FwClient::ensure`] sends them: a profile that confirms its entries holds
                // them a second longer.
                let grace = u64::from(p.firewall.grace_s) + u64::from(p.firewall.confirm_before_answer);
                u64::from(p.ttl.max.max(p.ttl.min)) + grace
            })
            .max()
            .unwrap_or(300 + 120);
        View {
            needed: cfg.needs_helper(),
            redirect: redirect.is_some(),
            apply: ApplyRequest {
                interfaces: cfg
                    .firewall
                    .interfaces
                    .iter()
                    .map(|i| InterfaceMode {
                        name: i.name.clone(),
                        mode: i.mode,
                    })
                    .collect(),
                always_reachable: cfg.firewall.always_reachable.clone(),
                exempt: cfg.firewall.exempt_sources.clone(),
                redirect,
            },
            modes: cfg
                .firewall
                .interfaces
                .iter()
                .map(|i| (i.name.clone(), i.mode))
                .collect(),
            exempt: parse_nets(&cfg.firewall.exempt_sources),
            always_reachable: parse_nets(&cfg.firewall.always_reachable),
            cap_s,
            active: false,
            ack_wait_ms: cfg.firewall.ack_wait_ms,
        }
    }
}

/// The helper's last report.
#[derive(Clone, Debug, Default)]
pub struct HelperState {
    pub connected: bool,
    pub rules_ok: bool,
    pub conditions: HelperConditions,
    /// `conditions.local_dst`, usable entries only; trusted only while `connected`.
    pub local_dst: LocalNets,
    pub pid: Option<u32>,
    pub helper_version: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OpKind {
    Ensure,
    Delete,
}

/// An op's outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpResult {
    Ok,
    Failed(String),
    Unreachable,
}

struct Op {
    kind: OpKind,
    key: FwKey,
    timeout_s: u32,
    /// An answer's `ensure`: the entry the shadow map takes once it is acked, and its in-flight
    /// slot ends with it.
    record: Option<Record>,
    reply: Option<oneshot::Sender<OpResult>>,
    /// An `ensure`'s tag on the key's entry ([`Shadow::tag`]; 0: the map held no entry).
    tag: u16,
    /// How often the key's set had been recreated when the op was queued
    /// ([`FwClient::repairs`]).
    epoch: u32,
    /// An `ensure`'s expiry ([`FwClient::now_s`] seconds; 0: none): the absolute deadline its
    /// timeout was worked out from, whenever that was (a grant's allow, the map's expiry). It is
    /// sent with the whole seconds left to it then ([`FwClient::rebase`]), not with a timeout
    /// counted from before it waited. An answer's has none: the client holds the answer from the
    /// `ensure`'s ack, so its timeout counts from when it goes out.
    until: u64,
    /// A grant's precise deadline ([`FwClient::mono_ms`]; 0: none): the allow's own end, to the
    /// millisecond, which [`FwClient::rebase`] rounds down from rather than from `until`.
    deadline_ms: u64,
    /// A `delete` in the place of an `ensure` that expired in the queue (its `until` that
    /// `ensure`'s): whether it goes out is decided when it would ([`FwClient::cleanup_needed`]).
    cleanup: bool,
}

/// What an answer's `ensure` records once acked.
#[derive(Clone, Copy, Debug)]
struct Record {
    dns_exp: u64,
    dns_owner: Option<u64>,
    owner: u64,
    /// The expiry the `ensure` carries (seconds, monotonic).
    sent_exp: u64,
    /// The key counts against `owner`'s share and the set's room until settled
    /// ([`Shadow::reserve`]).
    reserved: bool,
}

/// An answer's `ensure` on its way: later answers for the key wait on the same ack.
#[derive(Clone, Debug)]
struct FlightResult {
    generation: u64,
    result: OpResult,
    /// The expiry the acked `ensure` carried: what the kernel holds the key until, at least.
    acked: u64,
}

/// How a profile's `confirm_before_answer` bears on one answer (#133). Worked out the first
/// time one of the answer's keys isn't known to be held, so the usual answer never asks.
enum Confirm {
    /// The profile doesn't ask for it.
    Off,
    /// Not worked out yet.
    Unknown,
    /// Picket's rules don't decide what the client reaches: the answer is treated as any other.
    Open,
    /// They do; the client's interface, when it is known ([`FwClient::enforced_path`]).
    Enforced(Option<Arc<str>>),
}

/// A key an answer waits on.
struct Wait {
    key: FwKey,
    /// The answer address the key is for, and its `client_ttl`.
    ip: IpAddr,
    ttl: u32,
    generation: u64,
    /// This answer sent the `ensure` (it counts in `fw.added`).
    mine: bool,
    rx: watch::Receiver<Option<FlightResult>>,
}

/// One answer at the ensure point.
struct Answer<'a> {
    req: &'a FwRequest<'a>,
    now: u64,
    grace: u64,
    owner: u64,
    mac: Option<Mac>,
    confirm: Confirm,
    waits: Vec<Wait>,
    /// What kept a key from being confirmed, by answer address. Empty for the usual answer.
    failed: Vec<(IpAddr, FwRefusal)>,
    /// The helper's own word for the first entry it refused.
    helper: Option<String>,
    added: u32,
}

impl Answer<'_> {
    /// Whether the answer must be confirmed before it leaves: the profile asks for it and
    /// Picket's rules decide what the client reaches.
    fn enforced(&mut self, c: &FwClient) -> bool {
        if matches!(self.confirm, Confirm::Unknown) {
            self.confirm = match c.enforced_path(&c.view.load(), self.req.client) {
                Some(iface) => Confirm::Enforced(iface),
                None => Confirm::Open,
            };
        }
        matches!(self.confirm, Confirm::Enforced(_))
    }

    /// How long the kernel must be known to hold a key for an answer served with `ttl`: the
    /// client's TTL and a second more, which the whole seconds of [`FwClient::now_s`] and of the
    /// kernel's timeouts can be out by. (A profile that confirms its entries sends them with
    /// that second on top of its grace, so an answer's own `ensure` reaches this far, and an
    /// entry acked for one answer covers the next one asked for as the first runs out when
    /// `grace_s` is at least that answer's TTL.)
    fn until(&self, ttl: u32) -> u64 {
        self.now + u64::from(ttl) + 1
    }

    /// Whether such an answer needs an entry for `ip` to be of use: the client couldn't reach
    /// it otherwise. Not the edge's own addresses or anything an allow couldn't name, nor a
    /// destination the rules let through anyway ([`FwClient::open_dst`]; the last snapshot of
    /// UniFi's local networks keeps counting while the helper is away, so answers for the LAN
    /// aren't refused for its outage).
    fn requires(&mut self, c: &FwClient, ip: IpAddr) -> bool {
        if !self.enforced(c) || !crate::bypass::allowable_ip(ip, &c.interfaces) {
            return false;
        }
        match &self.confirm {
            Confirm::Enforced(iface) => !c.open_dst(&c.view.load(), iface, ip, true),
            _ => false,
        }
    }
}

/// A covered key's refresh ([`FwClient::refresh_covered`]): the expiry the answer wants, the
/// margin that makes it worth sending, the answer's device, and whether the answer checked the
/// address against the neighbour table.
#[derive(Clone, Copy)]
struct Refresh {
    desired: u64,
    hyst: u64,
    dns_owner: Option<u64>,
    checked: bool,
}

struct Flight {
    tx: watch::Sender<Option<FlightResult>>,
    /// The latest DNS expiry an answer waiting on it wants: the entry gets it once the ack lands
    /// (an extension follows when the `ensure` carried less; edge-firewall.md §3).
    want: u64,
    dns_owner: Option<u64>,
    revoked: bool,
    correct: bool,
    owner: u64,
    reserved: bool,
    generation: u64,
    /// The device the neighbour table had the address as when an answer last checked the key
    /// against it, and that observation's order ([`FwClient::next_sighting`]): the owner the ack is checked against if the
    /// address has left the table by then, unless a sighting since says otherwise (the
    /// last-seen record is bounded, and can be cleared meanwhile). A move the watch handles
    /// clears it.
    seen: Option<(Mac, u64)>,
    /// A delete or a shorter `ensure` for the key was queued behind this flight's `ensure` (a
    /// revoke, a shortening, an undone grant): its ack is followed by a correction, and the
    /// flight's waiters are settled by the correction's ack, as after a takeover.
    undercut: bool,
}

/// The flights by key, indexed by source address too, so a sighting reaches its address's
/// flights without visiting the others ([`FwClient::share_sighting`]). Reads go through the map;
/// changes through these methods, which keep the index (only adding a flight allocates).
#[derive(Default)]
struct Flights {
    map: HashMap<FwKey, Flight>,
    by_src: HashMap<IpAddr, Vec<FwKey>>,
}

impl std::ops::Deref for Flights {
    type Target = HashMap<FwKey, Flight>;
    fn deref(&self) -> &Self::Target {
        &self.map
    }
}

impl Flights {
    fn insert(&mut self, k: FwKey, f: Flight) -> Option<Flight> {
        let old = self.map.insert(k, f);
        if old.is_none()
            && let Some(src) = k.src
        {
            self.by_src.entry(src).or_default().push(k);
        }
        old
    }

    fn remove(&mut self, k: &FwKey) -> Option<Flight> {
        let old = self.map.remove(k);
        if old.is_some()
            && let Some(src) = k.src
            && let Some(keys) = self.by_src.get_mut(&src)
        {
            keys.retain(|x| x != k);
            if keys.is_empty() {
                self.by_src.remove(&src);
            }
        }
        old
    }

    fn get_mut(&mut self, k: &FwKey) -> Option<&mut Flight> {
        self.map.get_mut(k)
    }

    fn iter_mut(&mut self) -> impl Iterator<Item = (&FwKey, &mut Flight)> {
        self.map.iter_mut()
    }

    /// Runs `f` on each flight of a key from `src`, and on no other.
    fn each_from(&mut self, src: &IpAddr, mut f: impl FnMut(&mut Flight)) {
        if let Some(keys) = self.by_src.get(src) {
            for k in keys {
                if let Some(flight) = self.map.get_mut(k) {
                    f(flight);
                }
            }
        }
    }
}

impl Flight {
    /// Whether its waiters are settled by a correction's ack rather than this flight's own: a
    /// takeover (a new generation) follows a move's delete, and an undercut one a revoke's or a
    /// shortening's; a first-discovery adoption needs no more than a plain follow-up.
    fn awaits_correction(&self) -> bool {
        self.correct && (self.generation != 0 || self.undercut)
    }
}

/// The owner of an address whose records disagree, with no departure to settle them (past the
/// bound of [`Neighbours::departed`]): the last sighting names one device and the watch's record
/// another, in an order nothing tells. No device has it (it is the broadcast address), so the
/// address is every device's to be refused until the table shows it again. A dispute is no
/// proof of a move, though: a stored allow keeps listing such an address, its entries stay, and
/// neither a delayed event nor a refused ack's cleanup takes anyone's access there
/// ([`FwClient::revoke_moved`], [`FwClient::neighbour_event`], [`is_disputed`]).
const DISPUTED: Mac = [0xff; 6];

/// Whether an owner the firewall gives for an address ([`FwClient::owner_mac`],
/// [`FwClient::owner_mac_in`]) is [`DISPUTED`] rather than a device.
pub(crate) fn is_disputed(mac: &Mac) -> bool {
    *mac == DISPUTED
}

/// The owner a sighting (`candidate`) settles to against the watch's record of the address
/// (`watch`), with no departure to settle them: [`DISPUTED`] when they name different devices,
/// the record when there is no sighting.
fn settle(candidate: Option<Mac>, watch: Option<Mac>) -> Option<Mac> {
    match (candidate, watch) {
        (Some(c), Some(w)) if c != w => Some(DISPUTED),
        (c, w) => c.or(w),
    }
}

/// The sighting an ack is checked against ([`FwClient::ack_owner`]): the newer of its flight's
/// (`seen`) and the address's last (`last`), each with its order; and whether the flight's was
/// taken.
fn ack_candidate(seen: Option<(Mac, u64)>, last: Option<(Mac, u64)>) -> (Option<Mac>, bool) {
    match (seen, last) {
        (Some((_, since)), Some((mac, at))) if at > since => (Some(mac), false),
        (Some((mac, _)), _) => (Some(mac), true),
        (None, Some((mac, _))) => (Some(mac), false),
        (None, None) => (None, false),
    }
}

/// Room the sightings (`seen`) keep spare for the query path's sightings ([`FwClient::observe`]).
const SIGHTING_ROOM: usize = 256;

/// What an IP allow would lift for a device ([`FwClient::ip_block`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpBlock {
    /// Nothing to lift: the rules hold the IP from none of the device's addresses, or entries
    /// already let it through.
    Open,
    /// Held from one of the device's addresses in the IP's family, which has no pair for it: an
    /// IP allow lifts it.
    Blocked,
    /// Held from the client's own path, but the device has no known address in the IP's family
    /// to pair it with (a dual-stack device's other family not seen yet): no IP allow can lift
    /// it, so none is offered (the PTR probe misses) and a request for one is refused, 503
    /// `firewall`, before any grant.
    NoAddress,
}

/// The owner records kept beyond the neighbour table, under one lock ([`FwClient`]'s
/// `records`): the watch's record of each address's owner (`watch`) and the device each address
/// was last seen with (`seen`). A read of the two, and a fold of the first into the second at
/// its bound ([`FwClient::bound_watch_owners`]), is one step: no reader sees half of a change,
/// whatever eviction or observation comes before or after it (#129).
#[derive(Default)]
struct OwnerRecords {
    watch: WatchOwners,
    seen: HashMap<IpAddr, (Mac, u64)>,
    /// The watch's record of an address when it went past its bound while something still
    /// settles against it: the address's sighting (in `seen`, kept as it is), a pending flight,
    /// or a live shadow entry no device owns yet (whose first discovery it decides). Kept for
    /// as long as one of those is ([`FwClient::bound_watch_owners`] prunes the rest), so it is
    /// bounded by them, until the watch records the address again.
    kept: HashMap<IpAddr, Mac>,
}

impl OwnerRecords {
    /// The watch's record of `ip`, or the one kept when it went past its bound
    /// (`kept`): what every ownership and adoption decision about the address and its existing
    /// items reads, so none depends on whether the record was evicted.
    fn watch_of(&self, ip: &IpAddr) -> Option<Mac> {
        self.watch.get(ip).copied().or_else(|| self.kept.get(ip).copied())
    }

    /// Records `mac` as the watch's owner of `ip`, ahead of any kept record. Returns the owner
    /// [`Self::watch_of`] gave before.
    fn record_watch(&mut self, ip: IpAddr, mac: Mac) -> Option<Mac> {
        let before = self.watch_of(&ip);
        self.watch.insert(ip, mac);
        self.kept.remove(&ip);
        before
    }

    /// Records `mac` as the watch's owner of `ip` unless an owner is recorded or kept already.
    fn record_watch_new(&mut self, ip: IpAddr, mac: Mac) {
        if self.watch_of(&ip).is_none() {
            self.record_watch(ip, mac);
        }
    }
}

/// The owner the neighbour watch last recorded for each address ([`OwnerRecords`]' `watch`),
/// each with the order it was recorded in, bounded as the neighbour table is on every path that
/// records one ([`FwClient::bound_watch_owners`]): past the bound, the older half goes, as the
/// other owner records' do ([`Neighbours::departed`], the sightings), each record something still
/// settles against kept for its address ([`OwnerRecords`]' `kept`). Clearing it all at once, or
/// dropping such a record, would drop the watch's side of a dispute with a last sighting, which
/// would then be taken as the owner (#129).
#[derive(Debug, Default)]
struct WatchOwners {
    by_ip: HashMap<IpAddr, (Mac, u64)>,
    seq: u64,
}

impl WatchOwners {
    fn get(&self, ip: &IpAddr) -> Option<&Mac> {
        self.by_ip.get(ip).map(|(mac, _)| mac)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.by_ip.len()
    }

    /// Records `mac` as `ip`'s owner, the newest record. Returns the owner it replaces. The
    /// caller then keeps the record within its bound ([`FwClient::bound_watch_owners`]).
    fn insert(&mut self, ip: IpAddr, mac: Mac) -> Option<Mac> {
        self.seq += 1;
        self.by_ip.insert(ip, (mac, self.seq)).map(|(m, _)| m)
    }

    /// Whether the record holds more than its bound.
    fn over_bound(&self) -> bool {
        self.by_ip.len() > crate::neighbours::MAX_ADDRESSES
    }

    /// Past the bound, the older half of the records, each with its order: what goes to keep
    /// the newer half. Within the bound, none.
    fn older_half(&self) -> Vec<(IpAddr, Mac, u64)> {
        if !self.over_bound() {
            return vec![];
        }
        let mut seqs: Vec<u64> = self.by_ip.values().map(|&(_, s)| s).collect();
        let from = seqs.len() - crate::neighbours::MAX_ADDRESSES / 2;
        let (_, floor, _) = seqs.select_nth_unstable(from);
        let floor = *floor;
        self.by_ip
            .iter()
            .filter(|&(_, &(_, s))| s < floor)
            .map(|(&ip, &(mac, s))| (ip, mac, s))
            .collect()
    }

    /// Drops the records `older` lists that are still as it lists them.
    fn drop_unchanged(&mut self, older: &[(IpAddr, Mac, u64)]) {
        for &(ip, mac, s) in older {
            if self.by_ip.get(&ip) == Some(&(mac, s)) {
                self.by_ip.remove(&ip);
            }
        }
    }
}

/// Ops queued while the shadow map's lock is held, so their order in the fast queue follows the
/// map's changes (edge-firewall.md §3 "only ever extend": an older expiry never lands after a
/// newer one), and each `ensure` the queue takes leaves its tag on the key's entry
/// ([`Shadow::tag`]). One the full queue refuses takes no tag: its entry is marked as refused
/// ([`Shadow::refused`]). A refused op is failed when the outbox is dropped, after the lock is
/// released (completing an op takes that lock): declare the outbox before taking the lock, so
/// that a panic in between still fails those ops and none is left with an answer waiting on it.
struct Outbox<'a> {
    c: &'a FwClient,
    failed: Vec<Op>,
}

impl<'a> Outbox<'a> {
    fn new(c: &'a FwClient) -> Self {
        Self {
            c,
            failed: Vec::new(),
        }
    }

    fn send(&mut self, op: Op) {
        if let Err(e) = self.c.fast_tx.try_send(op) {
            self.refuse(match e {
                mpsc::error::TrySendError::Full(o) | mpsc::error::TrySendError::Closed(o) => o,
            });
        }
    }

    fn refuse(&mut self, op: Op) {
        self.c.dropped_ops.fetch_add(1, Relaxed);
        self.failed.push(op);
    }

    /// Queues `op`. An `ensure` takes its place in the queue first and its tag second, so only
    /// ops that are in the queue use tags up; one the queue has no room for marks the entry
    /// instead.
    fn push(&mut self, sh: &mut Shadow, mut op: Op) {
        if op.kind != OpKind::Ensure {
            return self.send(op);
        }
        match self.c.fast_tx.try_reserve() {
            Ok(place) => {
                op.tag = sh.tag(&op.key);
                op.epoch = self.c.repairs(op.key.set);
                place.send(op);
            }
            Err(_) => {
                sh.refused(&op.key);
                self.refuse(op);
            }
        }
    }

    /// Queues an `ensure` for `key` until `exp`, its timeout worked out on `now` (both
    /// [`FwClient::now_s`] seconds): the op keeps `exp` as its deadline ([`Op::until`]).
    fn ensure(&mut self, sh: &mut Shadow, key: FwKey, exp: u64, now: u64) {
        self.ensure_until(sh, key, exp, now, 0);
    }

    /// [`Self::ensure`] with a precise deadline as well ([`Op::deadline_ms`]; 0: none).
    fn ensure_until(&mut self, sh: &mut Shadow, key: FwKey, exp: u64, now: u64, deadline_ms: u64) {
        let mut op = FwClient::op(
            OpKind::Ensure,
            key,
            timeout_s(exp.saturating_sub(now).max(1)),
            None,
        );
        op.until = exp;
        op.deadline_ms = deadline_ms;
        self.push(sh, op);
    }

    fn delete(&mut self, key: FwKey) {
        self.send(FwClient::op(OpKind::Delete, key, 1, None));
    }

    /// Fails what the queue refused (call with the shadow lock released).
    fn finish(self) {}
}

impl Drop for Outbox<'_> {
    fn drop(&mut self) {
        if self.failed.is_empty() {
            return;
        }
        // The kernel missed these while ops queued before them may still be acked (and confirm
        // their keys): a reconcile compares the two once the queue has drained.
        self.c.dropped.store(true, Relaxed);
        for op in std::mem::take(&mut self.failed) {
            self.c.complete(op, &OpResult::Unreachable);
        }
    }
}

type CtlReply = oneshot::Sender<Result<serde_json::Value, ConnError>>;

struct CtlReq {
    kind: &'static str,
    data: serde_json::Value,
    timeout: Duration,
    reply: CtlReply,
}

/// What a grant ([`FwClient::grant_staged`]) staged: its keys, each with what it held before
/// ([`Staged`]). The change it belongs to ends it with [`FwClient::undo_grants`] or
/// [`FwClient::finish_grants`].
#[derive(Clone, Debug)]
#[must_use = "a staged grant is undone or finished with"]
pub struct Granted {
    keys: Vec<FwKey>,
    staged: Vec<Staged>,
}

/// One key's staged allow write: the live entry the key had before it, the mark of the staged
/// write that entry's allow was then, if it was one ([`Shadow::allow_mark`]: a grant of the same
/// change before it), and this write's own mark.
#[derive(Clone, Copy, Debug)]
struct Staged {
    old: Option<shadow::Entry>,
    old_mark: Option<u64>,
    mark: u64,
}

impl Granted {
    /// The keys the grant was made on.
    pub fn keys(&self) -> &[FwKey] {
        &self.keys
    }
}

/// One key a change's grants staged on ([`FwClient::put_back`]), in the order first staged: its
/// predecessor and that one's own mark (a staged write still in progress), and the change's
/// last mark.
struct Run {
    key: FwKey,
    pred: Option<shadow::Entry>,
    pred_mark: Option<u64>,
    last: u64,
}

/// The [`Run`] of each key `granted` staged on. A grant staged on top of an earlier grant's
/// write (its old mark that write's) continues the earlier one's run; one staged after another
/// write of the key's allow starts again from what that write left.
fn stage_runs(granted: &[Granted]) -> Vec<Run> {
    let mut index: HashMap<FwKey, usize> = HashMap::new();
    let mut runs: Vec<Run> = Vec::new();
    for g in granted {
        for (k, st) in g.keys.iter().zip(&g.staged) {
            let Some(&i) = index.get(k) else {
                index.insert(*k, runs.len());
                runs.push(Run {
                    key: *k,
                    pred: st.old,
                    pred_mark: st.old_mark,
                    last: st.mark,
                });
                continue;
            };
            let r = &mut runs[i];
            if st.old_mark != Some(r.last) {
                r.pred = st.old;
                r.pred_mark = st.old_mark;
            }
            r.last = st.mark;
        }
    }
    runs
}

/// A key's DNS permission (expiry, device) once a device the address confirmedly left
/// (`confirmed`: its owner now) loses its own; the confirmed owner's, an unowned one and one
/// under a dispute stay.
fn departed_dns_cleared(cur: Option<shadow::Entry>, confirmed: Option<u64>) -> (u64, Option<u64>) {
    match (cur, confirmed) {
        (None, _) => (0, None),
        (Some(e), Some(o)) if e.dns_owner.is_some_and(|d| d != o) => (0, None),
        (Some(e), _) => (e.dns_exp, e.dns_owner),
    }
}

/// The allow (expiry, device) [`FwClient::put_back`] gives a key back, and the mark it then holds
/// again: the predecessor's device's, if the address is still its own or no device's the table
/// confirms; for a predecessor that is a staged write still in progress, as it was, with its mark;
/// otherwise at the latest end among its allows as committed that cover the very key (history is
/// no claim), or, where none does, as a grant made on its own that still stands wrote it (one
/// that finished under a later stage included). None once its end has come.
fn predecessor_allow(
    sh: &Shadow,
    run: &Run,
    confirmed: Option<u64>,
    claims: &HashMap<(FwKey, u64), u64>,
    now: u64,
) -> (Option<(u64, u64)>, Back) {
    let mut back = Back::Committed;
    let restore = run
        .pred
        .and_then(|e| e.allow_owner.map(|o| (o, e.allow_exp)))
        .filter(|&(o, _)| confirmed.is_none_or(|c| c == o))
        .and_then(|(o, exp)| match run.pred_mark {
            Some(m) if sh.stage_active(m) => {
                back = Back::Staged(m);
                Some((exp, o))
            }
            // What the device's allows as committed give it, where they cover the key.
            _ if claims.contains_key(&(run.key, o)) => claims.get(&(run.key, o)).map(|&end| (end, o)),
            // Otherwise a grant made on its own that stands: as it was, while it lasts.
            Some(m) if sh.standalone_mark(&run.key) == Some(m) => {
                back = Back::Standing(m);
                Some((exp, o))
            }
            _ => None,
        })
        .filter(|&(exp, _)| exp > now);
    (restore, back)
}

/// What a key [`FwClient::put_back`] gives back its predecessor's allow is back to: a staged write
/// still in progress, a grant made on its own that stands (each with its mark), or the allows as
/// committed.
enum Back {
    Staged(u64),
    Standing(u64),
    Committed,
}

/// What a test runs after the seed reads the table for a dumped key.
#[cfg(test)]
type SeedReadHook = Box<dyn FnMut(&FwKey) + Send>;

/// The firewall client.
pub struct FwClient {
    pub tuning: FwTuning,
    base: Instant,
    /// Milliseconds added to the monotonic clock ([`Self::mono_ms`]; tests: a fake clock).
    #[cfg(test)]
    skew_ms: AtomicU64,
    shadow: Mutex<Shadow>,
    /// Keys an answer's `ensure` is out for: later answers wait on the same ack. Locked after
    /// the shadow map when both are held.
    inflight: Mutex<Flights>,
    view: ArcSwap<View>,
    needed: AtomicBool,
    wake: Notify,
    fast_tx: mpsc::Sender<Op>,
    fast_rx: Mutex<Option<mpsc::Receiver<Op>>>,
    ctl_tx: mpsc::Sender<CtlReq>,
    ctl_rx: Mutex<Option<mpsc::Receiver<CtlReq>>>,
    pub state: ArcSwap<HelperState>,
    rejects: AtomicU64,
    mon_rejects: AtomicU64,
    seeded: AtomicBool,
    /// The fast connection's first `hello` matched: with `seeded`, startup may count the helper
    /// as seeded (a mismatch there must stop startup whichever connection answers first).
    fast_hello: AtomicBool,
    /// The fast connection is up (its `hello` matched and it hasn't failed since): an answer
    /// that must be confirmed doesn't wait for acks while it isn't.
    fast_up: AtomicBool,
    /// The fast queue refused ops since a reconcile was last asked for on their account.
    dropped: AtomicBool,
    seed_done: Notify,
    /// A replay of the stored allows is due ([`Self::request_replay`]), and its wake-up.
    replay_due: AtomicBool,
    /// The last replay left keys out for want of room, and when it is asked for again
    /// ([`Self::retry_short_replay`]).
    replay_short: AtomicBool,
    replay_retry_at: AtomicU64,
    replay_ready: Notify,
    /// Replays of the stored allows done ([`Self::replay_allows`]): a test's checkpoint.
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub replays_done: AtomicU64,
    /// While true, [`Self::run_maintenance`] holds the neighbour events it would handle (tests: a
    /// move the table shows before the firewall's own cleanup of it runs).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub hold_events: tokio::sync::watch::Sender<bool>,
    reconcile_now: Notify,
    /// Reconciles asked for ([`Self::reconcile_soon`], the periodic one too), and the count as
    /// it stood when the last finished pass began. Equal: every pass asked for has run, and
    /// none runs until the next is asked for.
    reconcile_asked: AtomicU64,
    reconcile_served: AtomicU64,
    /// How often each timed set was reported recreated (`rules_repaired`), by [`SetId::index`].
    /// An `ensure` queued before a recreation and acked after it may have gone into the set
    /// that is gone ([`Self::complete`]).
    repairs: [AtomicU32; 4],
    apply_now: Notify,
    /// A config without the helper is taking over ([`ReleaseHold`]): the running config's rules
    /// don't go to the helper again.
    releasing: AtomicBool,
    /// When the helper became unreachable (while needed), ms since `base`; 0: reachable.
    down_since: AtomicU64,
    full_event: Mutex<HashMap<SetId, Instant>>,
    /// The owner records ([`OwnerRecords`]), locked last (after the shadow map and `inflight`):
    /// - `watch`: the owner the neighbour watch last recorded for each address. A recorded
    ///   owner that differs from the table's is a move maintenance hasn't handled yet, so the
    ///   new owner mustn't adopt the address's unowned entries. Bounded ([`WatchOwners`]).
    /// - `seen`: the device each address was last seen with, kept while the address is out of
    ///   the neighbour table ([`Self::owner_mac`]): what the watch records, and every owner a
    ///   lookup found in the table (a move the watch missed is then still known), each with the
    ///   `sightings` count it made.
    records: Mutex<OwnerRecords>,
    /// Owner observations made so far, each numbered in turn: a sighting recorded in `seen`
    /// and an answer's flight carry the number of theirs, so whichever saw the address last is
    /// known ([`Self::ack_owner`]).
    sightings: AtomicU64,
    /// Run once between an observation's order and its table read (tests).
    #[cfg(test)]
    between_order_and_read: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Run once before a replay takes the shadow map (tests).
    #[cfg(test)]
    before_replay_lock: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Run after the seed reads the table for each dumped key (tests).
    #[cfg(test)]
    seed_read_hook: Mutex<Option<SeedReadHook>>,
    neighbours: Arc<Neighbours>,
    interfaces: Arc<Interfaces>,
    conditions: Arc<Conditions>,
    logs: LogProducer,
    clock: Arc<Clock>,
    allows: Arc<AllowsStore>,
    dropped_ops: AtomicU64,
    /// The helper speaks another protocol (edge-firewall.md §4): nothing goes to it.
    mismatch: AtomicBool,
    /// Why, as the first connection to see it put it.
    mismatch_reason: Mutex<Option<String>>,
}

/// What waiting for the shadow map's seed came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Seeding {
    Seeded,
    /// Not within `seed_wait`: the helper is unreachable or slow, which is temporary; seeding
    /// happens once it answers.
    Pending,
    /// The helper speaks another protocol: the edge refuses to run (edge-firewall.md §4).
    Incompatible(String),
}

/// Startup's seed found the helper speaking another protocol (#69): the edge refuses to start.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct HelperIncompatible(pub String);

/// Holds back the running config's `apply` while a config without the helper takes over
/// ([`FwClient::prepare`]). The control session re-sends the running rules whenever its `apply`
/// is due again (a wake from [`FwClient::config_active`] it took late, a new connection); one
/// sent after the helper acked the empty `apply`, and before the helper stops being needed,
/// would put the jumps back with nothing left to remove them. Dropped without
/// [`ReleaseHold::done`] (the empty `apply` failed, or the activation was abandoned), the running
/// rules are due again: the helper may have taken the empty `apply` all the same.
struct ReleaseHold<'a> {
    c: &'a FwClient,
    done: bool,
}

impl<'a> ReleaseHold<'a> {
    fn new(c: &'a FwClient) -> Self {
        c.releasing.store(true, Relaxed);
        Self { c, done: false }
    }

    /// The helper isn't needed any more: nothing is held back, nothing is due.
    fn done(mut self) {
        self.done = true;
    }
}

impl Drop for ReleaseHold<'_> {
    fn drop(&mut self) {
        self.c.releasing.store(false, Relaxed);
        if !self.done {
            self.c.apply_now.notify_one();
        }
    }
}

impl FwClient {
    pub fn new(
        tuning: FwTuning,
        neighbours: Arc<Neighbours>,
        interfaces: Arc<Interfaces>,
        conditions: Arc<Conditions>,
        logs: LogProducer,
        clock: Arc<Clock>,
        allows: Arc<AllowsStore>,
    ) -> Arc<Self> {
        let (ftx, frx) = mpsc::channel(QUEUE);
        let (ctx, crx) = mpsc::channel(64);
        Arc::new(Self {
            tuning,
            base: Instant::now(),
            #[cfg(test)]
            skew_ms: AtomicU64::new(0),
            shadow: Mutex::new(Shadow::default()),
            inflight: Mutex::new(Flights::default()),
            view: ArcSwap::from_pointee(View::default()),
            needed: AtomicBool::new(false),
            wake: Notify::new(),
            fast_tx: ftx,
            fast_rx: Mutex::new(Some(frx)),
            ctl_tx: ctx,
            ctl_rx: Mutex::new(Some(crx)),
            state: ArcSwap::from_pointee(HelperState::default()),
            rejects: AtomicU64::new(0),
            mon_rejects: AtomicU64::new(0),
            seeded: AtomicBool::new(false),
            fast_hello: AtomicBool::new(false),
            fast_up: AtomicBool::new(false),
            dropped: AtomicBool::new(false),
            seed_done: Notify::new(),
            replay_due: AtomicBool::new(false),
            replay_short: AtomicBool::new(false),
            replay_retry_at: AtomicU64::new(0),
            replay_ready: Notify::new(),
            #[cfg(feature = "testkit")]
            replays_done: AtomicU64::new(0),
            #[cfg(feature = "testkit")]
            hold_events: tokio::sync::watch::channel(false).0,
            reconcile_now: Notify::new(),
            reconcile_asked: AtomicU64::new(0),
            reconcile_served: AtomicU64::new(0),
            repairs: Default::default(),
            apply_now: Notify::new(),
            releasing: AtomicBool::new(false),
            down_since: AtomicU64::new(0),
            full_event: Mutex::new(HashMap::new()),
            records: Mutex::new(OwnerRecords {
                watch: WatchOwners::default(),
                seen: HashMap::with_capacity(SIGHTING_ROOM),
                kept: HashMap::new(),
            }),
            sightings: AtomicU64::new(0),
            #[cfg(test)]
            between_order_and_read: Mutex::new(None),
            #[cfg(test)]
            before_replay_lock: Mutex::new(None),
            #[cfg(test)]
            seed_read_hook: Mutex::new(None),
            neighbours,
            interfaces,
            conditions,
            logs,
            clock,
            allows,
            dropped_ops: AtomicU64::new(0),
            mismatch: AtomicBool::new(false),
            mismatch_reason: Mutex::new(None),
        })
    }

    /// Seconds since start on the monotonic clock, from 1 (a seeded entry's `changed` of 0 is
    /// before any reconcile).
    pub fn now_s(&self) -> u64 {
        self.mono_ms() / 1000 + 1
    }

    /// Milliseconds since start on the monotonic clock [`Self::now_s`] counts in whole seconds
    /// (`now_s` is `mono_ms / 1000 + 1`).
    fn mono_ms(&self) -> u64 {
        let ms = picket_api::duration::as_millis_u64(self.base.elapsed());
        #[cfg(test)]
        let ms = ms + self.skew_ms.load(Relaxed);
        ms
    }

    fn ms(&self) -> u64 {
        picket_api::duration::as_millis_u64(self.base.elapsed())
    }

    fn repairs(&self, set: SetId) -> u32 {
        self.repairs[set.index()].load(Relaxed)
    }

    /// Asks the control session for a reconcile pass that begins after this call.
    fn reconcile_soon(&self) {
        self.reconcile_asked.fetch_add(1, Relaxed);
        self.reconcile_now.notify_one();
    }

    /// A pass was asked for since the last finished one began.
    fn reconcile_due(&self) -> bool {
        self.reconcile_served.load(Relaxed) < self.reconcile_asked.load(Relaxed)
    }

    fn shadow(&self) -> std::sync::MutexGuard<'_, Shadow> {
        self.shadow.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn inflight(&self) -> std::sync::MutexGuard<'_, Flights> {
        self.inflight.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The owner records ([`OwnerRecords`]): taken last, after the shadow map and `inflight`.
    fn records(&self) -> std::sync::MutexGuard<'_, OwnerRecords> {
        self.records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether the running config needs the helper.
    pub fn needed(&self) -> bool {
        self.needed.load(Relaxed)
    }

    pub fn view(&self) -> Arc<View> {
        self.view.load_full()
    }

    /// The shadow map's live expiry for `k`, if any (tests, the extension's PTR probe).
    pub fn live_exp(&self, k: &FwKey) -> Option<u64> {
        let now = self.now_s();
        self.shadow().live(k, now).map(|e| e.exp())
    }

    /// Whether the device with key text `device` holds a live IP allow on `k`.
    pub fn holds_allow(&self, device: &str, k: &FwKey) -> bool {
        let now = self.now_s();
        let owner = owner_of(device);
        self.shadow()
            .live(k, now)
            .is_some_and(|e| e.allow_owner == Some(owner) && e.allow_exp > now)
    }

    /// Live keys in the shadow map (tests, `status`).
    pub fn live_count(&self) -> usize {
        let now = self.now_s();
        self.shadow().map.values().filter(|e| e.exp() > now).count()
    }

    /// Live keys the kernel may lack (tests).
    pub fn unconfirmed_count(&self) -> usize {
        let now = self.now_s();
        self.shadow()
            .map
            .values()
            .filter(|e| e.exp() > now && e.unconfirmed)
            .count()
    }

    fn set_needed(&self, on: bool) {
        if self.needed.swap(on, Relaxed) != on {
            if !on {
                self.down_since.store(0, Relaxed);
                self.conditions.clear(condition_kind::HELPER_UNREACHABLE, None);
                self.conditions.sync_kinds(Source::Helper, &HELPER_KINDS, &[]);
                for s in SetId::ALL {
                    self.conditions.clear(condition_kind::FW_SET_FULL, Some(s.name()));
                }
                self.conditions.clear(condition_kind::FW_DRIFT, None);
            }
            self.wake.notify_waiters();
        }
    }

    // ------------------------------------------------------------------------------------------
    // Config and startup

    /// Before a config goes live (edge.md §3 step 2, §9).
    pub async fn prepare(&self, cfg: &EdgeConfig) -> Result<(), String> {
        if cfg.needs_helper() {
            // The running config's rules stay in force (and are what a reconnect re-applies)
            // until this one is active; with none running, this config's view serves seeding.
            if !self.view.load().active || !self.needed() {
                self.view.store(Arc::new(View::of(cfg)));
            }
            self.set_needed(true);
            return match self.wait_seeded().await {
                Seeding::Incompatible(reason) => Err(reason),
                Seeding::Seeded | Seeding::Pending => Ok(()),
            };
        }
        if !self.needed() {
            self.view.store(Arc::new(View::of(cfg)));
            return Ok(());
        }
        // From a helper config to one without: the helper must ack an `apply` with no
        // interfaces first (edge.md §9), so no jump is left behind, and the running config's
        // rules must not follow it.
        let hold = ReleaseHold::new(self);
        let empty = ApplyRequest::default();
        match self
            .control(
                kind::APPLY,
                serde_json::to_value(&empty).unwrap_or_default(),
                self.tuning.apply_timeout,
            )
            .await
        {
            Ok(v) => {
                let r: ApplyResponse = serde_json::from_value(v).unwrap_or_default();
                if !r.ok {
                    return Err("the helper didn't take the apply with no interfaces".into());
                }
                self.view.store(Arc::new(View::of(cfg)));
                self.set_needed(false);
                hold.done();
                Ok(())
            }
            Err(e) => Err(format!("removing the firewall rules first: {e}")),
        }
    }

    /// Once a config is active: its rules go to the helper (`apply`), now and after reconnects.
    pub fn config_active(&self, cfg: &EdgeConfig) {
        let mut v = View::of(cfg);
        v.active = true;
        let needed = v.needed;
        self.view.store(Arc::new(v));
        self.set_needed(needed);
        if needed {
            self.apply_now.notify_one();
        }
    }

    /// Waits up to `seed_wait` for the seed; an incompatible helper ends the wait at once.
    async fn wait_seeded(&self) -> Seeding {
        let deadline = tokio::time::Instant::now() + self.tuning.seed_wait;
        loop {
            let n = self.seed_done.notified();
            tokio::pin!(n);
            n.as_mut().enable();
            if let Some(s) = self.seeding() {
                return s;
            }
            // One connection's news may leave the other's outstanding: wait on, to the deadline.
            if tokio::time::timeout_at(deadline, n).await.is_err() {
                return self.seeding().unwrap_or(Seeding::Pending);
            }
        }
    }

    /// Incompatible (which wins), seeded once both connections' first `hello` matched and the
    /// control connection's seed finished, or neither yet.
    fn seeding(&self) -> Option<Seeding> {
        if let Some(reason) = self.incompatible() {
            return Some(Seeding::Incompatible(reason));
        }
        (self.seeded.load(Relaxed) && self.fast_hello.load(Relaxed)).then_some(Seeding::Seeded)
    }

    /// Why the helper is incompatible, once a connection found it speaking another protocol.
    pub fn incompatible(&self) -> Option<String> {
        if !self.mismatch.load(Relaxed) {
            return None;
        }
        let r = self
            .mismatch_reason
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        Some(r.unwrap_or_else(|| "picket-edge-helper speaks another protocol".into()))
    }

    /// A `hello` on `connection` answered with another protocol version: the first to see it
    /// records the reason, logs it and emits `helper_protocol_mismatch`; seed waiters wake.
    /// Returns the recorded reason.
    fn note_mismatch(&self, hello: &HelloResponse, connection: &'static str) -> String {
        let reason = {
            let mut g = self.mismatch_reason.lock().unwrap_or_else(|p| p.into_inner());
            if g.is_none() {
                let helper_version = crate::diag::truncate(&hello.helper_version, 64);
                let msg = format!(
                    "picket-edge-helper {helper_version} speaks protocol {} (this edge: {PROTO_VERSION}); refusing to run",
                    hello.proto_version
                );
                tracing::error!("{msg} (seen on the {connection} connection)");
                self.logs.event(
                    event_kind::HELPER_PROTOCOL_MISMATCH,
                    fields(&[
                        ("helper_proto", hello.proto_version.into()),
                        ("edge_proto", PROTO_VERSION.into()),
                        ("helper_version", helper_version.into()),
                        ("connection", connection.into()),
                    ]),
                );
                *g = Some(msg);
            }
            g.clone().unwrap_or_default()
        };
        self.mismatch.store(true, Relaxed);
        self.seed_done.notify_waiters();
        reason
    }

    // ------------------------------------------------------------------------------------------
    // Control requests

    async fn control(
        &self,
        kind_: &'static str,
        data: serde_json::Value,
        timeout: Duration,
    ) -> Result<serde_json::Value, ConnError> {
        if !self.needed() && kind_ != kind::APPLY {
            return Err(ConnError::Io("no helper in use".into()));
        }
        let (tx, rx) = oneshot::channel();
        self.ctl_tx
            .try_send(CtlReq {
                kind: kind_,
                data,
                timeout,
                reply: tx,
            })
            .map_err(|_| ConnError::Io("control queue full".into()))?;
        match tokio::time::timeout(timeout + self.tuning.connect_timeout, rx).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => Err(ConnError::Io("control connection dropped the request".into())),
            Err(_) => Err(ConnError::Io(format!("no response to {kind_} in time"))),
        }
    }

    // ------------------------------------------------------------------------------------------
    // Ops

    fn op(kind_: OpKind, key: FwKey, timeout_s: u32, reply: Option<oneshot::Sender<OpResult>>) -> Op {
        Op {
            kind: kind_,
            key,
            timeout_s: timeout_s.clamp(1, MAX_TIMEOUT_S),
            record: None,
            reply,
            tag: 0,
            epoch: 0,
            until: 0,
            deadline_ms: 0,
            cleanup: false,
        }
    }

    /// An op's outcome, wherever it ends (acked, refused, the helper unreachable, the queue
    /// full): an acked `ensure` confirms its key (and records an answer's entry, extended to the
    /// longest expiry the answers waiting on it want), a failed one leaves the key unconfirmed;
    /// an answer's in-flight slot and share reservation end with its result. An acked `ensure`
    /// that is the last one queued for its key clears the entry's tag ([`Shadow::settle`]).
    /// One queued before its set was recreated may have gone into the set that is gone (the
    /// helper says so on the other connection): its ack records the entry as any ack does, but
    /// the key stays unconfirmed and is sent again.
    /// Never call it with the shadow map's lock held.
    fn complete(&self, op: Op, res: &OpResult) {
        let mut result = res.clone();
        let mut follow = Outbox::new(self);
        if op.kind == OpKind::Ensure {
            let now = self.now_s();
            let mut sh = self.shadow();
            let repaired = op.epoch != self.repairs(op.key.set);
            if *res == OpResult::Ok && !repaired {
                sh.settle(&op.key, op.tag);
            }
            // The flight leaves `inflight`, and its ack's owner is decided, under the inflight lock,
            // which every observation of the table holds ([`Self::observe`]): one made meanwhile
            // has reached the flight, or comes after the decision.
            let mut held = Some(self.inflight());
            let mut flight = match op.record {
                Some(_) => held.as_mut().and_then(|g| g.remove(&op.key)),
                None => None,
            };
            let reserved = op
                .record
                .is_some_and(|r| flight.as_ref().map_or(r.reserved, |f| f.reserved));
            if let Some(r) = op.record
                && reserved
            {
                sh.release(flight.as_ref().map_or(r.owner, |f| f.owner), op.key.set);
            }
            let mut confirmed = *res == OpResult::Ok;
            if confirmed && let Some(r) = op.record {
                let want = flight.as_ref().map_or(r.dns_exp, |f| f.want);
                let mut dns_owner = flight.as_ref().map_or(r.dns_owner, |f| f.dns_owner);
                let revoked = flight.as_ref().is_some_and(|f| f.revoked);
                let seen = flight.as_ref().and_then(|f| f.seen);
                let (current, from_flight) = op
                    .key
                    .src
                    .zip(held.as_mut())
                    .map_or((None, false), |(ip, fl)| self.ack_owner(fl, &ip, seen));
                let mut stale = revoked;
                let mut recorded = false;
                if let (Some(ip), Some(mac)) = (op.key.src, current) {
                    let owner = owner_of_mac(&mac);
                    // A dispute names no device: an address-scoped request doesn't adopt it, and
                    // no ack is taken against it (nor is it recorded as the watch's owner).
                    let disputed = is_disputed(&mac);
                    let mut records = self.records();
                    // The watch's record, or what it was when it went past its bound while this
                    // flight was pending: only a newer record of the watch's replaces it.
                    let watch = records.watch_of(&ip);
                    if dns_owner.is_none() && !revoked && !disputed && watch.is_none_or(|old| old == mac) {
                        dns_owner = Some(owner); // first discovery of an address-scoped request
                    }
                    stale |= disputed || dns_owner != Some(owner);
                    // The ack records its owner as the watch's only where the watch knows none, or
                    // knows this one: another recorded owner is a move the watch's own event handles
                    // ([`Self::neighbour_event`]), which settles the address's other entries and
                    // flights (other destinations of the same source) against the record before it
                    // changes. Replacing the record here would let them be adopted by this owner.
                    if !stale && records.watch_of(&ip).is_none_or(|w| w == mac) {
                        records.record_watch(ip, mac);
                        recorded = true;
                    }
                    drop(records);
                    // The flight's owner, taken for an address out of the table, is a sighting
                    // too: a later lookup finds it rather than an older one.
                    if !stale
                        && from_flight
                        && let Some((_, since)) = seen
                    {
                        self.saw_since(ip, mac, since);
                    }
                }
                drop(held.take());
                if recorded {
                    self.bound_watch_owners(&sh);
                }
                // An unreserved flight relied on the map's charge for the key. If that entry went
                // away (or lapsed under another owner) while the ensure was out, recording it
                // would charge the key again without a room check.
                let acct = flight.as_ref().map_or(r.owner, |f| f.owner);
                let no_room = !reserved
                    && match sh.get(&op.key) {
                        None => !sh.room(acct, op.key.set, 1),
                        // The lapsed entry keeps its slot; only the charge moves.
                        Some(e) => e.exp() <= now && e.owner != acct && !sh.share_room(acct, op.key.set, 1),
                    };
                if stale {
                    confirmed = false;
                    result = OpResult::Failed("address_changed".into());
                    // Under a dispute nothing already granted goes, this answer's device's earlier
                    // grant included: a dispute is no proof of a move ([`DISPUTED`]). The kernel
                    // is only brought back to what the map holds, without this answer.
                    let disputed = current.is_some_and(|m| is_disputed(&m));
                    if let Some(mac) = current.filter(|m| !is_disputed(m)) {
                        self.reconcile_key(&mut sh, &mut follow, op.key, mac, false, true);
                    } else {
                        if !disputed
                            && let Some(e) = sh.get(&op.key).copied()
                            && e.dns_owner == dns_owner
                        {
                            sh.set_dns(&op.key, 0, None, now);
                        }
                        if let Some(exp) = sh.live(&op.key, now).map(|e| e.exp()) {
                            follow.ensure(&mut sh, op.key, exp, now);
                        } else {
                            sh.remove(&op.key);
                            follow.delete(op.key);
                        }
                    }
                } else if no_room {
                    confirmed = false;
                    result = OpResult::Failed("set_full".into());
                    sh.remove(&op.key);
                    follow.delete(op.key);
                } else {
                    if let Some(mac) = current
                        && op.key.src.is_some()
                    {
                        sh.grant(mac, op.key.set, op.key.dst, want);
                    }
                    sh.upsert_dns(
                        op.key,
                        want,
                        flight.as_ref().map_or(r.owner, |f| f.owner),
                        dns_owner,
                        now,
                    );
                    let exp = sh.get(&op.key).map_or(want, |e| e.exp());
                    let secs = exp.saturating_sub(now).max(1);
                    // Only a takeover or an undercut flight follows a delete
                    // ([`Flight::awaits_correction`]).
                    if let Some(mut f) = flight.take_if(|f| f.awaits_correction()) {
                        // A move queued a delete while this op awaited its ack, and a fresh
                        // current-owner request replaced the revoked flight (or a revoke, a
                        // shortening or an undone grant lowered the key behind it): the correction
                        // follows the delete even if the expiry matches. The flight's waiters
                        // are settled by the correction's own ack, not this one, so a refused
                        // correction can't report success; the key stays unconfirmed (later
                        // answers join the flight) until then.
                        f.correct = false;
                        f.undercut = false;
                        f.reserved = false; // the map counts the key now
                        f.want = want;
                        f.dns_owner = dns_owner;
                        let mut fix = Self::op(OpKind::Ensure, op.key, timeout_s(secs), None);
                        fix.record = Some(Record {
                            dns_exp: want,
                            dns_owner,
                            owner: f.owner,
                            sent_exp: exp,
                            reserved: false,
                        });
                        self.inflight().insert(op.key, f);
                        follow.push(&mut sh, fix);
                        confirmed = false;
                    } else if exp != r.sent_exp
                        || r.dns_owner != dns_owner
                        || flight.as_ref().is_some_and(|f| f.correct)
                    {
                        follow.ensure(&mut sh, op.key, exp, now);
                        if !follow.failed.is_empty() {
                            confirmed = false;
                            result = OpResult::Unreachable;
                        }
                    }
                }
            }
            drop(held);
            if confirmed && repaired {
                confirmed = false;
                if let Some(exp) = sh.live(&op.key, now).map(|e| e.exp()) {
                    follow.ensure(&mut sh, op.key, exp, now);
                }
            }
            if confirmed {
                sh.confirm(&op.key);
            } else {
                sh.unconfirm(&op.key);
            }
            drop(sh);
            follow.finish();
            if let Some(f) = flight {
                f.tx.send_replace(Some(FlightResult {
                    generation: f.generation,
                    result: result.clone(),
                    // Nothing is vouched for by an ack from before the set was recreated.
                    acked: op.record.filter(|_| !repaired).map_or(0, |r| r.sent_exp),
                }));
            }
        } else {
            follow.finish();
        }
        if let Some(r) = op.reply {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort channel send; receiver may have dropped"
            )]
            let _ = r.send(result);
        }
    }

    /// Waits until `deadline` for each reply (`None`: no ack in time).
    async fn wait_acks(
        rxs: Vec<oneshot::Receiver<OpResult>>,
        deadline: tokio::time::Instant,
    ) -> Vec<Option<OpResult>> {
        let mut out = Vec::with_capacity(rxs.len());
        for rx in rxs {
            match tokio::time::timeout_at(deadline, rx).await {
                Ok(Ok(r)) => out.push(Some(r)),
                Ok(Err(_)) => out.push(Some(OpResult::Unreachable)),
                Err(_) => out.push(None),
            }
        }
        out
    }

    /// Sends many ops with backpressure, [`RESEND_CHUNK`] at a time, each chunk's acks awaited
    /// before the next goes out (a recreated set, the reconcile): bounded in the queue, and each
    /// key confirmed by its own ack. Each chunk is built from the shadow map as it is when it
    /// goes out, under its lock (edge-firewall.md §3 "Set being refilled", "Reconcile"): an
    /// `ensure` carries the key's current expiry and is skipped when the key was revoked or
    /// lapsed since, so a later chunk never shortens what an answer extended or reopens what a
    /// revoke closed; a `delete` is skipped when the key is live again or an answer's `ensure`
    /// for it is out. Returns the ops sent that weren't acked.
    async fn send_bulk(&self, ops: Vec<(OpKind, FwKey)>) -> usize {
        let mut failed = 0usize;
        for chunk in ops.chunks(RESEND_CHUNK) {
            let Ok(permits) = self.fast_tx.reserve_many(chunk.len()).await else {
                return failed + chunk.len();
            };
            let mut rxs = Vec::with_capacity(chunk.len());
            {
                let now = self.now_s();
                let mut sh = self.shadow();
                let inf = self.inflight();
                for (&(kind_, key), permit) in chunk.iter().zip(permits) {
                    let t = match kind_ {
                        OpKind::Ensure => match sh.live(&key, now) {
                            Some(e) => timeout_s((e.exp() - now).max(1)),
                            None => continue,
                        },
                        OpKind::Delete => {
                            if sh.live(&key, now).is_some() || inf.contains_key(&key) {
                                continue;
                            }
                            1
                        }
                    };
                    let (tx, rx) = oneshot::channel();
                    let mut op = Self::op(kind_, key, t, Some(tx));
                    if kind_ == OpKind::Ensure {
                        op.tag = sh.tag(&key);
                        op.epoch = self.repairs(key.set);
                        op.until = sh.live(&key, now).map_or(0, |e| e.exp());
                    }
                    permit.send(op);
                    rxs.push(rx);
                }
            }
            for rx in rxs {
                if !matches!(rx.await, Ok(OpResult::Ok)) {
                    failed += 1;
                }
            }
        }
        failed
    }

    /// The device's addresses in `ip`'s family for a `per_device` key: every address its MAC
    /// holds, else the client address alone (a client behind another L3 hop).
    fn expand(&self, client: IpAddr, device: &crate::dns::profiles::DeviceKey, v4: bool) -> Vec<IpAddr> {
        let mut out: Vec<IpAddr> = Vec::new();
        if let crate::dns::profiles::DeviceKey::Mac(m) = device {
            out.extend(
                self.neighbours
                    .addresses_of(m)
                    .into_iter()
                    .filter(|a| a.is_ipv4() == v4),
            );
        }
        let c = client.to_canonical();
        if c.is_ipv4() == v4 && !out.contains(&c) {
            out.push(c);
        }
        out
    }

    /// Whether Picket's rules decide what `client` reaches (edge.md §12 "IP allow", #133): its
    /// interface is in `enforce` and the client isn't exempt. `Some` then, holding the interface
    /// when it is known. It isn't for a client beyond another hop, nor for a link-local client
    /// (every interface has that network, so the address names none): the rules are then taken
    /// to decide whenever any protected interface enforces. That errs towards the check: an
    /// allow for an IP that wasn't blocked only adds an entry, and an answer that waits for an
    /// entry it didn't need is refused only when the entry fails. Takes no lock.
    fn enforced_path(&self, v: &View, client: IpAddr) -> Option<Option<Arc<str>>> {
        if !v.needed || v.modes.is_empty() {
            return None;
        }
        let client = client.to_canonical();
        let link_local = match client {
            IpAddr::V4(a) => a.is_link_local(),
            IpAddr::V6(a) => a.is_unicast_link_local(),
        };
        let iface = if link_local {
            None
        } else {
            self.interfaces.interface_for_client(client)
        };
        let enforce = match &iface {
            Some(name) => v.modes.get(&**name) == Some(&FwMode::Enforce),
            None => v.modes.values().any(|m| *m == FwMode::Enforce),
        };
        (enforce && !v.exempt.iter().any(|n| n.contains(&client))).then_some(iface)
    }

    /// Whether the rules let a client on `iface` reach `ip` without a timed entry: it is in
    /// `always_reachable`, or in one of UniFi's local networks, which never reach Picket's jump
    /// ([`local_dst`]): the interface's own snapshot decides; for an unknown interface, every
    /// enforcing interface's must agree. The snapshot counts while the helper is connected, or,
    /// with `stale`, for as long as the last one is held (until the next control session).
    /// Takes no lock.
    fn open_dst(&self, v: &View, iface: &Option<Arc<str>>, ip: IpAddr, stale: bool) -> bool {
        let ip = ip.to_canonical();
        if v.always_reachable.iter().any(|n| n.contains(&ip)) {
            return true;
        }
        let st = self.state.load();
        if !(st.connected || stale) || st.local_dst.is_empty() {
            return false;
        }
        match iface {
            Some(name) => st.local_dst.contains(name, ip),
            None => v
                .modes
                .iter()
                .filter(|(_, m)| **m == FwMode::Enforce)
                .all(|(name, _)| st.local_dst.contains(name, ip)),
        }
    }

    /// The keys an answer address needs.
    fn keys(&self, req: &FwRequest<'_>, ip: IpAddr) -> Vec<FwKey> {
        let v4 = ip.is_ipv4();
        match req.firewall.granularity {
            FwGranularity::PerDevice => self
                .expand(req.client, req.device, v4)
                .into_iter()
                .map(|src| FwKey {
                    set: SetId::pair(v4),
                    src: Some(src),
                    dst: ip,
                })
                .collect(),
            FwGranularity::Global => vec![FwKey {
                set: SetId::global(v4),
                src: None,
                dst: ip,
            }],
        }
    }

    /// One key of an answer address (`ip`, served with `ttl`): nothing when the map holds it
    /// long enough, a fire-and-forget refresh when it is near its expiry, else a place on the
    /// key's flight (the one already out, or a new one) in `a.waits`. What keeps the key from
    /// the answer goes into `a.failed`. Returns whether the device's grant may follow the key
    /// (the entry is within its share and the set's room).
    /// [`Self::key_step`] for a key the kernel is known to hold (`e`): its DNS expiry extended,
    /// the refresh sent fire-and-forget, unless it holds long enough already. A refresh is new
    /// access: an address out of the table (one the answer didn't check against it) whose
    /// records disagree ([`DISPUTED`]) gets none, and what the key holds stays.
    #[allow(
        clippy::too_many_arguments,
        reason = "the shadow map, the queue and the answer's state are held by the caller"
    )]
    fn refresh_covered(
        &self,
        sh: &mut Shadow,
        q: &mut Outbox<'_>,
        a: &mut Answer<'_>,
        k: FwKey,
        ip: IpAddr,
        e: shadow::Entry,
        r: Refresh,
    ) -> bool {
        if e.dns_exp + r.hyst >= r.desired {
            return true;
        }
        if !r.checked
            && k.src
                .is_some_and(|src| self.last_owner(&src).is_some_and(|m| is_disputed(&m)))
        {
            a.failed.push((ip, FwRefusal::AddressChanged));
            return false;
        }
        sh.upsert_dns(k, r.desired, e.owner, r.dns_owner, a.now);
        if r.desired > e.exp() {
            q.ensure(sh, k, r.desired, a.now);
        }
        true
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "the two locks' contents, the queue and the answer's state are held by the caller across every key"
    )]
    fn key_step(
        &self,
        sh: &mut Shadow,
        inf: &mut Flights,
        q: &mut Outbox<'_>,
        a: &mut Answer<'_>,
        k: FwKey,
        ip: IpAddr,
        ttl: u32,
    ) -> bool {
        let (now, owner) = (a.now, a.owner);
        let fw_timeout = u64::from(ttl) + a.grace;
        let desired = now + fw_timeout;
        let hyst = a.grace.min(60u64.max(fw_timeout / 4));
        let dns_owner = a.mac.filter(|_| k.src.is_some()).map(|_| owner);
        let mut seen = None;
        // Without a MAC for `src` the requester can't be told from the address's last
        // owner; the pair is keyed by the address alone, and a later `Gained` for
        // another MAC still removes it (it's not adopted after a known move). The table is
        // read as one observation ([`Self::observe`]), which the address's other flights get.
        if let Some(src) = k.src
            && let (Some(current), at) = self.observe(inf, src, false)
        {
            if owner_of_mac(&current) != owner {
                a.failed.push((ip, FwRefusal::AddressChanged));
                return false;
            }
            // The table has the address as this answer's device's: the flight keeps that owner,
            // so a move the watch missed doesn't leave the device it left as the owner the ack
            // is checked against should the address age out before it.
            seen = Some((current, at));
            // The neighbour table can learn a MAC before maintenance handles its
            // `Gained`: an unowned (seeded) entry is adopted on first discovery here
            // too, as [`Self::neighbour_event`] would, but never after a known move.
            let adopt = sh.get(&k).is_some_and(|e| e.dns_owner.is_none())
                && self.records().watch_of(&src).is_none_or(|old| old == current);
            self.reconcile_key(sh, q, k, current, adopt, false);
        }
        let cur = sh.live(&k, now).copied();
        match cur {
            // A recordless ack (an IP allow, a re-send) can confirm the key while an
            // answer's `ensure` or a move's correction is still queued; the answer then
            // joins that flight and waits for its recorded ack, as below. An answer that
            // must be confirmed (#133) takes this arm only for a key the kernel is known
            // to hold for as long as the client holds the answer, or one the client doesn't
            // depend on (the rules let it reach the address anyway); any other is sent and
            // awaited below. Only a key not known to be held asks which it is.
            Some(e)
                if !e.unconfirmed
                    && !inf.contains_key(&k)
                    && (matches!(a.confirm, Confirm::Off)
                        || e.held(a.until(ttl))
                        || !a.requires(self, ip)) =>
            {
                let refresh = Refresh {
                    desired,
                    hyst,
                    dns_owner,
                    checked: seen.is_some(),
                };
                self.refresh_covered(sh, q, a, k, ip, e, refresh)
            }
            _ => {
                if let Some(f) = inf.get_mut(&k) {
                    // Its ack confirms the key for this answer too; a longer expiry
                    // follows once it lands ([`Self::complete`]).
                    if f.revoked || f.dns_owner != dns_owner {
                        if f.dns_owner != dns_owner && !Self::transfer_flight(sh, f, k, owner, now) {
                            a.failed.push((ip, FwRefusal::SetFull));
                            return false;
                        }
                        f.generation = f.generation.wrapping_add(1);
                        f.want = desired;
                        f.dns_owner = dns_owner;
                        f.revoked = false;
                        f.correct = true;
                    } else {
                        f.want = f.want.max(desired);
                    }
                    f.seen = seen.or(f.seen);
                    a.waits.push(Wait {
                        key: k,
                        ip,
                        ttl,
                        generation: f.generation,
                        mine: false,
                        rx: f.tx.subscribe(),
                    });
                    return true;
                }
                // A live key is counted already; a new one must fit, keys still waiting
                // for their ack included.
                let fresh = cur.is_none();
                if fresh && !sh.room(owner, k.set, 1) {
                    a.failed.push((ip, FwRefusal::SetFull));
                    return false;
                }
                // Never shorten: a live key keeps any longer expiry (an IP allow) in the
                // timeout it is sent with.
                let exp = desired.max(cur.map_or(0, |e| e.exp()));
                let t = timeout_s(exp.saturating_sub(now));
                let (tx, rx) = watch::channel(None);
                let rec_owner = cur.map_or(owner, |e| e.owner);
                inf.insert(
                    k,
                    Flight {
                        tx,
                        want: desired,
                        dns_owner,
                        revoked: false,
                        correct: false,
                        owner: rec_owner,
                        reserved: fresh,
                        generation: 0,
                        seen,
                        undercut: false,
                    },
                );
                if fresh {
                    sh.reserve(rec_owner, k.set);
                }
                // No deadline ([`Op::until`]): what an answer's entry must cover runs from its ack,
                // when the answer leaves, however long its `ensure` waited.
                let mut op = Self::op(OpKind::Ensure, k, t, None);
                op.record = Some(Record {
                    dns_exp: desired,
                    dns_owner,
                    owner: rec_owner,
                    sent_exp: exp,
                    reserved: fresh,
                });
                q.push(sh, op);
                a.waits.push(Wait {
                    key: k,
                    ip,
                    ttl,
                    generation: 0,
                    mine: true,
                    rx,
                });
                true
            }
        }
    }

    /// Waits until `deadline` for the flights in `a.waits`, noting in `a.failed` each one that
    /// didn't confirm its key for the answer. An answer that must be confirmed doesn't wait
    /// while the fast connection is down: nothing can be acked, so each key the client depends
    /// on that has no result yet counts as [`FwRefusal::HelperUnreachable`] at once, and the
    /// answer's other keys aren't waited for either (it is refused whatever they bring). An
    /// ack that carried less than the answer needs (the flight was another answer's, for a
    /// shorter TTL) puts a key the client depends on in `again`.
    async fn await_flights(
        &self,
        a: &mut Answer<'_>,
        deadline: tokio::time::Instant,
        mut again: Option<&mut Vec<(FwKey, IpAddr, u32)>>,
    ) {
        if a.waits.is_empty() {
            return;
        }
        let waits = std::mem::take(&mut a.waits);
        let down = a.enforced(self)
            && !self.fast_up.load(Relaxed)
            && waits
                .iter()
                .any(|w| w.rx.borrow().is_none() && a.requires(self, w.ip));
        for mut w in waits {
            let res = if down {
                let ready = w.rx.borrow().clone();
                if ready.is_none() {
                    if a.requires(self, w.ip) {
                        a.failed.push((w.ip, FwRefusal::HelperUnreachable));
                    }
                    continue;
                }
                ready
            } else {
                match tokio::time::timeout_at(deadline, w.rx.wait_for(|v| v.is_some())).await {
                    Ok(Ok(v)) => v.clone(),
                    // The fast task is gone.
                    Ok(Err(_)) => {
                        a.failed.push((w.ip, FwRefusal::HelperUnreachable));
                        continue;
                    }
                    // No ack in time: the entry is recorded when the ack comes, never before.
                    Err(_) => {
                        let why = if self.fast_up.load(Relaxed) {
                            FwRefusal::AckTimeout
                        } else {
                            FwRefusal::HelperUnreachable
                        };
                        a.failed.push((w.ip, why));
                        continue;
                    }
                }
            };
            let Some(r) = res else { continue };
            if r.generation != w.generation {
                a.failed.push((w.ip, FwRefusal::AddressChanged));
                continue;
            }
            match r.result {
                OpResult::Ok => {
                    if r.acked < a.until(w.ttl) && a.requires(self, w.ip) {
                        match again.as_deref_mut() {
                            Some(again) => again.push((w.key, w.ip, w.ttl)),
                            None => a.failed.push((w.ip, FwRefusal::AckTimeout)),
                        }
                    } else if w.mine {
                        a.added += 1;
                    }
                }
                OpResult::Failed(reason) => {
                    let why = match reason.as_str() {
                        "set_full" => FwRefusal::SetFull,
                        "address_changed" => FwRefusal::AddressChanged,
                        _ => {
                            a.helper.get_or_insert_with(|| crate::diag::truncate(&reason, 64));
                            FwRefusal::HelperError
                        }
                    };
                    a.failed.push((w.ip, why));
                }
                OpResult::Unreachable => a.failed.push((w.ip, FwRefusal::HelperUnreachable)),
            }
        }
    }

    /// The ensure point (edge-firewall.md §3).
    pub async fn ensure(&self, req: &FwRequest<'_>) -> FwOutcome {
        let mut out = FwOutcome::default();
        if !self.needed() || !req.firewall.add_entries {
            return out;
        }
        let mut a = Answer {
            req,
            now: self.now_s(),
            // A confirmed entry must outlast the client's TTL by a second ([`Answer::until`]):
            // such a profile's entries get that second on top of its grace.
            grace: u64::from(req.firewall.grace_s) + u64::from(req.firewall.confirm_before_answer),
            owner: req.device.with_text(owner_of),
            mac: match req.device {
                crate::dns::profiles::DeviceKey::Mac(m) => Some(*m),
                _ => None,
            },
            confirm: if req.firewall.confirm_before_answer {
                Confirm::Unknown
            } else {
                Confirm::Off
            },
            waits: Vec::new(),
            failed: Vec::new(),
            helper: None,
            added: 0,
        };
        // Each op completes in the fast task whatever happens to this answer (edge-firewall.md
        // §3): its ack records the entry, so a dropped answer leaves nothing stuck in flight.
        {
            let mut q = Outbox::new(self);
            let mut sh = self.shadow();
            let mut inf = self.inflight();
            for addr in req.addrs {
                let ip = addr.ip.to_canonical();
                if picket_api::is_unspecified(ip) || ip.is_multicast() {
                    continue;
                }
                // The grant follows only entries the device may hold (its share, the set's room).
                let mut granted = false;
                for k in self.keys(req, ip) {
                    granted |= self.key_step(&mut sh, &mut inf, &mut q, &mut a, k, ip, addr.client_ttl);
                }
                if granted && let (Some(m), FwGranularity::PerDevice) = (a.mac, req.firewall.granularity) {
                    let desired = a.now + u64::from(addr.client_ttl) + a.grace;
                    sh.grant(m, SetId::pair(ip.is_ipv4()), ip, desired);
                }
            }
        }
        if !a.waits.is_empty() {
            let wait = Duration::from_millis(u64::from(self.view.load().ack_wait()));
            let deadline = tokio::time::Instant::now() + wait;
            let mut again = Vec::new();
            self.await_flights(&mut a, deadline, Some(&mut again)).await;
            if !again.is_empty() {
                // The flight these keys were on carried less than this answer needs, and the
                // extension that follows its ack is no answer's to wait on: each key is looked
                // at once more (held by now, or sent and awaited), within the same deadline.
                {
                    let mut q = Outbox::new(self);
                    let mut sh = self.shadow();
                    let mut inf = self.inflight();
                    for (k, ip, ttl) in again {
                        self.key_step(&mut sh, &mut inf, &mut q, &mut a, k, ip, ttl);
                    }
                }
                self.await_flights(&mut a, deadline, None).await;
            }
        }
        out.added = a.added;
        // The verdict. A moved address always refuses the answer, a full set where the profile
        // says so; an answer that must be confirmed is refused for any address the client
        // couldn't reach without the entry that failed. The most specific cause is reported.
        for (ip, why) in std::mem::take(&mut a.failed) {
            let refused = match why {
                FwRefusal::AddressChanged => true,
                FwRefusal::SetFull if req.firewall.on_full == OnFull::Servfail => true,
                _ => a.requires(self, ip),
            };
            if refused {
                out.refusal = out.refusal.max(Some(why));
            } else if matches!(why, FwRefusal::HelperUnreachable | FwRefusal::AckTimeout) {
                // The answer leaves without the ack (`fw_ack_late`).
                out.late = true;
            }
        }
        if out.refusal.is_some() {
            out.late = false;
            if out.refusal == Some(FwRefusal::HelperError) {
                out.helper = a.helper.take();
            }
        }
        out
    }

    /// A replacement device must pay for its own pending key. A flight over a live entry the map
    /// charges moves that charge; otherwise the flight keeps (or takes) a reservation until its
    /// ack, so the charge can't disappear with a lapsed entry. A reservation transfer frees its
    /// old slot before testing capacity.
    fn transfer_flight(sh: &mut Shadow, f: &mut Flight, key: FwKey, owner: u64, now: u64) -> bool {
        if f.owner == owner {
            return true;
        }
        if !f.reserved && sh.live(&key, now).is_some() {
            if !sh.transfer_owner(&key, owner) {
                return false;
            }
        } else {
            if f.reserved {
                sh.release(f.owner, key.set);
            }
            if !sh.room(owner, key.set, 1) {
                if f.reserved {
                    sh.reserve(f.owner, key.set);
                }
                return false;
            }
            sh.reserve(owner, key.set);
            f.reserved = true;
        }
        f.owner = owner;
        true
    }

    // ------------------------------------------------------------------------------------------
    // Temporary IP allows (edge.md §12)

    /// What an IP allow for `ip` would lift for `device`, which asks from `client` (edge.md §12
    /// "IP allow"), checked on the device's addresses in `ip`'s family ([`Self::expand`], as an
    /// IP allow is granted across them): [`IpBlock::Blocked`] when the shadow map has no global
    /// entry for it and, from one of those addresses, the rules decide what the address reaches
    /// (its interface is in `enforce`, it isn't exempt), the IP isn't in `always_reachable` or one
    /// of that interface's local networks, and the map has no (address, IP) pair. A dual-stack
    /// device asking over one family about an IP of the other is never checked on a pair across
    /// families, which no set holds (#134). With no address in `ip`'s family known, the client's
    /// own path and the global entry decide between [`IpBlock::Open`] and [`IpBlock::NoAddress`].
    pub fn ip_block(&self, client: IpAddr, device: &crate::dns::profiles::DeviceKey, ip: IpAddr) -> IpBlock {
        let v = self.view.load();
        let ip = ip.to_canonical();
        let v4 = ip.is_ipv4();
        let addrs = self.expand(client, device, v4);
        let enforced = |a: IpAddr| {
            self.enforced_path(&v, a)
                .is_some_and(|iface| !self.open_dst(&v, &iface, ip, false))
        };
        // The pairs whose absence blocks the IP: one per address the rules hold it from.
        let pairs: Vec<FwKey> = addrs
            .iter()
            .filter(|a| enforced(**a))
            .map(|a| FwKey {
                set: SetId::pair(v4),
                src: Some(*a),
                dst: ip,
            })
            .collect();
        let held = if addrs.is_empty() {
            enforced(client)
        } else {
            !pairs.is_empty()
        };
        if !held {
            return IpBlock::Open;
        }
        let now = self.now_s();
        let sh = self.shadow();
        let global = FwKey {
            set: SetId::global(v4),
            src: None,
            dst: ip,
        };
        if sh.live(&global, now).is_some() {
            IpBlock::Open
        } else if addrs.is_empty() {
            IpBlock::NoAddress
        } else if pairs.iter().any(|k| sh.live(k, now).is_none()) {
            IpBlock::Blocked
        } else {
            IpBlock::Open
        }
    }

    /// Whether an IP allow would lift a block on `ip` for `device` ([`Self::ip_block`]): the
    /// extension's PTR probe reports only such a block.
    pub fn ip_blocked(&self, client: IpAddr, device: &crate::dns::profiles::DeviceKey, ip: IpAddr) -> bool {
        self.ip_block(client, device, ip) == IpBlock::Blocked
    }

    /// Grants an IP allow: a per-client pair in `picket4`/`picket6` for each of `addrs` in `ip`'s
    /// family, whatever the profiles' granularity, with `allow_exp = now + secs`, waiting for the
    /// helper's ack (≤ 2 s). All or nothing (api.md §6, edge.md §12): on failure every key it
    /// touched gets its previous allow expiry back, in the shadow map and in the kernel (an
    /// `ensure` with the expiry that results, or a `delete` once that has passed, queued after
    /// this request's own, so a late ack can't leave the kernel extended), and the error is
    /// returned. Returns the keys (for a later revoke or re-time).
    pub async fn grant_allow(
        &self,
        owner_text: &str,
        addrs: &[IpAddr],
        ip: IpAddr,
        secs: u64,
    ) -> Result<Vec<FwKey>, String> {
        let g = self.grant_staged(owner_text, addrs, ip, secs).await?;
        // No change to undo it as part of: the grant stands, and its staged writes are let go.
        self.end_stages(&g);
        Ok(g.keys)
    }

    /// Lets go of what a grant made on its own staged ([`Shadow::finish_standalone`]): each key
    /// keeps its allow, as a write that stands (a change staged on top of it that is undone puts
    /// it back), and a mark that isn't this grant's (a later grant's, staged on top) stays.
    fn end_stages(&self, g: &Granted) {
        let mut sh = self.shadow();
        for (k, st) in g.keys.iter().zip(&g.staged) {
            sh.finish_standalone(k, st.mark);
        }
    }

    /// [`Self::grant_allow`], returning what the grant staged on each key with what the key held
    /// before ([`Granted`]): a change that fails after the grant succeeded puts each key back
    /// with [`Self::undo_grants`], as a failed grant puts back its own, and one that succeeds
    /// finishes with them with [`Self::finish_grants`].
    pub async fn grant_staged(
        &self,
        owner_text: &str,
        addrs: &[IpAddr],
        ip: IpAddr,
        secs: u64,
    ) -> Result<Granted, String> {
        self.grant_staged_at(owner_text, addrs, ip, secs, 0).await
    }

    /// [`Self::grant_staged`] for an allow whose time left (`left`, to the millisecond, read once the
    /// monotonic clock has been read) its `ensure`s go out with the whole seconds left of when they
    /// do ([`Self::rebase`]), not with a lifetime rounded down before they waited. Less than a
    /// second left is refused.
    pub async fn grant_staged_for(
        &self,
        owner_text: &str,
        addrs: &[IpAddr],
        ip: IpAddr,
        left: &(dyn Fn() -> Option<Duration> + Sync),
    ) -> Result<Granted, String> {
        // The monotonic clock first: the deadline it gives can't pass the allow's end.
        let mono = self.mono_ms();
        let Some(left) = left().filter(|l| l.as_secs() >= 1) else {
            return Err("its end came before the firewall could take it".into());
        };
        let deadline_ms = mono.saturating_add(picket_api::duration::as_millis_u64(left));
        self.grant_staged_at(owner_text, addrs, ip, left.as_secs(), deadline_ms)
            .await
    }

    /// [`Self::grant_staged`], its `ensure`s with the precise deadline `deadline_ms` (0: none, the
    /// whole seconds from now).
    async fn grant_staged_at(
        &self,
        owner_text: &str,
        addrs: &[IpAddr],
        ip: IpAddr,
        secs: u64,
        deadline_ms: u64,
    ) -> Result<Granted, String> {
        if !self.needed() {
            return Err("the firewall isn't in use".into());
        }
        let ip = ip.to_canonical();
        let v4 = ip.is_ipv4();
        let keys: Vec<FwKey> = addrs
            .iter()
            .map(|a| a.to_canonical())
            .filter(|a| a.is_ipv4() == v4)
            .map(|a| FwKey {
                set: SetId::pair(v4),
                src: Some(a),
                dst: ip,
            })
            .collect();
        if keys.is_empty() {
            return Err("the device has no address in the IP's family".into());
        }
        let device_mac = crate::neighbours::parse_mac(owner_text);
        let now = self.now_s();
        let allow_exp = now + secs;
        let owner = owner_of(owner_text);
        // The shadow map takes the keys first (so a reconcile running meanwhile doesn't take the
        // new kernel entries for unknown ones), unconfirmed until acked, and gives them back if
        // the helper doesn't. New keys must fit the device's share and the set (edge-firewall.md
        // §2), as an answer's would.
        let mut out = Outbox::new(self);
        let mut rxs = Vec::with_capacity(keys.len());
        // Each key's entry before, and the allow expiry staged on it.
        let staged: Vec<Staged> = {
            let mut sh = self.shadow();
            if keys
                .iter()
                .any(|k| k.src.is_some_and(|ip| !self.holds(owner, &ip)))
            {
                return Err("the device's address changed owner".into());
            }
            let new =
                u32::try_from(keys.iter().filter(|k| sh.live(k, now).is_none()).count()).unwrap_or(u32::MAX);
            if !sh.room(owner, keys[0].set, new) {
                return Err("the firewall set is full".into());
            }
            // Bounded: a change's undo knows each of these staged writes until it is done with
            // them ([`Shadow::stage_room`]).
            if !sh.stage_room(keys.len()) {
                return Err("too many grants in progress".into());
            }
            // A grant can precede the maintenance subscriber's first poll. Remember its
            // known MAC so startup catch-up can recognise a later move, even if the first
            // Gained event was missed. Never overwrite ownership already learned by a watch,
            // only once the grant is taken (a refused one says nothing about who holds the
            // address), and only where the table has the address as this device's: a grant
            // the helper then refuses leaves no owner the table never showed. Under the
            // shadow lock, as a move's cleanup records owners. (The ownership check above
            // recorded the address as seen with this device: [`Self::owner_mac`].)
            if let Some(mac) = device_mac {
                let mut records = self.records();
                for ip in keys.iter().filter_map(|k| k.src) {
                    if self.neighbours.mac_of(&ip) == Some(mac) {
                        records.record_watch_new(ip, mac);
                    }
                }
                drop(records);
                self.bound_watch_owners(&sh);
            }
            keys.iter()
                .map(|k| {
                    let old = sh.live(k, now).copied();
                    let cur = old.map(|e| e.dns_exp).unwrap_or(0);
                    // Never below the device's own allow on the key: another allow of the
                    // device for the same IP can hold it longer (a store can hold both).
                    let own = old
                        .filter(|e| e.allow_owner == Some(owner))
                        .map_or(0, |e| e.allow_exp);
                    let asked = allow_exp;
                    let allow_exp = allow_exp.max(own);
                    let t = timeout_s(cur.max(allow_exp).saturating_sub(now));
                    let old_mark = sh.allow_mark(k);
                    let mark = sh.stage_allow(*k, allow_exp, owner, now);
                    sh.unconfirm(k);
                    let (tx, rx) = oneshot::channel();
                    let mut op = Self::op(OpKind::Ensure, *k, t, Some(tx));
                    op.until = cur.max(allow_exp);
                    // Where this grant's allow is what sets the timeout (not the device's own longer
                    // allow, nor a longer DNS grant), its precise end is the deadline.
                    if allow_exp == asked && asked >= cur {
                        op.deadline_ms = deadline_ms;
                    }
                    out.push(&mut sh, op);
                    rxs.push(rx);
                    Staged { old, old_mark, mark }
                })
                .collect()
        };
        out.finish();
        let deadline = tokio::time::Instant::now() + self.tuning.allow_ack;
        let results = Self::wait_acks(rxs, deadline).await;
        let failed = results.iter().find_map(|r| match r {
            Some(OpResult::Ok) => None,
            Some(OpResult::Failed(x)) => Some(format!("the helper refused the entry ({x})")),
            Some(OpResult::Unreachable) => Some("the helper is unreachable".to_owned()),
            None => Some("no ack from the helper in time".to_owned()),
        });
        let g = Granted { keys, staged };
        if let Some(reason) = failed {
            self.undo_grants(std::slice::from_ref(&g));
            return Err(reason);
        }
        Ok(g)
    }

    /// Puts back what a change's grants ([`Self::grant_staged`], in the order they were made)
    /// staged, once the change fails (a grant refused, its write failed), each key as it was
    /// before the change, its predecessor ([`Self::put_back`]). Each key's staged write is let
    /// go of.
    pub fn undo_grants(&self, granted: &[Granted]) {
        self.put_back(granted, false);
    }

    /// Finishes with a change's grants once its write has landed and the keys they staged on
    /// have been settled against what was committed: the device's allow stays on each key that
    /// still holds it, and a key it no longer holds (its address moved, the allow written
    /// without it) goes back to its predecessor as [`Self::undo_grants`] would put it back. Each
    /// key's staged write is let go of.
    pub fn finish_grants(&self, granted: &[Granted]) {
        self.put_back(granted, true);
    }

    /// [`Self::undo_grants`], or (`released_only`) [`Self::finish_grants`]. For each key a grant
    /// staged on, its predecessor is the live entry it had before the change's first staged
    /// write of an unbroken run: a grant staged on top of an earlier grant's write (two allows
    /// of a device for one IP share a key) has that grant's predecessor; one staged after
    /// another write of the key's allow has what that write left. Then, under the shadow lock:
    ///
    /// - the allow: where the key's allow is still the change's last staged write, or has been
    ///   ended since (a move's cleanup, the change's own release of a moved address), the
    ///   predecessor's device gets the key back, at the latest end among its allows as
    ///   committed that cover this very key, if it has one and the address is still its own or
    ///   no device's the table confirms (a move can have taken the address off its allows, and
    ///   history is no claim). A predecessor that is itself a staged write still in progress (an
    ///   earlier grant of the same change, whose own undo is still to come) comes back as it
    ///   was, its mark with it; one whose grant has finished counts as committed
    ///   ([`Shadow::stage_active`]). A key removed since comes back only if its device's share
    ///   and the set have room for it again. Where the allow has been written since by anything
    ///   else, even to the same device and expiry, what was written stays
    ///   ([`Shadow::allow_mark`]).
    /// - the DNS permission, apart from the allow: a device the address confirmedly left loses
    ///   it, whoever's allow the key holds; the confirmed owner's, an unowned one and one under
    ///   a dispute (no proof of a move) stay.
    ///
    /// The kernel gets the expiry that results, sent after the grants' own `ensure`s, so a
    /// success, a refusal and a late ack all end there; a key whose expiry has passed is
    /// deleted. A key put back stays unconfirmed until its `ensure` is acked.
    fn put_back(&self, granted: &[Granted], released_only: bool) {
        let runs = stage_runs(granted);
        let mut out = Outbox::new(self);
        {
            let mut sh = self.shadow();
            let now = self.now_s();
            let keys: std::collections::HashSet<FwKey> = runs.iter().map(|r| r.key).collect();
            let claims = self.committed_claims(&keys, now);
            for run in &runs {
                self.put_back_key(&mut sh, &mut out, run, &claims, now, released_only);
            }
            // Every staged write of these grants is done with, an earlier one on a key a later
            // one staged on top of included.
            for g in granted {
                for (k, st) in g.keys.iter().zip(&g.staged) {
                    sh.end_stage(k, st.mark);
                }
            }
        }
        out.finish();
    }

    /// The committed claims on `keys`, per device: the latest end among its IP allows that cover
    /// the very key (in [`Self::now_s`] seconds). The store as committed when the shadow map is
    /// taken, as the replay reads it ([`Self::replay_allows`]): call it under the shadow lock.
    fn committed_claims(
        &self,
        keys: &std::collections::HashSet<FwKey>,
        now: u64,
    ) -> HashMap<(FwKey, u64), u64> {
        let now_wall = Timestamp::now();
        let mut claims: HashMap<(FwKey, u64), u64> = HashMap::new();
        for a in &self.allows.snapshot().allows {
            if a.kind != picket_api::logs::AllowKind::Ip {
                continue;
            }
            let Some(left) = u64::try_from((a.expires_at - now_wall).as_secs())
                .ok()
                .filter(|&s| s >= 1)
            else {
                continue;
            };
            let owner = owner_of(&a.device);
            for k in crate::bypass::allow_keys(a)
                .into_iter()
                .filter(|k| keys.contains(k))
            {
                let end = claims.entry((k, owner)).or_insert(0);
                *end = (*end).max(now + left);
            }
        }
        claims
    }

    /// The device the table confirms holds `k`'s address ([`Self::owner_mac`]), as an owner; none
    /// for an address no device holds or one under a dispute.
    fn confirmed_owner(&self, k: &FwKey) -> Option<u64> {
        k.src
            .and_then(|ip| self.owner_mac(&ip))
            .filter(|mac| !is_disputed(mac))
            .map(|mac| owner_of_mac(&mac))
    }

    /// [`Self::put_back`] for one key, under the shadow lock.
    fn put_back_key(
        &self,
        sh: &mut Shadow,
        out: &mut Outbox<'_>,
        run: &Run,
        claims: &HashMap<(FwKey, u64), u64>,
        now: u64,
        released_only: bool,
    ) {
        let k = run.key;
        let cur = sh.get(&k).copied();
        let ours = sh.allow_mark(&k) == Some(run.last);
        sh.end_stage(&k, run.last);
        let confirmed = self.confirmed_owner(&k);
        let dns = departed_dns_cleared(cur, confirmed);
        let ended = cur.is_none_or(|e| e.allow_owner.is_none());
        let (allow, back) = if ended || (ours && !released_only) {
            predecessor_allow(sh, run, confirmed, claims, now)
        } else {
            (
                cur.and_then(|e| e.allow_owner.map(|o| (e.allow_exp, o))),
                Back::Committed,
            )
        };
        // A grant made on its own an earlier stage sits on top of stays known through the write.
        let standing = sh.standalone_mark(&k);
        if !self.write_back(sh, out, k, dns, allow, now) || allow.is_none() {
            return;
        }
        match back {
            // Back to an earlier staged write of the change: its own undo or finish knows it by
            // its mark, and the grant made on its own under it, if any, stays known.
            Back::Staged(m) => {
                sh.remark(&k, m);
                if let Some(s) = standing {
                    sh.keep_standalone(&k, s);
                }
            }
            // Back to a grant made on its own that stands: it stands again, so a later undo puts
            // it back too.
            Back::Standing(m) => sh.restore_standalone(&k, m),
            Back::Committed => {}
        }
    }

    /// Writes what [`Self::put_back`] leaves on `k`: `dns` (expiry, device) and `allow` (expiry,
    /// device, if any). The kernel gets the expiry that results; a key whose expiry has passed is
    /// deleted, and one removed since comes back only if its device's share and the set have room
    /// for it again (its slot can have been taken meanwhile; otherwise it stays out, its allow
    /// still committed, for the replay to give back once there is room). False when the key
    /// isn't in the map after it.
    fn write_back(
        &self,
        sh: &mut Shadow,
        out: &mut Outbox<'_>,
        k: FwKey,
        (dns_exp, dns_owner): (u64, Option<u64>),
        allow: Option<(u64, u64)>,
        now: u64,
    ) -> bool {
        let cur = sh.get(&k).copied();
        let (allow_exp, allow_owner) = allow.map_or((0, None), |(exp, o)| (exp, Some(o)));
        let allow_changed = match cur {
            Some(e) => (e.allow_exp, e.allow_owner) != (allow_exp, allow_owner),
            None => allow_owner.is_some(),
        };
        let dns_changed = cur.is_some_and(|e| (e.dns_exp, e.dns_owner) != (dns_exp, dns_owner));
        if !allow_changed && !dns_changed {
            return true;
        }
        let exp = dns_exp.max(allow_exp);
        if exp < cur.map_or(0, |e| e.exp()) {
            self.undercut(&k);
        }
        if exp <= now {
            if cur.is_some() {
                sh.remove(&k);
                out.delete(k);
            }
            return false;
        }
        match (cur, allow_owner) {
            (Some(_), _) if allow_changed => sh.set_exps(&k, dns_exp, dns_owner, allow_exp, allow_owner, now),
            (Some(_), _) => sh.set_dns(&k, dns_exp, dns_owner, now),
            (None, Some(o)) if sh.room(o, k.set, 1) => {
                sh.upsert(k, 0, Some(allow_exp), o, now);
            }
            (None, Some(_)) => {
                // No room: the replay gives its device its allow as committed once there is.
                self.arm_replay_retry(now);
                return false;
            }
            (None, None) => return false,
        }
        sh.unconfirm(&k);
        out.ensure(sh, k, exp, now);
        true
    }

    /// The device `ip` belongs to: the neighbour table's owner, else the one it was last seen
    /// with ([`Self::last_owner`], kept while the address is out of the table). An address that
    /// moved to another device and then aged out of the table is still that device's: nothing
    /// may hand it back to the device it left (edge-firewall.md §1). An address never seen in the
    /// table has no owner. Every answer the table gives is recorded as a sighting, so whichever
    /// path looks at an address while the table holds it (a grant, a replay, a re-time, a DNS
    /// answer's ack) keeps its owner known after it ages out, a move the watch missed included.
    pub(crate) fn owner_mac(&self, ip: &IpAddr) -> Option<crate::neighbours::Mac> {
        let ip = ip.to_canonical();
        let (mac, _) = self.observe(&mut self.inflight(), ip, true);
        mac.or_else(|| self.last_owner(&ip))
    }

    /// The owner an answer's ack is checked against: [`Self::owner_mac`], except that for an
    /// address out of the table the owner the answer's flight saw it with (`seen`, with the
    /// `sightings` count then) goes ahead of a last-seen record made before it, and of the
    /// watch's record (or the one kept for it, [`OwnerRecords::watch_of`]). Also says whether
    /// the flight's owner was taken.
    fn ack_owner(&self, flights: &mut Flights, ip: &IpAddr, seen: Option<(Mac, u64)>) -> (Option<Mac>, bool) {
        let ip = ip.to_canonical();
        if let (Some(mac), _) = self.observe(flights, ip, true) {
            return (Some(mac), false);
        }
        // The owner it left the table with is newer than anything a flight saw while it was
        // in it.
        if let Some(mac) = self.neighbours.departed(&ip) {
            return (Some(mac), false);
        }
        // Past the bound of departures: the newer of the flight's owner and the last sighting,
        // settled against the watch's record ([`settle`]).
        let (watch, last) = self.owner_records(&ip);
        let (candidate, from_flight) = ack_candidate(seen, last);
        let owner = settle(candidate, watch);
        (owner, from_flight && owner == candidate)
    }

    /// [`Self::owner_mac`] against a snapshot of the neighbour table (a caller deciding several
    /// things from one snapshot). Records no sighting: the snapshot can be older than the table.
    pub(crate) fn owner_mac_in(
        &self,
        map: &crate::neighbours::NeighbourMap,
        ip: &IpAddr,
    ) -> Option<crate::neighbours::Mac> {
        let ip = ip.to_canonical();
        map.by_ip.get(&ip).copied().or_else(|| self.last_owner(&ip))
    }

    /// The device an address out of the table belongs to: the one it had when it left the
    /// table ([`Neighbours::departed`], however late the watch hears of it). Past the bound of
    /// departures, the one it was last seen with (`seen`) or the one the neighbour watch
    /// last recorded for it (`watch`), and [`DISPUTED`] when the two name different
    /// devices ([`settle`]), both read in one step ([`Self::owner_records`]).
    fn last_owner(&self, ip: &IpAddr) -> Option<crate::neighbours::Mac> {
        if let Some(mac) = self.neighbours.departed(ip) {
            return Some(mac);
        }
        let (watch, last) = self.owner_records(ip);
        settle(last.map(|(mac, _)| mac), watch)
    }

    /// The watch's record of `ip` ([`OwnerRecords::watch_of`]) and its last sighting (with its
    /// order), read together under the records' lock ([`OwnerRecords`]): as they stand between
    /// changes, never one from before a fold or an observation and the other from after it.
    fn owner_records(&self, ip: &IpAddr) -> (Option<Mac>, Option<(Mac, u64)>) {
        let r = self.records();
        (r.watch_of(ip), r.seen.get(ip).copied())
    }

    /// Keeps the watch's owner record within its bound after a change to it ([`WatchOwners`]).
    /// Past the bound its older half goes, but no decision the records make changes with it
    /// (fail closed, #129). A record something still settles against is kept for its address
    /// (`kept`, [`OwnerRecords::watch_of`]): the address's sighting, a pending flight (whose ack
    /// settles its owner and any adoption against it), or a live entry no device owns yet
    /// (whose first discovery it decides). Nothing else changes: the sighting keeps its device
    /// and its place in the order, so every read settles the two exactly as with the record in
    /// the watch's map, a dispute stays one, and the evidence that would have settled it still
    /// does: a new record of the watch's for the address (which replaces the kept one), the
    /// address in the table, or its departure. A later observation can change who owns the
    /// address now, not who earned an existing entry's expiry.
    ///
    /// A record is kept too while an allow refers to its address (a stored IP allow lists it, or
    /// the map holds an allow on it, a grant in progress included): it is what refuses another
    /// device a grant on the address, and the replay of another device's allow onto it, as
    /// before the bound. A record nothing settles against and no allow refers to goes for good:
    /// an address only the watch knew is forgotten, as one `seen` drops is. Each fold also lets
    /// go the kept records whose address has nothing left (its sighting dropped at `seen`'s own
    /// bound, its items ended, its allows gone), so the kept records stay bounded by the
    /// sightings, the existing items and the stored allows. Nothing else grows.
    /// The caller holds the shadow map's lock (`sh`), which every change to the watch's record
    /// and to the entries is made under; the fold takes `inflight` and then the records' lock
    /// ([`OwnerRecords`]), as the lock order has it, and is one step under them.
    fn bound_watch_owners(&self, sh: &Shadow) {
        if !self.records().watch.over_bound() {
            return;
        }
        let now = self.now_s();
        // The addresses stored IP allows list: a record of one of them is what refuses another
        // device's grant on it, and another device's stored allow's replay onto it.
        let listed: std::collections::HashSet<IpAddr> = self
            .allows
            .snapshot()
            .allows
            .iter()
            .filter(|a| a.kind == picket_api::logs::AllowKind::Ip)
            .flat_map(|a| a.addresses.iter().filter_map(|x| x.parse::<IpAddr>().ok()))
            .map(|x| x.to_canonical())
            .collect();
        let mut flights = self.inflight();
        let mut r = self.records();
        let OwnerRecords { watch, seen, kept } = &mut *r;
        // Whether something of the address still settles against the watch's record of it, or
        // an allow, stored or granted, still refers to it.
        let mut in_force = |ip: &IpAddr| {
            let mut pending = false;
            flights.each_from(ip, |_| pending = true);
            seen.contains_key(ip)
                || pending
                || listed.contains(ip)
                || sh.keys_from(ip).any(|k| {
                    sh.live(&k, now)
                        .is_some_and(|e| e.dns_owner.is_none() || e.allow_owner.is_some())
                })
        };
        let older = watch.older_half();
        for &(ip, owner, _) in &older {
            if in_force(&ip) {
                kept.insert(ip, owner);
            }
        }
        watch.drop_unchanged(&older);
        kept.retain(|ip, _| in_force(ip));
    }

    /// Whether the device with share `owner` may hold an allow on `ip`: no other device owns
    /// the address ([`Self::owner_mac`]). The same for a device known by its MAC and one known
    /// by an address or a client name: an address with a MAC owner is that device's.
    fn holds(&self, owner: u64, ip: &IpAddr) -> bool {
        self.owner_mac(ip).is_none_or(|mac| owner_of_mac(&mac) == owner)
    }

    /// Records that `ip` was seen with `mac` now (tests).
    #[cfg(test)]
    fn saw(&self, ip: IpAddr, mac: Mac) {
        let mut r = self.records();
        let at = self.next_sighting();
        self.put_sighting(&mut r.seen, ip, mac, at);
    }

    /// Records, as [`Self::observe`] does, an owner an answer's flight saw in the observation
    /// `since`, recorded
    /// with that observation's order (an ack can come after a later observation by another
    /// flight, which must still come out the newer), and not over a sighting recorded after it.
    fn saw_since(&self, ip: IpAddr, mac: Mac, since: u64) {
        let mut r = self.records();
        if r.seen.get(&ip).is_none_or(|&(_, at)| at <= since) {
            self.put_sighting(&mut r.seen, ip, mac, since);
        }
    }

    /// Reads the owner the neighbour table has for `ip` as one observation, and records it as
    /// seen: its order is taken and the table read under the records' lock, so no other
    /// observation comes between the two, and observations are ordered as their reads are (one
    /// that reads the table later always comes out the newer). The observation also goes to the
    /// address's pending flights ([`Self::share_sighting`]), whose acks are thereby checked
    /// against it however the record fares. The caller holds the inflight lock (`flights`,
    /// taken before the records as the lock order has it) throughout, as an ack's ownership
    /// decision does ([`Self::complete`]), so no ack is decided between the record and the
    /// sharing. Off the query path (`off_path`) the record may grow; on it, a new address takes
    /// only the room the map keeps spare ([`SIGHTING_ROOM`]), and isn't recorded with none left.
    /// Returns the owner read, if any, and the observation's order.
    fn observe(&self, flights: &mut Flights, ip: IpAddr, off_path: bool) -> (Option<Mac>, u64) {
        let (mac, at) = {
            let mut r = self.records();
            let g = &mut r.seen;
            let at = self.next_sighting();
            self.between_order_and_read();
            let mac = self.neighbours.mac_of(&ip);
            if let Some(mac) = mac {
                if off_path {
                    self.put_sighting(g, ip, mac, at);
                } else if let Some(e) = g.get_mut(&ip) {
                    *e = (mac, at);
                } else if g.len() < g.capacity() && g.len() <= crate::neighbours::MAX_ADDRESSES {
                    g.insert(ip, (mac, at));
                }
            }
            (mac, at)
        };
        if let Some(mac) = mac {
            Self::share_sighting(flights, ip, mac, at);
        }
        (mac, at)
    }

    /// Runs what a test put between an observation's order and its table read (under the
    /// records' lock: the hook mustn't take it).
    #[cfg(test)]
    fn between_order_and_read(&self) {
        let hook = self.between_order_and_read.lock().unwrap().take();
        if let Some(f) = hook {
            f();
        }
    }

    #[cfg(not(test))]
    fn between_order_and_read(&self) {}

    /// The order of an owner observation: each one gets its own, the query path's included (an
    /// atomic add, no allocation), so no two compare equal.
    fn next_sighting(&self) -> u64 {
        self.sightings.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1
    }

    /// Records `mac` as seen with `ip` in the observation `at`, not over a later one, off the
    /// query path, bounded as the neighbour table is ([`Self::evict_sightings`]): the map keeps
    /// [`SIGHTING_ROOM`] spare for [`Self::observe`].
    fn put_sighting(&self, g: &mut HashMap<IpAddr, (Mac, u64)>, ip: IpAddr, mac: Mac, at: u64) {
        if let Some(e) = g.get_mut(&ip) {
            if e.1 < at {
                *e = (mac, at);
            }
            return;
        }
        if g.len() > crate::neighbours::MAX_ADDRESSES {
            self.evict_sightings(g);
        }
        g.insert(ip, (mac, at));
        if g.capacity() - g.len() < SIGHTING_ROOM {
            g.reserve(SIGHTING_ROOM);
        }
    }

    /// Gives the observation `at` of `ip` with `mac` to the address's flights in `inflight` (by
    /// its index, not visiting the others), never over a later one: their acks are checked
    /// against it ([`Self::ack_owner`]) however the sightings fare meanwhile (an eviction at its
    /// bound, or no room on the query path). Doesn't allocate.
    fn share_sighting(inflight: &mut Flights, ip: IpAddr, mac: Mac, at: u64) {
        inflight.each_from(&ip, |f| {
            if f.seen.is_none_or(|(_, since)| since < at) {
                f.seen = Some((mac, at));
            }
        });
    }

    /// Makes room in the sightings (`seen`) at its bound: keeps the newer half of the sightings, and every
    /// address an active IP allow lists whatever its age (the allow's device extends it on them,
    /// and an older owner left in the watch's record by a move the watch missed would refuse that).
    /// Still over the bound, the listed addresses go ahead of the other recent sightings, and
    /// with more of them than the bound allows, the newer half of the bound's worth stays.
    fn evict_sightings(&self, g: &mut HashMap<IpAddr, (Mac, u64)>) {
        let cutoff = self
            .sightings
            .load(std::sync::atomic::Ordering::SeqCst)
            .saturating_sub(crate::neighbours::MAX_ADDRESSES as u64 / 2);
        let now = Timestamp::now();
        let file = self.allows.snapshot();
        let listed: std::collections::HashSet<IpAddr> = file
            .allows
            .iter()
            .filter(|a| a.kind == picket_api::logs::AllowKind::Ip && a.expires_at > now)
            .flat_map(|a| a.addresses.iter())
            .filter_map(|x| x.parse::<IpAddr>().ok())
            .map(|ip| ip.to_canonical())
            .collect();
        g.retain(|ip, &mut (_, seen)| seen > cutoff || listed.contains(ip));
        if g.len() > crate::neighbours::MAX_ADDRESSES {
            g.retain(|ip, _| listed.contains(ip));
        }
        if g.len() > crate::neighbours::MAX_ADDRESSES {
            let mut ats: Vec<u64> = g.values().map(|&(_, at)| at).collect();
            let from = ats.len() - crate::neighbours::MAX_ADDRESSES / 2;
            let (_, floor, _) = ats.select_nth_unstable(from);
            let floor = *floor;
            g.retain(|_, &mut (_, at)| at >= floor);
        }
    }

    /// Whether the device with key text `device` keeps what it already has on `ip`: no other
    /// device owns the address. Unlike [`Self::holds`] (which a new grant needs), a
    /// [`DISPUTED`] address counts as kept: a dispute is no proof of a move.
    pub(crate) fn device_keeps(&self, device: &str, ip: &IpAddr) -> bool {
        let owner = owner_of(device);
        self.owner_mac(ip)
            .is_none_or(|mac| is_disputed(&mac) || owner_of_mac(&mac) == owner)
    }

    /// Marks the flight of an answer whose `ensure` for `k` awaits its ack, as a delete or a
    /// shorter `ensure` for the key is queued behind it: the shadow map takes the answer's expiry
    /// only with the ack, so the ack is followed by an `ensure` for what the answer wants, even
    /// when that matches what it carried, and the answer waits for that one ([`Self::complete`]).
    /// Under the shadow lock, before `inflight`.
    fn undercut(&self, k: &FwKey) {
        if let Some(f) = self.inflight().get_mut(k) {
            f.correct = true;
            f.undercut = true;
        }
    }

    /// Sets the allow expiry of `keys` (a revoke: `None`; a re-time: the new expiry in seconds
    /// from now), whichever device holds it. A lowered `max(dns_exp, allow_exp)` is sent as an
    /// `ensure` with it, or a `delete` once it has passed (edge-firewall.md §3). The edge itself
    /// revokes and re-times only a device's own allow ([`Self::revoke_allow`],
    /// [`Self::retime_allow`]).
    #[cfg(test)]
    pub fn set_allow(&self, keys: &[FwKey], secs: Option<u64>) {
        self.write_allow(keys, secs, None, false);
    }

    /// Ends `device`'s IP allow on `keys`, keeping any live DNS grant: only a key whose allow
    /// `device` still holds, checked under the shadow lock with the write. A key that moved
    /// meanwhile and now carries the new owner's own allow keeps it (edge.md §12: allows are
    /// per device). A lowered `max(dns_exp, allow_exp)` is sent as an `ensure` with it, or a
    /// `delete` once it has passed (edge-firewall.md §3).
    pub fn revoke_allow(&self, device: &str, keys: &[FwKey]) {
        self.write_allow(keys, None, Some(device), false);
    }

    /// Settles `device`'s IP allow on `k` in one step under the shadow lock: with `left` (the time
    /// left of the latest committed allow of the device covering it, read when called, to the
    /// millisecond; at least a second), re-timed to that, its `ensure` carrying the allow's precise
    /// end ([`Op::deadline_ms`]), where the address is still the device's or no device's the
    /// table confirms (a dispute is no proof of a move), with the DNS permission there of a device
    /// the address left dropped ([`Self::clear_departed_dns`]); released otherwise
    /// ([`Self::release_allow`]): no committed allow covers the key, less than a second of it is
    /// left, or the address is another device's now.
    pub fn settle_allow_key(&self, device: &str, k: FwKey, left: Option<&dyn Fn() -> Option<Duration>>) {
        let mut out = Outbox::new(self);
        {
            let mut sh = self.shadow();
            let keeps = k.src.is_none_or(|ip| self.device_keeps(device, &ip));
            // The monotonic clock first: the deadline it gives can't pass the allow's end.
            let mono = self.mono_ms();
            match left.filter(|_| keeps).and_then(|left| left()) {
                Some(left) => {
                    let deadline_ms = mono.saturating_add(picket_api::duration::as_millis_u64(left));
                    self.write_allow_in(
                        &mut sh,
                        &mut out,
                        &[k],
                        Some(left.as_secs()),
                        Some(device),
                        true,
                        deadline_ms,
                    );
                    self.settle_departed_in(&mut sh, &mut out, device, &[k], false, deadline_ms);
                }
                None => self.settle_departed_in(&mut sh, &mut out, device, &[k], true, 0),
            }
        }
        out.finish();
    }

    /// Ends `device`'s IP allow on `keys` ([`Self::revoke_allow`]), and, apart from the allow,
    /// on each key where the table confirms another device holds the key's address, the DNS
    /// permission on it of any device but that one goes too, whoever's allow the key holds, as
    /// a failed change's undo takes it ([`Self::undo_grants`]): the confirmed owner's, an
    /// unowned one, and one under a dispute (no proof of a move) stay. For a change's keys that
    /// nothing the device holds covers any more (an allow revoked, an address moved).
    pub fn release_allow(&self, device: &str, keys: &[FwKey]) {
        self.settle_departed(device, keys, true);
    }

    /// On each of `keys` where the table confirms another device holds the key's address, drops
    /// the DNS permission on it of any device but that one, as [`Self::release_allow`] does, but
    /// keeps the allow: for the keys a change re-times rather than ends.
    pub fn clear_departed_dns(&self, device: &str, keys: &[FwKey]) {
        self.settle_departed(device, keys, false);
    }

    /// [`Self::release_allow`] (`end`), or [`Self::clear_departed_dns`].
    fn settle_departed(&self, device: &str, keys: &[FwKey], end: bool) {
        if keys.is_empty() {
            return;
        }
        let mut out = Outbox::new(self);
        {
            let mut sh = self.shadow();
            self.settle_departed_in(&mut sh, &mut out, device, keys, end, 0);
        }
        out.finish();
    }

    /// [`Self::settle_departed`] under the shadow lock, the ops queued on `out`.
    fn settle_departed_in(
        &self,
        sh: &mut Shadow,
        out: &mut Outbox<'_>,
        device: &str,
        keys: &[FwKey],
        end: bool,
        deadline_ms: u64,
    ) {
        let send = self.needed();
        let owner = owner_of(device);
        // A revoke, whether or not the map holds the key (or the device's allow on it): the
        // seed mustn't take in a kernel entry for it ([`Shadow::note_unseeded_revocation`]).
        if end {
            for k in keys {
                sh.note_unseeded_revocation(k);
            }
        }
        // The allow: only on keys whose allow the device holds (one another device's allow
        // holds is that device's).
        if end {
            let held: Vec<FwKey> = keys
                .iter()
                .filter(|k| sh.get(k).is_some_and(|e| e.allow_owner == Some(owner)))
                .copied()
                .collect();
            self.write_allow_in(sh, out, &held, None, Some(device), false, 0);
        }
        // The DNS permission, apart from the allow: where the address confirmedly left a
        // device, that device's goes, whoever's allow the key holds.
        let now = self.now_s();
        for k in keys {
            let Some(e) = sh.get(k).copied() else { continue };
            let confirmed = k
                .src
                .and_then(|ip| self.owner_mac(&ip))
                .filter(|mac| !is_disputed(mac))
                .map(|mac| owner_of_mac(&mac));
            let (Some(o), Some(d)) = (confirmed, e.dns_owner) else {
                continue;
            };
            if d == o {
                continue;
            }
            let old = e.exp();
            sh.set_dns(k, 0, None, now);
            let new = e.allow_exp;
            if new == old {
                continue;
            }
            if send && new < old {
                self.undercut(k);
            }
            if new <= now {
                sh.remove(k);
                if send {
                    out.delete(*k);
                }
            } else if send {
                // What is left is the allow: its precise end, where the caller knows it, is the
                // `ensure`'s deadline ([`Op::deadline_ms`]).
                out.ensure_until(sh, *k, new, now, deadline_ms);
            }
        }
    }

    /// Re-times `device`'s IP allow on `keys` to `secs` from now (what is sent as for
    /// [`Self::revoke_allow`]), but only on a key `device` still holds the allow on and whose address no other device owns
    /// ([`Self::owner_mac`]), checked under the shadow lock with the write, so an address
    /// move that lands meanwhile (its cleanup takes the same lock) can't leave the new owner's
    /// key with this device's expiry (edge.md §12: allows are per device). Other keys are left
    /// as they are: their move cleanup has run or is queued behind this.
    pub fn retime_allow(&self, device: &str, keys: &[FwKey], secs: u64) {
        self.write_allow(keys, Some(secs), Some(device), true);
    }

    /// Releases `device`'s IP allow on those of `keys` whose address another device owns now
    /// ([`Self::owner_mac`]), checked under the shadow lock with the write, as a move's cleanup
    /// checks, and returns them: with the allow, the DNS permission there of a device the
    /// address left goes too, the new owner's stays ([`Self::release_allow`]). A key whose
    /// address is `device`'s again is left as it is, and so is one whose address is
    /// [`DISPUTED`] (no proof of a move). For a caller that picked `keys` from a snapshot of the
    /// neighbour table, which can be older.
    pub fn revoke_moved(&self, device: &str, keys: &[FwKey]) -> Vec<FwKey> {
        let owner = owner_of(device);
        let mut out = Outbox::new(self);
        let moved = {
            let mut sh = self.shadow();
            let moved: Vec<FwKey> = keys
                .iter()
                .filter(|k| {
                    k.src.is_some_and(|ip| {
                        self.owner_mac(&ip)
                            .is_some_and(|mac| !is_disputed(&mac) && owner_of_mac(&mac) != owner)
                    })
                })
                .copied()
                .collect();
            // With the confirmed owner's cleanup, in the same step: the DNS permission there of
            // a device the address left goes with the allow ([`Self::release_allow`]).
            self.settle_departed_in(&mut sh, &mut out, device, &moved, true, 0);
            moved
        };
        out.finish();
        moved
    }

    /// Writes the allow expiry of `keys`; with `device`, only where `device` holds the allow,
    /// and with `on_its_address` also only where the address is still `device`'s.
    fn write_allow(&self, keys: &[FwKey], secs: Option<u64>, device: Option<&str>, on_its_address: bool) {
        if keys.is_empty() {
            return;
        }
        let mut out = Outbox::new(self);
        {
            let mut sh = self.shadow();
            self.write_allow_in(&mut sh, &mut out, keys, secs, device, on_its_address, 0);
        }
        out.finish();
    }

    /// [`Self::write_allow`] under the shadow lock, the ops queued on `out`.
    fn write_allow_in(
        &self,
        sh: &mut Shadow,
        out: &mut Outbox<'_>,
        keys: &[FwKey],
        secs: Option<u64>,
        device: Option<&str>,
        on_its_address: bool,
        deadline_ms: u64,
    ) {
        // With the firewall out of use the helper is sent nothing, but the shadow map still
        // takes the change: it is what the firewall reconciles to once it is in use again, and a
        // revoke it missed would put the revoked allow back then.
        let send = self.needed();
        let now = self.now_s();
        let new_allow = secs.map(|s| now + s).unwrap_or(0);
        let guard = device.map(owner_of);
        for k in keys {
            // A revoke, whether or not the map holds the key: the seed mustn't take in a kernel
            // entry for it.
            if secs.is_none() {
                sh.note_unseeded_revocation(k);
            }
            let Some(e) = sh.get(k).copied() else { continue };
            if let Some(owner) = guard {
                // A re-time that would keep the allow on longer skips an address another
                // device owns now (its move's cleanup takes the entry); one that ends it
                // sooner only narrows the device's own allow, and always goes ahead.
                let later = new_allow > e.allow_exp;
                let moved = on_its_address && later && k.src.is_some_and(|ip| !self.holds(owner, &ip));
                if e.allow_owner != Some(owner) || moved {
                    continue;
                }
            }
            let old = e.exp();
            let new = e.dns_exp.max(new_allow);
            sh.set_exps(k, e.dns_exp, e.dns_owner, new_allow, e.allow_owner, now);
            if new == old {
                continue;
            }
            if send && new < old {
                self.undercut(k);
            }
            if new <= now {
                sh.remove(k);
                if send {
                    out.delete(*k);
                }
            } else if send {
                // Where the allow sets the key's expiry, its precise end (if known) is the
                // `ensure`'s deadline ([`Op::deadline_ms`]); a longer DNS grant goes by its own.
                let deadline_ms = if new_allow >= e.dns_exp { deadline_ms } else { 0 };
                out.ensure_until(sh, *k, new, now, deadline_ms);
            }
        }
    }

    /// Asks for a replay of the stored allows ([`Self::replay_allows`]), which the bypass's task
    /// runs in turn with the allow changes ([`Self::wait_replay`]): never between a change's
    /// grants, its write and their undo, so a replay meets only committed state, and a change it
    /// precedes or follows settles its own keys (#134).
    pub fn request_replay(&self) {
        self.replay_due.store(true, std::sync::atomic::Ordering::SeqCst);
        self.replay_ready.notify_one();
    }

    /// Waits until a replay of the stored allows is asked for ([`Self::request_replay`]); the
    /// caller then runs [`Self::replay`] in turn with the allow changes.
    pub async fn wait_replay(&self) {
        loop {
            if self.replay_due.swap(false, std::sync::atomic::Ordering::SeqCst) {
                return;
            }
            self.replay_ready.notified().await;
        }
    }

    /// The replay a [`Self::request_replay`] asked for: [`Self::replay_allows`], then a reconcile.
    pub fn replay(&self) {
        self.replay_allows();
        self.reconcile_soon();
    }

    /// Re-sends active IP allows from `allows.json` once the clock is synchronised: an ensure for
    /// each key the kernel lacks or holds for less (edge-firewall.md §3 "Seeding"). A key the map
    /// holds a device's allow on stays that device's while a committed allow of it covers the
    /// key.
    pub fn replay_allows(&self) {
        let mut out = Outbox::new(self);
        self.before_replay_lock();
        {
            let mut sh = self.shadow();
            // The store as committed when the shadow map is taken: a change writes the store
            // before its firewall steps, which take this lock, so whatever the map already holds
            // of a change, the store read here holds it too, and a change still to come follows
            // this replay. An older read could put back an allow revoked or shortened meanwhile.
            let now_wall = Timestamp::now();
            let now = self.now_s();
            let file = self.allows.snapshot();
            // Each key's committed claims: (end, owner) of each allow that covers it.
            let mut want: HashMap<FwKey, Vec<(u64, u64)>> = HashMap::new();
            let mut short = false;
            for a in &file.allows {
                if a.kind != picket_api::logs::AllowKind::Ip {
                    continue;
                }
                // Whole seconds left, none for an allow with less than one (its entry would
                // outlive it).
                let Some(left) = u64::try_from((a.expires_at - now_wall).as_secs())
                    .ok()
                    .filter(|&s| s >= 1)
                else {
                    continue;
                };
                let allow_exp = now + left;
                let owner = owner_of(&a.device);
                for k in crate::bypass::allow_keys(a) {
                    if k.src.is_some_and(|ip| !self.holds(owner, &ip)) {
                        continue;
                    }
                    want.entry(k).or_default().push((allow_exp, owner));
                }
            }
            for (k, claims) in want {
                let live = sh.live(&k, now).copied();
                // The device whose allow the map holds on the key keeps it while it has a
                // committed allow there (the address's owner unknown, several devices' allows can
                // list it): another device's longer or equal claim doesn't take it. Otherwise the
                // latest end, ties to the greater owner, whatever the store's order. Two allows of
                // one device for one IP share its keys: the latest end of the device's.
                let held = live.and_then(|e| e.allow_owner).and_then(|o| {
                    claims
                        .iter()
                        .filter(|&&(_, w)| w == o)
                        .map(|&(end, _)| end)
                        .max()
                        .map(|end| (end, o))
                });
                let Some((allow_exp, owner)) = held.or_else(|| claims.iter().copied().max()) else {
                    continue;
                };
                // Never below the device's own allow the map holds: a grant in flight (staged
                // before its write) or a change's firewall step still to come settles it.
                let own = live
                    .filter(|e| e.allow_owner == Some(owner))
                    .map_or(0, |e| e.allow_exp);
                let allow_exp = allow_exp.max(own);
                let cur = live.map(|e| e.exp()).unwrap_or(0);
                // Within the device's share and the set's room, slots reserved for answers in
                // flight included: a key the map holds live takes no new slot, a lapsed one keeps
                // its slot (its charge moves to the device); a new one needs one. One that
                // doesn't fit waits for a later replay ([`Self::retry_short_replay`]).
                let fits = match sh.get(&k) {
                    Some(e) if e.exp() > now => true,
                    Some(e) => e.owner == owner || sh.share_room(owner, k.set, 1),
                    None => sh.room(owner, k.set, 1),
                };
                if !fits {
                    short = true;
                    continue;
                }
                // Unchanged (the device's allow, with that expiry): not written again, so the
                // reconcile doesn't take the key for one changed since its dump began.
                if live.is_some_and(|e| e.allow_owner == Some(owner) && e.allow_exp == allow_exp) {
                    continue;
                }
                sh.upsert(k, 0, Some(allow_exp), owner, now);
                if cur < allow_exp {
                    sh.unconfirm(&k);
                    out.ensure(&mut sh, k, allow_exp, now);
                }
            }
            if short {
                self.arm_replay_retry(now);
            } else {
                self.replay_short.store(false, Relaxed);
            }
        }
        out.finish();
        #[cfg(feature = "testkit")]
        self.replays_done
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    /// Notes that a key with an allow as committed was left out for want of room (a replay, an
    /// undo), so a replay is asked for again ([`Self::retry_short_replay`]).
    fn arm_replay_retry(&self, now: u64) {
        if !self.replay_short.swap(true, Relaxed) {
            self.replay_retry_at.store(now + REPLAY_RETRY_S, Relaxed);
        }
    }

    /// Asks for the stored allows' replay again ([`Self::request_replay`]) once one left keys out
    /// for want of room ([`Self::replay_allows`]), at most every [`REPLAY_RETRY_S`] seconds, so
    /// they get their entries once room is made (the maintenance loop's tick).
    fn retry_short_replay(&self) {
        let now = self.now_s();
        if self.replay_short.load(Relaxed) && now >= self.replay_retry_at.load(Relaxed) {
            self.replay_retry_at.store(now + REPLAY_RETRY_S, Relaxed);
            self.request_replay();
        }
    }

    /// Runs what a test put after the seed reads the table for a dumped key.
    #[cfg(test)]
    fn after_seed_read(&self, k: &FwKey) {
        if let Some(f) = self.seed_read_hook.lock().unwrap().as_mut() {
            f(k);
        }
    }

    /// Runs what a test put before [`Self::replay_allows`] takes the shadow map.
    #[cfg(test)]
    fn before_replay_lock(&self) {
        let hook = self.before_replay_lock.lock().unwrap().take();
        if let Some(f) = hook {
            f();
        }
    }

    #[cfg(not(test))]
    fn before_replay_lock(&self) {}

    // ------------------------------------------------------------------------------------------
    // Neighbour changes (edge-firewall.md §1)

    /// Reconciles one pair key under the shadow guard. DNS authorization is kept
    /// separately from share accounting and survives the bounded backfill table's caps.
    fn reconcile_key(
        &self,
        sh: &mut Shadow,
        out: &mut Outbox<'_>,
        k: FwKey,
        mac: Mac,
        adopt: bool,
        force: bool,
    ) {
        let now = self.now_s();
        let Some(e) = sh.get(&k).copied() else {
            if force {
                out.delete(k);
            }
            return;
        };
        let owner = owner_of_mac(&mac);
        let dns_exp = sh.dns_exp_for(&k, &mac, now, adopt);
        if adopt && e.dns_owner.is_none() && dns_exp > now {
            sh.grant(mac, k.set, k.dst, dns_exp);
        }
        let allow_exp = if e.allow_owner == Some(owner) {
            e.allow_exp
        } else {
            0
        };
        let exp = dns_exp.max(allow_exp);
        if exp <= now {
            sh.remove(&k);
            out.delete(k);
        } else {
            // What stays serves only `owner` now (a move, an adoption), so that device pays for
            // it within its share, or loses it when it has no room left (edge-firewall.md §2).
            if e.owner != owner && !sh.transfer_owner(&k, owner) {
                sh.remove(&k);
                out.delete(k);
                return;
            }
            let dns_owner = (dns_exp > 0).then_some(owner);
            let allow_owner = e.allow_owner.filter(|_| allow_exp > 0);
            // The allow is written only where it changes (a move ends another device's), so a
            // change's staged allow the move leaves stays its own ([`Shadow::allow_mark`]).
            if (allow_exp, allow_owner) != (e.allow_exp, e.allow_owner) {
                sh.set_exps(&k, dns_exp, dns_owner, allow_exp, allow_owner, now);
            } else if (dns_exp, dns_owner) != (e.dns_exp, e.dns_owner) {
                sh.set_dns(&k, dns_exp, dns_owner, now);
            }
            if force || exp != e.exp() {
                sh.unconfirm(&k);
                out.ensure(sh, k, exp, now);
            }
        }
    }

    /// A new address for a known MAC gets the live entries backfilled, within the device's share
    /// and the set's room; an address that moved to another MAC first loses the entries expanded
    /// to it from the old device's grants and IP allows (allows are per device, edge.md §12), and
    /// the old device's stored IP allows stop listing it.
    pub fn neighbour_event(&self, ev: NeighbourEvent) {
        let NeighbourEvent::Gained { mac, ip } = ev else {
            return;
        };
        if !self.needed() {
            return;
        }
        let ip = ip.to_canonical();
        let now = self.now_s();
        let v4 = ip.is_ipv4();
        let mut out = Outbox::new(self);
        // The stored IP allows listing this address, found outside the shadow lock (the file can
        // hold MAX_ALLOWS records); which of them moved is decided under it, below.
        let ip_text = ip.to_string();
        let file = self.allows.snapshot();
        let listing: Vec<crate::allows::StoredAllow> = file
            .allows
            .iter()
            .filter(|a| {
                a.kind == picket_api::logs::AllowKind::Ip
                    && a.addresses.contains(&ip_text)
                    && crate::neighbours::parse_mac(&a.device).is_some()
            })
            .cloned()
            .collect();
        // The keys on this address of every stored IP allow, whatever its device's identity (a
        // MAC, an address, a client's name), with that device: those of a device other than the
        // address's owner end with the move ([`Self::reconcile_key`]).
        let bound: Vec<(u64, FwKey)> = file
            .allows
            .iter()
            .filter(|a| a.kind == picket_api::logs::AllowKind::Ip)
            .flat_map(|a| {
                let owner = owner_of(&a.device);
                crate::bypass::allow_keys(a)
                    .into_iter()
                    .filter(|k| k.src == Some(ip))
                    .map(move |k| (owner, k))
            })
            .collect();
        drop(file);
        let moved_allows = {
            let mut sh = self.shadow();
            // Serialize the authoritative owner read with grants and cleanup. A new
            // owner's grant cannot land between this read and removal of old access. The read
            // is an observation ([`Self::observe`]), which records the owner the table has. With
            // the address gone from the table (the event delayed past its aging out), the
            // event's owner still drives the cleanup, but isn't recorded as seen: its order is
            // unknown, and a later sighting may have recorded another owner since.
            // With the address out of the table, the owner it left with goes ahead of the
            // event's, and nobody holds it to backfill grants to. With neither (its departure
            // past the bound), the records as they stand ([`Self::last_owner`], disputed when
            // they disagree) go ahead of the event, whose order is unknown, and the event isn't
            // written over the watch's record; only with no record at all is it taken.
            let (now_mac, _) = self.observe(&mut self.inflight(), ip, true);
            let live = now_mac.is_some();
            let known = now_mac.or_else(|| self.neighbours.departed(&ip));
            let recorded = known.is_none().then(|| self.last_owner(&ip)).flatten();
            let mac = known.or(recorded).unwrap_or(mac);
            // A dispute is no proof of a move: it only refuses new grants ([`DISPUTED`]), and
            // the event, whose order is unknown, changes no existing access or stored allow.
            if is_disputed(&mac) {
                return;
            }
            let owner_text = crate::neighbours::format_mac(&mac);
            let owner = owner_of(&owner_text);
            let adopt =
                recorded.is_none() && self.records().record_watch(ip, mac).is_none_or(|old| old == mac);
            self.bound_watch_owners(&sh);
            let moved_allows: Vec<crate::allows::StoredAllow> =
                listing.into_iter().filter(|a| a.device != owner_text).collect();
            // Other devices' keys on this address end, whether or not the map holds them (a
            // kernel entry from before a restart, the seed still to come): the seed mustn't take
            // them in.
            for (_, k) in bound.iter().filter(|(o, _)| *o != owner) {
                sh.note_unseeded_revocation(k);
            }
            let mut keys: std::collections::HashSet<FwKey> = sh.keys_from(&ip).collect();
            let mut inflight = self.inflight();
            for (key, flight) in inflight.iter_mut().filter(|(k, _)| k.src == Some(ip)) {
                keys.insert(*key);
                if flight.dns_owner.is_none() && adopt && !flight.revoked {
                    flight.dns_owner = Some(owner);
                    flight.correct = true;
                } else if flight.dns_owner != Some(owner) {
                    flight.revoked = true;
                    flight.correct = true;
                    // What it saw is the owner the address moved from.
                    flight.seen = None;
                }
            }
            for k in keys {
                let force = inflight.get(&k).is_some_and(|f| f.revoked);
                self.reconcile_key(&mut sh, &mut out, k, mac, adopt, force);
            }
            drop(inflight);
            for (set, dst, exp) in sh.grants_of(&mac, now).into_iter().filter(|_| live) {
                if dst.is_ipv4() != v4 {
                    continue;
                }
                let k = FwKey {
                    set,
                    src: Some(ip),
                    dst,
                };
                let cur = sh.live(&k, now).copied();
                if cur.is_some_and(|e| e.exp() >= exp) {
                    continue;
                }
                if cur.is_none() && !sh.room(owner, set, 1) {
                    continue; // over the device's share or the set's room: the next answer decides
                }
                sh.upsert_dns(k, exp, owner, Some(owner), now);
                sh.unconfirm(&k);
                out.ensure(&mut sh, k, exp, now);
            }
            moved_allows
        };
        out.finish();
        // The stored allows follow, in memory even when allows.json can't be written (retried
        // until it lands), so nothing later grants the old device's allow on this address again
        // (edge.md §12).
        if !moved_allows.is_empty() {
            self.allows.remove_address_held(&moved_allows, &ip_text);
        }
    }

    /// Makes up for neighbour events the maintenance loop missed (its channel overflowed): each
    /// address the table gives another device than the one last seen for it goes through
    /// [`Self::neighbour_event`] as its lost `Gained` would have (edge-firewall.md §1), so an
    /// address that moved loses the old device's grant and IP-allow entries (edge.md §12: allows
    /// are per device) and a new one gets its device's backfill. Bounded by the table
    /// ([`crate::neighbours::MAX_ADDRESSES`]); only changed addresses do any work.
    pub fn neighbour_catch_up(&self, map: &crate::neighbours::NeighbourMap) {
        if !self.needed() {
            return;
        }
        // The watch's record is read in place, not copied (it holds up to the table's bound):
        // under its own lock for the table, then after the shadow map's as the lock order has it.
        let mut changed: HashMap<IpAddr, Mac> = {
            let records = self.records();
            map.by_ip
                .iter()
                .filter(|(ip, mac)| records.watch_of(ip) != Some(**mac))
                .map(|(ip, mac)| (*ip, *mac))
                .collect()
        };
        let sh = self.shadow();
        let records = self.records();
        let now = self.now_s();
        for (key, entry) in &sh.map {
            if let Some(ip) = key.src
                && let Some(mac) = map.by_ip.get(&ip)
            {
                let owner = owner_of_mac(mac);
                let adopt = records.watch_of(&ip).is_none_or(|old| old == *mac);
                if (entry.allow_exp > 0 && entry.allow_owner != Some(owner))
                    || (entry.dns_exp > now
                        && (entry.dns_owner != Some(owner)
                            || sh.dns_exp_for(key, mac, now, adopt) != entry.dns_exp))
                {
                    changed.insert(ip, *mac);
                }
            }
        }
        // Locked last: not held while `inflight` is taken.
        drop(records);
        for (key, flight) in self.inflight().iter() {
            if let Some(ip) = key.src
                && let Some(mac) = map.by_ip.get(&ip)
                && (flight.revoked || flight.dns_owner != Some(owner_of_mac(mac)))
            {
                changed.insert(ip, *mac);
            }
        }
        drop(sh);
        for (ip, mac) in changed {
            self.neighbour_event(NeighbourEvent::Gained { mac, ip });
        }
    }

    // ------------------------------------------------------------------------------------------
    // Helper reports

    fn apply_conditions(&self, c: &HelperConditions) {
        if !self.needed() {
            return;
        }
        let mut cur: Vec<(String, Option<String>, Option<serde_json::Value>)> = Vec::new();
        for f in c.redirect_missing.iter().take(8) {
            cur.push((
                condition_kind::REDIRECT_MISSING.into(),
                Some(crate::diag::truncate(f, 16)),
                None,
            ));
        }
        for f in c.unifi_conflict.iter().take(32) {
            cur.push((
                condition_kind::UNIFI_CONFLICT.into(),
                Some(crate::diag::truncate(f, 64)),
                None,
            ));
        }
        for i in c.fw_layout_unknown.iter().take(64) {
            cur.push((
                condition_kind::FW_LAYOUT_UNKNOWN.into(),
                Some(crate::diag::truncate(i, 32)),
                None,
            ));
        }
        for f in c.fw_catch_all.iter().take(64) {
            cur.push((
                condition_kind::FW_CATCH_ALL.into(),
                Some(crate::diag::truncate(&f.interface, 32)),
                Some(serde_json::Value::String(crate::diag::truncate(&f.found, 16))),
            ));
        }
        if c.helper_disabled {
            cur.push((condition_kind::HELPER_DISABLED.into(), None, None));
        }
        self.conditions.sync_kinds(Source::Helper, &HELPER_KINDS, &cur);
        let local = LocalNets::of(&c.local_dst);
        // A read-modify-write that a concurrent update (a heartbeat's `status`, a control
        // event) can't undo.
        self.state.rcu(|cur| {
            let mut st = HelperState::clone(cur);
            st.conditions = c.clone();
            st.local_dst = local.clone();
            st
        });
    }

    fn note_fill(&self, sets_: &[picket_api::helper::SetStatus]) {
        let sh_fill: Vec<(SetId, u32)> = {
            let sh = self.shadow();
            SetId::ALL.iter().map(|s| (*s, sh.fill(*s))).collect()
        };
        let recent = self.full_event.lock().unwrap_or_else(|p| p.into_inner()).clone();
        for (s, shadow_fill) in sh_fill {
            let kernel = sets_.iter().find(|x| x.name == s.name());
            let max = kernel
                .map(|k| k.max)
                .filter(|m| *m > 0)
                .unwrap_or(u64::from(sets::MAXELEM)) as f64;
            let used = kernel.map(|k| k.entries).unwrap_or(0).max(u64::from(shadow_fill)) as f64;
            let event_recent = recent
                .get(&s)
                .is_some_and(|t| t.elapsed() < Duration::from_secs(60));
            if used >= FULL_AT * max {
                self.conditions
                    .set(condition_kind::FW_SET_FULL, Some(s.name()), None);
            } else if used < FULL_CLEAR * max && !event_recent {
                self.conditions.clear(condition_kind::FW_SET_FULL, Some(s.name()));
            }
        }
    }

    fn handle_event(self: &Arc<Self>, f: Frame) {
        match f.kind.as_str() {
            kind::CONDITIONS => {
                if let Ok(c) = f.parse_data::<HelperConditions>() {
                    self.apply_conditions(&c);
                }
            }
            kind::SET_FULL => {
                if let Ok(s) = f.parse_data::<SetFull>()
                    && let Some(id) = SetId::from_name(&s.set)
                {
                    self.full_event
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .insert(id, Instant::now());
                    self.conditions
                        .set(condition_kind::FW_SET_FULL, Some(id.name()), None);
                }
            }
            kind::RULES_REPAIRED => {
                let Ok(r) = f.parse_data::<RulesRepaired>() else {
                    return;
                };
                let recreated: Vec<SetId> = r
                    .recreated_sets
                    .iter()
                    .filter_map(|s| SetId::from_name(s))
                    .collect();
                let mut ff = fields(&[
                    (
                        "missing",
                        r.missing
                            .iter()
                            .take(64)
                            .map(|s| crate::diag::truncate(s, 64))
                            .collect::<Vec<_>>()
                            .into(),
                    ),
                    ("gap_ms", r.gap_ms.into()),
                ]);
                ff.insert(
                    "recreated_sets".into(),
                    recreated.iter().map(|s| s.name()).collect::<Vec<_>>().into(),
                );
                self.logs.event(event_kind::RULES_REPAIRED, ff);
                if recreated.is_empty() {
                    return;
                }
                // Every live key of a recreated set counts as absent until its own re-send is
                // acked (edge-firewall.md §3 "Set being refilled"); each re-send takes the key's
                // expiry when its chunk goes out ([`Self::send_bulk`]).
                let ops: Vec<(OpKind, FwKey)> = {
                    let mut sh = self.shadow();
                    let now = self.now_s();
                    let mut v = Vec::new();
                    for s in &recreated {
                        // Under the map's lock, as an ack is taken ([`Self::complete`]): an
                        // `ensure` queued before this may have gone into the set that is gone.
                        self.repairs[s.index()].fetch_add(1, Relaxed);
                        for (k, _) in sh.live_keys(*s, now) {
                            sh.unconfirm(&k);
                            v.push((OpKind::Ensure, k));
                        }
                    }
                    v
                };
                let me = Arc::clone(self);
                tokio::spawn(async move {
                    let n = ops.len();
                    let failed = me.send_bulk(ops).await;
                    if failed > 0 {
                        // Those stay unconfirmed: answers send them again and wait.
                        tracing::warn!(
                            "re-sending a recreated firewall set: {failed} of {n} entries not acked"
                        );
                    }
                });
            }
            _ => {}
        }
    }

    fn note_reachable(&self, ok: bool) {
        if ok {
            self.down_since.store(0, Relaxed);
            self.conditions.clear(condition_kind::HELPER_UNREACHABLE, None);
        } else if self.needed() {
            let now = self.ms().max(1);
            let since = match self.down_since.compare_exchange(0, now, Relaxed, Relaxed) {
                Ok(_) => now,
                Err(s) => s,
            };
            if now.saturating_sub(since) >= picket_api::duration::as_millis_u64(self.tuning.unreachable_after)
            {
                self.conditions
                    .set(condition_kind::HELPER_UNREACHABLE, None, None);
            }
        }
    }

    // ------------------------------------------------------------------------------------------
    // Seeding and the reconcile

    /// Dumps one timed set, page by page (restarting on `cursor_expired`, at most 3 times).
    async fn dump_set(self: &Arc<Self>, c: &mut Conn, set: SetId) -> Result<Vec<(FwKey, u32)>, ConnError> {
        let me = Arc::clone(self);
        let mut on_event = move |f: Frame| me.handle_event(f);
        'restart: for _ in 0..3 {
            let mut out: Vec<(FwKey, u32)> = Vec::new();
            let mut cursor: Option<String> = None;
            loop {
                let req = DumpRequest {
                    set: set.name().to_owned(),
                    cursor: cursor.clone(),
                    limit: MAX_DUMP_LIMIT,
                };
                let r: Result<DumpResponse, ConnError> = c
                    .request(kind::DUMP, &req, self.tuning.request_timeout, &mut on_event)
                    .await;
                let r = match r {
                    Ok(r) => r,
                    Err(ConnError::Helper { code, .. }) if code == error_code::CURSOR_EXPIRED => {
                        continue 'restart;
                    }
                    Err(ConnError::Helper { code, .. }) if code == error_code::NO_SET => return Ok(vec![]),
                    Err(e) => return Err(e),
                };
                for e in r.entries.iter().take(MAX_DUMP_LIMIT as usize) {
                    let fam_ok = |a: &IpAddr| a.is_ipv4() == matches!(set, SetId::P4 | SetId::G4);
                    let ok = fam_ok(&e.dst)
                        && (set.is_pair() == e.src.is_some())
                        && e.src.as_ref().is_none_or(fam_ok);
                    if ok && out.len() < 4 * sets::MAXELEM as usize {
                        out.push((
                            FwKey {
                                set,
                                src: e.src.map(|s| s.to_canonical()),
                                dst: e.dst.to_canonical(),
                            },
                            e.timeout_s,
                        ));
                    }
                }
                match r.next_cursor {
                    Some(n) if n.len() <= 256 => cursor = Some(n),
                    _ => return Ok(out),
                }
            }
        }
        Err(ConnError::Io("dump cursor kept expiring".into()))
    }

    /// Seeds the shadow map from a dump (edge-firewall.md §3 "Seeding from dump").
    async fn seed(self: &Arc<Self>, c: &mut Conn) -> Result<(), ConnError> {
        let cap = self.view.load().cap_s.max(1);
        let mut all = Vec::new();
        for s in SetId::ALL {
            all.push((s, self.dump_set(c, s).await?));
        }
        let now = self.now_s();
        let mut sh = self.shadow();
        // The devices whose stored IP allows cover each dumped key (the store as committed when
        // the shadow map is taken, as the replay reads it).
        let dumped: std::collections::HashSet<FwKey> =
            all.iter().flat_map(|(_, e)| e.iter().map(|(k, _)| *k)).collect();
        let mut stored: HashMap<FwKey, Vec<u64>> = HashMap::new();
        for a in &self.allows.snapshot().allows {
            if a.kind != picket_api::logs::AllowKind::Ip {
                continue;
            }
            let owner = owner_of(&a.device);
            for k in crate::bypass::allow_keys(a)
                .into_iter()
                .filter(|k| dumped.contains(k))
            {
                stored.entry(k).or_default().push(owner);
            }
        }
        for (_, entries) in all {
            for (k, t) in entries {
                if t == 0 {
                    continue; // permanent: not Picket's; the reconcile deletes it
                }
                // Removed or revoked by the edge since it started (changes can run before the seed;
                // the dump can be older, or this seed a retry after one that failed): it stays
                // out, and the reconcile after seeding deletes what the kernel still holds
                // ([`Shadow::note_unseeded_revocation`]). Under the shadow lock, as the notes are.
                if sh.unseeded_revoked(&k) {
                    continue;
                }
                // An answer's `ensure` was acked while the dump was out: the map has what the
                // kernel was given since, the dump an older state (never a later expiry).
                if sh.live(&k, now).is_some() {
                    continue;
                }
                let exp = now + u64::from(t).min(cap);
                let owner_text = k.src.map(|s| s.to_string()).unwrap_or_default();
                let mac = k.src.and_then(|s| self.neighbours.mac_of(&s));
                #[cfg(test)]
                self.after_seed_read(&k);
                // One read of the table decides both whether the entry is taken in and whose it
                // is. Where a stored IP allow covers the key, the entry can be that allow's, left
                // from before the address moved (its move not handled yet), and isn't a DNS grant
                // to take in unless the address is, in this read, the device's whose allows all
                // of those are: not another device's, nor no device's (a grant nobody owns serves
                // whoever holds the address next). The reconcile deletes it; the replay gives the
                // address's own device its allows as committed.
                if let Some(owners) = stored.get(&k)
                    && !mac.is_some_and(|m| owners.iter().all(|&o| o == owner_of_mac(&m)))
                {
                    continue;
                }
                let owner = match mac {
                    Some(m) => {
                        sh.grant(m, k.set, k.dst, exp);
                        owner_of_mac(&m)
                    }
                    None => owner_of(&owner_text),
                };
                let dns_owner = mac.map(|_| owner);
                sh.upsert_dns(k, exp, owner, dns_owner, now);
                // Not changed by the edge: the reconcile right after seeding compares it, so
                // kernel entries over the cap are trimmed then (edge-firewall.md §3 Seeding).
                sh.mark_seeded(&k);
            }
        }
        sh.seed_merged();
        Ok(())
    }

    /// One reconcile pass over the four timed sets (edge-firewall.md §3 "Reconcile").
    async fn reconcile(self: &Arc<Self>, c: &mut Conn) -> Result<(), ConnError> {
        let asked = self.reconcile_asked.load(Relaxed);
        let start = self.now_s();
        let mut kernel: Vec<(SetId, Vec<(FwKey, u32)>)> = Vec::new();
        for s in SetId::ALL {
            kernel.push((s, self.dump_set(c, s).await?));
        }
        let now = self.now_s();
        // Keys an answer is waiting on right now: the kernel may hold them before the shadow map
        // does (the ack is on its way), so they don't count.
        let inflight: std::collections::HashSet<FwKey> = self
            .inflight
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .keys()
            .copied()
            .collect();
        let d = {
            let mut sh = self.shadow();
            let d = reconcile_diff(&sh, &kernel, now, start, &inflight);
            // The kernel lacks these, or holds them for less, until the re-send below is
            // acked: answers meanwhile send their own `ensure` and wait for it.
            for k in &d.short {
                sh.unconfirm(k);
            }
            sh.prune(now.saturating_sub(RECONCILE_SLACK));
            d
        };
        // The ops carry no expiry: each takes the key's when its chunk goes out.
        let mut ops: Vec<(OpKind, FwKey)> = d.deletes.iter().map(|k| (OpKind::Delete, *k)).collect();
        ops.extend(d.ensures.iter().map(|(k, _)| (OpKind::Ensure, *k)));
        if !ops.is_empty() {
            // With backpressure, off the control connection (it keeps serving events).
            let me = Arc::clone(self);
            tokio::spawn(async move {
                me.send_bulk(ops).await;
            });
        }
        if d.missing + d.unknown + d.longer > 0 {
            self.conditions.set(
                condition_kind::FW_DRIFT,
                None,
                Some(serde_json::json!({"missing": d.missing, "unknown": d.unknown, "longer": d.longer})),
            );
        } else {
            self.conditions.clear(condition_kind::FW_DRIFT, None);
        }
        self.reconcile_served.fetch_max(asked, Relaxed);
        Ok(())
    }

    // ------------------------------------------------------------------------------------------
    // Tasks

    async fn wait_needed(&self) {
        loop {
            let n = self.wake.notified();
            tokio::pin!(n);
            n.as_mut().enable();
            if self.needed() {
                return;
            }
            n.await;
        }
    }

    /// The control connection: hello, seeding, apply, events, status and the reconcile.
    pub async fn run_control(self: Arc<Self>) -> anyhow::Result<()> {
        let Some(mut rx) = self.ctl_rx.lock().unwrap_or_else(|p| p.into_inner()).take() else {
            std::future::pending::<()>().await;
            return Ok(());
        };
        let mut backoff = self.tuning.reconnect.0;
        loop {
            self.wait_needed().await;
            let mut c = match Conn::connect(&self.tuning.socket, self.tuning.connect_timeout).await {
                Ok(c) => c,
                Err(e) => {
                    self.note_reachable(false);
                    tracing::debug!("helper: {e}");
                    self.fail_queued(&mut rx);
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(self.tuning.reconnect.1);
                    continue;
                }
            };
            match self.session(&mut c, &mut rx).await {
                Ok(()) => {}
                Err(e) if self.mismatch.load(Relaxed) => {
                    // edge-firewall.md §4: a version mismatch → the edge refuses to start (a
                    // broken install or an update half-way; the updater's readiness wait then
                    // rolls the update back). Exiting is how this critical task refuses. The
                    // reason is the one recorded first, even when the fast connection saw it and
                    // this session then failed otherwise.
                    self.fail_queued(&mut rx);
                    anyhow::bail!("{}", self.incompatible().unwrap_or_else(|| e.to_string()));
                }
                Err(e) => {
                    tracing::warn!("helper control connection: {e}");
                    self.state.rcu(|cur| {
                        let mut st = HelperState::clone(cur);
                        st.connected = false;
                        st
                    });
                    self.note_reachable(false);
                }
            }
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(self.tuning.reconnect.1);
            if self.state.load().connected {
                backoff = self.tuning.reconnect.0;
            }
        }
    }

    fn fail_queued(&self, rx: &mut mpsc::Receiver<CtlReq>) {
        while let Ok(r) = rx.try_recv() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort channel send; receiver may have dropped"
            )]
            let _ = r
                .reply
                .send(Err(ConnError::Io("the helper is unreachable".into())));
        }
    }

    async fn session(
        self: &Arc<Self>,
        c: &mut Conn,
        rx: &mut mpsc::Receiver<CtlReq>,
    ) -> Result<(), ConnError> {
        let me = Arc::clone(self);
        let mut on_event = move |f: Frame| me.handle_event(f);
        let hello: HelloResponse = c
            .request(
                kind::HELLO,
                &HelloRequest {
                    proto_version: PROTO_VERSION,
                    events: true,
                },
                self.tuning.request_timeout,
                &mut on_event,
            )
            .await?;
        if hello.proto_version != PROTO_VERSION {
            // The edge, helper and updater ship together (edge.md §14): a mismatch means a broken
            // install or an update half-way. The edge refuses to run (edge-firewall.md §4) and
            // reports it: the journal and an event in the spool (delivered once a compatible
            // edge runs; until then core sees only silence, see `logs::ingest`).
            return Err(ConnError::Invalid(self.note_mismatch(&hello, "control")));
        }
        self.state.store(Arc::new(HelperState {
            connected: true,
            rules_ok: hello.rules_ok,
            conditions: hello.conditions.clone(),
            local_dst: LocalNets::default(),
            pid: c.pid,
            helper_version: crate::diag::truncate(&hello.helper_version, 64),
        }));
        self.note_reachable(true);
        self.apply_conditions(&hello.conditions);
        self.note_fill(&hello.sets);
        if self.seeded.load(Relaxed) {
            // A reconnect: ops may have failed meanwhile, and a `rules_repaired` sent while
            // disconnected is lost; the reconcile finds and fixes both.
            self.reconcile_soon();
        } else {
            self.seed(c).await?;
            self.seeded.store(true, Relaxed);
            self.seed_done.notify_waiters();
            // The stored allows' replay, once the clock is synchronised, is asked for rather than
            // run here: it runs in turn with the allow changes ([`Self::wait_replay`]), and
            // reconciles again once done ([`Self::replay`]).
            let me = Arc::clone(self);
            tokio::spawn(async move {
                while !me.clock.synced() {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
                me.request_replay();
                me.reconcile_soon();
            });
            self.reconcile_soon();
        }
        let mut applied = false;
        let mut reconcile = tokio::time::interval(self.tuning.reconcile_every);
        reconcile.tick().await;
        loop {
            // Listening before `needed` is read: a config without the helper that takes over
            // while this turn sends its `apply` still ends the session at once.
            let wake = self.wake.notified();
            tokio::pin!(wake);
            wake.as_mut().enable();
            if !self.needed() {
                return Ok(());
            }
            let v = self.view.load_full();
            if v.active && !applied && !self.releasing.load(Relaxed) {
                let r: ApplyResponse = c
                    .request(kind::APPLY, &v.apply, self.tuning.apply_timeout, &mut on_event)
                    .await?;
                applied = true;
                self.state.rcu(|cur| {
                    let mut st = HelperState::clone(cur);
                    st.rules_ok = r.rules_ok;
                    st
                });
                self.apply_conditions(&r.conditions);
            }
            tokio::select! {
                req = rx.recv() => {
                    let Some(req) = req else { return Ok(()) };
                    let r: Result<serde_json::Value, ConnError> =
                        c.request(req.kind, &req.data, req.timeout, &mut on_event).await;
                    let io = matches!(r, Err(ConnError::Io(_)));
                    if let Ok(v) = &r && req.kind == kind::APPLY {
                        let a: ApplyResponse = serde_json::from_value(v.clone()).unwrap_or_default();
                        self.apply_conditions(&a.conditions);
                    }
                    #[expect(clippy::let_underscore_must_use, reason = "best-effort channel send; receiver may have dropped")]
                    let _ = req.reply.send(r.clone());
                    if io {
                        return r.map(|_| ());
                    }
                }
                f = c.read_frame() => {
                    let f = f?;
                    if f.id.is_none() {
                        self.handle_event(f);
                    }
                }
                _ = reconcile.tick() => {
                    self.reconcile_asked.fetch_add(1, Relaxed);
                    self.reconcile(c).await?;
                }
                // A pass that began after the request has served it already.
                _ = self.reconcile_now.notified() => {
                    if self.reconcile_due() {
                        self.reconcile(c).await?;
                    }
                }
                _ = self.apply_now.notified() => { applied = false; }
                _ = &mut wake => {}
            }
        }
    }

    /// The fast connection: coalesced `ensure` and `delete` batches, each op completed in
    /// [`Self::complete`]. It says `hello` first (without events) and is used only once the
    /// protocol version matches (edge-firewall.md §4).
    pub async fn run_fast(self: Arc<Self>) -> anyhow::Result<()> {
        let Some(mut rx) = self.fast_rx.lock().unwrap_or_else(|p| p.into_inner()).take() else {
            std::future::pending::<()>().await;
            return Ok(());
        };
        let mut held: VecDeque<Op> = VecDeque::new();
        let mut backoff = self.tuning.reconnect.0;
        // Ops failed since the last connection: the reconcile after a reconnect fixes them.
        let mut lost = false;
        // When a reconcile was last asked for on account of ops the full queue refused.
        let mut drop_reconcile: Option<tokio::time::Instant> = None;
        loop {
            if !self.needed() {
                lost |= self.fail_ops(&mut held, &mut rx) > 0;
                tokio::select! {
                    _ = self.wait_needed() => {}
                    op = rx.recv() => {
                        if let Some(op) = op {
                            self.complete(op, &OpResult::Unreachable);
                        }
                        continue;
                    }
                }
            }
            let mut ignore = |_f: Frame| {};
            let conn = match Conn::connect(&self.tuning.socket, self.tuning.connect_timeout).await {
                Ok(mut c) => {
                    let hello: Result<HelloResponse, ConnError> = c
                        .request(
                            kind::HELLO,
                            &HelloRequest {
                                proto_version: PROTO_VERSION,
                                events: false,
                            },
                            self.tuning.request_timeout,
                            &mut ignore,
                        )
                        .await;
                    match hello {
                        Ok(h) if h.proto_version == PROTO_VERSION => {
                            // Up before startup is told: a config that goes live on this
                            // `hello` finds the connection its answers' ops go out on.
                            self.fast_up.store(true, Relaxed);
                            if !self.fast_hello.swap(true, Relaxed) {
                                self.seed_done.notify_waiters();
                            }
                            Some(c)
                        }
                        Ok(h) => {
                            // Never an `ensure` to a helper speaking another protocol: the edge
                            // refuses to run, whichever connection sees it first (§4).
                            let reason = self.note_mismatch(&h, "fast");
                            self.fail_ops(&mut held, &mut rx);
                            anyhow::bail!("{reason}");
                        }
                        Err(_) => None,
                    }
                }
                Err(_) => None,
            };
            let Some(mut c) = conn else {
                self.note_reachable(false);
                lost |= self.fail_ops(&mut held, &mut rx) > 0;
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(self.tuning.reconnect.1);
                continue;
            };
            backoff = self.tuning.reconnect.0;
            if std::mem::take(&mut lost) {
                self.reconcile_soon();
            }
            loop {
                // Listening before `needed` is read: a config without the helper that takes
                // over just after the check still ends this turn.
                let wake = self.wake.notified();
                tokio::pin!(wake);
                wake.as_mut().enable();
                if !self.needed() {
                    break;
                }
                let first = match held.pop_front().or_else(|| rx.try_recv().ok()) {
                    Some(o) => o,
                    None => {
                        // The queue has drained: what it refused while full is compared now,
                        // or once the last such reconcile is `drop_reconcile_every` old.
                        let due = drop_reconcile.map(|at| at + self.tuning.drop_reconcile_every);
                        let wait = self.dropped.load(Relaxed)
                            && due.is_some_and(|d| d > tokio::time::Instant::now());
                        if !wait && self.dropped.swap(false, Relaxed) {
                            drop_reconcile = Some(tokio::time::Instant::now());
                            self.reconcile_soon();
                        }
                        let later = async {
                            match due {
                                Some(d) if wait => tokio::time::sleep_until(d).await,
                                _ => std::future::pending().await,
                            }
                        };
                        tokio::select! {
                            o = rx.recv() => match o { Some(o) => o, None => return Ok(()) },
                            _ = &mut wake => continue,
                            () = later => continue,
                        }
                    }
                };
                let k = first.kind;
                let mut batch = vec![first];
                while batch.len() < BATCH {
                    let next = match held.pop_front() {
                        Some(o) => Some(o),
                        None => rx.try_recv().ok(),
                    };
                    match next {
                        Some(o) if o.kind == k => batch.push(o),
                        Some(o) => {
                            held.push_front(o);
                            break;
                        }
                        None => break,
                    }
                }
                // An `ensure` with a deadline ([`Op::until`]) goes out with the whole seconds left
                // to it now, never more than it was queued with: however long it waited (behind a
                // batch whose acks were slow, for the queue, before it was queued, while the ops
                // before it were completed), the kernel's entry ends by then. One with less than a
                // second left isn't sent (it would put back, for a moment at least, an entry that
                // has ended): it fails. The clock is read again after any such failure, so what
                // the others go out with is reckoned just before they do.
                // A `delete` in the place of an expired `ensure` goes out only where nothing covers
                // its key now ([`Self::cleanup_needed`]).
                if k == OpKind::Delete {
                    let mut sent = Vec::with_capacity(batch.len());
                    for op in batch {
                        if op.cleanup && !self.cleanup_needed(&op) {
                            self.complete(op, &OpResult::Ok);
                        } else {
                            sent.push(op);
                        }
                    }
                    batch = sent;
                    if batch.is_empty() {
                        continue;
                    }
                }
                if k == OpKind::Ensure {
                    let (now_sent, after) = self.rebase(batch);
                    // What follows an expired `ensure` (its cleanup `delete` first) goes out after
                    // it, ahead of anything queued since.
                    for op in after.into_iter().rev() {
                        held.push_front(op);
                    }
                    batch = now_sent;
                    if batch.is_empty() {
                        continue;
                    }
                }
                let entries: Vec<_> = batch.iter().map(|o| o.key.entry(o.timeout_s)).collect();
                let r: Result<EnsureResponse, ConnError> = match k {
                    OpKind::Ensure => {
                        c.request(
                            kind::ENSURE,
                            &EnsureRequest { entries },
                            self.tuning.request_timeout,
                            &mut ignore,
                        )
                        .await
                    }
                    OpKind::Delete => {
                        c.request(
                            kind::DELETE,
                            &DeleteRequest { entries },
                            self.tuning.request_timeout,
                            &mut ignore,
                        )
                        .await
                    }
                };
                match r {
                    Ok(resp) => {
                        for (i, op) in batch.into_iter().enumerate() {
                            let res = match resp.failed.iter().find(|f| f.index == i) {
                                Some(f) => OpResult::Failed(crate::diag::truncate(&f.reason, 64)),
                                None => OpResult::Ok,
                            };
                            self.complete(op, &res);
                        }
                    }
                    Err(ConnError::Helper { code, .. }) => {
                        for op in batch {
                            self.complete(op, &OpResult::Failed(code.clone()));
                        }
                    }
                    Err(e) => {
                        self.fast_up.store(false, Relaxed);
                        for op in batch {
                            self.complete(op, &OpResult::Unreachable);
                        }
                        lost = true;
                        tracing::debug!("helper fast connection: {e}");
                        self.note_reachable(false);
                        break;
                    }
                }
            }
            self.fast_up.store(false, Relaxed);
        }
    }

    /// Fails every held and queued op (the helper isn't reachable or isn't needed); returns how
    /// many.
    fn fail_ops(&self, held: &mut VecDeque<Op>, rx: &mut mpsc::Receiver<Op>) -> usize {
        let mut n = 0usize;
        for op in held.drain(..) {
            self.complete(op, &OpResult::Unreachable);
            n += 1;
        }
        while let Ok(op) = rx.try_recv() {
            self.complete(op, &OpResult::Unreachable);
            n += 1;
        }
        n
    }

    /// The `ensure`s of a batch about to go out, each with the whole seconds left to its deadline
    /// ([`Op::until`], [`Op::deadline_ms`]) on the clock read last, up to the first with less than
    /// a second left, which fails (see [`Self::run_fast`]); the ops after it are handed back, to go
    /// out after it, with the `delete` that takes its place first (whether it goes out is decided
    /// when it would, [`Self::cleanup_needed`]). A deadline `until` (in [`Self::now_s`] seconds) lasts
    /// to the end of the second before it: an `ensure` sent in the second its timeout was worked
    /// out goes with that timeout, one sent seconds later with as many less.
    fn rebase(&self, mut batch: Vec<Op>) -> (Vec<Op>, VecDeque<Op>) {
        let mut after: VecDeque<Op> = VecDeque::new();
        loop {
            let now = self.mono_ms();
            let left = |op: &Op| {
                if op.deadline_ms > 0 {
                    Some(op.deadline_ms.saturating_sub(now) / 1000)
                } else {
                    (op.until > 0).then(|| op.until.saturating_mul(1000).saturating_sub(now + 1) / 1000)
                }
            };
            let Some(i) = batch.iter().position(|op| left(op).is_some_and(|t| t < 1)) else {
                for op in &mut batch {
                    if let Some(t) = left(op) {
                        op.timeout_s = op.timeout_s.min(u32::try_from(t).unwrap_or(u32::MAX));
                    }
                }
                return (batch, after);
            };
            let mut tail = batch.split_off(i);
            let expired = tail.remove(0);
            let (k, until) = (expired.key, expired.until);
            self.complete(expired, &OpResult::Failed("expired before it was sent".into()));
            for op in tail.into_iter().rev() {
                after.push_front(op);
            }
            // In its place, ahead of every op queued after it: a `delete`, whether it goes out
            // decided when it would, once the ops before it have been answered.
            let mut delete = Self::op(OpKind::Delete, k, 1, None);
            delete.cleanup = true;
            delete.until = until;
            after.push_front(delete);
            // The clock is read again: completing the expired one can have waited.
        }
    }

    /// Whether the `delete` that took the place of an `ensure` that expired in the queue
    /// ([`Self::rebase`], `op.until` that `ensure`'s expiry) goes out, decided when it would: after
    /// every op queued before it has been answered (a DNS answer's `ensure` for the key acked just
    /// before it included), and ahead of every op queued after it. Under the shadow lock. The key
    /// keeps its kernel entry where something still covers it: a live DNS permission, or a newer
    /// write of its allow (a later change queued its own `ensure`). Otherwise the `delete` goes
    /// out, and the expired write's allow, which the map rounded up to the second, ends with it
    /// there too: nothing that covers the key would otherwise be left to replace the kernel's
    /// longer entry.
    fn cleanup_needed(&self, op: &Op) -> bool {
        let now = self.now_s();
        let mut sh = self.shadow();
        let Some(e) = sh.get(&op.key).copied() else {
            return true;
        };
        let dns = e.dns_exp > now;
        let newer = e.allow_exp > now && e.allow_exp != op.until;
        if dns || newer {
            return false;
        }
        sh.remove(&op.key);
        true
    }

    /// Prunes the shadow map and keeps `helper_unreachable` current.
    pub async fn run_maintenance(self: Arc<Self>, neighbours: Arc<Neighbours>) -> anyhow::Result<()> {
        let mut events = neighbours.subscribe();
        // Startup (or a supervisor restart) can happen after a neighbour moved. Such
        // events precede this subscription and produce no Lagged notification.
        self.neighbour_catch_up(&neighbours.snapshot());
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        let mut last_prune = Instant::now();
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                e = events.recv() => match e {
                    Ok(ev) => {
                        #[cfg(feature = "testkit")]
                        {
                            let mut held = self.hold_events.subscribe();
                            let _released = held.wait_for(|h| !*h).await;
                        }
                        self.neighbour_event(ev);
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        tracing::warn!("{n} neighbour events missed: reconciling with the neighbour table");
                        self.neighbour_catch_up(&neighbours.snapshot());
                    }
                    Err(_) => events = neighbours.subscribe(),
                }
            }
            if self.needed() && !self.state.load().connected {
                self.note_reachable(false);
            }
            self.retry_short_replay();
            if last_prune.elapsed() >= Duration::from_secs(30) {
                last_prune = Instant::now();
                self.prune();
            }
        }
    }

    /// Drops entries that lapsed more than the reconcile's 5 s tolerance ago (edge-firewall.md
    /// §3): the kernel's whole-second timeout outlives the shadow map's expiry a little, so a
    /// reconcile right after must still know the entry or it would delete it as unknown.
    fn prune(&self) {
        let now = self.now_s();
        self.shadow().prune(now.saturating_sub(RECONCILE_SLACK));
    }

    /// The heartbeat's helper fields: `status` (rejects growth, set fill, conditions).
    pub async fn snapshot(&self) -> HelperSnapshot {
        if !self.needed() {
            return HelperSnapshot::default();
        }
        let r = self
            .control(
                kind::STATUS,
                serde_json::json!({}),
                self.tuning.request_timeout.min(Duration::from_secs(2)),
            )
            .await;
        let st = self.state.load_full();
        let mut fw = None;
        if let Ok(v) = r
            && let Ok(s) = serde_json::from_value::<StatusResponse>(v)
        {
            let rj = self.rejects.fetch_add(s.rejects, Relaxed) + s.rejects;
            let mrj = self.mon_rejects.fetch_add(s.mon_rejects, Relaxed) + s.mon_rejects;
            self.apply_conditions(&s.conditions);
            self.note_fill(&s.sets);
            // From the state as it is now: `st` predates the conditions just applied.
            self.state.rcu(|cur| {
                let mut st2 = HelperState::clone(cur);
                st2.rules_ok = s.rules_ok;
                st2
            });
            fw = Some(FwStats {
                entries: s.sets.iter().map(|x| x.entries).sum(),
                max: s.sets.iter().map(|x| x.max).sum(),
                rejects: rj,
                mon_rejects: mrj,
            });
        }
        let pid = st.pid;
        HelperSnapshot {
            pid,
            cpu_ms: pid.and_then(|p| crate::sysinfo::cpu_ms(Some(p))),
            rss: pid.and_then(|p| crate::sysinfo::rss(Some(p))),
            fw,
        }
    }
}

/// What a reconcile found, and the ops that put the kernel right.
#[derive(Debug, Default, PartialEq, Eq)]
struct Diff {
    missing: u64,
    unknown: u64,
    longer: u64,
    ensures: Vec<(FwKey, u32)>,
    deletes: Vec<FwKey>,
    /// The keys counted in `missing`.
    short: Vec<FwKey>,
}

/// Compares a dump of the timed sets (`kernel`: remaining timeouts at `now`) with the shadow map
/// (edge-firewall.md §3 "Reconcile"). Keys changed at or after `start` (the first dump request)
/// and keys an answer waits on don't count, nor differences within [`RECONCILE_SLACK`] either
/// way: a kernel entry the shadow map let lapse at most that long ago isn't unknown (whole-second
/// timeouts and the add's latency make the kernel's outlive the shadow map's by up to a second,
/// and an entry can lapse during the dump), and one the shadow map holds for at most that much
/// longer isn't missing.
fn reconcile_diff(
    sh: &Shadow,
    kernel: &[(SetId, Vec<(FwKey, u32)>)],
    now: u64,
    start: u64,
    inflight: &std::collections::HashSet<FwKey>,
) -> Diff {
    let mut d = Diff::default();
    let recent = |e: &shadow::Entry| u64::from(e.changed) >= start;
    for (set, entries) in kernel {
        let held: HashMap<FwKey, u32> = entries.iter().copied().collect();
        for (k, t) in entries {
            if inflight.contains(k) {
                continue;
            }
            match sh.get(k) {
                Some(e) if recent(e) => {}
                Some(e) if e.exp() > now => {
                    let k_exp = now + u64::from(*t);
                    if *t != 0 && k_exp > e.exp() + RECONCILE_SLACK {
                        d.longer += 1;
                        d.ensures.push((*k, timeout_s((e.exp() - now).max(1))));
                    }
                }
                // Lapsed in the shadow map moments ago: the kernel's whole-second timeout
                // outlives it a little.
                Some(e)
                    if *t != 0
                        && e.exp() + RECONCILE_SLACK > now
                        && now + u64::from(*t) <= e.exp() + RECONCILE_SLACK => {}
                _ => {
                    d.unknown += 1;
                    d.deletes.push(*k);
                }
            }
        }
        for (k, exp) in sh.live_keys(*set, now) {
            if inflight.contains(&k) || sh.get(&k).is_some_and(recent) {
                continue;
            }
            let missing = match held.get(&k) {
                // About to lapse in the shadow map too: the kernel let it go a little earlier.
                None => exp > now + RECONCILE_SLACK,
                Some(t) => *t != 0 && now + u64::from(*t) + RECONCILE_SLACK < exp,
            };
            if missing {
                d.missing += 1;
                d.ensures.push((k, timeout_s((exp - now).max(1))));
                d.short.push(k);
            }
        }
    }
    d
}

impl View {
    /// `ack_wait_ms` (edge-firewall.md §3), bounded.
    fn ack_wait(&self) -> u32 {
        self.ack_wait_ms.clamp(1, 5000)
    }
}

/// The data path's firewall ensure point.
pub struct FwHook(pub Arc<FwClient>);

#[async_trait]
impl FirewallEnsure for FwHook {
    async fn ensure(&self, req: &FwRequest<'_>) -> FwOutcome {
        self.0.ensure(req).await
    }
    fn enabled(&self) -> bool {
        self.0.needed()
    }
}

/// The foundation's helper hooks.
pub struct FwHelperHooks(pub Arc<FwClient>);

#[async_trait]
impl HelperProbe for FwHelperHooks {
    async fn snapshot(&self) -> HelperSnapshot {
        self.0.snapshot().await
    }
}

impl FwHelperHooks {
    /// Startup step 2 for `config`: seeded, not yet (temporary), or [`HelperIncompatible`].
    pub async fn seed_config(&self, config: &EdgeConfig) -> anyhow::Result<()> {
        let mut v = View::of(config);
        v.active = false;
        self.0.view.store(Arc::new(v));
        self.0.set_needed(true);
        match self.0.wait_seeded().await {
            Seeding::Seeded => Ok(()),
            Seeding::Pending => anyhow::bail!("the helper didn't answer in time; seeding when it does"),
            Seeding::Incompatible(reason) => Err(HelperIncompatible(reason).into()),
        }
    }
}

#[async_trait]
impl HelperSeed for FwHelperHooks {
    async fn seed(&self, _edge: &Edge, config: &EdgeConfig) -> anyhow::Result<()> {
        self.seed_config(config).await
    }
}

/// The `helper` firmware self-check (edge-unifi.md §1): the helper answers `hello` with
/// `rules_ok`.
pub struct HelperCheck(pub Arc<FwClient>);

#[async_trait]
impl SelfCheck for HelperCheck {
    fn name(&self) -> &'static str {
        "helper"
    }
    fn applies(&self, _edge: &Edge) -> bool {
        self.0.needed()
    }
    async fn passes(&self, _edge: &Edge) -> bool {
        let st = self.0.state.load();
        st.connected && st.rules_ok
    }
}

/// The `redirect` self-check (edge-unifi.md §1): the port-53 redirect is present.
pub struct RedirectSelfCheck(pub Arc<FwClient>);

#[async_trait]
impl SelfCheck for RedirectSelfCheck {
    fn name(&self) -> &'static str {
        "redirect"
    }
    fn applies(&self, _edge: &Edge) -> bool {
        self.0.needed() && self.0.view.load().redirect
    }
    async fn passes(&self, _edge: &Edge) -> bool {
        let st = self.0.state.load();
        st.connected && st.conditions.redirect_missing.is_empty()
    }
}

/// An ipset timeout of `secs`, capped at [`MAX_TIMEOUT_S`].
fn timeout_s(secs: u64) -> u32 {
    u32::try_from(secs).map_or(MAX_TIMEOUT_S, |s| s.min(MAX_TIMEOUT_S))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    use bytes::Bytes;
    use futures_util::{SinkExt, StreamExt};
    use picket_api::helper::{DumpRequest, HelloRequest};
    use tokio::net::UnixListener;
    use tokio_util::codec::{Framed, LengthDelimitedCodec};

    use crate::dns::FwAddr;
    use crate::dns::profiles::DeviceKey;
    use picket_api::edge_config::ProfileFirewall;

    mod confirm;

    /// What the fake helper does and saw.
    #[derive(Default)]
    struct FakeState {
        delay: Duration,
        /// The protocol version it answers `hello` with (0: this edge's).
        proto: u32,
        /// The version it answers a `hello` without events (the fast connection) with, when set.
        fast_proto: Option<u32>,
        /// `hello`s answered.
        hellos: usize,
        /// Hold every `dump` until notified.
        pause_dump: Option<Arc<Notify>>,
        /// Hold the fast connection's `hello` until notified.
        pause_fast_hello: Option<Arc<Notify>>,
        /// `dump` pages per set name.
        dump: HashMap<String, Vec<picket_api::helper::SetEntry>>,
        ensured: Vec<picket_api::helper::SetEntry>,
        deleted: Vec<picket_api::helper::SetEntry>,
        /// Every ensure (true) and delete (false) entry, in the order the helper applied them.
        log: Vec<(bool, picket_api::helper::SetEntry)>,
        /// Entries from these sources fail (`set_full`).
        fail_src: Vec<IpAddr>,
        /// Entries to these destinations fail, each with its reason.
        fail_dst: Vec<(IpAddr, String)>,
        /// Hold the next ensure's acknowledgement after recording the installed entries.
        pause_ensure: Option<Arc<Notify>>,
        dumps: usize,
        /// `dump`s held by `pause_dump` so far.
        dumps_held: usize,
        /// Every `apply`, in the order the helper got them.
        applies: Vec<ApplyRequest>,
        /// Hold the next `apply`'s response until notified (it is recorded first).
        pause_apply: Option<Arc<Notify>>,
        /// An `apply` without interfaces is answered `ok: false`.
        refuse_empty_apply: bool,
        /// Connections that ended.
        closed: usize,
        /// Connections that said `hello` with events.
        events: Vec<mpsc::UnboundedSender<Frame>>,
    }

    /// A fake helper: answers `hello`, `dump` (the configured entries, paged), `apply` and
    /// `status`; `ensure` after `delay`, failing entries whose destination is 9.9.9.9 with
    /// `set_full`. Records what it got and can push events and be restarted.
    struct Fake {
        path: std::path::PathBuf,
        _dir: tempfile::TempDir,
        ensures: Arc<AtomicUsize>,
        entries: Arc<AtomicUsize>,
        st: Arc<Mutex<FakeState>>,
        tasks: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    }

    impl Fake {
        fn st(&self) -> std::sync::MutexGuard<'_, FakeState> {
            self.st.lock().unwrap()
        }
        /// Sends an event on every connection that asked for them.
        fn event(&self, kind_: &str, data: serde_json::Value) {
            let f = Frame {
                kind: kind_.into(),
                id: None,
                data,
            };
            self.st().events.retain(|tx| tx.send(f.clone()).is_ok());
        }
        /// Stops serving: the socket goes away and every connection closes.
        fn stop(&self) {
            for t in self.tasks.lock().unwrap().drain(..) {
                t.abort();
            }
            self.st().events.clear();
            #[expect(clippy::let_underscore_must_use, reason = "best-effort test fixture cleanup")]
            let _ = std::fs::remove_file(&self.path);
        }
        /// Serves again at the same path.
        fn restart(&self) {
            self.stop();
            serve_fake(&self.path, &self.st, &self.ensures, &self.entries, &self.tasks);
        }
    }

    impl Drop for Fake {
        fn drop(&mut self) {
            for t in self.tasks.lock().unwrap().drain(..) {
                t.abort();
            }
        }
    }

    fn serve_fake(
        path: &std::path::Path,
        st: &Arc<Mutex<FakeState>>,
        ensures: &Arc<AtomicUsize>,
        entries: &Arc<AtomicUsize>,
        tasks: &Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    ) {
        let l = UnixListener::bind(path).unwrap();
        let (st, e1, e2, t2) = (
            Arc::clone(st),
            Arc::clone(ensures),
            Arc::clone(entries),
            Arc::clone(tasks),
        );
        let accept = tokio::spawn(async move {
            while let Ok((s, _)) = l.accept().await {
                let (st, e1, e2) = (Arc::clone(&st), Arc::clone(&e1), Arc::clone(&e2));
                let conn = tokio::spawn(async move {
                    let mut io = Framed::new(s, LengthDelimitedCodec::new());
                    let (etx, mut erx) = mpsc::unbounded_channel::<Frame>();
                    loop {
                        let b = tokio::select! {
                            b = io.next() => match b {
                                Some(Ok(b)) => b,
                                _ => {
                                    st.lock().unwrap().closed += 1;
                                    return;
                                }
                            },
                            ev = erx.recv() => {
                                let Some(ev) = ev else { continue };
                                if io.send(Bytes::from(serde_json::to_vec(&ev).unwrap())).await.is_err() {
                                    return;
                                }
                                continue;
                            }
                        };
                        let f: Frame = serde_json::from_slice(&b).unwrap();
                        let data = match f.kind.as_str() {
                            kind::HELLO => {
                                let r: HelloRequest = f.parse_data().unwrap();
                                let pause = st.lock().unwrap().pause_fast_hello.clone();
                                if let (false, Some(p)) = (r.events, pause) {
                                    p.notified().await;
                                }
                                let mut g = st.lock().unwrap();
                                g.hellos += 1;
                                if r.events {
                                    g.events.push(etx.clone());
                                }
                                let proto = if g.proto == 0 { PROTO_VERSION } else { g.proto };
                                let proto = if r.events {
                                    proto
                                } else {
                                    g.fast_proto.unwrap_or(proto)
                                };
                                serde_json::json!({"proto_version": proto, "rules_ok": true, "helper_version": "0.0.9"})
                            }
                            kind::DUMP => {
                                let pause = st.lock().unwrap().pause_dump.clone();
                                if let Some(p) = pause {
                                    st.lock().unwrap().dumps_held += 1;
                                    p.notified().await;
                                }
                                let r: DumpRequest = f.parse_data().unwrap();
                                let mut g = st.lock().unwrap();
                                g.dumps += 1;
                                let all = g.dump.get(&r.set).cloned().unwrap_or_default();
                                let from: usize = r.cursor.as_deref().map_or(0, |c| c.parse().unwrap());
                                let to = (from + r.limit as usize).min(all.len());
                                let next = (to < all.len()).then(|| to.to_string());
                                serde_json::json!({"entries": all[from..to], "next_cursor": next})
                            }
                            kind::APPLY => {
                                let r: ApplyRequest = f.parse_data().unwrap();
                                let (pause, ok) = {
                                    let mut g = st.lock().unwrap();
                                    let ok = !(g.refuse_empty_apply && r.interfaces.is_empty());
                                    g.applies.push(r);
                                    (g.pause_apply.take(), ok)
                                };
                                if let Some(p) = pause {
                                    p.notified().await;
                                }
                                serde_json::json!({"ok": ok, "rules_ok": true})
                            }
                            kind::STATUS => serde_json::json!({"rules_ok": true, "rejects": 2}),
                            kind::ENSURE | kind::DELETE => {
                                let r: EnsureRequest = f.parse_data().unwrap();
                                let (delay, fail_src, fail_dst, pause) = {
                                    let mut g = st.lock().unwrap();
                                    let is_e = f.kind == kind::ENSURE;
                                    g.log.extend(r.entries.iter().cloned().map(|e| (is_e, e)));
                                    if f.kind == kind::ENSURE {
                                        g.ensured.extend(r.entries.iter().cloned());
                                    } else {
                                        g.deleted.extend(r.entries.iter().cloned());
                                    }
                                    let pause = if is_e { g.pause_ensure.take() } else { None };
                                    (g.delay, g.fail_src.clone(), g.fail_dst.clone(), pause)
                                };
                                if f.kind == kind::ENSURE {
                                    e1.fetch_add(1, Relaxed);
                                    e2.fetch_add(r.entries.len(), Relaxed);
                                }
                                if let Some(pause) = pause {
                                    pause.notified().await;
                                }
                                tokio::time::sleep(delay).await;
                                let failed: Vec<serde_json::Value> = r
                                    .entries
                                    .iter()
                                    .enumerate()
                                    .filter_map(|(i, e)| {
                                        let reason = if e.dst == "9.9.9.9".parse::<IpAddr>().unwrap()
                                            || e.src.is_some_and(|s| fail_src.contains(&s))
                                        {
                                            Some("set_full")
                                        } else {
                                            fail_dst
                                                .iter()
                                                .find(|(d, _)| *d == e.dst)
                                                .map(|(_, r)| r.as_str())
                                        };
                                        reason.map(|r| serde_json::json!({"index": i, "reason": r}))
                                    })
                                    .collect();
                                serde_json::json!({"ok": failed.is_empty(), "failed": failed})
                            }
                            _ => serde_json::json!({}),
                        };
                        let out = Frame {
                            kind: f.kind.clone(),
                            id: f.id,
                            data,
                        };
                        if io
                            .send(Bytes::from(serde_json::to_vec(&out).unwrap()))
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                });
                t2.lock().unwrap().push(conn);
            }
        });
        tasks.lock().unwrap().push(accept);
    }

    fn fake(delay: Duration) -> Fake {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("h.sock");
        let f = Fake {
            path,
            _dir: dir,
            ensures: Arc::new(AtomicUsize::new(0)),
            entries: Arc::new(AtomicUsize::new(0)),
            st: Arc::new(Mutex::new(FakeState {
                delay,
                ..FakeState::default()
            })),
            tasks: Arc::new(Mutex::new(Vec::new())),
        };
        serve_fake(&f.path, &f.st, &f.ensures, &f.entries, &f.tasks);
        f
    }

    fn client(path: &std::path::Path) -> Arc<FwClient> {
        client_h(path).0
    }

    /// A client and its control task (to see it end).
    fn client_h(path: &std::path::Path) -> (Arc<FwClient>, tokio::task::JoinHandle<anyhow::Result<()>>) {
        client_t(path, |_| {})
    }

    /// A client with its tuning adjusted, and its control task.
    fn client_t(
        path: &std::path::Path,
        adjust: impl FnOnce(&mut FwTuning),
    ) -> (Arc<FwClient>, tokio::task::JoinHandle<anyhow::Result<()>>) {
        let w = client_w(path, adjust);
        (w.c, w.ctl)
    }

    /// A client, both its tasks and what it logs.
    struct Wired {
        c: Arc<FwClient>,
        ctl: tokio::task::JoinHandle<anyhow::Result<()>>,
        fast: tokio::task::JoinHandle<anyhow::Result<()>>,
        logs: crate::logs::ProducerRx,
    }

    impl Wired {
        /// The `helper_protocol_mismatch` events logged so far.
        fn mismatch_events(&mut self) -> Vec<serde_json::Value> {
            let mut out = Vec::new();
            while let Ok(e) = self.logs.rx.try_recv() {
                let v: serde_json::Value = serde_json::from_str(&e.line).unwrap();
                if v["kind"] == event_kind::HELPER_PROTOCOL_MISMATCH {
                    out.push(v);
                }
            }
            out
        }
    }

    fn client_w(path: &std::path::Path, adjust: impl FnOnce(&mut FwTuning)) -> Wired {
        let (logs, rx) = LogProducer::new("b".into(), Arc::default());
        let d = tempfile::tempdir().unwrap();
        let mut tuning = FwTuning {
            socket: path.to_path_buf(),
            reconnect: (Duration::from_millis(20), Duration::from_millis(100)),
            seed_wait: Duration::from_millis(500),
            ..FwTuning::default()
        };
        adjust(&mut tuning);
        let c = FwClient::new(
            tuning,
            Neighbours::new(),
            Interfaces::new(),
            Conditions::new(logs.clone()),
            logs.clone(),
            Clock::fixed(true),
            AllowsStore::load(&d.keep().join("allows.json"), logs),
        );
        let ctl = tokio::spawn(Arc::clone(&c).run_control());
        let fast = tokio::spawn(Arc::clone(&c).run_fast());
        Wired {
            c,
            ctl,
            fast,
            logs: rx,
        }
    }

    fn cfg(ack_wait_ms: u32) -> EdgeConfig {
        serde_json::from_value(serde_json::json!({
            "firewall": {"interfaces": [{"name": "br0", "mode": "enforce"}], "ack_wait_ms": ack_wait_ms},
        }))
        .unwrap()
    }

    async fn ensure(c: &FwClient, fw: &ProfileFirewall, dst: &str, ttl: u32) -> FwOutcome {
        let dev = DeviceKey::Addr("192.168.1.10".parse().unwrap());
        let addrs = [FwAddr {
            ip: dst.parse().unwrap(),
            client_ttl: ttl,
        }];
        c.ensure(&FwRequest {
            client: "192.168.1.10".parse().unwrap(),
            device: &dev,
            profile: "p",
            firewall: fw,
            addrs: &addrs,
        })
        .await
    }

    async fn ensure_mac(c: &FwClient, client: IpAddr, mac: Mac, dst: IpAddr, ttl: u32) -> FwOutcome {
        let device = DeviceKey::Mac(mac);
        let firewall = ProfileFirewall::default();
        let addrs = [FwAddr {
            ip: dst,
            client_ttl: ttl,
        }];
        c.ensure(&FwRequest {
            client,
            device: &device,
            profile: "p",
            firewall: &firewall,
            addrs: &addrs,
        })
        .await
    }

    #[tokio::test]
    async fn first_discovery_adopts_seeded_dns_access_and_a_later_move_revokes_it() {
        for catch_up in [false, true] {
            let f = fake(Duration::ZERO);
            let k = pkey("192.168.1.50", "100.100.100.100");
            f.st().dump.insert(sets::PICKET4.into(), vec![k.entry(300)]);
            let c = client(&f.path);
            ready(&c).await;
            let before = c.live_exp(&k).unwrap();
            assert_eq!(c.shadow().get(&k).unwrap().dns_owner, None);
            let (a, b) = ([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]);
            let ip = k.src.unwrap();
            c.neighbours.replace(&[(ip, a)]);
            if catch_up {
                c.neighbour_catch_up(&c.neighbours.snapshot());
            } else {
                c.neighbour_event(NeighbourEvent::Gained { mac: a, ip });
            }
            assert_eq!(
                c.live_exp(&k),
                Some(before),
                "first discovery must keep cached DNS access"
            );
            assert_eq!(
                c.shadow().get(&k).unwrap().dns_owner,
                Some(owner_of(&crate::neighbours::format_mac(&a)))
            );
            c.neighbours.replace(&[(ip, b)]);
            c.neighbour_catch_up(&c.neighbours.snapshot());
            assert!(
                c.live_exp(&k).is_none(),
                "a different device must not inherit seeded access"
            );
        }
    }

    #[tokio::test]
    async fn admitted_dns_access_survives_a_full_backfill_table() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let mac = [0x02, 0, 0, 0, 0, 1];
        let k = pkey("192.168.1.50", "100.100.100.100");
        c.neighbours.replace(&[(k.src.unwrap(), mac)]);
        {
            let now = c.now_s();
            let mut sh = c.shadow();
            for i in 0..shadow::MAX_GRANTS_PER_DEVICE as u32 {
                assert!(sh.grant(mac, SetId::P4, ip4(0x0a00_0000 + i), now + 600));
            }
            assert!(!sh.grant(mac, k.set, k.dst, now + 600));
        }
        assert!(!ensure_mac(&c, k.src.unwrap(), mac, k.dst, 300).await.servfail());
        let before = c.live_exp(&k).unwrap();
        assert!(c.shadow().grant_exp(&mac, k.set, k.dst, c.now_s()).is_none());
        c.neighbour_catch_up(&c.neighbours.snapshot());
        assert_eq!(c.live_exp(&k), Some(before));
        assert!(!f.st().deleted.iter().any(|e| e.src == k.src && e.dst == k.dst));
    }

    #[tokio::test]
    async fn a_pending_dns_ack_cannot_reopen_a_previous_devices_access() {
        for cleanup in 0..3 {
            for fresh_request in [false, true] {
                let f = fake(Duration::ZERO);
                let c = client(&f.path);
                ready(&c).await;
                let (a, b) = ([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]);
                let k = pkey("192.168.1.50", "100.100.100.100");
                let ip = k.src.unwrap();
                c.neighbours.replace(&[(ip, a)]);
                let pause = Arc::new(Notify::new());
                f.st().pause_ensure = Some(Arc::clone(&pause));
                let (old, new) = tokio::join!(ensure_mac(&c, ip, a, k.dst, 600), async {
                    assert!(until(Duration::from_secs(5), || !ops_on(&f, &k).is_empty()).await);
                    assert!(
                        c.shadow().get(&k).is_none(),
                        "the helper has installed the still-pending key"
                    );
                    c.neighbours.replace(&[(ip, b)]);
                    match cleanup {
                        1 => c.neighbour_event(NeighbourEvent::Gained { mac: b, ip }),
                        2 => c.neighbour_catch_up(&c.neighbours.snapshot()),
                        _ => {} // completion must also detect a move not yet processed
                    }
                    if fresh_request {
                        let (new, ()) = tokio::join!(ensure_mac(&c, ip, b, k.dst, 1), async {
                            let owner = Some(owner_of(&crate::neighbours::format_mac(&b)));
                            assert!(
                                until(Duration::from_secs(5), || c
                                    .inflight()
                                    .get(&k)
                                    .is_some_and(|f| f.dns_owner == owner && !f.revoked))
                                .await
                            );
                            pause.notify_one();
                        });
                        Some(new)
                    } else {
                        pause.notify_one();
                        None
                    }
                });
                if let Some(new) = new {
                    assert!(old.servfail(), "A's waiter must not accept B's success");
                    assert!(!new.servfail() && !new.late);
                    let e = *c.shadow().get(&k).unwrap();
                    let owner_b = owner_of(&crate::neighbours::format_mac(&b));
                    assert_eq!(e.owner, owner_b, "charge the completed key to B");
                    assert_eq!(c.shadow().share_of(owner_b, k.set), 1);
                    assert_eq!(c.shadow().pending_of(owner_b, k.set), 0);
                    assert_eq!(
                        c.shadow()
                            .share_of(owner_of(&crate::neighbours::format_mac(&a)), k.set),
                        0
                    );
                    assert_eq!(e.dns_owner, Some(owner_of(&crate::neighbours::format_mac(&b))));
                    assert!(
                        e.dns_exp < c.now_s() + 300,
                        "B must not inherit A's longer expiry"
                    );
                    assert!(
                        until(Duration::from_secs(5), || ops_on(&f, &k)
                            .last()
                            .is_some_and(|(ensure, secs)| *ensure && *secs < 300))
                        .await
                    );
                } else {
                    assert!(
                        old.servfail(),
                        "a stale answer must retry under the current device's policy"
                    );
                    assert!(c.live_exp(&k).is_none());
                    assert!(
                        until(Duration::from_secs(5), || ops_on(&f, &k)
                            .last()
                            .is_some_and(|(ensure, _)| !ensure))
                        .await
                    );
                }
                assert!(c.inflight().get(&k).is_none());
                assert_eq!(
                    c.shadow()
                        .pending_of(owner_of(&crate::neighbours::format_mac(&a)), k.set),
                    0
                );
            }
        }
    }

    #[test]
    fn a_refused_correction_reports_failure_to_its_waiters() {
        let d = tempfile::tempdir().unwrap();
        let (logs, _rx) = LogProducer::new("b".into(), Arc::default());
        let c = FwClient::new(
            FwTuning::default(),
            Neighbours::new(),
            Interfaces::new(),
            Conditions::new(logs.clone()),
            logs.clone(),
            Clock::fixed(true),
            AllowsStore::load(&d.path().join("allows.json"), logs),
        );
        drop(c.fast_rx.lock().unwrap().take()); // a correction cannot be accepted
        let k = pkey("192.168.1.50", "100.100.100.100");
        let exp = c.now_s() + 600;
        let (tx, rx) = watch::channel(None);
        c.shadow().reserve(7, k.set);
        c.inflight().insert(
            k,
            Flight {
                tx,
                want: exp,
                dns_owner: None,
                revoked: false,
                correct: true,
                owner: 7,
                reserved: true,
                generation: 0,
                seen: None,
                undercut: false,
            },
        );
        let mut op = FwClient::op(OpKind::Ensure, k, 600, None);
        op.record = Some(Record {
            dns_exp: exp,
            dns_owner: None,
            owner: 7,
            sent_exp: exp,
            reserved: true,
        });
        c.complete(op, &OpResult::Ok);
        assert_eq!(rx.borrow().as_ref().unwrap().result, OpResult::Unreachable);
        assert!(c.shadow().get(&k).unwrap().unconfirmed);
        assert_eq!(c.shadow().pending_of(7, k.set), 0);
    }

    /// An allow's ensure queued before a flight, acked while the move's correction is pending,
    /// confirms the re-created entry; the new owner's answer still waits for the correction
    /// instead of taking the confirmed-entry fast path ahead of the move's delete.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_early_allow_ack_does_not_let_an_answer_skip_a_pending_correction() {
        let d = tempfile::tempdir().unwrap();
        let (logs, _rx) = LogProducer::new("b".into(), Arc::default());
        let c = FwClient::new(
            FwTuning::default(),
            Neighbours::new(),
            Interfaces::new(),
            Conditions::new(logs.clone()),
            logs.clone(),
            Clock::fixed(true),
            AllowsStore::load(&d.path().join("allows.json"), logs),
        );
        c.set_needed(true);
        c.view.store(Arc::new(View {
            ack_wait_ms: 3000,
            ..View::default()
        }));
        let mut rx = c.fast_rx.lock().unwrap().take().unwrap();
        let (a, b) = ([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]);
        let k = pkey("192.168.1.50", "100.100.100.100");
        let ip = k.src.unwrap();
        c.neighbours.replace(&[(ip, a)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: a, ip });
        let now = c.now_s();
        let (oa, ob) = (owner_of_mac(&a), owner_of_mac(&b));
        // A's IP allow leaves the key unconfirmed behind an ensure without a record.
        {
            let mut sh = c.shadow();
            sh.upsert(k, 0, Some(now + 3600), oa, now);
            sh.unconfirm(&k);
        }
        c.fast_tx
            .try_send(FwClient::op(OpKind::Ensure, k, 3600, None))
            .unwrap();
        // A's answer joins as a flight.
        let c2 = Arc::clone(&c);
        let a_ans = tokio::spawn(async move { ensure_mac(&c2, ip, a, k.dst, 600).await });
        assert!(until(Duration::from_secs(5), || c.inflight().contains_key(&k)).await);
        // The address moves to B: the flight needs a correction, A's entry goes.
        c.neighbours.replace(&[(ip, b)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: b, ip });
        assert!(c.inflight().get(&k).unwrap().correct);
        assert!(c.shadow().get(&k).is_none());
        // B's IP allow re-creates the entry.
        {
            let now = c.now_s();
            let mut sh = c.shadow();
            sh.upsert(k, 0, Some(now + 3600), ob, now);
            sh.unconfirm(&k);
        }
        c.fast_tx
            .try_send(FwClient::op(OpKind::Ensure, k, 3600, None))
            .unwrap();
        // A's allow ensure is acked first and confirms B's entry.
        let e0 = rx.recv().await.unwrap();
        assert!(e0.record.is_none());
        c.complete(e0, &OpResult::Ok);
        assert!(!c.shadow().get(&k).unwrap().unconfirmed);
        assert!(c.inflight().get(&k).is_some_and(|f| f.correct));
        let c3 = Arc::clone(&c);
        let b_ans = tokio::spawn(async move { ensure_mac(&c3, ip, b, k.dst, 60).await });
        // B reached the decision and joined the flight (A's waiter and B's) instead of answering.
        assert!(
            until(Duration::from_secs(5), || {
                c.inflight().get(&k).is_some_and(|f| f.tx.receiver_count() >= 2)
            })
            .await,
            "B joins the flight"
        );
        assert!(!b_ans.is_finished(), "B waits for the correction");
        // The helper applies the rest in order; B is answered once its key is back.
        let mut kernel = true;
        for _ in 0..10 {
            let Ok(Some(op)) = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await else {
                break;
            };
            kernel = op.kind == OpKind::Ensure;
            c.complete(op, &OpResult::Ok);
        }
        assert!(kernel, "the last op applied restores the key");
        let b_out = b_ans.await.unwrap();
        assert!(!b_out.servfail() && !b_out.late);
        assert!(a_ans.await.unwrap().servfail());
    }

    /// A's DNS ensure, then A's recordless allow ensure, then the move's delete are queued; B takes
    /// over the flight. The DNS ack queues B's correction behind the delete (clearing
    /// `f.correct`), the allow ack confirms B's entry by key. A second B answer must still wait
    /// for the correction and see it refused, not take the confirmed-entry fast path.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_later_allow_ack_does_not_let_an_answer_skip_a_queued_correction() {
        let d = tempfile::tempdir().unwrap();
        let (logs, _rx) = LogProducer::new("b".into(), Arc::default());
        let c = FwClient::new(
            FwTuning::default(),
            Neighbours::new(),
            Interfaces::new(),
            Conditions::new(logs.clone()),
            logs.clone(),
            Clock::fixed(true),
            AllowsStore::load(&d.path().join("allows.json"), logs),
        );
        c.set_needed(true);
        c.view.store(Arc::new(View {
            ack_wait_ms: 3000,
            ..View::default()
        }));
        let mut rx = c.fast_rx.lock().unwrap().take().unwrap();
        let (a, b) = ([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]);
        let k = pkey("192.168.1.50", "100.100.100.100");
        let ip = k.src.unwrap();
        c.neighbours.replace(&[(ip, a)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: a, ip });
        let ob = owner_of_mac(&b);
        let servfail_req = |c: Arc<FwClient>| async move {
            let device = DeviceKey::Mac(b);
            let firewall = ProfileFirewall {
                on_full: OnFull::Servfail,
                ..Default::default()
            };
            let addrs = [FwAddr {
                ip: k.dst,
                client_ttl: 60,
            }];
            c.ensure(&FwRequest {
                client: ip,
                device: &device,
                profile: "p",
                firewall: &firewall,
                addrs: &addrs,
            })
            .await
        };
        // 1. A's answer: a recorded ensure (E1) and a flight.
        let c1 = Arc::clone(&c);
        let a_ans = tokio::spawn(async move { ensure_mac(&c1, ip, a, k.dst, 600).await });
        assert!(until(Duration::from_secs(5), || c.inflight().contains_key(&k)).await);
        // 2. A's IP allow: a recordless ensure (E2) behind it.
        let c2 = Arc::clone(&c);
        let a_allow = tokio::spawn(async move {
            c2.grant_allow(&crate::neighbours::format_mac(&a), &[ip], k.dst, 3600)
                .await
        });
        assert!(
            until(Duration::from_secs(5), || c
                .shadow()
                .get(&k)
                .is_some_and(|e| e.allow_exp > 0))
            .await
        );
        // 3. The move to B: the allow-only entry goes (D3), the flight is revoked.
        c.neighbours.replace(&[(ip, b)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: b, ip });
        assert!(c.shadow().get(&k).is_none());
        assert!(c.inflight().get(&k).is_some_and(|f| f.revoked && f.correct));
        // 4. B's first answer takes the flight over.
        let b1 = tokio::spawn(servfail_req(Arc::clone(&c)));
        assert!(
            until(Duration::from_secs(5), || c.inflight().get(&k).is_some_and(|f| f
                .dns_owner
                == Some(ob)
                && f.generation == 1
                && f.correct))
            .await
        );
        // 5. E1 acked: B's entry recorded, the correction (F4) queued behind D3, `correct` cleared.
        let e1 = rx.recv().await.unwrap();
        assert!(e1.kind == OpKind::Ensure && e1.record.is_some());
        c.complete(e1, &OpResult::Ok);
        assert!(c.shadow().get(&k).is_some_and(|e| e.unconfirmed));
        assert!(c.inflight().get(&k).is_some_and(|f| !f.correct));
        // 6. E2 (A's allow, no record) acked: confirms B's entry by key.
        let e2 = rx.recv().await.unwrap();
        assert!(e2.kind == OpKind::Ensure && e2.record.is_none());
        c.complete(e2, &OpResult::Ok);
        assert!(c.shadow().get(&k).is_some_and(|e| !e.unconfirmed));
        // 7. B's second answer must wait for the correction (D3 and F4 are still queued).
        let b2 = tokio::spawn(servfail_req(Arc::clone(&c)));
        // It joined the flight (A's waiter, B's first and second) instead of answering.
        assert!(
            until(Duration::from_secs(5), || {
                c.inflight().get(&k).is_some_and(|f| f.tx.receiver_count() >= 3)
            })
            .await,
            "B's second answer joins the flight"
        );
        assert!(
            !b2.is_finished(),
            "B's second answer returned before the queued delete and correction were applied: {:?}",
            b2.await.unwrap()
        );
        // 8. The delete lands, then the helper refuses the correction.
        let d3 = rx.recv().await.unwrap();
        assert_eq!(d3.kind, OpKind::Delete);
        c.complete(d3, &OpResult::Ok);
        let f4 = rx.recv().await.unwrap();
        assert!(f4.kind == OpKind::Ensure && f4.record.is_some());
        c.complete(f4, &OpResult::Failed("set_full".into()));
        assert!(b1.await.unwrap().servfail(), "B's first answer sees the refusal");
        assert!(b2.await.unwrap().servfail(), "B's second answer sees the refusal");
        assert!(a_ans.await.unwrap().servfail());
        assert!(a_allow.await.unwrap().is_ok());
        assert!(c.inflight().get(&k).is_none());
    }

    #[tokio::test]
    async fn a_replacement_waits_for_its_correction_and_sees_it_refused() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b) = ([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]);
        let k = pkey("192.168.1.50", "100.100.100.100");
        let ip = k.src.unwrap();
        c.neighbours.replace(&[(ip, a)]);
        let pause = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause));
        let firewall = ProfileFirewall {
            on_full: OnFull::Servfail,
            ..Default::default()
        };
        let (old, new) = tokio::join!(ensure_mac(&c, ip, a, k.dst, 600), async {
            assert!(until(Duration::from_secs(5), || !ops_on(&f, &k).is_empty()).await);
            // The address moves (its delete is queued) and B takes over the pending flight.
            c.neighbours.replace(&[(ip, b)]);
            c.neighbour_event(NeighbourEvent::Gained { mac: b, ip });
            // The helper refuses everything from now on, the correction included.
            f.st().fail_src = vec![ip];
            let device = DeviceKey::Mac(b);
            let addrs = [FwAddr {
                ip: k.dst,
                client_ttl: 1,
            }];
            let req = FwRequest {
                client: ip,
                device: &device,
                profile: "p",
                firewall: &firewall,
                addrs: &addrs,
            };
            let (new, ()) = tokio::join!(c.ensure(&req), async {
                let owner = Some(owner_of_mac(&b));
                assert!(
                    until(Duration::from_secs(5), || c
                        .inflight()
                        .get(&k)
                        .is_some_and(|f| f.dns_owner == owner && f.correct))
                    .await
                );
                pause.notify_one();
            });
            new
        });
        assert!(old.servfail(), "A's waiter must not accept B's result");
        assert!(
            new.servfail(),
            "B must not be told its entry is in place when the correction was refused"
        );
        assert!(c.inflight().get(&k).is_none());
        assert!(c.shadow().get(&k).is_none_or(|e| e.unconfirmed));
    }

    #[tokio::test]
    async fn a_dns_request_before_the_gained_event_keeps_seeded_access() {
        let f = fake(Duration::ZERO);
        let k = pkey("192.168.1.50", "100.100.100.100");
        f.st().dump.insert(sets::PICKET4.into(), vec![k.entry(300)]);
        let c = client(&f.path);
        ready(&c).await;
        let before = c.live_exp(&k).unwrap();
        let a = [0x02, 0, 0, 0, 0, 1];
        let ip = k.src.unwrap();
        // The table has the MAC; maintenance hasn't handled its `Gained` yet.
        c.neighbours.replace(&[(ip, a)]);
        let out = ensure_mac(&c, ip, a, k.dst, 10).await;
        assert!(!out.servfail());
        assert_eq!(c.live_exp(&k), Some(before), "the cached expiry must survive");
        assert_eq!(c.shadow().get(&k).unwrap().dns_owner, Some(owner_of_mac(&a)));
        assert!(!f.st().deleted.iter().any(|e| e.src == k.src && e.dst == k.dst));
    }

    #[test]
    fn an_unreserved_flight_whose_entry_vanished_needs_room_to_record() {
        let d = tempfile::tempdir().unwrap();
        let (logs, _rx) = LogProducer::new("b".into(), Arc::default());
        let c = FwClient::new(
            FwTuning::default(),
            Neighbours::new(),
            Interfaces::new(),
            Conditions::new(logs.clone()),
            logs.clone(),
            Clock::fixed(true),
            AllowsStore::load(&d.path().join("allows.json"), logs),
        );
        let k = pkey("192.168.1.50", "100.100.100.100");
        let now = c.now_s();
        let exp = now + 600;
        {
            let mut sh = c.shadow();
            for i in 0..SHARE {
                let other = FwKey {
                    set: k.set,
                    src: Some("192.168.1.60".parse().unwrap()),
                    dst: ip4(0x0a00_0000 + i),
                };
                sh.upsert_dns(other, exp, 7, Some(7), now);
            }
        }
        // The flight relied on a live entry's charge; that entry was removed meanwhile.
        let (tx, rx) = watch::channel(None);
        c.inflight().insert(
            k,
            Flight {
                tx,
                want: exp,
                dns_owner: Some(7),
                revoked: false,
                correct: false,
                owner: 7,
                reserved: false,
                generation: 0,
                seen: None,
                undercut: false,
            },
        );
        let mut op = FwClient::op(OpKind::Ensure, k, 600, None);
        op.record = Some(Record {
            dns_exp: exp,
            dns_owner: Some(7),
            owner: 7,
            sent_exp: exp,
            reserved: false,
        });
        c.complete(op, &OpResult::Ok);
        assert_eq!(
            rx.borrow().as_ref().unwrap().result,
            OpResult::Failed("set_full".into())
        );
        assert!(c.shadow().get(&k).is_none());
        assert_eq!(c.shadow().share_of(7, k.set), SHARE);
    }

    #[tokio::test]
    async fn a_full_new_owner_cannot_take_another_devices_pending_reservation() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b) = ([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]);
        let owner_a = owner_of(&crate::neighbours::format_mac(&a));
        let owner_b = owner_of(&crate::neighbours::format_mac(&b));
        let k = pkey("192.168.1.50", "100.100.100.100");
        let ip = k.src.unwrap();
        {
            let mut sh = c.shadow();
            let now = c.now_s();
            for i in 0..SHARE {
                sh.upsert_dns(
                    FwKey {
                        set: k.set,
                        src: Some("192.168.1.60".parse().unwrap()),
                        dst: ip4(0x0a00_0000 + i),
                    },
                    now + 600,
                    owner_b,
                    Some(owner_b),
                    now,
                );
            }
        }
        c.neighbours.replace(&[(ip, a)]);
        let pause = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause));
        let (old, ()) = tokio::join!(ensure_mac(&c, ip, a, k.dst, 600), async {
            assert!(until(Duration::from_secs(5), || !ops_on(&f, &k).is_empty()).await);
            c.neighbours.replace(&[(ip, b)]);
            c.neighbour_event(NeighbourEvent::Gained { mac: b, ip });
            let device = DeviceKey::Mac(b);
            let firewall = ProfileFirewall {
                on_full: OnFull::Servfail,
                ..Default::default()
            };
            let addrs = [FwAddr {
                ip: k.dst,
                client_ttl: 1,
            }];
            let denied = c
                .ensure(&FwRequest {
                    client: ip,
                    device: &device,
                    profile: "p",
                    firewall: &firewall,
                    addrs: &addrs,
                })
                .await;
            assert!(denied.servfail());
            assert_eq!(c.inflight().get(&k).unwrap().owner, owner_a);
            assert_eq!(c.shadow().pending_of(owner_a, k.set), 1);
            assert_eq!(c.shadow().pending_of(owner_b, k.set), 0);
            pause.notify_one();
        });
        assert!(old.servfail());
        assert!(c.live_exp(&k).is_none());
        assert_eq!(c.shadow().pending_of(owner_a, k.set), 0);
        assert_eq!(c.shadow().share_of(owner_b, k.set), SHARE);
    }

    #[tokio::test]
    async fn a_covered_dns_request_does_not_hide_a_missing_kernel_entry_from_reconcile() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let mac = [0x02, 0, 0, 0, 0, 1];
        let k = pkey("192.168.1.50", "100.100.100.100");
        c.neighbours.replace(&[(k.src.unwrap(), mac)]);
        ensure_mac(&c, k.src.unwrap(), mac, k.dst, 300).await;
        c.shadow().map.get_mut(&k).unwrap().changed = 0;
        ensure_mac(&c, k.src.unwrap(), mac, k.dst, 250).await;
        assert_eq!(
            c.shadow().get(&k).unwrap().changed,
            0,
            "reading an unchanged key must not mark it modified"
        );
        let now = c.now_s();
        assert!(
            !reconcile_diff(&c.shadow(), &[(k.set, vec![])], now, now, &Default::default())
                .ensures
                .is_empty(),
            "an unchanged key missing from the kernel still needs repair"
        );
    }

    #[tokio::test]
    async fn discovery_while_an_address_scoped_dns_ack_is_pending_keeps_access() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let k = pkey("192.168.1.10", "100.100.100.100");
        let mac = [0x02, 0, 0, 0, 0, 1];
        let pause = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause));
        let fw = ProfileFirewall::default();
        let dst = k.dst.to_string();
        let (out, ()) = tokio::join!(ensure(&c, &fw, &dst, 300), async {
            assert!(until(Duration::from_secs(5), || !ops_on(&f, &k).is_empty()).await);
            c.neighbours.replace(&[(k.src.unwrap(), mac)]);
            c.neighbour_event(NeighbourEvent::Gained {
                mac,
                ip: k.src.unwrap(),
            });
            pause.notify_one();
        });
        assert!(!out.servfail() && !out.late);
        assert_eq!(
            c.shadow().get(&k).unwrap().dns_owner,
            Some(owner_of(&crate::neighbours::format_mac(&mac)))
        );
    }

    #[tokio::test]
    async fn new_keys_wait_for_the_ack_and_live_ones_need_nothing() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        c.prepare(&cfg(1000)).await.unwrap();
        c.config_active(&cfg(1000));
        let fw = ProfileFirewall::default();
        let o = ensure(&c, &fw, "1.1.1.1", 300).await;
        assert_eq!((o.added, o.late, o.servfail()), (1, false, false));
        let k = FwKey {
            set: SetId::P4,
            src: Some("192.168.1.10".parse().unwrap()),
            dst: "1.1.1.1".parse().unwrap(),
        };
        let exp = c.live_exp(&k).unwrap();
        assert!((419..=421).contains(&(exp - c.now_s())), "client_ttl + grace_s");
        // Covered until desired − hysteresis: nothing is sent.
        let before = f.ensures.load(Relaxed);
        let o = ensure(&c, &fw, "1.1.1.1", 250).await;
        assert_eq!(o.added, 0);
        assert_eq!(f.ensures.load(Relaxed), before, "no ensure for a covered key");
        // A full set (or a client over its share) with `on_full: servfail`.
        let mut sf = fw;
        sf.on_full = OnFull::Servfail;
        let o = ensure(&c, &sf, "9.9.9.9", 300).await;
        assert!(o.servfail());
        let o = ensure(&c, &fw, "9.9.9.9", 300).await;
        assert!(!o.servfail(), "reply_anyway");
    }

    #[tokio::test]
    async fn a_late_ack_replies_anyway_and_ops_are_coalesced() {
        let f = fake(Duration::from_millis(300));
        let c = client(&f.path);
        c.prepare(&cfg(50)).await.unwrap();
        c.config_active(&cfg(50));
        let fw = ProfileFirewall::default();
        let started = Instant::now();
        let o = ensure(&c, &fw, "2.2.2.2", 300).await;
        assert!(o.late, "no ack within ack_wait_ms");
        assert!(started.elapsed() < Duration::from_millis(250));
        // Many answers at once: one message in flight, the rest coalesced (≤ 64 per message).
        let mut futs = Vec::new();
        for i in 0..200u32 {
            let c = Arc::clone(&c);
            futs.push(tokio::spawn(async move {
                let fw = ProfileFirewall::default();
                ensure(&c, &fw, &format!("10.1.{}.{}", i / 250, i % 250 + 1), 300).await
            }));
        }
        for f in futs {
            f.await.unwrap();
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while f.entries.load(Relaxed) < 201 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(f.entries.load(Relaxed), 201);
        let msgs = f.ensures.load(Relaxed);
        assert!(
            msgs <= 1 + 200usize.div_ceil(BATCH) + 2,
            "coalesced into few messages: {msgs}"
        );
    }

    fn pkey(src: &str, dst: &str) -> FwKey {
        FwKey {
            set: SetId::P4,
            src: Some(src.parse().unwrap()),
            dst: dst.parse().unwrap(),
        }
    }

    async fn until(t: Duration, mut f: impl FnMut() -> bool) -> bool {
        let end = Instant::now() + t;
        while Instant::now() < end {
            if f() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        f()
    }

    /// Commits an IP allow of `device` for `target` on `addrs`, ending `secs` from now, to the
    /// store, as a change's write does: what a key's predecessor needs to be put back.
    fn commit(c: &FwClient, id: &str, device: &str, addrs: &[IpAddr], target: IpAddr, secs: i64) {
        let mut a = crate::allows::tests::allow(id, picket_api::logs::AllowKind::Ip, secs);
        a.device = device.into();
        a.source_addr = addrs[0].to_string();
        a.target = target.to_string();
        a.addresses = addrs.iter().map(|x| x.to_string()).collect();
        c.allows.upsert(a).unwrap();
    }

    async fn ready(c: &FwClient) {
        c.prepare(&cfg(1000)).await.unwrap();
        c.config_active(&cfg(1000));
        assert!(
            until(Duration::from_secs(5), || c.seeded.load(Relaxed)).await,
            "seeded"
        );
    }

    /// [`ready`], and startup's reconciles done: none re-sends a test's keys (the fake's dump
    /// doesn't list them) in the middle of a test that counts the ops sent for them.
    async fn ready_and_quiet(c: &FwClient) {
        ready(c).await;
        assert!(
            until(Duration::from_secs(5), || c.reconcile_asked.load(Relaxed) >= 2
                && !c.reconcile_due())
            .await,
            "startup's reconciles"
        );
    }

    #[tokio::test]
    async fn a_cancelled_answer_still_records_its_key_and_later_answers_send_again() {
        let f = fake(Duration::from_millis(200));
        let c = client(&f.path);
        ready(&c).await;
        let fw = ProfileFirewall::default();
        // A DoH stream reset drops the answer while its ensure is in flight.
        assert!(
            tokio::time::timeout(Duration::from_millis(50), ensure(&c, &fw, "3.3.3.3", 300))
                .await
                .is_err()
        );
        let k = pkey("192.168.1.10", "3.3.3.3");
        // The helper's ack still lands in the shadow map.
        assert!(until(Duration::from_secs(3), || c.live_exp(&k).is_some()).await);
        // And nothing is left in flight for the key.
        assert!(c.inflight.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_refill_resends_every_live_key_however_many() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let n = 40_000u32;
        {
            let now = c.now_s();
            let mut sh = c.shadow();
            for i in 0..n {
                let k = FwKey {
                    set: SetId::P4,
                    src: Some("192.168.1.10".parse().unwrap()),
                    dst: IpAddr::from(std::net::Ipv4Addr::from(0x0b00_0000 + i)),
                };
                sh.upsert(k, now + 600, None, 1, now);
            }
        }
        let before = f.st().ensured.len();
        f.event(
            kind::RULES_REPAIRED,
            serde_json::json!({"missing": ["set picket4"], "gap_ms": 5, "recreated_sets": ["picket4"]}),
        );
        // Every key counts as absent until its own re-send is acked.
        assert!(until(Duration::from_secs(5), || c.unconfirmed_count() > 0).await);
        assert!(
            until(Duration::from_secs(60), || f.st().ensured.len()
                >= before + n as usize)
            .await,
            "re-sent {} of {n}",
            f.st().ensured.len() - before
        );
        assert!(until(Duration::from_secs(10), || c.unconfirmed_count() == 0).await);
        assert_eq!(c.dropped_ops.load(Relaxed), 0, "nothing dropped at the queue");
    }

    #[test]
    fn reconcile_tolerates_five_seconds_either_way_and_compares_seeded_entries() {
        let mut sh = Shadow::default();
        let now = 1000;
        let (lapsed, ending, seeded, fresh, gone) = (
            pkey("192.168.1.10", "1.0.0.1"),
            pkey("192.168.1.10", "1.0.0.2"),
            pkey("192.168.1.10", "1.0.0.3"),
            pkey("192.168.1.10", "1.0.0.4"),
            pkey("192.168.1.10", "1.0.0.5"),
        );
        // Lapsed in the shadow map a second ago; the kernel still holds it a second or two.
        sh.upsert(lapsed, now - 1, None, 1, 900);
        // Two seconds left in the shadow map; the kernel let it go already.
        sh.upsert(ending, now + 2, None, 1, 900);
        // Seeded (never changed by the edge) and over the cap in the kernel: trimmed.
        sh.upsert(seeded, now + 420, None, 1, now);
        sh.mark_seeded(&seeded);
        // Changed after the dump began: doesn't count.
        sh.upsert(fresh, now + 300, None, 1, now);
        // Lapsed long ago in the shadow map, still in the kernel: unknown.
        sh.upsert(gone, now - 60, None, 1, 900);
        let kernel = vec![(
            SetId::P4,
            vec![(lapsed, 2), (seeded, 100_000), (fresh, 5), (gone, 200)],
        )];
        let d = reconcile_diff(&sh, &kernel, now, now, &Default::default());
        assert_eq!((d.missing, d.unknown, d.longer), (0, 1, 1), "{d:?}");
        assert_eq!(d.deletes, vec![gone]);
        assert_eq!(d.ensures, vec![(seeded, 420)]);
        // Missing and well short of its expiry: ensured.
        let kernel = vec![(
            SetId::P4,
            vec![(lapsed, 2), (seeded, 420), (fresh, 5), (gone, 200)],
        )];
        sh.upsert(ending, now + 60, None, 1, 900);
        let d = reconcile_diff(&sh, &kernel, now, now, &Default::default());
        assert_eq!((d.missing, d.unknown, d.longer), (1, 1, 0), "{d:?}");
        assert_eq!(d.ensures, vec![(ending, 60)]);
    }

    #[tokio::test]
    async fn the_reconcile_right_after_seeding_trims_entries_over_the_cap() {
        let f = fake(Duration::ZERO);
        // A kernel entry far longer than any profile allows (a revoked allow, a pre-NTP restore).
        f.st().dump.insert(
            sets::PICKET4.into(),
            vec![pkey("192.168.1.10", "5.5.5.5").entry(100_000)],
        );
        let c = client(&f.path);
        ready(&c).await;
        let cap = c.view().cap_s;
        assert!(
            until(Duration::from_secs(5), || f.st().ensured.iter().any(|e| e.dst
                == "5.5.5.5".parse::<IpAddr>().unwrap()
                && u64::from(e.timeout_s) <= cap + 1))
            .await,
            "trimmed to the cap ({cap} s): {:?}",
            f.st().ensured
        );
    }

    #[tokio::test]
    async fn own_entries_at_their_expiry_are_no_drift() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let dumps = f.st().dumps;
        assert!(until(Duration::from_secs(5), || f.st().dumps >= dumps + 4 || dumps >= 8).await);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let (a, b) = (pkey("192.168.1.10", "6.6.6.6"), pkey("192.168.1.10", "7.7.7.7"));
        {
            let now = c.now_s();
            let mut sh = c.shadow();
            // `a` expires now; the kernel holds it a second or two longer (whole-second timeouts).
            sh.upsert(a, now + 1, None, 1, now);
            // `b` has two seconds left; the kernel has already let it go.
            sh.upsert(b, now + 4, None, 1, now);
            for k in [a, b] {
                sh.map.get_mut(&k).unwrap().changed = 0;
            }
        }
        f.st().dump.insert(sets::PICKET4.into(), vec![a.entry(2)]);
        tokio::time::sleep(Duration::from_millis(2100)).await;
        let dumps = f.st().dumps;
        c.reconcile_soon();
        assert!(until(Duration::from_secs(5), || f.st().dumps >= dumps + 4).await);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            !c.conditions.is_set(condition_kind::FW_DRIFT, None),
            "{:?}",
            c.conditions.snapshot()
        );
        assert!(f.st().deleted.is_empty(), "{:?}", f.st().deleted);
    }

    #[tokio::test]
    async fn an_address_moving_to_another_device_drops_the_old_devices_ip_allow() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b) = ([0xaa, 0, 0, 0, 0, 1], [0xbb, 0, 0, 0, 0, 2]);
        let x: IpAddr = "192.168.1.50".parse().unwrap();
        c.neighbours.replace(&[(x, a)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: a, ip: x });
        let a_text = crate::neighbours::format_mac(&a);
        let keys = c
            .grant_allow(&a_text, &[x], "100.100.100.100".parse().unwrap(), 600)
            .await
            .unwrap();
        let mut stored = crate::allows::tests::allow("a-1", picket_api::logs::AllowKind::Ip, 600);
        stored.device = a_text.clone();
        stored.source_addr = x.to_string();
        stored.addresses = vec![x.to_string()];
        c.allows.upsert(stored).unwrap();
        assert!(c.live_exp(&keys[0]).is_some());
        // The address now belongs to device `b`.
        c.neighbours.replace(&[(x, b)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: b, ip: x });
        assert!(c.live_exp(&keys[0]).is_none(), "b doesn't inherit a's allow");
        assert!(
            until(Duration::from_secs(3), || f
                .st()
                .deleted
                .iter()
                .any(|e| e.src == Some(x)))
            .await,
            "the kernel entry is deleted"
        );
        let a1 = c.allows.list().into_iter().find(|s| s.allow_id == "a-1").unwrap();
        assert!(!a1.addresses.contains(&x.to_string()), "{:?}", a1.addresses);
    }

    /// edge-firewall.md §1: an address that moved to another device stays that device's once it
    /// ages out of the neighbour table. The device it left can't be granted it again (an
    /// extension or re-check holding an older copy of its addresses would ask), nor get it back
    /// from a replay of a stored allow that still lists it — whether that device is known by its
    /// MAC or by an address. An address never seen in the table has no owner to keep it from.
    #[tokio::test]
    async fn an_address_that_moved_and_aged_out_is_not_granted_back_to_the_device_it_left() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b) = ([0xaa, 0, 0, 0, 0, 1], [0xbb, 0, 0, 0, 0, 2]);
        let (x, y, z): (IpAddr, IpAddr, IpAddr) = (
            "192.168.1.50".parse().unwrap(),
            "192.168.1.51".parse().unwrap(),
            "192.168.1.52".parse().unwrap(),
        );
        let (dst, dst2): (IpAddr, IpAddr) = (
            "100.100.100.100".parse().unwrap(),
            "100.100.100.101".parse().unwrap(),
        );
        let key = |src, dst| FwKey {
            set: SetId::pair(true),
            src: Some(src),
            dst,
        };
        c.neighbours.replace(&[(x, a), (y, a)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: a, ip: x });
        c.neighbour_event(NeighbourEvent::Gained { mac: a, ip: y });
        // x moves to b, then ages out of the table.
        c.neighbours.replace(&[(x, b), (y, a)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: b, ip: x });
        c.neighbours.replace(&[(y, a)]);
        let a_text = crate::neighbours::format_mac(&a);
        assert_eq!(
            c.grant_allow(&a_text, &[x, y], dst, 600).await.unwrap_err(),
            "the device's address changed owner"
        );
        assert!(
            c.live_exp(&key(x, dst)).is_none(),
            "nothing granted on b's address"
        );
        assert!(
            c.live_exp(&key(y, dst)).is_none(),
            "a refused grant is all or nothing"
        );
        // A stored allow of a's that still lists x (written by a request that raced the move).
        let mut stored = crate::allows::tests::allow("a-1", picket_api::logs::AllowKind::Ip, 600);
        stored.device = a_text.clone();
        stored.source_addr = y.to_string();
        stored.target = dst2.to_string();
        stored.addresses = vec![x.to_string(), y.to_string()];
        c.allows.upsert(stored).unwrap();
        c.replay_allows();
        assert!(
            c.live_exp(&key(x, dst2)).is_none(),
            "the replay leaves b's address out"
        );
        assert!(c.live_exp(&key(y, dst2)).is_some(), "and re-sends a's own");
        // A device known by an address can't take an address another device was last seen with
        // either; one the table never showed is free.
        assert!(c.grant_allow(&x.to_string(), &[x], dst, 600).await.is_err());
        c.grant_allow(&z.to_string(), &[z], dst, 600).await.unwrap();
    }

    /// An address that moved away and came back is its first device's again, also once it has
    /// aged out of the table: the last owner seen is the one it came back to.
    #[tokio::test]
    async fn an_address_that_came_back_is_granted_to_its_device_again() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b) = ([0xaa, 0, 0, 0, 0, 1], [0xbb, 0, 0, 0, 0, 2]);
        let x: IpAddr = "192.168.1.50".parse().unwrap();
        for owner in [a, b, a] {
            c.neighbours.replace(&[(x, owner)]);
            c.neighbour_event(NeighbourEvent::Gained { mac: owner, ip: x });
        }
        c.neighbours.replace(&[]);
        let a_text = crate::neighbours::format_mac(&a);
        c.grant_allow(&a_text, &[x], "100.100.100.100".parse().unwrap(), 600)
            .await
            .unwrap();
        let b_text = crate::neighbours::format_mac(&b);
        assert!(
            c.grant_allow(&b_text, &[x], "100.100.100.101".parse().unwrap(), 600)
                .await
                .is_err()
        );
    }

    /// A revoke while the firewall is out of use still updates the shadow map, so the firewall
    /// doesn't put the revoked allow back when it is in use again.
    #[tokio::test]
    async fn a_revoke_while_the_firewall_is_out_of_use_is_kept() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let a = [0xaa, 0, 0, 0, 0, 1];
        let x: IpAddr = "192.168.1.50".parse().unwrap();
        c.neighbours.replace(&[(x, a)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: a, ip: x });
        let a_text = crate::neighbours::format_mac(&a);
        let keys = c
            .grant_allow(&a_text, &[x], "100.100.100.100".parse().unwrap(), 600)
            .await
            .unwrap();
        c.set_needed(false);
        c.revoke_allow(&a_text, &keys);
        c.set_needed(true);
        assert!(c.live_exp(&keys[0]).is_none(), "the revoked allow stays revoked");
    }

    /// Shortening a device's own allow goes ahead on an address another device was last seen
    /// with: it only narrows the allow. Keeping it on longer there does not. (A device known by
    /// its address, whose address a lookup then saw with b's MAC, with the watch's event for
    /// that lost, before the address aged out.)
    #[tokio::test]
    async fn a_shortening_goes_ahead_where_a_lengthening_does_not() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let b = [0xbb, 0, 0, 0, 0, 2];
        let x: IpAddr = "192.168.1.50".parse().unwrap();
        let dev = x.to_string();
        let keys = c
            .grant_allow(&dev, &[x], "100.100.100.100".parse().unwrap(), 600)
            .await
            .unwrap();
        c.neighbours.replace(&[(x, b)]);
        assert_eq!(c.owner_mac(&x), Some(b));
        c.neighbours.replace(&[]);
        let exp = c.shadow().get(&keys[0]).map(|e| e.allow_exp).unwrap();
        c.retime_allow(&dev, &keys, 1200);
        assert_eq!(
            c.shadow().get(&keys[0]).map(|e| e.allow_exp),
            Some(exp),
            "not lengthened"
        );
        c.retime_allow(&dev, &keys, 60);
        assert!(
            c.shadow().get(&keys[0]).is_some_and(|e| e.allow_exp < exp),
            "shortened"
        );
    }

    /// Revoking a device's own allow ends it: the entry goes once no DNS grant keeps it.
    #[tokio::test]
    async fn revoking_a_devices_own_allow_ends_it() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let a = [0xaa, 0, 0, 0, 0, 1];
        let x: IpAddr = "192.168.1.50".parse().unwrap();
        c.neighbours.replace(&[(x, a)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: a, ip: x });
        let a_text = crate::neighbours::format_mac(&a);
        let keys = c
            .grant_allow(&a_text, &[x], "100.100.100.100".parse().unwrap(), 600)
            .await
            .unwrap();
        c.revoke_allow(&a_text, &keys);
        assert!(c.live_exp(&keys[0]).is_none());
        assert!(
            until(Duration::from_secs(3), || f
                .st()
                .deleted
                .iter()
                .any(|e| e.src == Some(x)))
            .await,
            "the kernel entry is deleted"
        );
    }

    /// A refused grant says nothing about who holds its addresses: it records no owner, which a
    /// later decision would otherwise take for the address's (edge-firewall.md §1).
    #[tokio::test]
    async fn a_refused_allow_grant_records_no_owner() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b) = ([0xaa, 0, 0, 0, 0, 1], [0xbb, 0, 0, 0, 0, 2]);
        let w: IpAddr = "192.168.1.60".parse().unwrap();
        // The table has w as b's; no neighbour event has recorded an owner yet.
        c.neighbours.replace(&[(w, b)]);
        let a_text = crate::neighbours::format_mac(&a);
        assert!(
            c.grant_allow(&a_text, &[w], "100.100.100.100".parse().unwrap(), 600)
                .await
                .is_err()
        );
        assert_eq!(
            c.records().watch.get(&w),
            None,
            "the refused grant recorded a as w's owner"
        );
        assert_eq!(
            c.records().seen.get(&w).map(|e| &e.0),
            Some(&b),
            "seen with the table's owner, never with the refused requester"
        );
    }

    /// A grant taken while the table shows the address as the device's records it as seen with
    /// that device, though the watch hasn't handled the move yet (its event lost or still
    /// queued): once the address ages out, the device can still extend its allow. The watch's
    /// own record keeps the old owner, so the move stays known when it is handled.
    #[tokio::test]
    async fn a_grant_on_an_address_whose_move_the_watch_missed_keeps_the_new_owner() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b) = ([0xaa, 0, 0, 0, 0, 1], [0xbb, 0, 0, 0, 0, 2]);
        let x: IpAddr = "192.168.1.50".parse().unwrap();
        c.neighbours.replace(&[(x, a)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: a, ip: x });
        // x moves to b; the watch's event for it never arrives.
        c.neighbours.replace(&[(x, b)]);
        let b_text = crate::neighbours::format_mac(&b);
        c.grant_allow(&b_text, &[x], "100.100.100.100".parse().unwrap(), 600)
            .await
            .unwrap();
        c.neighbours.replace(&[]);
        c.grant_allow(&b_text, &[x], "100.100.100.101".parse().unwrap(), 600)
            .await
            .unwrap();
        assert_eq!(c.records().watch.get(&x), Some(&a), "the move is still a move");
    }

    /// A DNS answer's entry whose address ages out after the answer is sent and before the
    /// helper acks it stays its device's: the answer was checked against the table when it was
    /// sent, and its flight keeps the owner it saw, so a move the watch missed doesn't leave the
    /// device the address left as the owner the ack is checked against. The ack records that
    /// owner as seen, so the device's next answer, to another address, is its device's too.
    #[tokio::test]
    async fn a_dns_answer_whose_address_ages_out_before_its_ack_stays_its_devices() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b) = ([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]);
        let k = pkey("192.168.1.50", "100.100.100.100");
        let ip = k.src.unwrap();
        c.neighbours.replace(&[(ip, a)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: a, ip });
        // ip moves to b; the watch's event for it never arrives.
        c.neighbours.replace(&[(ip, b)]);
        let pause = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause));
        let (_, ()) = tokio::join!(ensure_mac(&c, ip, b, k.dst, 600), async {
            assert!(until(Duration::from_secs(5), || !ops_on(&f, &k).is_empty()).await);
            // It ages out while the helper holds the answer's ack.
            c.neighbours.replace(&[]);
            pause.notify_one();
        });
        assert!(until(Duration::from_secs(5), || !c.inflight().contains_key(&k)).await);
        assert!(c.live_exp(&k).is_some(), "b's answer is b's");
        let k2 = pkey("192.168.1.50", "100.100.100.101");
        ensure_mac(&c, ip, b, k2.dst, 600).await;
        assert!(until(Duration::from_secs(5), || !c.inflight().contains_key(&k2)).await);
        assert!(c.live_exp(&k2).is_some(), "b's next answer is b's");
    }

    /// As above with the last-seen record cleared at its bound, both before the answer and while
    /// its ack is held, while the watch's own record still gives the address its older owner:
    /// the ack is checked against the owner the answer's flight saw, not the older one.
    #[tokio::test]
    async fn a_dns_answer_whose_address_ages_out_before_its_ack_stays_its_devices_after_a_clear() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b) = ([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]);
        let k = pkey("192.168.1.50", "100.100.100.100");
        let ip = k.src.unwrap();
        c.neighbours.replace(&[(ip, a)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: a, ip });
        c.records().seen.clear();
        assert_eq!(c.records().watch.get(&ip), Some(&a));
        // ip moves to b; the watch's event for it never arrives.
        c.neighbours.replace(&[(ip, b)]);
        let pause = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause));
        let (_, ()) = tokio::join!(ensure_mac(&c, ip, b, k.dst, 600), async {
            assert!(until(Duration::from_secs(5), || !ops_on(&f, &k).is_empty()).await);
            c.records().seen.clear();
            c.neighbours.replace(&[]);
            pause.notify_one();
        });
        assert!(until(Duration::from_secs(5), || !c.inflight().contains_key(&k)).await);
        assert!(c.live_exp(&k).is_some(), "b's answer is b's");
    }

    /// A revoke that lowers a key while a DNS answer's `ensure` for it awaits its ack (its
    /// expiry reaches the shadow map only with the ack) queues a delete behind that `ensure`:
    /// the ack is followed by an `ensure` for the answer, so the kernel keeps the entry. The
    /// allow's entry isn't known to be in the kernel (as after a refused re-send), so the answer
    /// sends its own `ensure` and waits for it.
    #[tokio::test]
    async fn a_revoke_while_an_answers_ensure_awaits_its_ack_keeps_the_answers_entry() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let a = [0x02, 0, 0, 0, 0, 1];
        let k = pkey("192.168.1.50", "100.100.100.100");
        let ip = k.src.unwrap();
        c.neighbours.replace(&[(ip, a)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: a, ip });
        let a_text = crate::neighbours::format_mac(&a);
        let keys = c.grant_allow(&a_text, &[ip], k.dst, 60).await.unwrap();
        assert_eq!(keys, vec![k]);
        c.shadow().unconfirm(&k);
        let sent = ops_on(&f, &k).len();
        let pause = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause));
        let (out, ()) = tokio::join!(ensure_mac(&c, ip, a, k.dst, 600), async {
            assert!(until(Duration::from_secs(5), || ops_on(&f, &k).len() > sent).await);
            assert!(c.inflight().contains_key(&k), "the answer waits for its own ack");
            c.revoke_allow(&a_text, &keys);
            pause.notify_one();
        });
        assert!(!out.servfail(), "{out:?}");
        assert!(until(Duration::from_secs(5), || !c.inflight().contains_key(&k)).await);
        assert!(c.live_exp(&k).is_some(), "the answer's entry is live");
        // The revoke's delete reaches the helper behind the answer's ensure; an ensure follows.
        assert!(
            until(Duration::from_secs(5), || ops_on(&f, &k)[sent..]
                .iter()
                .any(|(ensure, _)| !ensure))
            .await,
            "{:?}",
            ops_on(&f, &k)
        );
        assert!(
            until(Duration::from_secs(5), || ops_on(&f, &k)
                .last()
                .is_some_and(|(ensure, _)| *ensure))
            .await,
            "the kernel keeps the answer's entry: {:?}",
            ops_on(&f, &k)
        );
    }

    /// As above, the answer itself waits for that correction's ack, not the first one: the
    /// kernel may have dropped the entry by then, and a refused correction mustn't let it out.
    #[tokio::test]
    async fn an_answer_whose_key_a_revoke_lowered_waits_for_the_correction() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let a = [0x02, 0, 0, 0, 0, 1];
        let k = pkey("192.168.1.50", "100.100.100.100");
        let ip = k.src.unwrap();
        c.neighbours.replace(&[(ip, a)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: a, ip });
        let a_text = crate::neighbours::format_mac(&a);
        let keys = c.grant_allow(&a_text, &[ip], k.dst, 60).await.unwrap();
        c.shadow().unconfirm(&k);
        let sent = ops_on(&f, &k).len();
        let (first, fix) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        f.st().pause_ensure = Some(Arc::clone(&first));
        let answer = {
            let c = Arc::clone(&c);
            tokio::spawn(async move { ensure_mac(&c, ip, a, k.dst, 600).await })
        };
        assert!(until(Duration::from_secs(5), || ops_on(&f, &k).len() > sent).await);
        c.revoke_allow(&a_text, &keys);
        // The correction is held in turn.
        f.st().pause_ensure = Some(Arc::clone(&fix));
        first.notify_one();
        assert!(
            until(Duration::from_secs(5), || ops_on(&f, &k)[sent..]
                .iter()
                .map(|(ensure, _)| *ensure)
                .eq([true, false, true]))
            .await,
            "{:?}",
            ops_on(&f, &k)
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !answer.is_finished(),
            "the answer left before the correction was acked"
        );
        fix.notify_one();
        let out = answer.await.unwrap();
        assert!(!out.servfail() && !out.late, "{out:?}");
        assert!(c.live_exp(&k).is_some());
    }

    /// A grant undone (its ack didn't come in time) while a DNS answer's `ensure` for the same
    /// key awaits its ack queues a delete behind that `ensure`: the ack is followed by an
    /// `ensure` for the answer, so the kernel keeps the answer's entry.
    #[tokio::test]
    async fn an_undone_grant_while_an_answers_ensure_awaits_its_ack_keeps_the_answers_entry() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let a = [0x02, 0, 0, 0, 0, 1];
        let k = pkey("192.168.1.50", "100.100.100.100");
        let ip = k.src.unwrap();
        c.neighbours.replace(&[(ip, a)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: a, ip });
        let a_text = crate::neighbours::format_mac(&a);
        let pause = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause));
        let (out, ()) = tokio::join!(ensure_mac(&c, ip, a, k.dst, 600), async {
            assert!(until(Duration::from_secs(5), || !ops_on(&f, &k).is_empty()).await);
            // The helper holds the answer's ensure, so the grant's ack doesn't come in time.
            assert!(c.grant_allow(&a_text, &[ip], k.dst, 60).await.is_err());
            pause.notify_one();
        });
        assert!(!out.servfail(), "{out:?}");
        assert!(until(Duration::from_secs(5), || !c.inflight().contains_key(&k)).await);
        assert!(c.live_exp(&k).is_some(), "the answer's entry is live");
        // The grant's ensure and the undo's delete reach the helper behind the answer's ensure;
        // an ensure follows.
        assert!(
            until(Duration::from_secs(5), || ops_on(&f, &k)
                .iter()
                .any(|(ensure, _)| !ensure))
            .await,
            "{:?}",
            ops_on(&f, &k)
        );
        assert!(
            until(Duration::from_secs(5), || ops_on(&f, &k)
                .last()
                .is_some_and(|(ensure, _)| *ensure))
            .await,
            "the kernel keeps the answer's entry: {:?}",
            ops_on(&f, &k)
        );
    }

    /// A revoke of the addresses a caller picked from an older snapshot as moved checks each
    /// again: one that is the device's again keeps its allow, and only one another device owns
    /// now is revoked and reported.
    #[tokio::test]
    async fn a_revoke_of_moved_addresses_spares_one_that_came_back() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b) = ([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]);
        let k = pkey("192.168.1.50", "100.100.100.100");
        let ip = k.src.unwrap();
        c.neighbours.replace(&[(ip, a)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: a, ip });
        let a_text = crate::neighbours::format_mac(&a);
        let keys = c.grant_allow(&a_text, &[ip], k.dst, 600).await.unwrap();
        // A snapshot showed the address with b; it is a's again.
        assert!(c.revoke_moved(&a_text, &keys).is_empty());
        assert!(c.holds_allow(&a_text, &k));
        c.neighbours.replace(&[(ip, b)]);
        assert_eq!(c.revoke_moved(&a_text, &keys), keys);
        assert!(!c.holds_allow(&a_text, &k));
    }

    /// Making room in the last-seen record at its bound keeps the sighting of an address an
    /// active IP allow lists, however old: with the watch's event for a move lost, the allow's
    /// device can still extend it there once the address has aged out.
    #[tokio::test]
    async fn a_sighting_an_active_allow_lists_outlives_the_bound() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b) = ([0xaa, 0, 0, 0, 0, 1], [0xbb, 0, 0, 0, 0, 2]);
        let x: IpAddr = "192.168.1.50".parse().unwrap();
        let dst: IpAddr = "100.100.100.100".parse().unwrap();
        c.neighbours.replace(&[(x, a)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: a, ip: x });
        // x moves to b; the watch's event for it never arrives.
        c.neighbours.replace(&[(x, b)]);
        let b_text = crate::neighbours::format_mac(&b);
        c.grant_allow(&b_text, &[x], dst, 600).await.unwrap();
        let mut stored = crate::allows::tests::allow("b-1", picket_api::logs::AllowKind::Ip, 600);
        stored.device = b_text.clone();
        stored.source_addr = x.to_string();
        stored.target = dst.to_string();
        stored.addresses = vec![x.to_string()];
        c.allows.upsert(stored).unwrap();
        c.neighbours.replace(&[]);
        // Other addresses fill the record past its bound.
        for i in 0..=crate::neighbours::MAX_ADDRESSES as u32 + 1 {
            c.saw(
                IpAddr::from((0x0a00_0000 | i).to_be_bytes()),
                [0x02, 0, 0, 0, 0, 9],
            );
        }
        assert!(c.records().seen.len() <= crate::neighbours::MAX_ADDRESSES + 1);
        c.grant_allow(&b_text, &[x], dst, 900).await.unwrap();
    }

    /// A move the watch handles while an answer's ensure awaits its ack revokes the flight and
    /// clears the owner it saw: another answer of the same device that takes the flight over
    /// once the address has left the table isn't granted on the owner the address moved from,
    /// whether the last-seen record still has the new owner or was cleared at its bound.
    #[tokio::test]
    async fn a_device_taking_over_its_revoked_flight_after_the_address_left_gets_no_grant() {
        for clear in [false, true] {
            let f = fake(Duration::ZERO);
            let c = client(&f.path);
            ready(&c).await;
            let (b, m) = ([0x02, 0, 0, 0, 0, 2], [0x02, 0, 0, 0, 0, 3]);
            let k = pkey("192.168.1.50", "100.100.100.100");
            let ip = k.src.unwrap();
            c.neighbours.replace(&[(ip, b)]);
            c.neighbour_event(NeighbourEvent::Gained { mac: b, ip });
            let pause = Arc::new(Notify::new());
            f.st().pause_ensure = Some(Arc::clone(&pause));
            let (_, ()) = tokio::join!(ensure_mac(&c, ip, b, k.dst, 600), async {
                assert!(until(Duration::from_secs(5), || !ops_on(&f, &k).is_empty()).await);
                // The address moves to m, and the watch handles it.
                c.neighbours.replace(&[(ip, m)]);
                c.neighbour_event(NeighbourEvent::Gained { mac: m, ip });
                assert!(c.inflight().get(&k).is_some_and(|f| f.revoked));
                if clear {
                    c.records().seen.clear();
                }
                // It leaves the table; b answers again and takes the flight over.
                c.neighbours.replace(&[]);
                let again = {
                    let c = Arc::clone(&c);
                    tokio::spawn(async move { ensure_mac(&c, ip, b, k.dst, 600).await })
                };
                assert!(
                    until(Duration::from_secs(5), || c
                        .inflight()
                        .get(&k)
                        .is_some_and(|f| f.generation != 0 && !f.revoked))
                    .await
                );
                pause.notify_one();
                again.await.unwrap();
            });
            assert!(until(Duration::from_secs(5), || !c.inflight().contains_key(&k)).await);
            assert!(
                !dns_granted(&c, &k, &b),
                "b's grant is back on the address m holds (clear: {clear})"
            );
        }
    }

    /// An owner a lookup finds in the table after an answer's check (a move the watch missed)
    /// is the newer sighting: once the address has left the table, the ack is checked against
    /// it rather than the owner the answer's flight saw.
    #[tokio::test]
    async fn a_sighting_after_an_answers_check_goes_ahead_of_its_flights_owner() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (b, m) = ([0x02, 0, 0, 0, 0, 2], [0x02, 0, 0, 0, 0, 3]);
        let k = pkey("192.168.1.50", "100.100.100.100");
        let ip = k.src.unwrap();
        c.neighbours.replace(&[(ip, b)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: b, ip });
        let pause = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause));
        let (_, ()) = tokio::join!(ensure_mac(&c, ip, b, k.dst, 600), async {
            assert!(until(Duration::from_secs(5), || !ops_on(&f, &k).is_empty()).await);
            // The address moves to m; the watch's event never arrives, but a lookup sees m.
            c.neighbours.replace(&[(ip, m)]);
            assert_eq!(c.owner_mac(&ip), Some(m));
            c.neighbours.replace(&[]);
            pause.notify_one();
        });
        assert!(until(Duration::from_secs(5), || !c.inflight().contains_key(&k)).await);
        assert!(
            !dns_granted(&c, &k, &b),
            "b's grant is on the address m was seen with since"
        );
    }

    /// As above with more listed addresses than half the bound, all older than the recent
    /// sightings of other addresses, and together over the bound: the listed ones go ahead.
    #[tokio::test]
    async fn listed_sightings_go_ahead_of_recent_ones_at_the_bound() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b) = ([0xaa, 0, 0, 0, 0, 1], [0xbb, 0, 0, 0, 0, 2]);
        let x: IpAddr = "192.168.1.50".parse().unwrap();
        let dst: IpAddr = "100.100.100.100".parse().unwrap();
        c.neighbours.replace(&[(x, a)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: a, ip: x });
        // x moves to b; the watch's event for it never arrives.
        c.neighbours.replace(&[(x, b)]);
        let b_text = crate::neighbours::format_mac(&b);
        c.grant_allow(&b_text, &[x], dst, 600).await.unwrap();
        let ip = |i: u32| IpAddr::from((0x0a00_0000 | i).to_be_bytes());
        let (listed, other) = (50_000u32, 20_000u32);
        let mut stored = crate::allows::tests::allow("b-1", picket_api::logs::AllowKind::Ip, 600);
        stored.device = b_text.clone();
        stored.source_addr = x.to_string();
        stored.target = dst.to_string();
        stored.addresses = std::iter::once(x.to_string())
            .chain((0..listed).map(|i| ip(i).to_string()))
            .collect();
        c.allows.upsert(stored).unwrap();
        c.neighbours.replace(&[]);
        for i in 0..listed {
            c.saw(ip(i), [0x02, 0, 0, 0, 0, 9]);
        }
        for i in listed..listed + other {
            c.saw(ip(i), [0x02, 0, 0, 0, 0, 9]);
        }
        assert!(c.records().seen.len() <= crate::neighbours::MAX_ADDRESSES + 1);
        c.grant_allow(&b_text, &[x], dst, 900).await.unwrap();
    }

    /// Two answers for one address, to two destinations, each checked against the table while
    /// it had a different owner (a move the watch missed in between): once the address has left
    /// the table, the earlier answer's ack, coming first, finds the later observation and is
    /// refused (the helper matches addresses, so its grant would be the new owner's), and the
    /// later answer's ack still finds its own observation the newest.
    #[tokio::test]
    async fn a_later_answers_observation_of_a_move_refuses_an_earlier_answers_ack() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (b, m) = ([0x02, 0, 0, 0, 0, 2], [0x02, 0, 0, 0, 0, 3]);
        let (k1, k2) = (
            pkey("192.168.1.50", "100.100.100.100"),
            pkey("192.168.1.50", "100.100.100.101"),
        );
        let ip = k1.src.unwrap();
        c.neighbours.replace(&[(ip, b)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: b, ip });
        let pause = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause));
        let first = {
            let c = Arc::clone(&c);
            tokio::spawn(async move { ensure_mac(&c, ip, b, k1.dst, 600).await })
        };
        assert!(until(Duration::from_secs(5), || !ops_on(&f, &k1).is_empty()).await);
        // ip moves to m; the watch's event for it never arrives. m answers too, its ensure
        // queued behind b's, which the helper holds.
        c.neighbours.replace(&[(ip, m)]);
        let second = {
            let c = Arc::clone(&c);
            tokio::spawn(async move { ensure_mac(&c, ip, m, k2.dst, 600).await })
        };
        assert!(until(Duration::from_secs(5), || c.inflight().contains_key(&k2)).await);
        c.neighbours.replace(&[]);
        pause.notify_one();
        first.await.unwrap();
        second.await.unwrap();
        assert!(
            !dns_granted(&c, &k1, &b),
            "b's grant on the address m was seen with since"
        );
        assert!(
            dns_granted(&c, &k2, &m),
            "m's answer, checked later while ip was m's"
        );
    }

    /// As above with the later observation recorded in the last-seen record and then evicted
    /// from it while the earlier answer's ack is held: the observation went to the earlier
    /// answer's flight too, and its ack is still refused.
    #[tokio::test]
    async fn a_later_answers_observation_reaches_an_earlier_flight_after_an_eviction() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (b, m) = ([0x02, 0, 0, 0, 0, 2], [0x02, 0, 0, 0, 0, 3]);
        let (k1, k2) = (
            pkey("192.168.1.50", "100.100.100.100"),
            pkey("192.168.1.50", "100.100.100.101"),
        );
        let ip = k1.src.unwrap();
        c.neighbours.replace(&[(ip, b)]);
        let pause = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause));
        let first = {
            let c = Arc::clone(&c);
            tokio::spawn(async move { ensure_mac(&c, ip, b, k1.dst, 600).await })
        };
        assert!(until(Duration::from_secs(5), || !ops_on(&f, &k1).is_empty()).await);
        // ip moves to m; the watch's event for it never arrives.
        c.neighbours.replace(&[(ip, m)]);
        let second = {
            let c = Arc::clone(&c);
            tokio::spawn(async move { ensure_mac(&c, ip, m, k2.dst, 600).await })
        };
        assert!(until(Duration::from_secs(5), || c.inflight().contains_key(&k2)).await);
        assert_eq!(c.records().seen.get(&ip).map(|e| e.0), Some(m));
        // Evicted at the bound before b's ack.
        c.records().seen.remove(&ip);
        c.neighbours.replace(&[]);
        pause.notify_one();
        first.await.unwrap();
        second.await.unwrap();
        assert!(
            !dns_granted(&c, &k1, &b),
            "b's grant on the address m was seen with since"
        );
        assert!(dns_granted(&c, &k2, &m));
    }

    /// As above with the last-seen record at its bound and the address in it for neither
    /// answer, so neither observation can be recorded there: the later one goes to the earlier
    /// answer's flight instead, and its ack is still refused.
    #[tokio::test]
    async fn a_later_answers_observation_reaches_an_earlier_flight_at_the_bound() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (b, m) = ([0x02, 0, 0, 0, 0, 2], [0x02, 0, 0, 0, 0, 3]);
        let (k1, k2) = (
            pkey("192.168.1.50", "100.100.100.100"),
            pkey("192.168.1.50", "100.100.100.101"),
        );
        let ip = k1.src.unwrap();
        c.neighbours.replace(&[(ip, b)]);
        for i in 0..=crate::neighbours::MAX_ADDRESSES as u32 {
            c.saw(
                IpAddr::from((0x0a00_0000 | i).to_be_bytes()),
                [0x02, 0, 0, 0, 0, 9],
            );
        }
        assert!(c.records().seen.len() > crate::neighbours::MAX_ADDRESSES);
        let pause = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause));
        let first = {
            let c = Arc::clone(&c);
            tokio::spawn(async move { ensure_mac(&c, ip, b, k1.dst, 600).await })
        };
        assert!(until(Duration::from_secs(5), || !ops_on(&f, &k1).is_empty()).await);
        // ip moves to m; the watch's event for it never arrives.
        c.neighbours.replace(&[(ip, m)]);
        let second = {
            let c = Arc::clone(&c);
            tokio::spawn(async move { ensure_mac(&c, ip, m, k2.dst, 600).await })
        };
        assert!(until(Duration::from_secs(5), || c.inflight().contains_key(&k2)).await);
        assert!(!c.records().seen.contains_key(&ip));
        c.neighbours.replace(&[]);
        pause.notify_one();
        first.await.unwrap();
        second.await.unwrap();
        assert!(
            !dns_granted(&c, &k1, &b),
            "b's grant on the address m was seen with since"
        );
        assert!(dns_granted(&c, &k2, &m));
    }

    /// An ack's own observation of the table runs under the inflight lock, which the ack holds
    /// from taking its flight out of the map through its ownership decision: an observation
    /// elsewhere (which holds the same lock) either reached the flight first or comes after.
    #[tokio::test]
    async fn an_acks_owner_is_decided_under_the_inflight_lock() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let b = [0x02, 0, 0, 0, 0, 2];
        let k = pkey("192.168.1.50", "100.100.100.100");
        let ip = k.src.unwrap();
        c.neighbours.replace(&[(ip, b)]);
        let pause = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause));
        let answer = {
            let c = Arc::clone(&c);
            tokio::spawn(async move { ensure_mac(&c, ip, b, k.dst, 600).await })
        };
        assert!(until(Duration::from_secs(5), || !ops_on(&f, &k).is_empty()).await);
        let held = Arc::new(AtomicBool::new(false));
        let hook = {
            let (c, held) = (Arc::clone(&c), Arc::clone(&held));
            Box::new(move || held.store(c.inflight.try_lock().is_err(), Relaxed))
        };
        *c.between_order_and_read.lock().unwrap() = Some(hook);
        pause.notify_one();
        answer.await.unwrap();
        assert!(
            held.load(Relaxed),
            "the ack's owner is decided outside the inflight lock"
        );
        assert!(dns_granted(&c, &k, &b));
    }

    /// A lookup off the query path (a grant's ownership check) that finds a move the watch
    /// missed gives it to the address's pending flights too: with its record then evicted and
    /// the address out of the table, an earlier answer's ack is still refused.
    #[tokio::test]
    async fn a_lookups_observation_reaches_a_pending_flight_after_an_eviction() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (b, m) = ([0x02, 0, 0, 0, 0, 2], [0x02, 0, 0, 0, 0, 3]);
        let k = pkey("192.168.1.50", "100.100.100.100");
        let ip = k.src.unwrap();
        c.neighbours.replace(&[(ip, b)]);
        let pause = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause));
        let answer = {
            let c = Arc::clone(&c);
            tokio::spawn(async move { ensure_mac(&c, ip, b, k.dst, 600).await })
        };
        assert!(until(Duration::from_secs(5), || !ops_on(&f, &k).is_empty()).await);
        // ip moves to m; the watch's event for it never arrives, but a lookup sees m.
        c.neighbours.replace(&[(ip, m)]);
        assert_eq!(c.owner_mac(&ip), Some(m));
        assert!(
            c.inflight()
                .get(&k)
                .is_some_and(|f| f.seen.is_some_and(|(o, _)| o == m))
        );
        // Evicted at the bound before b's ack.
        c.records().seen.remove(&ip);
        c.neighbours.replace(&[]);
        pause.notify_one();
        answer.await.unwrap();
        assert!(
            !dns_granted(&c, &k, &b),
            "b's grant on the address m was seen with since"
        );
    }

    /// A move the watch hears of only after the address has left the table (its event delayed)
    /// doesn't leave the device it moved from authorized: the owner the address left the table
    /// with goes ahead of that device's older sighting, so its grant there is refused.
    #[tokio::test]
    async fn a_move_heard_of_after_the_address_left_does_not_reauthorize_the_previous_owner() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b) = ([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]);
        let x: IpAddr = "192.168.1.50".parse().unwrap();
        let dst: IpAddr = "100.100.100.100".parse().unwrap();
        c.neighbours.replace(&[(x, a)]);
        assert_eq!(c.owner_mac(&x), Some(a));
        // x moves to b and then leaves the table; the watch hears of the move only now.
        c.neighbours.replace(&[(x, b)]);
        c.neighbours.replace(&[]);
        c.neighbour_event(NeighbourEvent::Gained { mac: b, ip: x });
        assert_eq!(c.owner_mac(&x), Some(b));
        let a_text = crate::neighbours::format_mac(&a);
        assert!(
            c.grant_allow(&a_text, &[x], dst, 600).await.is_err(),
            "a's grant on the address b held last"
        );
    }

    /// A device's `Gained` handled after its address has left the table, with another device
    /// the one it left with, backfills none of the event's device's grants there: nobody holds
    /// the address, and the owner it left with goes ahead of the event's.
    #[tokio::test]
    async fn a_delayed_gain_after_the_address_left_backfills_nothing() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (b, m) = ([0x02, 0, 0, 0, 0, 2], [0x02, 0, 0, 0, 0, 3]);
        let (x, y): (IpAddr, IpAddr) = ("192.168.1.50".parse().unwrap(), "192.168.1.51".parse().unwrap());
        let dst: IpAddr = "100.100.100.100".parse().unwrap();
        // b holds a live DNS grant, from an answer on its other address.
        c.neighbours.replace(&[(y, b)]);
        ensure_mac(&c, y, b, dst, 600).await;
        assert!(c.live_exp(&pkey("192.168.1.51", "100.100.100.100")).is_some());
        // x was m's when it left the table; b's earlier Gained for it is handled only now.
        c.neighbours.replace(&[(y, b), (x, m)]);
        c.neighbours.replace(&[(y, b)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: b, ip: x });
        assert!(
            c.live_exp(&pkey("192.168.1.50", "100.100.100.100")).is_none(),
            "b's grant backfilled onto the address m left with"
        );
        assert_eq!(c.owner_mac(&x), Some(m));
    }

    /// Past the bound of departures, an address whose last sighting names one device and whose
    /// watch record names another is disputed: neither device is granted it, and a delayed
    /// event for either doesn't settle it.
    #[tokio::test]
    async fn an_address_with_disagreeing_records_is_nobodys() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b) = ([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]);
        let x: IpAddr = "192.168.1.50".parse().unwrap();
        let dst: IpAddr = "100.100.100.100".parse().unwrap();
        c.neighbours.replace(&[(x, a)]);
        assert_eq!(c.owner_mac(&x), Some(a));
        // x moves to b and leaves the table; the watch hears of the move only then.
        c.neighbours.replace(&[(x, b)]);
        c.neighbours.replace(&[]);
        c.neighbour_event(NeighbourEvent::Gained { mac: b, ip: x });
        // Its departure is pushed out by others'.
        for i in 0..=crate::neighbours::MAX_ADDRESSES as u32 {
            let ip = IpAddr::from((0x0a00_0000 | i).to_be_bytes());
            c.neighbours.apply(&[
                crate::neighbours::Change::Upsert {
                    ip,
                    mac: [0x02, 0, 0, 0, 0, 9],
                },
                crate::neighbours::Change::Remove { ip },
            ]);
        }
        assert_eq!(c.neighbours.departed(&x), None);
        assert_eq!(c.records().seen.get(&x).map(|e| e.0), Some(a));
        assert_eq!(c.records().watch.get(&x), Some(&b));
        // An earlier Gained of a's, handled only now, doesn't settle it: its order is unknown.
        c.neighbour_event(NeighbourEvent::Gained { mac: a, ip: x });
        assert_eq!(c.records().watch.get(&x), Some(&b));
        for (who, mac) in [("a", a), ("b", b)] {
            let text = crate::neighbours::format_mac(&mac);
            assert!(
                c.grant_allow(&text, &[x], dst, 600).await.is_err(),
                "{who} granted a disputed address"
            );
        }
    }

    /// The watch's owner record is bounded by letting its older half go, not by clearing it
    /// (#129): filled past its bound, it keeps its side of a recent dispute with a last
    /// sighting, so the address stays nobody's rather than going to the device last seen with it.
    #[tokio::test]
    async fn a_dispute_outlives_the_watch_records_bound() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b, m) = (
            [0x02, 0, 0, 0, 0, 1],
            [0x02, 0, 0, 0, 0, 2],
            [0x02, 0, 0, 0, 0, 9],
        );
        let x: IpAddr = "192.168.1.50".parse().unwrap();
        let dst: IpAddr = "100.100.100.100".parse().unwrap();
        let other = |i: u32| IpAddr::from((0x0a00_0000 | i).to_be_bytes());
        let bound = crate::neighbours::MAX_ADDRESSES;
        // The watch records other addresses' owners up to the bound.
        for i in 0..bound as u32 {
            c.neighbour_event(NeighbourEvent::Gained { mac: m, ip: other(i) });
        }
        assert_eq!(c.records().watch.len(), bound);
        // x is seen with a, moves to b and leaves the table; the watch hears of the move only
        // then, and records b.
        c.neighbours.replace(&[(x, a)]);
        assert_eq!(c.owner_mac(&x), Some(a));
        c.neighbours.replace(&[(x, b)]);
        c.neighbours.replace(&[]);
        c.neighbour_event(NeighbourEvent::Gained { mac: b, ip: x });
        // More records past the bound, from every path that makes one: the watch's, a grant's
        // and an answer's ack.
        let y: IpAddr = "192.168.1.51".parse().unwrap();
        c.neighbour_event(NeighbourEvent::Gained {
            mac: m,
            ip: other(bound as u32),
        });
        c.neighbours.replace(&[(y, m)]);
        c.grant_allow(&crate::neighbours::format_mac(&m), &[y], dst, 600)
            .await
            .unwrap();
        let z: IpAddr = "192.168.1.52".parse().unwrap();
        c.neighbours.replace(&[(y, m), (z, m)]);
        assert_eq!(ensure_mac(&c, z, m, dst, 600).await.refusal, None);
        assert!(until(Duration::from_secs(5), || c.records().watch.get(&z) == Some(&m)).await);
        // Its departure is pushed out by others'.
        for i in 0..=bound as u32 {
            let ip = other(i);
            c.neighbours.apply(&[
                crate::neighbours::Change::Upsert { ip, mac: m },
                crate::neighbours::Change::Remove { ip },
            ]);
        }
        assert_eq!(c.neighbours.departed(&x), None);
        {
            let records = c.records();
            let owners = &records.watch;
            assert!(owners.len() <= bound, "{}", owners.len());
            assert_eq!(owners.get(&x), Some(&b), "the newer half stays");
            assert_eq!(owners.get(&y), Some(&m));
            assert_eq!(owners.get(&z), Some(&m));
            assert_eq!(owners.get(&other(0)), None, "the older half goes");
        }
        assert_eq!(c.records().seen.get(&x).map(|e| e.0), Some(a));
        assert!(is_disputed(&c.owner_mac(&x).unwrap()));
        for (who, mac) in [("a", a), ("b", b)] {
            let text = crate::neighbours::format_mac(&mac);
            assert!(
                c.grant_allow(&text, &[x], dst, 600).await.is_err(),
                "{who} granted a disputed address"
            );
        }
    }

    /// Past its bound, the watch's record lists its older half to go, by the order each record
    /// was made in: a record made again is renewed. A record changed since it was listed stays.
    #[test]
    fn the_watch_records_older_half_goes_past_its_bound() {
        let mut o = WatchOwners::default();
        let bound = crate::neighbours::MAX_ADDRESSES as u32;
        let ip = |i: u32| IpAddr::from((0x0a00_0000 | i).to_be_bytes());
        let (a, b) = ([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]);
        for i in 0..bound {
            o.insert(ip(i), a);
        }
        assert!(o.older_half().is_empty(), "within the bound");
        // The watch renews the second record.
        assert_eq!(o.insert(ip(1), b), Some(a));
        assert_eq!(o.len(), bound as usize);
        o.insert(ip(bound), b);
        let older = o.older_half();
        assert_eq!(older.len(), bound as usize / 2 + 1);
        // Renewed after it was listed: it stays.
        o.insert(ip(2), a);
        o.drop_unchanged(&older);
        assert_eq!(o.len(), bound as usize / 2 + 1);
        assert_eq!(o.get(&ip(0)), None);
        assert_eq!(o.get(&ip(1)), Some(&b));
        assert_eq!(o.get(&ip(2)), Some(&a));
        assert_eq!(o.get(&ip(bound / 2)), None);
        assert_eq!(o.get(&ip(bound / 2 + 2)), Some(&a));
        assert_eq!(o.get(&ip(bound)), Some(&b));
    }

    /// A record kept when the watch's went past its bound counts as the watch's record of the
    /// address: a grant, which records an owner only where none is known, doesn't replace it;
    /// the watch's new record of the address does, and the kept one goes.
    #[test]
    fn a_kept_record_counts_until_the_watch_records_the_address_again() {
        let mut r = OwnerRecords::default();
        let ip: IpAddr = "192.168.1.50".parse().unwrap();
        let (w, x) = ([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]);
        r.kept.insert(ip, w);
        assert_eq!(r.watch_of(&ip), Some(w));
        r.record_watch_new(ip, x);
        assert_eq!(r.watch_of(&ip), Some(w), "a grant replaced the kept record");
        assert_eq!(r.record_watch(ip, x), Some(w));
        assert_eq!(r.watch_of(&ip), Some(x));
        assert!(r.kept.is_empty());
    }

    /// Every departure the neighbour table holds goes past its bound: as many addresses (from
    /// `base` up) join and leave it after them.
    fn push_departures_out(c: &FwClient, base: u32) {
        let m = [0x02, 0, 0, 0, 0, 0x99];
        for i in 0..=crate::neighbours::MAX_ADDRESSES as u32 {
            let ip = IpAddr::from((base | i).to_be_bytes());
            c.neighbours.apply(&[
                crate::neighbours::Change::Upsert { ip, mac: m },
                crate::neighbours::Change::Remove { ip },
            ]);
        }
    }

    /// The watch records owners for addresses out of the table (from `base` up) until its record
    /// holds `to`, and is never past its bound after any of them (its high-water mark).
    fn fill_watch(c: &FwClient, base: u32, to: usize) {
        let m = [0x02, 0, 0, 0, 0, 0x98];
        let mut i = 0;
        while c.records().watch.len() < to {
            c.neighbour_event(NeighbourEvent::Gained {
                mac: m,
                ip: IpAddr::from((base | i).to_be_bytes()),
            });
            assert!(c.records().watch.len() <= crate::neighbours::MAX_ADDRESSES);
            i += 1;
        }
    }

    /// Makes `x` disputed between `seen` and `watched`: seen with `seen` in the table, it moves
    /// to `watched` and leaves; the watch hears of the move only then. Its departure is then
    /// the caller's to push out.
    fn dispute(c: &FwClient, live: &[(IpAddr, Mac)], x: IpAddr, seen: Mac, watched: Mac) {
        let with = |m: Mac| [live, &[(x, m)]].concat();
        c.neighbours.replace(&with(seen));
        assert_eq!(c.owner_mac(&x), Some(seen));
        c.neighbours.replace(&with(watched));
        c.neighbours.replace(live);
        c.neighbour_event(NeighbourEvent::Gained { mac: watched, ip: x });
    }

    /// Whether `x` is refused to each of `macs` and given to none of them.
    async fn refused_to(c: &FwClient, x: IpAddr, macs: &[Mac], dst: IpAddr) -> bool {
        for mac in macs {
            if c.grant_allow(&crate::neighbours::format_mac(mac), &[x], dst, 600)
                .await
                .is_ok()
            {
                return false;
            }
        }
        true
    }

    /// An older dispute outlives the watch's record going past its bound, whichever path takes
    /// it there (#129): a grant and an answer's ack each drop the record's older half, holding
    /// the watch's side of a dispute with a last sighting, and the address stays nobody's rather
    /// than going back to the device last seen with it; an address both records give one owner
    /// keeps it. A fresh observation of the table settles a dispute: its owner is then granted
    /// it, before and after it leaves the table again, and the other device isn't.
    #[tokio::test]
    async fn an_older_dispute_outlives_the_watch_records_bound_on_every_path() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b, a2, b2, c3, m) = (
            [0x02, 0, 0, 0, 0, 1],
            [0x02, 0, 0, 0, 0, 2],
            [0x02, 0, 0, 0, 0, 3],
            [0x02, 0, 0, 0, 0, 4],
            [0x02, 0, 0, 0, 0, 5],
            [0x02, 0, 0, 0, 0, 6],
        );
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let (x1, x2, y, z1, z2) = (
            ip("192.168.1.50"),
            ip("192.168.1.51"),
            ip("192.168.1.52"),
            ip("192.168.1.60"),
            ip("192.168.1.61"),
        );
        let dst = ip("100.100.100.100");
        let bound = crate::neighbours::MAX_ADDRESSES;
        // The oldest records: x1 disputed between a and b, y given c3 by both records.
        dispute(&c, &[], x1, a, b);
        c.neighbours.replace(&[(y, c3)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: c3, ip: y });
        c.neighbours.replace(&[]);
        push_departures_out(&c, 0x0a00_0000);
        fill_watch(&c, 0xac10_0000, bound - 1);
        // The newest record before the bound: x2 disputed between a2 and b2.
        dispute(&c, &[], x2, a2, b2);
        assert_eq!(c.records().watch.len(), bound);
        assert!(is_disputed(&c.owner_mac(&x1).unwrap()));
        // A grant takes the record past its bound: its older half goes, x1's and y's with it.
        c.neighbours.replace(&[(z1, m)]);
        c.grant_allow(&crate::neighbours::format_mac(&m), &[z1], dst, 600)
            .await
            .unwrap();
        assert_eq!(c.records().watch.len(), bound / 2);
        assert_eq!(c.records().watch.get(&x1), None);
        assert_eq!(c.records().watch.get(&x2), Some(&b2));
        assert!(is_disputed(&c.owner_mac(&x1).unwrap()));
        assert!(refused_to(&c, x1, &[a, b], dst).await, "x1 went to a side");
        assert_eq!(c.owner_mac(&y), Some(c3));
        assert!(refused_to(&c, y, &[a, m], dst).await);
        // x2's departure goes too; an answer's ack takes the record past its bound again.
        push_departures_out(&c, 0x0a02_0000);
        fill_watch(&c, 0xac12_0000, bound);
        c.neighbours.replace(&[(z1, m), (z2, m)]);
        assert_eq!(ensure_mac(&c, z2, m, dst, 600).await.refusal, None);
        assert!(
            until(Duration::from_secs(5), || c.records().watch.len()
                <= bound / 2 + 1)
            .await
        );
        assert_eq!(c.records().watch.get(&x2), None);
        assert!(is_disputed(&c.owner_mac(&x2).unwrap()));
        assert!(refused_to(&c, x2, &[a2, b2], dst).await, "x2 went to a side");
        assert!(refused_to(&c, x1, &[a, b], dst).await, "x1 went to a side");
        // The table shows x1 again, as b's: b is granted it, in the table and once it left.
        c.neighbours.replace(&[(z1, m), (z2, m), (x1, b)]);
        assert_eq!(c.owner_mac(&x1), Some(b));
        assert!(
            c.grant_allow(&crate::neighbours::format_mac(&b), &[x1], dst, 600)
                .await
                .is_ok()
        );
        assert!(refused_to(&c, x1, &[a], dst).await);
        c.neighbours.replace(&[(z1, m), (z2, m)]);
        assert_eq!(c.owner_mac(&x1), Some(b));
        assert!(refused_to(&c, x1, &[a], dst).await);
    }

    /// An ack pending while the watch's record goes past its bound is settled as it would have
    /// been against the record (#129): the answer's flight saw the address with a device the
    /// watch's record disputes, and with no departure or last sighting left, the ack is refused
    /// rather than taken as that device's. The device's next answer, once the table shows the
    /// address as its own, is granted.
    #[tokio::test]
    async fn an_ack_pending_while_the_watch_record_goes_past_its_bound_stays_disputed() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b, m) = (
            [0x02, 0, 0, 0, 0, 1],
            [0x02, 0, 0, 0, 0, 2],
            [0x02, 0, 0, 0, 0, 9],
        );
        let k = pkey("192.168.1.50", "100.100.100.100");
        let x = k.src.unwrap();
        let bound = crate::neighbours::MAX_ADDRESSES;
        // The watch records b; x moves to a without its event, and a's answer goes out.
        c.neighbours.replace(&[(x, b)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: b, ip: x });
        c.neighbours.replace(&[(x, a)]);
        let pause = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause));
        let (_, ()) = tokio::join!(ensure_mac(&c, x, a, k.dst, 600), async {
            assert!(until(Duration::from_secs(5), || !ops_on(&f, &k).is_empty()).await);
            // While the helper holds the ack, x leaves the table, and its departure and its last
            // sighting go past their bounds: more addresses than either keeps join, are seen and
            // leave after it. Only the flight and the watch's record name its owner.
            c.neighbours.replace(&[]);
            let others: Vec<(IpAddr, Mac)> = (0..bound as u32 + 2)
                .map(|i| (IpAddr::from((0x0a00_0000 | i).to_be_bytes()), m))
                .collect();
            for part in others.chunks(bound / 2) {
                c.neighbours.replace(part);
                for (ip, _) in part {
                    c.owner_mac(ip);
                }
            }
            c.neighbours.replace(&[]);
            assert_eq!(c.neighbours.departed(&x), None);
            assert!(!c.records().seen.contains_key(&x));
            assert_eq!(c.owner_mac(&x), Some(b), "the watch's record alone");
            // The watch's record goes past its bound, x's record with its older half.
            fill_watch(&c, 0xac10_0000, bound);
            assert_eq!(c.records().watch.get(&x), Some(&b));
            c.neighbour_event(NeighbourEvent::Gained {
                mac: m,
                ip: IpAddr::from([172, 31, 0, 1]),
            });
            assert_eq!(c.records().watch.get(&x), None);
            pause.notify_one();
        });
        assert!(until(Duration::from_secs(5), || !c.inflight().contains_key(&k)).await);
        assert!(c.live_exp(&k).is_none(), "a's ack was taken against the dispute");
        // The table shows x as a's: a's next answer is granted.
        c.neighbours.replace(&[(x, a)]);
        assert_eq!(ensure_mac(&c, x, a, k.dst, 600).await.refusal, None);
        assert!(until(Duration::from_secs(5), || c.live_exp(&k).is_some()).await);
    }

    /// An answer for a device known by its address alone (an address-scoped request).
    async fn ensure_addr(c: &FwClient, client: IpAddr, dst: IpAddr, ttl: u32) -> FwOutcome {
        let device = DeviceKey::Addr(client);
        let firewall = ProfileFirewall::default();
        let addrs = [FwAddr {
            ip: dst,
            client_ttl: ttl,
        }];
        c.ensure(&FwRequest {
            client,
            device: &device,
            profile: "p",
            firewall: &firewall,
            addrs: &addrs,
        })
        .await
    }

    /// The watch's record past its bound by one more address: its older half is folded and goes.
    fn cross_watch_bound(c: &FwClient) {
        cross_watch_bound_at(c, 0xac10_0000);
    }

    /// [`cross_watch_bound`] with the watch recording addresses from `base` up until it crosses
    /// (some may be recorded already), never past its bound after any of them.
    fn cross_watch_bound_at(c: &FwClient, base: u32) {
        let m = [0x02, 0, 0, 0, 0, 0x98];
        let bound = crate::neighbours::MAX_ADDRESSES;
        for i in 0.. {
            let before = c.records().watch.len();
            c.neighbour_event(NeighbourEvent::Gained {
                mac: m,
                ip: IpAddr::from((base | i).to_be_bytes()),
            });
            let after = c.records().watch.len();
            assert!(after <= bound);
            if after < before {
                assert!(after <= bound / 2 + 1);
                return;
            }
        }
    }

    /// A dispute names no device (#129): once the watch's side of one has been folded into the
    /// last sighting, an address-scoped answer's ack, which would adopt the owner it finds,
    /// doesn't adopt the dispute. It is refused: no pair is installed and the watch records no
    /// owner. The address stays nobody's until the table shows it again.
    #[tokio::test]
    async fn an_address_scoped_ack_never_adopts_a_folded_dispute() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b) = ([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]);
        let k = pkey("192.168.1.50", "100.100.100.100");
        let x = k.src.unwrap();
        dispute(&c, &[], x, a, b);
        push_departures_out(&c, 0x0a00_0000);
        cross_watch_bound(&c);
        assert_eq!(c.records().watch.get(&x), None);
        assert!(is_disputed(&c.owner_mac(&x).unwrap()));
        ensure_addr(&c, x, k.dst, 600).await;
        assert!(until(Duration::from_secs(5), || !c.inflight().contains_key(&k)).await);
        assert!(c.live_exp(&k).is_none(), "a pair from the dispute");
        assert_eq!(c.records().watch.get(&x), None);
        assert!(is_disputed(&c.owner_mac(&x).unwrap()));
        assert!(refused_to(&c, x, &[a, b], k.dst).await);
        // The table shows x as a's: a's answer is granted.
        c.neighbours.replace(&[(x, a)]);
        assert_eq!(ensure_mac(&c, x, a, k.dst, 600).await.refusal, None);
        assert!(until(Duration::from_secs(5), || c.live_exp(&k).is_some()).await);
    }

    /// An ack pending with no sighting of its own is checked against the watch's record (#129):
    /// when that record goes past its bound, the flight keeps it. An address-scoped answer for
    /// an address only the watch knew is still adopted by the watch's owner; one for another
    /// address, observed with a third device after the fold (no record of the watch's since),
    /// is disputed against the kept record as it would have been against the record itself.
    #[tokio::test]
    async fn a_pending_ack_without_a_sighting_keeps_the_watch_record_across_a_fold() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (b, m) = ([0x02, 0, 0, 0, 0, 2], [0x02, 0, 0, 0, 0, 3]);
        let (k1, k2) = (
            pkey("192.168.1.50", "100.100.100.100"),
            pkey("192.168.1.51", "100.100.100.100"),
        );
        let (x1, x2) = (k1.src.unwrap(), k2.src.unwrap());
        // The watch records b for two addresses the table never showed.
        for x in [x1, x2] {
            c.neighbour_event(NeighbourEvent::Gained { mac: b, ip: x });
        }
        assert_eq!(c.owner_mac(&x1), Some(b));
        let pause = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause));
        let (_, _, ()) = tokio::join!(
            ensure_addr(&c, x1, k1.dst, 600),
            ensure_addr(&c, x2, k2.dst, 600),
            async {
                assert!(
                    until(Duration::from_secs(5), || !ops_on(&f, &k1).is_empty()
                        && !ops_on(&f, &k2).is_empty())
                    .await
                );
                cross_watch_bound(&c);
                assert_eq!(c.records().watch.get(&x1), None);
                assert_eq!(c.records().watch.get(&x2), None);
                // After the fold, the table shows x2 as m's, and it leaves; its departure goes.
                c.neighbours.replace(&[(x2, m)]);
                assert_eq!(c.owner_mac(&x2), Some(m));
                c.neighbours.replace(&[]);
                push_departures_out(&c, 0x0a00_0000);
                pause.notify_one();
            }
        );
        for k in [k1, k2] {
            assert!(until(Duration::from_secs(5), || !c.inflight().contains_key(&k)).await);
        }
        let owner = |k: &FwKey| c.shadow().get(k).and_then(|e| e.dns_owner);
        assert_eq!(
            owner(&k1),
            Some(owner_of_mac(&b)),
            "x1's answer lost the watch's owner"
        );
        assert_eq!(c.records().watch.get(&x1), Some(&b));
        assert_eq!(
            owner(&k2),
            None,
            "x2's sighting alone settled the record's dispute"
        );
        assert!(c.live_exp(&k2).is_none());
    }

    /// The owner records are read in one step with whatever changes them (#129): an eviction at
    /// the bound, then later evidence. The dispute the kept record holds stays one for any reader
    /// (a cleanup after an allows write deciding whether an address moved keeps the device's
    /// entry), and a newer sighting alone doesn't settle it, as with the record in the watch's
    /// map; a newer record of the watch's does, once the address left the table again.
    #[tokio::test]
    async fn owner_reads_follow_a_fold_and_only_newer_evidence_after_it() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, d, e) = (
            [0x02, 0, 0, 0, 0, 1],
            [0x02, 0, 0, 0, 0, 4],
            [0x02, 0, 0, 0, 0, 5],
        );
        let (x, y): (IpAddr, IpAddr) = ("192.168.1.50".parse().unwrap(), "192.168.1.51".parse().unwrap());
        let none = crate::neighbours::NeighbourMap::default();
        dispute(&c, &[], x, a, d);
        dispute(&c, &[], y, a, d);
        push_departures_out(&c, 0x0a00_0000);
        let read = |ip: &IpAddr| c.owner_mac_in(&none, ip);
        assert!(read(&x).is_some_and(|m| is_disputed(&m)));
        cross_watch_bound(&c);
        assert_eq!(c.records().watch.get(&x), None);
        assert_eq!(c.owner_records(&x).0, Some(d), "kept for the sighting");
        // Nothing newer: still disputed, for a cleanup's read and for a grant.
        for ip in [x, y] {
            assert!(read(&ip).is_some_and(|m| is_disputed(&m)), "{ip}");
            assert!(c.device_keeps(&crate::neighbours::format_mac(&d), &ip));
            assert!(refused_to(&c, ip, &[a, d], "100.100.100.100".parse().unwrap()).await);
        }
        // A newer sighting of x alone, once x has left again: still disputed.
        c.neighbours.replace(&[(x, e)]);
        assert_eq!(c.owner_mac(&x), Some(e));
        c.neighbours.replace(&[]);
        push_departures_out(&c, 0x0a02_0000);
        assert!(read(&x).is_some_and(|m| is_disputed(&m)));
        // A newer record of the watch's for y, with the last sighting naming the same device.
        c.neighbours.replace(&[(y, e)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: e, ip: y });
        c.neighbours.replace(&[]);
        push_departures_out(&c, 0x0a04_0000);
        assert_eq!(c.owner_records(&y).0, Some(e));
        assert_eq!(read(&y), Some(e));
    }

    /// Pending address-scoped answers' acks, in one model run: each address's watch record
    /// names `w`, the address moves to `d` without the watch hearing of it and leaves the table
    /// with `d`, and an answer for it awaits its ack; the record is evicted at its bound in
    /// between, or not (`evict`). Then x2's late event for `d` arrives (a move), and x3 is back
    /// in the table with `w`, its event too. Returns each answer's key's DNS owner afterwards.
    async fn pending_ack_model(evict: bool) -> Vec<Option<u64>> {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (w, d) = ([0x02, 0, 0, 0, 0, 2], [0x02, 0, 0, 0, 0, 3]);
        let keys = [
            pkey("192.168.1.50", "100.100.100.100"),
            pkey("192.168.1.51", "100.100.100.100"),
            pkey("192.168.1.52", "100.100.100.100"),
        ];
        let [x1, x2, x3] = keys.map(|k| k.src.unwrap());
        for x in [x1, x2, x3] {
            c.neighbours.replace(&[(x, w)]);
            c.neighbour_event(NeighbourEvent::Gained { mac: w, ip: x });
            c.neighbours.replace(&[(x, d)]);
            c.neighbours.replace(&[]);
            assert_eq!(c.neighbours.departed(&x), Some(d));
        }
        let pause = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause));
        let (_, _, _, ()) = tokio::join!(
            ensure_addr(&c, x1, keys[0].dst, 600),
            ensure_addr(&c, x2, keys[1].dst, 600),
            ensure_addr(&c, x3, keys[2].dst, 600),
            async {
                assert!(
                    until(Duration::from_secs(5), || keys
                        .iter()
                        .all(|k| !ops_on(&f, k).is_empty()))
                    .await
                );
                if evict {
                    cross_watch_bound(&c);
                    for x in [x1, x2, x3] {
                        assert_eq!(c.records().watch.get(&x), None, "the record went");
                        assert_eq!(c.owner_records(&x).0, Some(w), "kept for the pending flight");
                    }
                }
                c.neighbour_event(NeighbourEvent::Gained { mac: d, ip: x2 });
                c.neighbours.replace(&[(x3, w)]);
                c.neighbour_event(NeighbourEvent::Gained { mac: w, ip: x3 });
                pause.notify_one();
            }
        );
        for k in &keys {
            assert!(until(Duration::from_secs(5), || !c.inflight().contains_key(k)).await);
        }
        keys.iter()
            .map(|k| c.shadow().get(k).and_then(|e| e.dns_owner))
            .collect()
    }

    /// A pending address-scoped answer's ack is decided as it would have been with the watch's
    /// record in force, whether the record was evicted at its bound meanwhile or not (#129):
    /// one whose departure names another device than the record is refused; a late event for
    /// that device is a move, and refuses it too; only the address back with the record's
    /// device, recorded by the watch, has the ack taken, as that device's.
    #[tokio::test]
    async fn a_pending_address_scoped_ack_keeps_its_decision_across_a_fold() {
        let kept = pending_ack_model(false).await;
        assert_eq!(kept, vec![None, None, Some(owner_of_mac(&[0x02, 0, 0, 0, 0, 2]))]);
        assert_eq!(pending_ack_model(true).await, kept, "eviction changed a decision");
    }

    /// The first discovery of an existing entry no device owns yet (a seeded one), by a device
    /// the address moved to without the watch hearing of it, in one model run: the watch's
    /// record names the address's first device (a grant made it); the record is evicted at its
    /// bound in between, or not (`evict`); the table shows the new device and it is observed
    /// there; then the watch's event for it (`via_event`) or the new device's answer. Returns the
    /// entry's DNS owner afterwards and whether the entry's earlier expiry went to the device.
    async fn first_discovery_model(evict: bool, via_event: bool) -> (Option<u64>, bool) {
        let f = fake(Duration::ZERO);
        let k = pkey("192.168.1.50", "100.100.100.100");
        f.st().dump.insert(sets::PICKET4.into(), vec![k.entry(3000)]);
        let c = client(&f.path);
        ready(&c).await;
        let (w, x) = ([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]);
        let ip = k.src.unwrap();
        c.neighbours.replace(&[(ip, w)]);
        c.grant_allow(
            &crate::neighbours::format_mac(&w),
            &[ip],
            "100.100.100.101".parse().unwrap(),
            600,
        )
        .await
        .unwrap();
        assert_eq!(c.records().watch.get(&ip), Some(&w));
        assert_eq!(c.shadow().get(&k).unwrap().dns_owner, None, "seeded, unowned");
        if evict {
            cross_watch_bound(&c);
            assert_eq!(c.records().watch.get(&ip), None);
        }
        // The address moves to x without the watch's event; a lookup observes it there.
        c.neighbours.replace(&[(ip, x)]);
        assert_eq!(c.owner_mac(&ip), Some(x));
        if via_event {
            c.neighbour_event(NeighbourEvent::Gained { mac: x, ip });
        } else {
            assert_eq!(ensure_mac(&c, ip, x, k.dst, 60).await.refusal, None);
            assert!(until(Duration::from_secs(5), || !c.inflight().contains_key(&k)).await);
        }
        let now = c.now_s();
        let e = c.shadow().get(&k).copied();
        (
            e.and_then(|e| e.dns_owner),
            e.is_some_and(|e| e.dns_exp > now + 1000),
        )
    }

    /// Who may adopt an existing unowned entry doesn't depend on whether the watch's record of
    /// its address was evicted (#129): with the record kept or evicted, a device the address
    /// moved to without the watch hearing of it doesn't inherit the entry's earlier expiry, by
    /// the watch's late event or by its own answer after a new observation of it. The answer
    /// gets the device its own expiry; the event takes the entry's access off.
    #[tokio::test]
    async fn first_discovery_of_an_existing_entry_is_the_same_with_the_record_evicted() {
        let x_owner = owner_of_mac(&[0x02, 0, 0, 0, 0, 2]);
        for (via_event, want) in [(true, (None, false)), (false, (Some(x_owner), false))] {
            let kept = first_discovery_model(false, via_event).await;
            let evicted = first_discovery_model(true, via_event).await;
            assert_eq!(kept, want, "via_event {via_event}, record kept");
            assert_eq!(
                evicted, kept,
                "via_event {via_event}: eviction changed the decision"
            );
        }
    }

    /// Two destinations of one source address, in one model run: entries for both are seeded
    /// (no device owns them), and the watch records `w` for the source (a grant made it). The
    /// record is evicted at its bound in between, or not (`evict`). The address moves to `m`
    /// without the watch hearing of it, and `m` answers for one destination, then the other.
    /// Returns the watch's record of the source after both acks, and whether each entry's
    /// seeded expiry went to `m`; then the watch's event for the move settles both as `m`'s.
    async fn shared_source_model(evict: bool) -> (Option<Mac>, bool, bool) {
        let f = fake(Duration::ZERO);
        let (k1, k2) = (
            pkey("192.168.1.50", "100.100.100.100"),
            pkey("192.168.1.50", "100.100.100.101"),
        );
        f.st()
            .dump
            .insert(sets::PICKET4.into(), vec![k1.entry(3000), k2.entry(3000)]);
        let c = client(&f.path);
        ready(&c).await;
        let (w, m) = ([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]);
        let ip = k1.src.unwrap();
        c.neighbours.replace(&[(ip, w)]);
        c.grant_allow(
            &crate::neighbours::format_mac(&w),
            &[ip],
            "100.100.100.102".parse().unwrap(),
            600,
        )
        .await
        .unwrap();
        if evict {
            cross_watch_bound(&c);
            assert_eq!(c.records().watch.get(&ip), None);
        }
        c.neighbours.replace(&[(ip, m)]);
        for k in [k1, k2] {
            assert_eq!(ensure_mac(&c, ip, m, k.dst, 60).await.refusal, None);
            assert!(until(Duration::from_secs(5), || !c.inflight().contains_key(&k)).await);
        }
        let now = c.now_s();
        let inherited = |k: &FwKey| c.shadow().get(k).is_some_and(|e| e.dns_exp > now + 1000);
        let out = (c.owner_records(&ip).0, inherited(&k1), inherited(&k2));
        c.neighbour_event(NeighbourEvent::Gained { mac: m, ip });
        assert_eq!(c.owner_records(&ip).0, Some(m));
        for k in [k1, k2] {
            assert!(c.live_exp(&k).is_some());
            assert_eq!(c.shadow().get(&k).unwrap().dns_owner, Some(owner_of_mac(&m)));
        }
        out
    }

    /// An answer's ack accepted for the device the table shows doesn't replace the watch's
    /// record of another device for its source (#129): the source's other destinations keep
    /// being decided against the record, so the device doesn't adopt the seeded entry of one
    /// through the ack of another; the watch's event for the move settles them. The same with
    /// the record kept or evicted.
    #[tokio::test]
    async fn an_ack_for_one_destination_leaves_the_sources_other_entries_decided_as_before() {
        let w = [0x02, 0, 0, 0, 0, 1];
        let kept = shared_source_model(false).await;
        assert_eq!(kept, (Some(w), false, false));
        assert_eq!(
            shared_source_model(true).await,
            kept,
            "eviction changed a decision"
        );
    }

    /// Disputes' lives across the watch's record going past its bound, in one model run. `x`
    /// and `y` are each seen with `l` after the watch recorded `w`, and have left the table
    /// (disputed); an address-scoped answer for `x` awaits its ack. The record is evicted at its
    /// bound in between, or not (`evict`), and the sightings are then as they were. `x` is seen
    /// with `l2` after that and leaves again; the ack is taken; the next fold finds the answer
    /// ended. The watch's delayed event for `l2` then arrives while `x`'s departure with `l2`
    /// is still recorded (no new sighting), and the departure goes. Last, `x` is seen with `w`.
    /// Returns the owner the records give at each step, and the answer's key's DNS owner.
    async fn dispute_lifecycle_model(evict: bool) -> Vec<Option<u64>> {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (w, l, l2) = (
            [0x02, 0, 0, 0, 0, 1],
            [0x02, 0, 0, 0, 0, 2],
            [0x02, 0, 0, 0, 0, 3],
        );
        let k = pkey("192.168.1.50", "100.100.100.100");
        let (x, y): (IpAddr, IpAddr) = (k.src.unwrap(), "192.168.1.51".parse().unwrap());
        let owner = |c: &FwClient, ip: IpAddr| c.owner_mac(&ip).map(|m| owner_of_mac(&m));
        // Seen with `mac` in the table, then gone from it (its departure recorded).
        let seen_with = |c: &FwClient, ip: IpAddr, mac: Mac| {
            c.neighbours.replace(&[(ip, mac)]);
            assert_eq!(c.owner_mac(&ip), Some(mac));
            c.neighbours.replace(&[]);
        };
        for ip in [x, y] {
            c.neighbours.replace(&[(ip, w)]);
            c.neighbour_event(NeighbourEvent::Gained { mac: w, ip });
            seen_with(&c, ip, l);
        }
        push_departures_out(&c, 0x0a00_0000);
        let mut steps = vec![owner(&c, x), owner(&c, y)];
        let pause = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause));
        let (_, ()) = tokio::join!(ensure_addr(&c, x, k.dst, 600), async {
            assert!(until(Duration::from_secs(5), || !ops_on(&f, &k).is_empty()).await);
            if evict {
                let before = [x, y].map(|ip| c.records().seen.get(&ip).copied());
                cross_watch_bound(&c);
                for (ip, was) in [x, y].into_iter().zip(before) {
                    assert_eq!(c.records().watch.get(&ip), None);
                    assert_eq!(c.records().seen.get(&ip).copied(), was, "the sighting changed");
                }
            }
            seen_with(&c, x, l2);
            pause.notify_one();
        });
        assert!(until(Duration::from_secs(5), || !c.inflight().contains_key(&k)).await);
        steps.push(c.shadow().get(&k).and_then(|e| e.dns_owner));
        if evict {
            let before = c.records().seen.get(&x).copied();
            cross_watch_bound_at(&c, 0xac20_0000);
            assert_eq!(c.records().seen.get(&x).copied(), before, "the sighting changed");
        }
        // The watch's delayed event for l2, decided by x's departure with l2; then that goes.
        assert_eq!(c.neighbours.departed(&x), Some(l2));
        c.neighbour_event(NeighbourEvent::Gained { mac: l2, ip: x });
        push_departures_out(&c, 0x0a02_0000);
        steps.extend([owner(&c, x), owner(&c, y)]);
        seen_with(&c, x, w);
        push_departures_out(&c, 0x0a04_0000);
        steps.push(owner(&c, x));
        steps
    }

    /// Disputes live the same across the watch's record going past its bound (#129): kept for
    /// what still settles against it, the record leaves the sightings as they were; the answer
    /// pending on one is refused; a dispute with no newer evidence stays one; the watch's
    /// delayed event for the device a departure names settles it as that device's, with no new
    /// sighting; a sighting that disagrees with that record is disputed again. Each step as
    /// without the eviction.
    #[tokio::test]
    async fn a_dispute_lives_the_same_across_an_eviction() {
        let disputed = Some(owner_of_mac(&DISPUTED));
        let l2 = Some(owner_of_mac(&[0x02, 0, 0, 0, 0, 3]));
        let kept = dispute_lifecycle_model(false).await;
        assert_eq!(kept, vec![disputed, disputed, None, l2, disputed, disputed]);
        assert_eq!(
            dispute_lifecycle_model(true).await,
            kept,
            "eviction changed a decision"
        );
    }

    /// A failed grant undoes what it staged on each key, and only that (#134): a key whose
    /// device's own allow was longer than the grant asked keeps it (that is what it staged), and
    /// a newer state on a key since the grant staged it stays, even one equal to the grant's ask.
    #[tokio::test]
    async fn a_failed_grant_undoes_only_what_it_staged() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let dev = "192.168.1.10";
        let keys = [
            pkey("192.168.1.10", "100.100.100.100"),
            pkey("192.168.1.11", "100.100.100.100"),
            pkey("192.168.1.12", "100.100.100.100"),
        ];
        let [k1, k2, k3] = keys;
        let srcs = keys.map(|k| k.src.unwrap());
        let allow_exp = |k: &FwKey| c.shadow().get(k).map(|e| e.allow_exp);
        // The device's longer allow on k1 and k2.
        c.grant_allow(dev, &srcs[..2], k1.dst, 1800).await.unwrap();
        commit(&c, "a-1", dev, &srcs[..2], k1.dst, 1800);
        let long = allow_exp(&k1).unwrap();
        // k3's entry is refused; while the helper holds the grant's ack, k2 takes a newer state
        // equal to what the grant asked (staged on k3).
        f.st().fail_src.push(srcs[2]);
        let pause = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause));
        let mut ask = 0;
        let (r, ()) = tokio::join!(c.grant_allow(dev, &srcs, k1.dst, 600), async {
            assert!(until(Duration::from_secs(5), || !ops_on(&f, &k3).is_empty()).await);
            ask = allow_exp(&k3).unwrap();
            assert!(ask < long);
            assert_eq!(allow_exp(&k1), Some(long), "the device's own longer allow staged");
            let now = c.now_s();
            let mut sh = c.shadow();
            let e = *sh.get(&k2).unwrap();
            sh.set_exps(&k2, e.dns_exp, e.dns_owner, ask, e.allow_owner, now);
            drop(sh);
            pause.notify_one();
        });
        assert!(r.is_err());
        // k1's own allow, at its committed end (in whole seconds).
        assert!(
            allow_exp(&k1).is_some_and(|e| e.abs_diff(long) <= 1),
            "{:?}",
            allow_exp(&k1)
        );
        assert_eq!(allow_exp(&k2), Some(ask), "the newer state on k2");
        assert!(c.live_exp(&k3).is_none());
    }

    /// A replay gives each key the allows as committed when it takes the shadow map (#134): a
    /// change written and applied just before it (an allow revoked, another shortened) isn't
    /// undone by it, and an allow the map holds longer than the store (a grant in flight, its
    /// write still to come) isn't lowered.
    #[tokio::test]
    async fn replay_follows_the_changes_committed_before_it() {
        use picket_api::logs::{AllowAction, AllowKind};
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let dev = "192.168.1.10";
        let stored = |id: &str, target: &str, secs: i64| {
            let mut a = crate::allows::tests::allow(id, AllowKind::Ip, secs);
            a.device = dev.into();
            a.source_addr = dev.into();
            a.target = target.into();
            a.addresses = vec![dev.into()];
            a
        };
        let (ka, kb) = (pkey(dev, "100.100.100.100"), pkey(dev, "100.100.100.101"));
        c.allows.upsert(stored("a-1", "100.100.100.100", 600)).unwrap();
        c.allows.upsert(stored("a-2", "100.100.100.101", 600)).unwrap();
        c.replay_allows();
        let left = |k: &FwKey| c.shadow().get(k).map(|e| e.allow_exp.saturating_sub(c.now_s()));
        assert!(left(&ka).is_some_and(|s| s >= 590), "{:?}", left(&ka));
        assert!(left(&kb).is_some_and(|s| s >= 590), "{:?}", left(&kb));
        // Just before the replay takes the map: a-1 revoked, a-2 shortened, each written, then
        // applied to the firewall.
        let (c2, shorter) = (Arc::clone(&c), stored("a-2", "100.100.100.101", 60));
        *c.before_replay_lock.lock().unwrap() = Some(Box::new(move || {
            c2.allows
                .end(&["a-1".into()], AllowAction::Revoked, "test")
                .unwrap();
            c2.revoke_allow(dev, &[ka]);
            c2.allows.upsert(shorter).unwrap();
            c2.retime_allow(dev, &[kb], 60);
        }));
        c.replay_allows();
        assert!(c.before_replay_lock.lock().unwrap().is_none());
        assert!(left(&ka).is_none_or(|s| s == 0), "a-1 put back: {:?}", left(&ka));
        assert!(
            left(&kb).is_some_and(|s| s <= 60),
            "a-2 lengthened: {:?}",
            left(&kb)
        );
        // A grant in flight holds kb longer than the store says: the replay leaves it.
        c.retime_allow(dev, &[kb], 1800);
        c.replay_allows();
        assert!(left(&kb).is_some_and(|s| s >= 1790), "{:?}", left(&kb));
    }

    /// A failed grant's undo on a key whose address another device holds now, as the table
    /// confirms, takes off the DNS permission the device the address left holds there, with its
    /// allow (#134): neither goes back to it.
    #[tokio::test]
    async fn a_failed_grants_undo_drops_a_departed_devices_dns_permission() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b) = ([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]);
        let k = pkey("192.168.1.50", "100.100.100.100");
        let x = k.src.unwrap();
        c.neighbours.replace(&[(x, a)]);
        assert_eq!(ensure_mac(&c, x, a, k.dst, 600).await.refusal, None);
        assert!(until(Duration::from_secs(5), || !c.inflight().contains_key(&k)).await);
        assert_eq!(c.shadow().get(&k).unwrap().dns_owner, Some(owner_of_mac(&a)));
        // a's grant on the key is refused; while the helper holds its ack, the address moves to
        // b (the table shows it; the watch's event for it hasn't been handled).
        let before = ops_on(&f, &k).len();
        f.st().fail_src.push(x);
        let pause = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause));
        let (a_text, xs) = (crate::neighbours::format_mac(&a), [x]);
        let (r, ()) = tokio::join!(c.grant_allow(&a_text, &xs, k.dst, 600), async {
            assert!(until(Duration::from_secs(5), || ops_on(&f, &k).len() > before).await);
            c.neighbours.replace(&[(x, b)]);
            pause.notify_one();
        });
        assert!(r.is_err());
        let e = c.shadow().get(&k).copied();
        assert!(
            e.is_none_or(|e| e.dns_owner != Some(owner_of_mac(&a)) && e.allow_owner.is_none()),
            "a's permission stayed: {e:?}"
        );
        assert!(c.live_exp(&k).is_none());
    }

    /// A committed change's keys that nothing the device holds covers any more (an allow revoked,
    /// ended or moved: [`crate::bypass`] settles them with what stands) lose, with the device's allow, the DNS permission there of a device
    /// the key's address has left, as the table confirms, as a failed grant's undo takes it
    /// (#134, [`FwClient::release_allow`]). The address's current owner's DNS permission stays,
    /// and so does a departed device's under a dispute (no proof of a move). A key that keeps the
    /// device's allow (another of its allows covers it) loses another device's DNS permission
    /// on the device's own address ([`FwClient::clear_departed_dns`]).
    #[tokio::test]
    async fn a_settled_changes_keys_drop_a_departed_devices_dns_permission() {
        use picket_api::logs::AllowKind;
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b) = ([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]);
        let a_text = crate::neighbours::format_mac(&a);
        // A device's DNS permission covers its every address: each key has an IP of its own.
        let ks: Vec<FwKey> = (1..=4)
            .map(|i| pkey(&format!("192.168.1.5{i}"), &format!("100.100.100.10{i}")))
            .collect();
        let xs: Vec<IpAddr> = ks.iter().map(|k| k.src.unwrap()).collect();
        let cr: &FwClient = &c;
        let settled = |k: FwKey| until(Duration::from_secs(5), move || !cr.inflight().contains_key(&k));
        // x[2] and x[3] are b's first (the watch hears of x[2]), and b answers on x[3]'s key.
        c.neighbours.replace(&[(xs[2], b), (xs[3], b)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: b, ip: xs[2] });
        assert_eq!(ensure_mac(&c, xs[3], b, ks[3].dst, 600).await.refusal, None);
        assert!(settled(ks[3]).await);
        // Then the table has each address a's: a's DNS permission on the first three keys, and
        // its allow on all four.
        c.neighbours
            .replace(&xs.iter().map(|&x| (x, a)).collect::<Vec<_>>());
        for (i, k) in ks.iter().enumerate() {
            if i < 3 {
                assert_eq!(ensure_mac(&c, xs[i], a, k.dst, 600).await.refusal, None);
                assert!(settled(*k).await);
            }
            let keys = c.grant_allow(&a_text, &[xs[i]], k.dst, 900).await.unwrap();
            assert_eq!(keys, [*k]);
        }
        let dns_of = |k: &FwKey| c.shadow().get(k).and_then(|e| e.dns_owner);
        assert_eq!(dns_of(&ks[3]), Some(owner_of_mac(&b)));
        // x[0] moves to b (the table shows it; the watch's event for it hasn't been handled).
        c.neighbours
            .replace(&[(xs[0], b), (xs[1], a), (xs[2], a), (xs[3], a)]);
        // The change is settled: of a's allows, only another one on x[3]'s key stands.
        let mut other = crate::allows::tests::allow("a-9", AllowKind::Ip, 900);
        other.device = a_text.clone();
        other.target = ks[3].dst.to_string();
        other.addresses = vec![xs[3].to_string()];
        let keys = [ks[0], ks[1], ks[3]];
        crate::bypass::settle_allow_keys(&c, &a_text, &keys, &[other], &Timestamp::now);
        // Where the address left: neither the allow nor a's DNS permission stays.
        assert!(c.live_exp(&ks[0]).is_none(), "{:?}", c.shadow().get(&ks[0]));
        assert!(
            until(Duration::from_secs(5), || ops_on(&f, &ks[0])
                .last()
                .is_some_and(|(ensure, _)| !ensure))
            .await
        );
        // Where the address is still a's: a's own DNS permission stays.
        assert!(!c.holds_allow(&a_text, &ks[1]));
        assert_eq!(dns_of(&ks[1]), Some(owner_of_mac(&a)));
        assert!(c.live_exp(&ks[1]).is_some());
        // Kept: a's allow stays, b's DNS permission on a's address goes.
        assert!(c.holds_allow(&a_text, &ks[3]));
        assert_eq!(dns_of(&ks[3]), None);
        // x[2] leaves, and its departure is pushed out: its records disagree (a dispute).
        c.neighbours.replace(&[]);
        for i in 0..=crate::neighbours::MAX_ADDRESSES as u32 {
            let ip = IpAddr::from((0x0a00_0000 | i).to_be_bytes());
            c.neighbours.apply(&[
                crate::neighbours::Change::Upsert {
                    ip,
                    mac: [0x02, 0, 0, 0, 0, 9],
                },
                crate::neighbours::Change::Remove { ip },
            ]);
        }
        assert!(c.owner_mac(&xs[2]).is_some_and(|o| is_disputed(&o)));
        crate::bypass::settle_allow_keys(&c, &a_text, &ks[2..3], &[], &Timestamp::now);
        assert!(!c.holds_allow(&a_text, &ks[2]));
        assert_eq!(
            dns_of(&ks[2]),
            Some(owner_of_mac(&a)),
            "a dispute is no proof of a move"
        );
    }

    /// A change that finds a key's address moved to another device ([`FwClient::revoke_moved`]:
    /// its snapshot of the table shows the move, the watch's event for it not handled yet) takes
    /// off, with its device's allow, in the same step, the DNS permission there of the device
    /// the address left (#134), as a failed grant's undo does. The new owner's DNS permission
    /// stays, and a key whose address is disputed (no proof of a move) is left as it is.
    #[tokio::test]
    async fn a_move_a_change_finds_takes_the_departed_devices_dns_permission() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b) = ([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]);
        let a_text = crate::neighbours::format_mac(&a);
        let ks: Vec<FwKey> = (1..=3)
            .map(|i| pkey(&format!("192.168.1.6{i}"), &format!("100.100.100.11{i}")))
            .collect();
        let xs: Vec<IpAddr> = ks.iter().map(|k| k.src.unwrap()).collect();
        let cr: &FwClient = &c;
        let settled = |k: FwKey| until(Duration::from_secs(5), move || !cr.inflight().contains_key(&k));
        // x[1] and x[2] are b's first (the watch hears of x[2]), and b answers on x[1]'s key.
        c.neighbours.replace(&[(xs[1], b), (xs[2], b)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: b, ip: xs[2] });
        assert_eq!(ensure_mac(&c, xs[1], b, ks[1].dst, 600).await.refusal, None);
        assert!(settled(ks[1]).await);
        // Then the table has each a's: a's DNS permission on x[0]'s and x[2]'s keys, and its
        // allow on all three.
        c.neighbours
            .replace(&xs.iter().map(|&x| (x, a)).collect::<Vec<_>>());
        for i in [0, 2] {
            assert_eq!(ensure_mac(&c, xs[i], a, ks[i].dst, 600).await.refusal, None);
            assert!(settled(ks[i]).await);
        }
        for (k, &x) in ks.iter().zip(&xs) {
            assert_eq!(c.grant_allow(&a_text, &[x], k.dst, 900).await.unwrap(), [*k]);
        }
        let dns_of = |k: &FwKey| c.shadow().get(k).and_then(|e| e.dns_owner);
        assert_eq!(dns_of(&ks[1]), Some(owner_of_mac(&b)));
        // x[0] and x[1] move to b.
        c.neighbours.replace(&[(xs[0], b), (xs[1], b), (xs[2], a)]);
        assert_eq!(c.revoke_moved(&a_text, &ks[..2]), ks[..2]);
        assert!(c.live_exp(&ks[0]).is_none(), "{:?}", c.shadow().get(&ks[0]));
        assert!(!c.holds_allow(&a_text, &ks[1]));
        assert_eq!(dns_of(&ks[1]), Some(owner_of_mac(&b)), "the new owner's stays");
        assert!(c.live_exp(&ks[1]).is_some());
        // x[2] leaves, and its departure is pushed out: its records disagree (a dispute).
        c.neighbours.replace(&[]);
        for i in 0..=crate::neighbours::MAX_ADDRESSES as u32 {
            let ip = IpAddr::from((0x0a00_0000 | i).to_be_bytes());
            c.neighbours.apply(&[
                crate::neighbours::Change::Upsert {
                    ip,
                    mac: [0x02, 0, 0, 0, 0, 9],
                },
                crate::neighbours::Change::Remove { ip },
            ]);
        }
        assert!(c.owner_mac(&xs[2]).is_some_and(|o| is_disputed(&o)));
        assert!(c.revoke_moved(&a_text, &ks[2..]).is_empty());
        assert!(c.holds_allow(&a_text, &ks[2]));
        assert_eq!(dns_of(&ks[2]), Some(owner_of_mac(&a)));
    }

    /// A failed change puts each key it staged on back to its predecessor (#134): with grants
    /// stacked on one key (two allows of the device for one IP), the state before the first,
    /// a later grant refused inside the change included (it puts back the earlier grant's
    /// write, which the change's own undo then knows as its own); with another write of the
    /// key's allow between them, what that write left. A predecessor comes back at what its
    /// allows as committed give it. A key whose allow is written after the change's last grant,
    /// even to the same device and expiry, keeps what was written; a DNS answer acked
    /// meanwhile, or a move's handling that keeps the device's allow, isn't a write of the
    /// allow.
    #[tokio::test]
    async fn an_undo_puts_back_each_keys_predecessor_and_leaves_later_writes() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        // Addresses no table entry names: several devices' allows can list them.
        let (a, other, third) = ("02:00:00:00:00:0a", "02:00:00:00:00:0c", "02:00:00:00:00:0e");
        let key = |i: u8| pkey(&format!("192.168.1.7{i}"), "100.100.100.120");
        let allow_of = |k: &FwKey| {
            let e = c.shadow().get(k).copied();
            e.and_then(|e| e.allow_owner.map(|o| (o, e.allow_exp)))
        };
        let owner_on = |k: &FwKey| allow_of(k).map(|(o, _)| o);
        let left = |k: &FwKey| allow_of(k).map(|(_, e)| e.saturating_sub(c.now_s()));
        let grant = |dev: &'static str, k: FwKey, secs: u64| {
            let c = &c;
            async move { c.grant_staged(dev, &[k.src.unwrap()], k.dst, secs).await.unwrap() }
        };
        // `dev`'s committed allow on `k`, the key's live allow.
        let committed = |dev: &'static str, id: &'static str, k: FwKey, secs: u64| {
            let c = &c;
            async move {
                commit(c, id, dev, &[k.src.unwrap()], k.dst, secs as i64);
                c.grant_allow(dev, &[k.src.unwrap()], k.dst, secs).await.unwrap();
            }
        };
        // Another device's allow, then two of a's grants stacked on it: back to the other's.
        let k = key(1);
        committed(other, "a-1", k, 3000).await;
        let g1 = grant(a, k, 600).await;
        let g2 = grant(a, k, 900).await;
        assert_eq!(owner_on(&k), Some(owner_of(a)));
        c.undo_grants(&[g1, g2]);
        assert_eq!(owner_on(&k), Some(owner_of(other)));
        assert!(left(&k).is_some_and(|s| s > 2900), "{:?}", left(&k));
        // The second grant refused: it puts back the first's write, which the change's undo
        // then puts back to the other's (180 s).
        let k = key(7);
        committed(other, "a-7", k, 180).await;
        let g1 = grant(a, k, 600).await;
        f.st().fail_src.push(k.src.unwrap());
        assert!(c.grant_staged(a, &[k.src.unwrap()], k.dst, 900).await.is_err());
        f.st().fail_src.clear();
        assert_eq!(owner_on(&k), Some(owner_of(a)));
        c.undo_grants(&[g1]);
        assert_eq!(owner_on(&k), Some(owner_of(other)));
        assert!(
            left(&k).is_some_and(|s| (170..=180).contains(&s)),
            "{:?}",
            left(&k)
        );
        // A write between the two (the replay gives the key the other's longer allow, the third
        // device's having held it): what it left.
        let k = key(2);
        commit(&c, "a-2", other, &[k.src.unwrap()], k.dst, 3000);
        committed(third, "a-3", k, 2000).await;
        let g1 = grant(a, k, 600).await;
        c.replay_allows();
        assert_eq!(owner_on(&k), Some(owner_of(other)));
        let g2 = grant(a, k, 900).await;
        c.undo_grants(&[g1, g2]);
        assert_eq!(owner_on(&k), Some(owner_of(other)), "{:?}", c.shadow().get(&k));
        // A write after the last grant, to the very same device and expiry: it stays.
        let k = key(3);
        committed(other, "a-4", k, 3000).await;
        let g = grant(a, k, 600).await;
        let staged = allow_of(&k);
        let (_, exp) = staged.unwrap();
        c.set_allow(&[k], Some(exp - c.now_s()));
        assert_eq!(allow_of(&k), staged);
        c.undo_grants(&[g]);
        assert_eq!(allow_of(&k), staged, "a later write's state stays");
        // Unwritten since: back to the other's.
        let k = key(4);
        committed(other, "a-5", k, 3000).await;
        let g = grant(a, k, 600).await;
        c.undo_grants(&[g]);
        assert_eq!(owner_on(&k), Some(owner_of(other)));
        // A DNS answer of the device acked while the grant waits writes the DNS permission, not
        // the allow: the undo still takes the grant's allow off.
        let k = key(5);
        let x = k.src.unwrap();
        let m = [0x02, 0, 0, 0, 0, 0x0a];
        c.neighbours.replace(&[(x, m)]);
        let g = grant(a, k, 600).await;
        assert_eq!(ensure_mac(&c, x, m, k.dst, 900).await.refusal, None);
        let cr: &FwClient = &c;
        assert!(until(Duration::from_secs(5), move || !cr.inflight().contains_key(&k)).await);
        c.undo_grants(&[g]);
        assert_eq!(allow_of(&k), None, "{:?}", c.shadow().get(&k));
        assert!(c.live_exp(&k).is_some(), "the DNS permission stays");
        // Nor is a move's handling that keeps the device's allow: the device gains the address,
        // and its DNS grant is backfilled to it.
        let (k, y) = (key(6), "192.168.1.79".parse::<IpAddr>().unwrap());
        let x = k.src.unwrap();
        c.neighbours.replace(&[(y, m)]);
        assert_eq!(ensure_mac(&c, y, m, k.dst, 900).await.refusal, None);
        let g = grant(a, k, 600).await;
        c.neighbours.replace(&[(x, m), (y, m)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: m, ip: x });
        assert!(until(Duration::from_secs(5), move || !cr.inflight().contains_key(&k)).await);
        assert_eq!(owner_on(&k), Some(owner_of(a)));
        c.undo_grants(&[g]);
        assert_eq!(allow_of(&k), None, "{:?}", c.shadow().get(&k));
    }

    /// A grant made on its own ([`FwClient::grant_allow`], no change to undo it as part of)
    /// lets go of what it staged once it stands (#134): its keys keep its allow, and a stage of
    /// a change in progress on another key keeps its mark, so that change's undo still puts
    /// that key back. A grant on its own on a change's key is a write the change's undo leaves.
    #[tokio::test]
    async fn a_grant_on_its_own_lets_go_of_only_what_it_staged() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, other) = ("02:00:00:00:00:0a", "02:00:00:00:00:0c");
        let (k1, k2) = (
            pkey("192.168.1.91", "100.100.100.140"),
            pkey("192.168.1.92", "100.100.100.140"),
        );
        let owner_on = |k: &FwKey| c.shadow().get(k).and_then(|e| e.allow_owner);
        for (i, k) in [k1, k2].iter().enumerate() {
            commit(&c, &format!("a-{i}"), other, &[k.src.unwrap()], k.dst, 3000);
            c.grant_allow(other, &[k.src.unwrap()], k.dst, 3000)
                .await
                .unwrap();
            let mark = c.shadow().allow_mark(k);
            assert!(mark.is_some_and(|m| !c.shadow().stage_active(m)));
        }
        // A change's stage on k2, then a grant on its own on k1 and one on k2.
        let g = c.grant_staged(a, &[k2.src.unwrap()], k2.dst, 600).await.unwrap();
        let staged = c.shadow().allow_mark(&k2);
        assert!(staged.is_some());
        let before = c.shadow().stages_in_progress();
        c.grant_allow(a, &[k1.src.unwrap()], k1.dst, 900).await.unwrap();
        let mark = c.shadow().allow_mark(&k1);
        assert!(
            mark.is_some_and(|m| !c.shadow().stage_active(m)),
            "k1's write stands, not in progress"
        );
        assert_eq!(c.shadow().stages_in_progress(), before);
        assert_eq!(owner_on(&k1), Some(owner_of(a)));
        assert_eq!(c.shadow().allow_mark(&k2), staged, "the change's stage stays");
        c.undo_grants(std::slice::from_ref(&g));
        assert_eq!(owner_on(&k2), Some(owner_of(other)));
        let g = c.grant_staged(a, &[k2.src.unwrap()], k2.dst, 600).await.unwrap();
        c.grant_allow(a, &[k2.src.unwrap()], k2.dst, 900).await.unwrap();
        assert_ne!(c.shadow().allow_mark(&k2), Some(g.staged[0].mark));
        c.undo_grants(&[g]);
        assert_eq!(owner_on(&k2), Some(owner_of(a)), "the grant on its own stands");
    }

    /// A change's grant on a key another device's committed allow held, whose address the table
    /// then confirms is that device's, gives the key back to it (#134), whether the change
    /// fails or its write lands, and whether the change's own release took its allow off before
    /// the write (the address moved: [`FwClient::revoke_moved`]) or the move's cleanup did. Not
    /// to a device the address didn't move to, nor to one whose allows as committed no longer
    /// cover the key (a move away took the address off them, and the address came back). The
    /// DNS permission is settled apart from the allow: the confirmed owner's stays where
    /// another device's allow is undone, and a device the address left loses its own where
    /// another device's allow holds the key.
    #[tokio::test]
    async fn a_changes_keys_go_back_to_the_confirmed_owners_committed_allow() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b, m) = (
            [0x02, 0, 0, 0, 0, 0x0a],
            [0x02, 0, 0, 0, 0, 0x0b],
            [0x02, 0, 0, 0, 0, 0x0d],
        );
        let (a_text, b_text) = (
            crate::neighbours::format_mac(&a),
            crate::neighbours::format_mac(&b),
        );
        let key = |i: u8| pkey(&format!("192.168.1.8{i}"), &format!("100.100.100.13{i}"));
        let allow_of = |k: &FwKey| c.shadow().get(k).and_then(|e| e.allow_owner);
        let dns_of = |k: &FwKey| c.shadow().get(k).and_then(|e| e.dns_owner);
        // b's committed allow on each key, then a's grant, while the address is no device's in
        // the table (both devices' allows can list it).
        let ks: Vec<FwKey> = (1..=6).map(key).collect();
        let mut gs = Vec::new();
        for (i, k) in ks.iter().enumerate() {
            let x = k.src.unwrap();
            commit(&c, &format!("a-{i}"), &b_text, &[x], k.dst, 3000);
            c.grant_allow(&b_text, &[x], k.dst, 3000).await.unwrap();
            gs.push(c.grant_staged(&a_text, &[x], k.dst, 600).await.unwrap());
            assert_eq!(allow_of(k), Some(owner_of(&a_text)));
        }
        let x = |i: usize| ks[i].src.unwrap();
        // 0: the move's cleanup takes a's allow off, then the change fails.
        c.neighbours.replace(&[(x(0), b)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: b, ip: x(0) });
        c.undo_grants(&gs[..1]);
        // 1: the change releases it as the address moved, then its write fails.
        c.neighbours.replace(&[(x(1), b)]);
        assert_eq!(c.revoke_moved(&a_text, &ks[1..2]), ks[1..2]);
        c.undo_grants(&gs[1..2]);
        // 2: the same, and the write lands.
        c.neighbours.replace(&[(x(2), b)]);
        assert_eq!(c.revoke_moved(&a_text, &ks[2..3]), ks[2..3]);
        c.finish_grants(&gs[2..3]);
        for k in &ks[..3] {
            assert_eq!(
                allow_of(k),
                Some(owner_of(&b_text)),
                "{k:?}: {:?}",
                c.shadow().get(k)
            );
            assert!(c.live_exp(k).is_some_and(|e| e > c.now_s() + 2900));
        }
        // 3: the address moves to m, not b: neither a nor b gets the allow.
        c.neighbours.replace(&[(x(3), m)]);
        c.undo_grants(&gs[3..4]);
        assert_eq!(allow_of(&ks[3]), None);
        // 4: no move confirmed (the table names no one): the undo puts b's back.
        c.undo_grants(&gs[4..5]);
        assert_eq!(allow_of(&ks[4]), Some(owner_of(&b_text)));
        // 5: two confirmed moves, to m (which takes the address off b's allow) and back to b:
        // b's allows as committed no longer cover the key, and it doesn't get it back.
        for mac in [m, b] {
            c.neighbours.replace(&[(x(5), mac)]);
            c.neighbour_event(NeighbourEvent::Gained { mac, ip: x(5) });
        }
        assert!(
            c.allows
                .list()
                .iter()
                .all(|s| !s.addresses.contains(&x(5).to_string()))
        );
        c.undo_grants(&gs[5..6]);
        assert_eq!(allow_of(&ks[5]), None, "{:?}", c.shadow().get(&ks[5]));
        // The confirmed owner's DNS permission stays where another device's allow is undone.
        let k = key(7);
        let x6 = k.src.unwrap();
        c.neighbours.replace(&[(x6, b)]);
        assert_eq!(ensure_mac(&c, x6, b, k.dst, 600).await.refusal, None);
        let cr: &FwClient = &c;
        assert!(until(Duration::from_secs(5), move || !cr.inflight().contains_key(&k)).await);
        c.neighbours.replace(&[(x6, a)]);
        let g = c.grant_staged(&a_text, &[x6], k.dst, 600).await.unwrap();
        c.neighbours.replace(&[(x6, b)]);
        c.undo_grants(&[g]);
        assert_eq!(allow_of(&k), None);
        assert_eq!(dns_of(&k), Some(owner_of_mac(&b)));
        // And a release by a device whose allow the key doesn't hold still takes a departed
        // device's DNS permission, the allow staying.
        let k = key(8);
        let x7 = k.src.unwrap();
        c.neighbours.replace(&[(x7, a)]);
        assert_eq!(ensure_mac(&c, x7, a, k.dst, 600).await.refusal, None);
        assert!(until(Duration::from_secs(5), move || !cr.inflight().contains_key(&k)).await);
        c.neighbours.replace(&[(x7, b)]);
        c.grant_allow(&b_text, &[x7], k.dst, 900).await.unwrap();
        c.release_allow(&a_text, &[k]);
        assert_eq!(allow_of(&k), Some(owner_of(&b_text)));
        assert_eq!(dns_of(&k), None);
    }

    /// An `ensure` that waits in the queue behind a batch whose acks are slow carries the expiry
    /// it was queued for, rebased to when it is sent (#134): 30 s on (a fake clock), the 65th
    /// of a grant's pairs goes out with what is left, not its whole lifetime. One whose expiry
    /// has passed by then isn't sent: the grant fails and is undone, and the DNS permission the
    /// device holds on one of its keys stays.
    #[tokio::test]
    async fn a_queued_ensure_is_sent_with_what_is_left_of_its_expiry() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready_and_quiet(&c).await;
        let m = [0x02, 0, 0, 0, 0, 0x0a];
        let dev = crate::neighbours::format_mac(&m);
        let addrs = |base: u32| -> Vec<IpAddr> {
            (0..65u32)
                .map(|i| IpAddr::from((base | i).to_be_bytes()))
                .collect()
        };
        let key = |x: IpAddr, dst: IpAddr| FwKey {
            set: SetId::P4,
            src: Some(x),
            dst,
        };
        // The first batch (64 pairs) goes out, its ack held; the 65th waits in the queue while
        // the clock moves on 30 s.
        let held = |xs: Vec<IpAddr>, dst: IpAddr, secs: u64| {
            let (c, f, dev) = (&c, &f, &dev);
            async move {
                let pause = Arc::new(Notify::new());
                f.st().pause_ensure = Some(Arc::clone(&pause));
                let (r, ()) = tokio::join!(c.grant_allow(dev, &xs, dst, secs), async {
                    assert!(
                        until(Duration::from_secs(5), || !ops_on(f, &key(xs[63], dst))
                            .is_empty())
                        .await
                    );
                    assert!(ops_on(f, &key(xs[64], dst)).is_empty(), "the 65th waits");
                    c.skew_ms.fetch_add(30_000, Relaxed);
                    pause.notify_one();
                });
                r
            }
        };
        let dst: IpAddr = "100.100.100.150".parse().unwrap();
        let xs = addrs(0x0a01_0000);
        held(xs.clone(), dst, 59).await.unwrap();
        let first = ops_on(&f, &key(xs[0], dst));
        let last = ops_on(&f, &key(xs[64], dst));
        assert!(first[0].0 && (58..=59).contains(&first[0].1), "{first:?}");
        assert!(last[0].0 && (28..=29).contains(&last[0].1), "rebased: {last:?}");
        // 20 s left when queued: the 65th's expiry has passed by the time it could go out.
        let dst: IpAddr = "100.100.100.151".parse().unwrap();
        let xs = addrs(0x0a02_0000);
        c.neighbours.replace(&[(xs[0], m)]);
        assert_eq!(ensure_mac(&c, xs[0], m, dst, 900).await.refusal, None);
        let cr: &FwClient = &c;
        let k0 = key(xs[0], dst);
        assert!(until(Duration::from_secs(5), move || !cr.inflight().contains_key(&k0)).await);
        assert!(held(xs.clone(), dst, 20).await.is_err());
        assert!(
            ops_on(&f, &key(xs[64], dst)).iter().all(|(ensure, _)| !ensure),
            "never sent: {:?}",
            ops_on(&f, &key(xs[64], dst))
        );
        assert!(c.live_exp(&key(xs[64], dst)).is_none());
        assert!(c.live_exp(&key(xs[1], dst)).is_none(), "undone");
        let e = c.shadow().get(&k0).copied();
        assert!(
            e.is_some_and(|e| e.allow_owner.is_none() && e.dns_owner == Some(owner_of_mac(&m))),
            "the DNS permission stays: {e:?}"
        );
    }

    /// A grant made on its own that finishes while a change's later stage sits on its key counts
    /// as committed from then on (#134): the change's undo puts the key back to what the
    /// device's allows as committed give it (shortened since), not to the grant's remembered
    /// expiry, and the finished grant's mark doesn't come back.
    #[tokio::test]
    async fn a_finished_grants_stage_is_not_put_back_as_in_progress() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let a = "02:00:00:00:00:0a";
        let k = pkey("192.168.1.95", "100.100.100.160");
        let x = k.src.unwrap();
        let pause = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause));
        let xs = [x];
        let (r, g) = tokio::join!(c.grant_allow(a, &xs, k.dst, 180), async {
            assert!(until(Duration::from_secs(5), || !ops_on(&f, &k).is_empty()).await);
            let first = c.shadow().allow_mark(&k);
            assert!(first.is_some());
            let (g, ()) = tokio::join!(c.grant_staged(a, &xs, k.dst, 600), async {
                assert!(until(Duration::from_secs(5), || c.shadow().allow_mark(&k) != first).await);
                pause.notify_one();
            });
            g.unwrap()
        });
        r.unwrap();
        // The device's allow as committed: shortened to 40 s since.
        commit(&c, "a-1", a, &[x], k.dst, 40);
        c.undo_grants(&[g]);
        let e = c.shadow().get(&k).copied().unwrap();
        assert_eq!(e.allow_owner, Some(owner_of(a)));
        let left = e.allow_exp - c.now_s();
        assert!((39..=40).contains(&left), "{left}");
        assert_eq!(c.shadow().allow_mark(&k), None);
    }

    /// A key a move's cleanup removed comes back to its predecessor on an undo only if that
    /// device's share still has room for it (#134): a slot freed by the removal and taken by
    /// another of the device's keys since isn't counted twice. The replay is asked for again, to
    /// give the device its allow as committed once there is room.
    #[tokio::test]
    async fn a_removed_predecessor_comes_back_only_within_its_devices_share() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b) = ([0x02, 0, 0, 0, 0, 0x0a], [0x02, 0, 0, 0, 0, 0x0b]);
        let (a_text, b_text) = (
            crate::neighbours::format_mac(&a),
            crate::neighbours::format_mac(&b),
        );
        let owner_b = owner_of(&b_text);
        let k = pkey("192.168.1.96", "100.100.100.170");
        let x = k.src.unwrap();
        commit(&c, "a-1", &b_text, &[x], k.dst, 3000);
        c.grant_allow(&b_text, &[x], k.dst, 3000).await.unwrap();
        // b's share is full.
        let filler = |i: u32| FwKey {
            set: SetId::P4,
            src: Some(IpAddr::from((0x0b00_0000 | i).to_be_bytes())),
            dst: "100.100.100.171".parse().unwrap(),
        };
        {
            let now = c.now_s();
            let mut sh = c.shadow();
            let mut i = 0;
            while sh.share_of(owner_b, SetId::P4) < SHARE {
                sh.upsert_dns(filler(i), now + 3000, owner_b, None, now);
                i += 1;
            }
        }
        let g = c.grant_staged(&a_text, &[x], k.dst, 600).await.unwrap();
        // x moves to b: the cleanup takes a's allow off, and the key with it, freeing a slot that
        // another of b's keys then takes.
        c.neighbours.replace(&[(x, b)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: b, ip: x });
        assert!(c.shadow().get(&k).is_none());
        {
            let now = c.now_s();
            let mut sh = c.shadow();
            sh.upsert_dns(filler(SHARE), now + 3000, owner_b, None, now);
            assert_eq!(sh.share_of(owner_b, SetId::P4), SHARE);
        }
        assert!(!c.replay_short.load(Relaxed));
        c.undo_grants(&[g]);
        assert_eq!(c.shadow().share_of(owner_b, SetId::P4), SHARE);
        assert!(
            c.shadow().get(&k).is_none(),
            "no room: b's allow stays committed only"
        );
        assert!(
            c.replay_short.load(Relaxed),
            "a replay is asked for again once there is room"
        );
    }

    /// A grant of one second is sent with it however far into a second it is made (#134: the
    /// lifetime isn't rounded down twice). An answer's `ensure`, which covers the answer from
    /// its ack, goes out with the lifetime it was queued with however long it waited behind a
    /// slow batch; a grant's waiting as long goes out with what is left of its deadline.
    #[tokio::test]
    async fn short_grants_go_out_whole_and_answers_keep_their_lifetime() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready_and_quiet(&c).await;
        let (dev, other) = ("02:00:00:00:00:0a", "02:00:00:00:00:0b");
        let m = [0x02, 0, 0, 0, 0, 0x0c];
        let key = |i: u8| pkey(&format!("192.168.1.12{i}"), &format!("100.100.100.21{i}"));
        let ensures = |k: &FwKey| -> Vec<u32> {
            ops_on(&f, k)
                .into_iter()
                .filter(|(e, _)| *e)
                .map(|(_, t)| t)
                .collect()
        };
        // 900 ms into a second: a one-second grant goes out with one second.
        let k = key(1);
        let into = c.mono_ms() % 1000;
        c.skew_ms.fetch_add((1900 - into) % 1000, Relaxed);
        c.grant_allow(dev, &[k.src.unwrap()], k.dst, 1).await.unwrap();
        assert_eq!(ensures(&k), [1]);
        // An answer, then a grant, queued behind a slow batch while 5 s pass.
        let (answer, grant, first) = (key(2), key(3), key(4));
        let x = answer.src.unwrap();
        c.neighbours.replace(&[(x, m)]);
        let pause = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause));
        let (xs, gs) = ([first.src.unwrap()], [grant.src.unwrap()]);
        let (r, ()) = tokio::join!(c.grant_allow(other, &xs, first.dst, 600), async {
            assert!(until(Duration::from_secs(5), || !ops_on(&f, &first).is_empty()).await);
            let (o, r, ()) = tokio::join!(
                ensure_mac(&c, x, m, answer.dst, 300),
                c.grant_allow(dev, &gs, grant.dst, 300),
                async {
                    assert!(until(Duration::from_secs(5), || c.shadow().allow_mark(&grant).is_some()).await);
                    c.skew_ms.fetch_add(5_000, Relaxed);
                    pause.notify_one();
                }
            );
            assert_eq!(o.refusal, None);
            r.unwrap();
        });
        r.unwrap();
        let (a, g) = (ensures(&answer), ensures(&grant));
        assert!(
            a.first().is_some_and(|&t| t >= 420),
            "the answer's whole lifetime: {a:?}"
        );
        assert!(
            g.first().is_some_and(|&t| (294..=295).contains(&t)),
            "the grant's rebased: {g:?}"
        );
    }

    /// A grant made on its own under a stage that a later, refused stage of the same change put
    /// back stays known (#134): the change's own undo then puts the grant made on its own back.
    #[tokio::test]
    async fn a_standing_grant_under_a_put_back_stage_comes_back_with_the_undo() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let a = "02:00:00:00:00:0a";
        let k = pkey("192.168.1.171", "100.101.1.1");
        let x = k.src.unwrap();
        c.grant_allow(a, &[x], k.dst, 600).await.unwrap();
        let standing = c.shadow().get(&k).copied().unwrap();
        let g = c.grant_staged(a, &[x], k.dst, 700).await.unwrap();
        f.st().fail_src.push(x);
        assert!(c.grant_staged(a, &[x], k.dst, 900).await.is_err());
        f.st().fail_src.clear();
        c.undo_grants(&[g]);
        let e = c.shadow().get(&k).copied().unwrap();
        assert_eq!(
            (e.allow_owner, e.allow_exp),
            (standing.allow_owner, standing.allow_exp)
        );
    }

    /// The `delete` that takes an expired narrowing's place goes before a newer `ensure` for the
    /// same key queued after it (#134): a DNS answer's, whose entry isn't live in the map until its
    /// ack, is then what the kernel holds, not removed after it was installed.
    #[tokio::test]
    async fn an_expired_narrowings_delete_goes_before_a_newer_ensure() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready_and_quiet(&c).await;
        let m = [0x02, 0, 0, 0, 0, 0x0a];
        let (dev, other) = (crate::neighbours::format_mac(&m), "02:00:00:00:00:0b");
        let (k, first) = (
            pkey("192.168.1.172", "100.101.2.1"),
            pkey("192.168.1.173", "100.101.2.2"),
        );
        let x = k.src.unwrap();
        c.neighbours.replace(&[(x, m)]);
        c.grant_allow(&dev, &[x], k.dst, 600).await.unwrap();
        let sent = ops_on(&f, &k).len();
        let pause = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause));
        let xs = [first.src.unwrap()];
        let (r, ()) = tokio::join!(c.grant_allow(other, &xs, first.dst, 600), async {
            assert!(until(Duration::from_secs(5), || !ops_on(&f, &first).is_empty()).await);
            // Narrowed to 4 s; 10 s on, the key isn't live, and an answer for it is queued.
            c.retime_allow(&dev, &[k], 4);
            c.skew_ms.fetch_add(10_000, Relaxed);
            let (o, ()) = tokio::join!(ensure_mac(&c, x, m, k.dst, 300), async {
                assert!(until(Duration::from_secs(5), || c.inflight().contains_key(&k)).await);
                pause.notify_one();
            });
            assert_eq!(o.refusal, None);
        });
        r.unwrap();
        let cr: &FwClient = &c;
        assert!(until(Duration::from_secs(5), move || !cr.inflight().contains_key(&k)).await);
        // Everything queued before it has gone out once a later grant's `ensure` has.
        let sentinel = pkey("192.168.1.177", "100.101.2.3");
        c.grant_allow(other, &[sentinel.src.unwrap()], sentinel.dst, 600)
            .await
            .unwrap();
        let ops = ops_on(&f, &k)[sent..].to_vec();
        assert!(
            ops.last().is_some_and(|&(e, t)| e && t >= 300)
                && ops.len() >= 2
                && ops[..ops.len() - 1].iter().all(|(e, _)| !e),
            "the delete, then the answer's ensure: {ops:?}"
        );
        assert!(c.live_exp(&k).is_some());
    }

    /// A settlement's `ensure` goes out with the whole seconds left to the allow's precise end
    /// (#134): 1.1 s left when settled, and 200 ms spent behind a slow batch, less than a second
    /// is left and it isn't sent. Nothing covers the key then, though the map rounded the allow's
    /// expiry up to the second, so a `delete` takes its place and the map lets the allow go.
    #[tokio::test]
    async fn a_settlements_ensure_goes_out_with_what_is_left_of_the_allow() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready_and_quiet(&c).await;
        let (dev, other) = ("02:00:00:00:00:0a", "02:00:00:00:00:0b");
        let (k, first) = (
            pkey("192.168.1.174", "100.101.3.1"),
            pkey("192.168.1.175", "100.101.3.2"),
        );
        c.grant_allow(dev, &[k.src.unwrap()], k.dst, 600).await.unwrap();
        let sent = ops_on(&f, &k).len();
        // At the start of a second, so the whole-second expiry would still allow one.
        let into = c.mono_ms() % 1000;
        c.skew_ms.fetch_add(1010 - into, Relaxed);
        let pause = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause));
        let xs = [first.src.unwrap()];
        let (r, ()) = tokio::join!(c.grant_allow(other, &xs, first.dst, 600), async {
            assert!(until(Duration::from_secs(5), || !ops_on(&f, &first).is_empty()).await);
            c.settle_allow_key(dev, k, Some(&|| Some(Duration::from_millis(1100))));
            c.skew_ms.fetch_add(200, Relaxed);
            pause.notify_one();
        });
        r.unwrap();
        // Everything queued before it has gone out once a later grant's `ensure` has.
        let sentinel = pkey("192.168.1.178", "100.101.3.3");
        c.grant_allow(other, &[sentinel.src.unwrap()], sentinel.dst, 600)
            .await
            .unwrap();
        let ensures: Vec<u32> = ops_on(&f, &k)[sent..]
            .iter()
            .filter(|(e, _)| *e)
            .map(|(_, t)| *t)
            .collect();
        assert!(
            ensures.iter().all(|&t| t > 1),
            "less than a second left: not sent: {ensures:?}"
        );
        // Nothing covers the key then (the map's expiry was rounded up to the second): a `delete`
        // takes the place of the `ensure`, and the map lets the allow go.
        assert!(
            ops_on(&f, &k)[sent..].iter().any(|(e, _)| !e),
            "{:?}",
            ops_on(&f, &k)
        );
        assert!(c.live_exp(&k).is_none());
    }

    /// A grant's precise deadline comes from the monotonic clock read before its time left is
    /// worked out (#134), so time spent working it out can't push the deadline past the allow's
    /// end: with 1.4 s left after 500 ms spent reading it, less than a second is left by the end.
    #[tokio::test]
    async fn a_grants_deadline_reads_the_monotonic_clock_first() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready_and_quiet(&c).await;
        let k = pkey("192.168.1.176", "100.101.4.1");
        let cr: &FwClient = &c;
        let left = move || {
            cr.skew_ms.fetch_add(500, Relaxed);
            Some(Duration::from_millis(1400))
        };
        let r = c
            .grant_staged_for("02:00:00:00:00:0a", &[k.src.unwrap()], k.dst, &left)
            .await;
        assert!(
            r.is_err(),
            "the deadline is the allow's end: less than a second left"
        );
        assert!(ops_on(&f, &k).iter().all(|(e, _)| !e));
    }

    /// A grant made on its own that finished while a later stage sat on its key (staged before it
    /// finished) is put back by that stage's undo, as it was, though no allow as committed covers
    /// the key (#134).
    #[tokio::test]
    async fn a_grant_that_finished_under_a_later_stage_comes_back_with_its_undo() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready_and_quiet(&c).await;
        let a = "02:00:00:00:00:0a";
        let k = pkey("192.168.1.181", "100.101.5.1");
        let xs = [k.src.unwrap()];
        let pause = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause));
        let (r, g) = tokio::join!(c.grant_allow(a, &xs, k.dst, 600), async {
            assert!(until(Duration::from_secs(5), || !ops_on(&f, &k).is_empty()).await);
            let first = c.shadow().allow_mark(&k);
            let (g, ()) = tokio::join!(c.grant_staged(a, &xs, k.dst, 900), async {
                assert!(until(Duration::from_secs(5), || c.shadow().allow_mark(&k) != first).await);
                pause.notify_one();
            });
            (first, g.unwrap())
        });
        r.unwrap();
        let (first, g) = g;
        let standing = g.staged[0].old.unwrap();
        assert_eq!(g.staged[0].old_mark, first);
        c.undo_grants(&[g]);
        let e = c.shadow().get(&k).copied().unwrap();
        assert_eq!(
            (e.allow_owner, e.allow_exp),
            (standing.allow_owner, standing.allow_exp)
        );
    }

    /// A settlement that drops a departed device's longer DNS permission sends the allow's `ensure`
    /// with the allow's precise end as its deadline (#134): 1.1 s left, 200 ms behind a slow batch,
    /// it isn't sent; nothing covers the key then, so a `delete` takes its place.
    #[tokio::test]
    async fn a_departed_permissions_drop_goes_out_with_the_allows_precise_end() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready_and_quiet(&c).await;
        let (a, b) = ([0x02, 0, 0, 0, 0, 0x0a], [0x02, 0, 0, 0, 0, 0x0b]);
        let (a_text, other) = (crate::neighbours::format_mac(&a), "02:00:00:00:00:0c");
        let (k, first) = (
            pkey("192.168.1.182", "100.101.6.1"),
            pkey("192.168.1.183", "100.101.6.2"),
        );
        let x = k.src.unwrap();
        // b's DNS permission (longer), then the address is a's (the table only) and a's allow.
        c.neighbours.replace(&[(x, b)]);
        assert_eq!(ensure_mac(&c, x, b, k.dst, 900).await.refusal, None);
        let cr: &FwClient = &c;
        assert!(until(Duration::from_secs(5), move || !cr.inflight().contains_key(&k)).await);
        c.neighbours.replace(&[(x, a)]);
        c.grant_allow(&a_text, &[x], k.dst, 600).await.unwrap();
        let sent = ops_on(&f, &k).len();
        let into = c.mono_ms() % 1000;
        c.skew_ms.fetch_add(1010 - into, Relaxed);
        let pause = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause));
        let xs = [first.src.unwrap()];
        let (r, ()) = tokio::join!(c.grant_allow(other, &xs, first.dst, 600), async {
            assert!(until(Duration::from_secs(5), || !ops_on(&f, &first).is_empty()).await);
            c.settle_allow_key(&a_text, k, Some(&|| Some(Duration::from_millis(1100))));
            c.skew_ms.fetch_add(200, Relaxed);
            pause.notify_one();
        });
        r.unwrap();
        let sentinel = pkey("192.168.1.184", "100.101.6.3");
        c.grant_allow(other, &[sentinel.src.unwrap()], sentinel.dst, 600)
            .await
            .unwrap();
        let ops = ops_on(&f, &k)[sent..].to_vec();
        assert!(ops.iter().all(|&(e, t)| !e || t > 1), "no short ensure: {ops:?}");
        assert!(ops.last().is_some_and(|(e, _)| !e), "the delete: {ops:?}");
        assert!(c.live_exp(&k).is_none());
    }

    /// The `delete` in the place of an expired `ensure` is decided when it would go out, once the
    /// ops before it have been answered (#134): a DNS answer's `ensure` for the key queued ahead of
    /// it, acked, keeps the entry, and no `delete` follows it.
    #[tokio::test]
    async fn an_answer_acked_ahead_of_an_expired_ensure_keeps_its_entry() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready_and_quiet(&c).await;
        let m = [0x02, 0, 0, 0, 0, 0x0a];
        let (dev, other) = (crate::neighbours::format_mac(&m), "02:00:00:00:00:0b");
        let (k, first) = (
            pkey("192.168.1.185", "100.101.7.1"),
            pkey("192.168.1.186", "100.101.7.2"),
        );
        let x = k.src.unwrap();
        c.neighbours.replace(&[(x, m)]);
        c.grant_allow(&dev, &[x], k.dst, 600).await.unwrap();
        // The allow lapses in the map; an answer for the key is a new flight.
        c.skew_ms.fetch_add(700_000, Relaxed);
        let sent = ops_on(&f, &k).len();
        let pause = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause));
        let xs = [first.src.unwrap()];
        let (r, ()) = tokio::join!(c.grant_allow(other, &xs, first.dst, 600), async {
            assert!(until(Duration::from_secs(5), || !ops_on(&f, &first).is_empty()).await);
            let (o, ()) = tokio::join!(ensure_mac(&c, x, m, k.dst, 300), async {
                assert!(until(Duration::from_secs(5), || c.inflight().contains_key(&k)).await);
                // Then a's allow on it for 4 s, queued after the answer, expires before it goes.
                c.retime_allow(&dev, &[k], 4);
                c.skew_ms.fetch_add(10_000, Relaxed);
                pause.notify_one();
            });
            assert_eq!(o.refusal, None);
        });
        r.unwrap();
        let sentinel = pkey("192.168.1.187", "100.101.7.3");
        c.grant_allow(other, &[sentinel.src.unwrap()], sentinel.dst, 600)
            .await
            .unwrap();
        let ops = ops_on(&f, &k)[sent..].to_vec();
        assert!(
            ops.last().is_some_and(|&(e, t)| e && t >= 300),
            "the answer's ensure stays: {ops:?}"
        );
        assert!(c.live_exp(&k).is_some());
    }

    /// The decision on a `delete` in the place of an expired `ensure`, made when it would go out
    /// (#134): a key a live DNS permission or a newer write of its allow covers keeps its entry; one
    /// whose allow is still the expired write's (the map rounded its expiry up), or that the map
    /// doesn't hold, loses it, and the map lets the expired write's allow go.
    #[tokio::test]
    async fn an_expired_ensures_delete_goes_only_where_nothing_covers_the_key() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let key = |i: u8| pkey(&format!("192.168.1.19{i}"), "100.101.8.1");
        let owner = owner_of("02:00:00:00:00:0a");
        let cleanup = |k: FwKey, until: u64| {
            let mut op = FwClient::op(OpKind::Delete, k, 1, None);
            op.cleanup = true;
            op.until = until;
            op
        };
        let now = c.now_s();
        let (dns, newer, same, absent) = (key(1), key(2), key(3), key(4));
        {
            let mut sh = c.shadow();
            sh.upsert_dns(dns, now + 300, owner, Some(owner), now);
            sh.upsert(newer, 0, Some(now + 60), owner, now);
            sh.upsert(same, 0, Some(now + 1), owner, now);
        }
        assert!(!c.cleanup_needed(&cleanup(dns, now + 1)), "a live DNS permission");
        assert!(
            !c.cleanup_needed(&cleanup(newer, now + 1)),
            "a newer write of the allow"
        );
        assert!(
            c.cleanup_needed(&cleanup(same, now + 1)),
            "the expired write's own allow"
        );
        assert!(c.shadow().get(&same).is_none());
        assert!(c.cleanup_needed(&cleanup(absent, now + 1)));
    }

    /// A grant's `ensure`s go out with the whole seconds left to the allow's precise end when they
    /// are sent (#134), not with a lifetime rounded down before they waited: with 1.1 s left and
    /// 200 ms spent behind a slow batch, less than a second is left and it isn't sent (the grant
    /// fails); with 1.9 s left and the same wait, it goes out with one second.
    #[tokio::test]
    async fn a_queued_grant_goes_out_with_what_is_left_of_its_allow() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready_and_quiet(&c).await;
        let (dev, other) = ("02:00:00:00:00:0a", "02:00:00:00:00:0b");
        let key = |i: u8| pkey(&format!("192.168.1.16{i}"), &format!("100.101.0.{i}"));
        let ensures = |k: &FwKey| -> Vec<u32> {
            ops_on(&f, k)
                .into_iter()
                .filter(|(e, _)| *e)
                .map(|(_, t)| t)
                .collect()
        };
        for (i, left_ms, sent) in [(1u8, 1100u64, None), (2, 1900, Some(1u32))] {
            let (first, k) = (key(i), key(i + 4));
            let pause = Arc::new(Notify::new());
            f.st().pause_ensure = Some(Arc::clone(&pause));
            let (xs, ks) = ([first.src.unwrap()], [k.src.unwrap()]);
            let left = move || Some(Duration::from_millis(left_ms));
            let (r1, r2) = tokio::join!(c.grant_allow(other, &xs, first.dst, 600), async {
                assert!(until(Duration::from_secs(5), || !ops_on(&f, &first).is_empty()).await);
                let (r, ()) = tokio::join!(c.grant_staged_for(dev, &ks, k.dst, &left), async {
                    assert!(until(Duration::from_secs(5), || c.shadow().allow_mark(&k).is_some()).await);
                    c.skew_ms.fetch_add(200, Relaxed);
                    pause.notify_one();
                });
                r
            });
            r1.unwrap();
            match sent {
                None => {
                    assert!(r2.is_err(), "less than a second left by then: refused");
                    assert!(ensures(&k).is_empty(), "never sent: {:?}", ops_on(&f, &k));
                }
                Some(t) => {
                    c.finish_grants(&[r2.unwrap()]);
                    assert_eq!(ensures(&k), [t]);
                }
            }
        }
    }

    /// A settlement decides each key in one step under the shadow lock, reading the address's
    /// owner and the seconds left there (#134): a key whose address the table names another device
    /// now is released, one whose address is the device's again is re-timed to what is left of
    /// its committed allow, and one with less than a second left is released.
    #[tokio::test]
    async fn a_settlement_reads_owner_and_clock_when_it_writes() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b) = ([0x02, 0, 0, 0, 0, 0x0a], [0x02, 0, 0, 0, 0, 0x0b]);
        let a_text = crate::neighbours::format_mac(&a);
        let k = pkey("192.168.1.150", "100.100.100.240");
        let x = k.src.unwrap();
        let left = |k: &FwKey| c.shadow().get(k).map(|e| e.allow_exp.saturating_sub(c.now_s()));
        c.neighbours.replace(&[(x, a)]);
        c.grant_allow(&a_text, &[x], k.dst, 600).await.unwrap();
        c.neighbours.replace(&[(x, b)]);
        c.settle_allow_key(&a_text, k, Some(&|| Some(Duration::from_secs(300))));
        assert!(!c.holds_allow(&a_text, &k), "moved: released");
        c.neighbours.replace(&[(x, a)]);
        c.grant_allow(&a_text, &[x], k.dst, 600).await.unwrap();
        c.settle_allow_key(&a_text, k, Some(&|| Some(Duration::from_secs(300))));
        assert!(c.holds_allow(&a_text, &k));
        assert!(
            left(&k).is_some_and(|s| (299..=300).contains(&s)),
            "{:?}",
            left(&k)
        );
        c.settle_allow_key(&a_text, k, Some(&|| None));
        assert!(!c.holds_allow(&a_text, &k), "less than a second left: released");
    }

    /// An `ensure` that would narrow an installed entry and expires in the queue isn't sent; the
    /// map no longer holds the key live, so a `delete` takes the kernel's entry off (#134): the
    /// longer timeout installed before doesn't stay. A key the map holds live again by then (a
    /// later extension, with its own `ensure` queued after) is left to that `ensure`.
    #[tokio::test]
    async fn a_narrowing_that_expires_in_the_queue_deletes_the_entry() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready_and_quiet(&c).await;
        let (dev, other) = ("02:00:00:00:00:0a", "02:00:00:00:00:0b");
        let key = |i: u8| pkey(&format!("192.168.1.14{i}"), &format!("100.100.100.23{i}"));
        let (k, again, first) = (key(1), key(2), key(3));
        for x in [k, again] {
            c.grant_allow(dev, &[x.src.unwrap()], x.dst, 600).await.unwrap();
        }
        let (k_sent, again_sent) = (ops_on(&f, &k).len(), ops_on(&f, &again).len());
        let pause = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause));
        let xs = [first.src.unwrap()];
        let (r, ()) = tokio::join!(c.grant_allow(other, &xs, first.dst, 600), async {
            assert!(until(Duration::from_secs(5), || !ops_on(&f, &first).is_empty()).await);
            // Both narrowed to 4 s behind the held batch; 10 s on, `again` is extended again.
            c.retime_allow(dev, &[k, again], 4);
            c.skew_ms.fetch_add(10_000, Relaxed);
            c.retime_allow(dev, &[again], 600);
            pause.notify_one();
        });
        r.unwrap();
        assert!(
            until(Duration::from_secs(5), || ops_on(&f, &k)
                .last()
                .is_some_and(|(e, _)| !e))
            .await,
            "{:?}",
            ops_on(&f, &k)
        );
        assert_eq!(
            ops_on(&f, &k)[k_sent..],
            [(false, 1)],
            "the narrowing never went out"
        );
        assert!(until(Duration::from_secs(5), || ops_on(&f, &again).len() > again_sent).await);
        let sent = ops_on(&f, &again)[again_sent..].to_vec();
        assert!(
            sent.iter().all(|&(e, t)| e && t > 500),
            "left to the extension: {sent:?}"
        );
        assert!(c.live_exp(&again).is_some());
    }

    /// A grant made on its own that stands is put back when a later grant on its key fails (#134:
    /// a grant is all or nothing), while it lasts, though no allow as committed covers it, and it
    /// stands again after: a second failed grant puts it back too.
    #[tokio::test]
    async fn a_failed_grant_puts_back_a_standing_grant_made_on_its_own() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let a = "02:00:00:00:00:0a";
        let (k1, k2) = (
            pkey("192.168.1.131", "100.100.100.220"),
            pkey("192.168.1.132", "100.100.100.220"),
        );
        c.grant_allow(a, &[k1.src.unwrap()], k1.dst, 600).await.unwrap();
        let before = c.shadow().get(&k1).copied().unwrap();
        f.st().fail_src.push(k2.src.unwrap());
        assert!(
            c.grant_allow(a, &[k1.src.unwrap(), k2.src.unwrap()], k1.dst, 900)
                .await
                .is_err()
        );
        let e = c.shadow().get(&k1).copied().unwrap();
        assert_eq!(
            (e.allow_owner, e.allow_exp),
            (before.allow_owner, before.allow_exp)
        );
        assert!(c.live_exp(&k2).is_none());
        // Put back, it still stands: a second failed grant puts it back again.
        assert!(
            c.grant_allow(a, &[k1.src.unwrap(), k2.src.unwrap()], k1.dst, 900)
                .await
                .is_err()
        );
        let e = c.shadow().get(&k1).copied().unwrap();
        assert_eq!(
            (e.allow_owner, e.allow_exp),
            (before.allow_owner, before.allow_exp)
        );
        // Written since by anything else: not a grant that stands any more.
        f.st().fail_src.clear();
        c.set_allow(&[k1], Some(300));
        f.st().fail_src.push(k2.src.unwrap());
        assert!(
            c.grant_allow(a, &[k1.src.unwrap(), k2.src.unwrap()], k1.dst, 900)
                .await
                .is_err()
        );
        assert_eq!(c.shadow().get(&k1).and_then(|e| e.allow_owner), None);
    }

    /// The stored allows' replay doesn't write a key whose allow it would leave as it is (#134):
    /// its last change stays when it was (so a reconcile whose dump began since still compares
    /// it), as does anything else of it, a staged write's mark included; a key it changes it
    /// writes.
    #[tokio::test]
    async fn replay_leaves_an_unchanged_key_unwritten() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let b = "02:00:00:00:00:0b";
        let k = pkey("192.168.1.133", "100.100.100.221");
        commit(&c, "a-1", b, &[k.src.unwrap()], k.dst, 600);
        c.replay_allows();
        // A mark on the key's allow, as it is: any write of the allow would take it off.
        let probe = |c: &FwClient| {
            let now = c.now_s();
            let mut sh = c.shadow();
            let e = *sh.get(&k).unwrap();
            sh.stage_allow(k, e.allow_exp, owner_of(b), now)
        };
        // The device's longer allow the map holds: the replay leaves it as it is.
        c.retime_allow(b, &[k], 900);
        let m = probe(&c);
        c.replay_allows();
        assert_eq!(c.shadow().allow_mark(&k), Some(m), "not written");
        // Shortened below the store's end: the replay writes the committed end back.
        c.retime_allow(b, &[k], 60);
        let m = probe(&c);
        c.replay_allows();
        assert_eq!(c.shadow().allow_mark(&k), None, "written");
        assert!(c.live_exp(&k).is_some_and(|e| e > c.now_s() + 500));
        let _ = m;
    }

    /// The watch's record of an address a stored IP allow still lists is kept past the record's
    /// bound (#129): the address's owner stays known, so another device's grant on it is refused,
    /// and the replay doesn't give another device's stored allow listing it the key, as before the
    /// bound. One no allow refers to goes.
    #[tokio::test]
    async fn a_watch_record_an_allow_lists_outlives_the_bound() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let b = [0x02, 0, 0, 0, 0, 0x0b];
        let a_text = "02:00:00:00:00:0a";
        let (x, z): (IpAddr, IpAddr) = ("192.168.1.134".parse().unwrap(), "192.168.1.135".parse().unwrap());
        let dst: IpAddr = "100.100.100.222".parse().unwrap();
        // Both addresses known only by the watch's event (delayed past the table).
        for ip in [x, z] {
            c.neighbour_event(NeighbourEvent::Gained { mac: b, ip });
            assert_eq!(c.owner_mac(&ip), Some(b));
        }
        commit(&c, "a-1", a_text, &[x], dst, 600);
        cross_watch_bound(&c);
        assert_eq!(c.owner_mac(&x), Some(b), "kept: an allow lists it");
        assert_eq!(c.owner_mac(&z), None, "gone: nothing refers to it");
        assert!(c.grant_allow(a_text, &[x], dst, 600).await.is_err());
        c.replay_allows();
        let k = pkey("192.168.1.134", "100.100.100.222");
        assert!(c.shadow().get(&k).is_none(), "{:?}", c.shadow().get(&k));
    }

    /// An `ensure` goes out with the whole seconds left to its deadline when it is actually sent
    /// (#134), however long it waited behind a slow batch: half a second left, it isn't sent
    /// and its grant fails; a second and a half left, it goes out with one second; a bulk resend
    /// (a reconcile's) waiting 30 s goes out with what is left of its key's expiry.
    #[tokio::test]
    async fn an_ensure_is_sent_with_the_whole_seconds_left_to_its_deadline() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready_and_quiet(&c).await;
        let (dev, other) = ("02:00:00:00:00:0a", "02:00:00:00:00:0b");
        let key = |i: u8| pkey(&format!("192.168.1.10{i}"), &format!("100.100.100.18{i}"));
        let ensures = |k: &FwKey| -> Vec<u32> {
            ops_on(&f, k)
                .into_iter()
                .filter(|(e, _)| *e)
                .map(|(_, t)| t)
                .collect()
        };
        for (i, ms_before, sent) in [(1u8, 500u64, None), (2, 1500, Some(1u32))] {
            let (first, k) = (key(i), key(i + 4));
            let pause = Arc::new(Notify::new());
            f.st().pause_ensure = Some(Arc::clone(&pause));
            let (xs, ks) = ([first.src.unwrap()], [k.src.unwrap()]);
            // A first grant's ack is held; the second grant's `ensure` waits behind it until the
            // clock is `ms_before` its deadline.
            let (r1, r2) = tokio::join!(c.grant_allow(other, &xs, first.dst, 600), async {
                assert!(until(Duration::from_secs(5), || !ops_on(&f, &first).is_empty()).await);
                let (r, ()) = tokio::join!(c.grant_allow(dev, &ks, k.dst, 59), async {
                    assert!(until(Duration::from_secs(5), || c.shadow().allow_mark(&k).is_some()).await);
                    let exp = c.shadow().get(&k).unwrap().exp();
                    // The deadline lasts to the end of the second before `exp`.
                    let target = exp * 1000 - 1 - ms_before;
                    c.skew_ms.fetch_add(target - c.mono_ms(), Relaxed);
                    pause.notify_one();
                });
                r
            });
            r1.unwrap();
            match sent {
                None => {
                    assert!(r2.is_err(), "less than a second left: refused");
                    assert!(ensures(&k).is_empty(), "never sent: {:?}", ops_on(&f, &k));
                }
                Some(t) => {
                    r2.unwrap();
                    assert_eq!(ensures(&k), [t]);
                }
            }
        }
        // A bulk resend for a key the map holds 120 s more, queued behind a slow batch while
        // 30 s pass.
        let (first, k) = (key(3), key(7));
        c.grant_allow(dev, &[k.src.unwrap()], k.dst, 120).await.unwrap();
        let exp = c.shadow().get(&k).unwrap().exp();
        let before = ensures(&k).len();
        let pause = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause));
        let xs = [first.src.unwrap()];
        let (r, ()) = tokio::join!(c.grant_allow(other, &xs, first.dst, 600), async {
            assert!(until(Duration::from_secs(5), || !ops_on(&f, &first).is_empty()).await);
            let (failed, ()) = tokio::join!(c.send_bulk(vec![(OpKind::Ensure, k)]), async {
                c.skew_ms.fetch_add(30_000, Relaxed);
                pause.notify_one();
            });
            assert_eq!(failed, 0);
        });
        r.unwrap();
        let resent = ensures(&k)[before..].to_vec();
        let left = (exp * 1000 - 1).saturating_sub(c.mono_ms()) / 1000;
        assert!(
            resent.len() == 1 && (88..=90).contains(&resent[0]) && u64::from(resent[0]) <= left + 1,
            "{resent:?}, {left} s left"
        );
    }

    /// A change done with its grants, undone or finished, leaves none of their staged writes in
    /// progress (#134): an earlier grant's on a key a later grant staged on top of included, and a
    /// grant refused inside the change. At the bound of writes in progress, a grant is refused
    /// rather than any in progress dropped; once some finish, grants go ahead again.
    #[tokio::test]
    async fn a_changes_staged_writes_are_all_retired_and_bounded() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let a = "02:00:00:00:00:0a";
        let key = |i: u8| pkey(&format!("192.168.1.11{i}"), "100.100.100.190");
        let grant = |k: FwKey, secs: u64| {
            let c = &c;
            async move { c.grant_staged(a, &[k.src.unwrap()], k.dst, secs).await }
        };
        let in_progress = || c.shadow().stages_in_progress();
        // Stacked, then undone; stacked, then finished.
        for finish in [false, true] {
            let k = key(u8::from(finish));
            let g1 = grant(k, 600).await.unwrap();
            let g2 = grant(k, 900).await.unwrap();
            assert_eq!(in_progress(), 2);
            if finish {
                c.finish_grants(&[g1, g2]);
            } else {
                c.undo_grants(&[g1, g2]);
            }
            assert_eq!(in_progress(), 0, "finish: {finish}");
        }
        // A grant refused inside the change, on top of an earlier one, then the change's undo.
        let k = key(2);
        let g1 = grant(k, 600).await.unwrap();
        f.st().fail_src.push(k.src.unwrap());
        assert!(grant(k, 900).await.is_err());
        f.st().fail_src.clear();
        assert_eq!(in_progress(), 1);
        c.undo_grants(&[g1]);
        assert_eq!(in_progress(), 0);
        // The bound: all but one place taken by writes in progress (another change's).
        let k = key(3);
        let g = grant(k, 600).await.unwrap();
        let held = g.staged[0].mark;
        let filler = |i: u32| FwKey {
            set: SetId::P4,
            src: Some(IpAddr::from((0x0c00_0000 | i).to_be_bytes())),
            dst: "100.100.100.191".parse().unwrap(),
        };
        let marks: Vec<(FwKey, u64)> = {
            let now = c.now_s();
            let mut sh = c.shadow();
            (0..(shadow::MAX_ACTIVE_STAGES - 2) as u32)
                .map(|i| {
                    (
                        filler(i),
                        sh.stage_allow(filler(i), now + 600, owner_of("filler"), now),
                    )
                })
                .collect()
        };
        assert_eq!(in_progress(), shadow::MAX_ACTIVE_STAGES - 1);
        let two = [key(4).src.unwrap(), key(5).src.unwrap()];
        assert_eq!(
            c.grant_staged(a, &two, key(4).dst, 600).await.unwrap_err(),
            "too many grants in progress"
        );
        assert!(c.shadow().stage_active(held), "the one in progress stays");
        assert_eq!(in_progress(), shadow::MAX_ACTIVE_STAGES - 1);
        {
            let mut sh = c.shadow();
            for (k, m) in &marks[..10] {
                sh.end_stage(k, *m);
            }
        }
        let g2 = c.grant_staged(a, &two, key(4).dst, 600).await.unwrap();
        c.undo_grants(&[g, g2]);
        assert!(!c.shadow().stage_active(held));
    }

    /// The stored allows' replay keeps within each device's share and the set's room, slots
    /// reserved for answers in flight included (#134): a key it would add past them stays out,
    /// and a later replay, asked for again on its own, gives it its entry once there is room.
    #[tokio::test]
    async fn replay_keeps_within_the_share_and_comes_back_once_there_is_room() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let b = "02:00:00:00:00:0b";
        let owner_b = owner_of(b);
        let k = pkey("192.168.1.120", "100.100.100.200");
        commit(&c, "a-1", b, &[k.src.unwrap()], k.dst, 600);
        let filler = |i: u32| FwKey {
            set: SetId::P4,
            src: Some(IpAddr::from((0x0d00_0000 | i).to_be_bytes())),
            dst: "100.100.100.201".parse().unwrap(),
        };
        // b's share full but for one place, which an answer in flight has reserved.
        {
            let now = c.now_s();
            let mut sh = c.shadow();
            let mut i = 0;
            while sh.share_of(owner_b, SetId::P4) < SHARE - 1 {
                sh.upsert_dns(filler(i), now + 3000, owner_b, None, now);
                i += 1;
            }
            sh.reserve(owner_b, SetId::P4);
        }
        c.replay_allows();
        assert!(c.shadow().get(&k).is_none(), "no room");
        assert_eq!(c.shadow().share_of(owner_b, SetId::P4), SHARE - 1);
        assert!(c.replay_short.load(Relaxed));
        // Not asked for again before its time; then asked for, and still no room.
        c.replay_due.store(false, Relaxed);
        c.retry_short_replay();
        assert!(!c.replay_due.load(Relaxed));
        c.skew_ms.fetch_add(REPLAY_RETRY_S * 1000, Relaxed);
        c.retry_short_replay();
        assert!(c.replay_due.swap(false, Relaxed), "asked for again");
        c.replay_allows();
        assert!(c.shadow().get(&k).is_none());
        // The answer's reservation ends: the next replay takes the place.
        c.shadow().release(owner_b, SetId::P4);
        c.skew_ms.fetch_add(REPLAY_RETRY_S * 1000, Relaxed);
        c.retry_short_replay();
        assert!(c.replay_due.swap(false, Relaxed));
        c.replay_allows();
        assert!(c.holds_allow(b, &k));
        assert_eq!(c.shadow().share_of(owner_b, SetId::P4), SHARE);
        assert!(!c.replay_short.load(Relaxed));
    }

    /// The stored allows' replay leaves a key with the device whose allow the map holds there
    /// while a committed allow of that device covers it (#134): with the address's owner unknown,
    /// another device's stored allow can list it too, and its longer or equal end doesn't take
    /// the key, whichever of the two the store lists first.
    #[tokio::test]
    async fn replay_keeps_a_key_with_its_committed_device() {
        use picket_api::logs::AllowKind;
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let dev = "192.168.1.10";
        let x: IpAddr = dev.parse().unwrap();
        // A rival whose owner sorts above the device's: a tie on the end would go to it.
        let rival = (0x10..=0xff)
            .map(|n| format!("02:00:00:00:00:{n:02x}"))
            .find(|r| owner_of(r) > owner_of(dev))
            .unwrap();
        let stored = |id: &str, device: &str, target: &str, secs: i64| {
            let mut a = crate::allows::tests::allow(id, AllowKind::Ip, secs);
            a.device = device.into();
            a.source_addr = dev.into();
            a.target = target.into();
            a.addresses = vec![dev.into()];
            a
        };
        let left = |k: &FwKey| c.live_exp(k).map(|e| e.saturating_sub(c.now_s()));
        for (i, (longer, rival_first)) in [(true, true), (true, false), (false, true), (false, false)]
            .into_iter()
            .enumerate()
        {
            let target = format!("100.100.100.{}", 110 + i);
            let k = pkey(dev, &target);
            let own = stored(&format!("o-{i}"), dev, &target, 600);
            let mut theirs = stored(&format!("r-{i}"), &rival, &target, 1800);
            if !longer {
                theirs.expires_at = own.expires_at;
            }
            if rival_first {
                c.allows.upsert(theirs.clone()).unwrap();
            }
            // The device's grant, then its write.
            assert_eq!(c.grant_allow(dev, &[x], k.dst, 600).await.unwrap(), [k]);
            c.allows.upsert(own).unwrap();
            if !rival_first {
                c.allows.upsert(theirs).unwrap();
            }
            c.replay_allows();
            assert!(
                c.holds_allow(dev, &k) && !c.holds_allow(&rival, &k),
                "case {i}: {:?}",
                c.shadow().get(&k)
            );
            assert!(left(&k).is_some_and(|s| s <= 600), "case {i}: {:?}", left(&k));
        }
    }

    /// A dual-stack device asking over IPv4 whether an IPv6 address is blocked is answered from
    /// its IPv6 addresses (#134 item 84): an IP allow granted across them lifts the block, and
    /// an address of its that the allow doesn't cover yet still counts. A device with no address
    /// in the IP's family has nothing an IP allow could lift.
    #[tokio::test]
    async fn a_dual_stack_device_is_checked_on_its_addresses_in_the_ips_family() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let m: Mac = [0x02, 0, 0, 0, 0, 1];
        let dev = DeviceKey::Mac(m);
        let (v4, v6, v6b): (IpAddr, IpAddr, IpAddr) = (
            "192.168.1.10".parse().unwrap(),
            "fd00::10".parse().unwrap(),
            "fd00::11".parse().unwrap(),
        );
        let (dst6, dst4): (IpAddr, IpAddr) =
            ("2001:db8::5".parse().unwrap(), "198.51.100.5".parse().unwrap());
        c.neighbours.replace(&[(v4, m), (v6, m)]);
        assert!(c.ip_blocked(v4, &dev, dst6));
        let keys = c
            .grant_allow(&crate::neighbours::format_mac(&m), &[v4, v6], dst6, 600)
            .await
            .unwrap();
        assert_eq!(keys.iter().map(|k| k.src).collect::<Vec<_>>(), [Some(v6)]);
        assert!(!c.ip_blocked(v4, &dev, dst6), "over IPv4: the IPv6 pair counts");
        assert!(!c.ip_blocked(v6, &dev, dst6));
        // The IPv4 side is untouched.
        assert!(c.ip_blocked(v6, &dev, dst4));
        // A new IPv6 address the allow doesn't cover yet: blocked from it.
        c.neighbours.replace(&[(v4, m), (v6, m), (v6b, m)]);
        assert!(c.ip_blocked(v4, &dev, dst6));
        // A device known by its IPv4 address alone has no IPv6 address to be granted on: held
        // from its path, but not a block an IP allow lifts; a global entry opens it.
        let by_v4 = DeviceKey::Addr(v4);
        assert_eq!(c.ip_block(v4, &by_v4, dst6), IpBlock::NoAddress);
        assert!(!c.ip_blocked(v4, &by_v4, dst6));
        assert!(c.grant_allow(&v4.to_string(), &[v4], dst6, 600).await.is_err());
        let global = FwKey {
            set: SetId::G6,
            src: None,
            dst: dst6,
        };
        let now = c.now_s();
        c.shadow().upsert_dns(global, now + 600, owner_of("x"), None, now);
        assert_eq!(c.ip_block(v4, &by_v4, dst6), IpBlock::Open);
        assert_eq!(c.ip_block(v6b, &dev, dst6), IpBlock::Open);
    }

    /// An ack refused under a dispute takes only its own answer's expiry: another device's
    /// entry on the same key stays.
    #[tokio::test]
    async fn an_ack_refused_under_a_dispute_leaves_other_access() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b, m) = (
            [0x02, 0, 0, 0, 0, 1],
            [0x02, 0, 0, 0, 0, 2],
            [0x02, 0, 0, 0, 0, 3],
        );
        let k = pkey("192.168.1.50", "100.100.100.100");
        let x = k.src.unwrap();
        c.neighbours.replace(&[(x, b)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: b, ip: x });
        // a's allow on the key, while x is a's (the watch's record still says b).
        c.neighbours.replace(&[(x, a)]);
        let a_text = crate::neighbours::format_mac(&a);
        c.grant_allow(&a_text, &[x], k.dst, 600).await.unwrap();
        // x leaves, and its departure is pushed out: its records disagree.
        c.neighbours.replace(&[]);
        for i in 0..=crate::neighbours::MAX_ADDRESSES as u32 {
            let ip = IpAddr::from((0x0a00_0000 | i).to_be_bytes());
            c.neighbours.apply(&[
                crate::neighbours::Change::Upsert {
                    ip,
                    mac: [0x02, 0, 0, 0, 0, 9],
                },
                crate::neighbours::Change::Remove { ip },
            ]);
        }
        assert!(c.owner_mac(&x).is_some_and(|o| is_disputed(&o)));
        // m answers on the key; the entry isn't known to be in the kernel, so it waits for its
        // own ack, which is refused.
        c.shadow().unconfirm(&k);
        ensure_mac(&c, x, m, k.dst, 600).await;
        assert!(until(Duration::from_secs(5), || !c.inflight().contains_key(&k)).await);
        assert!(!dns_granted(&c, &k, &m), "m's answer is refused");
        assert!(c.holds_allow(&a_text, &k), "a's allow on the key stays");
    }

    /// An extension whose ack doesn't come in time, undone after the address became disputed
    /// meanwhile, puts the device's earlier allow back: a dispute is no proof of a move.
    #[tokio::test]
    async fn an_extension_undone_under_a_dispute_keeps_the_earlier_allow() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (b, m) = ([0x02, 0, 0, 0, 0, 2], [0x02, 0, 0, 0, 0, 3]);
        let x: IpAddr = "192.168.1.50".parse().unwrap();
        let dst: IpAddr = "100.100.100.100".parse().unwrap();
        c.neighbours.replace(&[(x, m)]);
        let m_text = crate::neighbours::format_mac(&m);
        let keys = c.grant_allow(&m_text, &[x], dst, 600).await.unwrap();
        commit(&c, "a-1", &m_text, &[x], dst, 600);
        let before = c.live_exp(&keys[0]).unwrap();
        let sent = ops_on(&f, &keys[0]).len();
        let pause = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause));
        let addrs = [x];
        let (r, ()) = tokio::join!(c.grant_allow(&m_text, &addrs, dst, 3600), async {
            assert!(until(Duration::from_secs(5), || ops_on(&f, &keys[0]).len() > sent).await);
            // While the helper holds the extension: x moves to b (the watch's events lost), a
            // lookup sees b, x leaves, and its departure is pushed out.
            c.neighbours.replace(&[(x, b)]);
            assert_eq!(c.owner_mac(&x), Some(b));
            c.neighbours.replace(&[]);
            for i in 0..=crate::neighbours::MAX_ADDRESSES as u32 {
                let ip = IpAddr::from((0x0a00_0000 | i).to_be_bytes());
                c.neighbours.apply(&[
                    crate::neighbours::Change::Upsert {
                        ip,
                        mac: [0x02, 0, 0, 0, 0, 9],
                    },
                    crate::neighbours::Change::Remove { ip },
                ]);
            }
            assert!(c.owner_mac(&x).is_some_and(|o| is_disputed(&o)));
        });
        assert!(r.is_err(), "the extension's ack didn't come in time");
        pause.notify_one();
        assert!(c.holds_allow(&m_text, &keys[0]), "m's earlier allow is back");
        // At its committed end (in whole seconds).
        let back = c.live_exp(&keys[0]).unwrap();
        assert!(back.abs_diff(before) <= 1, "{back} vs {before}");
    }

    /// A covered key's refresh on an address out of the table whose records disagree is refused,
    /// and the key keeps the expiry it had.
    #[tokio::test]
    async fn a_covered_refresh_under_a_dispute_is_refused() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (b, m) = ([0x02, 0, 0, 0, 0, 2], [0x02, 0, 0, 0, 0, 3]);
        let k = pkey("192.168.1.50", "100.100.100.100");
        let x = k.src.unwrap();
        c.neighbours.replace(&[(x, m)]);
        ensure_mac(&c, x, m, k.dst, 60).await;
        let before = c.live_exp(&k).unwrap();
        c.neighbours.replace(&[(x, b)]);
        assert_eq!(c.owner_mac(&x), Some(b));
        c.neighbours.replace(&[]);
        for i in 0..=crate::neighbours::MAX_ADDRESSES as u32 {
            let ip = IpAddr::from((0x0a00_0000 | i).to_be_bytes());
            c.neighbours.apply(&[
                crate::neighbours::Change::Upsert {
                    ip,
                    mac: [0x02, 0, 0, 0, 0, 9],
                },
                crate::neighbours::Change::Remove { ip },
            ]);
        }
        assert!(c.owner_mac(&x).is_some_and(|o| is_disputed(&o)));
        let sent = ops_on(&f, &k).len();
        ensure_mac(&c, x, m, k.dst, 3600).await;
        assert_eq!(c.live_exp(&k), Some(before), "the key keeps its expiry");
        assert_eq!(ops_on(&f, &k).len(), sent, "no refresh sent");
    }

    /// A refresh refused under a dispute leaves the device's earlier grant on the key: only
    /// new access is refused, and the kernel keeps the entry the map holds.
    #[tokio::test]
    async fn a_refresh_refused_under_a_dispute_keeps_the_earlier_grant() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (b, m) = ([0x02, 0, 0, 0, 0, 2], [0x02, 0, 0, 0, 0, 3]);
        let k = pkey("192.168.1.50", "100.100.100.100");
        let x = k.src.unwrap();
        // m's grant on the key, while x is m's.
        c.neighbours.replace(&[(x, m)]);
        ensure_mac(&c, x, m, k.dst, 600).await;
        assert!(dns_granted(&c, &k, &m));
        // x moves to b (the watch's events lost), a lookup sees b, x leaves, and its departure
        // is pushed out: the last sighting says b, the watch's record m.
        c.neighbours.replace(&[(x, b)]);
        assert_eq!(c.owner_mac(&x), Some(b));
        c.neighbours.replace(&[]);
        for i in 0..=crate::neighbours::MAX_ADDRESSES as u32 {
            let ip = IpAddr::from((0x0a00_0000 | i).to_be_bytes());
            c.neighbours.apply(&[
                crate::neighbours::Change::Upsert {
                    ip,
                    mac: [0x02, 0, 0, 0, 0, 9],
                },
                crate::neighbours::Change::Remove { ip },
            ]);
        }
        assert!(c.owner_mac(&x).is_some_and(|o| is_disputed(&o)));
        // m refreshes; the entry isn't known to be in the kernel, so it waits for its own ack,
        // which is refused.
        c.shadow().unconfirm(&k);
        let sent = ops_on(&f, &k).len();
        ensure_mac(&c, x, m, k.dst, 3600).await;
        assert!(until(Duration::from_secs(5), || !c.inflight().contains_key(&k)).await);
        assert!(dns_granted(&c, &k, &m), "m's earlier grant stays");
        assert!(
            until(Duration::from_secs(5), || ops_on(&f, &k).len() > sent + 1).await,
            "{:?}",
            ops_on(&f, &k)
        );
        assert!(ops_on(&f, &k).last().is_some_and(|(ensure, _)| *ensure));
    }

    /// A disputed address is no proof of a move: a stored allow's revoke of moved addresses
    /// leaves its entry and reports it as not moved, and a delayed event for it changes no
    /// access or stored allow, while new grants there are still refused.
    #[tokio::test]
    async fn a_disputed_address_is_not_taken_as_moved() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b) = ([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]);
        let x: IpAddr = "192.168.1.50".parse().unwrap();
        let dst: IpAddr = "100.100.100.100".parse().unwrap();
        c.neighbours.replace(&[(x, b)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: b, ip: x });
        // x is a's when its allow is granted; the watch's record still says b.
        c.neighbours.replace(&[(x, a)]);
        let a_text = crate::neighbours::format_mac(&a);
        let keys = c.grant_allow(&a_text, &[x], dst, 600).await.unwrap();
        c.neighbours.replace(&[]);
        for i in 0..=crate::neighbours::MAX_ADDRESSES as u32 {
            let ip = IpAddr::from((0x0a00_0000 | i).to_be_bytes());
            c.neighbours.apply(&[
                crate::neighbours::Change::Upsert {
                    ip,
                    mac: [0x02, 0, 0, 0, 0, 9],
                },
                crate::neighbours::Change::Remove { ip },
            ]);
        }
        assert!(c.owner_mac(&x).is_some_and(|m| is_disputed(&m)));
        assert!(
            c.device_keeps(&a_text, &x),
            "a request's undo keeps a's allow there"
        );
        assert!(c.revoke_moved(&a_text, &keys).is_empty());
        assert!(c.holds_allow(&a_text, &keys[0]), "a's entry stays");
        assert!(c.grant_allow(&a_text, &[x], dst, 900).await.is_err());
        // Nor does a delayed event for either device take it as a move.
        let mut stored = crate::allows::tests::allow("a-1", picket_api::logs::AllowKind::Ip, 600);
        stored.device = a_text.clone();
        stored.source_addr = x.to_string();
        stored.target = dst.to_string();
        stored.addresses = vec![x.to_string()];
        c.allows.upsert(stored).unwrap();
        for mac in [b, a] {
            c.neighbour_event(NeighbourEvent::Gained { mac, ip: x });
        }
        assert!(c.holds_allow(&a_text, &keys[0]), "a's entry stays");
        assert_eq!(
            c.allows.list()[0].addresses,
            vec![x.to_string()],
            "a's allow still lists x"
        );
    }

    /// A neighbour event handled after its address has aged out of the table doesn't record its
    /// owner as seen: a sighting made since (here m's) stays the address's last.
    #[tokio::test]
    async fn a_delayed_event_does_not_replace_a_later_sighting() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (b, m) = ([0x02, 0, 0, 0, 0, 2], [0x02, 0, 0, 0, 0, 3]);
        let ip: IpAddr = "192.168.1.50".parse().unwrap();
        c.neighbours.replace(&[(ip, m)]);
        assert_eq!(c.owner_mac(&ip), Some(m));
        c.neighbours.replace(&[]);
        // b's Gained, from before m took the address, is handled only now.
        c.neighbour_event(NeighbourEvent::Gained { mac: b, ip });
        assert_eq!(c.records().seen.get(&ip).map(|e| e.0), Some(m));
        assert_eq!(c.owner_mac(&ip), Some(m));
    }

    /// An observation takes its order and reads the table under the last-seen lock, so no other
    /// observation (an answer's, a lookup's, the watch's) comes between the two: observations
    /// are ordered as their reads are. A move landing between them is what the read finds. The
    /// inflight lock is held too, as an ack's ownership decision holds it, so no ack is decided
    /// between the record and the sharing with the address's flights.
    #[tokio::test]
    async fn an_observation_takes_its_order_and_reads_the_table_as_one() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (b, m) = ([0x02, 0, 0, 0, 0, 2], [0x02, 0, 0, 0, 0, 3]);
        let ip: IpAddr = "192.168.1.50".parse().unwrap();
        c.neighbours.replace(&[(ip, b)]);
        let held = Arc::new(AtomicBool::new(false));
        let hook = {
            let (c, held) = (Arc::clone(&c), Arc::clone(&held));
            Box::new(move || {
                held.store(
                    c.records.try_lock().is_err() && c.inflight.try_lock().is_err(),
                    Relaxed,
                );
                c.neighbours.replace(&[(ip, m)]);
            })
        };
        *c.between_order_and_read.lock().unwrap() = Some(hook);
        assert_eq!(c.owner_mac(&ip), Some(m));
        assert!(
            held.load(Relaxed),
            "the order is taken outside the last-seen and inflight locks"
        );
        let at = c.sightings.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(c.records().seen.get(&ip), Some(&(m, at)));
    }

    /// A lookup that reads the table after an owner cycle (the address with m, then with b
    /// again, the watch's events lost) is the newer observation: once the address has left the
    /// table, the ack of m's answer, made while the address was m's, is refused, and m doesn't
    /// keep a grant on the address b holds.
    #[tokio::test]
    async fn a_lookup_after_an_owner_cycle_outranks_an_earlier_answer() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (b, m) = ([0x02, 0, 0, 0, 0, 2], [0x02, 0, 0, 0, 0, 3]);
        let k = pkey("192.168.1.50", "100.100.100.100");
        let ip = k.src.unwrap();
        c.neighbours.replace(&[(ip, m)]);
        let pause = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause));
        let answer = {
            let c = Arc::clone(&c);
            tokio::spawn(async move { ensure_mac(&c, ip, m, k.dst, 600).await })
        };
        assert!(until(Duration::from_secs(5), || !ops_on(&f, &k).is_empty()).await);
        c.neighbours.replace(&[(ip, b)]);
        assert_eq!(c.owner_mac(&ip), Some(b));
        c.neighbours.replace(&[]);
        pause.notify_one();
        answer.await.unwrap();
        assert!(
            !dns_granted(&c, &k, &m),
            "m's grant on the address b was seen with since"
        );
    }

    /// The flights are indexed by source address as they come and go: a sighting reaches the
    /// flights of its address and no other.
    #[test]
    fn the_flights_index_follows_their_keys() {
        let flight = || Flight {
            tx: watch::channel(None).0,
            want: 0,
            dns_owner: None,
            revoked: false,
            correct: false,
            owner: 0,
            reserved: false,
            generation: 0,
            seen: None,
            undercut: false,
        };
        let (a1, a2, b1) = (
            pkey("192.168.1.50", "100.100.100.100"),
            pkey("192.168.1.50", "100.100.100.101"),
            pkey("192.168.1.51", "100.100.100.100"),
        );
        let mut fl = Flights::default();
        for k in [a1, a2, b1] {
            assert!(fl.insert(k, flight()).is_none());
        }
        assert!(fl.insert(a1, flight()).is_some(), "a replaced flight");
        let mut n = 0;
        fl.each_from(&a1.src.unwrap(), |f| {
            f.seen = Some(([2, 0, 0, 0, 0, 9], 1));
            n += 1;
        });
        assert_eq!(n, 2);
        assert!(fl.get(&b1).unwrap().seen.is_none());
        assert!(fl.remove(&a1).is_some());
        assert_eq!(fl.by_src[&a1.src.unwrap()], vec![a2]);
        assert!(fl.remove(&a2).is_some());
        assert!(!fl.by_src.contains_key(&a1.src.unwrap()));
        assert!(fl.remove(&a2).is_none());
        assert_eq!(fl.by_src[&b1.src.unwrap()], vec![b1]);
    }

    /// Whether `mac`'s device holds a live DNS grant on `k`.
    fn dns_granted(c: &FwClient, k: &FwKey, mac: &Mac) -> bool {
        let owner = Some(owner_of(&crate::neighbours::format_mac(mac)));
        let now = c.now_s();
        c.shadow()
            .live(k, now)
            .is_some_and(|e| e.dns_owner == owner && e.dns_exp > now)
    }

    /// A replay that finds the address in the table as its allow's device's records it as seen
    /// with that device: with the watch's event for a move lost, the device can still extend its
    /// allow once the address ages out.
    #[tokio::test]
    async fn a_replay_on_an_address_whose_move_the_watch_missed_keeps_the_new_owner() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b) = ([0xaa, 0, 0, 0, 0, 1], [0xbb, 0, 0, 0, 0, 2]);
        let x: IpAddr = "192.168.1.50".parse().unwrap();
        let (dst, dst2): (IpAddr, IpAddr) = (
            "100.100.100.100".parse().unwrap(),
            "100.100.100.101".parse().unwrap(),
        );
        c.neighbours.replace(&[(x, a)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: a, ip: x });
        // x moves to b; the watch's event for it never arrives.
        c.neighbours.replace(&[(x, b)]);
        let b_text = crate::neighbours::format_mac(&b);
        let mut stored = crate::allows::tests::allow("b-1", picket_api::logs::AllowKind::Ip, 600);
        stored.device = b_text.clone();
        stored.source_addr = x.to_string();
        stored.target = dst.to_string();
        stored.addresses = vec![x.to_string()];
        c.allows.upsert(stored).unwrap();
        c.replay_allows();
        c.neighbours.replace(&[]);
        c.grant_allow(&b_text, &[x], dst2, 600).await.unwrap();
    }

    /// A DNS answer's entry, acked while the table shows the address as its device's, records
    /// the address as last seen with that device: with the watch's event for a move lost, the
    /// device's later answers still count as its own once the address ages out.
    #[tokio::test]
    async fn a_dns_answer_on_an_address_whose_move_the_watch_missed_keeps_the_new_owner() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b) = ([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]);
        let x: IpAddr = "192.168.1.50".parse().unwrap();
        c.neighbours.replace(&[(x, a)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: a, ip: x });
        // x moves to b; the watch's event for it never arrives.
        c.neighbours.replace(&[(x, b)]);
        let (d1, d2): (IpAddr, IpAddr) = (
            "100.100.100.100".parse().unwrap(),
            "100.100.100.101".parse().unwrap(),
        );
        ensure_mac(&c, x, b, d1, 300).await;
        c.neighbours.replace(&[]);
        ensure_mac(&c, x, b, d2, 300).await;
        let k2 = FwKey {
            set: SetId::pair(true),
            src: Some(x),
            dst: d2,
        };
        assert!(c.live_exp(&k2).is_some(), "b's answer is b's");
    }

    /// edge.md §12 (allows are per device): ending a device's allow on a key leaves the allow
    /// the key's next owner holds on it — a record of the old device that still lists the moved
    /// address (its copy predates the move) must not take the new owner's allow with it.
    #[tokio::test]
    async fn revoking_an_allow_leaves_the_next_owners_allow_on_the_same_key() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b) = ([0xaa, 0, 0, 0, 0, 1], [0xbb, 0, 0, 0, 0, 2]);
        let x: IpAddr = "192.168.1.50".parse().unwrap();
        let dst: IpAddr = "100.100.100.100".parse().unwrap();
        c.neighbours.replace(&[(x, a)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: a, ip: x });
        let a_text = crate::neighbours::format_mac(&a);
        let a_keys = c.grant_allow(&a_text, &[x], dst, 600).await.unwrap();
        // x moves to b, and b gets an allow of its own on the same key.
        c.neighbours.replace(&[(x, b)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: b, ip: x });
        let b_text = crate::neighbours::format_mac(&b);
        c.grant_allow(&b_text, &[x], dst, 1200).await.unwrap();
        c.revoke_allow(&a_text, &a_keys);
        let e = c.shadow().get(&a_keys[0]).copied();
        assert_eq!(
            e.and_then(|e| e.allow_owner),
            Some(owner_of(&b_text)),
            "b's allow survives a's revocation: {e:?}"
        );
        assert!(c.live_exp(&a_keys[0]).is_some());
    }

    #[tokio::test]
    async fn a_move_revokes_kernel_entries_after_a_bypass_recheck_removed_the_address() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b) = ([0xaa, 0, 0, 0, 0, 1], [0xbb, 0, 0, 0, 0, 2]);
        let x: IpAddr = "192.168.1.50".parse().unwrap();
        c.neighbours.replace(&[(x, a)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: a, ip: x });
        let a_text = crate::neighbours::format_mac(&a);
        let keys = c
            .grant_allow(&a_text, &[x], "100.100.100.100".parse().unwrap(), 600)
            .await
            .unwrap();
        let mut stored = crate::allows::tests::allow("a-1", picket_api::logs::AllowKind::Ip, 600);
        stored.device = a_text.clone();
        stored.source_addr = x.to_string();
        stored.addresses = vec![x.to_string()];
        c.allows.upsert(stored).unwrap();
        assert!(c.live_exp(&keys[0]).is_some());
        // The bypass subscriber catches up first and forgets the moved address.
        // Firewall maintenance must still remove the kernel entry it owns.
        let mut rechecked = c.allows.list().into_iter().find(|s| s.allow_id == "a-1").unwrap();
        rechecked.addresses.clear();
        c.allows.change_held(vec![rechecked]).unwrap();
        // The address now belongs to device `b`.
        c.neighbours.replace(&[(x, b)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: b, ip: x });
        assert!(c.live_exp(&keys[0]).is_none(), "b doesn't inherit a's allow");
        assert!(
            until(Duration::from_secs(3), || f
                .st()
                .deleted
                .iter()
                .any(|e| e.src == Some(x)))
            .await,
            "the kernel entry is deleted"
        );
        let a1 = c.allows.list().into_iter().find(|s| s.allow_id == "a-1").unwrap();
        assert!(!a1.addresses.contains(&x.to_string()), "{:?}", a1.addresses);
    }

    #[tokio::test]
    async fn a_move_revokes_allows_on_dns_keys_with_a_different_share_owner() {
        for share_text in ["192.168.1.50", "configured-client"] {
            for rechecked_first in [false, true] {
                let f = fake(Duration::ZERO);
                let c = client(&f.path);
                ready(&c).await;
                let (a, b) = ([0xaa, 0, 0, 0, 0, 1], [0xbb, 0, 0, 0, 0, 2]);
                let x: IpAddr = "192.168.1.50".parse().unwrap();
                let k = FwKey {
                    set: SetId::P4,
                    src: Some(x),
                    dst: "100.100.100.100".parse().unwrap(),
                };
                let share_owner = owner_of(share_text);
                let dns_exp = c.now_s() + 60;
                // DNS installed this key before the source MAC was known.
                c.shadow().upsert(k, dns_exp, None, share_owner, c.now_s());
                c.neighbours.replace(&[(x, a)]);
                let a_text = crate::neighbours::format_mac(&a);
                c.grant_allow(&a_text, &[x], k.dst, 600).await.unwrap();
                let mut stored =
                    crate::allows::tests::allow("mixed-owner", picket_api::logs::AllowKind::Ip, 600);
                stored.device = a_text;
                stored.addresses = vec![x.to_string()];
                c.allows.upsert(stored.clone()).unwrap();
                if rechecked_first {
                    stored.addresses.clear();
                    c.allows.change_held(vec![stored]).unwrap();
                }
                c.neighbours.replace(&[(x, b)]);
                c.neighbour_event(NeighbourEvent::Gained { mac: b, ip: x });
                {
                    let sh = c.shadow();
                    assert!(
                        sh.get(&k).is_none(),
                        "B has neither A's allow nor a DNS grant of its own"
                    );
                    assert_eq!(sh.share_of(share_owner, k.set), 0);
                    assert_eq!(
                        sh.share_of(owner_of(&crate::neighbours::format_mac(&a)), k.set),
                        0
                    );
                }
                assert!(
                    until(Duration::from_secs(3), || ops_on(&f, &k)
                        .last()
                        .is_some_and(|(ensure, _)| !ensure))
                    .await,
                    "the helper must remove access not granted to the current device"
                );
            }
        }
    }

    #[tokio::test]
    async fn startup_catch_up_preserves_the_new_owners_shared_allow() {
        for old_dns_grant in [false, true] {
            let f = fake(Duration::ZERO);
            let c = client(&f.path);
            ready(&c).await;
            let (a, b, next) = (
                [0xaa, 0, 0, 0, 0, 1],
                [0xbb, 0, 0, 0, 0, 2],
                [0xcc, 0, 0, 0, 0, 3],
            );
            let x: IpAddr = "192.168.1.50".parse().unwrap();
            let k = FwKey {
                set: SetId::P4,
                src: Some(x),
                dst: "100.100.100.100".parse().unwrap(),
            };
            let a_text = crate::neighbours::format_mac(&a);
            let b_text = crate::neighbours::format_mac(&b);
            c.neighbours.replace(&[(x, a)]);
            if old_dns_grant {
                let now = c.now_s();
                let mut sh = c.shadow();
                sh.upsert(k, now + 900, None, owner_of(&a_text), now);
                sh.grant(a, k.set, k.dst, now + 900);
            }
            c.grant_allow(&a_text, &[x], k.dst, 600).await.unwrap();
            // Both grants precede maintenance's first subscription.
            c.neighbours.replace(&[(x, b)]);
            c.grant_allow(&b_text, &[x], k.dst, 1200).await.unwrap();
            c.neighbour_catch_up(&c.neighbours.snapshot());
            {
                let sh = c.shadow();
                let e = sh.get(&k).unwrap();
                assert_eq!(e.allow_owner, Some(owner_of(&b_text)));
                assert!(e.allow_exp >= c.now_s() + 1190, "B keeps its current allow");
                assert_eq!(e.dns_exp, 0, "A's DNS grant is gone");
                assert_eq!(sh.share_of(e.owner, k.set), 1);
            }
            assert!(!f.st().deleted.iter().any(|e| e.src == Some(x) && e.dst == k.dst));
            // The surviving allow is still revoked on the next move, without a stored record.
            c.neighbours.replace(&[(x, next)]);
            c.neighbour_event(NeighbourEvent::Gained { mac: next, ip: x });
            assert!(c.live_exp(&k).is_none());
            assert_eq!(c.shadow().fill(k.set), 0);
        }
    }

    #[tokio::test]
    async fn catch_up_revokes_an_intermediate_owners_allow() {
        let (a, b, next) = (
            [0xaa, 0, 0, 0, 0, 1],
            [0xbb, 0, 0, 0, 0, 2],
            [0xcc, 0, 0, 0, 0, 3],
        );
        for current in [a, next] {
            for old_dns_grant in [false, true] {
                let f = fake(Duration::ZERO);
                let c = client(&f.path);
                ready(&c).await;
                let x: IpAddr = "192.168.1.50".parse().unwrap();
                let k = FwKey {
                    set: SetId::P4,
                    src: Some(x),
                    dst: "100.100.100.100".parse().unwrap(),
                };
                let a_text = crate::neighbours::format_mac(&a);
                let b_text = crate::neighbours::format_mac(&b);
                c.neighbours.replace(&[(x, a)]);
                if old_dns_grant {
                    let now = c.now_s();
                    let mut sh = c.shadow();
                    sh.upsert(k, now + 60, None, owner_of(&a_text), now);
                    sh.grant(a, k.set, k.dst, now + 60);
                }
                c.grant_allow(&a_text, &[x], k.dst, 600).await.unwrap();
                c.neighbours.replace(&[(x, b)]);
                c.grant_allow(&b_text, &[x], k.dst, 1200).await.unwrap();
                let mut stored =
                    crate::allows::tests::allow("missed-owner", picket_api::logs::AllowKind::Ip, 1200);
                stored.device = b_text.clone();
                stored.target = k.dst.to_string();
                stored.addresses = vec![x.to_string()];
                c.allows.upsert(stored.clone()).unwrap();
                // Neither move has been processed: the recorded owner is still A.
                c.neighbours.replace(&[(x, current)]);
                c.neighbour_catch_up(&c.neighbours.snapshot());
                assert!(
                    c.shadow()
                        .get(&k)
                        .is_none_or(|e| e.allow_exp == 0 && e.allow_owner.is_none())
                );
                assert!(
                    c.allows
                        .list()
                        .iter()
                        .find(|a| a.allow_id == "missed-owner")
                        .unwrap()
                        .addresses
                        .is_empty()
                );
                // Neither a delayed B event nor replay of stale on-disk data can restore it.
                c.neighbour_event(NeighbourEvent::Gained { mac: b, ip: x });
                c.allows.upsert(stored).unwrap();
                c.replay_allows();
                assert!(
                    c.shadow()
                        .get(&k)
                        .is_none_or(|e| e.allow_exp == 0 && e.allow_owner.is_none())
                );
                assert!(c.grant_allow(&b_text, &[x], k.dst, 1200).await.is_err());
            }
        }
    }

    #[tokio::test]
    async fn catch_up_removes_dns_grants_of_an_unobserved_intermediate_owner() {
        let (a, b, next) = (
            [0xaa, 0, 0, 0, 0, 1],
            [0xbb, 0, 0, 0, 0, 2],
            [0xcc, 0, 0, 0, 0, 3],
        );
        for current in [a, next] {
            for keep_current_allow in [false, true] {
                let f = fake(Duration::ZERO);
                let c = client(&f.path);
                ready(&c).await;
                let x: IpAddr = "192.168.1.50".parse().unwrap();
                let k = FwKey {
                    set: SetId::P4,
                    src: Some(x),
                    dst: "100.100.100.101".parse().unwrap(),
                };
                c.neighbours.replace(&[(x, a)]);
                c.neighbour_event(NeighbourEvent::Gained { mac: a, ip: x });
                c.neighbours.replace(&[(x, b)]);
                let device = DeviceKey::Mac(b);
                let addrs = [FwAddr {
                    ip: k.dst,
                    client_ttl: 300,
                }];
                let outcome = c
                    .ensure(&FwRequest {
                        client: x,
                        device: &device,
                        profile: "p",
                        firewall: &ProfileFirewall::default(),
                        addrs: &addrs,
                    })
                    .await;
                assert!(!outcome.late && !outcome.servfail());
                assert!(
                    c.shadow().grants_of(&a, c.now_s()).is_empty(),
                    "A never granted this destination"
                );
                assert!(c.shadow().grant_exp(&b, k.set, k.dst, c.now_s()).is_some());
                c.neighbours.replace(&[(x, current)]);
                let current_text = crate::neighbours::format_mac(&current);
                if keep_current_allow {
                    c.grant_allow(&current_text, &[x], k.dst, 1200).await.unwrap();
                }
                c.neighbour_catch_up(&c.neighbours.snapshot());
                if keep_current_allow {
                    let sh = c.shadow();
                    let e = sh.get(&k).unwrap();
                    assert_eq!(e.dns_exp, 0, "B's DNS access must be gone");
                    assert_eq!(e.allow_owner, Some(owner_of(&current_text)));
                    assert!(e.allow_exp > c.now_s() + 1100);
                    drop(sh);
                    // A stale A event must not remove the current device's valid allow.
                    c.neighbour_event(NeighbourEvent::Gained { mac: a, ip: x });
                    assert!(c.shadow().get(&k).unwrap().allow_exp > c.now_s() + 1100);
                } else {
                    assert!(
                        c.live_exp(&k).is_none(),
                        "the current device must not inherit B's DNS access"
                    );
                    assert!(
                        until(Duration::from_secs(3), || f
                            .st()
                            .deleted
                            .iter()
                            .any(|e| e.src == Some(x) && e.dst == k.dst))
                        .await
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn failed_grants_never_restore_access_revoked_by_a_move() {
        let (a, b) = ([0xaa, 0, 0, 0, 0, 1], [0xbb, 0, 0, 0, 0, 2]);
        for replacement in [a, b] {
            for old_dns_grant in [false, true] {
                let f = fake(Duration::ZERO);
                let c = client(&f.path);
                ready(&c).await;
                let x: IpAddr = "192.168.1.50".parse().unwrap();
                let other: IpAddr = "192.168.1.51".parse().unwrap();
                let k = FwKey {
                    set: SetId::P4,
                    src: Some(x),
                    dst: "100.100.100.100".parse().unwrap(),
                };
                let a_text = crate::neighbours::format_mac(&a);
                let replacement_text = crate::neighbours::format_mac(&replacement);
                let dns_exp = c.now_s() + 60;
                c.shadow()
                    .upsert(k, dns_exp, None, owner_of("address-before-discovery"), c.now_s());
                if old_dns_grant {
                    c.shadow().grant(a, k.set, k.dst, dns_exp);
                }
                c.neighbours.replace(&[(x, a)]);
                c.grant_allow(&a_text, &[x], k.dst, 600).await.unwrap();
                c.neighbours.replace(&[(x, replacement)]);
                f.st().fail_src = vec![other];
                f.st().delay = Duration::from_millis(150);
                let addresses = [x, other];
                let (result, ()) =
                    tokio::join!(c.grant_allow(&replacement_text, &addresses, k.dst, 1200), async {
                        assert!(
                            until(Duration::from_secs(3), || c
                                .shadow()
                                .get(&k)
                                .is_some_and(|e| e.allow_exp > c.now_s() + 1100))
                            .await
                        );
                        // The grant is waiting for acks when maintenance revokes A's access.
                        c.neighbours.replace(&[(x, b)]);
                        c.neighbour_event(NeighbourEvent::Gained { mac: b, ip: x });
                    });
                assert!(result.is_err());
                assert!(
                    c.shadow()
                        .get(&k)
                        .is_none_or(|e| e.allow_exp == 0 && e.allow_owner.is_none() && e.exp() <= dns_exp)
                );
                assert!(
                    until(Duration::from_secs(3), || ops_on(&f, &k)
                        .last()
                        .is_some_and(|(ensure, secs)| !ensure || *secs <= 60))
                    .await,
                    "the helper must not regain A's saved 600-second allow"
                );
            }
        }
    }

    #[tokio::test]
    async fn maintenance_catches_a_move_before_it_subscribes() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b) = ([0xaa, 0, 0, 0, 0, 1], [0xbb, 0, 0, 0, 0, 2]);
        let x: IpAddr = "192.168.1.50".parse().unwrap();
        c.neighbours.replace(&[(x, a)]);
        // The first Gained event, as well as the later move, predates maintenance.
        let a_text = crate::neighbours::format_mac(&a);
        let keys = c
            .grant_allow(&a_text, &[x], "100.100.100.100".parse().unwrap(), 600)
            .await
            .unwrap();
        let mut stored = crate::allows::tests::allow("early-grant", picket_api::logs::AllowKind::Ip, 600);
        stored.device = a_text;
        stored.source_addr = x.to_string();
        stored.addresses = vec![x.to_string()];
        c.allows.upsert(stored).unwrap();
        assert!(c.live_exp(&keys[0]).is_some());
        // No maintenance receiver exists yet, so this move cannot report channel lag.
        c.neighbours.replace(&[(x, b)]);
        let task = tokio::spawn(Arc::clone(&c).run_maintenance(Arc::clone(&c.neighbours)));
        assert!(
            until(Duration::from_secs(3), || c.live_exp(&keys[0]).is_none()
                && f.st().deleted.iter().any(|e| e.src == Some(x)))
            .await,
            "startup catch-up revokes the old owner's kernel entry"
        );
        task.abort();
    }

    #[tokio::test]
    async fn grants_only_follow_entries_within_the_share() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let m: Mac = [0xaa, 0, 0, 0, 0, 3];
        let (x, y): (IpAddr, IpAddr) = ("192.168.1.60".parse().unwrap(), "192.168.1.61".parse().unwrap());
        c.neighbours.replace(&[(x, m)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: m, ip: x });
        let owner = owner_of(&crate::neighbours::format_mac(&m));
        {
            // The device holds its whole share of picket4 already.
            let now = c.now_s();
            let mut sh = c.shadow();
            for i in 0..SHARE {
                let k = FwKey {
                    set: SetId::P4,
                    src: Some(x),
                    dst: IpAddr::from(std::net::Ipv4Addr::from(0x0c00_0000 + i)),
                };
                sh.upsert(k, now + 600, None, owner, now);
            }
        }
        let dev = DeviceKey::Mac(m);
        let fw = ProfileFirewall::default();
        let addrs = [FwAddr {
            ip: "8.8.4.4".parse().unwrap(),
            client_ttl: 300,
        }];
        c.ensure(&FwRequest {
            client: x,
            device: &dev,
            profile: "p",
            firewall: &fw,
            addrs: &addrs,
        })
        .await;
        let now = c.now_s();
        assert!(
            !c.shadow()
                .grants_of(&m, now)
                .iter()
                .any(|(_, d, _)| *d == "8.8.4.4".parse::<IpAddr>().unwrap()),
            "no grant for an entry over the share"
        );
        // A new address backfills nothing past the share.
        c.neighbours.replace(&[(x, m), (y, m)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: m, ip: y });
        assert!(c.shadow().share_of(owner, SetId::P4) <= SHARE);
    }

    #[tokio::test]
    async fn a_moved_address_charges_what_it_keeps_to_the_new_device() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b): (Mac, Mac) = ([0xaa, 0, 0, 0, 0, 1], [0xbb, 0, 0, 0, 0, 2]);
        let (x, y, z): (IpAddr, IpAddr, IpAddr) = (
            "192.168.1.50".parse().unwrap(),
            "192.168.1.51".parse().unwrap(),
            "192.168.1.52".parse().unwrap(),
        );
        c.neighbours.replace(&[(x, a), (y, b), (z, a)]);
        for (mac, ip) in [(a, x), (b, y), (a, z)] {
            c.neighbour_event(NeighbourEvent::Gained { mac, ip });
        }
        let (oa, ob) = (owner_of_mac(&a), owner_of_mac(&b));
        let d = |i: u32| IpAddr::from(std::net::Ipv4Addr::from(0x0c00_0000 + i));
        let key = |src, i| FwKey {
            set: SetId::P4,
            src: Some(src),
            dst: d(i),
        };
        {
            // a holds two entries on each of x and z; b holds grants for their destinations.
            let now = c.now_s();
            let mut sh = c.shadow();
            for i in 0..2 {
                for src in [x, z] {
                    sh.upsert_dns(key(src, i), now + 300, oa, Some(oa), now);
                }
                sh.grant(a, SetId::P4, d(i), now + 300);
                sh.grant(b, SetId::P4, d(i), now + 600);
            }
        }
        // x moves to b, which has room: b keeps the pairs and pays for them.
        c.neighbours.replace(&[(x, b), (y, b), (z, a)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: b, ip: x });
        {
            let now = c.now_s();
            let sh = c.shadow();
            for i in 0..2 {
                let e = sh.live(&key(x, i), now).copied().expect("kept for b's grant");
                assert_eq!((e.owner, e.dns_owner), (ob, Some(ob)));
            }
            assert_eq!(sh.share_of(oa, SetId::P4), 2, "a pays only for z's pairs");
            assert_eq!(sh.share_of(ob, SetId::P4), 2);
        }
        {
            // b fills the rest of its share on y.
            let now = c.now_s();
            let mut sh = c.shadow();
            for i in 100..100 + SHARE - 2 {
                sh.upsert_dns(key(y, i), now + 600, ob, Some(ob), now);
            }
            assert_eq!(sh.share_of(ob, SetId::P4), SHARE);
        }
        // z moves to b too, now with no room: the pairs go instead of riding on a's share.
        c.neighbours.replace(&[(x, b), (y, b), (z, b)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: b, ip: z });
        let now = c.now_s();
        let sh = c.shadow();
        for i in 0..2 {
            assert!(
                sh.live(&key(z, i), now).is_none(),
                "no room on b for z's pair {i}"
            );
        }
        assert_eq!(sh.share_of(oa, SetId::P4), 0);
        assert_eq!(sh.share_of(ob, SetId::P4), SHARE);
    }

    #[tokio::test]
    async fn a_helper_speaking_another_protocol_gets_no_ensure_and_stops_the_edge() {
        let f = fake(Duration::ZERO);
        f.st().proto = PROTO_VERSION + 1;
        let (c, ctl) = client_h(&f.path);
        // #69: the config is refused (it never goes live), at once rather than after seed_wait.
        let t0 = Instant::now();
        let r = c.prepare(&cfg(50)).await;
        assert!(r.as_ref().is_err_and(|e| e.contains("speaks protocol")), "{r:?}");
        assert!(t0.elapsed() < Duration::from_millis(400), "{:?}", t0.elapsed());
        assert!(c.incompatible().is_some());
        c.config_active(&cfg(50));
        let fw = ProfileFirewall::default();
        let _ = ensure(&c, &fw, "4.4.4.4", 300).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            f.ensures.load(Relaxed),
            0,
            "no ensure on an unverified connection"
        );
        // edge-firewall.md §4: a mismatch makes the edge refuse to start (a critical task ends).
        let r = tokio::time::timeout(Duration::from_secs(5), ctl).await;
        assert!(matches!(r, Ok(Ok(Err(_)))), "{r:?}");
    }

    /// #69: the control connection seeing the mismatch records it once, with its reason, and
    /// startup's seed reports it as [`HelperIncompatible`].
    #[tokio::test]
    async fn a_control_connection_mismatch_is_reported_once_and_stops_startup() {
        let f = fake(Duration::ZERO);
        f.st().proto = PROTO_VERSION + 1;
        f.st().fast_proto = Some(PROTO_VERSION);
        let mut w = client_w(&f.path, |t| t.seed_wait = Duration::from_secs(5));
        let r = FwHelperHooks(Arc::clone(&w.c)).seed_config(&cfg(50)).await;
        let e = r.unwrap_err();
        assert!(e.downcast_ref::<HelperIncompatible>().is_some(), "{e:#}");
        let reason = tokio::time::timeout(Duration::from_secs(5), &mut w.ctl)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err()
            .to_string();
        assert!(reason.contains("0.0.9 speaks protocol"), "{reason}");
        assert_eq!(w.c.incompatible().as_deref(), Some(reason.as_str()));
        let ev = w.mismatch_events();
        assert_eq!(ev.len(), 1, "{ev:?}");
        assert_eq!(ev[0]["connection"], "control");
        assert_eq!(ev[0]["helper_proto"], PROTO_VERSION + 1);
        assert_eq!(ev[0]["edge_proto"], PROTO_VERSION);
        assert_eq!(ev[0]["helper_version"], "0.0.9");
    }

    /// #69: the fast connection seeing the mismatch first (the control connection still seeding)
    /// keeps the useful reason: it stops the edge with it, logs the event naming itself, and a
    /// config waiting for the seed is refused at once.
    #[tokio::test]
    async fn a_fast_connection_mismatch_keeps_its_reason_and_refuses_the_config() {
        let f = fake(Duration::ZERO);
        f.st().fast_proto = Some(PROTO_VERSION + 1);
        let hold = Arc::new(Notify::new());
        f.st().pause_dump = Some(Arc::clone(&hold));
        let mut w = client_w(&f.path, |t| t.seed_wait = Duration::from_secs(5));
        let t0 = Instant::now();
        let r = w.c.prepare(&cfg(50)).await;
        assert!(r.as_ref().is_err_and(|e| e.contains("speaks protocol")), "{r:?}");
        assert!(t0.elapsed() < Duration::from_secs(2), "{:?}", t0.elapsed());
        let fast = tokio::time::timeout(Duration::from_secs(5), &mut w.fast)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err()
            .to_string();
        assert!(fast.contains("0.0.9 speaks protocol"), "{fast}");
        let ev = w.mismatch_events();
        assert_eq!(ev.len(), 1, "{ev:?}");
        assert_eq!(ev[0]["connection"], "fast");
        // The control session then failing for another reason still ends with the same reason.
        f.stop();
        let ctl = tokio::time::timeout(Duration::from_secs(5), &mut w.ctl)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err()
            .to_string();
        assert_eq!(ctl, fast);
        assert!(w.mismatch_events().is_empty(), "reported once");
        hold.notify_waiters();
    }

    /// #69: the control connection seeding first doesn't make the helper seeded while the fast
    /// connection's `hello` is outstanding; its mismatch then still refuses the config.
    #[tokio::test]
    async fn a_late_fast_connection_mismatch_still_refuses_the_config() {
        let f = fake(Duration::ZERO);
        f.st().fast_proto = Some(PROTO_VERSION + 1);
        let hold = Arc::new(Notify::new());
        f.st().pause_fast_hello = Some(Arc::clone(&hold));
        let mut w = client_w(&f.path, |t| t.seed_wait = Duration::from_secs(5));
        let c = Arc::clone(&w.c);
        let prep = tokio::spawn(async move { c.prepare(&cfg(50)).await });
        assert!(until(Duration::from_secs(5), || w.c.seeded.load(Relaxed)).await);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!prep.is_finished(), "not seeded until the fast hello answers");
        hold.notify_waiters();
        let r = tokio::time::timeout(Duration::from_secs(5), prep)
            .await
            .unwrap()
            .unwrap();
        assert!(r.as_ref().is_err_and(|e| e.contains("speaks protocol")), "{r:?}");
        let ev = w.mismatch_events();
        assert_eq!(ev.len(), 1, "{ev:?}");
        assert_eq!(ev[0]["connection"], "fast");
    }

    /// #69: an unreachable helper is temporary, not incompatible: the wait runs out, the config
    /// goes ahead, and seeding happens once the helper answers.
    #[tokio::test]
    async fn an_unreachable_helper_is_pending_and_seeds_once_it_answers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("late.sock");
        let mut w = client_w(&path, |t| t.seed_wait = Duration::from_millis(200));
        let r = FwHelperHooks(Arc::clone(&w.c)).seed_config(&cfg(50)).await;
        let e = r.unwrap_err();
        assert!(e.downcast_ref::<HelperIncompatible>().is_none(), "{e:#}");
        assert_eq!(w.c.wait_seeded().await, Seeding::Pending);
        w.c.prepare(&cfg(50)).await.unwrap();
        assert!(w.c.incompatible().is_none());
        let st = Arc::new(Mutex::new(FakeState::default()));
        let tasks = Arc::new(Mutex::new(Vec::new()));
        serve_fake(
            &path,
            &st,
            &Arc::new(AtomicUsize::new(0)),
            &Arc::new(AtomicUsize::new(0)),
            &tasks,
        );
        assert!(until(Duration::from_secs(5), || w.c.seeded.load(Relaxed)).await);
        assert_eq!(w.c.wait_seeded().await, Seeding::Seeded);
        assert!(w.mismatch_events().is_empty());
        assert!(!w.ctl.is_finished() && !w.fast.is_finished());
        for t in tasks.lock().unwrap().drain(..) {
            t.abort();
        }
    }

    /// #69: a config without the helper never talks to it, so a helper speaking another
    /// protocol doesn't stop it.
    #[tokio::test]
    async fn a_config_without_the_helper_runs_whatever_the_helper_speaks() {
        let f = fake(Duration::ZERO);
        f.st().proto = PROTO_VERSION + 1;
        let mut w = client_w(&f.path, |_| {});
        let none: EdgeConfig = serde_json::from_value(serde_json::json!({})).unwrap();
        assert!(!none.needs_helper());
        w.c.prepare(&none).await.unwrap();
        w.c.config_active(&none);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(f.st().hellos, 0);
        assert!(w.c.incompatible().is_none());
        assert!(w.mismatch_events().is_empty());
        assert!(!w.ctl.is_finished() && !w.fast.is_finished());
    }

    /// The flake in tests/firewall.rs (`a_config_without_the_helper_replaces_one_with_it_only_
    /// after_an_empty_apply`), step by step. `config_active` wakes the control session to send
    /// `apply`; a wake that finds the session busy (here: in a reconcile's `dump`) is kept, the
    /// session applies on its own once free, and the kept wake then asks for the same `apply`
    /// again. When a config without the helper arrives in between, its empty `apply` and the
    /// kept wake are both waiting once the session is free again. If the empty `apply` goes
    /// first, the kept wake must not send the old config's rules after it: the helper would put
    /// the jumps back, the edge would stop talking to it (the new config needs no helper), and
    /// nothing would ever remove them.
    ///
    /// Which of two waiting events the session takes first is `select!`'s choice, made at
    /// random: the order under test comes up in one round in three, so the rounds below miss
    /// it with probability (2/3)^40, under 1e-7. The current-thread runtime makes the rest
    /// exact: after the empty `apply` is acked the session runs on to its next request before
    /// `prepare` gets to run.
    #[tokio::test]
    async fn a_kept_apply_wake_never_puts_the_jumps_back_after_the_empty_apply() {
        let none: EdgeConfig = serde_json::from_value(serde_json::json!({})).unwrap();
        for round in 0..40 {
            let f = fake(Duration::ZERO);
            let c = client(&f.path);
            let with = cfg(1000);
            c.prepare(&with).await.unwrap();
            // The session is held in a `dump` (the reconcile after seeding, or the one asked
            // for here), so the wake below finds no waiter.
            let dump = Arc::new(Notify::new());
            f.st().pause_dump = Some(Arc::clone(&dump));
            c.reconcile_soon();
            assert!(until(Duration::from_secs(5), || f.st().dumps_held > 0).await);
            c.config_active(&with);
            // The session's own `apply` is held at the helper while the next config arrives.
            let apply = Arc::new(Notify::new());
            f.st().pause_apply = Some(Arc::clone(&apply));
            f.st().pause_dump = None;
            dump.notify_waiters();
            assert!(until(Duration::from_secs(5), || f.st().applies.len() == 1).await);
            let prep = {
                let (c, none) = (Arc::clone(&c), none.clone());
                tokio::spawn(async move { c.prepare(&none).await })
            };
            assert!(
                until(Duration::from_secs(5), || c.ctl_tx.capacity()
                    < c.ctl_tx.max_capacity())
                .await,
                "the empty apply is queued"
            );
            apply.notify_one();
            prep.await.unwrap().unwrap();
            assert!(!c.needed());
            // Both connections end once the helper isn't needed: nothing more is sent.
            let ended = until(Duration::from_secs(5), || f.st().closed >= 2).await;
            let applies = f.st().applies.clone();
            assert!(
                applies.last().is_some_and(|a| a.interfaces.is_empty()),
                "round {round}: the helper's last apply has the old config's jumps: {:?}",
                applies.iter().map(|a| a.interfaces.len()).collect::<Vec<_>>()
            );
            assert!(ended, "round {round}: the connections end");
        }
    }

    /// A config without the helper that can't take over (the helper refuses the empty `apply`)
    /// leaves the running config in place, and the helper may have dropped its rules all the
    /// same: they go out again.
    #[tokio::test]
    async fn a_failed_empty_apply_sends_the_running_rules_again() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        f.st().refuse_empty_apply = true;
        let none: EdgeConfig = serde_json::from_value(serde_json::json!({})).unwrap();
        let e = c.prepare(&none).await.unwrap_err();
        assert!(e.contains("didn't take the apply"), "{e}");
        assert!(c.needed(), "the running config still uses the helper");
        assert!(
            until(Duration::from_secs(5), || {
                let st = f.st();
                let empty = st.applies.iter().rposition(|a| a.interfaces.is_empty());
                empty.is_some_and(|i| i + 1 < st.applies.len())
            })
            .await,
            "the running rules follow the refused empty apply: {:?}",
            f.st()
                .applies
                .iter()
                .map(|a| a.interfaces.len())
                .collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn an_answer_that_times_out_isnt_taken_for_granted_and_a_reconnect_reconciles() {
        let f = fake(Duration::from_millis(300));
        let c = client(&f.path);
        c.prepare(&cfg(50)).await.unwrap();
        c.config_active(&cfg(50));
        assert!(until(Duration::from_secs(5), || c.seeded.load(Relaxed)).await);
        let fw = ProfileFirewall::default();
        let o = ensure(&c, &fw, "2.2.2.2", 300).await;
        assert!(o.late);
        let k = pkey("192.168.1.10", "2.2.2.2");
        assert!(c.live_exp(&k).is_none(), "not in the shadow map before the ack");
        assert!(
            until(Duration::from_secs(3), || c.live_exp(&k).is_some()).await,
            "the ack lands"
        );
        // The helper restarts: the edge reconnects and reconciles at once.
        tokio::time::sleep(Duration::from_millis(300)).await;
        f.st().delay = Duration::ZERO;
        let dumps = f.st().dumps;
        f.restart();
        assert!(
            until(Duration::from_secs(5), || f.st().dumps >= dumps + 4).await,
            "a reconcile after the reconnect"
        );
    }

    fn ip4(n: u32) -> IpAddr {
        IpAddr::from(std::net::Ipv4Addr::from(n))
    }

    /// The helper's ops on `k`, in order: (ensure?, timeout).
    fn ops_on(f: &Fake, k: &FwKey) -> Vec<(bool, u32)> {
        f.st()
            .log
            .iter()
            .filter(|(_, e)| e.src == k.src && e.dst == k.dst && e.set == k.set.name())
            .map(|(e, x)| (*e, x.timeout_s))
            .collect()
    }

    /// Fills the fast queue while the helper sits on a slow request.
    async fn saturate(c: &FwClient, f: &Fake) {
        f.st().delay = Duration::from_secs(3);
        let filler = |i: u32| FwKey {
            set: SetId::P4,
            src: Some("10.255.0.1".parse().unwrap()),
            dst: ip4(0x0d00_0000 + i),
        };
        // The fast task takes the first batch and waits on the helper.
        #[expect(
            clippy::let_underscore_must_use,
            reason = "saturating fast queue in test; full-channel rejection is expected"
        )]
        let _ = c
            .fast_tx
            .try_send(FwClient::op(OpKind::Delete, filler(0), 1, None));
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut i = 1;
        while c
            .fast_tx
            .try_send(FwClient::op(OpKind::Delete, filler(i), 1, None))
            .is_ok()
        {
            i += 1;
        }
        assert!(c.fast_tx.capacity() == 0, "the queue is full");
    }

    /// Runs `f` on another thread; true when it returned within `t` (a deadlock never does).
    fn returns_within(t: Duration, f: impl FnOnce() + Send + 'static) -> bool {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            f();
            #[expect(
                clippy::let_underscore_must_use,
                reason = "test synchronization channel where peer may already have exited"
            )]
            let _ = tx.send(());
        });
        rx.recv_timeout(t).is_ok()
    }

    /// A re-time applies only where the device still holds the allow: not on a key whose address
    /// the neighbour table already gives another device (its move cleanup is queued behind the
    /// re-time), nor on one the cleanup has taken the allow off (a DNS grant keeps the entry).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_retime_skips_keys_whose_address_moved() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b) = ([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]);
        let a_text = crate::neighbours::format_mac(&a);
        let (oa, ob) = (owner_of(&a_text), owner_of_mac(&b));
        let held = pkey("192.168.1.60", "100.64.2.1");
        let moving = pkey("192.168.1.61", "100.64.2.1");
        let cleaned = pkey("192.168.1.62", "100.64.2.1");
        let now = c.now_s();
        {
            let mut sh = c.shadow();
            sh.upsert(held, 0, Some(now + 600), oa, now);
            sh.upsert(moving, 0, Some(now + 600), oa, now);
            sh.upsert_dns(cleaned, now + 60, ob, Some(ob), now);
        }
        c.neighbours.replace(&[
            (held.src.unwrap(), a),
            (moving.src.unwrap(), b),
            (cleaned.src.unwrap(), b),
        ]);
        c.retime_allow(&a_text, &[held, moving, cleaned], 1200);
        let sh = c.shadow();
        let left = |k: &FwKey| sh.get(k).unwrap().allow_exp.saturating_sub(now);
        assert!(left(&held) >= 1199, "the held key is re-timed");
        assert!(
            left(&moving) <= 600,
            "the moved key keeps its expiry for the cleanup"
        );
        assert_eq!(
            sh.get(&cleaned).unwrap().allow_exp,
            0,
            "the new owner's key gets no allow"
        );
        assert_eq!(sh.get(&cleaned).unwrap().allow_owner, None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_full_queue_never_deadlocks_a_shortened_allow() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let k = pkey("192.168.1.10", "100.64.0.1");
        {
            let now = c.now_s();
            c.shadow().upsert(k, now + 10, Some(now + 600), 1, now);
        }
        saturate(&c, &f).await;
        let c2 = Arc::clone(&c);
        assert!(
            returns_within(Duration::from_secs(2), move || c2.set_allow(&[k], Some(60))),
            "set_allow returns with the queue full"
        );
        assert!(returns_within(Duration::from_secs(2), {
            let c = Arc::clone(&c);
            move || {
                c.live_exp(&k);
            }
        }));
        assert!(
            c.shadow().get(&k).unwrap().unconfirmed,
            "its ensure didn't go out"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_full_queue_never_deadlocks_the_allow_replay() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let mut a = crate::allows::tests::allow("a-9", picket_api::logs::AllowKind::Ip, 600);
        a.target = "100.64.0.2".into();
        a.addresses = vec!["192.168.1.10".into()];
        c.allows.upsert(a).unwrap();
        saturate(&c, &f).await;
        let c2 = Arc::clone(&c);
        assert!(
            returns_within(Duration::from_secs(2), move || c2.replay_allows()),
            "replay_allows returns with the queue full"
        );
        let k = pkey("192.168.1.10", "100.64.0.2");
        assert!(c.shadow().get(&k).unwrap().unconfirmed);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_full_queue_never_deadlocks_a_neighbour_backfill() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let m: Mac = [0xaa, 0, 0, 0, 0, 9];
        let (x, y): (IpAddr, IpAddr) = ("192.168.1.70".parse().unwrap(), "192.168.1.71".parse().unwrap());
        c.neighbours.replace(&[(x, m)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: m, ip: x });
        {
            let now = c.now_s();
            c.shadow()
                .grant(m, SetId::P4, "100.64.0.3".parse().unwrap(), now + 300);
        }
        saturate(&c, &f).await;
        c.neighbours.replace(&[(x, m), (y, m)]);
        let c2 = Arc::clone(&c);
        assert!(
            returns_within(Duration::from_secs(2), move || c2
                .neighbour_event(NeighbourEvent::Gained { mac: m, ip: y })),
            "the backfill returns with the queue full"
        );
        let k = FwKey {
            set: SetId::P4,
            src: Some(y),
            dst: "100.64.0.3".parse().unwrap(),
        };
        assert!(c.shadow().get(&k).unwrap().unconfirmed);
    }

    /// A recreated set's re-send goes out a chunk at a time; an answer extending a key of a later
    /// chunk meanwhile isn't shortened again by it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_refill_chunk_never_shortens_what_an_answer_extended() {
        let f = fake(Duration::from_millis(10));
        let c = client(&f.path);
        ready(&c).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        let now = c.now_s();
        {
            let mut sh = c.shadow();
            for i in 0..3000u32 {
                let k = FwKey {
                    set: SetId::P4,
                    src: Some("192.168.1.10".parse().unwrap()),
                    dst: ip4(0x0b00_0000 + i),
                };
                sh.upsert(k, now + 600, None, 1, now);
            }
        }
        // The refill's order: the last key goes out in the last chunk.
        let last = c.shadow().live_keys(SetId::P4, now).last().unwrap().0;
        f.event(
            kind::RULES_REPAIRED,
            serde_json::json!({"missing": ["set picket4"], "gap_ms": 5, "recreated_sets": ["picket4"]}),
        );
        assert!(until(Duration::from_secs(5), || c.unconfirmed_count() > 0).await);
        let fw = ProfileFirewall::default();
        ensure(&c, &fw, &last.dst.to_string(), 3000).await;
        assert!(
            until(Duration::from_secs(5), || c
                .live_exp(&last)
                .is_some_and(|e| e > now + 1000))
            .await
        );
        assert!(until(Duration::from_secs(60), || c.unconfirmed_count() == 0).await);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let left = c.live_exp(&last).unwrap() - c.now_s();
        let ops = ops_on(&f, &last);
        let (is_e, t) = *ops.last().unwrap();
        assert!(
            is_e && u64::from(t) + 10 >= left,
            "kernel last set to {t} s while the shadow map holds {left} s: {ops:?}"
        );
    }

    /// The reconcile's deletes go out a chunk at a time; a key an answer took up meanwhile isn't
    /// deleted afterwards.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_reconcile_chunk_never_deletes_a_key_an_answer_took_up() {
        let f = fake(Duration::from_millis(10));
        let c = client(&f.path);
        ready(&c).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        let n = 3000u32;
        let keys: Vec<FwKey> = (0..n)
            .map(|i| FwKey {
                set: SetId::P4,
                src: Some("192.168.1.10".parse().unwrap()),
                dst: ip4(0x0c00_0000 + i),
            })
            .collect();
        f.st()
            .dump
            .insert(sets::PICKET4.into(), keys.iter().map(|k| k.entry(300)).collect());
        let last = *keys.last().unwrap();
        c.reconcile_soon();
        assert!(until(Duration::from_secs(10), || !f.st().deleted.is_empty()).await);
        let fw = ProfileFirewall::default();
        ensure(&c, &fw, &last.dst.to_string(), 300).await;
        assert!(until(Duration::from_secs(5), || c.live_exp(&last).is_some()).await);
        assert!(until(Duration::from_secs(60), || f.st().deleted.len() >= n as usize - 1).await);
        tokio::time::sleep(Duration::from_millis(300)).await;
        let ops = ops_on(&f, &last);
        assert!(
            ops.last().unwrap().0,
            "the kernel's last op on the key was a delete, yet the shadow map holds it: {ops:?}"
        );
    }

    /// A key revoked while its set's re-send is under way isn't reopened by a later chunk.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_refill_chunk_never_reopens_a_revoked_key() {
        let f = fake(Duration::from_millis(10));
        let c = client(&f.path);
        ready(&c).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        let now = c.now_s();
        {
            let mut sh = c.shadow();
            for i in 0..3000u32 {
                let k = FwKey {
                    set: SetId::P4,
                    src: Some("192.168.1.10".parse().unwrap()),
                    dst: ip4(0x0e00_0000 + i),
                };
                // IP allows: no DNS grant keeps them.
                sh.upsert(k, 0, Some(now + 600), 1, now);
            }
        }
        let last = c.shadow().live_keys(SetId::P4, now).last().unwrap().0;
        f.event(
            kind::RULES_REPAIRED,
            serde_json::json!({"missing": ["set picket4"], "gap_ms": 5, "recreated_sets": ["picket4"]}),
        );
        assert!(until(Duration::from_secs(5), || c.unconfirmed_count() > 0).await);
        c.set_allow(&[last], None);
        assert!(c.live_exp(&last).is_none());
        assert!(until(Duration::from_secs(60), || c.unconfirmed_count() == 0).await);
        tokio::time::sleep(Duration::from_millis(300)).await;
        let ops = ops_on(&f, &last);
        assert!(
            !ops.last().unwrap().0,
            "a revoked key was ensured again after its delete: {ops:?}"
        );
    }

    /// A device with two addresses; extending its allow succeeds for one and fails for the
    /// other: both kernel entries end at the previous expiry.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_failed_allow_extension_puts_the_kernel_back_for_every_address() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (x1, x2): (IpAddr, IpAddr) = ("192.168.1.80".parse().unwrap(), "192.168.1.81".parse().unwrap());
        let ip: IpAddr = "100.64.1.1".parse().unwrap();
        let keys = c.grant_allow("dev", &[x1, x2], ip, 600).await.unwrap();
        commit(&c, "a-1", "dev", &[x1, x2], ip, 600);
        f.st().fail_src = vec![x2];
        let r = c.grant_allow("replacement-device", &[x1, x2], ip, 1200).await;
        assert!(r.is_err());
        tokio::time::sleep(Duration::from_millis(300)).await;
        for k in &keys {
            let left = c.live_exp(k).unwrap() - c.now_s();
            assert!((590..=601).contains(&left), "shadow map back at 600 s: {left}");
            assert_eq!(
                c.shadow().get(k).unwrap().allow_owner,
                Some(owner_of("dev")),
                "restore the previous granting device too"
            );
            if k.src == Some(x1) {
                let (is_e, t) = *ops_on(&f, k).last().unwrap();
                assert!(
                    is_e && (590..=601).contains(&t),
                    "kernel back at 600 s: {:?}",
                    ops_on(&f, k)
                );
            }
        }
        assert!(
            until(Duration::from_secs(3), || keys.iter().all(|k| !c
                .shadow()
                .get(k)
                .unwrap()
                .unconfirmed
                || k.src == Some(x2)))
            .await
        );
    }

    /// An extension whose ack comes too late returns an error and the kernel ends at the
    /// previous expiry, not the late one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_late_ack_for_a_failed_allow_extension_is_undone() {
        let f = fake(Duration::ZERO);
        let (c, _) = client_t(&f.path, |t| t.allow_ack = Duration::from_millis(200));
        ready(&c).await;
        let x: IpAddr = "192.168.1.82".parse().unwrap();
        let ip: IpAddr = "100.64.1.2".parse().unwrap();
        let keys = c.grant_allow("dev", &[x], ip, 600).await.unwrap();
        commit(&c, "a-1", "dev", &[x], ip, 600);
        f.st().delay = Duration::from_millis(600);
        assert_eq!(
            c.grant_allow("dev", &[x], ip, 1200).await.unwrap_err(),
            "no ack from the helper in time"
        );
        assert!(until(Duration::from_secs(5), || ops_on(&f, &keys[0]).len() >= 3).await);
        tokio::time::sleep(Duration::from_millis(800)).await;
        let ops = ops_on(&f, &keys[0]);
        let (is_e, t) = *ops.last().unwrap();
        assert!(is_e && (590..=601).contains(&t), "kernel back at 600 s: {ops:?}");
    }

    /// Two answers for one new key at once: the second, with the longer lifetime, waits on the
    /// first's ack and its expiry follows.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_coalesced_answer_keeps_its_longer_lifetime() {
        let f = fake(Duration::from_millis(200));
        let c = client(&f.path);
        ready(&c).await;
        let fw = ProfileFirewall::default();
        let k = pkey("192.168.1.10", "100.64.2.1");
        let (a, b) = tokio::join!(ensure(&c, &fw, "100.64.2.1", 1), async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            ensure(&c, &fw, "100.64.2.1", 300).await
        });
        assert_eq!((a.added, a.late, b.late), (1, false, false));
        assert!(until(Duration::from_secs(3), || ops_on(&f, &k).len() >= 2).await);
        tokio::time::sleep(Duration::from_millis(300)).await;
        let left = c.live_exp(&k).unwrap() - c.now_s();
        assert!((410..=421).contains(&left), "shadow map at 300 + 120 s: {left}");
        let ops = ops_on(&f, &k);
        let (is_e, t) = *ops.last().unwrap();
        assert!(is_e && (410..=421).contains(&t), "kernel at 300 + 120 s: {ops:?}");
        assert!(!c.shadow().get(&k).unwrap().unconfirmed);
    }

    /// Keys still waiting for their ack count against the client's share: one answer with ten
    /// new destinations, one place left, adds one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn keys_waiting_for_their_ack_count_against_the_share() {
        let f = fake(Duration::from_millis(100));
        let c = client(&f.path);
        ready(&c).await;
        let client_ip: IpAddr = "192.168.1.10".parse().unwrap();
        let dev = DeviceKey::Addr(client_ip);
        let owner = dev.with_text(owner_of);
        {
            let now = c.now_s();
            let mut sh = c.shadow();
            for i in 0..SHARE - 1 {
                let k = FwKey {
                    set: SetId::P4,
                    src: Some(client_ip),
                    dst: ip4(0x0f00_0000 + i),
                };
                sh.upsert(k, now + 600, None, owner, now);
            }
        }
        let addrs: Vec<FwAddr> = (0..10u32)
            .map(|i| FwAddr {
                ip: ip4(0x6440_0300 + i),
                client_ttl: 300,
            })
            .collect();
        let fw = ProfileFirewall::default();
        let before = f.entries.load(Relaxed);
        let o = c
            .ensure(&FwRequest {
                client: client_ip,
                device: &dev,
                profile: "p",
                firewall: &fw,
                addrs: &addrs,
            })
            .await;
        assert_eq!(o.added, 1, "{o:?}");
        assert_eq!(f.entries.load(Relaxed) - before, 1, "one ensure went out");
        let sh = c.shadow();
        assert_eq!(sh.share_of(owner, SetId::P4), SHARE);
        assert_eq!(sh.pending_of(owner, SetId::P4), 0, "the reservation is settled");
    }

    /// A shadow entry that lapsed a moment ago survives the maintenance prune, so a reconcile
    /// right after doesn't take the kernel's entry (whole-second rounding) for an unknown one.
    #[tokio::test]
    async fn pruning_keeps_entries_the_kernel_may_still_hold() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let dumps = f.st().dumps;
        assert!(until(Duration::from_secs(5), || f.st().dumps >= dumps + 4 || dumps >= 8).await);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let k = pkey("192.168.1.10", "100.64.4.1");
        {
            let now = c.now_s();
            let mut sh = c.shadow();
            sh.upsert(k, now + 1, None, 1, now);
            sh.map.get_mut(&k).unwrap().changed = 0;
        }
        f.st().dump.insert(sets::PICKET4.into(), vec![k.entry(2)]);
        tokio::time::sleep(Duration::from_millis(2100)).await;
        c.prune();
        let dumps = f.st().dumps;
        c.reconcile_soon();
        assert!(until(Duration::from_secs(5), || f.st().dumps >= dumps + 4).await);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(f.st().deleted.is_empty(), "{:?}", f.st().deleted);
        assert!(!c.conditions.is_set(condition_kind::FW_DRIFT, None));
    }
}
