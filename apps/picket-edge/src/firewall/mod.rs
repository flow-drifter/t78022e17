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

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{
    AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize,
    Ordering::{Relaxed, SeqCst},
};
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

/// Maximum per-set moved source addresses tracked before falling back to set-wide unseeded
/// revocation (`SEED_REVOKED_UNSEEDED`), matching the bounded per-set revocation budget.
const MAX_UNSEEDED_REVOKED_SRCS: usize = 1024;

/// Bounded per-set fast-path activity tracker:
/// - `pending`: count of fast-path ops currently queued or awaiting `complete()`
/// - `generation`: monotonic counter bumped on every fast-op admission, fast-op completion, queue
///   refusal, revocation, and shadow mutation for the set, so `reconcile_sets` catches ABA
///   windows where a fast op both starts and ends between two sets' dumps.
/// - `pending_keys`: keys with an active queued/in-flight fast-path op (bounded by `QUEUE` +
///   `RESEND_CHUNK`), preventing `seed_one_entry` from adopting a row from a recordless ensure.
#[derive(Default)]
struct SetActivity {
    pending: AtomicUsize,
    generation: AtomicU64,
    pending_keys: Mutex<HashMap<FwKey, u32>>,
}

/// RAII guard tracking one fast-path op from queue admission until `complete()` finishes.
struct FastOpToken(Arc<SetActivity>, FwKey);

impl Drop for FastOpToken {
    fn drop(&mut self) {
        {
            let mut keys = self
                .0
                .pending_keys
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(count) = keys.get_mut(&self.1) {
                if *count <= 1 {
                    keys.remove(&self.1);
                } else {
                    *count -= 1;
                }
            }
        }
        self.0.pending.fetch_sub(1, SeqCst);
        self.0.generation.fetch_add(1, SeqCst);
    }
}

struct Op {
    kind: OpKind,
    key: FwKey,
    timeout_s: u32,
    /// Optional absolute monotonic expiry (seconds) for queued allow replays so delayed dispatch
    /// skips already-expired entries and re-ages remaining TTL instead of sending stale relative
    /// timeouts.
    abs_exp: Option<u64>,
    /// True when this replay `Ensure` came from `flush_deferred_replays`, so failed installs stay
    /// tracked for bounded retry until acknowledged or expired.
    deferred_replay: bool,
    /// An answer's `ensure`: the entry the shadow map takes once it is acked, and its in-flight
    /// slot ends with it.
    record: Option<Record>,
    reply: Option<oneshot::Sender<OpResult>>,
    /// An `ensure`'s tag on the key's entry ([`Shadow::tag`]; 0: the map held no entry).
    tag: u16,
    /// How often the key's set had been recreated when the op was queued
    /// ([`FwClient::repairs`]).
    epoch: u32,
    /// Tracks this op in [`FwClient::set_activity`] while queued or in flight.
    pending: Option<FastOpToken>,
    /// An `ensure`'s absolute expiry ([`FwClient::now_s`] seconds; 0: none): the deadline its
    /// timeout was computed from. Rebased to remaining whole seconds at dispatch
    /// ([`FwClient::run_fast`]).
    until: u64,
    /// True when this recordless `ensure` shortens an existing kernel entry: if its deadline
    /// passes while queued, [`FwClient::prepare_ensure_batch`] converts it to `Delete` in place
    /// (preserving FIFO order) rather than dropping the correction.
    shortening: bool,
    /// True when this `Delete` came from a neighbour-move cleanup for an identifiable source
    /// address (`key.src.is_some()`), so unseeded revocation stays scoped to `key.src` through
    /// submission and completion/failure instead of promoting the entire set.
    scoped_src_revocation: bool,
}

/// What an answer's `ensure` records once acked.
#[derive(Clone, Copy, Debug)]
struct Record {
    dns_exp: u64,
    dns_owner: Option<u64>,
    owner: u64,
    /// The expiry the `ensure` carries (seconds, monotonic).
    sent_exp: u64,
    /// Minimum timeout (seconds) this DNS answer needs from dispatch time (`ttl + grace`; 0 for
    /// non-answer ops), so queuing never shortens the confirmed entry below the served DNS TTL.
    dns_timeout_s: u32,
    /// The key counts against `owner`'s share and the set's room until settled
    /// ([`Shadow::reserve`]).
    reserved: bool,
}

/// One queued maintenance/reconcile operation fed to [`FwClient::send_bulk`].
#[derive(Clone, Copy, Debug)]
enum BulkOp {
    /// Refill a missing or short-lived key (skip if expired before send).
    Ensure(FwKey),
    /// Shorten an overly long kernel entry down to shadow's expiry (`<= max_exp`); if the
    /// deadline passes before or while queued, convert to `Delete` in FIFO order.
    Shorten { key: FwKey, max_exp: u64 },
    /// Remove an unknown or expired kernel entry.
    Delete(FwKey),
}

/// An answer's `ensure` on its way: later answers for the key wait on the same ack.
#[derive(Clone, Debug)]
struct FlightResult {
    generation: u64,
    result: OpResult,
    /// The expiry the acked `ensure` carried: what the kernel holds the key until, at least.
    acked: u64,
    /// Shadow shortening sequence observed under the shadow lock when this ack completed.
    shorten_seq: u64,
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
    /// Per-key `(confirmed_exp, shorten_seq)` vouched for by covered-entry checks or acknowledged
    /// flights for this answer, used after all waits finish to verify response-time TTL coverage
    /// across every key without surviving an intervening shortening or unconfirm.
    confirmed: HashMap<FwKey, (u64, u64)>,
}

impl Answer<'_> {
    fn record_confirmed(&mut self, k: FwKey, exp: u64, seq: u64) {
        self.confirmed
            .entry(k)
            .and_modify(|(cur_exp, cur_seq)| {
                if *cur_seq == seq {
                    *cur_exp = (*cur_exp).max(exp);
                } else if seq > *cur_seq {
                    *cur_exp = exp;
                    *cur_seq = seq;
                }
            })
            .or_insert((exp, seq));
    }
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
        if !self.enforced(c) || !crate::bypass::firewall_target_ip(ip, &c.interfaces) {
            return false;
        }
        match &self.confirm {
            Confirm::Enforced(iface) => !c.open_dst(&c.view.load(), iface, ip, true),
            _ => false,
        }
    }

    /// Whether a recorded failure for `ip` refuses this answer (verdict rule).
    fn failure_refuses(&mut self, c: &FwClient, ip: IpAddr, why: FwRefusal) -> bool {
        match why {
            FwRefusal::AddressChanged => true,
            FwRefusal::SetFull if self.req.firewall.on_full == OnFull::Servfail => true,
            _ => self.requires(c, ip),
        }
    }

    /// True once at least one recorded failure already refuses this answer.
    fn has_refusing_failure(&mut self, c: &FwClient) -> bool {
        for idx in 0..self.failed.len() {
            let (ip, why) = self.failed[idx];
            if self.failure_refuses(c, ip, why) {
                return true;
            }
        }
        false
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

/// Room `last_seen` keeps spare for the query path's sightings ([`FwClient::observe`]).
const SIGHTING_ROOM: usize = 256;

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

    fn send(&mut self, mut op: Op) {
        match self.c.fast_tx.try_reserve() {
            Ok(place) => {
                op.pending = Some(self.c.track_fast_op(op.key));
                place.send(op);
            }
            Err(_) => self.refuse(op),
        }
    }

    fn refuse(&mut self, op: Op) {
        self.c.bump_set_gen(op.key.set);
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
                op.pending = Some(self.c.track_fast_op(op.key));
                place.send(op);
            }
            Err(_) => {
                sh.refused(&op.key);
                self.refuse(op);
            }
        }
    }

    fn ensure(&mut self, sh: &mut Shadow, key: FwKey, exp: u64, now: u64) {
        let mut op = FwClient::op(OpKind::Ensure, key, timeout_s(exp.saturating_sub(now)), None);
        op.until = exp;
        self.push(sh, op);
    }

    fn ensure_shortening(&mut self, sh: &mut Shadow, key: FwKey, exp: u64, now: u64) {
        let mut op = FwClient::op(OpKind::Ensure, key, timeout_s(exp.saturating_sub(now)), None);
        op.until = exp;
        op.shortening = true;
        self.push(sh, op);
    }

    fn ensure_replay(&mut self, sh: &mut Shadow, key: FwKey, abs_exp: u64, secs: u64, deferred_replay: bool) {
        let t = timeout_s(secs);
        let mut op = FwClient::op(OpKind::Ensure, key, t, None);
        op.abs_exp = Some(abs_exp);
        op.until = abs_exp;
        op.deferred_replay = deferred_replay;
        self.push(sh, op);
    }

    fn delete(&mut self, key: FwKey) {
        self.c.note_unseeded_revocation(key.set);
        self.send(FwClient::op(OpKind::Delete, key, 1, None));
    }

    fn delete_moved(&mut self, key: FwKey) {
        let scoped = key.src.is_some();
        self.c.note_unseeded_delete_revocation(key, scoped);
        let mut op = FwClient::op(OpKind::Delete, key, 1, None);
        op.scoped_src_revocation = scoped;
        self.send(op);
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
            self.c.fail_unsent_op(op);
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

/// Timed set not yet seeded, with no local revocation/move/failed-delete since startup.
const SEED_UNSEEDED: u8 = 0;
/// Timed set not yet cleanly compared, and a local revocation/move/failed-delete occurred while
/// unseeded: surviving kernel rows must never be adopted as DNS grants, and revocation authority
/// stays held across reconnects until the first clean comparison confirms no unknown/drifted rows.
const SEED_REVOKED_UNSEEDED: u8 = 1;
/// Timed set has completed initial seeding or its first clean comparison after revocation.
const SEED_READY: u8 = 2;

/// Host `CLOCK_MONOTONIC` duration shared with `picket-edge-helper` across processes and restarts.
fn system_mono() -> Duration {
    let ts = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    let secs = u64::try_from(ts.tv_sec).unwrap_or(0);
    let nanos = u32::try_from(ts.tv_nsec).unwrap_or(0);
    Duration::new(secs, nanos)
}

/// Outcome error of [`FwClient::grant_allow_checked`], distinguishing permanent/non-helper
/// refusals from transient helper/capacity failures (epoch-gated) and in-flight helper ack
/// timeouts on a still-connected helper (bounded backoff retry).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AllowGrantError {
    Permanent(String),
    Retryable(String),
    TimedOut(String),
}

impl AllowGrantError {
    pub(crate) fn into_message(self) -> String {
        match self {
            Self::Permanent(m) | Self::Retryable(m) | Self::TimedOut(m) => m,
        }
    }
}

/// Per-key pre-grant shadow snapshot returned by [`FwClient::grant_allow_checked_with_undo`] so
/// transactional batch rollback removes newly installed pairs and restores previously held
/// monotonic expiries without wall-clock dependence.
pub(crate) struct AllowGrantUndo {
    keys: Vec<FwKey>,
    prev: Vec<Option<shadow::Entry>>,
    owner: u64,
    attempted_exp: u64,
    now_at_grant: u64,
}

impl AllowGrantUndo {
    pub(crate) fn retain_keys(&mut self, keep: impl Fn(&FwKey) -> bool) -> Vec<FwKey> {
        let mut kept_keys = Vec::with_capacity(self.keys.len());
        let mut kept_prev = Vec::with_capacity(self.prev.len());
        let mut dropped = Vec::new();
        for (k, p) in std::mem::take(&mut self.keys)
            .into_iter()
            .zip(std::mem::take(&mut self.prev))
        {
            if keep(&k) {
                kept_keys.push(k);
                kept_prev.push(p);
            } else {
                dropped.push(k);
            }
        }
        self.keys = kept_keys;
        self.prev = kept_prev;
        dropped
    }

    /// True when every key in this grant already held a live, confirmed temporary IP allow for
    /// the same owner before the grant and the new target expiry (`now + new_remaining_s`) is
    /// strictly below that pre-grant temporary allow expiry.
    ///
    /// Pairs that were absent, unconfirmed, held only DNS coverage (`allow_exp <= now_at_grant`
    /// or `allow_owner != Some(self.owner)`), or held a shorter temporary allow are not
    /// shortenings and must pass `allowable_ip`.
    pub(crate) fn is_strict_allow_shortening(&self, now: u64, new_remaining_s: u64) -> bool {
        if self.prev.is_empty() {
            return false;
        }
        let new_exp = now.saturating_add(new_remaining_s);
        self.prev.iter().all(|p| {
            p.is_some_and(|e| {
                !e.unconfirmed
                    && e.allow_owner == Some(self.owner)
                    && e.allow_exp > self.now_at_grant
                    && new_exp < e.allow_exp
            })
        })
    }
}

/// Maximum per-device share-blocked markers retained simultaneously (bounded O(1) memory).
const MAX_SHARE_BLOCKED: usize = 64;
/// The firewall client.
/// Per-set capacity recovery tracker ([`FwClient::set_capacity`]): O(1) per timed set.
#[derive(Default, Clone, Copy)]
struct SetCapacityState {
    /// True once this set has experienced a capacity refusal (`set_full` event/reply or shadow
    /// room refusal) or reached `FULL_AT` fill and has not yet reported newly available capacity.
    blocked: bool,
    /// When capacity was exhausted while total set fill was already below `FULL_CLEAR * max`
    /// (per-device share exhaustion, or repeated `set_full` at an unchanged low fill), recovery
    /// requires observed usage to drop strictly below this count rather than waking on unchanged
    /// low status reports.
    low_blocked_used: Option<u64>,
    /// Usage count at the most recent low-fill capacity recovery wake; cleared on a successful
    /// allow grant for this set or on any high-fill observation. Prevents repeated `set_full` at
    /// an unchanged low fill from busy-retrying on subsequent heartbeats.
    recovered_at_used: Option<u64>,
    /// Last positive `max` reported by the helper for this set (0 until reported).
    last_max: u64,
}

pub struct FwClient {
    pub tuning: FwTuning,
    base_mono: Duration,
    #[cfg(test)]
    clock_offset_ms: AtomicU64,
    /// Seconds added to [`Self::now_s`] (tests: a fake clock).
    #[cfg(test)]
    skew_s: AtomicU64,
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
    /// Per-set seed state (`SEED_UNSEEDED` / `SEED_REVOKED_UNSEEDED` / `SEED_READY`) indexed by
    /// [`SetId::index`], so one unclean set never blocks healthy sets, early seeded sets survive
    /// reconnects, and a revoked unseeded set never adopts surviving kernel rows as DNS grants.
    seeded_sets: [AtomicU8; 4],
    /// Source addresses observed in a neighbour move while their timed set was still unseeded
    /// (capped at [`MAX_UNSEEDED_REVOKED_SRCS`] per set before overflowing to set-wide
    /// `SEED_REVOKED_UNSEEDED`), so the first dump skips moved sources while still adopting valid
    /// unrelated rows.
    unseeded_revoked_srcs: [Mutex<std::collections::HashSet<IpAddr>>; 4],
    /// Specific keys that required authoritative cleanup while their set stayed `SEED_UNSEEDED`
    /// waiting on pending replay rows (capped at [`MAX_UNSEEDED_REVOKED_SRCS`] per set before
    /// falling back to set-wide `SEED_REVOKED_UNSEEDED`), so those keys can never become DNS
    /// grants while pending replay rows remain eligible for adoption once settled.
    unseeded_revoked_keys: [Mutex<std::collections::HashSet<FwKey>>; 4],
    /// Keys written by `replay_allows` while their timed set was still unseeded (capped at
    /// [`MAX_UNSEEDED_REVOKED_SRCS`] per set; excess replays are deferred until the set leaves
    /// `SEED_UNSEEDED`), tracking in-flight replay count and whether any attempt may have modified
    /// the kernel so delayed seeding skips potentially residual rows while definite refusals and
    /// local skips never pollute provenance or revoke adoption of unrelated cached DNS grants.
    unseeded_replayed_keys: [Mutex<HashMap<FwKey, ReplayProvenance>>; 4],
    /// Per-set latch set when `replay_allows` defers replays on an unseeded set (or past the
    /// provenance cap); flushed as soon as the set leaves `SEED_UNSEEDED`.
    replay_deferred: [AtomicBool; 4],
    /// Specific keys deferred while unseeded or at the provenance cap, so post-seed flush submits
    /// any still-authorized unconfirmed deferred key even if its resampled wall-clock expiry ticked
    /// down by 1 s.
    deferred_replay_waiting: [Mutex<std::collections::HashSet<FwKey>>; 4],
    /// Flushed deferred-replay keys awaiting confirmed installation; kept on bounded retry across
    /// reconcile passes until acknowledged, verified by a clean dump, or expired.
    deferred_replay_pending: [Mutex<std::collections::HashSet<FwKey>>; 4],
    /// Per-set bounded O(1) fast-path activity counters (`pending` ops and monotonic generation).
    set_activity: [Arc<SetActivity>; 4],
    /// Per-set single-flight guard ensuring at most one reconcile correction plan (`send_bulk`)
    /// is outstanding per timed set at a time while keeping sibling sets independent.
    reconcile_bulk_active: [AtomicBool; 4],
    /// Per-set latch set when a revoked-unseeded reconcile pass was deferred due to incomplete
    /// comparison (`skipped_incomplete`), so `complete()` wakes one immediate verification when
    /// pending fast ops drain without spinning on permanently failing bulk ops.
    reconcile_deferred: [AtomicBool; 4],
    /// Whether the one-shot post-seed `replay_allows` task has been started.
    allow_replay_started: AtomicBool,
    /// The fast connection's first `hello` matched: with `seeded`, startup may count the helper
    /// as seeded (a mismatch there must stop startup whichever connection answers first).
    fast_hello: AtomicBool,
    /// The fast connection is up (its `hello` matched and it hasn't failed since): an answer
    /// that must be confirmed doesn't wait for acks while it isn't.
    fast_up: AtomicBool,
    /// The fast queue refused ops since a reconcile was last asked for on their account.
    dropped: AtomicBool,
    /// A fast-path failure or unsettled deferred replay needs a rate-limited reconcile pass once
    /// the fast queue drains (without falsely signaling queue-drain capacity recovery).
    fast_reconcile_needed: AtomicBool,
    seed_done: Notify,
    /// A replay of the stored allows is due ([`Self::request_replay`]), and its wake-up.
    replay_due: AtomicBool,
    replay_ready: Notify,
    /// Monotonic counter incremented on real helper readiness/recovery transitions (fast
    /// connection `hello` up, initial seed, control reconnect, queue-drop drain, or set capacity
    /// recovery reported by status/reconcile) so deferred bypass expansions retry once on genuine
    /// recovery without busy retries.
    helper_ready: tokio::sync::watch::Sender<u64>,
    /// O(1) per-set capacity blocking/recovery tracker, updated by `set_full`, shadow room
    /// refusals, `note_fill` (`hello`/`status`), and `reconcile`. Leaf lock (never held across
    /// `shadow` or `inflight`).
    set_capacity: Mutex<[SetCapacityState; 4]>,
    /// Fast-path guard for [`Self::share_blocked`]: false unless at least one device hit its
    /// per-device share limit on a set.
    has_share_blocked: AtomicBool,
    /// Bounded map `(owner, set) -> share_used_when_blocked` so share-limited allow expansions
    /// wake as soon as that device's own share room opens even when total set fill is unchanged.
    /// Leaf lock (never held while taking `shadow`).
    share_blocked: Mutex<HashMap<(u64, SetId), u32>>,
    /// Run once before [`Self::replay_allows`] takes the shadow lock (tests).
    #[cfg(test)]
    before_replay_lock: Mutex<Option<Box<dyn FnOnce() + Send>>>,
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
    /// Highest helper timed-set incarnation known in the current control session (`0` = unknown /
    /// omitted by an older helper), reset from each session's `hello` and advanced on
    /// `rules_repaired` and `dump` pages.
    known_incarnation: [AtomicU64; 4],
    apply_now: Notify,
    /// A config without the helper is taking over ([`ReleaseHold`]): the running config's rules
    /// don't go to the helper again.
    releasing: AtomicBool,
    /// When the helper became unreachable (while needed), ms since `base`; 0: reachable.
    down_since: AtomicU64,
    full_event: Mutex<HashMap<SetId, Instant>>,
    /// The owner the neighbour watch last recorded for each address: a recorded owner that
    /// differs from the table's is a move maintenance hasn't handled yet, so the new owner
    /// mustn't adopt the address's unowned entries. Locked last (after the shadow map and
    /// `inflight`), and never with `last_seen`.
    addr_owner: Mutex<HashMap<IpAddr, Mac>>,
    /// The device each address was last seen with, kept while the address is out of the
    /// neighbour table ([`Self::owner_mac`]): what the watch records, and every owner a lookup
    /// found in the table (a move the watch missed is then still known), each with the
    /// `sightings` count it made. Locked last, and never with `addr_owner`.
    last_seen: Mutex<HashMap<IpAddr, (Mac, u64)>>,
    /// Owner observations made so far, each numbered in turn: a sighting recorded in `last_seen`
    /// and an answer's flight carry the number of theirs, so whichever saw the address last is
    /// known ([`Self::ack_owner`]).
    sightings: AtomicU64,
    /// Run once between an observation's order and its table read (tests).
    #[cfg(test)]
    between_order_and_read: Mutex<Option<Box<dyn FnOnce() + Send>>>,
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

/// One queued fast-path backend operation captured by [`ManualFastBackend`] in offline unit tests.
#[cfg(test)]
pub(crate) struct ManualFastOp {
    op: Op,
    client: Arc<FwClient>,
}

#[cfg(test)]
impl ManualFastOp {
    pub(crate) fn is_ensure(&self) -> bool {
        self.op.kind == OpKind::Ensure
    }

    pub(crate) fn is_delete(&self) -> bool {
        self.op.kind == OpKind::Delete
    }

    pub(crate) fn key(&self) -> FwKey {
        self.op.key
    }

    pub(crate) fn timeout_s(&self) -> u64 {
        u64::from(self.op.timeout_s)
    }

    pub(crate) fn ack_ok(self) {
        self.client.complete(self.op, &OpResult::Ok);
    }

    pub(crate) fn ack_unreachable(self) {
        self.client.complete(self.op, &OpResult::Unreachable);
    }

    pub(crate) fn ack_failed(self, reason: &str) {
        self.client
            .complete(self.op, &OpResult::Failed(reason.to_owned()));
    }
}

/// Offline in-memory fast-queue backend receiver for deterministic barrier-based unit tests.
#[cfg(test)]
pub(crate) struct ManualFastBackend {
    rx: mpsc::Receiver<Op>,
    client: Arc<FwClient>,
}

#[cfg(test)]
impl ManualFastBackend {
    pub(crate) async fn recv(&mut self) -> Option<ManualFastOp> {
        self.rx.recv().await.map(|op| ManualFastOp {
            op,
            client: Arc::clone(&self.client),
        })
    }

    pub(crate) fn try_recv(&mut self) -> Result<ManualFastOp, mpsc::error::TryRecvError> {
        self.rx.try_recv().map(|op| ManualFastOp {
            op,
            client: Arc::clone(&self.client),
        })
    }

    /// Simulates fast-connection loss (`false`) or real reconnect/readiness (`true`).
    pub(crate) fn set_connected(&self, connected: bool) {
        self.client
            .fast_up
            .store(connected, std::sync::atomic::Ordering::Release);
        if connected {
            self.client.bump_helper_ready();
        }
    }
}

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
            base_mono: system_mono(),
            #[cfg(test)]
            clock_offset_ms: AtomicU64::new(0),
            #[cfg(test)]
            skew_s: AtomicU64::new(0),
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
            seeded_sets: Default::default(),
            unseeded_revoked_srcs: Default::default(),
            unseeded_revoked_keys: Default::default(),
            unseeded_replayed_keys: Default::default(),
            replay_deferred: Default::default(),
            deferred_replay_waiting: Default::default(),
            deferred_replay_pending: Default::default(),
            set_activity: std::array::from_fn(|_| Arc::new(SetActivity::default())),
            reconcile_bulk_active: Default::default(),
            reconcile_deferred: Default::default(),
            allow_replay_started: AtomicBool::new(false),
            fast_hello: AtomicBool::new(false),
            fast_up: AtomicBool::new(false),
            dropped: AtomicBool::new(false),
            fast_reconcile_needed: AtomicBool::new(false),
            seed_done: Notify::new(),
            replay_due: AtomicBool::new(false),
            replay_ready: Notify::new(),
            helper_ready: tokio::sync::watch::channel(0).0,
            set_capacity: Mutex::new([SetCapacityState::default(); 4]),
            has_share_blocked: AtomicBool::new(false),
            share_blocked: Mutex::new(HashMap::new()),
            #[cfg(test)]
            before_replay_lock: Mutex::new(None),
            reconcile_now: Notify::new(),
            reconcile_asked: AtomicU64::new(0),
            reconcile_served: AtomicU64::new(0),
            repairs: Default::default(),
            known_incarnation: Default::default(),
            apply_now: Notify::new(),
            releasing: AtomicBool::new(false),
            down_since: AtomicU64::new(0),
            full_event: Mutex::new(HashMap::new()),
            addr_owner: Mutex::new(HashMap::new()),
            last_seen: Mutex::new(HashMap::with_capacity(SIGHTING_ROOM)),
            sightings: AtomicU64::new(0),
            #[cfg(test)]
            between_order_and_read: Mutex::new(None),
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

    fn mono_elapsed(&self) -> Duration {
        let real = system_mono().saturating_sub(self.base_mono);
        #[cfg(test)]
        {
            let extra_ms = self
                .clock_offset_ms
                .load(SeqCst)
                .saturating_add(self.skew_s.load(Relaxed).saturating_mul(1000));
            real.saturating_add(Duration::from_millis(extra_ms))
        }
        #[cfg(not(test))]
        {
            real
        }
    }

    /// Milliseconds since start on the monotonic clock, from 1000 (`now_ms() / 1000 == now_s()`).
    fn now_ms(&self) -> u64 {
        1000u64.saturating_add(picket_api::duration::as_millis_u64(self.mono_elapsed()))
    }

    /// Seconds since start on the monotonic clock, from 1 (a seeded entry's `changed` of 0 is
    /// before any reconcile).
    pub fn now_s(&self) -> u64 {
        self.mono_elapsed().as_secs() + 1
    }

    #[cfg(test)]
    fn advance_clock_s(&self, secs: u64) {
        self.clock_offset_ms.fetch_add(secs.saturating_mul(1000), SeqCst);
    }

    #[cfg(test)]
    fn advance_clock_ms(&self, ms: u64) {
        self.clock_offset_ms.fetch_add(ms, SeqCst);
    }

    #[cfg(test)]
    fn mono_now_ms(&self) -> u64 {
        picket_api::duration::as_millis_u64(self.base_mono.saturating_add(self.mono_elapsed()))
    }

    fn ms(&self) -> u64 {
        picket_api::duration::as_millis_u64(self.mono_elapsed())
    }

    fn repairs(&self, set: SetId) -> u32 {
        self.repairs[set.index()].load(SeqCst)
    }

    fn known_incarnation(&self, set: SetId) -> u64 {
        self.known_incarnation[set.index()].load(SeqCst)
    }

    fn note_incarnation(&self, set: SetId, inc: u64) {
        if inc > 0 {
            self.known_incarnation[set.index()].fetch_max(inc, SeqCst);
        }
    }

    fn note_repaired_incarnations(&self, incarnations: &BTreeMap<String, u64>) {
        for (name, &inc) in incarnations {
            if let Some(s) = SetId::from_name(name) {
                self.note_incarnation(s, inc);
            }
        }
    }

    fn reset_incarnations(&self, incarnations: &BTreeMap<String, u64>) {
        let _sh = self.shadow();
        for s in SetId::ALL {
            let inc = incarnations.get(s.name()).copied().unwrap_or(0);
            self.known_incarnation[s.index()].store(inc, SeqCst);
        }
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

    /// Enables an offline manual fast-queue backend for unit tests (no Unix sockets or helper
    /// process): activates `cfg`'s view, marks the firewall needed and connected, and returns a
    /// [`ManualFastBackend`] yielding queued ops so tests can deterministically barrier on helper
    /// acks, inspect emitted backend ops, and assert shadow state.
    #[cfg(test)]
    pub(crate) fn enable_manual_backend_for_test(
        self: &Arc<Self>,
        cfg: &EdgeConfig,
    ) -> Option<ManualFastBackend> {
        self.set_needed(true);
        self.view.store(Arc::new(View::of(cfg)));
        self.fast_up.store(true, std::sync::atomic::Ordering::Release);
        self.bump_helper_ready();
        let rx = self
            .fast_rx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()?;
        Some(ManualFastBackend {
            rx,
            client: Arc::clone(self),
        })
    }

    /// Registers a one-shot hook that runs immediately before [`Self::replay_allows`] takes the
    /// shadow lock (tests).
    #[cfg(test)]
    pub(crate) fn set_before_replay_lock_for_test(&self, hook: impl FnOnce() + Send + 'static) {
        *self
            .before_replay_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Box::new(hook));
    }

    /// Whether the helper's fast connection is currently up to accept allow grants.
    pub fn helper_grant_ready(&self) -> bool {
        self.fast_up.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Monotonic helper readiness/recovery epoch, incremented on real readiness/recovery events.
    pub fn helper_ready_epoch(&self) -> u64 {
        *self.helper_ready.borrow()
    }

    /// Subscribes to real helper readiness/recovery transitions.
    pub fn subscribe_helper_ready(&self) -> tokio::sync::watch::Receiver<u64> {
        self.helper_ready.subscribe()
    }

    fn bump_helper_ready(&self) {
        self.helper_ready.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// Runs production [`Self::note_fill`] with synthetic `SetStatus` reports (offline tests).
    #[cfg(test)]
    pub(crate) fn note_fill_for_test(&self, sets_: &[picket_api::helper::SetStatus]) {
        self.note_fill(sets_);
    }

    /// Positions the helper readiness epoch for generation-wrap unit tests without signaling a
    /// recovery wakeup.
    #[cfg(test)]
    pub(crate) fn set_helper_ready_epoch_for_test(&self, epoch: u64) {
        self.helper_ready.send_if_modified(|n| {
            *n = epoch;
            false
        });
    }

    fn set_capacity(&self) -> std::sync::MutexGuard<'_, [SetCapacityState; 4]> {
        self.set_capacity
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn note_set_capacity_blocked(&self, set: SetId, low_used: Option<u64>) {
        let mut caps = self.set_capacity();
        let st = &mut caps[set.index()];
        st.blocked = true;
        let max = if st.last_max > 0 {
            st.last_max
        } else {
            u64::from(sets::MAXELEM)
        };
        if let Some(u) = low_used {
            if (u as f64) < FULL_CLEAR * (max as f64) && u > 0 {
                st.low_blocked_used = Some(st.low_blocked_used.map_or(u, |prev| prev.min(u)));
            } else {
                st.low_blocked_used = None;
            }
            st.recovered_at_used = None;
        } else if let Some(prev_low) = st.recovered_at_used.take() {
            // Re-blocked after waking at `prev_low`: require observed usage to drop strictly
            // below `prev_low` before waking again so unchanged low reports cannot busy-retry.
            st.low_blocked_used = Some(prev_low);
        }
    }

    fn note_share_capacity_blocked(&self, owner: u64, set: SetId, share_used: u32) {
        let mut g = self
            .share_blocked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(prev) = g.get_mut(&(owner, set)) {
            *prev = (*prev).min(share_used);
        } else if g.len() < MAX_SHARE_BLOCKED {
            g.insert((owner, set), share_used);
        }
        self.has_share_blocked
            .store(!g.is_empty(), std::sync::atomic::Ordering::Release);
    }

    fn check_share_recovery(&self) {
        if !self.has_share_blocked.load(std::sync::atomic::Ordering::Acquire) {
            return;
        }
        let tracked: Vec<(u64, SetId, u32)> = {
            let g = self
                .share_blocked
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if g.is_empty() {
                self.has_share_blocked
                    .store(false, std::sync::atomic::Ordering::Release);
                return;
            }
            g.iter()
                .map(|(&(owner, set), &used)| (owner, set, used))
                .collect()
        };
        let opened: Vec<(u64, SetId)> = {
            let sh = self.shadow();
            tracked
                .into_iter()
                .filter_map(|(owner, set, blocked_used)| {
                    let cur = sh.share_of(owner, set).saturating_add(sh.pending_of(owner, set));
                    (cur < blocked_used).then_some((owner, set))
                })
                .collect()
        };
        if opened.is_empty() {
            return;
        }
        let recovered = {
            let mut g = self
                .share_blocked
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut any = false;
            for key in opened {
                any |= g.remove(&key).is_some();
            }
            self.has_share_blocked
                .store(!g.is_empty(), std::sync::atomic::Ordering::Release);
            any
        };
        if recovered && self.helper_grant_ready() {
            self.bump_helper_ready();
        }
    }

    fn note_set_grant_succeeded(&self, set: SetId) {
        self.set_capacity()[set.index()].recovered_at_used = None;
    }

    /// Returns a live key's shadow `allow_exp` (monotonic seconds), or `None` if absent/expired
    /// (tests).
    #[cfg(test)]
    pub(crate) fn shadow_allow_exp_for_test(&self, key: &FwKey) -> Option<u64> {
        let now = self.now_s();
        self.shadow().live(key, now).map(|e| e.allow_exp)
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
                *self.set_capacity() = [SetCapacityState::default(); 4];
                {
                    let mut g = self
                        .share_blocked
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    g.clear();
                    self.has_share_blocked
                        .store(false, std::sync::atomic::Ordering::Release);
                }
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
            abs_exp: None,
            deferred_replay: false,
            record: None,
            reply,
            tag: 0,
            epoch: 0,
            pending: None,
            until: 0,
            shortening: false,
            scoped_src_revocation: false,
        }
    }

    fn pending_fast_count(&self, set: SetId) -> usize {
        self.set_activity[set.index()].pending.load(SeqCst)
    }

    fn set_gen(&self, set: SetId) -> u64 {
        self.set_activity[set.index()].generation.load(SeqCst)
    }

    fn bump_set_gen(&self, set: SetId) {
        self.set_activity[set.index()].generation.fetch_add(1, SeqCst);
    }

    fn track_fast_op(&self, key: FwKey) -> FastOpToken {
        let activity = Arc::clone(&self.set_activity[key.set.index()]);
        {
            let mut keys = activity
                .pending_keys
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *keys.entry(key).or_insert(0) += 1;
        }
        activity.pending.fetch_add(1, SeqCst);
        activity.generation.fetch_add(1, SeqCst);
        FastOpToken(activity, key)
    }

    /// Classifies a fast-path refusal from the helper:
    /// - On `Delete`, any refusal except `NO_SET` (including `BUSY`) leaves a revoked entry
    ///   potentially present in the kernel, so it retains unseeded revocation authority and
    ///   schedules a rate-limited reconcile.
    /// - On `Ensure`, definite pre-dispatch / validation / capacity refusals (`BUSY`, `NO_SET`,
    ///   `set_full`, `INVALID`, etc.) never touch the kernel and therefore do NOT discard unseeded
    ///   adoption; only recordless `BUSY` schedules reconcile so shadow state reaches the kernel.
    /// - Ambiguous/post-dispatch failures (`netlink_timeout`, `netlink_io`, `internal`, etc.) may
    ///   have modified the kernel and therefore retain unseeded revocation authority + reconcile.
    fn note_fast_failure(&self, op: &Op, res: &OpResult) {
        let OpResult::Failed(reason) = res else {
            return;
        };
        if op.kind == OpKind::Delete {
            if reason != error_code::NO_SET {
                self.note_unseeded_delete_revocation(op.key, op.scoped_src_revocation);
                self.fast_reconcile_needed.store(true, Relaxed);
            }
            return;
        }
        if is_definite_ensure_refusal(reason) {
            if reason == error_code::BUSY && op.record.is_none() {
                self.fast_reconcile_needed.store(true, Relaxed);
            }
            return;
        }
        self.note_unseeded_revocation(op.key.set);
        self.fast_reconcile_needed.store(true, Relaxed);
    }

    fn finish_op_tracking(&self, set: SetId, pending: Option<FastOpToken>, had_flight: bool) {
        let had_pending = pending.is_some();
        drop(pending);
        if self.set_seed_state(set) == SEED_READY {
            return;
        }
        let drained_deferred = had_pending
            && self.pending_fast_count(set) == 0
            && self.reconcile_deferred[set.index()].swap(false, Relaxed);
        if had_flight || drained_deferred {
            self.reconcile_soon();
        }
    }

    fn resolve_ensure_ack_owner(
        &self,
        args: EnsureRecordArgs,
        flight: Option<&Flight>,
        fl: &mut Flights,
    ) -> EnsureAckOwner {
        let want = flight.map_or(args.record.dns_exp, |f| {
            if f.generation == 0 && f.dns_owner == args.record.dns_owner {
                f.want.max(args.record.dns_exp)
            } else {
                f.want
            }
        });
        let mut dns_owner = flight.map_or(args.record.dns_owner, |f| f.dns_owner);
        let revoked = flight.is_some_and(|f| f.revoked);
        let seen = flight.and_then(|f| f.seen);
        let (current, from_flight) = args
            .key
            .src
            .map_or((None, false), |ip| self.ack_owner(fl, &ip, seen));
        let mut stale = revoked;
        if let (Some(ip), Some(mac)) = (args.key.src, current) {
            let owner = owner_of_mac(&mac);
            let mut known = self
                .addr_owner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if dns_owner.is_none() && !revoked && known.get(&ip).is_none_or(|old| *old == mac) {
                dns_owner = Some(owner); // first discovery of an address-scoped request
            }
            stale |= dns_owner != Some(owner);
            if !stale {
                known.insert(ip, mac);
            }
            drop(known);
            // The flight's owner, taken for an address out of the table, is a sighting
            // too: a later lookup finds it rather than an older one.
            if !stale
                && from_flight
                && let Some((_, since)) = seen
            {
                self.saw_since(ip, mac, since);
            }
        }
        EnsureAckOwner {
            want,
            dns_owner,
            current,
            stale,
        }
    }

    fn has_ensure_room(sh: &Shadow, args: EnsureRecordArgs, acct: u64) -> bool {
        if args.reserved {
            return true;
        }
        match sh.get(&args.key) {
            None => sh.room(acct, args.key.set, 1),
            // The lapsed entry keeps its slot; only the charge moves.
            Some(e) => !(e.exp() <= args.now && e.owner != acct && !sh.share_room(acct, args.key.set, 1)),
        }
    }

    fn complete_stale_ensure(
        &self,
        sh: &mut Shadow,
        follow: &mut Outbox<'_>,
        args: EnsureRecordArgs,
        ack: &EnsureAckOwner,
    ) {
        self.note_unseeded_revocation(args.key.set);
        // Under a dispute nothing already granted goes, this answer's device's earlier
        // grant included: a dispute is no proof of a move ([`DISPUTED`]). The kernel
        // is only brought back to what the map holds, without this answer.
        let disputed = ack.current.is_some_and(|m| is_disputed(&m));
        if let Some(mac) = ack.current.filter(|m| !is_disputed(m)) {
            self.reconcile_key(sh, follow, args.key, mac, false, true);
            return;
        }
        if !disputed
            && let Some(e) = sh.get(&args.key).copied()
            && e.dns_owner == ack.dns_owner
        {
            sh.set_exps(&args.key, 0, None, e.allow_exp, e.allow_owner, args.now);
        }
        if let Some(exp) = sh.live(&args.key, args.now).map(shadow::Entry::exp) {
            follow.ensure_shortening(sh, args.key, exp, args.now);
        } else {
            sh.remove(&args.key);
            follow.delete(args.key);
        }
    }

    fn complete_confirmed_record(
        &self,
        sh: &mut Shadow,
        follow: &mut Outbox<'_>,
        args: EnsureRecordArgs,
        flight: &mut Option<Flight>,
        ack: &EnsureAckOwner,
    ) -> (bool, OpResult) {
        if let Some(mac) = ack.current
            && args.key.src.is_some()
        {
            sh.grant(mac, args.key.set, args.key.dst, ack.want);
        }
        sh.upsert_dns(
            args.key,
            ack.want,
            flight.as_ref().map_or(args.record.owner, |f| f.owner),
            ack.dns_owner,
            args.now,
        );
        let exp = sh.get(&args.key).map_or(ack.want, |e| e.exp());
        let secs = exp.saturating_sub(args.now).max(1);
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
            f.want = ack.want;
            f.dns_owner = ack.dns_owner;
            let mut fix = Self::op(OpKind::Ensure, args.key, timeout_s(secs), None);
            fix.record = Some(Record {
                dns_exp: ack.want,
                dns_owner: ack.dns_owner,
                owner: f.owner,
                sent_exp: exp,
                dns_timeout_s: if ack.want > args.now {
                    timeout_s(ack.want.saturating_sub(args.now))
                } else {
                    0
                },
                reserved: false,
            });
            self.inflight().insert(args.key, f);
            follow.push(sh, fix);
            return (false, OpResult::Ok);
        }
        if exp != args.record.sent_exp
            || args.record.dns_owner != ack.dns_owner
            || flight.as_ref().is_some_and(|f| f.correct)
        {
            if exp < args.record.sent_exp {
                follow.ensure_shortening(sh, args.key, exp, args.now);
            } else {
                follow.ensure(sh, args.key, exp, args.now);
            }
            if !follow.failed.is_empty() {
                return (false, OpResult::Unreachable);
            }
        }
        (true, OpResult::Ok)
    }

    fn apply_ensure_record(
        &self,
        sh: &mut Shadow,
        follow: &mut Outbox<'_>,
        args: EnsureRecordArgs,
        flight: &mut Option<Flight>,
        mut fl: std::sync::MutexGuard<'_, Flights>,
    ) -> (bool, OpResult) {
        let ack = self.resolve_ensure_ack_owner(args, flight.as_ref(), &mut fl);
        drop(fl);
        // An unreserved flight relied on the map's charge for the key. If that entry went
        // away (or lapsed under another owner) while the ensure was out, recording it
        // would charge the key again without a room check.
        let acct = flight.as_ref().map_or(args.record.owner, |f| f.owner);
        if ack.stale {
            self.complete_stale_ensure(sh, follow, args, &ack);
            return (false, OpResult::Failed("address_changed".into()));
        }
        if !Self::has_ensure_room(sh, args, acct) {
            self.note_unseeded_revocation(args.key.set);
            sh.remove(&args.key);
            follow.delete(args.key);
            return (false, OpResult::Failed("set_full".into()));
        }
        self.complete_confirmed_record(sh, follow, args, flight, &ack)
    }

    fn settle_ensure_confirm(
        sh: &mut Shadow,
        follow: &mut Outbox<'_>,
        key: FwKey,
        now: u64,
        confirmed: bool,
        repaired: bool,
    ) {
        if confirmed && repaired {
            if let Some(exp) = sh.live(&key, now).map(shadow::Entry::exp) {
                follow.ensure(sh, key, exp, now);
            }
            sh.unconfirm(&key);
        } else if confirmed {
            sh.confirm(&key);
        } else {
            sh.unconfirm(&key);
        }
    }

    fn complete_ensure(&self, op: &mut Op, res: &OpResult, mut follow: Outbox<'_>) -> OpResult {
        let now = self.now_s();
        let mut sh = self.shadow();
        let repaired = op.epoch != self.repairs(op.key.set);
        if *res == OpResult::Ok && !repaired {
            sh.settle(&op.key, op.tag);
        }
        // The flight leaves `inflight`, and its ack's owner is decided, under the inflight lock,
        // which every observation of the table holds ([`Self::observe`]): one made meanwhile
        // has reached the flight, or comes after the decision.
        let mut fl = self.inflight();
        let mut flight = op.record.and_then(|_| fl.remove(&op.key));
        let reserved = op
            .record
            .is_some_and(|r| flight.as_ref().map_or(r.reserved, |f| f.reserved));
        if let Some(r) = op.record
            && reserved
        {
            sh.release(flight.as_ref().map_or(r.owner, |f| f.owner), op.key.set);
        }
        let (confirmed, result) = if *res == OpResult::Ok
            && let Some(record) = op.record
        {
            let args = EnsureRecordArgs {
                key: op.key,
                record,
                reserved,
                now,
            };
            self.apply_ensure_record(&mut sh, &mut follow, args, &mut flight, fl)
        } else {
            drop(fl);
            (*res == OpResult::Ok, res.clone())
        };
        Self::settle_ensure_confirm(&mut sh, &mut follow, op.key, now, confirmed, repaired);
        let key_still_live = sh.live(&op.key, now).is_some();
        let shorten_seq = sh.key_shorten_seq(&op.key);
        drop(sh);
        follow.finish();
        self.check_share_recovery();
        self.settle_deferred_replay_key(
            op.key,
            op.deferred_replay,
            *res == OpResult::Ok && !repaired,
            key_still_live,
        );
        if op.abs_exp.take().is_some() {
            let definite_refusal = matches!(res, OpResult::Failed(r) if is_definite_ensure_refusal(r));
            self.finish_unseeded_replay_key(op.key, !definite_refusal);
        }
        let had_flight = flight.is_some();
        self.finish_op_tracking(op.key.set, op.pending.take(), had_flight);
        if let Some(f) = flight {
            f.tx.send_replace(Some(FlightResult {
                generation: f.generation,
                result: result.clone(),
                // Nothing is vouched for by an ack from before the set was recreated.
                acked: op.record.filter(|_| !repaired).map_or(0, |r| r.sent_exp),
                shorten_seq,
            }));
        }
        result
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
    fn complete(&self, mut op: Op, res: &OpResult) {
        if op.kind == OpKind::Ensure && matches!(res, OpResult::Failed(x) if x == "set_full") {
            self.note_set_capacity_blocked(op.key.set, None);
        }
        let follow = Outbox::new(self);
        let result = if op.kind == OpKind::Ensure {
            self.complete_ensure(&mut op, res, follow)
        } else {
            if *res != OpResult::Ok && !matches!(res, OpResult::Failed(r) if r == error_code::NO_SET) {
                self.note_unseeded_delete_revocation(op.key, op.scoped_src_revocation);
            }
            follow.finish();
            self.finish_op_tracking(op.key.set, op.pending.take(), false);
            res.clone()
        };
        if let Some(r) = op.reply {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort channel send; receiver may have dropped"
            )]
            let _ = r.send(result);
        }
    }

    /// Completes a queued op that was never transmitted to the helper (queue full, helper
    /// disconnected before send, or firewall turned off), releasing any unseeded replay provenance
    /// before running standard failure completion.
    fn fail_unsent_op(&self, mut op: Op) {
        if op.kind == OpKind::Ensure && op.abs_exp.take().is_some() {
            self.finish_unseeded_replay_key(op.key, false);
        }
        self.complete(op, &OpResult::Unreachable);
    }

    /// Completes an already-expired replay `Ensure` dropped locally before submission: removes an
    /// expired allow-only stub that still carries this op's tag (without confirming or touching
    /// any live or DNS entry) and releases pending fast-op tracking and replay-provenance state.
    fn complete_skipped_replay(&self, mut op: Op) {
        if op.tag != 0 {
            let now = self.now_s();
            let mut sh = self.shadow();
            if sh
                .get(&op.key)
                .is_some_and(|e| e.dns_exp == 0 && e.allow_exp <= now && e.ext == op.tag)
            {
                sh.remove(&op.key);
            }
        }
        self.clear_deferred_replay_key(op.key);
        if op.abs_exp.take().is_some() {
            self.finish_unseeded_replay_key(op.key, false);
        }
        self.finish_op_tracking(op.key.set, op.pending.take(), false);
        if let Some(r) = op.reply {
            drop(r.send(OpResult::Ok));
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
    fn build_bulk_op(
        &self,
        sh: &mut Shadow,
        inf: &Flights,
        bulk: BulkOp,
        now: u64,
    ) -> Option<(Op, oneshot::Receiver<OpResult>)> {
        let (kind_, key, t, until, shortening) = match bulk {
            BulkOp::Ensure(key) => {
                let e = sh.live(&key, now)?;
                (
                    OpKind::Ensure,
                    key,
                    timeout_s((e.exp() - now).max(1)),
                    e.exp(),
                    false,
                )
            }
            BulkOp::Shorten { key, max_exp } => match sh.live(&key, now) {
                Some(e) => (
                    OpKind::Ensure,
                    key,
                    timeout_s((e.exp() - now).max(1)),
                    e.exp(),
                    e.exp() <= max_exp,
                ),
                None if !inf.contains_key(&key) => (OpKind::Delete, key, 1, 0, false),
                None => return None,
            },
            BulkOp::Delete(key) => {
                if sh.live(&key, now).is_some() || inf.contains_key(&key) {
                    return None;
                }
                (OpKind::Delete, key, 1, 0, false)
            }
        };
        let (tx, rx) = oneshot::channel();
        let mut op = Self::op(kind_, key, t, Some(tx));
        if kind_ == OpKind::Ensure {
            op.tag = sh.tag(&key);
            op.epoch = self.repairs(key.set);
            op.until = until;
            op.shortening = shortening;
        }
        op.pending = Some(self.track_fast_op(key));
        Some((op, rx))
    }

    async fn send_bulk(&self, ops: Vec<BulkOp>) -> usize {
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
                for (&bulk, permit) in chunk.iter().zip(permits) {
                    if let Some((op, rx)) = self.build_bulk_op(&mut sh, &inf, bulk, now) {
                        permit.send(op);
                        rxs.push(rx);
                    }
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
        let seq = sh.key_shorten_seq(&k);
        sh.upsert_dns(k, r.desired, e.owner, r.dns_owner, a.now);
        if r.desired > e.exp() {
            if !matches!(a.confirm, Confirm::Off) && !e.unconfirmed && e.ext == 0 {
                a.record_confirmed(k, e.exp(), seq);
            }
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
                && self
                    .addr_owner
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .get(&src)
                    .is_none_or(|old| *old == current);
            self.reconcile_key(sh, q, k, current, adopt, false);
        }
        let live_now = self.now_s();
        let cur = sh.live(&k, live_now).copied();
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
                        if f.dns_owner != dns_owner && !Self::transfer_flight(sh, f, k, owner, live_now) {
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
                let t = timeout_s(exp.saturating_sub(live_now));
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
                // No absolute `until` deadline on DNS answer ops: the client caches the served TTL
                // starting when the confirmed answer is released, so dispatch sends full DNS
                // coverage from send time rather than shortening it by queue delay.
                let mut op = Self::op(OpKind::Ensure, k, t, None);
                op.record = Some(Record {
                    dns_exp: desired,
                    dns_owner,
                    owner: rec_owner,
                    sent_exp: exp,
                    dns_timeout_s: timeout_s(fw_timeout),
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
                    a.record_confirmed(w.key, r.acked, r.shorten_seq);
                    // Check remaining coverage at response time against the TTL about to be
                    // served to the client, not the earlier answer-start timestamp.
                    let need_until = self.now_s() + u64::from(w.ttl) + 1;
                    if r.acked < need_until && a.requires(self, w.ip) {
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

    fn confirmed_held_until(sh: &Shadow, confirmed: &HashMap<FwKey, (u64, u64)>, k: &FwKey, now: u64) -> u64 {
        let Some(e) = sh.live(k, now) else {
            return 0;
        };
        if e.unconfirmed {
            return 0;
        }
        if e.ext == 0 {
            e.exp()
        } else {
            confirmed
                .get(k)
                .filter(|(_, seq)| *seq == sh.key_shorten_seq(k))
                .map_or(0, |(exp, _)| (*exp).min(e.exp()))
        }
    }

    /// Records already-held confirmed expiries for `req` before releasing the shadow lock when a
    /// later [`Self::recheck_confirmed_coverage`] pass will consume them: skipped on the initial
    /// zero-wait held-key fast path (`always == false` and `a.waits.is_empty()`) to avoid
    /// allocating, and run unconditionally (`always == true`) on a retry pass where the final
    /// coverage check still runs even if every retried key is already held without a new flight.
    fn snapshot_confirmed(
        &self,
        sh: &Shadow,
        inf: &Flights,
        a: &mut Answer<'_>,
        req: &FwRequest<'_>,
        always: bool,
    ) {
        if matches!(a.confirm, Confirm::Off) || (!always && a.waits.is_empty()) {
            return;
        }
        let now = self.now_s();
        for addr in req.addrs {
            let ip = addr.ip.to_canonical();
            if picket_api::is_unspecified(ip) || ip.is_multicast() {
                continue;
            }
            for k in self.keys(req, ip) {
                if let Some(e) = sh.live(&k, now)
                    && !inf.contains_key(&k)
                    && !e.unconfirmed
                    && e.ext == 0
                {
                    a.record_confirmed(k, e.exp(), sh.key_shorten_seq(&k));
                }
            }
        }
    }

    /// Verifies after waiting on flights that every required key of `req` still holds confirmed
    /// kernel coverage through `now + client_ttl + 1` at response time. Catches both earlier keys
    /// that acked before a delayed sibling key and keys accepted on the covered-entry fast path
    /// whose coverage aged while another key waited.
    fn recheck_confirmed_coverage(
        &self,
        a: &mut Answer<'_>,
        req: &FwRequest<'_>,
        mut again: Option<&mut Vec<(FwKey, IpAddr, u32)>>,
    ) {
        if !a.enforced(self) || a.has_refusing_failure(self) {
            return;
        }
        let now = self.now_s();
        let sh = self.shadow();
        for addr in req.addrs {
            let ip = addr.ip.to_canonical();
            if picket_api::is_unspecified(ip) || ip.is_multicast() || !a.requires(self, ip) {
                continue;
            }
            let need_until = now + u64::from(addr.client_ttl) + 1;
            for k in self.keys(req, ip) {
                if Self::confirmed_held_until(&sh, &a.confirmed, &k, now) >= need_until {
                    continue;
                }
                match again.as_deref_mut() {
                    Some(list) if !list.iter().any(|(ek, _, _)| *ek == k) => {
                        list.push((k, ip, addr.client_ttl));
                    }
                    Some(_) => {}
                    None => a.failed.push((ip, FwRefusal::AckTimeout)),
                }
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
            confirmed: HashMap::new(),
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
            self.snapshot_confirmed(&sh, &inf, &mut a, req, false);
        }
        if !a.waits.is_empty() {
            let wait = Duration::from_millis(u64::from(self.view.load().ack_wait()));
            let deadline = tokio::time::Instant::now() + wait;
            let mut again = Vec::new();
            self.await_flights(&mut a, deadline, Some(&mut again)).await;
            self.recheck_confirmed_coverage(&mut a, req, Some(&mut again));
            if !again.is_empty() {
                // The flight these keys were on carried less than this answer needs, and the
                // extension that follows its ack is no answer's to wait on: each key is looked
                // at once more (held by now, or sent and awaited), within the same deadline.
                {
                    a.now = self.now_s();
                    let mut q = Outbox::new(self);
                    let mut sh = self.shadow();
                    let mut inf = self.inflight();
                    for (k, ip, ttl) in again {
                        self.key_step(&mut sh, &mut inf, &mut q, &mut a, k, ip, ttl);
                    }
                    self.snapshot_confirmed(&sh, &inf, &mut a, req, true);
                }
                self.await_flights(&mut a, deadline, None).await;
                self.recheck_confirmed_coverage(&mut a, req, None);
            }
        }
        out.added = a.added;
        // The verdict. A moved address always refuses the answer, a full set where the profile
        // says so; an answer that must be confirmed is refused for any address the client
        // couldn't reach without the entry that failed. The most specific cause is reported.
        for (ip, why) in std::mem::take(&mut a.failed) {
            if a.failure_refuses(self, ip, why) {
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

    /// Whether `ip` counts as blocked for `client` (edge.md §12 "IP allow"): its interface is in
    /// `enforce`, it isn't exempt, the IP isn't in `always_reachable`, and the shadow map has neither a
    /// (client, IP) nor a global entry for it.
    pub fn ip_blocked(&self, client: IpAddr, ip: IpAddr) -> bool {
        let v = self.view.load();
        let Some(iface) = self.enforced_path(&v, client) else {
            return false;
        };
        if self.open_dst(&v, &iface, ip, false) {
            return false;
        }
        let client = client.to_canonical();
        let ip = ip.to_canonical();
        let now = self.now_s();
        let v4 = ip.is_ipv4();
        let sh = self.shadow();
        let pair = FwKey {
            set: SetId::pair(v4),
            src: Some(client),
            dst: ip,
        };
        let global = FwKey {
            set: SetId::global(v4),
            src: None,
            dst: ip,
        };
        sh.live(&pair, now).is_none() && sh.live(&global, now).is_none()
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
        self.grant_allow_checked(owner_text, addrs, ip, secs)
            .await
            .map_err(AllowGrantError::into_message)
    }

    pub(crate) async fn grant_allow_checked(
        &self,
        owner_text: &str,
        addrs: &[IpAddr],
        ip: IpAddr,
        secs: u64,
    ) -> Result<Vec<FwKey>, AllowGrantError> {
        self.grant_allow_checked_with_undo(owner_text, addrs, ip, secs)
            .await
            .map(|u| u.keys)
    }

    fn record_grant_room_refusal(&self, set: SetId, share_limited: bool, fill: u64, new: u32) {
        if !share_limited || fill.saturating_add(u64::from(new)) > u64::from(sets::MAXELEM) {
            self.note_set_capacity_blocked(set, Some(fill));
        }
    }

    fn classify_allow_ack_error(results: &[Option<OpResult>]) -> Option<AllowGrantError> {
        results.iter().find_map(|r| match r {
            Some(OpResult::Ok) => None,
            Some(OpResult::Failed(x)) if x == "expired before it was sent" => Some(
                AllowGrantError::Permanent(format!("the helper refused the entry ({x})")),
            ),
            // Transient helper queue saturation (`busy`) has no queue-drain readiness epoch bump,
            // so route it through Bypass's bounded timeout retry rather than stranding expansions.
            Some(OpResult::Failed(x)) if x == error_code::BUSY => Some(AllowGrantError::TimedOut(format!(
                "the helper refused the entry ({x})"
            ))),
            Some(OpResult::Failed(x)) => Some(AllowGrantError::Retryable(format!(
                "the helper refused the entry ({x})"
            ))),
            Some(OpResult::Unreachable) => {
                Some(AllowGrantError::Retryable("the helper is unreachable".to_owned()))
            }
            None => Some(AllowGrantError::TimedOut(
                "no ack from the helper in time".to_owned(),
            )),
        })
    }

    fn seed_grant_owners(&self, device_mac: Option<Mac>, keys: &[FwKey]) {
        let Some(mac) = device_mac else {
            return;
        };
        let mut owners = self
            .addr_owner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for ip in keys.iter().filter_map(|k| k.src) {
            if self.neighbours.mac_of(&ip) == Some(mac) {
                owners.entry(ip).or_insert(mac);
            }
        }
    }

    pub(crate) async fn grant_allow_checked_with_undo(
        &self,
        owner_text: &str,
        addrs: &[IpAddr],
        ip: IpAddr,
        secs: u64,
    ) -> Result<AllowGrantUndo, AllowGrantError> {
        if !self.needed() {
            return Err(AllowGrantError::Permanent("the firewall isn't in use".into()));
        }
        let ip = ip.to_canonical();
        let v4 = ip.is_ipv4();
        let keys: Vec<FwKey> = addrs
            .iter()
            .map(IpAddr::to_canonical)
            .filter(|a| a.is_ipv4() == v4)
            .map(|a| FwKey {
                set: SetId::pair(v4),
                src: Some(a),
                dst: ip,
            })
            .collect();
        if keys.is_empty() {
            return Err(AllowGrantError::Permanent(
                "the device has no address in the IP's family".into(),
            ));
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
        let prev: Vec<Option<shadow::Entry>> = {
            let mut sh = self.shadow();
            if keys
                .iter()
                .any(|k| k.src.is_some_and(|ip| !self.holds(owner, &ip)))
            {
                return Err(AllowGrantError::Permanent(
                    "the device's address changed owner".into(),
                ));
            }
            let new =
                u32::try_from(keys.iter().filter(|k| sh.live(k, now).is_none()).count()).unwrap_or(u32::MAX);
            if !sh.room(owner, keys[0].set, new) {
                let set = keys[0].set;
                let share_limited = !sh.share_room(owner, set, new);
                let share_used = sh.share_of(owner, set).saturating_add(sh.pending_of(owner, set));
                let fill = u64::from(sh.fill(set));
                // Record share refusal BEFORE dropping `sh` (strict lock order `shadow ->
                // share_blocked`) so a concurrent pending-reservation release or entry removal
                // cannot run `check_share_recovery` in the gap before registration.
                if share_limited {
                    self.note_share_capacity_blocked(owner, set, share_used);
                }
                drop(sh);
                self.record_grant_room_refusal(set, share_limited, fill, new);
                return Err(AllowGrantError::Retryable("the firewall set is full".into()));
            }
            // A grant can precede the maintenance subscriber's first poll. Remember its
            // known MAC so startup catch-up can recognise a later move, even if the first
            // Gained event was missed. Never overwrite ownership already learned by a watch,
            // only once the grant is taken (a refused one says nothing about who holds the
            // address), and only where the table has the address as this device's: a grant
            // the helper then refuses leaves no owner the table never showed. Under the
            // shadow lock, as a move's cleanup records owners. (The ownership check above
            // recorded the address as seen with this device: [`Self::owner_mac`].)
            self.seed_grant_owners(device_mac, &keys);
            keys.iter()
                .map(|k| {
                    let old = sh.live(k, now).copied();
                    let cur = old.map(|e| e.dns_exp).unwrap_or(0);
                    let exp = cur.max(allow_exp);
                    let t = timeout_s(exp.saturating_sub(now));
                    sh.upsert(*k, 0, Some(allow_exp), owner, now);
                    sh.unconfirm(k);
                    let (tx, rx) = oneshot::channel();
                    let mut op = Self::op(OpKind::Ensure, *k, t, Some(tx));
                    op.until = exp;
                    out.push(&mut sh, op);
                    rxs.push(rx);
                    old
                })
                .collect()
        };
        out.finish();
        let deadline = tokio::time::Instant::now() + self.tuning.allow_ack;
        let results = Self::wait_acks(rxs, deadline).await;
        if let Some(reason) = Self::classify_allow_ack_error(&results) {
            self.undo_allow(&keys, &prev, owner, allow_exp);
            return Err(reason);
        }
        self.note_set_grant_succeeded(keys[0].set);
        Ok(AllowGrantUndo {
            keys,
            prev,
            owner,
            attempted_exp: allow_exp,
            now_at_grant: now,
        })
    }

    /// Rolls back a previously acknowledged [`Self::grant_allow_checked_with_undo`] using the
    /// exact pre-grant shadow state and monotonic clock, without disturbing superseding revokes,
    /// newer grants, confirmed ownership moves, or live DNS permissions.
    pub(crate) fn undo_granted_allow(&self, undo: &AllowGrantUndo) {
        self.undo_allow(&undo.keys, &undo.prev, undo.owner, undo.attempted_exp);
    }

    /// Lowers the allow expiry a [`Self::grant_allow_checked_with_undo`] already acknowledged to
    /// `secs` from now (`None`: ends it), on every key the grant still holds, and waits for the
    /// helper's ack (≤ 2 s), as the grant did: a caller about to report the shorter expiry knows
    /// the firewall enforces no longer one. A key since taken by a revoke, a newer grant or an
    /// address move is left as it is. A lowered `max(dns_exp, allow_exp)` is sent as a
    /// shortening `ensure`, or a `delete` once it has passed (edge-firewall.md §3). `undo` takes
    /// the new expiry, so a later [`Self::undo_granted_allow`] still recognises the keys as this
    /// grant's and puts back what they had before it. Not a lowering: nothing is done.
    pub(crate) async fn shorten_granted_allow(
        &self,
        undo: &mut AllowGrantUndo,
        secs: Option<u64>,
    ) -> Result<(), AllowGrantError> {
        let send = self.needed();
        let mut out = Outbox::new(self);
        let mut rxs = Vec::new();
        {
            let now = self.now_s();
            let new_allow = secs.map_or(0, |s| now + s);
            if new_allow >= undo.attempted_exp {
                return Ok(());
            }
            let mut sh = self.shadow();
            for k in &undo.keys {
                let Some(e) = sh.get(k).copied() else { continue };
                if e.allow_owner != Some(undo.owner) || e.allow_exp != undo.attempted_exp {
                    continue;
                }
                let old = e.exp();
                let new = e.dns_exp.max(new_allow);
                sh.set_exps(k, e.dns_exp, e.dns_owner, new_allow, e.allow_owner, now);
                self.bump_set_gen(k.set);
                if !send || new >= old {
                    continue;
                }
                self.undercut(k);
                let (tx, rx) = oneshot::channel();
                if new <= now {
                    sh.remove(k);
                    self.note_unseeded_revocation(k.set);
                    out.send(Self::op(OpKind::Delete, *k, 1, Some(tx)));
                } else {
                    let mut op = Self::op(OpKind::Ensure, *k, timeout_s(new - now), Some(tx));
                    op.until = new;
                    op.shortening = true;
                    out.push(&mut sh, op);
                }
                rxs.push(rx);
            }
            undo.attempted_exp = new_allow;
        }
        out.finish();
        self.check_share_recovery();
        let deadline = tokio::time::Instant::now() + self.tuning.allow_ack;
        let results = Self::wait_acks(rxs, deadline).await;
        Self::classify_allow_ack_error(&results).map_or(Ok(()), Err)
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
    /// watch's record. Also says whether the flight's owner was taken.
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
        let last = self
            .last_seen
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&ip)
            .copied();
        // Past the bound of departures: the newer of the flight's owner and the last sighting,
        // settled against the watch's record ([`Self::settle_with_watch`]).
        let (candidate, from_flight) = match (seen, last) {
            (Some((_, since)), Some((mac, at))) if at > since => (Some(mac), false),
            (Some((mac, _)), _) => (Some(mac), true),
            (None, Some((mac, _))) => (Some(mac), false),
            (None, None) => (None, false),
        };
        let owner = self.settle_with_watch(&ip, candidate);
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
    /// departures, the one it was last seen with (`last_seen`) or the one the neighbour watch
    /// last recorded for it (`addr_owner`), and [`DISPUTED`] when the two name different
    /// devices. Takes the locks one after the other, never together.
    fn last_owner(&self, ip: &IpAddr) -> Option<crate::neighbours::Mac> {
        if let Some(mac) = self.neighbours.departed(ip) {
            return Some(mac);
        }
        let seen = self
            .last_seen
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(ip)
            .map(|&(mac, _)| mac);
        self.settle_with_watch(ip, seen)
    }

    /// `candidate` for the owner of an address with no departure, checked against the watch's
    /// record: [`DISPUTED`] when they name different devices, the record when there is no
    /// candidate.
    fn settle_with_watch(&self, ip: &IpAddr, candidate: Option<Mac>) -> Option<Mac> {
        let watch = self
            .addr_owner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(ip)
            .copied();
        match (candidate, watch) {
            (Some(c), Some(w)) if c != w => Some(DISPUTED),
            (c, w) => c.or(w),
        }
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
        let mut g = self.last_seen.lock().unwrap_or_else(|p| p.into_inner());
        let at = self.next_sighting();
        self.put_sighting(&mut g, ip, mac, at);
    }

    /// Records, as [`Self::observe`] does, an owner an answer's flight saw in the observation
    /// `since`, recorded
    /// with that observation's order (an ack can come after a later observation by another
    /// flight, which must still come out the newer), and not over a sighting recorded after it.
    fn saw_since(&self, ip: IpAddr, mac: Mac, since: u64) {
        let mut g = self.last_seen.lock().unwrap_or_else(|p| p.into_inner());
        if g.get(&ip).is_none_or(|&(_, at)| at <= since) {
            self.put_sighting(&mut g, ip, mac, since);
        }
    }

    /// Reads the owner the neighbour table has for `ip` as one observation, and records it as
    /// seen: its order is taken and the table read under the `last_seen` lock, so no other
    /// observation comes between the two, and observations are ordered as their reads are (one
    /// that reads the table later always comes out the newer). The observation also goes to the
    /// address's pending flights ([`Self::share_sighting`]), whose acks are thereby checked
    /// against it however the record fares. The caller holds the inflight lock (`flights`,
    /// taken before `last_seen` as the lock order has it) throughout, as an ack's ownership
    /// decision does ([`Self::complete`]), so no ack is decided between the record and the
    /// sharing. Off the query path (`off_path`) the record may grow; on it, a new address takes
    /// only the room the map keeps spare ([`SIGHTING_ROOM`]), and isn't recorded with none left.
    /// Returns the owner read, if any, and the observation's order.
    fn observe(&self, flights: &mut Flights, ip: IpAddr, off_path: bool) -> (Option<Mac>, u64) {
        let (mac, at) = {
            let mut g = self.last_seen.lock().unwrap_or_else(|p| p.into_inner());
            let at = self.next_sighting();
            self.between_order_and_read();
            let mac = self.neighbours.mac_of(&ip);
            if let Some(mac) = mac {
                if off_path {
                    self.put_sighting(&mut g, ip, mac, at);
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
    /// `last_seen` lock: the hook mustn't take it).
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
    /// against it ([`Self::ack_owner`]) however `last_seen` fares meanwhile (an eviction at its
    /// bound, or no room on the query path). Doesn't allocate.
    fn share_sighting(inflight: &mut Flights, ip: IpAddr, mac: Mac, at: u64) {
        inflight.each_from(&ip, |f| {
            if f.seen.is_none_or(|(_, since)| since < at) {
                f.seen = Some((mac, at));
            }
        });
    }

    /// Makes room in `last_seen` at its bound: keeps the newer half of the sightings, and every
    /// address an active IP allow lists whatever its age (the allow's device extends it on them,
    /// and an older owner left in `addr_owner` by a move the watch missed would refuse that).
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
    #[cfg(test)]
    pub(crate) fn device_keeps(&self, device: &str, ip: &IpAddr) -> bool {
        let owner = owner_of(device);
        self.owner_mac(ip)
            .is_none_or(|mac| is_disputed(&mac) || owner_of_mac(&mac) == owner)
    }

    /// Puts back the allow expiry `keys` had before a failed [`Self::grant_allow`] (`prev`: their
    /// live entries then), for every key it touched, acked or not: the shadow map takes the
    /// previous `allow_exp` (DNS grants keep theirs, one an answer added meanwhile included) and
    /// the kernel gets the expiry that results, sent after the grant's own `ensure`, so a
    /// success, a refusal and a late ack all end there. A key whose expiry has passed is deleted.
    /// The key stays unconfirmed until the restoring `ensure` is acked.
    fn undo_allow(&self, keys: &[FwKey], prev: &[Option<shadow::Entry>], owner: u64, attempted_exp: u64) {
        let mut out = Outbox::new(self);
        {
            let now = self.now_s();
            let mut sh = self.shadow();
            for (k, old) in keys.iter().zip(prev) {
                // Removed since (a revoke, an address move): its own `delete` went after ours.
                let Some(cur) = sh.get(k).copied() else {
                    continue;
                };
                // A revoke or a newer grant takes precedence over this failed request.
                if cur.allow_owner != Some(owner) || cur.allow_exp != attempted_exp {
                    continue;
                }
                // A dispute is no proof of a move ([`DISPUTED`]): the saved expiry is restored
                // as for an address with no known owner.
                let current_owner = k
                    .src
                    .and_then(|ip| self.owner_mac(&ip))
                    .filter(|mac| !is_disputed(mac))
                    .map(|mac| owner_of_mac(&mac));
                // A replacement can fail after maintenance has revoked the old device's
                // access. Its saved expiry is usable only by the address's current owner.
                let restore = old.filter(|e| current_owner.is_none_or(|o| e.allow_owner == Some(o)));
                let allow = restore.map_or(0, |e| e.allow_exp);
                let exp = cur.dns_exp.max(allow);
                if exp < cur.exp() {
                    self.note_unseeded_revocation(k.set);
                    self.undercut(k);
                }
                if exp <= now {
                    sh.remove(k);
                    self.bump_set_gen(k.set);
                    out.delete(*k);
                } else {
                    sh.set_exps(
                        k,
                        cur.dns_exp,
                        cur.dns_owner,
                        allow,
                        restore.and_then(|e| e.allow_owner),
                        now,
                    );
                    sh.unconfirm(k);
                    self.bump_set_gen(k.set);
                    if exp < cur.exp() {
                        out.ensure_shortening(&mut sh, *k, exp, now);
                    } else {
                        out.ensure(&mut sh, *k, exp, now);
                    }
                }
            }
        }
        out.finish();
        self.check_share_recovery();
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

    /// Re-times `device`'s IP allow on `keys` to `secs` from now (what is sent as for
    /// [`Self::revoke_allow`]), but only on a key `device` still holds the allow on and whose address no other device owns
    /// ([`Self::owner_mac`]), checked under the shadow lock with the write, so an address
    /// move that lands meanwhile (its cleanup takes the same lock) can't leave the new owner's
    /// key with this device's expiry (edge.md §12: allows are per device). Other keys are left
    /// as they are: their move cleanup has run or is queued behind this.
    pub fn retime_allow(&self, device: &str, keys: &[FwKey], secs: u64) {
        self.write_allow(keys, Some(secs), Some(device), true);
    }

    /// Ends `device`'s IP allow on those of `keys` whose address another device owns now
    /// ([`Self::owner_mac`]), checked under the shadow lock with the write, as a move's cleanup
    /// checks, and returns them: a key whose address is `device`'s again is left as it is, and
    /// so is one whose address is [`DISPUTED`] (no proof of a move). For a caller that picked
    /// `keys` from a snapshot of the neighbour table, which can be older.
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
            self.write_allow_in(&mut sh, &mut out, &moved, None, Some(device), false);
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
            self.write_allow_in(&mut sh, &mut out, keys, secs, device, on_its_address);
        }
        out.finish();
        self.check_share_recovery();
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
    ) {
        // With the firewall out of use the helper is sent nothing, but the shadow map still
        // takes the change: it is what the firewall reconciles to once it is in use again, and a
        // revoke it missed would put the revoked allow back then.
        let send = self.needed();
        let now = self.now_s();
        let new_allow = secs.map(|s| now + s).unwrap_or(0);
        let guard = device.map(owner_of);
        for k in keys {
            let Some(e) = sh.get(k).copied() else {
                // A re-time or revoke for a key absent from an unseeded shadow map must prevent a
                // delayed dump from adopting a stale longer kernel TTL.
                self.note_unseeded_revocation(k.set);
                continue;
            };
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
            if secs.is_none() {
                self.note_unseeded_revocation(k.set);
            }
            let old = e.exp();
            let new = e.dns_exp.max(new_allow);
            sh.set_exps(k, e.dns_exp, e.dns_owner, new_allow, e.allow_owner, now);
            self.bump_set_gen(k.set);
            if new == old {
                continue;
            }
            if new < old {
                self.note_unseeded_revocation(k.set);
                if send {
                    self.undercut(k);
                }
            }
            if new <= now {
                sh.remove(k);
                if send {
                    out.delete(*k);
                }
            } else if send {
                if new < old {
                    out.ensure_shortening(sh, *k, new, now);
                } else {
                    out.ensure(sh, *k, new, now);
                }
            }
        }
    }

    /// Asks for a replay of the stored allows ([`Self::replay_allows`]), which
    /// [`crate::bypass::Bypass::run_rechecks`] runs in turn with allow changes once clock, policy,
    /// and a fresh complete interface inventory are ready.
    pub fn request_replay(&self) {
        self.replay_due.store(true, std::sync::atomic::Ordering::SeqCst);
        self.replay_ready.notify_one();
    }

    /// Waits until a replay of the stored allows is asked for ([`Self::request_replay`]).
    pub async fn wait_replay(&self) {
        loop {
            if self.replay_due.load(std::sync::atomic::Ordering::SeqCst) {
                return;
            }
            self.replay_ready.notified().await;
        }
    }

    /// True when at least one set whose allow replay was deferred while `SEED_UNSEEDED` has
    /// transitioned out of `SEED_UNSEEDED` and needs a policy-checked replay.
    pub fn has_ready_deferred_replay(&self) -> bool {
        SetId::ALL
            .iter()
            .any(|&s| self.set_seed_state(s) != SEED_UNSEEDED && self.replay_deferred[s.index()].load(SeqCst))
    }

    #[cfg(test)]
    pub(crate) fn seed_empty_for_test(&self, set: SetId) -> bool {
        let dump = SetDump {
            incarnation: Some(1),
            entries: Vec::new(),
        };
        self.seed_entries(set, &dump, self.repairs(set))
    }

    /// Replays stored allows and requests reconciliation. Returns false if replay must wait for readiness.
    pub fn replay(&self) -> bool {
        // Claim this request only once the worker can run it synchronously. A request arriving
        // during replay stays pending for another pass, even if this pass succeeds.
        self.replay_due.store(false, std::sync::atomic::Ordering::SeqCst);
        let mut claimed_deferred = [false; 4];
        let mut any_deferred = false;
        for s in SetId::ALL {
            if self.set_seed_state(s) != SEED_UNSEEDED && self.replay_deferred[s.index()].swap(false, SeqCst)
            {
                claimed_deferred[s.index()] = true;
                any_deferred = true;
            }
        }
        if !self.replay_allows_inner(any_deferred) {
            for s in SetId::ALL {
                if claimed_deferred[s.index()] {
                    self.replay_deferred[s.index()].store(true, SeqCst);
                }
            }
            self.request_replay();
            return false;
        }
        self.reconcile_soon();
        true
    }

    /// Re-sends active IP allows from `allows.json` once the clock is synchronised, policy is
    /// active, and a fresh complete interface inventory is loaded: an ensure for each key the
    /// kernel lacks or holds for less (edge-firewall.md §3 "Seeding").
    ///
    /// Samples the wall clock and committed allow snapshot INSIDE the shadow lock so a pre-lock
    /// allow list can never reinstate an allow revoked or shortened concurrently, and skips any
    /// target not verified non-local against a fresh complete interface table. Returns false when
    /// the clock or inventory prevented a complete pass.
    pub fn replay_allows(&self) -> bool {
        self.replay_allows_inner(false)
    }

    fn replay_one_allow_key(
        &self,
        sh: &mut Shadow,
        out: &mut Outbox<'_>,
        k: FwKey,
        (owner, now, allow_exp): (u64, u64, u64),
        from_deferred_flush: bool,
    ) {
        if k.src.is_some_and(|ip| !self.holds(owner, &ip)) {
            self.note_unseeded_revocation(k.set);
            return;
        }
        if self.set_seed_state(k.set) == SEED_UNSEEDED {
            // Defer replay for an unseeded set until its first usable dump has compared
            // existing kernel rows (preventing a shorter allow from overwriting a longer DNS
            // grant), while healthy sibling sets continue replaying immediately.
            self.note_deferred_replay_waiting(k);
            return;
        }
        let existing = sh.live(&k, now).copied();
        let cur = existing.map_or(0, |e| e.exp());
        let cur_unconfirmed = existing.is_some_and(|e| e.unconfirmed && e.ext == 0);
        let was_waiting = self.take_deferred_replay_waiting(k);
        let track_deferred = from_deferred_flush || was_waiting;
        let needs_send = cur < allow_exp || (cur_unconfirmed && (cur == allow_exp || track_deferred));
        sh.upsert(k, 0, Some(allow_exp), owner, now);
        self.bump_set_gen(k.set);
        if !needs_send {
            return;
        }
        let send_exp = sh.live(&k, now).map(shadow::Entry::exp).unwrap_or(allow_exp);
        sh.unconfirm(&k);
        if self.try_begin_unseeded_replay_key(k) {
            if track_deferred {
                self.note_deferred_replay_pending(k);
            }
            out.ensure_replay(sh, k, send_exp, send_exp.saturating_sub(now), track_deferred);
        }
    }

    fn replay_one_allow(
        &self,
        sh: &mut Shadow,
        out: &mut Outbox<'_>,
        a: &crate::allows::StoredAllow,
        (now_wall, now): (Timestamp, u64),
        from_deferred_flush: bool,
    ) -> bool {
        use crate::bypass::{ExpandEligibility, expand_ip_allow_eligibility};

        if a.kind != picket_api::logs::AllowKind::Ip {
            return true;
        }
        let Some(left) = u64::try_from((a.expires_at - now_wall).as_secs())
            .ok()
            .filter(|&s| s >= 1)
        else {
            return true;
        };
        match expand_ip_allow_eligibility(&a.target, &self.interfaces) {
            ExpandEligibility::Allowed(_) => {}
            ExpandEligibility::Disallowed => return true,
            ExpandEligibility::DeferredUncertain(_) => return false,
        }
        let allow_exp = now + left;
        let owner = owner_of(&a.device);
        for k in crate::bypass::allow_keys(a) {
            self.replay_one_allow_key(sh, out, k, (owner, now, allow_exp), from_deferred_flush);
        }
        true
    }

    fn replay_allows_inner(&self, from_deferred_flush: bool) -> bool {
        let mut complete = true;
        let mut out = Outbox::new(self);
        self.before_replay_lock();
        {
            let mut sh = self.shadow();
            if !self.clock.synced() || !self.interfaces.has_fresh_complete_local_table() {
                return false;
            }
            let now_wall = Timestamp::now();
            let now = self.now_s();
            let file = self.allows.snapshot();
            for a in &file.allows {
                complete &= self.replay_one_allow(&mut sh, &mut out, a, (now_wall, now), from_deferred_flush);
            }
        }
        out.finish();
        complete
    }

    #[cfg(test)]
    fn before_replay_lock(&self) {
        let hook = self
            .before_replay_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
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
                out.delete_moved(k);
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
            self.bump_set_gen(k.set);
            out.delete_moved(k);
        } else {
            // What stays serves only `owner` now (a move, an adoption), so that device pays for
            // it within its share, or loses it when it has no room left (edge-firewall.md §2).
            if e.owner != owner && !sh.transfer_owner(&k, owner) {
                sh.remove(&k);
                self.bump_set_gen(k.set);
                out.delete_moved(k);
                return;
            }
            let dns_owner = (dns_exp > 0).then_some(owner);
            let allow_owner = e.allow_owner.filter(|_| allow_exp > 0);
            if (dns_exp, dns_owner, allow_exp, allow_owner)
                != (e.dns_exp, e.dns_owner, e.allow_exp, e.allow_owner)
            {
                sh.set_exps(&k, dns_exp, dns_owner, allow_exp, allow_owner, now);
                self.bump_set_gen(k.set);
            }
            if force || exp != e.exp() {
                sh.unconfirm(&k);
                self.bump_set_gen(k.set);
                if exp < e.exp() {
                    out.ensure_shortening(sh, k, exp, now);
                } else {
                    out.ensure(sh, k, exp, now);
                }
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
        let all_listing: Vec<crate::allows::StoredAllow> = self
            .allows
            .snapshot()
            .allows
            .iter()
            .filter(|a| a.kind == picket_api::logs::AllowKind::Ip && a.addresses.contains(&ip_text))
            .cloned()
            .collect();
        let moved_allows = {
            let mut sh = self.shadow();
            // Hold `inflight` across both `prev_seen` and `observe` so an off-path lookup cannot
            // record a prior sighting in between and let `observe` overwrite it before `seen_other`
            // sees the conflict.
            let mut inflight = self.inflight();
            let prev_seen = self
                .last_seen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&ip)
                .map(|&(m, _)| m);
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
            let (now_mac, _) = self.observe(&mut inflight, ip, true);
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
            let adopt = {
                let mut g = self
                    .addr_owner
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if g.len() > crate::neighbours::MAX_ADDRESSES && !g.contains_key(&ip) {
                    g.clear();
                }
                recorded.is_none() && g.insert(ip, mac).is_none_or(|old| old == mac)
            };
            let other_stored_owner = all_listing.iter().any(|a| a.device != owner_text);
            let seen_other = prev_seen.is_some_and(|old| old != mac);
            let adopt = adopt && !other_stored_owner && !seen_other;
            let moved_allows: Vec<crate::allows::StoredAllow> = all_listing
                .into_iter()
                .filter(|a| a.device != owner_text && crate::neighbours::parse_mac(&a.device).is_some())
                .collect();
            if !adopt || seen_other || other_stored_owner || !moved_allows.is_empty() {
                self.note_unseeded_revoked_src(if v4 { SetId::P4 } else { SetId::P6 }, ip);
            }
            let mut keys: std::collections::HashSet<FwKey> = sh.keys_from(&ip).collect();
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
            if live {
                Self::backfill_neighbour_grants(&mut sh, &mut out, ip, mac, owner, now);
            }
            moved_allows
        };
        out.finish();
        self.check_share_recovery();
        // The stored allows follow, in memory even when allows.json can't be written (retried
        // until it lands), so nothing later grants the old device's allow on this address again
        // (edge.md §12).
        if !moved_allows.is_empty() {
            self.allows.remove_address_held(&moved_allows, &ip_text);
        }
    }

    fn backfill_neighbour_grants(
        sh: &mut Shadow,
        out: &mut Outbox<'_>,
        ip: IpAddr,
        mac: Mac,
        owner: u64,
        now: u64,
    ) {
        let v4 = ip.is_ipv4();
        for (set, dst, exp) in sh.grants_of(&mac, now) {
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
            out.ensure(sh, k, exp, now);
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
        let known = self.addr_owner.lock().unwrap_or_else(|p| p.into_inner()).clone();
        let mut changed: HashMap<IpAddr, Mac> = map
            .by_ip
            .iter()
            .filter(|(ip, mac)| known.get(*ip) != Some(*mac))
            .map(|(ip, mac)| (*ip, *mac))
            .collect();
        let sh = self.shadow();
        let now = self.now_s();
        for (key, entry) in &sh.map {
            if let Some(ip) = key.src
                && let Some(mac) = map.by_ip.get(&ip)
            {
                let owner = owner_of_mac(mac);
                let adopt = known.get(&ip).is_none_or(|old| old == mac);
                if (entry.allow_exp > 0 && entry.allow_owner != Some(owner))
                    || (entry.dns_exp > now
                        && (entry.dns_owner != Some(owner)
                            || sh.dns_exp_for(key, mac, now, adopt) != entry.dns_exp))
                {
                    changed.insert(ip, *mac);
                }
            }
        }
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
        let sh_fill: [(SetId, u32); 4] = {
            let sh = self.shadow();
            [
                (SetId::P4, sh.fill(SetId::P4)),
                (SetId::P6, sh.fill(SetId::P6)),
                (SetId::G4, sh.fill(SetId::G4)),
                (SetId::G6, sh.fill(SetId::G6)),
            ]
        };
        let recent = self.full_event.lock().unwrap_or_else(|p| p.into_inner()).clone();
        let mut recovered = false;
        {
            let mut caps = self.set_capacity();
            for (s, shadow_fill) in sh_fill {
                let kernel = sets_.iter().find(|x| x.name == s.name());
                let st = &mut caps[s.index()];
                if let Some(k) = kernel
                    && k.max > 0
                {
                    st.last_max = k.max;
                }
                let max_u64 = kernel
                    .map(|k| k.max)
                    .filter(|m| *m > 0)
                    .or_else(|| (st.last_max > 0).then_some(st.last_max))
                    .unwrap_or(u64::from(sets::MAXELEM));
                let max = max_u64 as f64;
                let used_u64 = kernel.map(|k| k.entries).unwrap_or(0).max(u64::from(shadow_fill));
                let used = used_u64 as f64;
                let event_recent = recent
                    .get(&s)
                    .is_some_and(|t| t.elapsed() < Duration::from_secs(60));
                if used >= FULL_AT * max {
                    st.blocked = true;
                    st.low_blocked_used = None;
                    st.recovered_at_used = None;
                    self.conditions
                        .set(condition_kind::FW_SET_FULL, Some(s.name()), None);
                } else {
                    if used < FULL_CLEAR * max && !event_recent {
                        self.conditions.clear(condition_kind::FW_SET_FULL, Some(s.name()));
                    }
                    if st.blocked && kernel.is_some() {
                        let now_has_room = match st.low_blocked_used {
                            Some(prev) => used_u64 < prev,
                            None => used < FULL_CLEAR * max,
                        };
                        if now_has_room {
                            st.blocked = false;
                            st.low_blocked_used = None;
                            st.recovered_at_used = Some(used_u64);
                            recovered = true;
                        }
                    }
                }
            }
        }
        if recovered && self.helper_grant_ready() {
            self.bump_helper_ready();
        }
        self.check_share_recovery();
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
                    self.note_set_capacity_blocked(id, None);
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
                let ops: Vec<BulkOp> = {
                    let mut sh = self.shadow();
                    let now = self.now_s();
                    self.note_repaired_incarnations(&r.set_incarnations);
                    let mut v = Vec::new();
                    for s in &recreated {
                        // Under the map's lock, as an ack is taken ([`Self::complete`]): an
                        // `ensure` queued before this may have gone into the set that is gone.
                        self.repairs[s.index()].fetch_add(1, SeqCst);
                        self.bump_set_gen(*s);
                        for (k, _) in sh.live_keys(*s, now) {
                            sh.unconfirm(&k);
                            v.push(BulkOp::Ensure(k));
                        }
                    }
                    v
                };
                {
                    let mut caps = self.set_capacity();
                    for s in &recreated {
                        caps[s.index()].blocked = false;
                        caps[s.index()].low_blocked_used = None;
                        caps[s.index()].recovered_at_used = None;
                    }
                }
                // A connected helper that returned `no_set` and then recreated the timed set
                // without reconnecting does not restore rolled-back deferred allow grants via
                // `send_bulk`; wake deferred retries once here.
                if self.helper_grant_ready() {
                    self.bump_helper_ready();
                }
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

    fn check_dump_page_incarnation(&self, set: SetId, page_inc: &mut Option<u64>, seen: Option<u64>) -> bool {
        let Some(inc) = seen else {
            return true;
        };
        if inc < self.known_incarnation(set) {
            return false;
        }
        if let Some(prev) = *page_inc {
            return prev == inc;
        }
        *page_inc = Some(inc);
        true
    }

    fn dump_page_lag_ms(sampled_at_ms: Option<u64>, recv_mono_ms: u64) -> u64 {
        match sampled_at_ms {
            Some(s_ms) => recv_mono_ms.saturating_sub(s_ms.min(recv_mono_ms)),
            None => 0,
        }
    }

    fn append_dump_entries(
        set: SetId,
        r: &DumpResponse,
        recv_edge_ms: u64,
        lag_ms: u64,
        out: &mut Vec<(FwKey, KernelExpiry)>,
    ) {
        let fam_ok = |a: &IpAddr| a.is_ipv4() == matches!(set, SetId::P4 | SetId::G4);
        for e in r.entries.iter().take(MAX_DUMP_LIMIT as usize) {
            let ok =
                fam_ok(&e.dst) && (set.is_pair() == e.src.is_some()) && e.src.as_ref().is_none_or(fam_ok);
            if ok && out.len() < 4 * sets::MAXELEM as usize {
                out.push((
                    FwKey {
                        set,
                        src: e.src.map(|s| s.to_canonical()),
                        dst: e.dst.to_canonical(),
                    },
                    KernelExpiry::from_dump_ms(recv_edge_ms, lag_ms, e.timeout_s),
                ));
            }
        }
    }

    fn validate_dump_incarnation(
        &self,
        set: SetId,
        page_inc: &mut Option<u64>,
        seen: Option<u64>,
        can_retry: bool,
    ) -> Result<bool, ConnError> {
        if self.check_dump_page_incarnation(set, page_inc, seen) {
            return Ok(true);
        }
        if can_retry {
            return Ok(false);
        }
        Err(ConnError::Helper {
            code: error_code::CURSOR_EXPIRED.into(),
            message: "set incarnation changed during dump".into(),
            set_incarnation: None,
        })
    }

    async fn dump_set_once(
        &self,
        c: &mut Conn,
        set: SetId,
        on_event: &mut (impl FnMut(Frame) + Send),
        can_retry: bool,
    ) -> Result<Option<SetDump>, ConnError> {
        let mut out: Vec<(FwKey, KernelExpiry)> = Vec::new();
        let mut cursor: Option<String> = None;
        let mut page_inc: Option<u64> = None;
        loop {
            let req = DumpRequest {
                set: set.name().to_owned(),
                cursor: cursor.clone(),
                limit: MAX_DUMP_LIMIT,
            };
            let r: Result<DumpResponse, ConnError> = c
                .request(kind::DUMP, &req, self.tuning.request_timeout, on_event)
                .await;
            let r = match r {
                Ok(r) => r,
                Err(ConnError::Helper { code, .. }) if code == error_code::CURSOR_EXPIRED && can_retry => {
                    return Ok(None);
                }
                Err(ConnError::Helper {
                    code,
                    set_incarnation,
                    ..
                }) if code == error_code::NO_SET => {
                    return Ok(self
                        .validate_dump_incarnation(set, &mut page_inc, set_incarnation, can_retry)?
                        .then_some(SetDump {
                            entries: vec![],
                            incarnation: page_inc,
                        }));
                }
                Err(e) => return Err(e),
            };
            if !self.validate_dump_incarnation(set, &mut page_inc, r.set_incarnation, can_retry)? {
                return Ok(None);
            }
            let elapsed = self.mono_elapsed();
            let recv_edge_ms = 1000u64.saturating_add(picket_api::duration::as_millis_u64(elapsed));
            let recv_mono_ms = picket_api::duration::as_millis_u64(self.base_mono.saturating_add(elapsed));
            let lag_ms = Self::dump_page_lag_ms(r.sampled_at_ms, recv_mono_ms);
            Self::append_dump_entries(set, &r, recv_edge_ms, lag_ms, &mut out);
            match r.next_cursor {
                Some(n) if n.len() <= 256 => cursor = Some(n),
                _ => {
                    return Ok(Some(SetDump {
                        entries: out,
                        incarnation: page_inc,
                    }));
                }
            }
        }
    }

    /// Dumps one timed set, page by page, allowing up to three attempts on cursor expiry or
    /// set-incarnation change.
    ///
    /// When the helper reports `sampled_at_ms` in the shared host `CLOCK_MONOTONIC` domain, each
    /// page's finite `timeout_s` values are anchored to the true helper sample instant (clamped at
    /// receipt time so transport delays age deadlines faithfully and skewed timestamps can never
    /// inflate them). Older helpers omitting `sampled_at_ms` fall back to page receipt time.
    async fn dump_set(self: &Arc<Self>, c: &mut Conn, set: SetId) -> Result<SetDump, ConnError> {
        let me = Arc::clone(self);
        let mut on_event = move |f: Frame| me.handle_event(f);
        for attempt in 1..=3 {
            if let Some(dump) = self.dump_set_once(c, set, &mut on_event, attempt < 3).await? {
                return Ok(dump);
            }
        }
        Err(ConnError::Helper {
            code: error_code::CURSOR_EXPIRED.into(),
            message: "dump exhausted retries".into(),
            set_incarnation: None,
        })
    }

    fn set_seed_state(&self, set: SetId) -> u8 {
        self.seeded_sets[set.index()].load(SeqCst)
    }

    fn set_seeded(&self, set: SetId) -> bool {
        self.set_seed_state(set) == SEED_READY
    }

    /// Retains revocation authority on an unseeded timed set so a later delayed dump cannot
    /// re-import a surviving kernel row as a DNS grant before the first clean comparison.
    fn note_unseeded_revocation(&self, set: SetId) {
        self.bump_set_gen(set);
        self.seeded_sets[set.index()]
            .compare_exchange(SEED_UNSEEDED, SEED_REVOKED_UNSEEDED, SeqCst, SeqCst)
            .ok();
    }

    /// Notes a moved source address on an unseeded pair set without blocking adoption of unrelated
    /// sources on the first dump; falls back to set-wide revocation past [`MAX_UNSEEDED_REVOKED_SRCS`].
    fn note_unseeded_revoked_src(&self, set: SetId, ip: IpAddr) {
        self.bump_set_gen(set);
        if self.set_seed_state(set) != SEED_UNSEEDED {
            return;
        }
        let mut srcs = self.unseeded_revoked_srcs[set.index()]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if srcs.contains(&ip) {
            return;
        }
        if srcs.len() >= MAX_UNSEEDED_REVOKED_SRCS {
            drop(srcs);
            self.note_unseeded_revocation(set);
            return;
        }
        srcs.insert(ip);
    }

    fn note_unseeded_delete_revocation(&self, key: FwKey, scoped_src: bool) {
        if scoped_src && let Some(src) = key.src {
            self.note_unseeded_revoked_src(key.set, src);
        } else {
            self.note_unseeded_revocation(key.set);
        }
    }

    fn note_deferred_replay_waiting(&self, key: FwKey) {
        self.replay_deferred[key.set.index()].store(true, SeqCst);
        let mut waiting = self.deferred_replay_waiting[key.set.index()]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if waiting.len() < MAX_UNSEEDED_REVOKED_SRCS {
            waiting.insert(key);
        }
    }

    fn take_deferred_replay_waiting(&self, key: FwKey) -> bool {
        self.deferred_replay_waiting[key.set.index()]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&key)
    }

    #[cfg(test)]
    fn is_unseeded_revoked_src(&self, set: SetId, ip: IpAddr) -> bool {
        self.unseeded_revoked_srcs[set.index()]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&ip)
    }

    /// Reserves bounded replay provenance for `key` while its timed set is still `SEED_UNSEEDED`.
    /// When the cap ([`MAX_UNSEEDED_REVOKED_SRCS`]) is full for a new key, returns `false` and
    /// sets `replay_deferred[set]` so the excess allow is replayed after the set leaves
    /// `SEED_UNSEEDED` instead of revoking set-wide adoption and deleting unrelated cached DNS rows.
    fn try_begin_unseeded_replay_key(&self, key: FwKey) -> bool {
        if self.set_seed_state(key.set) != SEED_UNSEEDED {
            return true;
        }
        let mut keys = self.unseeded_replayed_keys[key.set.index()]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(prov) = keys.get_mut(&key) {
            prov.pending = prov.pending.saturating_add(1);
            return true;
        }
        if keys.len() >= MAX_UNSEEDED_REVOKED_SRCS {
            drop(keys);
            self.note_deferred_replay_waiting(key);
            return false;
        }
        keys.insert(
            key,
            ReplayProvenance {
                pending: 1,
                may_have_applied: false,
            },
        );
        true
    }

    /// Settles one in-flight unseeded replay `Ensure` op. Definite pre-dispatch/kernel refusals,
    /// local expiry skips, and unsent queue drops pass `may_have_applied = false` and clear the
    /// key from `unseeded_replayed_keys` once no other replay is pending and none may have applied.
    fn finish_unseeded_replay_key(&self, key: FwKey, may_have_applied: bool) {
        let mut keys = self.unseeded_replayed_keys[key.set.index()]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(prov) = keys.get_mut(&key) else {
            return;
        };
        prov.pending = prov.pending.saturating_sub(1);
        prov.may_have_applied |= may_have_applied;
        if prov.pending == 0 && !prov.may_have_applied {
            keys.remove(&key);
        }
    }

    fn note_deferred_replay_pending(&self, key: FwKey) {
        self.deferred_replay_pending[key.set.index()]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key);
    }

    fn clear_deferred_replay_key(&self, key: FwKey) {
        self.deferred_replay_pending[key.set.index()]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&key);
    }

    fn settle_deferred_replay_key(
        &self,
        key: FwKey,
        was_deferred_replay: bool,
        acked: bool,
        still_live: bool,
    ) {
        if acked || !still_live {
            self.clear_deferred_replay_key(key);
        } else if was_deferred_replay {
            self.note_deferred_replay_pending(key);
            self.fast_reconcile_needed.store(true, Relaxed);
        }
    }

    fn kernel_confirms_deferred_key(
        kernel: &HashMap<FwKey, KernelExpiry>,
        k: &FwKey,
        exp: u64,
        now_ms: u64,
        d: &Diff,
    ) -> bool {
        if d.short.contains(k) || d.deletes.contains(k) || d.shortenings.iter().any(|(sk, _)| sk == k) {
            return false;
        }
        let Some(&KernelExpiry::FiniteMs(exp_ms)) = kernel.get(k) else {
            return false;
        };
        let Some(rem_s) = KernelExpiry::remaining_s(exp_ms, now_ms) else {
            return false;
        };
        let now = now_ms / 1000;
        let k_exp = now.saturating_add(rem_s);
        // Never use downward RECONCILE_SLACK to confirm a longer shadow lifetime: confirmation
        // requires the kernel row to cover at least the full shadow deadline `exp`.
        k_exp >= exp && k_exp <= exp.saturating_add(RECONCILE_SLACK)
    }

    fn kernel_short_within_slack(
        kernel: &HashMap<FwKey, KernelExpiry>,
        k: &FwKey,
        exp: u64,
        now_ms: u64,
        d: &Diff,
    ) -> bool {
        if d.short.contains(k) || d.deletes.contains(k) || d.shortenings.iter().any(|(sk, _)| sk == k) {
            return false;
        }
        match kernel.get(k) {
            Some(&KernelExpiry::FiniteMs(exp_ms)) => {
                let now = now_ms / 1000;
                let k_exp =
                    KernelExpiry::remaining_s(exp_ms, now_ms).map_or(0, |rem_s| now.saturating_add(rem_s));
                k_exp < exp
            }
            None => true,
            Some(KernelExpiry::Permanent) => false,
        }
    }

    fn prune_one_deferred_replay_set(
        &self,
        s: SetId,
        sh: &mut Shadow,
        dumps: &ReconcileDumps,
        d: &mut Diff,
        now_ms: u64,
    ) -> bool {
        let mut set = self.deferred_replay_pending[s.index()]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if set.is_empty() {
            return false;
        }
        let now = now_ms / 1000;
        // `!d.skipped_incomplete[s] && pending_fast_count(s) == 0` guarantees zero outstanding fast
        // or bulk operations before, during, or after the dump and zero intervening shadow writes.
        // Any remaining non-zero `Entry::ext` on a confirmed key is therefore a completed-but-
        // unacked tag (e.g., lost ACK on disconnect) and settles together with confirmation.
        let clean_kernel: Option<HashMap<FwKey, KernelExpiry>> = (!d.skipped_incomplete[s.index()]
            && self.pending_fast_count(s) == 0)
            .then(|| {
                dumps
                    .kernel
                    .iter()
                    .find(|(ks, _)| *ks == s)
                    .map(|(_, entries)| entries.iter().copied().collect())
            })
            .flatten();
        let mut confirmed = Vec::new();
        let mut refill_short = Vec::new();
        set.retain(|k| {
            let Some(e) = sh.live(k, now).copied() else {
                return false;
            };
            if !e.unconfirmed {
                return false;
            }
            if let Some(km) = clean_kernel.as_ref() {
                if Self::kernel_confirms_deferred_key(km, k, e.exp(), now_ms, d) {
                    confirmed.push(*k);
                    return false;
                }
                if Self::kernel_short_within_slack(km, k, e.exp(), now_ms, d) {
                    refill_short.push(*k);
                }
            }
            true
        });
        for k in confirmed {
            sh.settle_from_verified_dump(&k);
        }
        for k in refill_short {
            d.short.push(k);
        }
        !set.is_empty()
    }

    fn prune_deferred_replay_pending(
        &self,
        sh: &mut Shadow,
        dumps: &ReconcileDumps,
        d: &mut Diff,
        now_ms: u64,
        retry: &mut Vec<SetId>,
    ) {
        for s in SetId::ALL {
            if self.prune_one_deferred_replay_set(s, sh, dumps, d, now_ms) && !retry.contains(&s) {
                retry.push(s);
            }
        }
    }

    /// Requests a policy-checked replay through [`crate::bypass::Bypass::run_rechecks`] once any
    /// set with deferred allows leaves `SEED_UNSEEDED`. Never submits `Ensure` directly from the
    /// firewall control task so active policy changes (e.g., disabling IP allows) are enforced
    /// before any deferred allow is installed.
    fn flush_deferred_replays(&self) {
        if self.has_ready_deferred_replay() {
            self.request_replay();
        }
    }

    fn mark_set_seeded(&self, set: SetId) {
        self.unseeded_revoked_srcs[set.index()]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        self.unseeded_revoked_keys[set.index()]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        self.unseeded_replayed_keys[set.index()]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        self.seeded_sets[set.index()].store(SEED_READY, SeqCst);
        if SetId::ALL.iter().all(|&s| self.set_seeded(s)) && !self.seeded.load(Relaxed) {
            if self.helper_grant_ready() {
                self.bump_helper_ready();
            }
            self.seeded.store(true, std::sync::atomic::Ordering::Release);
            self.seed_done.notify_waiters();
        }
    }

    fn start_allow_replay(self: &Arc<Self>) {
        if !self.allow_replay_started.swap(true, Relaxed) {
            let me = Arc::clone(self);
            tokio::spawn(async move {
                while !me.clock.synced() {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
                me.request_replay();
                me.reconcile_soon();
            });
        }
    }

    /// Snapshot of stored IP allow owners indexed by canonical source address (read outside locks).
    fn stored_allow_owners_by_ip(&self) -> HashMap<IpAddr, Vec<u64>> {
        let mut by_ip: HashMap<IpAddr, Vec<u64>> = HashMap::new();
        let snap = self.allows.snapshot();
        for a in &snap.allows {
            if a.kind != picket_api::logs::AllowKind::Ip {
                continue;
            }
            let owner = owner_of(&a.device);
            for raw in &a.addresses {
                let Ok(ip) = raw.parse::<IpAddr>() else {
                    continue;
                };
                let owners = by_ip.entry(ip.to_canonical()).or_default();
                if !owners.contains(&owner) {
                    owners.push(owner);
                }
            }
        }
        by_ip
    }

    fn has_conflicting_flight(inf: &Flights, src: &IpAddr, expected: Option<u64>) -> bool {
        inf.by_src.get(src).is_some_and(|keys| {
            keys.iter().any(|k| {
                inf.get(k).is_some_and(|f| {
                    f.revoked
                        || match expected {
                            Some(owner) => f.dns_owner.is_some_and(|o| o != owner),
                            None => f.dns_owner.is_some(),
                        }
                })
            })
        })
    }

    fn has_conflicting_shadow_owner(sh: &Shadow, src: &IpAddr, expected: Option<u64>, now: u64) -> bool {
        sh.keys_from(src).any(|k| {
            sh.live(&k, now).is_some_and(|e| match expected {
                Some(owner) => {
                    (e.dns_exp > now && e.dns_owner.is_some_and(|o| o != owner))
                        || (e.allow_exp > now && e.allow_owner.is_some_and(|o| o != owner))
                }
                None => e.dns_exp > now && e.dns_owner.is_some(),
            })
        })
    }

    /// Synchronized ownership check for a pair source address during `seed_entries`, held under
    /// `(shadow, inflight)`. Returns `Err(())` when ownership is disputed or conflicts with prior
    /// sightings, watch records, committed stored allows, shadow owners, or active flights.
    fn resolve_seed_pair_owner(
        &self,
        sh: &Shadow,
        inf: &mut Flights,
        src: IpAddr,
        now: u64,
        stored_owners: &HashMap<IpAddr, Vec<u64>>,
    ) -> Result<Option<Mac>, ()> {
        let prev_seen = self
            .last_seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&src)
            .map(|&(m, _)| m);
        let (live_mac, _) = self.observe(inf, src, true);
        let departed = live_mac
            .is_none()
            .then(|| self.neighbours.departed(&src))
            .flatten();
        let recorded = (live_mac.is_none() && departed.is_none())
            .then(|| self.last_owner(&src))
            .flatten();
        let mac = live_mac.or(departed).or(recorded);
        if mac.is_some_and(|m| is_disputed(&m)) {
            return Err(());
        }
        let watch_owner = self
            .addr_owner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&src)
            .copied();
        let Some(m) = mac else {
            let multi_stored = stored_owners.get(&src).is_some_and(|owners| owners.len() > 1);
            if multi_stored
                || Self::has_conflicting_flight(inf, &src, None)
                || Self::has_conflicting_shadow_owner(sh, &src, None, now)
            {
                return Err(());
            }
            return Ok(None);
        };
        let owner = owner_of_mac(&m);
        let stored_conflict = stored_owners
            .get(&src)
            .is_some_and(|owners| owners.iter().any(|&o| o != owner));
        if prev_seen.is_some_and(|old| old != m)
            || watch_owner.is_some_and(|old| old != m)
            || stored_conflict
            || Self::has_conflicting_flight(inf, &src, Some(owner))
            || Self::has_conflicting_shadow_owner(sh, &src, Some(owner), now)
        {
            return Err(());
        }
        Ok(Some(m))
    }

    /// Attempts to adopt one dumped entry into `sh`. Distinguishes rows skipped only because an
    /// unsettled replay op is still queued (`SeedRow::PendingReplay`) from rows that require
    /// authoritative revocation/cleanup (`SeedRow::DeferRevoke`), so a locally skipped or
    /// definitely refused replay never causes deletion of a pre-existing cached DNS row.
    fn seed_one_entry(&self, ctx: &mut SeedCtx<'_>, k: FwKey, expiry: KernelExpiry) -> SeedRow {
        let exp_ms = match expiry {
            KernelExpiry::Permanent => return SeedRow::DeferRevoke, // permanent: not Picket's; reconcile removes/overwrites it
            KernelExpiry::FiniteMs(ms) => ms,
        };
        if ctx.inf.contains_key(&k) {
            return SeedRow::DeferRevoke;
        }
        if k.src.is_some_and(|src| ctx.revoked_srcs.contains(&src)) || ctx.revoked_keys.contains(&k) {
            return SeedRow::DeferRevoke;
        }
        // Consult replay provenance BEFORE treating an unconfirmed shadow entry as authoritative:
        // `replay_one_allow` writes an unconfirmed allow-only shadow entry before queuing its op,
        // so while that replay has not yet been sent (`!prov.may_have_applied`), a dump row for
        // the same key must defer seeding without revoking the set or deleting a cached DNS row.
        if let Some(prov) = ctx.replayed_keys.get(&k) {
            return if prov.may_have_applied || ctx.sh.get(&k).is_some_and(|e| e.dns_exp > 0) {
                SeedRow::DeferRevoke
            } else {
                SeedRow::PendingReplay
            };
        }
        // An answer's `ensure` or allow mutation touched this key while the dump was out: keep
        // the shadow map's state, and defer readiness if the entry is expired/unconfirmed/ext.
        if let Some(e) = ctx.sh.get(&k) {
            return if e.exp() <= ctx.now || e.unconfirmed || e.ext != 0 {
                SeedRow::DeferRevoke
            } else {
                SeedRow::Adopted
            };
        }
        if ctx.pending_keys.contains_key(&k) {
            return SeedRow::DeferRevoke;
        }
        let Some(rem_s) = KernelExpiry::remaining_s(exp_ms, ctx.now_ms) else {
            // Finite row naturally elapsed between helper sampling and seeding: do not adopt or
            // fabricate extra lifetime.
            return SeedRow::Adopted;
        };
        let mac = match k.src {
            Some(src) => {
                let res = *ctx.resolved_srcs.entry(src).or_insert_with(|| {
                    self.resolve_seed_pair_owner(ctx.sh, ctx.inf, src, ctx.now, ctx.stored_owners)
                });
                match res {
                    Ok(mac) => mac,
                    Err(()) => return SeedRow::DeferRevoke,
                }
            }
            None => None,
        };
        let exp = ctx.now.saturating_add(rem_s.min(ctx.cap));
        let owner_text = k.src.map(|s| s.to_string()).unwrap_or_default();
        let owner = match mac {
            Some(m) => {
                ctx.sh.grant(m, k.set, k.dst, exp);
                owner_of_mac(&m)
            }
            None => owner_of(&owner_text),
        };
        let dns_owner = mac.map(|_| owner);
        ctx.sh.upsert_dns(k, exp, owner, dns_owner, ctx.now);
        // Not changed by the edge: the reconcile right after seeding compares it, so
        // kernel entries over the cap are trimmed then (edge-firewall.md §3 Seeding).
        ctx.sh.mark_seeded(&k);
        SeedRow::Adopted
    }

    /// Seeds one timed set into the shadow map from its dumped entries and marks it ready.
    /// Re-checks `SEED_UNSEEDED`, `repairs`, and set incarnation under `(shadow, inflight)` so
    /// revocations, set recreations, pending fast ops, or conflicting committed owners observed
    /// before neighbour notifications prevent unsafe adoption atomically and defer readiness until
    /// a clean complete reconcile passes.
    fn seed_entries(&self, set: SetId, dump: &SetDump, repairs_before: u32) -> bool {
        let cap = self.view.load().cap_s.max(1);
        let stored_owners = if set.is_pair() && !dump.entries.is_empty() {
            self.stored_allow_owners_by_ip()
        } else {
            HashMap::new()
        };
        let ready = self.seed_entries_locked(set, dump, repairs_before, cap, &stored_owners);
        self.flush_deferred_replays();
        ready
    }

    fn insert_unseeded_revoked_keys(
        revoked_keys: &mut std::collections::HashSet<FwKey>,
        row_revokes: Vec<FwKey>,
    ) -> bool {
        for k in row_revokes {
            if revoked_keys.contains(&k) {
                continue;
            }
            if revoked_keys.len() >= MAX_UNSEEDED_REVOKED_SRCS {
                return true;
            }
            revoked_keys.insert(k);
        }
        false
    }

    fn seed_entries_locked(
        &self,
        set: SetId,
        dump: &SetDump,
        repairs_before: u32,
        cap: u64,
        stored_owners: &HashMap<IpAddr, Vec<u64>>,
    ) -> bool {
        let mut sh = self.shadow();
        let mut inf = self.inflight();
        if self.set_seed_state(set) != SEED_UNSEEDED {
            return false;
        }
        let known_inc = self.known_incarnation(set);
        let stale_inc = dump.incarnation.is_some_and(|inc| inc < known_inc);
        let recreated_since = dump
            .incarnation
            .is_some_and(|inc| known_inc > 0 && inc > known_inc);
        if let Some(inc) = dump.incarnation {
            self.note_incarnation(set, inc);
        }
        if self.repairs(set) != repairs_before || stale_inc {
            self.note_unseeded_revocation(set);
            return false;
        }
        let now_ms = self.now_ms();
        let now = now_ms / 1000;
        let pending_keys = self.set_activity[set.index()]
            .pending_keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let revoked_srcs = self.unseeded_revoked_srcs[set.index()]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut revoked_keys = self.unseeded_revoked_keys[set.index()]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let replayed_keys = self.unseeded_replayed_keys[set.index()]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let has_non_replay_pending = pending_keys.keys().any(|k| {
            !replayed_keys
                .get(k)
                .is_some_and(|p| p.pending > 0 && !p.may_have_applied)
        });
        let set_wide_revoke = has_non_replay_pending
            || inf.keys().any(|k| k.set == set)
            || (recreated_since && sh.map.iter().any(|(k, e)| k.set == set && e.exp() > now));
        let mut pending_replay_only = self.pending_fast_count(set) > 0;
        let mut row_revokes = Vec::new();
        let mut resolved_srcs: HashMap<IpAddr, Result<Option<Mac>, ()>> = HashMap::new();
        let mut ctx = SeedCtx {
            sh: &mut sh,
            inf: &mut inf,
            pending_keys: &pending_keys,
            revoked_srcs: &revoked_srcs,
            revoked_keys: &revoked_keys,
            replayed_keys: &replayed_keys,
            stored_owners,
            resolved_srcs: &mut resolved_srcs,
            now,
            now_ms,
            cap,
        };
        for &(k, expiry) in &dump.entries {
            match self.seed_one_entry(&mut ctx, k, expiry) {
                SeedRow::Adopted => {}
                SeedRow::PendingReplay => pending_replay_only = true,
                SeedRow::DeferRevoke => row_revokes.push(k),
            }
        }
        let key_cap_overflow = Self::insert_unseeded_revoked_keys(&mut revoked_keys, row_revokes);
        let has_row_revokes = !revoked_keys.is_empty() || !revoked_srcs.is_empty();
        drop(replayed_keys);
        drop(revoked_keys);
        drop(revoked_srcs);
        drop(pending_keys);
        if set_wide_revoke || key_cap_overflow {
            self.note_unseeded_revocation(set);
            return false;
        }
        if pending_replay_only {
            self.reconcile_deferred[set.index()].store(true, Relaxed);
            return false;
        }
        if has_row_revokes {
            self.note_unseeded_revocation(set);
            return false;
        }
        self.mark_set_seeded(set);
        true
    }

    fn update_drift_condition(&self, d: &Diff, failed_sets: &[SetId], full_pass: bool) {
        if !failed_sets.is_empty() {
            let names: Vec<&'static str> = failed_sets.iter().map(|s| s.name()).collect();
            self.conditions.set(
                condition_kind::FW_DRIFT,
                None,
                Some(serde_json::json!({
                    "missing": d.missing,
                    "unknown": d.unknown,
                    "longer": d.longer,
                    "failed_sets": names,
                })),
            );
        } else if d.missing + d.unknown + d.longer > 0 {
            self.conditions.set(
                condition_kind::FW_DRIFT,
                None,
                Some(serde_json::json!({"missing": d.missing, "unknown": d.unknown, "longer": d.longer})),
            );
        } else if full_pass && SetId::ALL.iter().all(|&s| self.set_seeded(s)) {
            self.conditions.clear(condition_kind::FW_DRIFT, None);
        }
    }

    /// Seeds the shadow map from a dump (edge-firewall.md §3 "Seeding from dump").
    ///
    /// Isolates per-set helper errors (`ConnError::Helper`) so healthy timed sets seed and stay
    /// usable without tearing down the control session, while returning the failed sets so they
    /// remain visibly unseeded/drifted and are retried with bounded backoff. Sets that already
    /// experienced a local revocation while unseeded (`SEED_REVOKED_UNSEEDED`) skip adoption and
    /// are reconciled authoritatively instead.
    async fn seed(self: &Arc<Self>, c: &mut Conn) -> Result<Vec<SetId>, ConnError> {
        let mut failed_sets = Vec::new();
        for s in SetId::ALL {
            if self.set_seed_state(s) != SEED_UNSEEDED {
                continue;
            }
            let repairs_before = self.repairs(s);
            match self.dump_set(c, s).await {
                Ok(dump) => {
                    self.seed_entries(s, &dump, repairs_before);
                }
                Err(ConnError::Helper { code, message, .. }) => {
                    tracing::warn!(
                        set = s.name(),
                        code = %code,
                        reason = %message,
                        "helper refused dump during seed; isolating set"
                    );
                    failed_sets.push(s);
                }
                Err(e) => return Err(e),
            }
        }
        if !failed_sets.is_empty() {
            self.update_drift_condition(&Diff::default(), &failed_sets, false);
        }
        Ok(failed_sets)
    }

    fn settle_revoked_sets(
        &self,
        awaiting_clean: &[SetId],
        gen_before: &[u64; 4],
        d: &Diff,
    ) -> ([bool; 4], Vec<SetId>) {
        let mut verify_clean_after = [false; 4];
        let mut deferred_incomplete = Vec::new();
        for &s in awaiting_clean {
            let has_drift = d.deletes.iter().any(|k| k.set == s) || d.ensures.iter().any(|(k, _)| k.set == s);
            let incomplete = d.skipped_incomplete[s.index()]
                || self.pending_fast_count(s) > 0
                || self.reconcile_bulk_active[s.index()].load(SeqCst)
                || self.set_gen(s) != gen_before[s.index()];
            if has_drift {
                verify_clean_after[s.index()] = true;
                deferred_incomplete.push(s);
            } else if incomplete {
                self.reconcile_deferred[s.index()].store(true, Relaxed);
                deferred_incomplete.push(s);
            } else {
                self.reconcile_deferred[s.index()].store(false, Relaxed);
                self.mark_set_seeded(s);
            }
        }
        (verify_clean_after, deferred_incomplete)
    }

    async fn collect_reconcile_sets(
        self: &Arc<Self>,
        c: &mut Conn,
        sets: &[SetId],
    ) -> Result<ReconcileDumps, ConnError> {
        let mut out = ReconcileDumps::default();
        for &s in sets {
            if self.reconcile_bulk_active[s.index()].load(SeqCst) {
                out.busy_sets.push(s);
                continue;
            }
            let repairs_before = self.repairs(s);
            match self.dump_set(c, s).await {
                Ok(dump) => {
                    if self.set_seed_state(s) == SEED_UNSEEDED {
                        self.seed_entries(s, &dump, repairs_before);
                    }
                    if self.set_seed_state(s) == SEED_UNSEEDED {
                        // Unsettled pending replays deferred initial seeding without revoking the
                        // set; retry once they settle rather than deleting skipped cached DNS rows.
                        out.busy_sets.push(s);
                        continue;
                    }
                    if self.set_seed_state(s) == SEED_REVOKED_UNSEEDED {
                        out.awaiting_clean.push(s);
                    }
                    out.incarnations[s.index()] = dump.incarnation;
                    out.repairs_before[s.index()] = repairs_before;
                    out.kernel.push((s, dump.entries));
                }
                Err(ConnError::Helper { code, message, .. }) => {
                    tracing::warn!(
                        set = s.name(),
                        code = %code,
                        reason = %message,
                        "helper refused dump during reconcile; isolating set"
                    );
                    out.failed_sets.push(s);
                }
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }

    fn check_reconcile_incarnations(&self, dumps: &ReconcileDumps) -> [bool; 4] {
        let mut stale = [false; 4];
        for (s, _) in &dumps.kernel {
            let idx = s.index();
            let dumped_inc = dumps.incarnations[idx];
            let known_inc = self.known_incarnation(*s);
            let is_stale = dumped_inc.is_some_and(|inc| inc < known_inc)
                || self.repairs(*s) != dumps.repairs_before[idx];
            if let Some(inc) = dumped_inc {
                self.note_incarnation(*s, inc);
            }
            stale[idx] = is_stale;
        }
        stale
    }

    fn mark_incomplete_sets(
        &self,
        d: &mut Diff,
        stale_sets: &[bool; 4],
        pending_before: &[bool; 4],
        gen_before: &[u64; 4],
    ) {
        for s in SetId::ALL {
            if stale_sets[s.index()]
                || pending_before[s.index()]
                || self.pending_fast_count(s) > 0
                || self.reconcile_bulk_active[s.index()].load(SeqCst)
                || self.set_gen(s) != gen_before[s.index()]
            {
                d.skipped_incomplete[s.index()] = true;
            }
        }
    }

    fn merge_retry_sets(
        mut failed: Vec<SetId>,
        busy: Vec<SetId>,
        deferred: Vec<SetId>,
        stale_sets: &[bool; 4],
    ) -> Vec<SetId> {
        for s in busy.into_iter().chain(deferred) {
            if !failed.contains(&s) {
                failed.push(s);
            }
        }
        for s in SetId::ALL {
            if stale_sets[s.index()] && !failed.contains(&s) {
                failed.push(s);
            }
        }
        failed
    }

    fn spawn_reconcile_bulk(self: &Arc<Self>, d: &Diff, verify_clean: [bool; 4]) {
        for s in SetId::ALL {
            let mut set_ops: Vec<BulkOp> = d
                .deletes
                .iter()
                .filter(|k| k.set == s)
                .copied()
                .map(BulkOp::Delete)
                .collect();
            set_ops.extend(
                d.shortenings
                    .iter()
                    .filter(|(k, _)| k.set == s)
                    .map(|&(key, max_exp)| BulkOp::Shorten { key, max_exp }),
            );
            set_ops.extend(d.short.iter().filter(|k| k.set == s).copied().map(BulkOp::Ensure));
            if set_ops.is_empty() {
                continue;
            }
            if self.reconcile_bulk_active[s.index()]
                .compare_exchange(false, true, SeqCst, SeqCst)
                .is_err()
            {
                continue;
            }
            let me = Arc::clone(self);
            let verify = verify_clean[s.index()];
            tokio::spawn(async move {
                let guard = ReconcileBulkGuard(Arc::clone(&me), s);
                let failed = me.send_bulk(set_ops).await;
                drop(guard);
                if verify && failed == 0 {
                    me.reconcile_soon();
                }
            });
        }
    }

    /// One reconcile pass over `sets` (edge-firewall.md §3 "Reconcile").
    ///
    /// Isolates per-set helper errors (`ConnError::Helper`) so healthy sets still converge
    /// without dropping the control connection; any failed set stays visibly reported in
    /// `FW_DRIFT`. Any previously unseeded set without local revocations is seeded BEFORE
    /// `reconcile_diff_ms` runs; a set that saw a local revocation while unseeded never adopts
    /// surviving kernel rows and becomes ready only on its first clean comparison.
    async fn reconcile_sets(
        self: &Arc<Self>,
        c: &mut Conn,
        sets: &[SetId],
        full_pass: bool,
    ) -> Result<Vec<SetId>, ConnError> {
        // Flush any deferred replays whose sets already transitioned out of `SEED_UNSEEDED`
        // (e.g., `SEED_REVOKED_UNSEEDED`) before dumping so `reconcile_diff_ms` sees active allows.
        self.flush_deferred_replays();
        let asked = full_pass.then(|| self.reconcile_asked.load(Relaxed));
        let gen_before = SetId::ALL.map(|s| self.set_gen(s));
        let pending_before = SetId::ALL.map(|s| self.pending_fast_count(s) > 0);
        let start = self.now_s();
        let mut dumps = self.collect_reconcile_sets(c, sets).await?;
        let (d, stale_sets, (verify_clean_after, deferred_incomplete)) = {
            let mut sh = self.shadow();
            let now_ms = self.now_ms();
            let now = now_ms / 1000;
            let stale_sets = self.check_reconcile_incarnations(&dumps);
            dumps.kernel.retain(|(s, _)| !stale_sets[s.index()]);
            // Keys an answer is waiting on right now: locked after `shadow` per lock order.
            let inflight: std::collections::HashSet<FwKey> = self.inflight().keys().copied().collect();
            let mut d = reconcile_diff_ms(&sh, &dumps.kernel, now_ms, start, &inflight);
            self.mark_incomplete_sets(&mut d, &stale_sets, &pending_before, &gen_before);
            // The kernel lacks these, or holds them for less, until the re-send below is
            // acked: answers meanwhile send their own `ensure` and wait for it.
            for k in &d.short {
                sh.unconfirm(k);
            }
            sh.prune(now.saturating_sub(RECONCILE_SLACK));
            // Recreation and shadow-path producers update generation and incarnations under this
            // lock; publish readiness under the same guard and re-check at commit time.
            let (verify, mut deferred) = self.settle_revoked_sets(&dumps.awaiting_clean, &gen_before, &d);
            self.prune_deferred_replay_pending(&mut sh, &dumps, &mut d, now_ms, &mut deferred);
            (d, stale_sets, (verify, deferred))
        };
        self.flush_deferred_replays();
        // With backpressure, off the control connection (at most one active plan per set).
        self.spawn_reconcile_bulk(&d, verify_clean_after);
        let full_clean_pass = full_pass && dumps.busy_sets.is_empty() && !stale_sets.iter().any(|&x| x);
        self.update_drift_condition(&d, &dumps.failed_sets, full_clean_pass);
        let reconcile_sets: Vec<picket_api::helper::SetStatus> = {
            let caps = self.set_capacity();
            dumps
                .kernel
                .iter()
                .map(|(s, entries)| {
                    let max = caps[s.index()].last_max;
                    picket_api::helper::SetStatus {
                        name: s.name().to_owned(),
                        entries: entries.len() as u64,
                        max: if max > 0 { max } else { u64::from(sets::MAXELEM) },
                    }
                })
                .collect()
        };
        if !reconcile_sets.is_empty() {
            self.note_fill(&reconcile_sets);
        }
        if let Some(asked) = asked {
            self.reconcile_served.fetch_max(asked, Relaxed);
        }
        Ok(Self::merge_retry_sets(
            dumps.failed_sets,
            dumps.busy_sets,
            deferred_incomplete,
            &stale_sets,
        ))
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
        self.reset_incarnations(&hello.set_incarnations);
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
        let mut unclean = UncleanRetry::new(self.tuning.reconnect);
        if self.seeded.load(Relaxed) {
            // A reconnect: ops may have failed meanwhile, and a `rules_repaired` sent while
            // disconnected is lost; the reconcile finds and fixes both.
            self.reconcile_soon();
            if self.helper_grant_ready() {
                self.bump_helper_ready();
            }
        } else {
            let failed = self.seed(c).await?;
            self.start_allow_replay();
            if !self.seeded.load(Relaxed) && self.helper_grant_ready() {
                self.bump_helper_ready();
            }
            unclean.record(failed);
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
                    let failed = self.reconcile_sets(c, &SetId::ALL, true).await?;
                    unclean.record(failed);
                }
                // A pass that began after the request has served it already.
                _ = self.reconcile_now.notified() => {
                    if self.reconcile_due() {
                        let failed = self.reconcile_sets(c, &SetId::ALL, true).await?;
                        unclean.record(failed);
                    }
                }
                () = unclean.wait() => {
                    let sets = unclean.sets.clone();
                    let failed = self.reconcile_sets(c, &sets, false).await?;
                    if unclean.record(failed) {
                        self.reconcile_soon();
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
                            self.fail_unsent_op(op);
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
                            self.fast_up.store(true, std::sync::atomic::Ordering::Release);
                            self.bump_helper_ready();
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
                        // The queue has drained: what it refused while full (or fast failures
                        // needing reconcile) is compared now, or once the last such reconcile is
                        // `drop_reconcile_every` old. Only genuine queue-drop drains wake
                        // helper-deferred bypass retries.
                        let due = drop_reconcile.map(|at| at + self.tuning.drop_reconcile_every);
                        let need_reconcile =
                            self.dropped.load(Relaxed) || self.fast_reconcile_needed.load(Relaxed);
                        let wait = need_reconcile && due.is_some_and(|d| d > tokio::time::Instant::now());
                        if !wait && need_reconcile {
                            let queue_dropped = self.dropped.swap(false, Relaxed);
                            let fast_failed = self.fast_reconcile_needed.swap(false, Relaxed);
                            if queue_dropped || fast_failed {
                                drop_reconcile = Some(tokio::time::Instant::now());
                                self.reconcile_soon();
                            }
                            if queue_dropped {
                                self.bump_helper_ready();
                            }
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
                if k == OpKind::Ensure {
                    batch = self.prepare_ensure_batch(batch, &mut held);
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
                            self.note_fast_failure(&op, &res);
                            self.complete(op, &res);
                        }
                    }
                    Err(ConnError::Helper { code, .. }) => {
                        let res = OpResult::Failed(code);
                        for op in batch {
                            self.note_fast_failure(&op, &res);
                            self.complete(op, &res);
                        }
                    }
                    Err(e) => {
                        self.fast_up.store(false, std::sync::atomic::Ordering::Release);
                        for op in batch {
                            // The request already went out on the wire and its ack was lost: the
                            // kernel may hold an unacknowledged ensure or unapplied delete.
                            if op.kind == OpKind::Delete && op.scoped_src_revocation {
                                self.note_unseeded_delete_revocation(op.key, true);
                            } else {
                                self.note_unseeded_revocation(op.key.set);
                            }
                            self.complete(op, &OpResult::Unreachable);
                        }
                        lost = true;
                        tracing::debug!("helper fast connection: {e}");
                        self.note_reachable(false);
                        break;
                    }
                }
            }
            self.fast_up.store(false, std::sync::atomic::Ordering::Release);
        }
    }

    fn rebase_answer_op(op: &mut Op, now: u64) {
        if let Some(rec) = op.record.as_mut()
            && rec.dns_timeout_s > 0
        {
            let dns_send_exp = now + u64::from(rec.dns_timeout_s);
            let new_sent_exp = rec.sent_exp.max(dns_send_exp);
            op.timeout_s = timeout_s(new_sent_exp.saturating_sub(now));
            rec.dns_exp = rec.dns_exp.max(dns_send_exp);
            rec.sent_exp = new_sent_exp;
        }
    }

    #[cfg(test)]
    fn filter_expired_batch(&self, batch: Vec<Op>) -> Vec<Op> {
        self.prepare_ensure_batch(batch, &mut VecDeque::new())
    }

    /// Rebases queued `Ensure` ops at dispatch time:
    /// - Queued allow replays (`abs_exp.is_some()`) skip locally without touching shadow when
    ///   expired and otherwise rebase to remaining whole seconds.
    /// - DNS answer ops (`until == 0`) carry full DNS lifetime from dispatch time without extending
    ///   any longer temporary allow past its deadline.
    /// - Deadline-bound grants (`until > 0`) rebase to remaining whole seconds; expired
    ///   non-shortening grants drop and fail without sending, whereas expired shortening
    ///   corrections convert to `Delete` in place in FIFO order ahead of trailing ops.
    fn prepare_ensure_batch(&self, batch: Vec<Op>, held: &mut VecDeque<Op>) -> Vec<Op> {
        let now = self.now_s();
        let mut sent = Vec::with_capacity(batch.len());
        let mut iter = batch.into_iter();
        while let Some(mut op) = iter.next() {
            if let Some(abs_exp) = op.abs_exp {
                if abs_exp <= now {
                    self.complete_skipped_replay(op);
                    continue;
                }
                op.timeout_s = timeout_s((abs_exp - now).max(1));
                sent.push(op);
                continue;
            }
            if op.until == 0 {
                Self::rebase_answer_op(&mut op, now);
                sent.push(op);
                continue;
            }
            let left = op.until.saturating_sub(now);
            if left >= 1 {
                let t = u32::try_from(left).unwrap_or(MAX_TIMEOUT_S);
                op.timeout_s = op.timeout_s.min(t).max(1);
                sent.push(op);
                continue;
            }
            if op.shortening {
                op.kind = OpKind::Delete;
                op.timeout_s = 1;
                op.until = 0;
                op.shortening = false;
                let rest: Vec<Op> = iter.collect();
                for r in rest.into_iter().rev() {
                    held.push_front(r);
                }
                held.push_front(op);
                break;
            }
            self.complete(op, &OpResult::Failed("expired before it was sent".into()));
        }
        sent
    }

    /// Fails every held and queued op (the helper isn't reachable or isn't needed); returns how
    /// many.
    fn fail_ops(&self, held: &mut VecDeque<Op>, rx: &mut mpsc::Receiver<Op>) -> usize {
        let mut n = 0usize;
        for op in held.drain(..) {
            self.fail_unsent_op(op);
            n += 1;
        }
        while let Ok(op) = rx.try_recv() {
            self.fail_unsent_op(op);
            n += 1;
        }
        n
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
                    Ok(ev) => self.neighbour_event(ev),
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
        self.check_share_recovery();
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

#[derive(Clone, Copy)]
struct EnsureRecordArgs {
    key: FwKey,
    record: Record,
    reserved: bool,
    now: u64,
}

struct EnsureAckOwner {
    want: u64,
    dns_owner: Option<u64>,
    current: Option<Mac>,
    stale: bool,
}

struct ReconcileBulkGuard(Arc<FwClient>, SetId);

impl Drop for ReconcileBulkGuard {
    fn drop(&mut self) {
        self.0.reconcile_bulk_active[self.1.index()].store(false, SeqCst);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SeedRow {
    Adopted,
    PendingReplay,
    DeferRevoke,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ReplayProvenance {
    pending: u32,
    may_have_applied: bool,
}

/// Scratch state held under `(shadow, inflight)` across a single `seed_entries` pass.
struct SeedCtx<'a> {
    sh: &'a mut Shadow,
    inf: &'a mut Flights,
    pending_keys: &'a HashMap<FwKey, u32>,
    revoked_srcs: &'a std::collections::HashSet<IpAddr>,
    revoked_keys: &'a std::collections::HashSet<FwKey>,
    replayed_keys: &'a HashMap<FwKey, ReplayProvenance>,
    stored_owners: &'a HashMap<IpAddr, Vec<u64>>,
    resolved_srcs: &'a mut HashMap<IpAddr, Result<Option<Mac>, ()>>,
    now: u64,
    now_ms: u64,
    cap: u64,
}

/// Whether a helper refusal on `Ensure` definitely rejected the op without modifying the kernel
/// (helper pre-dispatch/validation refusal or an explicit kernel/protocol error reply).
fn is_definite_ensure_refusal(reason: &str) -> bool {
    matches!(
        reason,
        error_code::NO_SET
            | error_code::BUSY
            | error_code::INVALID
            | error_code::UNKNOWN_TYPE
            | error_code::FORBIDDEN
            | "permission"
            | "set_full"
            | "protocol"
            | "ipset_protocol"
            | "type_mismatch"
            | "invalid_cidr"
            | "no_timeout_support"
            | "referenced"
            | "invalid_set"
            | "invalid_family"
            | "missing_src"
            | "unexpected_src"
    ) || reason
        .strip_prefix("kernel_error_")
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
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
    /// Per timed set: whether comparison skipped any in-flight key, recent shadow mutation
    /// (`recent(e)`), or overlapped an outstanding fast op (preventing a revoked unseeded set from
    /// marking ready before a complete unskipped pass).
    skipped_incomplete: [bool; 4],
    /// The keys counted in `longer`, with their shadow expiry when diffed (shortenings).
    shortenings: Vec<(FwKey, u64)>,
}

/// Monotonic expiry carried for a kernel row observed on a `dump` page.
///
/// Explicitly distinguishes permanent kernel rows (`timeout_s == 0`) from finite rows whose
/// millisecond monotonic deadline (`recv_edge_ms - lag_ms + timeout_s * 1000`) may elapse
/// (`remaining_s == None`) before `seed_entries` or `reconcile_diff_ms` runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KernelExpiry {
    /// Kernel reported `timeout_s == 0` (permanent / no timeout): never Picket's and never elapses.
    Permanent,
    /// Kernel reported finite `timeout_s > 0`: expires at `exp_ms` on the edge's monotonic
    /// millisecond clock (`now_ms` domain, `1000 + elapsed_ms`).
    FiniteMs(u64),
}

impl KernelExpiry {
    /// Anchors a dumped entry's `timeout_s` at `recv_edge_ms` minus any helper-to-edge monotonic
    /// transport lag (`lag_ms = recv_mono_ms.saturating_sub(sampled_at_ms)`).
    fn from_dump_ms(recv_edge_ms: u64, lag_ms: u64, timeout_s: u32) -> Self {
        if timeout_s == 0 {
            Self::Permanent
        } else {
            let exp_ms = i128::from(recv_edge_ms) - i128::from(lag_ms) + i128::from(timeout_s) * 1000;
            Self::FiniteMs(u64::try_from(exp_ms.max(0)).unwrap_or(u64::MAX))
        }
    }

    #[cfg(test)]
    fn from_dump(observed_at_s: u64, timeout_s: u32) -> Self {
        Self::from_dump_ms(observed_at_s.saturating_mul(1000), 0, timeout_s)
    }

    /// Remaining whole seconds as of `now_ms` using the same half-second rounding as helper
    /// `dump.rs` (`(rem_ms + 499) / 1000`), or `None` once elapsed (`rem_ms <= 500`).
    fn remaining_s(exp_ms: u64, now_ms: u64) -> Option<u64> {
        let rem_ms = exp_ms.saturating_sub(now_ms);
        let left = rem_ms.saturating_add(499) / 1000;
        (left > 0).then_some(left)
    }
}

struct SetDump {
    entries: Vec<(FwKey, KernelExpiry)>,
    incarnation: Option<u64>,
}

/// Compares a dump of the timed sets (`kernel`: monotonic expiries from each page's helper sample)
/// with the shadow map (edge-firewall.md §3 "Reconcile"). Keys changed at or after `start` (the
/// first dump request) and keys an answer waits on don't count, nor differences within
/// [`RECONCILE_SLACK`] either way: a kernel entry the shadow map let lapse at most that long ago
/// isn't unknown (whole-second timeouts and the add's latency make the kernel's outlive the
/// shadow map's by up to a second, and an entry can lapse during the dump), and one the shadow
/// map holds for at most that much longer isn't missing.
#[derive(Default)]
struct ReconcileDumps {
    kernel: Vec<(SetId, Vec<(FwKey, KernelExpiry)>)>,
    incarnations: [Option<u64>; 4],
    repairs_before: [u32; 4],
    failed_sets: Vec<SetId>,
    busy_sets: Vec<SetId>,
    awaiting_clean: Vec<SetId>,
}

/// Bounded backoff schedule for retrying timed sets whose `dump` returned a per-set helper error.
struct UncleanRetry {
    sets: Vec<SetId>,
    backoff: Duration,
    next_at: Option<tokio::time::Instant>,
    min_backoff: Duration,
    max_backoff: Duration,
}

impl UncleanRetry {
    fn new(bounds: (Duration, Duration)) -> Self {
        Self {
            sets: Vec::new(),
            backoff: bounds.0,
            next_at: None,
            min_backoff: bounds.0,
            max_backoff: bounds.1,
        }
    }

    /// Updates the failed-set list and backoff schedule. Returns `true` when previously failed
    /// sets have all cleared.
    fn record(&mut self, failed: Vec<SetId>) -> bool {
        if failed.is_empty() {
            let cleared = !self.sets.is_empty();
            self.sets.clear();
            self.backoff = self.min_backoff;
            self.next_at = None;
            return cleared;
        }
        self.backoff = if self.sets.is_empty() {
            self.min_backoff
        } else {
            (self.backoff * 2).min(self.max_backoff)
        };
        self.sets = failed;
        self.next_at = Some(tokio::time::Instant::now() + self.backoff);
        false
    }

    async fn wait(&self) {
        match self.next_at {
            Some(at) => tokio::time::sleep_until(at).await,
            None => std::future::pending().await,
        }
    }
}

fn reconcile_finite_kernel_row(
    k: FwKey,
    exp_ms: u64,
    entry: Option<&shadow::Entry>,
    now_ms: u64,
    d: &mut Diff,
) {
    let Some(rem_s) = KernelExpiry::remaining_s(exp_ms, now_ms) else {
        // Finite row already elapsed by `now_ms` (absent from kernel now; `reconcile_set_shadow`
        // compares live shadow keys against it as absent).
        return;
    };
    let now = now_ms / 1000;
    let k_exp = now.saturating_add(rem_s);
    match entry {
        Some(e) if e.exp() > now => {
            if k_exp > e.exp() + RECONCILE_SLACK {
                d.longer += 1;
                d.ensures.push((k, timeout_s((e.exp() - now).max(1))));
                d.shortenings.push((k, e.exp()));
            }
        }
        // Lapsed in the shadow map moments ago: the kernel's whole-second timeout outlives it a
        // little.
        Some(e) if e.exp() + RECONCILE_SLACK > now && k_exp <= e.exp() + RECONCILE_SLACK => {}
        _ => {
            d.unknown += 1;
            d.deletes.push(k);
        }
    }
}

fn reconcile_set_kernel(
    sh: &Shadow,
    set: SetId,
    entries: &[(FwKey, KernelExpiry)],
    now_ms: u64,
    start: u64,
    inflight: &std::collections::HashSet<FwKey>,
    d: &mut Diff,
) {
    let now = now_ms / 1000;
    let recent = |e: &shadow::Entry| u64::from(e.changed) >= start;
    for &(k, expiry) in entries {
        if inflight.contains(&k) {
            continue;
        }
        let entry = sh.get(&k);
        if entry.is_some_and(recent) {
            d.skipped_incomplete[set.index()] = true;
            continue;
        }
        match expiry {
            KernelExpiry::Permanent => {
                if let Some(e) = entry.filter(|e| e.exp() > now) {
                    d.longer += 1;
                    d.ensures.push((k, timeout_s((e.exp() - now).max(1))));
                    d.shortenings.push((k, e.exp()));
                } else {
                    d.unknown += 1;
                    d.deletes.push(k);
                }
            }
            KernelExpiry::FiniteMs(exp_ms) => reconcile_finite_kernel_row(k, exp_ms, entry, now_ms, d),
        }
    }
}

fn reconcile_set_shadow(
    sh: &Shadow,
    set: SetId,
    held: &HashMap<FwKey, KernelExpiry>,
    now_ms: u64,
    start: u64,
    inflight: &std::collections::HashSet<FwKey>,
    d: &mut Diff,
) {
    let now = now_ms / 1000;
    let recent = |e: &shadow::Entry| u64::from(e.changed) >= start;
    for (k, exp) in sh.live_keys(set, now) {
        if inflight.contains(&k) || sh.get(&k).is_some_and(recent) {
            d.skipped_incomplete[set.index()] = true;
            continue;
        }
        let missing = match held.get(&k) {
            // Absent (or finite row already elapsed by `now_ms`): missing only past ordinary slack.
            None => exp > now + RECONCILE_SLACK,
            Some(KernelExpiry::Permanent) => false,
            Some(KernelExpiry::FiniteMs(exp_ms)) => match KernelExpiry::remaining_s(*exp_ms, now_ms) {
                None => exp > now + RECONCILE_SLACK,
                Some(rem_s) => now.saturating_add(rem_s).saturating_add(RECONCILE_SLACK) < exp,
            },
        };
        if missing {
            d.missing += 1;
            d.ensures.push((k, timeout_s((exp - now).max(1))));
            d.short.push(k);
        }
    }
}

fn reconcile_diff_ms(
    sh: &Shadow,
    kernel: &[(SetId, Vec<(FwKey, KernelExpiry)>)],
    now_ms: u64,
    start: u64,
    inflight: &std::collections::HashSet<FwKey>,
) -> Diff {
    let mut d = Diff::default();
    for k in inflight {
        d.skipped_incomplete[k.set.index()] = true;
    }
    for (set, entries) in kernel {
        let held: HashMap<FwKey, KernelExpiry> = entries.iter().copied().collect();
        reconcile_set_kernel(sh, *set, entries, now_ms, start, inflight, &mut d);
        reconcile_set_shadow(sh, *set, &held, now_ms, start, inflight, &mut d);
    }
    d
}

#[cfg(test)]
fn reconcile_diff(
    sh: &Shadow,
    kernel: &[(SetId, Vec<(FwKey, KernelExpiry)>)],
    now: u64,
    start: u64,
    inflight: &std::collections::HashSet<FwKey>,
) -> Diff {
    reconcile_diff_ms(sh, kernel, now.saturating_mul(1000), start, inflight)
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

    use bytes::Bytes;
    use futures_util::{SinkExt, StreamExt};
    use picket_api::helper::{DumpRequest, HelloRequest};
    use tokio::net::UnixListener;
    use tokio_util::codec::{Framed, LengthDelimitedCodec};

    use crate::dns::FwAddr;
    use crate::dns::profiles::DeviceKey;
    use picket_api::edge_config::ProfileFirewall;

    mod confirm;

    struct DumpCursorPause {
        set: String,
        cursor: Option<String>,
        entered: Arc<Notify>,
        release: Arc<Notify>,
    }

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
        /// Hold the next `dump` for one specific set name: signals `entered`, then waits on `release`.
        pause_dump_set: Option<(String, Arc<Notify>, Arc<Notify>)>,
        /// Hold the next `dump` matching `(set, cursor)`: signals `entered`, then waits on `release`.
        pause_dump_cursor: Option<DumpCursorPause>,
        /// Optional cap on entries returned per `dump` page (for multi-page tests).
        dump_page_limit: Option<usize>,
        /// Hold the fast connection's `hello` until notified.
        pause_fast_hello: Option<Arc<Notify>>,
        /// `dump` pages per set name.
        dump: HashMap<String, Vec<picket_api::helper::SetEntry>>,
        /// Optional `set_incarnations` advertised in `hello`.
        hello_incarnations: BTreeMap<String, u64>,
        /// Optional per-set `set_incarnation` advertised in `dump`.
        dump_incarnations: BTreeMap<String, u64>,
        /// Optional per-set `sampled_at_ms` advertised in `dump`.
        dump_sampled_at_ms: HashMap<String, u64>,
        /// Per-set `dump` helper error `(code, message)`.
        fail_dump: HashMap<String, (String, String)>,
        /// One-shot per-set `dump` helper error `(code, message)` (consumed on first hit).
        fail_dump_once: HashMap<String, (String, String)>,
        /// Optional `set_incarnation` attached to `fail_dump`/`fail_dump_once` error frames.
        fail_dump_incarnations: HashMap<String, u64>,
        /// Close the control connection once when `dump` asks for this set name (simulates `ConnError::Io`).
        drop_dump_once: Option<String>,
        /// Per-set `dump` request counts.
        dump_sets: Vec<String>,
        ensured: Vec<picket_api::helper::SetEntry>,
        deleted: Vec<picket_api::helper::SetEntry>,
        /// Every ensure (true) and delete (false) entry, in the order the helper applied them.
        log: Vec<(bool, picket_api::helper::SetEntry)>,
        /// Entries from these sources fail (`set_full`).
        fail_src: Vec<IpAddr>,
        /// Entries to these destinations fail, each with its reason.
        fail_dst: Vec<(IpAddr, String)>,
        /// Frame-level helper error `(code, message)` returned before touching fast entries.
        fail_fast: Option<(String, String)>,
        /// Hold the next ensure's acknowledgement after recording the installed entries.
        pause_ensure: Option<Arc<Notify>>,
        /// Drop the fast connection once on `ensure` after recording entries (simulates a lost ack).
        drop_ensure_once: bool,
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
        /// Set fill entries reported by `hello` and `status` (empty: omit).
        status_sets: Vec<picket_api::helper::SetStatus>,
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
                        let mut reply_kind = f.kind.clone();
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
                                let mut resp = serde_json::json!({
                                    "proto_version": proto,
                                    "rules_ok": true,
                                    "helper_version": "0.0.9",
                                    "sets": g.status_sets,
                                });
                                if !g.hello_incarnations.is_empty() {
                                    resp["set_incarnations"] = serde_json::json!(g.hello_incarnations);
                                }
                                resp
                            }
                            kind::DUMP => {
                                let pause = st.lock().unwrap().pause_dump.clone();
                                if let Some(p) = pause {
                                    st.lock().unwrap().dumps_held += 1;
                                    p.notified().await;
                                }
                                let r: DumpRequest = f.parse_data().unwrap();
                                let pause_gate = {
                                    let mut g = st.lock().unwrap();
                                    if g.pause_dump_cursor
                                        .as_ref()
                                        .is_some_and(|p| p.set == r.set && p.cursor == r.cursor)
                                    {
                                        g.pause_dump_cursor.take().map(|p| (p.entered, p.release))
                                    } else if g.pause_dump_set.as_ref().is_some_and(|(s, _, _)| s == &r.set) {
                                        g.pause_dump_set.take().map(|(_, e, rel)| (e, rel))
                                    } else {
                                        None
                                    }
                                };
                                if let Some((entered, release)) = pause_gate {
                                    let release_fut = release.notified();
                                    tokio::pin!(release_fut);
                                    release_fut.as_mut().enable();
                                    entered.notify_one();
                                    loop {
                                        tokio::select! {
                                            () = &mut release_fut => break,
                                            ev = erx.recv() => {
                                                let Some(ev) = ev else { continue };
                                                if io.send(Bytes::from(serde_json::to_vec(&ev).unwrap())).await.is_err() {
                                                    return;
                                                }
                                            }
                                        }
                                    }
                                }
                                let mut g = st.lock().unwrap();
                                g.dumps += 1;
                                g.dump_sets.push(r.set.clone());
                                if g.drop_dump_once.as_deref() == Some(r.set.as_str()) {
                                    g.drop_dump_once = None;
                                    g.closed += 1;
                                    return;
                                }
                                if let Some((code, message)) = g.fail_dump_once.remove(&r.set) {
                                    reply_kind = kind::ERROR.into();
                                    let mut err = serde_json::json!({"code": code, "message": message});
                                    if let Some(inc) = g.fail_dump_incarnations.remove(&r.set) {
                                        err["set_incarnation"] = serde_json::json!(inc);
                                    }
                                    err
                                } else if let Some((code, message)) = g.fail_dump.get(&r.set).cloned() {
                                    reply_kind = kind::ERROR.into();
                                    let mut err = serde_json::json!({"code": code, "message": message});
                                    if let Some(&inc) = g.fail_dump_incarnations.get(&r.set) {
                                        err["set_incarnation"] = serde_json::json!(inc);
                                    }
                                    err
                                } else {
                                    let all = g.dump.get(&r.set).cloned().unwrap_or_default();
                                    let from: usize = r.cursor.as_deref().map_or(0, |c| c.parse().unwrap());
                                    let lim = g
                                        .dump_page_limit
                                        .map_or(r.limit as usize, |cap| (r.limit as usize).min(cap));
                                    let to = (from + lim).min(all.len());
                                    let next = (to < all.len()).then(|| to.to_string());
                                    let mut resp =
                                        serde_json::json!({"entries": all[from..to], "next_cursor": next});
                                    if let Some(&s_ms) = g.dump_sampled_at_ms.get(&r.set) {
                                        resp["sampled_at_ms"] = serde_json::json!(s_ms);
                                    }
                                    if let Some(&inc) = g.dump_incarnations.get(&r.set) {
                                        resp["set_incarnation"] = serde_json::json!(inc);
                                    }
                                    resp
                                }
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
                            kind::STATUS => {
                                let sets = st.lock().unwrap().status_sets.clone();
                                serde_json::json!({"rules_ok": true, "rejects": 2, "sets": sets})
                            }
                            kind::ENSURE | kind::DELETE => {
                                let r: EnsureRequest = f.parse_data().unwrap();
                                let fail_fast = st.lock().unwrap().fail_fast.clone();
                                if let Some((code, message)) = fail_fast {
                                    reply_kind = kind::ERROR.into();
                                    serde_json::json!({"code": code, "message": message})
                                } else {
                                    let (delay, fail_src, fail_dst, pause, drop_ensure) = {
                                        let mut g = st.lock().unwrap();
                                        let is_e = f.kind == kind::ENSURE;
                                        g.log.extend(r.entries.iter().cloned().map(|e| (is_e, e)));
                                        if f.kind == kind::ENSURE {
                                            g.ensured.extend(r.entries.iter().cloned());
                                        } else {
                                            g.deleted.extend(r.entries.iter().cloned());
                                        }
                                        let pause = if is_e { g.pause_ensure.take() } else { None };
                                        let drop_ensure = is_e && std::mem::take(&mut g.drop_ensure_once);
                                        (
                                            g.delay,
                                            g.fail_src.clone(),
                                            g.fail_dst.clone(),
                                            pause,
                                            drop_ensure,
                                        )
                                    };
                                    if f.kind == kind::ENSURE {
                                        e1.fetch_add(1, Relaxed);
                                        e2.fetch_add(r.entries.len(), Relaxed);
                                    }
                                    if drop_ensure {
                                        st.lock().unwrap().closed += 1;
                                        return;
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
                            }
                            _ => serde_json::json!({}),
                        };
                        let out = Frame {
                            kind: reply_kind,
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
            dns_timeout_s: 600,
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
            dns_timeout_s: 600,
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

    async fn ready(c: &FwClient) {
        c.prepare(&cfg(1000)).await.unwrap();
        c.config_active(&cfg(1000));
        assert!(
            until(Duration::from_secs(5), || c.seeded.load(Relaxed)).await,
            "seeded"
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
    async fn recreation_invalidates_only_its_sets_before_a_resend_is_queued() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        let before = SetId::ALL.map(|s| c.set_gen(s));
        c.handle_event(Frame {
            kind: kind::RULES_REPAIRED.into(),
            id: None,
            data: serde_json::json!({"missing": ["set picket4"], "gap_ms": 5, "recreated_sets": ["picket4"]}),
        });
        // Empty shadow, so no queued operation can account for a change to the generation.
        for s in SetId::ALL {
            assert_eq!(c.set_gen(s) != before[s.index()], s == SetId::P4);
        }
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
            vec![
                (lapsed, KernelExpiry::from_dump(now, 2)),
                (seeded, KernelExpiry::from_dump(now, 100_000)),
                (fresh, KernelExpiry::from_dump(now, 5)),
                (gone, KernelExpiry::from_dump(now, 200)),
            ],
        )];
        let d = reconcile_diff(&sh, &kernel, now, now, &Default::default());
        assert_eq!((d.missing, d.unknown, d.longer), (0, 1, 1), "{d:?}");
        assert_eq!(d.deletes, vec![gone]);
        assert_eq!(d.ensures, vec![(seeded, 420)]);
        // Missing and well short of its expiry: ensured.
        let kernel = vec![(
            SetId::P4,
            vec![
                (lapsed, KernelExpiry::from_dump(now, 2)),
                (seeded, KernelExpiry::from_dump(now, 420)),
                (fresh, KernelExpiry::from_dump(now, 5)),
                (gone, KernelExpiry::from_dump(now, 200)),
            ],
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
        c.interfaces.set(crate::dns::interfaces::Table::default());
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
            c.addr_owner.lock().unwrap().get(&w),
            None,
            "the refused grant recorded a as w's owner"
        );
        assert_eq!(
            c.last_seen.lock().unwrap().get(&w).map(|e| &e.0),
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
        assert_eq!(
            c.addr_owner.lock().unwrap().get(&x),
            Some(&a),
            "the move is still a move"
        );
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
        c.last_seen.lock().unwrap().clear();
        assert_eq!(c.addr_owner.lock().unwrap().get(&ip), Some(&a));
        // ip moves to b; the watch's event for it never arrives.
        c.neighbours.replace(&[(ip, b)]);
        let pause = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause));
        let (_, ()) = tokio::join!(ensure_mac(&c, ip, b, k.dst, 600), async {
            assert!(until(Duration::from_secs(5), || !ops_on(&f, &k).is_empty()).await);
            c.last_seen.lock().unwrap().clear();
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
        assert!(c.last_seen.lock().unwrap().len() <= crate::neighbours::MAX_ADDRESSES + 1);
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
                    c.last_seen.lock().unwrap().clear();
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
        assert!(c.last_seen.lock().unwrap().len() <= crate::neighbours::MAX_ADDRESSES + 1);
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
        assert_eq!(c.last_seen.lock().unwrap().get(&ip).map(|e| e.0), Some(m));
        // Evicted at the bound before b's ack.
        c.last_seen.lock().unwrap().remove(&ip);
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
        assert!(c.last_seen.lock().unwrap().len() > crate::neighbours::MAX_ADDRESSES);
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
        assert!(!c.last_seen.lock().unwrap().contains_key(&ip));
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
        c.last_seen.lock().unwrap().remove(&ip);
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
        assert_eq!(c.last_seen.lock().unwrap().get(&x).map(|e| e.0), Some(a));
        assert_eq!(c.addr_owner.lock().unwrap().get(&x), Some(&b));
        // An earlier Gained of a's, handled only now, doesn't settle it: its order is unknown.
        c.neighbour_event(NeighbourEvent::Gained { mac: a, ip: x });
        assert_eq!(c.addr_owner.lock().unwrap().get(&x), Some(&b));
        for (who, mac) in [("a", a), ("b", b)] {
            let text = crate::neighbours::format_mac(&mac);
            assert!(
                c.grant_allow(&text, &[x], dst, 600).await.is_err(),
                "{who} granted a disputed address"
            );
        }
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
        assert_eq!(c.live_exp(&keys[0]), Some(before));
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
        assert_eq!(c.last_seen.lock().unwrap().get(&ip).map(|e| e.0), Some(m));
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
                    c.last_seen.try_lock().is_err() && c.inflight.try_lock().is_err(),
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
        assert_eq!(c.last_seen.lock().unwrap().get(&ip), Some(&(m, at)));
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
        c.interfaces.set(crate::dns::interfaces::Table::default());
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
                c.interfaces.set(crate::dns::interfaces::Table::default());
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
        c.interfaces.set(crate::dns::interfaces::Table::default());
        c.allows.upsert(a).unwrap();
        saturate(&c, &f).await;
        let c2 = Arc::clone(&c);
        assert!(
            returns_within(Duration::from_secs(2), move || {
                c2.replay_allows();
            }),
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

    #[tokio::test]
    async fn unclean_set_during_seed_isolates_healthy_sets_and_seeds_on_recovery() {
        let f = fake(Duration::ZERO);
        let k_bad = pkey("192.168.1.10", "5.5.5.1");
        let k_bad_over = pkey("192.168.1.10", "5.5.5.2");
        let k_g4 = FwKey {
            set: SetId::G4,
            src: None,
            dst: "8.8.8.8".parse().unwrap(),
        };
        {
            let mut st = f.st();
            st.fail_dump.insert(
                sets::PICKET4.into(),
                (
                    error_code::INTERNAL.into(),
                    "failed to delete 1 wide-prefix members from picket4: netlink_timeout".into(),
                ),
            );
            st.dump.insert(
                sets::PICKET4.into(),
                vec![k_bad.entry(120), k_bad_over.entry(100_000)],
            );
            st.dump.insert(sets::PICKET_G4.into(), vec![k_g4.entry(120)]);
        }

        let (c, _ctl) = client_t(&f.path, |t| {
            t.seed_wait = Duration::from_millis(100);
            t.reconnect = (Duration::from_millis(40), Duration::from_millis(80));
        });
        c.prepare(&cfg(1000)).await.unwrap();
        c.config_active(&cfg(1000));

        // Healthy sets seed immediately, apply runs, and control stays up with zero disconnects;
        // meanwhile `seeded` stays false and `FW_DRIFT` visibly reports the unclean set.
        assert!(
            until(Duration::from_secs(5), || c.live_exp(&k_g4).is_some()).await,
            "healthy set picket-g4 must seed despite unclean picket4"
        );
        assert!(
            until(Duration::from_secs(5), || !f.st().applies.is_empty()).await,
            "active config apply must not be blocked by one unclean set"
        );
        assert!(
            !c.seeded.load(Relaxed),
            "must not claim full seed while picket4 is unclean"
        );
        assert!(c.set_seeded(SetId::G4));
        assert!(!c.set_seeded(SetId::P4));
        assert_eq!(f.st().closed, 0, "control connection must stay open");
        assert!(c.conditions.is_set(condition_kind::FW_DRIFT, None));
        let snap = c.conditions.snapshot();
        let drift = snap
            .iter()
            .find(|c| c.kind == condition_kind::FW_DRIFT)
            .expect("FW_DRIFT set");
        assert_eq!(
            drift.detail.as_ref().and_then(|d| d.get("failed_sets")),
            Some(&serde_json::json!(["picket4"]))
        );

        // Once picket4 becomes clean, bounded retry seeds picket4 BEFORE reconciling (so `k_bad`
        // is adopted rather than deleted!), trims `k_bad_over` to cap, marks seeded, and clears drift.
        f.st().fail_dump.remove(sets::PICKET4);
        assert!(
            until(Duration::from_secs(5), || c.seeded.load(Relaxed)).await,
            "picket4 recovery completes seeding"
        );
        assert!(
            c.live_exp(&k_bad).is_some(),
            "recovered set's grants must be seeded, not deleted"
        );
        assert!(
            !f.st().deleted.iter().any(|e| e.dst == k_bad.dst),
            "legitimate entry in newly recovered set must never be deleted: {:?}",
            f.st().deleted
        );
        let cap = c.view().cap_s;
        assert!(
            until(Duration::from_secs(5), || f.st().ensured.iter().any(|e| e.dst
                == k_bad_over.dst
                && u64::from(e.timeout_s) <= cap + 1))
            .await,
            "over-cap entry in recovered set is trimmed"
        );
        // Align fake dump timeout so the follow-up full reconcile observes clean state.
        f.st().dump.insert(
            sets::PICKET4.into(),
            vec![k_bad.entry(120), k_bad_over.entry(timeout_s(cap))],
        );
        c.reconcile_soon();
        assert!(
            until(Duration::from_secs(5), || !c
                .conditions
                .is_set(condition_kind::FW_DRIFT, None))
            .await,
            "FW_DRIFT clears once all 4 sets reconcile cleanly"
        );
        assert_eq!(f.st().closed, 0, "control connection never dropped");
    }

    #[tokio::test]
    async fn unclean_set_during_reconcile_isolates_healthy_sets_without_dropping_control() {
        let f = fake(Duration::ZERO);
        let (c, _ctl) = client_t(&f.path, |t| {
            t.reconnect = (Duration::from_millis(40), Duration::from_millis(80));
        });
        ready(&c).await;
        assert!(until(Duration::from_secs(5), || f.st().dumps >= 8).await);
        tokio::time::sleep(Duration::from_millis(100)).await;

        let rogue_g4 = FwKey {
            set: SetId::G4,
            src: None,
            dst: "9.8.7.6".parse().unwrap(),
        };
        {
            let mut st = f.st();
            st.fail_dump.insert(
                sets::PICKET4.into(),
                (error_code::CURSOR_EXPIRED.into(), "listing cursor expired".into()),
            );
            st.dump.insert(sets::PICKET_G4.into(), vec![rogue_g4.entry(120)]);
        }
        let closed_before = f.st().closed;
        c.reconcile_soon();
        assert!(
            until(Duration::from_secs(5), || f
                .st()
                .deleted
                .iter()
                .any(|e| e.dst == rogue_g4.dst))
            .await,
            "healthy set picket-g4 must still reconcile while picket4 is unclean"
        );
        assert_eq!(f.st().closed, closed_before, "control connection must stay open");
        assert!(c.conditions.is_set(condition_kind::FW_DRIFT, None));
        let snap = c.conditions.snapshot();
        let drift = snap
            .iter()
            .find(|c| c.kind == condition_kind::FW_DRIFT)
            .expect("FW_DRIFT set");
        assert_eq!(
            drift.detail.as_ref().and_then(|d| d.get("failed_sets")),
            Some(&serde_json::json!(["picket4"]))
        );

        // Clear rogue entry and recover picket4 -> FW_DRIFT clears automatically.
        {
            let mut st = f.st();
            st.dump.remove(sets::PICKET_G4);
            st.fail_dump.remove(sets::PICKET4);
        }
        assert!(
            until(Duration::from_secs(5), || !c
                .conditions
                .is_set(condition_kind::FW_DRIFT, None))
            .await,
            "FW_DRIFT clears once picket4 recovers"
        );
        assert_eq!(f.st().closed, closed_before);
    }

    #[tokio::test]
    async fn failed_fast_delete_triggers_reconcile_and_converges_revocation() {
        let f = fake(Duration::ZERO);
        let (c, _ctl) = client_t(&f.path, |t| {
            t.drop_reconcile_every = Duration::from_millis(100);
        });
        ready(&c).await;
        assert!(until(Duration::from_secs(5), || f.st().dumps >= 8).await);
        tokio::time::sleep(Duration::from_millis(100)).await;

        let k = pkey("192.168.1.10", "4.4.8.8");
        {
            let now = c.now_s();
            let mut sh = c.shadow();
            sh.upsert(k, 0, Some(now + 300), owner_of("dev-a"), now);
            sh.map.get_mut(&k).unwrap().changed = 0;
        }
        {
            let mut st = f.st();
            st.dump.insert(sets::PICKET4.into(), vec![k.entry(300)]);
            st.fail_dst = vec![(k.dst, "netlink_timeout".into())];
        }
        let dumps_before = f.st().dumps;

        // Revoke sends fire-and-forget OpKind::Delete; helper reports netlink_timeout in EnsureResponse.
        c.revoke_allow("dev-a", &[k]);
        assert!(
            until(Duration::from_secs(5), || f
                .st()
                .deleted
                .iter()
                .any(|e| e.dst == k.dst))
            .await,
            "initial delete sent"
        );
        // Failed fast delete must promptly trigger reconcile (not wait 600 s).
        assert!(
            until(Duration::from_secs(5), || f.st().dumps >= dumps_before + 4).await,
            "failed fast delete must schedule a reconcile promptly"
        );
        assert!(
            until(Duration::from_secs(5), || c
                .conditions
                .is_set(condition_kind::FW_DRIFT, None))
            .await,
            "surviving revoked entry reported as drift while delete keeps failing"
        );

        // Once the fast socket recovers, rate-limited retry reconciles and deletes the surviving entry.
        let dels_before = f.st().deleted.iter().filter(|e| e.dst == k.dst).count();
        f.st().fail_dst.clear();
        assert!(
            until(Duration::from_secs(5), || f
                .st()
                .deleted
                .iter()
                .filter(|e| e.dst == k.dst)
                .count()
                > dels_before)
            .await,
            "revocation retried via reconcile once fast transport recovers"
        );
        f.st().dump.remove(sets::PICKET4);
        c.reconcile_soon();
        assert!(
            until(Duration::from_secs(5), || !c
                .conditions
                .is_set(condition_kind::FW_DRIFT, None))
            .await
        );
    }

    #[tokio::test]
    async fn delayed_seed_after_revoke_and_failed_fast_delete_never_reimports_surviving_row() {
        let f = fake(Duration::ZERO);
        let k_revoked = pkey("192.168.1.10", "4.4.9.9");
        let k_g4 = FwKey {
            set: SetId::G4,
            src: None,
            dst: "8.8.4.4".parse().unwrap(),
        };
        {
            let mut st = f.st();
            // picket4 fails initial seed while picket-g4 succeeds.
            st.fail_dump.insert(
                sets::PICKET4.into(),
                (error_code::INTERNAL.into(), "wide-prefix cleanup failed".into()),
            );
            st.dump.insert(sets::PICKET4.into(), vec![k_revoked.entry(240)]);
            st.dump.insert(sets::PICKET_G4.into(), vec![k_g4.entry(180)]);
            st.fail_dst = vec![(k_revoked.dst, "netlink_timeout".into())];
        }

        let (c, _ctl) = client_t(&f.path, |t| {
            t.seed_wait = Duration::from_millis(100);
            t.reconnect = (Duration::from_millis(40), Duration::from_millis(80));
            t.drop_reconcile_every = Duration::from_millis(80);
        });
        c.prepare(&cfg(1000)).await.unwrap();
        c.config_active(&cfg(1000));

        assert!(until(Duration::from_secs(5), || c.set_seeded(SetId::G4)).await);
        assert!(!c.set_seeded(SetId::P4));

        // While picket4 is still unseeded, record an allow for k_revoked and revoke it; its fast
        // delete fails with netlink_timeout so k_revoked survives in the kernel dump.
        {
            let now = c.now_s();
            let mut sh = c.shadow();
            sh.upsert(k_revoked, 0, Some(now + 240), owner_of("dev-a"), now);
        }
        c.revoke_allow("dev-a", &[k_revoked]);
        assert!(
            until(Duration::from_secs(5), || f
                .st()
                .deleted
                .iter()
                .any(|e| e.dst == k_revoked.dst))
            .await,
            "initial fast delete sent"
        );
        assert_eq!(c.set_seed_state(SetId::P4), SEED_REVOKED_UNSEEDED);

        // Simulate a control reconnect before picket4's first clean comparison: revocation
        // authority MUST survive the reconnect and never adopt k_revoked.
        f.restart();
        assert!(
            until(Duration::from_secs(5), || c.state.load().connected).await,
            "reconnected after restart"
        );
        assert_eq!(c.set_seed_state(SetId::P4), SEED_REVOKED_UNSEEDED);

        // Now picket4 dump succeeds while k_revoked STILL survives in the kernel and fast delete
        // is still failing: k_revoked must NOT be imported as DNS or regranted, `seeded` stays
        // false until the first clean comparison, and reconcile issues DELETE for k_revoked.
        let dels_before = f.st().deleted.iter().filter(|e| e.dst == k_revoked.dst).count();
        f.st().fail_dump.remove(sets::PICKET4);
        assert!(
            until(Duration::from_secs(5), || f
                .st()
                .deleted
                .iter()
                .filter(|e| e.dst == k_revoked.dst)
                .count()
                > dels_before)
            .await,
            "reconcile must actively delete surviving revoked row instead of adopting it"
        );
        assert!(
            c.live_exp(&k_revoked).is_none(),
            "surviving revoked row must never be re-imported as DNS"
        );
        assert!(
            !c.seeded.load(Relaxed),
            "set must not mark ready before first clean comparison confirms revoked row is gone"
        );
        assert!(c.conditions.is_set(condition_kind::FW_DRIFT, None));

        // Once fast delete recovers and k_revoked leaves the kernel dump, the follow-up clean
        // comparison marks picket4 ready, completes full seeding, and clears FW_DRIFT.
        {
            let mut st = f.st();
            st.fail_dst.clear();
            st.dump.remove(sets::PICKET4);
        }
        assert!(
            until(Duration::from_secs(5), || c.seeded.load(Relaxed)).await,
            "first clean comparison completes readiness"
        );
        assert!(c.live_exp(&k_revoked).is_none());
        assert!(
            until(Duration::from_secs(5), || !c
                .conditions
                .is_set(condition_kind::FW_DRIFT, None))
            .await,
            "FW_DRIFT clears after clean full reconcile"
        );
    }

    #[tokio::test]
    async fn early_seeded_sets_survive_a_later_connection_error() {
        let f = fake(Duration::ZERO);
        let k_p4 = pkey("192.168.1.10", "5.5.6.1");
        let k_p6 = FwKey {
            set: SetId::P6,
            src: Some("fd00::10".parse().unwrap()),
            dst: "2001:db8::1".parse().unwrap(),
        };
        let k_g4 = FwKey {
            set: SetId::G4,
            src: None,
            dst: "8.8.8.8".parse().unwrap(),
        };
        {
            let mut st = f.st();
            st.dump.insert(sets::PICKET4.into(), vec![k_p4.entry(200)]);
            st.dump.insert(sets::PICKET6.into(), vec![k_p6.entry(200)]);
            st.dump.insert(sets::PICKET_G4.into(), vec![k_g4.entry(200)]);
            // Drop the control connection once picket-g4 is requested (after picket4 and picket6
            // already completed and installed during initial seed).
            st.drop_dump_once = Some(sets::PICKET_G4.into());
        }

        let (c, _ctl) = client_t(&f.path, |t| {
            t.seed_wait = Duration::from_secs(5);
            t.reconnect = (Duration::from_millis(40), Duration::from_millis(80));
        });
        c.prepare(&cfg(1000)).await.unwrap();
        c.config_active(&cfg(1000));

        assert!(
            until(Duration::from_secs(5), || c.seeded.load(Relaxed)).await,
            "reconnect finishes remaining sets and completes seeding"
        );
        assert!(
            f.st().closed >= 1,
            "connection error occurred mid-seed as configured"
        );
        // All early and post-reconnect sets are seeded in the shadow map.
        assert!(
            c.live_exp(&k_p4).is_some(),
            "picket4 survived mid-seed disconnect"
        );
        assert!(
            c.live_exp(&k_p6).is_some(),
            "picket6 survived mid-seed disconnect"
        );
        assert!(c.live_exp(&k_g4).is_some(), "picket-g4 seeded after reconnect");
        // Verify picket4 and picket6 were NOT re-dumped during the reconnect's seed() call:
        // initial seed dumped [picket4, picket6, picket-g4 (dropped)], reconnect seed dumped only
        // [picket-g4, picket-g6] before reconcile ran.
        let sets_seen = f.st().dump_sets.clone();
        assert!(
            sets_seen.len() >= 5,
            "expected initial partial seed + reconnect completion: {sets_seen:?}"
        );
        assert_eq!(
            &sets_seen[..5],
            &[
                sets::PICKET4,
                sets::PICKET6,
                sets::PICKET_G4,
                sets::PICKET_G4,
                sets::PICKET_G6,
            ],
            "early seeded sets must not be re-seeded after a mid-seed connection error"
        );
    }

    #[tokio::test]
    async fn first_observed_source_with_other_stored_owner_blocks_delayed_seed_adoption() {
        let f = fake(Duration::ZERO);
        let (mac_a, mac_b) = ([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]);
        let ip: IpAddr = "192.168.1.50".parse().unwrap();
        let k_old = pkey("192.168.1.50", "4.4.8.1");
        let k_g4 = FwKey {
            set: SetId::G4,
            src: None,
            dst: "8.8.4.4".parse().unwrap(),
        };
        {
            let mut st = f.st();
            st.fail_dump.insert(
                sets::PICKET4.into(),
                (error_code::INTERNAL.into(), "dump timed out".into()),
            );
            st.dump.insert(sets::PICKET4.into(), vec![k_old.entry(240)]);
            st.dump.insert(sets::PICKET_G4.into(), vec![k_g4.entry(180)]);
        }

        let (c, _ctl) = client_t(&f.path, |t| {
            t.seed_wait = Duration::from_millis(100);
            t.reconnect = (Duration::from_millis(40), Duration::from_millis(80));
            t.drop_reconcile_every = Duration::from_millis(80);
        });
        let mut stored = crate::allows::tests::allow("a-old", picket_api::logs::AllowKind::Ip, 600);
        stored.device = crate::neighbours::format_mac(&mac_a);
        stored.source_addr = ip.to_string();
        stored.addresses = vec![ip.to_string()];
        c.allows.upsert(stored).unwrap();

        c.prepare(&cfg(1000)).await.unwrap();
        c.config_active(&cfg(1000));
        assert!(until(Duration::from_secs(5), || c.set_seeded(SetId::G4)).await);
        assert_eq!(c.set_seed_state(SetId::P4), SEED_UNSEEDED);
        assert!(c.live_exp(&k_old).is_none(), "shadow is empty for picket4");
        assert!(c.inflight().is_empty(), "no flights active");

        // First observation of `ip` maps to `mac_b` while `allows.json` lists `mac_a` on `ip`.
        c.neighbours.replace(&[(ip, mac_b)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: mac_b, ip });
        assert!(
            c.is_unseeded_revoked_src(SetId::P4, ip),
            "first observation conflicting with another stored owner must record moved source"
        );
        assert!(c.set_seeded(SetId::G4), "unrelated set stays seeded");

        // Delayed dump recovers: surviving kernel row must be deleted, never adopted.
        f.st().fail_dump.remove(sets::PICKET4);
        assert!(
            until(Duration::from_secs(5), || f
                .st()
                .deleted
                .iter()
                .any(|e| e.dst == k_old.dst && e.src == Some(ip)))
            .await,
            "reconcile must actively delete surviving row from prior stored owner"
        );
        assert!(
            c.live_exp(&k_old).is_none(),
            "surviving kernel row must never be adopted under new owner"
        );
        f.st().dump.remove(sets::PICKET4);
        assert!(until(Duration::from_secs(5), || c.seeded.load(Relaxed)).await);
        assert!(
            until(Duration::from_secs(5), || !c
                .conditions
                .is_set(condition_kind::FW_DRIFT, None))
            .await
        );
    }

    #[tokio::test]
    async fn lost_ensure_ack_on_unseeded_set_blocks_delayed_seed_adoption() {
        // 1. Fast connection drops after `ensure` was sent on the wire (lost ack) while `picket4`
        //    is unseeded and kernel holds the entry.
        let f = fake(Duration::ZERO);
        let k = pkey("192.168.1.10", "4.4.8.2");
        let k_g4 = FwKey {
            set: SetId::G4,
            src: None,
            dst: "8.8.4.4".parse().unwrap(),
        };
        {
            let mut st = f.st();
            st.fail_dump.insert(
                sets::PICKET4.into(),
                (error_code::INTERNAL.into(), "dump timed out".into()),
            );
            st.dump.insert(sets::PICKET4.into(), vec![k.entry(240)]);
            st.dump.insert(sets::PICKET_G4.into(), vec![k_g4.entry(180)]);
            st.drop_ensure_once = true;
        }
        let (c, _ctl) = client_t(&f.path, |t| {
            t.seed_wait = Duration::from_millis(100);
            t.reconnect = (Duration::from_millis(40), Duration::from_millis(80));
            t.drop_reconcile_every = Duration::from_millis(80);
        });
        c.prepare(&cfg(1000)).await.unwrap();
        c.config_active(&cfg(1000));
        assert!(until(Duration::from_secs(5), || c.set_seeded(SetId::G4)).await);
        assert!(until(Duration::from_secs(5), || c.fast_up.load(Relaxed)).await);
        assert_eq!(c.set_seed_state(SetId::P4), SEED_UNSEEDED);

        let fw = ProfileFirewall {
            confirm_before_answer: true,
            ..ProfileFirewall::default()
        };
        let out = ensure(&c, &fw, "4.4.8.2", 240).await;
        assert!(out.servfail(), "lost ack refuses confirmed answer: {out:?}");
        assert!(until(Duration::from_secs(5), || c.inflight().is_empty()).await);
        assert!(c.live_exp(&k).is_none(), "unacked ensure is absent from shadow");
        assert_eq!(
            c.set_seed_state(SetId::P4),
            SEED_REVOKED_UNSEEDED,
            "lost ensure ack on unseeded set must block delayed-seed adoption"
        );
        assert!(c.set_seeded(SetId::G4), "unrelated set remains seeded");

        // Delayed dump recovers: surviving unacked row is deleted rather than adopted.
        f.st().fail_dump.remove(sets::PICKET4);
        assert!(
            until(Duration::from_secs(5), || f
                .st()
                .deleted
                .iter()
                .any(|e| e.dst == k.dst))
            .await,
            "reconcile must actively delete unacked surviving row"
        );
        assert!(c.live_exp(&k).is_none());
        f.st().dump.remove(sets::PICKET4);
        assert!(until(Duration::from_secs(5), || c.seeded.load(Relaxed)).await);

        // 2. Ambiguous per-entry failure (`netlink_timeout`) on an unseeded set also blocks
        //    delayed-seed adoption.
        let f2 = fake(Duration::ZERO);
        let k2 = pkey("192.168.1.10", "4.4.8.9");
        {
            let mut st = f2.st();
            st.fail_dump.insert(
                sets::PICKET4.into(),
                (error_code::INTERNAL.into(), "dump timed out".into()),
            );
            st.dump.insert(sets::PICKET4.into(), vec![k2.entry(240)]);
            st.fail_dst = vec![(k2.dst, "netlink_timeout".into())];
        }
        let (c2, _ctl2) = client_t(&f2.path, |t| {
            t.seed_wait = Duration::from_millis(100);
            t.reconnect = (Duration::from_millis(40), Duration::from_millis(80));
            t.drop_reconcile_every = Duration::from_millis(80);
        });
        c2.prepare(&cfg(1000)).await.unwrap();
        c2.config_active(&cfg(1000));
        assert!(until(Duration::from_secs(5), || c2.fast_up.load(Relaxed)).await);
        let out2 = ensure(&c2, &fw, "4.4.8.9", 240).await;
        assert!(out2.servfail(), "{out2:?}");
        assert!(until(Duration::from_secs(5), || c2.inflight().is_empty()).await);
        assert_eq!(c2.set_seed_state(SetId::P4), SEED_REVOKED_UNSEEDED);
        {
            let mut st = f2.st();
            st.fail_dst.clear();
            st.fail_dump.remove(sets::PICKET4);
        }
        assert!(
            until(Duration::from_secs(5), || f2
                .st()
                .deleted
                .iter()
                .any(|e| e.dst == k2.dst))
            .await
        );
        assert!(c2.live_exp(&k2).is_none());
    }

    #[tokio::test]
    async fn reconcile_skipping_inflight_key_never_marks_revoked_unseeded_set_ready() {
        let f = fake(Duration::ZERO);
        let k_inf = pkey("192.168.1.10", "4.4.8.3");
        let k_rev = pkey("192.168.1.10", "4.4.8.4");
        let hold = Arc::new(Notify::new());
        {
            let mut st = f.st();
            st.fail_dump.insert(
                sets::PICKET4.into(),
                (error_code::INTERNAL.into(), "dump timed out".into()),
            );
            // Only the in-flight key is in the kernel dump so a reconcile pass skipping it sees
            // zero deletes/ensures.
            st.dump.insert(sets::PICKET4.into(), vec![k_inf.entry(240)]);
            st.pause_ensure = Some(Arc::clone(&hold));
            st.fail_dst = vec![(k_inf.dst, "netlink_timeout".into())];
        }

        let (c, _ctl) = client_t(&f.path, |t| {
            t.seed_wait = Duration::from_millis(100);
            t.reconnect = (Duration::from_millis(40), Duration::from_millis(80));
            t.drop_reconcile_every = Duration::from_millis(80);
        });
        c.prepare(&cfg(1000)).await.unwrap();
        c.config_active(&cfg(1000));
        assert!(until(Duration::from_secs(5), || c.set_seeded(SetId::G4)).await);
        assert!(until(Duration::from_secs(5), || c.fast_up.load(Relaxed)).await);

        // Revoke on unseeded picket4 -> enters SEED_REVOKED_UNSEEDED.
        c.revoke_allow("dev-a", &[k_rev]);
        assert_eq!(c.set_seed_state(SetId::P4), SEED_REVOKED_UNSEEDED);

        // Start an ensure for `k_inf` and pause its helper ACK so `k_inf` stays in `inflight`.
        let c_bg = Arc::clone(&c);
        let ans = tokio::spawn(async move {
            let fw = ProfileFirewall {
                confirm_before_answer: true,
                ..ProfileFirewall::default()
            };
            ensure(&c_bg, &fw, "4.4.8.3", 240).await
        });
        assert!(until(Duration::from_secs(5), || c.inflight().contains_key(&k_inf)).await);
        assert!(until(Duration::from_secs(5), || f.ensures.load(Relaxed) >= 1).await);

        // Allow picket4 dumps to succeed while `k_inf` is still in flight: reconcile skips `k_inf`
        // and sees zero drift, yet MUST NOT mark picket4 ready or clear FW_DRIFT!
        let p4_dumps_before = f
            .st()
            .dump_sets
            .iter()
            .filter(|s| s.as_str() == sets::PICKET4)
            .count();
        f.st().fail_dump.remove(sets::PICKET4);
        c.reconcile_soon();
        assert!(
            until(Duration::from_secs(5), || f
                .st()
                .dump_sets
                .iter()
                .filter(|s| s.as_str() == sets::PICKET4)
                .count()
                >= p4_dumps_before + 2)
            .await,
            "at least two picket4 reconcile passes ran while k_inf was in flight"
        );
        assert_eq!(
            c.set_seed_state(SetId::P4),
            SEED_REVOKED_UNSEEDED,
            "comparison skipping an in-flight key must not mark revoked unseeded set ready"
        );
        assert!(!c.seeded.load(Relaxed));
        assert!(c.conditions.is_set(condition_kind::FW_DRIFT, None));

        // Release `k_inf`'s ensure ACK: it fails with `netlink_timeout` (absent from shadow while
        // still in kernel). Follow-up complete reconcile catches and deletes `k_inf`.
        hold.notify_waiters();
        let _ = ans.await.unwrap();
        assert!(until(Duration::from_secs(5), || c.inflight().is_empty()).await);
        f.st().fail_dst.clear();
        assert!(
            until(Duration::from_secs(5), || f
                .st()
                .deleted
                .iter()
                .any(|e| e.dst == k_inf.dst))
            .await,
            "subsequent complete reconcile must delete stray unacked key once flight finishes"
        );
        assert!(c.live_exp(&k_inf).is_none());

        // Once removed from kernel dump, the complete unskipped clean pass marks picket4 ready.
        f.st().dump.remove(sets::PICKET4);
        assert!(
            until(Duration::from_secs(5), || c.seeded.load(Relaxed)).await,
            "complete unskipped clean pass marks set ready"
        );
        assert_eq!(c.set_seed_state(SetId::P4), SEED_READY);
        assert!(
            until(Duration::from_secs(5), || !c
                .conditions
                .is_set(condition_kind::FW_DRIFT, None))
            .await
        );
    }

    #[tokio::test]
    async fn seed_entries_defers_pending_fast_ensure_and_rejects_conflicting_committed_owner_before_notification()
     {
        // Part A: conflicting committed owner in `allows.json` + moved neighbour table entry
        // BEFORE any `neighbour_event` arrives. `seed_entries` must reject all rows for that
        // source, preserve unrelated safe rows, and actively delete the conflicting rows.
        let f = fake(Duration::ZERO);
        let (mac_a, mac_b) = ([0x02, 0, 0, 0, 1, 1], [0x02, 0, 0, 0, 1, 2]);
        let ip_moved: IpAddr = "192.168.1.60".parse().unwrap();
        let k_conflict_1 = pkey("192.168.1.60", "4.4.9.1");
        let k_conflict_2 = pkey("192.168.1.60", "4.4.9.2");
        let k_safe = pkey("192.168.1.61", "4.4.9.3");
        let k_g4 = FwKey {
            set: SetId::G4,
            src: None,
            dst: "8.8.4.4".parse().unwrap(),
        };
        {
            let mut st = f.st();
            st.dump.insert(
                sets::PICKET4.into(),
                vec![
                    k_conflict_1.entry(240),
                    k_conflict_2.entry(240),
                    k_safe.entry(240),
                ],
            );
            st.dump.insert(sets::PICKET_G4.into(), vec![k_g4.entry(180)]);
        }

        let (c, _ctl) = client_t(&f.path, |t| {
            t.seed_wait = Duration::from_millis(100);
            t.reconnect = (Duration::from_millis(40), Duration::from_millis(80));
            t.drop_reconcile_every = Duration::from_millis(80);
        });
        // Committed stored allow lists `mac_a` on `ip_moved`, while the neighbour table already
        // maps `ip_moved` to `mac_b` with NO `neighbour_event` delivered yet.
        let mut stored = crate::allows::tests::allow("a-moved", picket_api::logs::AllowKind::Ip, 600);
        stored.device = crate::neighbours::format_mac(&mac_a);
        stored.source_addr = ip_moved.to_string();
        stored.addresses = vec![ip_moved.to_string()];
        c.allows.upsert(stored).unwrap();
        c.neighbours.replace(&[(ip_moved, mac_b)]);

        c.prepare(&cfg(1000)).await.unwrap();
        c.config_active(&cfg(1000));
        assert!(until(Duration::from_secs(5), || c.set_seeded(SetId::G4)).await);
        assert!(
            until(Duration::from_secs(5), || {
                let st = f.st();
                st.deleted
                    .iter()
                    .any(|e| e.src == Some(ip_moved) && e.dst == k_conflict_1.dst)
                    && st
                        .deleted
                        .iter()
                        .any(|e| e.src == Some(ip_moved) && e.dst == k_conflict_2.dst)
            })
            .await,
            "reconcile must actively delete all conflicting-owner rows without waiting for neighbour_event"
        );
        assert!(
            c.live_exp(&k_conflict_1).is_none(),
            "conflict row 1 never adopted"
        );
        assert!(
            c.live_exp(&k_conflict_2).is_none(),
            "conflict row 2 never adopted"
        );
        assert!(c.live_exp(&k_safe).is_some(), "unrelated safe row preserved");
        assert!(
            !f.st().deleted.iter().any(|e| e.dst == k_safe.dst),
            "unrelated safe row not deleted"
        );
        assert_eq!(c.set_seed_state(SetId::P4), SEED_REVOKED_UNSEEDED);

        f.st().dump.insert(sets::PICKET4.into(), vec![k_safe.entry(240)]);
        assert!(until(Duration::from_secs(5), || c.seeded.load(Relaxed)).await);
        assert_eq!(c.set_seed_state(SetId::P4), SEED_READY);

        // Part B: pending fast ensure in `inflight`/`pending_fast` during `seed_entries` skips
        // adopting the pending key, preserves pre-existing safe rows, defers readiness until the
        // flight settles, and deletes the stray unacked key after a failing ACK.
        let f2 = fake(Duration::ZERO);
        let k_pre = pkey("192.168.1.70", "4.4.9.10");
        let k_pend = pkey("192.168.1.10", "4.4.9.11");
        let hold = Arc::new(Notify::new());
        {
            let mut st = f2.st();
            st.fail_dump.insert(
                sets::PICKET4.into(),
                (error_code::INTERNAL.into(), "dump timed out".into()),
            );
            st.dump
                .insert(sets::PICKET4.into(), vec![k_pre.entry(240), k_pend.entry(240)]);
            st.pause_ensure = Some(Arc::clone(&hold));
            st.fail_dst = vec![(k_pend.dst, "netlink_timeout".into())];
        }
        let (c2, _ctl2) = client_t(&f2.path, |t| {
            t.seed_wait = Duration::from_millis(100);
            t.reconnect = (Duration::from_millis(40), Duration::from_millis(80));
            t.drop_reconcile_every = Duration::from_millis(80);
        });
        c2.prepare(&cfg(1000)).await.unwrap();
        c2.config_active(&cfg(1000));
        assert!(until(Duration::from_secs(5), || c2.set_seeded(SetId::G4)).await);
        assert!(until(Duration::from_secs(5), || c2.fast_up.load(Relaxed)).await);
        assert_eq!(c2.set_seed_state(SetId::P4), SEED_UNSEEDED);

        let c2_bg = Arc::clone(&c2);
        let ans = tokio::spawn(async move {
            let fw = ProfileFirewall {
                confirm_before_answer: true,
                ..ProfileFirewall::default()
            };
            ensure(&c2_bg, &fw, "4.4.9.11", 240).await
        });
        assert!(until(Duration::from_secs(5), || c2.inflight().contains_key(&k_pend)).await);
        assert!(until(Duration::from_secs(5), || f2.ensures.load(Relaxed) >= 1).await);
        assert!(c2.pending_fast_count(SetId::P4) >= 1);

        // Allow delayed seed dump to run while `k_pend` is still pending.
        let p4_before = f2
            .st()
            .dump_sets
            .iter()
            .filter(|s| s.as_str() == sets::PICKET4)
            .count();
        f2.st().fail_dump.remove(sets::PICKET4);
        c2.reconcile_soon();
        assert!(
            until(Duration::from_secs(5), || f2
                .st()
                .dump_sets
                .iter()
                .filter(|s| s.as_str() == sets::PICKET4)
                .count()
                >= p4_before + 2)
            .await
        );
        assert!(c2.live_exp(&k_pre).is_some(), "pre-existing safe row adopted");
        assert!(
            c2.live_exp(&k_pend).is_none(),
            "pending fast ensure key must not be adopted during seed_entries"
        );
        assert_eq!(
            c2.set_seed_state(SetId::P4),
            SEED_REVOKED_UNSEEDED,
            "pending fast ensure defers readiness"
        );
        assert!(!c2.seeded.load(Relaxed));

        // Release pending ensure (fails with netlink_timeout): reconcile deletes stray `k_pend`
        // while keeping `k_pre`, then marks ready on clean pass.
        hold.notify_waiters();
        let _ = ans.await.unwrap();
        assert!(until(Duration::from_secs(5), || c2.inflight().is_empty()).await);
        f2.st().fail_dst.clear();
        assert!(
            until(Duration::from_secs(5), || f2
                .st()
                .deleted
                .iter()
                .any(|e| e.dst == k_pend.dst))
            .await
        );
        assert!(c2.live_exp(&k_pre).is_some());
        assert!(c2.live_exp(&k_pend).is_none());
        f2.st().dump.insert(sets::PICKET4.into(), vec![k_pre.entry(240)]);
        assert!(until(Duration::from_secs(5), || c2.seeded.load(Relaxed)).await);
        assert_eq!(c2.set_seed_state(SetId::P4), SEED_READY);
    }

    #[tokio::test]
    async fn definite_pre_dispatch_busy_on_ensure_preserves_unseeded_adoption_unlike_transport_failure() {
        // Part A: pre-dispatch helper BUSY on `Ensure` leaves `P4` in `SEED_UNSEEDED` so delayed
        // seed still adopts pre-existing kernel rows without revoking them.
        let f = fake(Duration::ZERO);
        let k_pre = pkey("192.168.1.80", "4.4.9.20");
        {
            let mut st = f.st();
            st.fail_dump.insert(
                sets::PICKET4.into(),
                (error_code::INTERNAL.into(), "dump timed out".into()),
            );
            st.dump.insert(sets::PICKET4.into(), vec![k_pre.entry(240)]);
            st.fail_fast = Some((error_code::BUSY.into(), "busy".into()));
        }
        let (c, _ctl) = client_t(&f.path, |t| {
            t.seed_wait = Duration::from_millis(100);
            t.reconnect = (Duration::from_millis(40), Duration::from_millis(80));
            t.drop_reconcile_every = Duration::from_millis(80);
        });
        c.prepare(&cfg(1000)).await.unwrap();
        c.config_active(&cfg(1000));
        assert!(until(Duration::from_secs(5), || c.set_seeded(SetId::G4)).await);
        assert!(until(Duration::from_secs(5), || c.fast_up.load(Relaxed)).await);
        assert_eq!(c.set_seed_state(SetId::P4), SEED_UNSEEDED);

        let fw = ProfileFirewall {
            confirm_before_answer: true,
            ..ProfileFirewall::default()
        };
        let out = ensure(&c, &fw, "4.4.9.21", 240).await;
        assert!(out.servfail(), "BUSY refuses confirmed answer: {out:?}");
        assert_eq!(out.helper.as_deref(), Some(error_code::BUSY));
        assert!(until(Duration::from_secs(5), || c.pending_fast_count(SetId::P4) == 0).await);
        assert_eq!(
            c.set_seed_state(SetId::P4),
            SEED_UNSEEDED,
            "definite pre-dispatch BUSY on Ensure must not discard unseeded adoption"
        );

        // Explicit kernel/protocol refusals for this entry also leave pre-existing entries adoptable.
        for (idx, reason) in [
            "permission",
            "type_mismatch",
            "invalid_cidr",
            "no_timeout_support",
            "protocol",
            "ipset_protocol",
            "referenced",
            "kernel_error_22",
        ]
        .iter()
        .enumerate()
        {
            let dst = format!("4.4.9.{}", 23 + idx);
            {
                let mut st = f.st();
                st.fail_fast = None;
                st.fail_dst = vec![(dst.parse().unwrap(), (*reason).into())];
            }
            let denied = ensure(&c, &fw, &dst, 240).await;
            assert!(denied.servfail(), "{reason} refuses confirmed answer: {denied:?}");
            assert_eq!(denied.helper.as_deref(), Some(*reason));
            assert!(until(Duration::from_secs(5), || c.pending_fast_count(SetId::P4) == 0).await);
            assert_eq!(
                c.set_seed_state(SetId::P4),
                SEED_UNSEEDED,
                "explicit kernel/protocol refusal {reason} on Ensure must preserve SEED_UNSEEDED"
            );
        }
        // Ambiguous / transport / unknown reasons are NEVER definite refusals on Ensure.
        for reason in [
            "netlink_timeout",
            "netlink_io",
            "netlink_decode",
            "short_batch",
            error_code::INTERNAL,
            "kernel_error_",
            "kernel_error_abc",
            "unexpected_reason",
        ] {
            assert!(
                !is_definite_ensure_refusal(reason),
                "{reason} must be treated as ambiguous on Ensure"
            );
        }
        {
            let mut st = f.st();
            st.fail_dst.clear();
            st.fail_dump.remove(sets::PICKET4);
        }
        assert!(until(Duration::from_secs(5), || c.seeded.load(Relaxed)).await);
        assert!(
            c.live_exp(&k_pre).is_some(),
            "delayed seed must still adopt pre-existing row after Ensure BUSY"
        );
        assert!(
            !f.st().deleted.iter().any(|e| e.dst == k_pre.dst),
            "pre-existing row must not be deleted"
        );

        // Part B: helper BUSY on `Delete` still retains revocation authority (`SEED_REVOKED_UNSEEDED`)
        // because the revoked entry may remain in the kernel.
        let f2 = fake(Duration::ZERO);
        let k_del = pkey("192.168.1.81", "4.4.9.22");
        {
            let mut st = f2.st();
            st.fail_dump.insert(
                sets::PICKET4.into(),
                (error_code::INTERNAL.into(), "dump timed out".into()),
            );
            st.dump.insert(sets::PICKET4.into(), vec![k_del.entry(240)]);
            st.fail_fast = Some((error_code::BUSY.into(), "busy".into()));
        }
        let (c2, _ctl2) = client_t(&f2.path, |t| {
            t.seed_wait = Duration::from_millis(100);
            t.reconnect = (Duration::from_millis(40), Duration::from_millis(80));
            t.drop_reconcile_every = Duration::from_millis(80);
        });
        c2.prepare(&cfg(1000)).await.unwrap();
        c2.config_active(&cfg(1000));
        assert!(until(Duration::from_secs(5), || c2.fast_up.load(Relaxed)).await);
        assert_eq!(c2.set_seed_state(SetId::P4), SEED_UNSEEDED);

        let failed = c2.send_bulk(vec![BulkOp::Delete(k_del)]).await;
        assert_eq!(failed, 1, "BUSY fails the delete op");
        assert_eq!(
            c2.set_seed_state(SetId::P4),
            SEED_REVOKED_UNSEEDED,
            "BUSY on Delete must retain revocation authority"
        );
        // Even an explicit kernel refusal like `permission` on `Delete` retains revocation authority.
        {
            let mut st = f2.st();
            st.fail_fast = None;
            st.fail_dst = vec![(k_del.dst, "permission".into())];
        }
        let c_del_perm_f = fake(Duration::ZERO);
        {
            let mut st = c_del_perm_f.st();
            st.fail_dump.insert(
                sets::PICKET4.into(),
                (error_code::INTERNAL.into(), "dump timed out".into()),
            );
            st.fail_dst = vec![(k_del.dst, "permission".into())];
        }
        let (c_del_perm, _ctl_del_perm) = client_t(&c_del_perm_f.path, |t| {
            t.seed_wait = Duration::from_millis(100);
            t.reconnect = (Duration::from_millis(40), Duration::from_millis(80));
        });
        c_del_perm.prepare(&cfg(1000)).await.unwrap();
        c_del_perm.config_active(&cfg(1000));
        assert!(until(Duration::from_secs(5), || c_del_perm.fast_up.load(Relaxed)).await);
        assert_eq!(c_del_perm.set_seed_state(SetId::P4), SEED_UNSEEDED);
        assert_eq!(c_del_perm.send_bulk(vec![BulkOp::Delete(k_del)]).await, 1);
        assert_eq!(
            c_del_perm.set_seed_state(SetId::P4),
            SEED_REVOKED_UNSEEDED,
            "permission refusal on Delete must retain revocation authority"
        );

        {
            let mut st = f2.st();
            st.fail_fast = None;
            st.fail_dst.clear();
            st.fail_dump.remove(sets::PICKET4);
        }
        assert!(
            until(Duration::from_secs(5), || f2
                .st()
                .deleted
                .iter()
                .any(|e| e.dst == k_del.dst))
            .await,
            "reconcile must actively delete entry whose earlier Delete got BUSY"
        );
        assert!(c2.live_exp(&k_del).is_none());
    }

    #[tokio::test]
    async fn skipped_recent_mutation_and_outstanding_allow_retime_defer_readiness_without_blocking_healthy_sets()
     {
        // Unit check: `reconcile_diff` marks `skipped_incomplete` on `recent(e)` skips for BOTH
        // kernel-present entries and shadow-only live entries, isolated to that set only.
        let mut sh = Shadow::default();
        let k_kern = pkey("192.168.1.90", "4.4.9.30");
        let k_sh = pkey("192.168.1.90", "4.4.9.31");
        let now = 50u64;
        sh.upsert(k_kern, 0, Some(now + 60), owner_of("dev-a"), now);
        let d_kern = reconcile_diff(
            &sh,
            &[
                (SetId::P4, vec![(k_kern, KernelExpiry::from_dump(now, 3600))]),
                (SetId::G4, vec![]),
            ],
            now,
            now,
            &Default::default(),
        );
        assert!(d_kern.skipped_incomplete[SetId::P4.index()]);
        assert!(!d_kern.skipped_incomplete[SetId::G4.index()]);
        assert_eq!(d_kern.longer, 0, "recent(e) skipped kernel comparison");

        sh.upsert(k_sh, 0, Some(now + 60), owner_of("dev-a"), now);
        let d_sh = reconcile_diff(
            &sh,
            &[(SetId::P4, vec![]), (SetId::G4, vec![])],
            now,
            now,
            &Default::default(),
        );
        assert!(d_sh.skipped_incomplete[SetId::P4.index()]);
        assert!(!d_sh.skipped_incomplete[SetId::G4.index()]);
        assert_eq!(d_sh.missing, 0, "recent(e) skipped shadow-only comparison");

        // End-to-end: outstanding allow re-time + `recent(e)` skip on unseeded `P4` defers `P4`
        // readiness without blocking `P6`/`G4`/`G6`, then catches stale `3600 s` TTL once the
        // re-time fails and `recent(e)` expires.
        let f = fake(Duration::ZERO);
        let src: IpAddr = "192.168.1.10".parse().unwrap();
        let dst: IpAddr = "4.4.9.35".parse().unwrap();
        let k_allow = FwKey {
            set: SetId::P4,
            src: Some(src),
            dst,
        };
        let k_g4 = FwKey {
            set: SetId::G4,
            src: None,
            dst: "8.8.4.4".parse().unwrap(),
        };
        {
            let mut st = f.st();
            st.fail_dump.insert(
                sets::PICKET4.into(),
                (error_code::INTERNAL.into(), "dump timed out".into()),
            );
            st.dump.insert(sets::PICKET_G4.into(), vec![k_g4.entry(180)]);
        }
        let (c, _ctl) = client_t(&f.path, |t| {
            t.seed_wait = Duration::from_millis(100);
            t.reconnect = (Duration::from_millis(40), Duration::from_millis(80));
            t.drop_reconcile_every = Duration::from_millis(80);
        });
        c.prepare(&cfg(1000)).await.unwrap();
        c.config_active(&cfg(1000));
        // Healthy sets (`P6`, `G4`, `G6`) mark ready independently while `P4` is still unseeded.
        assert!(
            until(Duration::from_secs(5), || {
                c.set_seeded(SetId::P6) && c.set_seeded(SetId::G4) && c.set_seeded(SetId::G6)
            })
            .await
        );
        assert!(until(Duration::from_secs(5), || c.fast_up.load(Relaxed)).await);
        assert_eq!(c.set_seed_state(SetId::P4), SEED_UNSEEDED);

        // Grant an allow for 3600 s so shadow & kernel both hold `k_allow` with 3600 s.
        let granted = c.grant_allow("dev-a", &[src], dst, 3600).await.unwrap();
        assert_eq!(granted, vec![k_allow]);
        assert!(until(Duration::from_secs(5), || c.pending_fast_count(SetId::P4) == 0).await);

        // Pause and fail the upcoming shortening `retime_allow` (3600 s -> 60 s) so the kernel
        // still holds 3600 s while the fast ensure is outstanding and after it fails.
        let hold = Arc::new(Notify::new());
        {
            let mut st = f.st();
            st.dump.insert(sets::PICKET4.into(), vec![k_allow.entry(3600)]);
            st.pause_ensure = Some(Arc::clone(&hold));
            st.fail_dst = vec![(dst, "netlink_timeout".into())];
        }
        c.retime_allow("dev-a", &[k_allow], 60);
        assert_eq!(
            c.set_seed_state(SetId::P4),
            SEED_REVOKED_UNSEEDED,
            "shortening allow re-time on unseeded set must retain revocation authority"
        );
        assert!(c.pending_fast_count(SetId::P4) >= 1);
        assert!(c.set_seeded(SetId::P6) && c.set_seeded(SetId::G4) && c.set_seeded(SetId::G6));

        // Let `P4` dumps succeed while the shortening re-time is still paused: reconcile must NOT
        // mark `P4` ready (even when `recent(e)` skips `k_allow`).
        let p4_before = f
            .st()
            .dump_sets
            .iter()
            .filter(|s| s.as_str() == sets::PICKET4)
            .count();
        f.st().fail_dump.remove(sets::PICKET4);
        c.reconcile_soon();
        assert!(
            until(Duration::from_secs(5), || f
                .st()
                .dump_sets
                .iter()
                .filter(|s| s.as_str() == sets::PICKET4)
                .count()
                >= p4_before + 2)
            .await
        );
        assert_eq!(
            c.set_seed_state(SetId::P4),
            SEED_REVOKED_UNSEEDED,
            "outstanding allow re-time / recent(e) skip must defer P4 readiness"
        );
        assert!(!c.seeded.load(Relaxed));
        assert!(c.conditions.is_set(condition_kind::FW_DRIFT, None));

        // Release paused re-time (fails with `netlink_timeout`, leaving 3600 s in kernel), then
        // allow repair ensures to succeed. Once `recent(e)` ages past `start`, reconcile detects
        // the stale 3600 s kernel entry and re-sends the shortened ~60 s timeout.
        let ensured_before = f.st().ensured.len();
        hold.notify_waiters();
        assert!(until(Duration::from_secs(5), || c.pending_fast_count(SetId::P4) == 0).await);
        f.st().fail_dst.clear();
        assert!(
            until(Duration::from_secs(5), || f
                .st()
                .ensured
                .iter()
                .skip(ensured_before)
                .any(|e| e.dst == dst && e.timeout_s <= 65))
            .await,
            "reconcile must catch stale 3600 s kernel TTL after recent(e) expires and shorten it"
        );
        assert_eq!(c.set_seed_state(SetId::P4), SEED_REVOKED_UNSEEDED);

        // Reflect the shortened 60 s entry in kernel dump: next complete unskipped pass marks P4 ready.
        f.st().dump.insert(sets::PICKET4.into(), vec![k_allow.entry(60)]);
        assert!(
            until(Duration::from_secs(5), || c.seeded.load(Relaxed)).await,
            "clean unskipped comparison marks P4 ready"
        );
        assert_eq!(c.set_seed_state(SetId::P4), SEED_READY);
        assert!(
            until(Duration::from_secs(5), || !c
                .conditions
                .is_set(condition_kind::FW_DRIFT, None))
            .await
        );

        // Also confirm `retime_allow` on an absent key of an unseeded set transitions it to
        // `SEED_REVOKED_UNSEEDED` so delayed seed cannot adopt a stale longer TTL.
        let f3 = fake(Duration::ZERO);
        f3.st().fail_dump.insert(
            sets::PICKET4.into(),
            (error_code::INTERNAL.into(), "dump timed out".into()),
        );
        let (c3, _ctl3) = client_t(&f3.path, |t| t.seed_wait = Duration::from_millis(100));
        c3.prepare(&cfg(1000)).await.unwrap();
        assert_eq!(c3.set_seed_state(SetId::P4), SEED_UNSEEDED);
        c3.retime_allow("dev-a", &[k_allow], 60);
        assert_eq!(c3.set_seed_state(SetId::P4), SEED_REVOKED_UNSEEDED);
    }

    #[tokio::test]
    async fn ensure_started_and_ended_mid_reconcile_defers_revoked_set_without_blocking_siblings() {
        let f = fake(Duration::ZERO);
        let k_p4_rev = pkey("192.168.1.95", "4.4.9.40");
        let k_p6_rev = FwKey {
            set: SetId::P6,
            src: Some("fd00::95".parse().unwrap()),
            dst: "2001:db8::40".parse().unwrap(),
        };
        let k_aba = pkey("192.168.1.10", "4.4.9.41");
        {
            let mut st = f.st();
            st.fail_dump.insert(
                sets::PICKET4.into(),
                (error_code::INTERNAL.into(), "dump timed out".into()),
            );
            st.fail_dump.insert(
                sets::PICKET6.into(),
                (error_code::INTERNAL.into(), "dump timed out".into()),
            );
        }
        let (c, _ctl) = client_t(&f.path, |t| {
            t.seed_wait = Duration::from_millis(100);
            t.reconnect = (Duration::from_millis(40), Duration::from_millis(80));
            t.drop_reconcile_every = Duration::from_millis(80);
        });
        c.prepare(&cfg(1000)).await.unwrap();
        c.config_active(&cfg(1000));
        assert!(
            until(Duration::from_secs(5), || {
                c.set_seeded(SetId::G4) && c.set_seeded(SetId::G6) && c.fast_up.load(Relaxed)
            })
            .await
        );
        // Mark both P4 and P6 revoked-unseeded so both await a clean comparison on the upcoming pass.
        c.revoke_allow("dev-a", &[k_p4_rev, k_p6_rev]);
        assert_eq!(c.set_seed_state(SetId::P4), SEED_REVOKED_UNSEEDED);
        assert_eq!(c.set_seed_state(SetId::P6), SEED_REVOKED_UNSEEDED);
        assert!(until(Duration::from_secs(5), || c.pending_fast_count(SetId::P4) == 0).await);

        // Pause `reconcile_sets` right AFTER `P4` dumps `[]` (when it starts dumping `P6`).
        let p6_entered = Arc::new(Notify::new());
        let p6_release = Arc::new(Notify::new());
        {
            let mut st = f.st();
            st.fail_dump.remove(sets::PICKET4);
            st.fail_dump.remove(sets::PICKET6);
            st.pause_dump_set = Some((
                sets::PICKET6.into(),
                Arc::clone(&p6_entered),
                Arc::clone(&p6_release),
            ));
        }
        c.reconcile_soon();
        tokio::time::timeout(Duration::from_secs(5), p6_entered.notified())
            .await
            .expect("reconcile_sets reached P6 dump right after dumping P4=[]");

        // ABA window: while `P6` dump is paused, an `ensure(k_aba)` on `P4` BOTH starts and ends
        // with `netlink_timeout` (0 -> 1 -> 0 pending_fast, empty shadow, empty inflight), leaving
        // `k_aba` present in the kernel behind the stale `P4=[]` dump.
        {
            let mut st = f.st();
            st.fail_dst = vec![(k_aba.dst, "netlink_timeout".into())];
        }
        let fw = ProfileFirewall {
            confirm_before_answer: true,
            ..ProfileFirewall::default()
        };
        let out = ensure(&c, &fw, "4.4.9.41", 240).await;
        assert!(out.servfail());
        assert_eq!(out.helper.as_deref(), Some("netlink_timeout"));
        assert!(until(Duration::from_secs(5), || c.pending_fast_count(SetId::P4) == 0).await);
        assert!(c.live_exp(&k_aba).is_none());

        // Reflect the ambiguous kernel insertion in `P4`'s dump and intercept the follow-up `P4`
        // retry dump so we can inspect the exact post-pass state deterministically.
        let p4_retry_entered = Arc::new(Notify::new());
        let p4_retry_release = Arc::new(Notify::new());
        {
            let mut st = f.st();
            st.dump.insert(sets::PICKET4.into(), vec![k_aba.entry(240)]);
            st.fail_dst.clear();
            st.pause_dump_set = Some((
                sets::PICKET4.into(),
                Arc::clone(&p4_retry_entered),
                Arc::clone(&p4_retry_release),
            ));
        }

        // Resume `P6` dump to finish the ABA pass.
        p6_release.notify_waiters();
        tokio::time::timeout(Duration::from_secs(5), p4_retry_entered.notified())
            .await
            .expect("deferred P4 schedules a retry dump");

        // Healthy revoked sibling `P6` (whose generation did not change) converged immediately,
        // while `P4` refused to mark ready on its stale `[]` dump.
        assert_eq!(
            c.set_seed_state(SetId::P6),
            SEED_READY,
            "healthy sibling P6 must converge independently on the same pass"
        );
        assert_eq!(
            c.set_seed_state(SetId::P4),
            SEED_REVOKED_UNSEEDED,
            "P4 must NOT mark ready after mid-reconcile ABA ensure"
        );
        assert!(!c.seeded.load(Relaxed));

        // Let the retry dump run: it observes `k_aba` in kernel `P4` and actively deletes it.
        p4_retry_release.notify_waiters();
        assert!(
            until(Duration::from_secs(5), || f
                .st()
                .deleted
                .iter()
                .any(|e| e.dst == k_aba.dst))
            .await,
            "retry reconcile must delete the ambiguous kernel entry left during ABA"
        );
        assert_eq!(c.set_seed_state(SetId::P4), SEED_REVOKED_UNSEEDED);

        // Once kernel `P4` reflects the deletion, the next uninterrupted clean pass marks `P4` ready.
        f.st().dump.insert(sets::PICKET4.into(), Vec::new());
        assert!(until(Duration::from_secs(5), || c.seeded.load(Relaxed)).await);
        assert_eq!(c.set_seed_state(SetId::P4), SEED_READY);
        assert!(
            until(Duration::from_secs(5), || !c
                .conditions
                .is_set(condition_kind::FW_DRIFT, None))
            .await
        );
    }

    #[tokio::test]
    async fn permanent_kernel_entry_is_reconciled_to_finite_expiry_without_blocking_siblings() {
        // Direct unit check of `reconcile_diff` for permanent (`timeout == 0`) kernel elements.
        let mut sh = Shadow::default();
        let now = 2000u64;
        let k_live = pkey("192.168.1.10", "4.4.9.60");
        let k_lapsed = pkey("192.168.1.10", "4.4.9.61");
        let k_absent = pkey("192.168.1.10", "4.4.9.62");
        sh.upsert(k_live, 0, Some(now + 60), owner_of("dev-a"), 900);
        sh.upsert(k_lapsed, 0, Some(now - 1), owner_of("dev-a"), 900);
        let d = reconcile_diff(
            &sh,
            &[(
                SetId::P4,
                vec![
                    (k_live, KernelExpiry::Permanent),
                    (k_lapsed, KernelExpiry::Permanent),
                    (k_absent, KernelExpiry::Permanent),
                ],
            )],
            now,
            now,
            &Default::default(),
        );
        assert_eq!(
            (d.missing, d.unknown, d.longer),
            (0, 2, 1),
            "permanent entry for live finite key is strictly longer; lapsed/absent are unknown: {d:?}"
        );
        assert_eq!(d.ensures, vec![(k_live, 60)]);
        assert_eq!(d.deletes, vec![k_lapsed, k_absent]);

        // End-to-end A: permanent kernel entry matching a live finite shadow allow defers `P4`
        // without blocking healthy siblings (`P6`, `G4`, `G6`), emits a finite overwriting ensure,
        // and converges once the kernel dump shows the finite timeout.
        let f = fake(Duration::ZERO);
        let src: IpAddr = "192.168.1.10".parse().unwrap();
        let dst: IpAddr = "4.4.9.63".parse().unwrap();
        let k_allow = FwKey {
            set: SetId::P4,
            src: Some(src),
            dst,
        };
        let k_g4 = FwKey {
            set: SetId::G4,
            src: None,
            dst: "8.8.4.4".parse().unwrap(),
        };
        {
            let mut st = f.st();
            st.fail_dump.insert(
                sets::PICKET4.into(),
                (error_code::INTERNAL.into(), "dump timed out".into()),
            );
            st.dump.insert(sets::PICKET_G4.into(), vec![k_g4.entry(180)]);
        }
        let (c, _ctl) = client_t(&f.path, |t| {
            t.seed_wait = Duration::from_millis(100);
            t.reconnect = (Duration::from_millis(40), Duration::from_millis(80));
            t.drop_reconcile_every = Duration::from_millis(80);
        });
        c.prepare(&cfg(1000)).await.unwrap();
        c.config_active(&cfg(1000));
        assert!(
            until(Duration::from_secs(5), || {
                c.set_seeded(SetId::P6)
                    && c.set_seeded(SetId::G4)
                    && c.set_seeded(SetId::G6)
                    && c.fast_up.load(Relaxed)
            })
            .await
        );
        assert_eq!(c.set_seed_state(SetId::P4), SEED_UNSEEDED);

        // Grant a finite 60 s allow, then present `(k_allow, timeout_s: 0)` in `P4`'s kernel dump.
        let granted = c.grant_allow("dev-a", &[src], dst, 60).await.unwrap();
        assert_eq!(granted, vec![k_allow]);
        assert!(until(Duration::from_secs(5), || c.pending_fast_count(SetId::P4) == 0).await);
        let ensured_after_grant = f.st().ensured.len();
        {
            let mut st = f.st();
            st.dump.insert(sets::PICKET4.into(), vec![k_allow.entry(0)]);
            st.fail_dump.remove(sets::PICKET4);
        }
        c.reconcile_soon();
        assert!(
            until(Duration::from_secs(5), || f
                .st()
                .ensured
                .iter()
                .skip(ensured_after_grant)
                .any(|e| e.dst == dst && e.timeout_s > 0 && e.timeout_s <= 65))
            .await,
            "reconcile must overwrite permanent kernel element with finite expiry"
        );
        assert_eq!(
            c.set_seed_state(SetId::P4),
            SEED_REVOKED_UNSEEDED,
            "P4 stays unready while kernel reports permanent entry"
        );
        assert!(c.conditions.is_set(condition_kind::FW_DRIFT, None));
        assert!(c.set_seeded(SetId::P6) && c.set_seeded(SetId::G4) && c.set_seeded(SetId::G6));

        // Once kernel dump reflects the finite timeout, `P4` becomes ready and `FW_DRIFT` clears.
        f.st().dump.insert(sets::PICKET4.into(), vec![k_allow.entry(60)]);
        assert!(until(Duration::from_secs(5), || c.seeded.load(Relaxed)).await);
        assert_eq!(c.set_seed_state(SetId::P4), SEED_READY);
        assert!(
            until(Duration::from_secs(5), || !c
                .conditions
                .is_set(condition_kind::FW_DRIFT, None))
            .await
        );

        // End-to-end B: startup seed encountering an orphan permanent kernel entry `(k_orphan, 0)`
        // defers `P4` readiness without blocking healthy siblings until reconcile deletes it.
        let f2 = fake(Duration::ZERO);
        let k_orphan = pkey("192.168.1.96", "4.4.9.64");
        {
            let mut st = f2.st();
            st.dump.insert(sets::PICKET4.into(), vec![k_orphan.entry(0)]);
            st.dump.insert(sets::PICKET_G4.into(), vec![k_g4.entry(180)]);
        }
        let (c2, _ctl2) = client_t(&f2.path, |t| {
            t.seed_wait = Duration::from_millis(100);
            t.reconnect = (Duration::from_millis(40), Duration::from_millis(80));
        });
        c2.prepare(&cfg(1000)).await.unwrap();
        c2.config_active(&cfg(1000));
        assert!(
            until(Duration::from_secs(5), || {
                c2.set_seeded(SetId::P6) && c2.set_seeded(SetId::G4) && c2.set_seeded(SetId::G6)
            })
            .await
        );
        assert!(
            until(Duration::from_secs(5), || f2
                .st()
                .deleted
                .iter()
                .any(|e| e.dst == k_orphan.dst))
            .await,
            "reconcile must delete orphan permanent kernel entry"
        );
        assert_eq!(c2.set_seed_state(SetId::P4), SEED_REVOKED_UNSEEDED);
        f2.st().dump.insert(sets::PICKET4.into(), Vec::new());
        assert!(until(Duration::from_secs(5), || c2.seeded.load(Relaxed)).await);
        assert_eq!(c2.set_seed_state(SetId::P4), SEED_READY);
    }

    #[test]
    fn reconcile_diff_monotonic_deadline_distinguishes_permanent_elapsed_and_slack() {
        let mut sh = Shadow::default();
        let obs = 100u64;
        let now = 112u64;
        let k_missing = pkey("192.168.1.20", "4.4.10.1");
        let k_slack = pkey("192.168.1.20", "4.4.10.2");
        let k_absent_past_slack = pkey("192.168.1.20", "4.4.10.3");
        let k_ok_aged = pkey("192.168.1.20", "4.4.10.4");
        let k_live_short = pkey("192.168.1.20", "4.4.10.5");
        let k_live_slack = pkey("192.168.1.20", "4.4.10.6");
        let k_perm_live = pkey("192.168.1.20", "4.4.10.7");
        let k_elapsed_unknown = pkey("192.168.1.20", "4.4.10.8");
        let k_perm_unknown = pkey("192.168.1.20", "4.4.10.9");

        // 1. Finite row with 10 s at t=100 expires at 110; at now=112 against desired 122 it is missing.
        sh.upsert(k_missing, 0, Some(122), owner_of("dev-a"), 50);
        // 2. Finite row elapsed at 110; desired 116 is within RECONCILE_SLACK (112+5=117) -> ordinary slack.
        sh.upsert(k_slack, 0, Some(116), owner_of("dev-a"), 50);
        // 3. Finite row elapsed at 110; desired 118 exceeds 112+5=117 -> actually absent/missing.
        sh.upsert(k_absent_past_slack, 0, Some(118), owner_of("dev-a"), 50);
        // 4. Finite row with 25 s at t=100 expires at 125; at now=112 against desired 125 it is exact
        //    (must NOT falsely report `longer` by adding 25 s to now=112!).
        sh.upsert(k_ok_aged, 0, Some(125), owner_of("dev-a"), 50);
        // 5. Still live at now=112 (115), desired 121 (115+5 < 121) -> missing; desired 120 -> within slack.
        sh.upsert(k_live_short, 0, Some(121), owner_of("dev-a"), 50);
        sh.upsert(k_live_slack, 0, Some(120), owner_of("dev-a"), 50);
        // 6. Permanent (timeout=0) against live desired 122 -> strictly longer (distinct from elapsed!).
        sh.upsert(k_perm_live, 0, Some(122), owner_of("dev-a"), 50);
        // 7. Absent from shadow: elapsed finite (110 <= 112) is gone (not unknown); permanent is unknown.

        let kernel = vec![(
            SetId::P4,
            vec![
                (k_missing, KernelExpiry::from_dump(obs, 10)),
                (k_slack, KernelExpiry::from_dump(obs, 10)),
                (k_absent_past_slack, KernelExpiry::from_dump(obs, 10)),
                (k_ok_aged, KernelExpiry::from_dump(obs, 25)),
                (k_live_short, KernelExpiry::from_dump(obs, 15)),
                (k_live_slack, KernelExpiry::from_dump(obs, 15)),
                (k_perm_live, KernelExpiry::from_dump(obs, 0)),
                (k_elapsed_unknown, KernelExpiry::from_dump(obs, 10)),
                (k_perm_unknown, KernelExpiry::from_dump(obs, 0)),
            ],
        )];
        let d = reconcile_diff(&sh, &kernel, now, obs, &Default::default());
        assert_eq!((d.missing, d.unknown, d.longer), (3, 1, 1), "{d:?}");
        assert_eq!(d.deletes, vec![k_perm_unknown]);
        assert!(d.ensures.contains(&(k_perm_live, 10)), "{d:?}");
        assert!(d.ensures.contains(&(k_missing, 10)), "{d:?}");
        assert!(d.ensures.contains(&(k_absent_past_slack, 6)), "{d:?}");
        assert!(d.ensures.contains(&(k_live_short, 9)), "{d:?}");
        assert!(!d.short.contains(&k_slack), "ordinary slack must not be missing");
        assert!(!d.short.contains(&k_ok_aged), "aged exact match must not drift");
        assert!(
            !d.short.contains(&k_live_slack),
            "live row within slack must not drift"
        );
        assert!(
            !d.ensures.iter().any(|(k, _)| *k == k_ok_aged),
            "must not falsely report longer"
        );
    }

    #[tokio::test]
    async fn dump_set_monotonic_deadlines_handle_multipage_sibling_delays_and_helper_sampling() {
        // Part A: Sibling delay during reconcile (`P4` dumped at t=100 with 10 s and 25 s rows,
        // `P6` paused while manual clock advances +12 s to t=112).
        let f = fake(Duration::ZERO);
        let src: IpAddr = "192.168.1.10".parse().unwrap();
        let k_short = FwKey {
            set: SetId::P4,
            src: Some(src),
            dst: "4.4.10.20".parse().unwrap(),
        };
        let k_exact = FwKey {
            set: SetId::P4,
            src: Some(src),
            dst: "4.4.10.21".parse().unwrap(),
        };
        let (c, _ctl) = client_t(&f.path, |t| {
            t.seed_wait = Duration::from_millis(200);
            t.reconnect = (Duration::from_millis(40), Duration::from_millis(80));
        });
        c.prepare(&cfg(1000)).await.unwrap();
        c.config_active(&cfg(1000));
        assert!(until(Duration::from_secs(5), || c.seeded.load(Relaxed)).await);

        // Advance manual clock to t >= 100 and plant shadow entries with `changed = 0` so
        // reconcile compares them: k_short desired = t + 22 (122), k_exact desired = t + 25 (125).
        c.advance_clock_s(100);
        let t0 = c.now_s();
        {
            let mut sh = c.shadow();
            sh.upsert(k_short, 0, Some(t0 + 22), owner_of("dev-a"), 1);
            sh.upsert(k_exact, 0, Some(t0 + 25), owner_of("dev-a"), 1);
            sh.confirm(&k_short);
            sh.confirm(&k_exact);
        }
        let p6_entered = Arc::new(Notify::new());
        let p6_release = Arc::new(Notify::new());
        let ensured_before = f.st().ensured.len();
        {
            let mut st = f.st();
            st.dump
                .insert(sets::PICKET4.into(), vec![k_short.entry(10), k_exact.entry(25)]);
            st.pause_dump_set = Some((
                sets::PICKET6.into(),
                Arc::clone(&p6_entered),
                Arc::clone(&p6_release),
            ));
        }
        c.reconcile_soon();
        tokio::time::timeout(Duration::from_secs(5), p6_entered.notified())
            .await
            .expect("P4 dumped at t0 before P6 paused");

        // Advance manual clock by +12 s while P6 is paused, then let reconcile finish.
        c.advance_clock_s(12);
        p6_release.notify_waiters();
        assert!(
            until(Duration::from_secs(5), || f
                .st()
                .ensured
                .iter()
                .skip(ensured_before)
                .any(|e| e.dst == k_short.dst))
            .await,
            "k_short (10 s at t0, desired t0+22) must be detected missing after +12 s sibling delay"
        );
        // k_exact (25 s at t0, desired t0+25) must NOT be falsely ensured as `longer`.
        assert!(
            !f.st()
                .ensured
                .iter()
                .skip(ensured_before)
                .any(|e| e.dst == k_exact.dst),
            "k_exact must not trigger false longer drift after sibling delay"
        );

        // Part B: Helper snapshot sample semantics on slow Page 1 capture (helper takes 6 s from
        // t1 to t1+6 and ages timeout_s from 20 -> 14 as of reply time t1+6).
        let k_slow = FwKey {
            set: SetId::P4,
            src: Some(src),
            dst: "4.4.10.22".parse().unwrap(),
        };
        let t1 = c.now_s();
        {
            let mut sh = c.shadow();
            sh.remove(&k_short);
            sh.remove(&k_exact);
            sh.upsert(k_slow, 0, Some(t1 + 20), owner_of("dev-a"), 1);
            sh.confirm(&k_slow);
        }
        let p4_entered = Arc::new(Notify::new());
        let p4_release = Arc::new(Notify::new());
        let ensured_before_b = f.st().ensured.len();
        {
            let mut st = f.st();
            st.dump.insert(sets::PICKET4.into(), vec![k_slow.entry(20)]);
            st.pause_dump_set = Some((
                sets::PICKET4.into(),
                Arc::clone(&p4_entered),
                Arc::clone(&p4_release),
            ));
        }
        c.reconcile_soon();
        tokio::time::timeout(Duration::from_secs(5), p4_entered.notified())
            .await
            .expect("P4 page 1 paused");
        // Helper takes 6 s to capture, so it replies at t1+6 with helper-aged `timeout_s = 14`.
        c.advance_clock_s(6);
        f.st().dump.insert(sets::PICKET4.into(), vec![k_slow.entry(14)]);
        let served_before = c.reconcile_served.load(Relaxed);
        p4_release.notify_waiters();
        assert!(
            until(Duration::from_secs(5), || c.reconcile_served.load(Relaxed)
                > served_before)
            .await
        );
        assert!(
            !f.st()
                .ensured
                .iter()
                .skip(ensured_before_b)
                .any(|e| e.dst == k_slow.dst),
            "helper-aged page 1 (timeout=14 at t1+6 -> t1+20) must match shadow t1+20 without drift"
        );
        assert!(
            until(Duration::from_secs(5), || !c
                .conditions
                .is_set(condition_kind::FW_DRIFT, None))
            .await
        );

        // Part C: Multi-page dump during seeding with +12 s gap between Page 1 and Page 2:
        // - Page 1 at t2 has `k_p1_elapsed` (10 s -> t2+10) and `k_p1_live` (40 s -> t2+40).
        // - Manual clock advances +12 s before Page 2; helper ages Page 2 row `k_p2_live` (28 s ->
        //   t2+40) and omits expired entries; `seed_entries` runs at t2+12.
        // - Verify: `k_p1_elapsed` is NOT adopted (did not fabricate t2+22!), while `k_p1_live` and
        //   `k_p2_live` are both adopted at exact monotonic deadline `t2 + 40` (within 1 s).
        let f2 = fake(Duration::ZERO);
        let k_p1_elapsed = pkey("192.168.1.30", "4.4.10.30");
        let k_p1_live = pkey("192.168.1.30", "4.4.10.31");
        let k_p2_live = pkey("192.168.1.30", "4.4.10.32");
        let p2_entered = Arc::new(Notify::new());
        let p2_release = Arc::new(Notify::new());
        {
            let mut st = f2.st();
            st.dump_page_limit = Some(2);
            st.dump.insert(
                sets::PICKET4.into(),
                vec![k_p1_elapsed.entry(10), k_p1_live.entry(40), k_p2_live.entry(40)],
            );
            st.pause_dump_cursor = Some(DumpCursorPause {
                set: sets::PICKET4.into(),
                cursor: Some("2".into()),
                entered: Arc::clone(&p2_entered),
                release: Arc::clone(&p2_release),
            });
        }
        let (c2, _ctl2) = client_t(&f2.path, |t| {
            t.seed_wait = Duration::from_millis(100);
            t.reconnect = (Duration::from_millis(40), Duration::from_millis(80));
        });
        c2.advance_clock_s(200);
        let t2 = c2.now_s();
        c2.prepare(&cfg(1000)).await.unwrap();
        c2.config_active(&cfg(1000));
        tokio::time::timeout(Duration::from_secs(5), p2_entered.notified())
            .await
            .expect("P4 reached page 2 cursor after receiving page 1 at t2");

        // Advance +12 s before Page 2 and age Page 2's entry in the fake helper to 28 s (matching
        // real helper `slice_rows` semantics).
        c2.advance_clock_s(12);
        f2.st().dump.insert(
            sets::PICKET4.into(),
            vec![k_p1_elapsed.entry(10), k_p1_live.entry(40), k_p2_live.entry(28)],
        );
        p2_release.notify_waiters();
        assert!(until(Duration::from_secs(5), || c2.seeded.load(Relaxed)).await);

        assert!(
            c2.live_exp(&k_p1_elapsed).is_none(),
            "elapsed page-1 row must NOT be adopted with fabricated lifetime at seed time"
        );
        let exp1 = c2.live_exp(&k_p1_live).expect("live page-1 row must be adopted");
        let exp2 = c2
            .live_exp(&k_p2_live)
            .expect("helper-aged page-2 row must be adopted");
        assert!(
            exp1.abs_diff(t2 + 40) <= 2,
            "page-1 live row must keep deadline ~{} (not inflated by +12 s), got {exp1}",
            t2 + 40
        );
        assert!(
            exp2.abs_diff(t2 + 40) <= 2,
            "page-2 helper-aged row must keep matching deadline ~{}, got {exp2}",
            t2 + 40
        );
        assert!(
            exp1.abs_diff(exp2) <= 1,
            "page-1 ({exp1}) and page-2 ({exp2}) rows with identical true expiry must agree"
        );
    }

    #[tokio::test]
    async fn recreation_during_dump_with_delayed_resend_defers_recreated_set_and_converges() {
        let f = fake(Duration::ZERO);
        let src: IpAddr = "192.168.1.10".parse().unwrap();
        let k_live = FwKey {
            set: SetId::P4,
            src: Some(src),
            dst: "4.4.11.1".parse().unwrap(),
        };
        let k_p4_rev = pkey("192.168.1.97", "4.4.11.2");
        let k_p6_rev = FwKey {
            set: SetId::P6,
            src: Some("fd00::97".parse().unwrap()),
            dst: "2001:db8::1102".parse().unwrap(),
        };
        {
            let mut st = f.st();
            st.fail_dump.insert(
                sets::PICKET4.into(),
                (error_code::INTERNAL.into(), "dump timed out".into()),
            );
            st.fail_dump.insert(
                sets::PICKET6.into(),
                (error_code::INTERNAL.into(), "dump timed out".into()),
            );
        }
        let (c, _ctl) = client_t(&f.path, |t| {
            t.seed_wait = Duration::from_millis(100);
            t.reconnect = (Duration::from_millis(40), Duration::from_millis(80));
            t.drop_reconcile_every = Duration::from_millis(80);
        });
        c.prepare(&cfg(1000)).await.unwrap();
        c.config_active(&cfg(1000));
        assert!(
            until(Duration::from_secs(5), || {
                c.set_seeded(SetId::G4) && c.set_seeded(SetId::G6) && c.fast_up.load(Relaxed)
            })
            .await
        );
        // Grant a live key on P4, then mark both P4 and P6 revoked-unseeded so both await a clean
        // pass. Backdate `changed` so `k_live` is compared (not skipped by `recent(e)`).
        let granted = c.grant_allow("dev-a", &[src], k_live.dst, 300).await.unwrap();
        assert_eq!(granted, vec![k_live]);
        assert!(until(Duration::from_secs(5), || c.pending_fast_count(SetId::P4) == 0).await);
        {
            let mut sh = c.shadow();
            sh.map.get_mut(&k_live).unwrap().changed = 0;
        }
        c.revoke_allow("dev-a", &[k_p4_rev, k_p6_rev]);
        assert_eq!(c.set_seed_state(SetId::P4), SEED_REVOKED_UNSEEDED);
        assert_eq!(c.set_seed_state(SetId::P6), SEED_REVOKED_UNSEEDED);
        assert!(until(Duration::from_secs(5), || c.pending_fast_count(SetId::P4) == 0).await);

        // Start a reconcile pass where P4 dumps `[k_live]` cleanly BEFORE set recreation, and pause
        // on P6 dump so P4's dump is already captured.
        let p6_entered = Arc::new(Notify::new());
        let p6_release = Arc::new(Notify::new());
        {
            let mut st = f.st();
            st.dump.insert(sets::PICKET4.into(), vec![k_live.entry(300)]);
            st.fail_dump.remove(sets::PICKET4);
            st.fail_dump.remove(sets::PICKET6);
            st.pause_dump_set = Some((
                sets::PICKET6.into(),
                Arc::clone(&p6_entered),
                Arc::clone(&p6_release),
            ));
        }
        c.reconcile_soon();
        tokio::time::timeout(Duration::from_secs(5), p6_entered.notified())
            .await
            .expect("P4 dumped before recreation and pass paused at P6");

        // Block `fast_tx` permits so the async `send_bulk` spawned by `RULES_REPAIRED` is delayed at
        // the outbox (`pending_fast_count(P4)` stays 0!) while `RULES_REPAIRED` fires mid-pass.
        let held_fast_permits = c.fast_tx.reserve_many(c.fast_tx.max_capacity()).await.unwrap();
        let ensured_before_recreate = f.st().ensured.len();
        f.event(
            kind::RULES_REPAIRED,
            serde_json::json!({
                "missing": ["set picket4"],
                "gap_ms": 5,
                "recreated_sets": [sets::PICKET4],
            }),
        );
        assert!(
            until(Duration::from_secs(5), || c.repairs(SetId::P4) == 1).await,
            "RULES_REPAIRED must be processed while P6 dump is paused"
        );
        assert_eq!(
            c.pending_fast_count(SetId::P4),
            0,
            "async resend must still be delayed at the outbox"
        );

        // The recreated kernel set `picket4` is now empty; intercept the follow-up P4 retry dump.
        let p4_retry_entered = Arc::new(Notify::new());
        let p4_retry_release = Arc::new(Notify::new());
        {
            let mut st = f.st();
            st.dump.insert(sets::PICKET4.into(), Vec::new());
            st.pause_dump_set = Some((
                sets::PICKET4.into(),
                Arc::clone(&p4_retry_entered),
                Arc::clone(&p4_retry_release),
            ));
        }

        // Release P6 dump to finish the pass whose P4 dump preceded recreation.
        p6_release.notify_waiters();
        tokio::time::timeout(Duration::from_secs(5), p4_retry_entered.notified())
            .await
            .expect("deferred P4 schedules a retry dump");

        // Independent sibling P6 converged cleanly on that pass; recreated P4 stayed unready even
        // though its pre-recreation dump had zero diff and `pending_fast_count(P4) == 0`.
        assert_eq!(c.set_seed_state(SetId::P6), SEED_READY);
        assert_eq!(
            c.set_seed_state(SetId::P4),
            SEED_REVOKED_UNSEEDED,
            "recreation generation guard must defer P4 despite pre-recreation dump and delayed resend"
        );
        assert!(!c.seeded.load(Relaxed));

        // Release outbox permits and retry dump: delayed resend delivers `k_live`, then P4 converges.
        drop(held_fast_permits);
        p4_retry_release.notify_waiters();
        assert!(
            until(Duration::from_secs(5), || f
                .st()
                .ensured
                .iter()
                .skip(ensured_before_recreate)
                .any(|e| e.dst == k_live.dst))
            .await,
            "delayed outbox resend must restore k_live after permits unblock"
        );
        f.st().dump.insert(sets::PICKET4.into(), vec![k_live.entry(300)]);
        assert!(until(Duration::from_secs(5), || c.seeded.load(Relaxed)).await);
        assert_eq!(c.set_seed_state(SetId::P4), SEED_READY);
        assert!(
            until(Duration::from_secs(5), || !c
                .conditions
                .is_set(condition_kind::FW_DRIFT, None))
            .await
        );
    }

    #[tokio::test]
    async fn recreation_during_unseeded_dump_rejects_pre_recreation_adoption_without_blocking_siblings() {
        let f = fake(Duration::ZERO);
        let k_old = pkey("192.168.1.98", "4.4.11.10");
        let k_p1_2 = pkey("192.168.1.98", "4.4.11.11");
        let k_g4 = FwKey {
            set: SetId::G4,
            src: None,
            dst: "8.8.4.4".parse().unwrap(),
        };
        let p2_entered = Arc::new(Notify::new());
        let p2_release = Arc::new(Notify::new());
        {
            let mut st = f.st();
            st.dump_page_limit = Some(1);
            st.dump
                .insert(sets::PICKET4.into(), vec![k_old.entry(240), k_p1_2.entry(240)]);
            st.dump.insert(sets::PICKET_G4.into(), vec![k_g4.entry(180)]);
            st.pause_dump_cursor = Some(DumpCursorPause {
                set: sets::PICKET4.into(),
                cursor: Some("1".into()),
                entered: Arc::clone(&p2_entered),
                release: Arc::clone(&p2_release),
            });
        }
        let (c, _ctl) = client_t(&f.path, |t| {
            t.seed_wait = Duration::from_millis(100);
            t.reconnect = (Duration::from_millis(40), Duration::from_millis(80));
        });
        c.prepare(&cfg(1000)).await.unwrap();
        c.config_active(&cfg(1000));
        tokio::time::timeout(Duration::from_secs(5), p2_entered.notified())
            .await
            .expect("P4 seed dump captured pre-recreation page 1 and paused on page 2");

        // Helper recreates P4 while its unseeded dump is mid-pagination.
        f.event(
            kind::RULES_REPAIRED,
            serde_json::json!({
                "missing": ["set picket4"],
                "gap_ms": 5,
                "recreated_sets": [sets::PICKET4],
            }),
        );
        assert!(until(Duration::from_secs(5), || c.repairs(SetId::P4) == 1).await);

        // Hold the post-seed reconcile pass on P4 so we observe state right after `seed()` finishes.
        let rec_entered = Arc::new(Notify::new());
        let rec_release = Arc::new(Notify::new());
        {
            let mut st = f.st();
            st.pause_dump_set = Some((
                sets::PICKET4.into(),
                Arc::clone(&rec_entered),
                Arc::clone(&rec_release),
            ));
        }
        p2_release.notify_waiters();
        tokio::time::timeout(Duration::from_secs(5), rec_entered.notified())
            .await
            .expect("seed finished and post-seed reconcile reached P4");

        // Healthy siblings seeded cleanly, while recreated P4 rejected adopting pre-recreation rows.
        assert!(c.set_seeded(SetId::P6) && c.set_seeded(SetId::G4) && c.set_seeded(SetId::G6));
        assert_eq!(c.set_seed_state(SetId::P4), SEED_REVOKED_UNSEEDED);
        assert!(
            c.live_exp(&k_old).is_none() && c.live_exp(&k_p1_2).is_none(),
            "stale pre-recreation rows must never be adopted into shadow"
        );

        // Post-recreation kernel P4 is empty: releasing reconcile converges P4 cleanly to ready.
        f.st().dump.insert(sets::PICKET4.into(), Vec::new());
        rec_release.notify_waiters();
        assert!(until(Duration::from_secs(5), || c.seeded.load(Relaxed)).await);
        assert_eq!(c.set_seed_state(SetId::P4), SEED_READY);
        assert!(c.live_exp(&k_old).is_none());
    }

    #[tokio::test]
    async fn dump_sampled_at_ms_handles_transport_delay_rounding_cursor_retry_restart_and_compat() {
        // 1. Exact half-second rounding matching helper `dump.rs` (`HALF_SEC_MINUS_1_NS`) and
        //    signed monotonic lag handling (including samples before edge startup and future clamp).
        assert_eq!(KernelExpiry::remaining_s(10_500, 10_000), None);
        assert_eq!(KernelExpiry::remaining_s(10_501, 10_000), Some(1));
        assert_eq!(KernelExpiry::remaining_s(11_500, 10_000), Some(1));
        assert_eq!(KernelExpiry::remaining_s(11_501, 10_000), Some(2));

        let pre_start_expired = KernelExpiry::from_dump_ms(1_000, 10_000, 4);
        assert_eq!(pre_start_expired, KernelExpiry::FiniteMs(0));
        assert_eq!(KernelExpiry::remaining_s(0, 1_000), None);

        let pre_start_live = KernelExpiry::from_dump_ms(1_000, 2_000, 10);
        assert_eq!(pre_start_live, KernelExpiry::FiniteMs(9_000));
        assert_eq!(KernelExpiry::remaining_s(9_000, 1_000), Some(8));

        // Future-dated `sampled_at_ms` is clamped to receipt time (lag = 0, never inflates).
        assert_eq!(FwClient::dump_page_lag_ms(Some(200_000), 100_000), 0);
        assert_eq!(FwClient::dump_page_lag_ms(Some(94_000), 100_000), 6_000);
        assert_eq!(FwClient::dump_page_lag_ms(None, 100_000), 0);

        // Transport delay in `reconcile_diff_ms`: sampled at t=100s with timeout_s=4, read at
        // t=106s (lag=6000ms) -> expired (NOT revived to 110s!), while permanent (timeout=0)
        // remains distinct and flagged.
        let mut sh = Shadow::default();
        let k_elapsed = pkey("192.168.1.40", "4.4.12.1");
        let k_perm = pkey("192.168.1.40", "4.4.12.2");
        sh.upsert(k_elapsed, 0, Some(120), owner_of("dev-a"), 50);
        sh.upsert(k_perm, 0, Some(120), owner_of("dev-a"), 50);
        let kernel = vec![(
            SetId::P4,
            vec![
                (k_elapsed, KernelExpiry::from_dump_ms(106_000, 6_000, 4)),
                (k_perm, KernelExpiry::from_dump_ms(106_000, 6_000, 0)),
            ],
        )];
        let diff = reconcile_diff_ms(&sh, &kernel, 106_000, 100, &Default::default());
        assert_eq!((diff.missing, diff.unknown, diff.longer), (1, 0, 1), "{diff:?}");
        assert!(diff.short.contains(&k_elapsed));
        assert!(diff.ensures.iter().any(|(k, _)| *k == k_perm));

        // 2. End-to-end transport delay during `seed`: helper samples `k_exp` (4 s), `k_half_live`
        //    (7 s -> at +6499 ms has 501 ms left -> rounds to 1 s -> adopted), `k_half_gone`
        //    (6 s -> at +6499 ms elapsed -> not adopted), and `k_live` (25 s) at `t0`. Reply is
        //    delayed +6499 ms in transport while edge clock advances to `t0 + 6499 ms`.
        let f = fake(Duration::ZERO);
        let k_exp = pkey("192.168.1.41", "4.4.12.10");
        let k_live = pkey("192.168.1.41", "4.4.12.11");
        let k_half_live = pkey("192.168.1.41", "4.4.12.13");
        let p4_entered = Arc::new(Notify::new());
        let p4_release = Arc::new(Notify::new());
        let (c, _ctl) = client_t(&f.path, |t| {
            t.seed_wait = Duration::from_millis(100);
            t.reconnect = (Duration::from_millis(40), Duration::from_millis(80));
        });
        c.advance_clock_s(100);
        let t0_s = c.now_s();
        let t0_mono_ms = c.mono_now_ms();
        {
            let mut st = f.st();
            st.hello_incarnations.insert(sets::PICKET4.into(), 5);
            st.dump_incarnations.insert(sets::PICKET4.into(), 5);
            st.dump.insert(
                sets::PICKET4.into(),
                vec![k_exp.entry(4), k_live.entry(25), k_half_live.entry(7)],
            );
            st.dump_sampled_at_ms.insert(sets::PICKET4.into(), t0_mono_ms);
            // Also exercise `CURSOR_EXPIRED` retry before delivering the page.
            st.fail_dump_once.insert(
                sets::PICKET4.into(),
                (error_code::CURSOR_EXPIRED.into(), "cursor expired".into()),
            );
            st.pause_dump_set = Some((
                sets::PICKET4.into(),
                Arc::clone(&p4_entered),
                Arc::clone(&p4_release),
            ));
        }
        c.prepare(&cfg(1000)).await.unwrap();
        c.config_active(&cfg(1000));
        tokio::time::timeout(Duration::from_secs(5), p4_entered.notified())
            .await
            .expect("P4 seed dump reached fake helper");
        // Advance edge clock +6200 ms before releasing reply (simulates 6.2 s transport delay):
        // k_exp (4 s) expired 2.2 s ago; k_half_live (7 s) still has ~800 ms (> 500 ms -> 1 s).
        c.advance_clock_ms(6_200);
        p4_release.notify_waiters();
        assert!(until(Duration::from_secs(5), || c.seeded.load(Relaxed)).await);

        assert!(
            c.live_exp(&k_exp).is_none(),
            "4 s row sampled 6.2 s ago must NOT be adopted or revived"
        );
        assert!(
            c.live_exp(&k_half_live).is_some(),
            "7 s row with ~800 ms left (> 500 ms half-second rounding boundary) remains live"
        );
        let adopted = c
            .live_exp(&k_live)
            .expect("25 s row sampled 6.4 s ago is still live");
        assert!(
            adopted.abs_diff(t0_s + 25) <= 2,
            "25 s row sampled at t0={t0_s} must anchor to ~{} (not +6.4 s inflated), got {adopted}",
            t0_s + 25
        );

        // 3. Helper restart resets incarnation from 5 -> 1 while sharing `CLOCK_MONOTONIC`, and
        //    omitting `sampled_at_ms` (`None`) preserves arrival-time backward compatibility.
        let k_after_restart = pkey("192.168.1.41", "4.4.12.12");
        let t1_s = c.now_s();
        let t1_mono_ms = c.mono_now_ms();
        {
            let mut sh = c.shadow();
            sh.remove(&k_live);
            sh.remove(&k_half_live);
            sh.upsert(k_after_restart, 0, Some(t1_s + 25), owner_of("dev-a"), 1);
            sh.confirm(&k_after_restart);
        }
        let ensured_before_restart = f.st().ensured.len();
        {
            let mut st = f.st();
            st.hello_incarnations.insert(sets::PICKET4.into(), 1);
            st.dump_incarnations.insert(sets::PICKET4.into(), 1);
            // Sampled at `t1_mono_ms` with `timeout_s = 4`, delayed +6 s -> must detect missing!
            st.dump
                .insert(sets::PICKET4.into(), vec![k_after_restart.entry(4)]);
            st.dump_sampled_at_ms.insert(sets::PICKET4.into(), t1_mono_ms);
        }
        c.advance_clock_s(6);
        f.restart();
        assert!(
            until(Duration::from_secs(5), || f
                .st()
                .ensured
                .iter()
                .skip(ensured_before_restart)
                .any(|e| e.dst == k_after_restart.dst))
            .await,
            "after helper restart (inc 5 -> 1), shared CLOCK_MONOTONIC must still detect 4 s row sampled 6 s ago as missing"
        );
        assert_eq!(c.known_incarnation(SetId::P4), 1);

        // Backward-compatibility check: older helper omits `sampled_at_ms` (`None`) -> falls back
        // cleanly to arrival time and clears drift.
        {
            let mut st = f.st();
            st.dump_sampled_at_ms.remove(sets::PICKET4);
            st.dump.insert(
                sets::PICKET4.into(),
                vec![k_after_restart.entry((t1_s + 25).saturating_sub(c.now_s()) as u32)],
            );
        }
        let served_before_compat = c.reconcile_served.load(Relaxed);
        c.reconcile_soon();
        assert!(
            until(Duration::from_secs(5), || c.reconcile_served.load(Relaxed)
                > served_before_compat)
            .await
        );
        assert!(
            until(Duration::from_secs(5), || !c
                .conditions
                .is_set(condition_kind::FW_DRIFT, None))
            .await
        );
    }

    #[derive(Clone)]
    struct TestGate {
        inner: Arc<(std::sync::Mutex<(bool, bool)>, std::sync::Condvar)>,
    }

    struct TestGateGuard(TestGate);

    impl Drop for TestGateGuard {
        fn drop(&mut self) {
            self.0.release();
        }
    }

    impl TestGate {
        fn new() -> (Self, TestGateGuard) {
            let g = Self {
                inner: Arc::new((std::sync::Mutex::new((false, false)), std::sync::Condvar::new())),
            };
            let guard = TestGateGuard(g.clone());
            (g, guard)
        }

        fn enter_and_wait(&self, timeout: Duration) -> bool {
            let (m, cv) = &*self.inner;
            let mut g = m.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            g.0 = true;
            cv.notify_all();
            let (_g, wait) = cv
                .wait_timeout_while(g, timeout, |s| !s.1)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            !wait.timed_out()
        }

        fn wait_entered(&self, timeout: Duration) {
            let (m, cv) = &*self.inner;
            let g = m.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let (_g, wait) = cv
                .wait_timeout_while(g, timeout, |s| !s.0)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            assert!(!wait.timed_out(), "timed out waiting for test gate entry");
        }

        fn release(&self) {
            let (m, cv) = &*self.inner;
            let mut g = m.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            g.1 = true;
            cv.notify_all();
        }
    }

    #[tokio::test]
    async fn real_helper_recreation_during_dump_never_adopts_or_resends_stale_entries_and_converges() {
        use std::net::Ipv4Addr;
        use std::sync::mpsc::sync_channel;

        use picket_edge_helper::backend::{Backend, SetOp};
        use picket_edge_helper::engine::{self, Cmd, Engine};
        use picket_edge_helper::fake::FakeBackend;
        use picket_edge_helper::fast;
        use picket_edge_helper::ipset::Elem;
        use picket_edge_helper::iptables::{Family, Platform, TableName};
        use picket_edge_helper::server::{self, Server, ServerConfig};
        use picket_edge_helper::shared::Shared;

        let fx = |name: &str| {
            let p = format!("{}/../../fixtures/unifi/{name}", env!("CARGO_MANIFEST_DIR"));
            std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
        };
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("helper.sock");
        let b = Arc::new(FakeBackend::with_host_mono());
        b.set_table(
            Family::V4,
            TableName::Filter,
            &fx("filter-block-all-reject.rules"),
        );
        b.set_table(
            Family::V6,
            TableName::Filter,
            &fx("filter6-block-all-reject.rules"),
        );
        let shared = Shared::new();
        let mut eng = Engine::new(b.clone(), shared.clone(), Platform::Unifi);
        eng.startup();
        let (etx, erx) = sync_channel::<Cmd>(16);
        std::thread::spawn(move || engine::run(eng, erx));
        let fast_h = fast::spawn(b.clone(), shared.clone(), etx.clone()).unwrap();
        let listener = server::bind(&sock_path, None).unwrap();
        let listener = tokio::net::UnixListener::from_std(listener).unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let me = rustix::process::getuid().as_raw();
        let srv = Server::new(
            b.clone(),
            shared.clone(),
            etx.clone(),
            fast_h,
            ServerConfig {
                edge_uid: Some(me),
                admin_uid: me,
                edge_conns: 8,
                admin_conns: 8,
                ..ServerConfig::default()
            },
        );
        tokio::spawn(srv.serve(listener, stop_rx));

        // Seed pre-recreation entry `k_stale` in `picket4` and healthy entry `k_g4` in `picket-g4`.
        let k_stale = pkey("192.168.1.77", "4.4.13.1");
        let k_g4 = FwKey {
            set: SetId::G4,
            src: None,
            dst: "8.8.13.1".parse().unwrap(),
        };
        assert!(
            b.ipset_add(&[
                SetOp {
                    set: sets::PICKET4,
                    elem: Elem::host_pair(
                        Ipv4Addr::new(192, 168, 1, 77).into(),
                        Ipv4Addr::new(4, 4, 13, 1).into(),
                    ),
                    timeout: Some(300),
                },
                SetOp {
                    set: sets::PICKET_G4,
                    elem: Elem::ip(Ipv4Addr::new(8, 8, 13, 1).into()),
                    timeout: Some(240),
                },
            ])
            .iter()
            .all(Result::is_ok)
        );
        let inc0 = shared.set_incarnation(sets::PICKET4);

        // Pause helper `dump(picket4)` right after pre-recreation capture completes.
        let (gate, _gate_guard) = TestGate::new();
        let gate_hook = gate.clone();
        b.st().on_list_after = Some(Box::new(move |_| {
            assert!(
                gate_hook.enter_and_wait(Duration::from_secs(3)),
                "real-helper capture gate released in time"
            );
        }));

        let (c, _ctl) = client_t(&sock_path, |t| {
            t.seed_wait = Duration::from_millis(100);
            t.reconnect = (Duration::from_millis(40), Duration::from_millis(80));
        });
        c.prepare(&cfg(1000)).await.unwrap();
        c.config_active(&cfg(1000));

        // Wait until real helper captured `k_stale` from pre-recreation `picket4`.
        let wait_gate = gate.clone();
        tokio::task::spawn_blocking(move || wait_gate.wait_entered(Duration::from_secs(5)))
            .await
            .unwrap();

        // Destroy and recreate `picket4` via real helper Engine while dump is paused.
        b.destroy_behind_back(sets::PICKET4);
        etx.send(Cmd::Trigger).unwrap();
        assert!(
            until(Duration::from_secs(5), || {
                let cur = shared.set_incarnation(sets::PICKET4);
                cur > inc0
                    && shared.set_incarnation_stable(sets::PICKET4, cur)
                    && b.ipset_header(sets::PICKET4).unwrap().is_some()
            })
            .await,
            "engine must recreate picket4 and advance its incarnation"
        );
        let inc1 = shared.set_incarnation(sets::PICKET4);
        tokio::time::sleep(Duration::from_millis(30)).await;

        // Release pre-recreation capture: helper MUST flush `rules_repaired` first and return
        // `cursor_expired`; real FwClient MUST NOT adopt or resend `k_stale`, while `picket-g4`
        // adopts `k_g4` cleanly and all sets converge to ready.
        gate.release();
        assert!(until(Duration::from_secs(5), || c.seeded.load(Relaxed)).await);
        assert_eq!(c.set_seed_state(SetId::P4), SEED_READY);
        assert_eq!(c.known_incarnation(SetId::P4), inc1);
        assert!(
            c.live_exp(&k_stale).is_none(),
            "stale pre-recreation entry must NEVER be adopted into shadow"
        );
        assert!(
            b.members(sets::PICKET4).is_empty(),
            "stale pre-recreation entry must NEVER be resent into recreated picket4"
        );
        assert!(
            c.live_exp(&k_g4).is_some(),
            "healthy sibling picket-g4 must still adopt its entry cleanly"
        );
        assert!(
            until(Duration::from_secs(5), || !c
                .conditions
                .is_set(condition_kind::FW_DRIFT, None))
            .await
        );

        // Now grant a real live entry on `picket4`, recreate `picket4` again with outbox permits
        // briefly blocked, and verify real helper + real FwClient resend `k_live` and converge.
        let src: IpAddr = "192.168.1.78".parse().unwrap();
        let k_live = FwKey {
            set: SetId::P4,
            src: Some(src),
            dst: "4.4.13.2".parse().unwrap(),
        };
        let granted = c.grant_allow("dev-real", &[src], k_live.dst, 300).await.unwrap();
        assert_eq!(granted, vec![k_live]);
        assert_eq!(b.members(sets::PICKET4).len(), 1);

        let held_permits = c.fast_tx.reserve_many(c.fast_tx.max_capacity()).await.unwrap();
        b.destroy_behind_back(sets::PICKET4);
        etx.send(Cmd::Trigger).unwrap();
        assert!(
            until(Duration::from_secs(5), || {
                let cur = shared.set_incarnation(sets::PICKET4);
                cur > inc1
                    && shared.set_incarnation_stable(sets::PICKET4, cur)
                    && b.ipset_header(sets::PICKET4).unwrap().is_some()
            })
            .await
        );
        let inc2 = shared.set_incarnation(sets::PICKET4);
        assert!(until(Duration::from_secs(5), || c.known_incarnation(SetId::P4) == inc2).await);
        assert!(b.members(sets::PICKET4).is_empty());
        drop(held_permits);
        assert!(
            until(Duration::from_secs(5), || b.members(sets::PICKET4).len() == 1).await,
            "real edge must resend live allow after outbox unblocks on second recreation"
        );
        assert!(
            until(Duration::from_secs(5), || c.unconfirmed_count() == 0).await,
            "resent entry must confirm cleanly in recreated incarnation"
        );
        stop_tx.send(true).unwrap();
    }

    #[tokio::test]
    async fn real_helper_no_set_incarnation_recreation_and_legitimate_absence() {
        use std::net::Ipv4Addr;
        use std::sync::mpsc::sync_channel;

        use picket_edge_helper::backend::{Backend, SetOp};
        use picket_edge_helper::engine::{self, Cmd, Engine};
        use picket_edge_helper::fake::FakeBackend;
        use picket_edge_helper::fast;
        use picket_edge_helper::ipset::Elem;
        use picket_edge_helper::iptables::{Family, Platform, TableName};
        use picket_edge_helper::server::{self, Server, ServerConfig};
        use picket_edge_helper::shared::Shared;

        let spawn_real_helper = || {
            let fx = |name: &str| {
                let p = format!("{}/../../fixtures/unifi/{name}", env!("CARGO_MANIFEST_DIR"));
                std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
            };
            let dir = tempfile::tempdir().unwrap();
            let sock_path = dir.path().join("helper.sock");
            let b = Arc::new(FakeBackend::with_host_mono());
            b.set_table(
                Family::V4,
                TableName::Filter,
                &fx("filter-block-all-reject.rules"),
            );
            b.set_table(
                Family::V6,
                TableName::Filter,
                &fx("filter6-block-all-reject.rules"),
            );
            let shared = Shared::new();
            let mut eng = Engine::new(b.clone(), shared.clone(), Platform::Unifi);
            eng.startup();
            let (etx, erx) = sync_channel::<Cmd>(16);
            std::thread::spawn(move || engine::run(eng, erx));
            let fast_h = fast::spawn(b.clone(), shared.clone(), etx.clone()).unwrap();
            let listener = server::bind(&sock_path, None).unwrap();
            let listener = tokio::net::UnixListener::from_std(listener).unwrap();
            let (stop_tx, stop_rx) = watch::channel(false);
            let me = rustix::process::getuid().as_raw();
            let srv = Server::new(
                b.clone(),
                shared.clone(),
                etx.clone(),
                fast_h,
                ServerConfig {
                    edge_uid: Some(me),
                    admin_uid: me,
                    edge_conns: 8,
                    admin_conns: 8,
                    ..ServerConfig::default()
                },
            );
            tokio::spawn(srv.serve(listener, stop_rx));
            (dir, sock_path, b, shared, etx, stop_tx)
        };

        // Order 1: Helper observes `no_set` for `picket4` at `inc0`, pauses before returning;
        // real Engine recreates `picket4` (`inc1 > inc0`) and the replacement holds an unowned
        // entry `k_unowned`. Helper must replace stale `no_set` with `rules_repaired` +
        // `cursor_expired`; real FwClient retries, reconciles (evicting `k_unowned` instead of
        // marking replacement ready from stale absence), adopts healthy `picket-g4`, and converges.
        let (_dir1, sock1, b1, shared1, etx1, stop1) = spawn_real_helper();
        let k_g4 = FwKey {
            set: SetId::G4,
            src: None,
            dst: "8.8.14.1".parse().unwrap(),
        };
        assert!(
            b1.ipset_add(&[SetOp {
                set: sets::PICKET_G4,
                elem: Elem::ip(Ipv4Addr::new(8, 8, 14, 1).into()),
                timeout: Some(240),
            }])
            .iter()
            .all(Result::is_ok)
        );
        b1.destroy_behind_back(sets::PICKET4);
        let inc0 = shared1.set_incarnation(sets::PICKET4);

        let (gate, _gate_guard) = TestGate::new();
        let gate_hook = gate.clone();
        b1.st().on_list_no_set = Some(Box::new(move |_| {
            assert!(
                gate_hook.enter_and_wait(Duration::from_secs(3)),
                "no_set pause gate released in time"
            );
        }));

        let (c1, _ctl1) = client_t(&sock1, |t| {
            t.seed_wait = Duration::from_millis(100);
            t.reconnect = (Duration::from_millis(40), Duration::from_millis(80));
        });
        c1.prepare(&cfg(1000)).await.unwrap();
        c1.config_active(&cfg(1000));

        let wait_gate = gate.clone();
        tokio::task::spawn_blocking(move || wait_gate.wait_entered(Duration::from_secs(5)))
            .await
            .unwrap();

        etx1.send(Cmd::Trigger).unwrap();
        assert!(
            until(Duration::from_secs(5), || {
                let cur = shared1.set_incarnation(sets::PICKET4);
                cur > inc0
                    && shared1.set_incarnation_stable(sets::PICKET4, cur)
                    && b1.ipset_header(sets::PICKET4).unwrap().is_some()
            })
            .await
        );
        let inc1 = shared1.set_incarnation(sets::PICKET4);
        assert!(
            b1.ipset_add(&[SetOp {
                set: sets::PICKET4,
                elem: Elem::host_pair(
                    Ipv4Addr::new(192, 168, 1, 91).into(),
                    Ipv4Addr::new(4, 4, 14, 1).into(),
                ),
                timeout: Some(300),
            }])
            .iter()
            .all(Result::is_ok)
        );
        tokio::time::sleep(Duration::from_millis(20)).await;

        gate.release();
        assert!(until(Duration::from_secs(5), || c1.seeded.load(Relaxed)).await);
        assert_eq!(c1.set_seed_state(SetId::P4), SEED_READY);
        assert_eq!(c1.known_incarnation(SetId::P4), inc1);
        assert!(
            until(Duration::from_secs(5), || b1.members(sets::PICKET4).is_empty()).await,
            "replacement set must be reconciled rather than marked ready from stale no_set"
        );
        assert!(c1.live_exp(&k_g4).is_some());
        assert!(
            until(Duration::from_secs(5), || !c1
                .conditions
                .is_set(condition_kind::FW_DRIFT, None))
            .await
        );
        stop1.send(true).unwrap();

        // Order 2: Legitimate absence (`no_set` with `set_incarnation: inc_a` arrives BEFORE any
        // recreation) seeds cleanly as empty, then subsequent recreation (`inc_b > inc_a`)
        // advances `known_incarnation` and recovers cleanly.
        let (_dir2, sock2, b2, shared2, etx2, stop2) = spawn_real_helper();
        assert!(
            b2.ipset_add(&[SetOp {
                set: sets::PICKET_G4,
                elem: Elem::ip(Ipv4Addr::new(8, 8, 14, 2).into()),
                timeout: Some(240),
            }])
            .iter()
            .all(Result::is_ok)
        );
        b2.destroy_behind_back(sets::PICKET4);
        let inc_a = shared2.set_incarnation(sets::PICKET4);

        let (c2, _ctl2) = client_t(&sock2, |t| {
            t.seed_wait = Duration::from_secs(3);
            t.reconnect = (Duration::from_millis(40), Duration::from_millis(80));
        });
        c2.prepare(&cfg(1000)).await.unwrap();
        assert!(until(Duration::from_secs(5), || c2.seeded.load(Relaxed)).await);
        assert_eq!(c2.set_seed_state(SetId::P4), SEED_READY);
        assert_eq!(c2.known_incarnation(SetId::P4), inc_a);
        assert!(!c2.conditions.is_set(condition_kind::FW_DRIFT, None));
        assert!(
            c2.live_exp(&FwKey {
                set: SetId::G4,
                src: None,
                dst: "8.8.14.2".parse().unwrap(),
            })
            .is_some()
        );

        // Now recreate `picket4` and verify edge updates incarnation and grants into the new set.
        etx2.send(Cmd::Trigger).unwrap();
        assert!(
            until(Duration::from_secs(5), || {
                shared2.set_incarnation(sets::PICKET4) > inc_a
                    && b2.ipset_header(sets::PICKET4).unwrap().is_some()
            })
            .await
        );
        let inc_b = shared2.set_incarnation(sets::PICKET4);
        assert!(
            until(Duration::from_secs(5), || c2.known_incarnation(SetId::P4)
                == inc_b)
            .await
        );
        let src: IpAddr = "192.168.1.92".parse().unwrap();
        let dst: IpAddr = "4.4.14.2".parse().unwrap();
        c2.grant_allow("dev-recover", &[src], dst, 300).await.unwrap();
        assert_eq!(b2.members(sets::PICKET4).len(), 1);
        stop2.send(true).unwrap();
    }

    #[tokio::test]
    async fn edge_rejects_stale_no_set_incarnation_and_keeps_mixed_version_compat() {
        // Part A: `RULES_REPAIRED(picket4, inc=3)` arrives before a stale `no_set(inc=1)` reply ->
        // `dump_set_once` detects `1 < 3`, retries `dump(picket4)`, and reconciles the replacement
        // set at `inc=3` instead of marking it ready from stale absence.
        let f_a = fake(Duration::ZERO);
        let entered_a = Arc::new(Notify::new());
        let release_a = Arc::new(Notify::new());
        let k_repl = pkey("192.168.1.93", "4.4.15.1");
        {
            let mut st = f_a.st();
            st.hello_incarnations.insert(sets::PICKET4.into(), 1);
            st.pause_dump_set = Some((
                sets::PICKET4.into(),
                Arc::clone(&entered_a),
                Arc::clone(&release_a),
            ));
            st.fail_dump_once.insert(
                sets::PICKET4.into(),
                (error_code::NO_SET.into(), "no set picket4".into()),
            );
            st.fail_dump_incarnations.insert(sets::PICKET4.into(), 1);
            st.dump_incarnations.insert(sets::PICKET4.into(), 3);
            st.dump.insert(
                sets::PICKET4.into(),
                vec![picket_api::helper::SetEntry {
                    set: sets::PICKET4.into(),
                    src: k_repl.src,
                    dst: k_repl.dst,
                    timeout_s: 200,
                }],
            );
        }
        let (c_a, _ctl_a) = client_t(&f_a.path, |t| {
            t.seed_wait = Duration::from_millis(80);
            t.reconnect = (Duration::from_millis(40), Duration::from_millis(80));
        });
        c_a.prepare(&cfg(1000)).await.unwrap();
        entered_a.notified().await;
        f_a.event(
            kind::RULES_REPAIRED,
            serde_json::json!({
                "missing": ["set:picket4"],
                "gap_ms": 5,
                "recreated_sets": [sets::PICKET4],
                "set_incarnations": { sets::PICKET4: 3 }
            }),
        );
        assert!(
            until(Duration::from_secs(3), || c_a.known_incarnation(SetId::P4) == 3).await,
            "edge must receive rules_repaired(inc=3) before stale no_set(inc=1) is released"
        );
        release_a.notify_one();
        assert!(
            until(Duration::from_secs(3), || {
                f_a.st()
                    .dump_sets
                    .iter()
                    .filter(|s| s.as_str() == sets::PICKET4)
                    .count()
                    >= 2
            })
            .await,
            "stale no_set(inc=1) must trigger dump retry against inc=3"
        );
        assert!(
            until(Duration::from_secs(3), || {
                f_a.st().deleted.iter().any(|e| e.dst == k_repl.dst)
            })
            .await,
            "replacement set entry must be reconciled rather than skipped by stale no_set"
        );
        f_a.st().dump.remove(sets::PICKET4);
        c_a.reconcile_soon();
        assert!(
            until(Duration::from_secs(3), || c_a.set_seed_state(SetId::P4)
                == SEED_READY)
            .await
        );
        assert_eq!(c_a.known_incarnation(SetId::P4), 3);

        // Part B: Persistent stale `no_set(inc=1)` when `known_inc == 3` exhausts retries with
        // `cursor_expired`, isolates `picket4` into `failed_sets`/`FW_DRIFT`, and NEVER marks
        // `picket4` ready while healthy siblings still seed cleanly.
        let f_b = fake(Duration::ZERO);
        {
            let mut st = f_b.st();
            st.hello_incarnations.insert(sets::PICKET4.into(), 3);
            st.fail_dump.insert(
                sets::PICKET4.into(),
                (error_code::NO_SET.into(), "no set picket4".into()),
            );
            st.fail_dump_incarnations.insert(sets::PICKET4.into(), 1);
        }
        let (c_b, _ctl_b) = client_t(&f_b.path, |t| {
            t.seed_wait = Duration::from_millis(80);
            t.reconnect = (Duration::from_secs(60), Duration::from_secs(60));
        });
        c_b.prepare(&cfg(1000)).await.unwrap();
        assert!(
            until(Duration::from_secs(3), || {
                c_b.set_seed_state(SetId::P6) == SEED_READY
                    && c_b.set_seed_state(SetId::G4) == SEED_READY
                    && c_b.set_seed_state(SetId::G6) == SEED_READY
                    && c_b.conditions.is_set(condition_kind::FW_DRIFT, None)
            })
            .await
        );
        assert_eq!(
            c_b.set_seed_state(SetId::P4),
            SEED_UNSEEDED,
            "stale no_set(inc=1) must NEVER mark inc=3 set ready"
        );

        // Part C: Reconcile path — `P4` is `SEED_REVOKED_UNSEEDED` at `inc=1` and receives
        // `no_set(inc=1)`; while sibling `P6` is dumped in the same pass, `RULES_REPAIRED(P4, 3)`
        // arrives -> `check_reconcile_incarnations` rejects settling `P4` ready from stale `no_set`.
        let f_c = fake(Duration::ZERO);
        let entered_c = Arc::new(Notify::new());
        let release_c = Arc::new(Notify::new());
        {
            let mut st = f_c.st();
            st.hello_incarnations.insert(sets::PICKET4.into(), 1);
            st.fail_dump_once.insert(
                sets::PICKET4.into(),
                (error_code::NO_SET.into(), "no set picket4".into()),
            );
            st.fail_dump_incarnations.insert(sets::PICKET4.into(), 1);
            st.pause_dump_set = Some((
                sets::PICKET6.into(),
                Arc::clone(&entered_c),
                Arc::clone(&release_c),
            ));
        }
        let (c_c, _ctl_c) = client_t(&f_c.path, |t| {
            t.seed_wait = Duration::from_millis(80);
            t.reconnect = (Duration::from_secs(60), Duration::from_secs(60));
        });
        c_c.note_unseeded_revocation(SetId::P4);
        assert_eq!(c_c.set_seed_state(SetId::P4), SEED_REVOKED_UNSEEDED);
        let mut conn_c = Conn::connect(&f_c.path, Duration::from_secs(2)).await.unwrap();
        let mut ignore = |_: Frame| {};
        let hello_c: HelloResponse = conn_c
            .request(
                kind::HELLO,
                &HelloRequest {
                    proto_version: PROTO_VERSION,
                    events: true,
                },
                Duration::from_secs(2),
                &mut ignore,
            )
            .await
            .unwrap();
        c_c.reset_incarnations(&hello_c.set_incarnations);
        let rec_task = {
            let c_c = Arc::clone(&c_c);
            tokio::spawn(async move {
                c_c.reconcile_sets(&mut conn_c, &[SetId::P4, SetId::P6], true)
                    .await
            })
        };
        entered_c.notified().await;
        f_c.event(
            kind::RULES_REPAIRED,
            serde_json::json!({
                "missing": ["set:picket4"],
                "gap_ms": 5,
                "recreated_sets": [sets::PICKET4],
                "set_incarnations": { sets::PICKET4: 3 }
            }),
        );
        assert!(
            until(Duration::from_secs(3), || c_c.known_incarnation(SetId::P4) == 3).await,
            "edge must receive rules_repaired(inc=3) while sibling dump is paused"
        );
        release_c.notify_one();
        let retry_sets = rec_task.await.unwrap().unwrap();
        assert!(
            retry_sets.contains(&SetId::P4),
            "reconcile must schedule P4 retry after stale no_set(inc=1) < inc=3: {retry_sets:?}"
        );
        assert_eq!(
            c_c.set_seed_state(SetId::P4),
            SEED_REVOKED_UNSEEDED,
            "reconcile must NOT mark P4 ready from stale no_set(inc=1)"
        );

        // Part D: Mixed-version compatibility — older helper omits `set_incarnation` on `hello`
        // and `no_set` (`None`), and legitimate absence still seeds cleanly.
        let f_d = fake(Duration::ZERO);
        f_d.st().fail_dump.insert(
            sets::PICKET4.into(),
            (error_code::NO_SET.into(), "no set picket4".into()),
        );
        let (c_d, _ctl_d) = client_t(&f_d.path, |t| {
            t.seed_wait = Duration::from_secs(3);
            t.reconnect = (Duration::from_millis(40), Duration::from_millis(80));
        });
        c_d.prepare(&cfg(1000)).await.unwrap();
        assert!(until(Duration::from_secs(3), || c_d.seeded.load(Relaxed)).await);
        assert_eq!(c_d.set_seed_state(SetId::P4), SEED_READY);
        assert_eq!(c_d.known_incarnation(SetId::P4), 0);
        assert!(!c_d.conditions.is_set(condition_kind::FW_DRIFT, None));
    }

    #[tokio::test]
    async fn neighbour_event_does_not_adopt_unowned_seeded_dns_when_last_seen_had_prior_mac() {
        let f = fake(Duration::ZERO);
        let (mac_a, mac_b) = ([0x02, 0, 0, 0, 0x15, 1], [0x02, 0, 0, 0, 0x15, 2]);
        let ip: IpAddr = "192.168.1.150".parse().unwrap();
        let k = pkey("192.168.1.150", "4.4.15.1");

        let (c, _ctl) = client_t(&f.path, |t| {
            t.seed_wait = Duration::from_secs(2);
            t.reconnect = (Duration::from_millis(40), Duration::from_millis(80));
        });
        c.prepare(&cfg(1000)).await.unwrap();
        assert!(until(Duration::from_secs(3), || c.seeded.load(Relaxed)).await);

        // Seed an unowned DNS entry (no `dns_owner`), and record that `last_seen` previously saw
        // `ip` owned by `mac_a` while `addr_owner` has not yet recorded `ip`.
        let now = c.now_s();
        {
            let mut sh = c.shadow();
            sh.upsert_dns(k, now + 300, owner_of(&ip.to_string()), None, now);
            sh.mark_seeded(&k);
        }
        c.last_seen.lock().unwrap().insert(ip, (mac_a, now));

        // New MAC `mac_b` gains `ip`: because `last_seen` saw `mac_a != mac_b`, `neighbour_event`
        // MUST NOT adopt the unowned DNS row for `mac_b`; it must revoke and delete it instead.
        c.neighbours.replace(&[(ip, mac_b)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: mac_b, ip });
        assert!(
            c.live_exp(&k).is_none(),
            "new MAC must NOT inherit unowned seeded DNS entry when last_seen recorded another MAC"
        );
        assert!(
            until(Duration::from_secs(3), || f
                .st()
                .deleted
                .iter()
                .any(|e| e.dst == k.dst && e.src == Some(ip)))
            .await,
            "unowned seeded DNS entry must be deleted on MAC change"
        );
    }

    #[tokio::test]
    async fn unseeded_neighbour_move_skips_moved_source_without_blocking_unrelated_seed_adoption() {
        let f = fake(Duration::ZERO);
        let (mac_a, mac_b) = ([0x02, 0, 0, 0, 0x16, 1], [0x02, 0, 0, 0, 0x16, 2]);
        let ip_moved: IpAddr = "192.168.1.161".parse().unwrap();
        let ip_other: IpAddr = "192.168.1.162".parse().unwrap();
        let k_moved = pkey("192.168.1.161", "4.4.16.1");
        let k_other = pkey("192.168.1.162", "4.4.16.2");
        {
            let mut st = f.st();
            st.fail_dump.insert(
                sets::PICKET4.into(),
                (error_code::INTERNAL.into(), "dump timed out".into()),
            );
            st.dump
                .insert(sets::PICKET4.into(), vec![k_moved.entry(240), k_other.entry(240)]);
        }

        let (c, _ctl) = client_t(&f.path, |t| {
            t.seed_wait = Duration::from_millis(100);
            t.reconnect = (Duration::from_millis(40), Duration::from_millis(80));
            t.drop_reconcile_every = Duration::from_millis(80);
        });
        c.prepare(&cfg(1000)).await.unwrap();
        c.config_active(&cfg(1000));
        assert!(until(Duration::from_secs(3), || c.set_seeded(SetId::G4)).await);
        assert_eq!(c.set_seed_state(SetId::P4), SEED_UNSEEDED);

        // `ip_moved` moves from `mac_a` -> `mac_b` while `picket4` is still unseeded.
        c.neighbours.replace(&[(ip_moved, mac_a)]);
        c.neighbour_event(NeighbourEvent::Gained {
            mac: mac_a,
            ip: ip_moved,
        });
        c.neighbours.replace(&[(ip_moved, mac_b)]);
        c.neighbour_event(NeighbourEvent::Gained {
            mac: mac_b,
            ip: ip_moved,
        });
        assert!(c.is_unseeded_revoked_src(SetId::P4, ip_moved));
        assert_eq!(c.set_seed_state(SetId::P4), SEED_UNSEEDED);

        // Delayed dump recovers: `k_other` (unrelated valid source) IS adopted and preserved,
        // while `k_moved` is NOT adopted and IS actively deleted by reconcile.
        f.st().fail_dump.remove(sets::PICKET4);
        assert!(
            until(Duration::from_secs(3), || f
                .st()
                .deleted
                .iter()
                .any(|e| e.dst == k_moved.dst && e.src == Some(ip_moved)))
            .await
        );
        assert!(c.live_exp(&k_moved).is_none());
        assert!(
            c.live_exp(&k_other).is_some(),
            "unrelated valid source row must still be adopted during delayed seeding"
        );
        assert!(
            !f.st()
                .deleted
                .iter()
                .any(|e| e.dst == k_other.dst && e.src == Some(ip_other)),
            "unrelated valid source row must never be deleted"
        );
        // Once kernel dump matches shadow (`k_other` only), `picket4` converges to SEED_READY.
        f.st().dump.insert(sets::PICKET4.into(), vec![k_other.entry(240)]);
        assert!(
            until(Duration::from_secs(3), || c.set_seed_state(SetId::P4)
                == SEED_READY)
            .await
        );
    }

    #[tokio::test]
    async fn seed_entries_skips_recordless_pending_fast_op_without_blocking_unrelated_rows() {
        let f = fake(Duration::ZERO);
        let k_pending = pkey("192.168.1.171", "4.4.17.1");
        let k_other = pkey("192.168.1.172", "4.4.17.2");
        let (c, _ctl) = client_t(&f.path, |t| {
            t.seed_wait = Duration::from_secs(2);
            t.reconnect = (Duration::from_millis(40), Duration::from_millis(80));
        });
        c.view.store(Arc::new(View::of(&cfg(1000))));
        let mut tbl = crate::dns::interfaces::Table::default();
        tbl.names.insert(2, Arc::from("br0"));
        tbl.addrs.insert("192.168.1.1".parse().unwrap(), 2);
        c.interfaces.set_with_local_uncertainty(tbl, false);
        assert_eq!(c.set_seed_state(SetId::P4), SEED_UNSEEDED);

        // Track an active recordless pending fast op for `k_pending` (absent from shadow & inflight).
        let token = c.track_fast_op(k_pending);
        let now_ms = c.now_ms();
        let dump = SetDump {
            incarnation: Some(1),
            entries: vec![
                (k_pending, KernelExpiry::FiniteMs(now_ms + 240_000)),
                (k_other, KernelExpiry::FiniteMs(now_ms + 240_000)),
            ],
        };
        let ready = c.seed_entries(SetId::P4, &dump, c.repairs(SetId::P4));
        assert!(!ready, "set must defer readiness while a fast op is pending");
        assert_eq!(c.set_seed_state(SetId::P4), SEED_REVOKED_UNSEEDED);
        assert!(
            c.live_exp(&k_pending).is_none(),
            "recordless pending fast-op key must NOT be adopted into shadow"
        );
        assert!(
            c.live_exp(&k_other).is_some(),
            "unrelated pre-existing row in the same dump must still be adopted"
        );
        drop(token);
    }

    #[tokio::test]
    async fn revoked_unseeded_repair_failure_no_set_and_set_full_retries_on_bounded_backoff_and_converges() {
        for err_reason in [error_code::NO_SET, "set_full"] {
            let f = fake(Duration::ZERO);
            let k = pkey("192.168.1.180", "4.4.18.1");
            {
                let mut st = f.st();
                st.fail_dump.insert(
                    sets::PICKET4.into(),
                    (error_code::INTERNAL.into(), "initial dump failed".into()),
                );
                st.fail_dst.push((k.dst, err_reason.into()));
            }
            let (c, _ctl) = client_t(&f.path, |t| {
                t.seed_wait = Duration::from_millis(80);
                t.reconnect = (Duration::from_millis(40), Duration::from_millis(80));
                t.reconcile_every = Duration::from_secs(600);
                t.drop_reconcile_every = Duration::from_millis(80);
            });
            c.prepare(&cfg(1000)).await.unwrap();
            c.config_active(&cfg(1000));
            assert!(until(Duration::from_secs(3), || c.set_seeded(SetId::G4)).await);
            assert_eq!(c.set_seed_state(SetId::P4), SEED_UNSEEDED);

            // Put `k` in shadow (live) and mark `P4` `SEED_REVOKED_UNSEEDED` so reconcile needs a
            // repair `Ensure` for `k`, which initially fails with `err_reason`.
            let now = c.now_s();
            {
                let mut sh = c.shadow();
                sh.upsert(k, 0, Some(now + 300), owner_of("dev-18"), now);
                sh.unconfirm(&k);
            }
            c.note_unseeded_revocation(SetId::P4);
            assert_eq!(c.set_seed_state(SetId::P4), SEED_REVOKED_UNSEEDED);

            // Allow dumps to succeed while repair `Ensure` still fails (`NO_SET` / `set_full`).
            let before_dumps = {
                let mut st = f.st();
                st.fail_dump.remove(sets::PICKET4);
                st.dump_sets
                    .iter()
                    .filter(|s| s.as_str() == sets::PICKET4)
                    .count()
            };
            assert!(
                until(Duration::from_secs(3), || f
                    .st()
                    .dump_sets
                    .iter()
                    .filter(|s| s.as_str() == sets::PICKET4)
                    .count()
                    >= before_dumps + 2)
                .await,
                "revoked unseeded set with failing {err_reason} repair must stay on bounded retry schedule (not wait 10m)"
            );
            assert_eq!(
                c.set_seed_state(SetId::P4),
                SEED_REVOKED_UNSEEDED,
                "must stay unready while repair ensure fails with {err_reason}"
            );

            // Clear repair failure and mirror installed entry in dump: bounded retry converges
            // automatically to `SEED_READY` without manual `reconcile_soon()`.
            {
                let mut st = f.st();
                st.fail_dst.clear();
                st.dump.insert(sets::PICKET4.into(), vec![k.entry(300)]);
            }
            assert!(
                until(Duration::from_secs(5), || c.set_seed_state(SetId::P4)
                    == SEED_READY)
                .await,
                "revoked unseeded set must converge automatically after {err_reason} clears"
            );
        }
    }

    #[tokio::test]
    async fn delayed_seed_never_adopts_expired_replayed_allow_and_skips_expired_replay_at_dispatch() {
        let f = fake(Duration::ZERO);
        let k_allow = pkey("192.168.1.190", "4.4.19.1");
        let k_dns = pkey("192.168.1.191", "4.4.19.2");
        let (c, _ctl) = client_t(&f.path, |t| {
            t.seed_wait = Duration::from_secs(2);
            t.reconnect = (Duration::from_millis(40), Duration::from_millis(80));
        });
        c.view.store(Arc::new(View::of(&cfg(1000))));
        let mut tbl = crate::dns::interfaces::Table::default();
        tbl.names.insert(2, Arc::from("br0"));
        tbl.addrs.insert("192.168.1.1".parse().unwrap(), 2);
        c.interfaces.set_with_local_uncertainty(tbl, false);
        assert_eq!(c.set_seed_state(SetId::P4), SEED_UNSEEDED);

        // 1. An already-expired replay Op is filtered out at fast-path dispatch (never sent),
        //    must NOT confirm a newer unconfirmed entry for the same key, and clears its own
        //    unseeded replay provenance.
        let now = c.now_s();
        {
            let mut sh = c.shadow();
            sh.upsert(k_allow, 0, Some(now + 120), owner_of("192.168.1.190"), now);
            sh.unconfirm(&k_allow);
        }
        assert!(c.try_begin_unseeded_replay_key(k_allow));
        let mut expired_op = FwClient::op(OpKind::Ensure, k_allow, 60, None);
        expired_op.abs_exp = Some(now);
        expired_op.pending = Some(c.track_fast_op(k_allow));
        let mut live_op = FwClient::op(OpKind::Ensure, k_dns, 60, None);
        live_op.abs_exp = Some(now + 12);
        let filtered = c.filter_expired_batch(vec![expired_op, live_op]);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].key, k_dns);
        assert!(filtered[0].timeout_s <= 12);
        assert_eq!(
            c.unconfirmed_count(),
            1,
            "skipping an expired replay op must NOT confirm a newer unconfirmed allow in shadow"
        );
        assert_eq!(c.pending_fast_count(SetId::P4), 0);
        assert!(
            !c.unseeded_replayed_keys[SetId::P4.index()]
                .lock()
                .unwrap()
                .contains_key(&k_allow),
            "locally skipped replay op must clear its unseeded provenance"
        );
        c.shadow().remove(&k_allow);

        // 2. Definite refusal (`busy`) clears replay provenance so a cached DNS row for the key
        //    can still be adopted; an acked replay (`Ok`) retains provenance so a residual kernel
        //    row after shadow pruning is NEVER adopted as a confirmed DNS grant.
        let k_refused = pkey("192.168.1.192", "4.4.19.3");
        assert!(c.try_begin_unseeded_replay_key(k_refused));
        let mut refused_op = FwClient::op(OpKind::Ensure, k_refused, 60, None);
        refused_op.abs_exp = Some(now + 60);
        c.complete(refused_op, &OpResult::Failed(error_code::BUSY.into()));
        assert!(
            !c.unseeded_replayed_keys[SetId::P4.index()]
                .lock()
                .unwrap()
                .contains_key(&k_refused),
            "definite helper refusal must clear unseeded replay provenance"
        );

        assert!(c.try_begin_unseeded_replay_key(k_allow));
        let mut acked_op = FwClient::op(OpKind::Ensure, k_allow, 60, None);
        acked_op.abs_exp = Some(now + 60);
        c.complete(acked_op, &OpResult::Ok);
        let now_ms = c.now_ms();
        let dump = SetDump {
            incarnation: Some(1),
            entries: vec![
                (k_allow, KernelExpiry::FiniteMs(now_ms + 30_000)),
                (k_refused, KernelExpiry::FiniteMs(now_ms + 90_000)),
                (k_dns, KernelExpiry::FiniteMs(now_ms + 120_000)),
            ],
        };
        let ready = c.seed_entries(SetId::P4, &dump, c.repairs(SetId::P4));
        assert!(
            !ready,
            "residual replayed allow row must defer readiness for reconcile cleanup"
        );
        assert!(
            c.live_exp(&k_allow).is_none(),
            "expired replayed allow must NEVER be adopted as a confirmed DNS grant"
        );
        assert!(
            c.live_exp(&k_refused).is_some(),
            "definitely-refused replay key must still allow adopting an existing cached DNS row"
        );
        assert!(
            c.live_exp(&k_dns).is_some(),
            "unrelated cached DNS row must still be adopted"
        );
    }

    #[tokio::test]
    async fn unseeded_replay_provenance_cap_defers_excess_and_preserves_unrelated_dns_rows() {
        let f = fake(Duration::ZERO);
        let (c, _ctl) = client_t(&f.path, |t| {
            t.seed_wait = Duration::from_secs(2);
            t.reconnect = (Duration::from_millis(40), Duration::from_millis(80));
        });
        c.view.store(Arc::new(View::of(&cfg(1000))));
        let mut tbl = crate::dns::interfaces::Table::default();
        tbl.names.insert(2, Arc::from("br0"));
        tbl.addrs.insert("192.168.1.1".parse().unwrap(), 2);
        c.interfaces.set_with_local_uncertainty(tbl, false);
        assert_eq!(c.set_seed_state(SetId::P4), SEED_UNSEEDED);
        c.mark_set_seeded(SetId::P6);

        // Part 1 (Finding #9): While `P4` is `SEED_UNSEEDED` and sibling `P6` is `SEED_READY`,
        // `replay_allows()` replays `P6` immediately while deferring `P4` without sending `Ensure`
        // or writing `shadow`. When `P4`'s first usable dump arrives holding a longer 600 s DNS
        // grant for `k_overlap` alongside unrelated `k_dns`, `seed_entries` preserves the full
        // 600 s DNS lifetime (never shortened to the 100 s allow!) and `flush_deferred_replays()`
        // immediately submits missing allow `k_missing` and tracks it for bounded retry.
        let src_v4: IpAddr = "192.168.1.195".parse().unwrap();
        let src_v6: IpAddr = "fd00::195".parse().unwrap();
        let mac = [0x02, 0, 0, 0, 19, 5];
        c.neighbours.replace(&[(src_v4, mac), (src_v6, mac)]);
        let k_overlap = pkey("192.168.1.195", "198.19.1.1");
        let k_missing = pkey("192.168.1.195", "198.19.1.2");
        let k_dns = pkey("192.168.1.196", "8.8.4.4");
        let k_p6 = FwKey {
            set: SetId::P6,
            src: Some(src_v6),
            dst: "2001:db8::195".parse().unwrap(),
        };
        let mut a_overlap = crate::allows::tests::allow("p4-overlap", picket_api::logs::AllowKind::Ip, 100);
        a_overlap.device = crate::neighbours::format_mac(&mac);
        a_overlap.target = "198.19.1.1".into();
        a_overlap.source_addr = src_v4.to_string();
        a_overlap.addresses = vec![src_v4.to_string()];
        c.allows.upsert(a_overlap).unwrap();
        let mut a_missing = crate::allows::tests::allow("p4-missing", picket_api::logs::AllowKind::Ip, 300);
        a_missing.device = crate::neighbours::format_mac(&mac);
        a_missing.target = "198.19.1.2".into();
        a_missing.source_addr = src_v4.to_string();
        a_missing.addresses = vec![src_v4.to_string()];
        c.allows.upsert(a_missing).unwrap();
        let mut a_p6 = crate::allows::tests::allow("p6-ready", picket_api::logs::AllowKind::Ip, 200);
        a_p6.device = crate::neighbours::format_mac(&mac);
        a_p6.target = "2001:db8::195".into();
        a_p6.source_addr = src_v6.to_string();
        a_p6.addresses = vec![src_v6.to_string()];
        c.allows.upsert(a_p6).unwrap();

        assert!(c.replay_allows());
        assert_eq!(c.set_seed_state(SetId::P4), SEED_UNSEEDED);
        assert!(
            c.replay_deferred[SetId::P4.index()].load(SeqCst),
            "unseeded P4 allows must latch replay_deferred until first usable dump"
        );
        assert_eq!(
            c.pending_fast_count(SetId::P4),
            0,
            "unseeded P4 must not enqueue ensure before its first usable dump"
        );
        assert_eq!(
            c.pending_fast_count(SetId::P6),
            1,
            "healthy seeded sibling P6 must replay immediately without waiting on P4"
        );
        assert!(c.shadow().get(&k_overlap).is_none());
        assert!(c.shadow().get(&k_p6).is_some());

        let now_ms = c.now_ms();
        let dump = SetDump {
            incarnation: Some(1),
            entries: vec![
                (k_overlap, KernelExpiry::FiniteMs(now_ms + 360_000)),
                (k_dns, KernelExpiry::FiniteMs(now_ms + 120_000)),
            ],
        };
        assert!(c.seed_entries(SetId::P4, &dump, c.repairs(SetId::P4)));
        assert_eq!(c.set_seed_state(SetId::P4), SEED_READY);
        // `seed_entries` / `flush_deferred_replays` must request a policy-checked replay through
        // `Bypass::run_rechecks` rather than submitting `Ensure` directly from the control task.
        assert!(c.replay_due.load(SeqCst));
        assert!(c.has_ready_deferred_replay());
        assert_eq!(
            c.pending_fast_count(SetId::P4),
            0,
            "control task must wait for Bypass policy-checked replay before enqueueing Ensure"
        );
        assert!(c.replay());
        assert!(c.live_exp(&k_dns).is_some());
        {
            let sh = c.shadow();
            let e_ov = sh.get(&k_overlap).expect("k_overlap adopted and kept");
            assert!(
                e_ov.dns_exp >= c.now_s() + 340,
                "longer pre-existing DNS grant (360 s) must NOT be shortened by 100 s allow replay: {e_ov:?}"
            );
            assert!(e_ov.allow_exp > c.now_s());
            assert!(
                !e_ov.unconfirmed,
                "no shortening ensure should be sent for k_overlap"
            );
            let e_miss = sh
                .get(&k_missing)
                .expect("missing P4 allow flushed after seeding");
            assert!(e_miss.allow_exp > c.now_s());
            assert_ne!(
                e_miss.ext, 0,
                "missing P4 allow must be enqueued by post-seed flush"
            );
        }
        assert!(
            c.deferred_replay_pending[SetId::P4.index()]
                .lock()
                .unwrap()
                .contains(&k_missing),
            "flushed deferred allow must be tracked for bounded retry until acknowledged"
        );
        assert!(!c.replay_deferred[SetId::P4.index()].load(SeqCst));

        // Part 2 (Finding #10): An unconfirmed deferred allow (`unconfirmed && ext == 0`, both
        // allow-only and alongside a live DNS grant) whose resampled `allow_exp` ticks down by 1 s
        // while `now_s()` stays unchanged MUST still be submitted at its effective expiry
        // (`dns_exp.max(allow_exp)`) and tracked in `deferred_replay_pending`.
        let (c_tick, _ctl_tick) = client_t(&f.path, |t| {
            t.seed_wait = Duration::from_secs(2);
            t.reconnect = (Duration::from_millis(40), Duration::from_millis(80));
        });
        c_tick
            .interfaces
            .set_with_local_uncertainty(crate::dns::interfaces::Table::default(), false);
        c_tick.neighbours.replace(&[(src_v4, mac)]);
        c_tick.mark_set_seeded(SetId::P4);
        let k_tick = pkey("192.168.1.195", "198.19.2.1");
        let k_tick_dns = pkey("192.168.1.195", "198.19.2.2");
        let mut a_tick = crate::allows::tests::allow("tick-down", picket_api::logs::AllowKind::Ip, 58);
        a_tick.device = crate::neighbours::format_mac(&mac);
        a_tick.target = "198.19.2.1".into();
        a_tick.source_addr = src_v4.to_string();
        a_tick.addresses = vec![src_v4.to_string()];
        c_tick.allows.upsert(a_tick).unwrap();
        let mut a_tick_dns = crate::allows::tests::allow("tick-dns", picket_api::logs::AllowKind::Ip, 58);
        a_tick_dns.device = crate::neighbours::format_mac(&mac);
        a_tick_dns.target = "198.19.2.2".into();
        a_tick_dns.source_addr = src_v4.to_string();
        a_tick_dns.addresses = vec![src_v4.to_string()];
        c_tick.allows.upsert(a_tick_dns).unwrap();
        {
            let now = c_tick.now_s();
            let mut sh = c_tick.shadow();
            // Higher prior unconfirmed allow expiry (now + 60 > resampled now + 58) with ext == 0.
            sh.upsert(k_tick, 0, Some(now + 60), owner_of_mac(&mac), now);
            sh.unconfirm(&k_tick);
            // Live DNS grant (now + 200) alongside unconfirmed allow expiry (now + 60) with ext == 0.
            sh.upsert(k_tick_dns, now + 200, Some(now + 60), owner_of_mac(&mac), now);
            sh.unconfirm(&k_tick_dns);
        }
        c_tick.note_deferred_replay_waiting(k_tick);
        c_tick.note_deferred_replay_waiting(k_tick_dns);
        c_tick.flush_deferred_replays();
        assert!(c_tick.replay_due.load(SeqCst));
        assert!(c_tick.replay());
        {
            let mut rx = c_tick.fast_rx.lock().unwrap();
            let rx = rx.as_mut().unwrap();
            let mut sent = HashMap::new();
            while let Ok(op) = rx.try_recv() {
                sent.insert(op.key, op.abs_exp);
            }
            assert!(
                sent.contains_key(&k_tick),
                "deferred unconfirmed allow must still submit when resampled allow_exp is lower"
            );
            let dns_sent_exp = sent
                .get(&k_tick_dns)
                .and_then(|e| *e)
                .expect("deferred unconfirmed allow with live DNS grant must still submit");
            assert!(
                dns_sent_exp >= c_tick.now_s() + 190,
                "submission must preserve the longer live DNS grant expiry, got {dns_sent_exp}"
            );
        }
        {
            let pending = c_tick.deferred_replay_pending[SetId::P4.index()].lock().unwrap();
            assert!(pending.contains(&k_tick));
            assert!(pending.contains(&k_tick_dns));
        }

        // Part 3 (Finding #11): In `seed_entries_locked`, when Replay A already applied
        // (`DeferRevoke`) and Replay B is still queued (`PendingReplay`) over a pre-existing
        // cached DNS row, Dump 1 MUST keep `P4` in `SEED_UNSEEDED` (recording A in
        // `unseeded_revoked_keys`) rather than turning the whole set into `SEED_REVOKED_UNSEEDED`.
        // Once Replay B expires and is skipped locally, Dump 2 adopts B's cached DNS row, never
        // adopts A, and then transitions `P4` to `SEED_REVOKED_UNSEEDED` for cleanup of A.
        let (c2, _ctl2) = client_t(&f.path, |t| {
            t.seed_wait = Duration::from_secs(2);
            t.reconnect = (Duration::from_millis(40), Duration::from_millis(80));
        });
        c2.interfaces
            .set_with_local_uncertainty(crate::dns::interfaces::Table::default(), false);
        let src2: IpAddr = "192.168.1.197".parse().unwrap();
        let mac2 = [0x02, 0, 0, 0, 19, 7];
        c2.neighbours.replace(&[(src2, mac2)]);
        let k_applied = pkey("192.168.1.197", "8.8.8.1");
        let k_cached = pkey("192.168.1.197", "8.8.8.8");
        let now2 = c2.now_s();
        assert!(c2.try_begin_unseeded_replay_key(k_applied));
        let mut op_a = FwClient::op(OpKind::Ensure, k_applied, 60, None);
        op_a.abs_exp = Some(now2 + 60);
        c2.complete(op_a, &OpResult::Ok);

        assert!(c2.try_begin_unseeded_replay_key(k_cached));
        let mut op_b = FwClient::op(OpKind::Ensure, k_cached, 10, None);
        op_b.abs_exp = Some(now2 + 10);
        {
            let mut sh = c2.shadow();
            sh.upsert(k_cached, 0, Some(now2 + 10), owner_of_mac(&mac2), now2);
            sh.unconfirm(&k_cached);
            op_b.tag = sh.tag(&k_cached);
        }
        op_b.pending = Some(c2.track_fast_op(k_cached));

        let now_ms2 = c2.now_ms();
        let dump_mixed = SetDump {
            incarnation: Some(1),
            entries: vec![
                (k_applied, KernelExpiry::FiniteMs(now_ms2 + 60_000)),
                (k_cached, KernelExpiry::FiniteMs(now_ms2 + 300_000)),
            ],
        };
        assert!(!c2.seed_entries(SetId::P4, &dump_mixed, c2.repairs(SetId::P4)));
        assert_eq!(
            c2.set_seed_state(SetId::P4),
            SEED_UNSEEDED,
            "co-occurring DeferRevoke (A) and PendingReplay (B) must keep P4 SEED_UNSEEDED until B settles"
        );
        assert!(c2.live_exp(&k_applied).is_none());

        // Expire and locally skip Replay B; Dump 2 must adopt B's cached DNS row, keep A un-adopted,
        // and transition P4 to `SEED_REVOKED_UNSEEDED` so reconcile deletes A!
        c2.skew_s.fetch_add(20, Relaxed);
        assert!(c2.filter_expired_batch(vec![op_b]).is_empty());
        let now_ms_after = c2.now_ms();
        let dump_after = SetDump {
            incarnation: Some(1),
            entries: vec![
                (k_applied, KernelExpiry::FiniteMs(now_ms_after + 40_000)),
                (k_cached, KernelExpiry::FiniteMs(now_ms_after + 280_000)),
            ],
        };
        assert!(!c2.seed_entries(SetId::P4, &dump_after, c2.repairs(SetId::P4)));
        assert_eq!(
            c2.set_seed_state(SetId::P4),
            SEED_REVOKED_UNSEEDED,
            "after pending replay settles, revoked row A must transition P4 for authoritative cleanup"
        );
        assert!(
            c2.live_exp(&k_applied).is_none(),
            "revoked row A must NEVER become a DNS grant on Dump 2"
        );
        {
            let sh = c2.shadow();
            let e = sh
                .get(&k_cached)
                .expect("cached DNS row B must be adopted after pending replay is locally skipped");
            assert!(
                e.dns_exp > c2.now_s(),
                "adopted row B must preserve cached DNS expiry"
            );
        }
    }

    #[tokio::test]
    async fn deferred_replay_pending_settles_on_clean_verified_dump_and_retries_when_stale_or_missing() {
        let f = fake(Duration::ZERO);
        let k_ok = pkey("192.168.1.210", "4.4.21.1");
        let (c, _ctl) = client_t(&f.path, |t| {
            t.seed_wait = Duration::from_secs(2);
            t.reconnect = (Duration::from_millis(40), Duration::from_millis(80));
        });
        c.mark_set_seeded(SetId::P4);
        let now = c.now_s();
        {
            let mut sh = c.shadow();
            sh.upsert(k_ok, 0, Some(now + 120), owner_of("192.168.1.210"), now);
            sh.unconfirm(&k_ok);
        }
        c.note_deferred_replay_pending(k_ok);

        // 1. Stale/incomplete dump (skipped_incomplete[P4] == true) keeps k_ok pending and retries P4.
        let now_ms = c.now_ms();
        let dumps_exact = ReconcileDumps {
            kernel: vec![(SetId::P4, vec![(k_ok, KernelExpiry::FiniteMs(now_ms + 120_000))])],
            ..ReconcileDumps::default()
        };
        let mut d_stale = Diff::default();
        d_stale.skipped_incomplete[SetId::P4.index()] = true;
        let mut retry_stale = Vec::new();
        {
            let mut sh = c.shadow();
            c.prune_deferred_replay_pending(&mut sh, &dumps_exact, &mut d_stale, now_ms, &mut retry_stale);
            assert!(sh.live(&k_ok, now).unwrap().unconfirmed);
        }
        assert_eq!(retry_stale, vec![SetId::P4]);

        // 2. Clean dump where k_ok is missing keeps k_ok pending, schedules refill, and retries P4.
        let dumps_missing = ReconcileDumps {
            kernel: vec![(SetId::P4, Vec::new())],
            ..ReconcileDumps::default()
        };
        let mut d_missing = Diff::default();
        let mut retry_missing = Vec::new();
        {
            let mut sh = c.shadow();
            c.prune_deferred_replay_pending(
                &mut sh,
                &dumps_missing,
                &mut d_missing,
                now_ms,
                &mut retry_missing,
            );
            assert!(sh.live(&k_ok, now).unwrap().unconfirmed);
        }
        assert_eq!(retry_missing, vec![SetId::P4]);
        assert!(d_missing.short.contains(&k_ok));

        // 2b. Clean dump where k_ok is shorter than the shadow deadline (115 s vs 120 s, within
        //     RECONCILE_SLACK) MUST NOT confirm k_ok; it keeps k_ok unconfirmed, schedules refill
        //     in `d.short`, and keeps retrying P4.
        let dumps_short = ReconcileDumps {
            kernel: vec![(SetId::P4, vec![(k_ok, KernelExpiry::FiniteMs(now_ms + 115_000))])],
            ..ReconcileDumps::default()
        };
        let mut d_short = Diff::default();
        let mut retry_short = Vec::new();
        {
            let mut sh = c.shadow();
            c.prune_deferred_replay_pending(&mut sh, &dumps_short, &mut d_short, now_ms, &mut retry_short);
            assert!(
                sh.live(&k_ok, now).unwrap().unconfirmed,
                "drift slack must never confirm a shorter kernel lifetime"
            );
        }
        assert_eq!(retry_short, vec![SetId::P4]);
        assert!(
            d_short.short.contains(&k_ok),
            "shorter kernel row within RECONCILE_SLACK must stay on the refill schedule"
        );
        assert_eq!(
            d_short.missing, 0,
            "5 s drift reporting tolerance stays unchanged"
        );

        // 3. Fresh, clean, unmutated dump covering the full shadow lifetime confirms k_ok and stops retries.
        let mut d_clean = Diff::default();
        let mut retry_clean = Vec::new();
        {
            let mut sh = c.shadow();
            c.prune_deferred_replay_pending(&mut sh, &dumps_exact, &mut d_clean, now_ms, &mut retry_clean);
            assert!(
                !sh.live(&k_ok, now).unwrap().unconfirmed,
                "clean verified dump must confirm unconfirmed deferred replay key"
            );
        }
        assert!(
            retry_clean.is_empty(),
            "settled deferred replay must stop retrying P4: {retry_clean:?}"
        );
        assert!(d_clean.short.is_empty());
        assert!(
            c.deferred_replay_pending[SetId::P4.index()]
                .lock()
                .unwrap()
                .is_empty()
        );

        // 4. Admitted deferred replay (`e.ext != 0`) whose ACK is lost on disconnect (`Unreachable`)
        //    must NOT settle while a fast op is still outstanding (`pending_fast_count > 0`), and
        //    MUST settle BOTH `e.ext == 0` and `e.unconfirmed == false` once `pending_fast_count == 0`
        //    and a clean exact-match dump verifies kernel coverage.
        let k_lost = pkey("192.168.1.210", "4.4.21.2");
        let mut op = FwClient::op(OpKind::Ensure, k_lost, 120, None);
        op.abs_exp = Some(now + 120);
        op.deferred_replay = true;
        {
            let mut sh = c.shadow();
            sh.upsert(k_lost, 0, Some(now + 120), owner_of("192.168.1.210"), now);
            sh.unconfirm(&k_lost);
            op.tag = sh.tag(&k_lost);
        }
        assert_ne!(op.tag, 0);
        op.pending = Some(c.track_fast_op(k_lost));
        c.note_deferred_replay_pending(k_lost);

        let dumps_lost = ReconcileDumps {
            kernel: vec![(
                SetId::P4,
                vec![(k_lost, KernelExpiry::FiniteMs(now_ms + 120_000))],
            )],
            ..ReconcileDumps::default()
        };
        // While the fast op is still in flight, even `Diff::default()` must not clear `ext`.
        let mut retry_inflight = Vec::new();
        {
            let mut sh = c.shadow();
            c.prune_deferred_replay_pending(
                &mut sh,
                &dumps_lost,
                &mut Diff::default(),
                now_ms,
                &mut retry_inflight,
            );
            let e = sh.live(&k_lost, now).unwrap();
            assert_ne!(e.ext, 0);
            assert!(e.unconfirmed);
        }
        assert_eq!(retry_inflight, vec![SetId::P4]);

        // Drop the ACK via `OpResult::Unreachable` (op completes so `pending_fast_count == 0`,
        // while `e.ext` stays non-zero and `k_lost` remains in `deferred_replay_pending`).
        c.complete(op, &OpResult::Unreachable);
        assert_eq!(c.pending_fast_count(SetId::P4), 0);
        {
            let sh = c.shadow();
            let e = sh.live(&k_lost, now).unwrap();
            assert_ne!(e.ext, 0, "Unreachable leaves unsettled tag in shadow");
            assert!(e.unconfirmed);
        }
        // Now a clean exact-match dump must settle both `e.ext == 0` and `unconfirmed == false`
        // and stop retrying P4!
        let mut d_lost = Diff::default();
        let mut retry_lost = Vec::new();
        {
            let mut sh = c.shadow();
            c.prune_deferred_replay_pending(&mut sh, &dumps_lost, &mut d_lost, now_ms, &mut retry_lost);
            let e = sh.live(&k_lost, now).unwrap();
            assert_eq!(e.ext, 0, "clean verified dump must settle lost-ACK tag");
            assert!(!e.unconfirmed, "clean verified dump must confirm lost-ACK replay");
        }
        assert!(
            retry_lost.is_empty(),
            "settled lost-ACK replay must stop retrying P4"
        );
        assert!(
            c.deferred_replay_pending[SetId::P4.index()]
                .lock()
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn stale_owner_revoke_on_unseeded_set_keeps_adoption_enabled() {
        let f = fake(Duration::ZERO);
        let (c, _ctl) = client_t(&f.path, |t| {
            t.seed_wait = Duration::from_secs(2);
            t.reconnect = (Duration::from_millis(40), Duration::from_millis(80));
        });
        c.view.store(Arc::new(View::of(&cfg(1000))));
        assert_eq!(c.set_seed_state(SetId::P4), SEED_UNSEEDED);

        let k_shared = pkey("192.168.1.220", "198.19.9.1");
        let k_dns = pkey("192.168.1.221", "8.8.4.4");
        let k_absent = pkey("192.168.1.222", "198.19.9.2");
        let now = c.now_s();
        {
            let mut sh = c.shadow();
            sh.upsert(k_shared, 0, Some(now + 120), owner_of("device-b"), now);
            sh.confirm(&k_shared);
        }

        // Revoking device A's stale record for a key owned by device B must be ignored BEFORE
        // marking P4 `SEED_REVOKED_UNSEEDED`.
        c.revoke_allow("device-a", &[k_shared]);
        assert_eq!(
            c.set_seed_state(SetId::P4),
            SEED_UNSEEDED,
            "rejected stale-owner revoke must not disable adoption for the whole set"
        );
        assert!(c.live_exp(&k_shared).is_some());

        // When P4's dump arrives, unrelated cached DNS rows are still adopted cleanly.
        let now_ms = c.now_ms();
        let dump = SetDump {
            incarnation: Some(1),
            entries: vec![(k_dns, KernelExpiry::FiniteMs(now_ms + 180_000))],
        };
        assert!(c.seed_entries(SetId::P4, &dump, c.repairs(SetId::P4)));
        assert_eq!(c.set_seed_state(SetId::P4), SEED_READY);
        assert!(
            c.live_exp(&k_dns).is_some(),
            "unrelated cached DNS row must still be adopted when stale-owner revoke was rejected"
        );

        // Conversely, revoking an ABSENT key on an unseeded set has no shadow owner to verify and
        // still marks the set `SEED_REVOKED_UNSEEDED`.
        let (c2, _ctl2) = client_t(&f.path, |t| {
            t.seed_wait = Duration::from_secs(2);
            t.reconnect = (Duration::from_millis(40), Duration::from_millis(80));
        });
        assert_eq!(c2.set_seed_state(SetId::P4), SEED_UNSEEDED);
        c2.revoke_allow("device-a", &[k_absent]);
        assert_eq!(
            c2.set_seed_state(SetId::P4),
            SEED_REVOKED_UNSEEDED,
            "absent-key revoke on an unseeded set must still prevent stale adoption"
        );
    }

    #[tokio::test]
    async fn neighbour_move_delete_keeps_unseeded_revocation_scoped_to_moved_source() {
        let f = fake(Duration::ZERO);
        let src_moved: IpAddr = "192.168.1.211".parse().unwrap();
        let mac_old = [0x02, 0, 0, 0, 21, 1];
        let mac_new = [0x02, 0, 0, 0, 21, 2];
        let k_moved_shadow = pkey("192.168.1.211", "4.4.22.1");
        let k_moved_kernel = pkey("192.168.1.211", "4.4.22.2");
        let k_other_dns = pkey("192.168.1.212", "8.8.22.3");

        let (c, _ctl) = client_t(&f.path, |t| {
            t.seed_wait = Duration::from_secs(2);
            t.reconnect = (Duration::from_millis(40), Duration::from_millis(80));
        });
        c.set_needed(true);
        assert_eq!(c.set_seed_state(SetId::P4), SEED_UNSEEDED);

        // Put a live shadow key for `src_moved` owned by `mac_old`, then move `src_moved` to `mac_new`.
        let now = c.now_s();
        {
            let mut sh = c.shadow();
            sh.upsert_dns(
                k_moved_shadow,
                now + 300,
                owner_of_mac(&mac_old),
                Some(owner_of_mac(&mac_old)),
                now,
            );
        }
        c.neighbours.replace(&[(src_moved, mac_new)]);
        c.neighbour_event(NeighbourEvent::Gained {
            mac: mac_new,
            ip: src_moved,
        });
        assert_eq!(
            c.set_seed_state(SetId::P4),
            SEED_UNSEEDED,
            "neighbour-move delete submission must stay source-scoped instead of promoting P4"
        );
        assert!(c.is_unseeded_revoked_src(SetId::P4, src_moved));

        // Even if that moved-source Delete fails with BUSY, revocation stays scoped to `src_moved`.
        let del_op = c
            .fast_rx
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .try_recv()
            .expect("neighbour move queued delete");
        assert_eq!(del_op.kind, OpKind::Delete);
        assert!(del_op.scoped_src_revocation);
        let busy = OpResult::Failed(error_code::BUSY.into());
        c.note_fast_failure(&del_op, &busy);
        c.complete(del_op, &busy);
        assert_eq!(
            c.set_seed_state(SetId::P4),
            SEED_UNSEEDED,
            "moved-source delete failure must stay source-scoped on unseeded P4"
        );

        // Recovering dump adopts unrelated `k_other_dns` while skipping `k_moved_kernel` for cleanup!
        let now_ms = c.now_ms();
        let dump = SetDump {
            incarnation: Some(1),
            entries: vec![
                (k_moved_kernel, KernelExpiry::FiniteMs(now_ms + 180_000)),
                (k_other_dns, KernelExpiry::FiniteMs(now_ms + 180_000)),
            ],
        };
        assert!(!c.seed_entries(SetId::P4, &dump, c.repairs(SetId::P4)));
        assert!(
            c.live_exp(&k_other_dns).is_some(),
            "unrelated cached DNS row must still be adopted on P4's recovering dump"
        );
        assert!(
            c.live_exp(&k_moved_kernel).is_none(),
            "moved source's residual kernel row must NOT be adopted as DNS"
        );
        assert_eq!(
            c.set_seed_state(SetId::P4),
            SEED_REVOKED_UNSEEDED,
            "after adopting unrelated rows, moved source triggers authoritative reconcile cleanup"
        );
    }

    #[test]
    fn busy_allow_ack_error_maps_to_bounded_timeout_retry() {
        let err = FwClient::classify_allow_ack_error(&[Some(OpResult::Failed(error_code::BUSY.into()))])
            .expect("BUSY must map to an error");
        assert!(
            matches!(err, AllowGrantError::TimedOut(ref msg) if msg.contains(error_code::BUSY)),
            "BUSY expansion must route through Bypass's bounded timeout retry: {err:?}"
        );
    }

    #[tokio::test]
    async fn reconcile_runs_at_most_one_correction_plan_per_set_while_siblings_stay_independent() {
        let f = fake(Duration::ZERO);
        let k_p4 = pkey("192.168.1.200", "4.4.20.1");
        let k_g4 = FwKey {
            set: SetId::G4,
            src: None,
            dst: "8.8.20.1".parse().unwrap(),
        };
        let (c, _ctl) = client_t(&f.path, |t| {
            t.seed_wait = Duration::from_secs(2);
            t.reconnect = (Duration::from_millis(40), Duration::from_millis(80));
        });
        c.prepare(&cfg(1000)).await.unwrap();
        assert!(
            until(Duration::from_secs(3), || {
                c.seeded.load(Relaxed)
                    && c.fast_up.load(Relaxed)
                    && c.reconcile_served.load(Relaxed) > 0
                    && !c.reconcile_due()
                    && SetId::ALL
                        .iter()
                        .all(|s| !c.reconcile_bulk_active[s.index()].load(SeqCst))
            })
            .await
        );

        // Create real drift on `P4` (live seeded shadow entry missing from kernel dump) and pause
        // the fake helper's `ensure` ack so pass 1 spawns a real `send_bulk` holding `ReconcileBulkGuard`.
        let now = c.now_s();
        {
            let mut sh = c.shadow();
            sh.upsert_dns(k_p4, now + 240, owner_of("192.168.1.200"), None, now);
            sh.mark_seeded(&k_p4);
        }
        let pause = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause));

        let mut conn = Conn::connect(&f.path, Duration::from_secs(2)).await.unwrap();
        let retry1 = c.reconcile_sets(&mut conn, &[SetId::P4], false).await.unwrap();
        assert!(retry1.is_empty(), "{retry1:?}");
        assert!(
            until(Duration::from_secs(3), || {
                f.st().ensured.iter().any(|e| e.dst == k_p4.dst)
                    && c.reconcile_bulk_active[SetId::P4.index()].load(SeqCst)
            })
            .await,
            "pass 1 must start a real paused correction plan for P4"
        );

        // Add real unknown drift on sibling `G4`: pass 2 over `[P4, G4]` must skip busy `P4`
        // without spawning a second correction plan, while `G4` dumps and queues its own real
        // `Delete(k_g4)` independently!
        f.st().dump.insert(sets::PICKET_G4.into(), vec![k_g4.entry(240)]);
        let before_p4 = f
            .st()
            .dump_sets
            .iter()
            .filter(|s| s.as_str() == sets::PICKET4)
            .count();
        let before_g4 = f
            .st()
            .dump_sets
            .iter()
            .filter(|s| s.as_str() == sets::PICKET_G4)
            .count();
        let retry2 = c
            .reconcile_sets(&mut conn, &[SetId::P4, SetId::G4], false)
            .await
            .unwrap();
        let after_p4 = f
            .st()
            .dump_sets
            .iter()
            .filter(|s| s.as_str() == sets::PICKET4)
            .count();
        let after_g4 = f
            .st()
            .dump_sets
            .iter()
            .filter(|s| s.as_str() == sets::PICKET_G4)
            .count();
        assert_eq!(
            after_p4, before_p4,
            "busy set must not dump or overlap a second correction plan"
        );
        assert_eq!(
            after_g4,
            before_g4 + 1,
            "healthy sibling set must reconcile independently"
        );
        assert!(
            retry2.contains(&SetId::P4),
            "busy set stays scheduled for bounded retry"
        );
        assert!(
            until(Duration::from_secs(3), || c.pending_fast_count(SetId::G4) > 0).await,
            "sibling G4 must enqueue its own correction delete while P4 is busy"
        );

        // Release P4's paused ensure: both plans finish, guards clear, no duplicate P4 ensure was
        // sent, G4's unknown entry is deleted, and pass 3 dumps P4 again cleanly!
        pause.notify_waiters();
        assert!(
            until(Duration::from_secs(3), || {
                !c.reconcile_bulk_active[SetId::P4.index()].load(SeqCst)
                    && !c.reconcile_bulk_active[SetId::G4.index()].load(SeqCst)
                    && f.st().deleted.iter().any(|e| e.dst == k_g4.dst)
            })
            .await,
            "both correction plans must finish and clear their single-flight guards"
        );
        assert_eq!(
            f.st().ensured.iter().filter(|e| e.dst == k_p4.dst).count(),
            1,
            "busy P4 must never receive a duplicate overlapping correction ensure"
        );

        f.st().dump.insert(sets::PICKET4.into(), vec![k_p4.entry(240)]);
        let retry3 = c.reconcile_sets(&mut conn, &[SetId::P4], false).await.unwrap();
        assert!(retry3.is_empty(), "{retry3:?}");
        let final_p4 = f
            .st()
            .dump_sets
            .iter()
            .filter(|s| s.as_str() == sets::PICKET4)
            .count();
        assert_eq!(
            final_p4,
            before_p4 + 1,
            "P4 must dump again normally once its correction plan finishes"
        );
    }

    #[tokio::test]
    async fn startup_seed_defers_replay_and_replay_allows_reads_committed_store_under_shadow_lock_and_checks_inventory()
     {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x11];
        let dev = crate::neighbours::format_mac(&mac);
        let src: IpAddr = "192.168.1.10".parse().unwrap();
        let dst_keep: IpAddr = "93.184.216.101".parse().unwrap();
        let dst_revoke: IpAddr = "93.184.216.102".parse().unwrap();
        let dst_local: IpAddr = "192.168.1.1".parse().unwrap();
        c.neighbours.replace(&[(src, mac)]);

        let make = |id: &str, dst: IpAddr, dur: i64| {
            let mut a = crate::allows::tests::allow(id, picket_api::logs::AllowKind::Ip, dur);
            a.device = dev.clone();
            a.source_addr = src.to_string();
            a.target = dst.to_string();
            a.addresses = vec![src.to_string()];
            a
        };
        c.allows.upsert(make("a-keep", dst_keep, 600)).unwrap();
        c.allows.upsert(make("a-revoke", dst_revoke, 600)).unwrap();
        c.allows.upsert(make("a-local", dst_local, 600)).unwrap();

        // Start helper connection with `Interfaces` still `NeverLoaded`: `session()` completes
        // `seed()`, raises `request_replay()`, and MUST NOT prematurely run `replay_allows()`.
        ready(&c).await;
        tokio::time::timeout(Duration::from_secs(2), c.wait_replay())
            .await
            .expect("initial seed must request serialized replay");
        assert!(
            c.live_exp(&pkey("192.168.1.10", "93.184.216.101")).is_none(),
            "startup seed must not bypass serialized replay or NeverLoaded inventory"
        );

        // `replay_allows()` fails closed under NeverLoaded, stale, and truncated inventories.
        c.replay_allows();
        assert!(c.live_exp(&pkey("192.168.1.10", "93.184.216.101")).is_none());

        let make_tbl = || {
            let mut tbl = crate::dns::interfaces::Table::default();
            tbl.names.insert(2, Arc::from("br0"));
            tbl.addrs.insert(dst_local, 2);
            tbl
        };
        c.interfaces.set_with_local_uncertainty(make_tbl(), true);
        c.replay_allows();
        assert!(
            c.live_exp(&pkey("192.168.1.10", "93.184.216.101")).is_none(),
            "truncated local inventory must block replay_allows"
        );

        c.interfaces.set_with_local_uncertainty(make_tbl(), false);
        c.interfaces.mark_unavailable();
        c.replay_allows();
        assert!(
            c.live_exp(&pkey("192.168.1.10", "93.184.216.101")).is_none(),
            "stale unavailable inventory must block replay_allows"
        );

        // A worker observing the request may retire before replay. The next worker still
        // sees it. If readiness is then lost at the firewall lock, the request must survive.
        tokio::time::timeout(Duration::from_secs(1), c.wait_replay())
            .await
            .expect("observing the request must not consume it");
        c.interfaces.set_with_local_uncertainty(make_tbl(), false);
        let at_lock = Arc::clone(&c);
        c.set_before_replay_lock_for_test(move || at_lock.interfaces.mark_unavailable());
        assert!(!c.replay());
        tokio::time::timeout(Duration::from_secs(1), c.wait_replay())
            .await
            .expect("readiness lost at the lock must leave replay pending");

        // Recover fresh complete inventory (`dst_local` is local!). Immediately before
        // `replay_allows()` takes the shadow lock, revoke `a-revoke` and shorten `a-keep` to 60s:
        // `replay_allows()` must read the committed store inside the shadow lock, never reinstate
        // `a-revoke`, never lengthen `a-keep`, and never replay known-local `a-local`.
        c.interfaces.set_with_local_uncertainty(make_tbl(), false);
        let c_hook = Arc::clone(&c);
        let shorter = make("a-keep", dst_keep, 60);
        c.set_before_replay_lock_for_test(move || {
            c_hook
                .allows
                .end(
                    &["a-revoke".into()],
                    picket_api::logs::AllowAction::Revoked,
                    "test",
                )
                .unwrap();
            c_hook.allows.upsert(shorter).unwrap();
        });
        assert!(c.replay());
        assert!(!c.replay_due.load(std::sync::atomic::Ordering::SeqCst));
        assert!(
            c.live_exp(&pkey("192.168.1.10", "93.184.216.102")).is_none(),
            "revoked allow must never be reinstated from a pre-lock allow list"
        );
        assert!(
            c.live_exp(&pkey("192.168.1.10", "192.168.1.1")).is_none(),
            "known-local allow target must never be replayed"
        );
        let keep_left = c
            .live_exp(&pkey("192.168.1.10", "93.184.216.101"))
            .expect("surviving non-local allow replayed")
            .saturating_sub(c.now_s());
        assert!(
            (1..=65).contains(&keep_left),
            "shortened allow must replay with committed shortened lifetime, got {keep_left}s"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fake_helper_unavailable_at_startup_then_recovers_expands_unpersisted_startup_address() {
        use crate::edge::ActiveState;

        // Start a fake helper to allocate a socket path, then stop it so the helper is
        // unavailable at edge startup.
        let f = fake(Duration::ZERO);
        f.stop();

        let edge_cfg: EdgeConfig = serde_json::from_value(serde_json::json!({
            "edge": {"id": "e-01", "name": "test-edge", "platform": "debian"},
            "default_profile": "lan",
            "profiles": {
                "lan": {
                    "upstream_group": "g",
                    "temporary_allows": {
                        "self_service": true,
                        "ips": true,
                        "max_duration": "1h",
                        "max_active": 16,
                        "rate_per_hour": 64
                    }
                }
            },
            "upstreams": {"up1": {"addr": "1.1.1.1:53", "proto": "udp"}},
            "upstream_groups": {"g": {"upstreams": ["up1"], "strategy": "failover"}},
            "firewall": {
                "interfaces": [{"name": "br0", "mode": "enforce"}],
                "ack_wait_ms": 500
            }
        }))
        .unwrap();
        let (_dir, edge, bypass, rt) = crate::bypass::tests::build_offline_test_edge_with_fw_tuning(
            &edge_cfg,
            FwTuning {
                socket: f.path.clone(),
                reconnect: (Duration::from_millis(25), Duration::from_millis(75)),
                seed_wait: Duration::from_millis(200),
                allow_ack: Duration::from_millis(300),
                ..FwTuning::default()
            },
        );
        edge.active.store(Arc::new(ActiveState::default()));
        let fw = Arc::clone(&edge.fw);
        let allows = Arc::clone(&edge.allows);
        let neighbours = Arc::clone(&edge.neighbours);

        // Restored allow lists only `src1`, while `neighbours` already holds `src_new` before
        // `run_rechecks` subscribes.
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x22];
        let dev = crate::neighbours::format_mac(&mac);
        let src1: IpAddr = "192.168.1.10".parse().unwrap();
        let src_new: IpAddr = "192.168.1.25".parse().unwrap();
        let dst: IpAddr = "93.184.216.120".parse().unwrap();
        neighbours.replace(&[(src1, mac), (src_new, mac)]);
        let mut stored = crate::allows::tests::allow("a-fake-helper", picket_api::logs::AllowKind::Ip, 1800);
        stored.device = dev.clone();
        stored.source_addr = src1.to_string();
        stored.target = dst.to_string();
        stored.addresses = vec![src1.to_string()];
        allows.upsert(stored).unwrap();

        let ctl_task = tokio::spawn(Arc::clone(&fw).run_control());
        let fast_task = tokio::spawn(Arc::clone(&fw).run_fast());
        let rechecks_task = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));

        // Activate policy + fresh complete inventory while fake helper is still stopped.
        let mut tbl = crate::dns::interfaces::Table::default();
        tbl.names.insert(2, Arc::from("br0"));
        tbl.addrs.insert("192.168.1.1".parse().unwrap(), 2);
        edge.dns.interfaces.set_with_local_uncertainty(tbl, false);
        edge.active.store(Arc::new(ActiveState {
            dns: Some(rt),
            ..Default::default()
        }));
        fw.config_active(&edge_cfg);
        bypass.recheck_all(&edge).await;

        assert!(
            until(Duration::from_secs(2), || !fw.helper_grant_ready()
                && !allows.list()[0].addresses.contains(&src_new.to_string()))
            .await
        );
        // Wait briefly while helper stays down to confirm unpersisted `src_new` is NOT dropped or
        // spuriously persisted without helper ack.
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(!fw.helper_grant_ready());
        assert_eq!(allows.list()[0].addresses, vec![src1.to_string()]);

        // Now start the fake helper on the socket: `run_fast` + `run_control` connect, `seed`,
        // request serialized replay, bump `helper_ready`, and `run_rechecks` expands and persists
        // `src_new` into both the fake helper and `allows.json`!
        let mut helper_rx = fw.subscribe_helper_ready();
        f.restart();
        tokio::time::timeout(Duration::from_secs(3), helper_rx.changed())
            .await
            .expect("helper recovery must signal helper_ready")
            .unwrap();
        assert!(
            until(Duration::from_secs(3), || {
                allows.list()[0].addresses.contains(&src_new.to_string())
                    && fw.holds_allow(&dev, &pkey("192.168.1.25", "93.184.216.120"))
                    && fw.holds_allow(&dev, &pkey("192.168.1.10", "93.184.216.120"))
            })
            .await,
            "helper recovery must expand unpersisted src_new and replay src1: addrs={:?}",
            allows.list()[0].addresses
        );

        rechecks_task.abort();
        ctl_task.abort();
        fast_task.abort();
    }

    /// End-to-end offline `Fake` helper + `Bypass::run_rechecks` verification of stored-allow
    /// replay durability: lock-time inventory loss and recovery, worker cancellation/replacement,
    /// policy change while replay is held, no local-target grant or busy-loop, and duplicate
    /// replay request coalescing during a successful pass.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stored_allow_replay_survives_lock_time_unavailability_worker_replacement_policy_change_and_duplicate_request()
     {
        use crate::edge::ActiveState;
        use picket_api::duration::DurationStr;

        let make_cfg = |ips: bool, max_dur_s: u64| -> EdgeConfig {
            let mut cfg: EdgeConfig = serde_json::from_value(serde_json::json!({
                "edge": {"id": "e-01", "name": "test-edge", "platform": "debian"},
                "default_profile": "lan",
                "profiles": {
                    "lan": {
                        "upstream_group": "g",
                        "temporary_allows": {
                            "self_service": true,
                            "ips": ips,
                            "max_duration": "1h",
                            "max_active": 16,
                            "rate_per_hour": 64
                        }
                    }
                },
                "upstreams": {"up1": {"addr": "1.1.1.1:53", "proto": "udp"}},
                "upstream_groups": {"g": {"upstreams": ["up1"], "strategy": "failover"}},
                "firewall": {
                    "interfaces": [{"name": "br0", "mode": "enforce"}],
                    "ack_wait_ms": 500
                }
            }))
            .unwrap();
            cfg.profiles.get_mut("lan").unwrap().temporary_allows.max_duration = DurationStr::secs(max_dur_s);
            cfg
        };
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x31];
        let dev = crate::neighbours::format_mac(&mac);
        let src1: IpAddr = "192.168.1.10".parse().unwrap();
        let dst_ok: IpAddr = "93.184.216.131".parse().unwrap();
        let dst_local: IpAddr = "192.168.1.1".parse().unwrap();
        let make_tbl = || {
            let mut tbl = crate::dns::interfaces::Table::default();
            tbl.names.insert(2, Arc::from("br0"));
            tbl.addrs.insert(dst_local, 2);
            tbl
        };
        let make_allow = |id: &str, dst: IpAddr, secs: i64| {
            let mut a = crate::allows::tests::allow(id, picket_api::logs::AllowKind::Ip, secs);
            a.device = dev.clone();
            a.source_addr = src1.to_string();
            a.target = dst.to_string();
            a.addresses = vec![src1.to_string()];
            a
        };

        // 1. Inventory turns unavailable right at shadow lock acquisition (`before_replay_lock`),
        //    then recovers: no local grant, zero busy-loop, replay succeeds on recovery.
        {
            let f = fake(Duration::ZERO);
            let cfg = make_cfg(true, 3600);
            let (_dir, edge, bypass, rt) = crate::bypass::tests::build_offline_test_edge_with_fw_tuning(
                &cfg,
                FwTuning {
                    socket: f.path.clone(),
                    reconnect: (Duration::from_millis(20), Duration::from_millis(50)),
                    seed_wait: Duration::from_millis(200),
                    allow_ack: Duration::from_millis(300),
                    ..FwTuning::default()
                },
            );
            edge.dns.interfaces.mark_unavailable();
            edge.allows.upsert(make_allow("a-ok", dst_ok, 1800)).unwrap();
            edge.allows
                .upsert(make_allow("a-local", dst_local, 1800))
                .unwrap();
            edge.active.store(Arc::new(ActiveState {
                dns: Some(rt),
                ..Default::default()
            }));
            edge.fw.config_active(&cfg);

            let ctl = tokio::spawn(Arc::clone(&edge.fw).run_control());
            let fast = tokio::spawn(Arc::clone(&edge.fw).run_fast());
            let rechecks = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));

            assert!(
                until(Duration::from_secs(3), || {
                    edge.fw.seeded.load(Relaxed)
                        && edge.fw.helper_grant_ready()
                        && edge.fw.replay_due.load(std::sync::atomic::Ordering::SeqCst)
                })
                .await
            );
            // Lose inventory exactly when `replay()` is about to take the shadow lock.
            let hit = Arc::new(AtomicBool::new(false));
            let hit2 = Arc::clone(&hit);
            let edge2 = Arc::clone(&edge);
            edge.fw.set_before_replay_lock_for_test(move || {
                hit2.store(true, Relaxed);
                edge2.dns.interfaces.mark_unavailable();
            });
            edge.dns.interfaces.set_with_local_uncertainty(make_tbl(), false);

            assert!(until(Duration::from_secs(3), || hit.load(Relaxed)).await);
            tokio::time::sleep(Duration::from_millis(60)).await;
            assert_eq!(bypass.replays_completed_for_test(), 0);
            assert!(
                edge.fw.replay_due.load(std::sync::atomic::Ordering::SeqCst),
                "lock-time inventory loss must re-arm replay_due"
            );
            assert!(ops_on(&f, &pkey("192.168.1.10", "93.184.216.131")).is_empty());
            assert!(ops_on(&f, &pkey("192.168.1.10", "192.168.1.1")).is_empty());
            let ensures_while_unavailable = f.ensures.load(Relaxed);
            tokio::time::sleep(Duration::from_millis(60)).await;
            assert_eq!(
                f.ensures.load(Relaxed),
                ensures_while_unavailable,
                "no busy-loop while inventory stays unavailable"
            );

            // Inventory recovers -> replay completes once, remote replayed, local never granted.
            edge.dns.interfaces.set_with_local_uncertainty(make_tbl(), false);
            assert!(
                until(Duration::from_secs(3), || {
                    bypass.replays_completed_for_test() == 1
                        && !ops_on(&f, &pkey("192.168.1.10", "93.184.216.131")).is_empty()
                })
                .await
            );
            tokio::time::sleep(Duration::from_millis(60)).await;
            assert_eq!(
                bypass.replays_completed_for_test(),
                1,
                "zero busy-loop after replay"
            );
            assert!(!edge.fw.replay_due.load(std::sync::atomic::Ordering::SeqCst));
            assert!(
                ops_on(&f, &pkey("192.168.1.10", "192.168.1.1")).is_empty(),
                "local target must never be granted"
            );
            assert!(edge.fw.holds_allow(&dev, &pkey("192.168.1.10", "93.184.216.131")));
            assert!(!edge.fw.holds_allow(&dev, &pkey("192.168.1.10", "192.168.1.1")));

            rechecks.abort();
            ctl.abort();
            fast.abort();
        }

        // 2. Worker canceled/replaced after picking up a deferred replay request: the replacement
        //    worker still sees `replay_due` and replays once inventory recovers.
        {
            let f = fake(Duration::ZERO);
            let cfg = make_cfg(true, 3600);
            let (_dir, edge, bypass, rt) = crate::bypass::tests::build_offline_test_edge_with_fw_tuning(
                &cfg,
                FwTuning {
                    socket: f.path.clone(),
                    reconnect: (Duration::from_millis(20), Duration::from_millis(50)),
                    seed_wait: Duration::from_millis(200),
                    allow_ack: Duration::from_millis(300),
                    ..FwTuning::default()
                },
            );
            edge.dns.interfaces.mark_unavailable();
            edge.allows.upsert(make_allow("a-worker", dst_ok, 1800)).unwrap();
            edge.active.store(Arc::new(ActiveState {
                dns: Some(rt),
                ..Default::default()
            }));
            edge.fw.config_active(&cfg);

            let ctl = tokio::spawn(Arc::clone(&edge.fw).run_control());
            let fast = tokio::spawn(Arc::clone(&edge.fw).run_fast());
            let worker1 = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));

            assert!(
                until(Duration::from_secs(3), || {
                    edge.fw.seeded.load(Relaxed)
                        && edge.fw.helper_grant_ready()
                        && edge.fw.replay_due.load(std::sync::atomic::Ordering::SeqCst)
                })
                .await
            );
            // Let worker 1 observe `wait_replay()` and hold `replay_held = true` while inventory
            // is unavailable, then abort worker 1.
            bypass.notify_policy_ready();
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert_eq!(bypass.replays_completed_for_test(), 0);
            worker1.abort();
            assert!(worker1.await.is_err());
            assert!(
                edge.fw.replay_due.load(std::sync::atomic::Ordering::SeqCst),
                "aborting worker after pickup must leave replay_due pending"
            );

            let worker2 = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));
            edge.dns.interfaces.set_with_local_uncertainty(make_tbl(), false);
            assert!(
                until(Duration::from_secs(3), || {
                    bypass.replays_completed_for_test() == 1
                        && !ops_on(&f, &pkey("192.168.1.10", "93.184.216.131")).is_empty()
                })
                .await
            );
            assert!(edge.fw.holds_allow(&dev, &pkey("192.168.1.10", "93.184.216.131")));

            worker2.abort();
            ctl.abort();
            fast.abort();
        }

        // 3. Policy changes while replay is held: tightened `max_duration` replays with shortened
        //    TTL, and disabled IP allows revoke without ever sending an `Ensure`.
        for disable_ips in [false, true] {
            let f = fake(Duration::ZERO);
            let cfg_init = make_cfg(true, 3600);
            let (_dir, edge, bypass, _rt_init) = crate::bypass::tests::build_offline_test_edge_with_fw_tuning(
                &cfg_init,
                FwTuning {
                    socket: f.path.clone(),
                    reconnect: (Duration::from_millis(20), Duration::from_millis(50)),
                    seed_wait: Duration::from_millis(200),
                    allow_ack: Duration::from_millis(300),
                    ..FwTuning::default()
                },
            );
            edge.active.store(Arc::new(ActiveState::default()));
            edge.dns.interfaces.set_with_local_uncertainty(make_tbl(), false);
            edge.allows.upsert(make_allow("a-pol", dst_ok, 1800)).unwrap();
            edge.allows.upsert(make_allow("a-loc", dst_local, 1800)).unwrap();
            edge.fw.config_active(&cfg_init);

            let ctl = tokio::spawn(Arc::clone(&edge.fw).run_control());
            let fast = tokio::spawn(Arc::clone(&edge.fw).run_fast());
            let rechecks = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));

            assert!(
                until(Duration::from_secs(3), || {
                    edge.fw.seeded.load(Relaxed)
                        && edge.fw.helper_grant_ready()
                        && edge.fw.replay_due.load(std::sync::atomic::Ordering::SeqCst)
                })
                .await
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert_eq!(bypass.replays_completed_for_test(), 0);
            assert!(ops_on(&f, &pkey("192.168.1.10", "93.184.216.131")).is_empty());

            let cfg_next = make_cfg(!disable_ips, 180);
            let rt_next = Arc::new(crate::dns::runtime::DnsRuntime::build(Arc::new(cfg_next)).unwrap());
            edge.active.store(Arc::new(ActiveState {
                dns: Some(rt_next),
                ..Default::default()
            }));
            bypass.notify_policy_ready();

            assert!(
                until(Duration::from_secs(3), || bypass.replays_completed_for_test()
                    == 1)
                .await
            );
            if disable_ips {
                tokio::time::sleep(Duration::from_millis(50)).await;
                assert!(
                    ops_on(&f, &pkey("192.168.1.10", "93.184.216.131")).is_empty(),
                    "disabled IP policy must revoke before replay and never send Ensure"
                );
                assert!(edge.allows.list().is_empty());
            } else {
                assert!(
                    until(Duration::from_secs(3), || {
                        !ops_on(&f, &pkey("192.168.1.10", "93.184.216.131")).is_empty()
                    })
                    .await
                );
                let ops = ops_on(&f, &pkey("192.168.1.10", "93.184.216.131"));
                assert!(
                    ops.iter().all(|(is_e, ttl)| *is_e && *ttl <= 185),
                    "tightened policy must replay with <= 185s TTL: {ops:?}"
                );
                assert!(ops_on(&f, &pkey("192.168.1.10", "192.168.1.1")).is_empty());
            }

            rechecks.abort();
            ctl.abort();
            fast.abort();
        }

        // 4. Duplicate `request_replay()` arriving inside `before_replay_lock` during a successful
        //    replay must stay pending and run a second coalesced pass, then stay idle.
        {
            let f = fake(Duration::ZERO);
            let cfg = make_cfg(true, 3600);
            let (_dir, edge, bypass, rt) = crate::bypass::tests::build_offline_test_edge_with_fw_tuning(
                &cfg,
                FwTuning {
                    socket: f.path.clone(),
                    reconnect: (Duration::from_millis(20), Duration::from_millis(50)),
                    seed_wait: Duration::from_millis(200),
                    allow_ack: Duration::from_millis(300),
                    ..FwTuning::default()
                },
            );
            edge.dns.interfaces.mark_unavailable();
            edge.allows.upsert(make_allow("a-dup", dst_ok, 1800)).unwrap();
            edge.active.store(Arc::new(ActiveState {
                dns: Some(rt),
                ..Default::default()
            }));
            edge.fw.config_active(&cfg);

            let ctl = tokio::spawn(Arc::clone(&edge.fw).run_control());
            let fast = tokio::spawn(Arc::clone(&edge.fw).run_fast());
            let rechecks = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));

            assert!(
                until(Duration::from_secs(3), || {
                    edge.fw.seeded.load(Relaxed)
                        && edge.fw.helper_grant_ready()
                        && edge.fw.replay_due.load(std::sync::atomic::Ordering::SeqCst)
                })
                .await
            );
            let fw_dup = Arc::clone(&edge.fw);
            edge.fw.set_before_replay_lock_for_test(move || {
                fw_dup.request_replay();
            });
            edge.dns.interfaces.set_with_local_uncertainty(make_tbl(), false);

            assert!(
                until(Duration::from_secs(3), || bypass.replays_completed_for_test()
                    == 2)
                .await,
                "concurrent duplicate request during successful replay must trigger a second pass, got {}",
                bypass.replays_completed_for_test()
            );
            tokio::time::sleep(Duration::from_millis(60)).await;
            assert_eq!(
                bypass.replays_completed_for_test(),
                2,
                "must not busy-loop after second pass"
            );
            assert!(!edge.fw.replay_due.load(std::sync::atomic::Ordering::SeqCst));

            rechecks.abort();
            ctl.abort();
            fast.abort();
        }
    }

    /// An already-connected helper reporting real capacity recovery via `status` (`note_fill`)
    /// or `reconcile` resumes deferred IP allow expansion without reconnect, with zero retries on
    /// unchanged high or unchanged low status reports.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connected_helper_capacity_recovery_resumes_deferred_expansion_via_status_and_reconcile_without_reconnect()
     {
        use crate::edge::ActiveState;
        use picket_api::helper::{SetEntry, SetStatus};

        let make_cfg = || -> EdgeConfig {
            serde_json::from_value(serde_json::json!({
                "edge": {"id": "e-01", "name": "test-edge", "platform": "debian"},
                "default_profile": "lan",
                "profiles": {
                    "lan": {
                        "upstream_group": "g",
                        "temporary_allows": {
                            "self_service": true,
                            "ips": true,
                            "max_duration": "1h",
                            "max_active": 16,
                            "rate_per_hour": 64
                        }
                    }
                },
                "upstreams": {"up1": {"addr": "1.1.1.1:53", "proto": "udp"}},
                "upstream_groups": {"g": {"upstreams": ["up1"], "strategy": "failover"}},
                "firewall": {
                    "interfaces": [{"name": "br0", "mode": "enforce"}],
                    "ack_wait_ms": 500
                }
            }))
            .unwrap()
        };
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x32];
        let dev = crate::neighbours::format_mac(&mac);
        let src1: IpAddr = "192.168.1.10".parse().unwrap();
        let src_new: IpAddr = "192.168.1.26".parse().unwrap();
        let dst: IpAddr = "93.184.216.132".parse().unwrap();
        let make_tbl = || {
            let mut tbl = crate::dns::interfaces::Table::default();
            tbl.names.insert(2, Arc::from("br0"));
            tbl.addrs.insert("192.168.1.1".parse().unwrap(), 2);
            tbl
        };

        // 1. Capacity recovery via real `status` (`FwClient::snapshot` -> `note_fill`) without
        //    reconnecting; zero retries on unchanged high or unchanged low status reports.
        {
            let f = fake(Duration::ZERO);
            f.st().status_sets = vec![SetStatus {
                name: "picket4".into(),
                entries: 95,
                max: 100,
            }];
            f.st().fail_src = vec![src_new];
            let cfg = make_cfg();
            let (_dir, edge, bypass, rt) = crate::bypass::tests::build_offline_test_edge_with_fw_tuning(
                &cfg,
                FwTuning {
                    socket: f.path.clone(),
                    reconnect: (Duration::from_millis(20), Duration::from_millis(50)),
                    seed_wait: Duration::from_millis(200),
                    allow_ack: Duration::from_millis(300),
                    reconcile_every: Duration::from_secs(600),
                    ..FwTuning::default()
                },
            );
            edge.dns.interfaces.mark_unavailable();
            edge.neighbours.replace(&[(src1, mac), (src_new, mac)]);
            let mut stored =
                crate::allows::tests::allow("a-cap-status", picket_api::logs::AllowKind::Ip, 1800);
            stored.device = dev.clone();
            stored.source_addr = src1.to_string();
            stored.target = dst.to_string();
            stored.addresses = vec![src1.to_string()];
            edge.allows.upsert(stored).unwrap();
            edge.active.store(Arc::new(ActiveState {
                dns: Some(rt),
                ..Default::default()
            }));
            edge.fw.config_active(&cfg);

            let ctl = tokio::spawn(Arc::clone(&edge.fw).run_control());
            let fast = tokio::spawn(Arc::clone(&edge.fw).run_fast());
            let rechecks = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));

            assert!(
                until(Duration::from_secs(3), || {
                    edge.fw.seeded.load(Relaxed) && edge.fw.helper_grant_ready()
                })
                .await
            );
            let hellos_before = f.st().hellos;
            edge.dns.interfaces.set_with_local_uncertainty(make_tbl(), false);
            assert!(
                until(Duration::from_secs(3), || bypass.catchups_completed_for_test()
                    == 1)
                .await
            );
            assert!(bypass.deferred_helper_epoch_for_test().is_some());
            assert!(!edge.allows.list()[0].addresses.contains(&src_new.to_string()));
            f.event(kind::SET_FULL, serde_json::json!({"set": "picket4"}));
            tokio::time::sleep(Duration::from_millis(30)).await;

            // Unchanged high status reports (95/100 and 85/100 >= FULL_CLEAR=80) -> zero retries!
            for entries in [95u64, 95, 85] {
                f.st().status_sets = vec![SetStatus {
                    name: "picket4".into(),
                    entries,
                    max: 100,
                }];
                let snap = edge.fw.snapshot().await;
                assert!(snap.fw.is_some());
                tokio::time::sleep(Duration::from_millis(30)).await;
                assert_eq!(
                    bypass.catchups_completed_for_test(),
                    1,
                    "high/above-clear status ({entries}/100) must not trigger retry"
                );
            }

            // Still failing `set_full` while status drops to 60/100 -> wakes ONCE; then repeated
            // unchanged low status (60/100) MUST NOT busy-retry until fill drops further!
            f.st().status_sets = vec![SetStatus {
                name: "picket4".into(),
                entries: 60,
                max: 100,
            }];
            let _ = edge.fw.snapshot().await;
            assert!(
                until(Duration::from_secs(3), || bypass.catchups_completed_for_test()
                    == 2)
                .await
            );
            assert!(bypass.deferred_helper_epoch_for_test().is_some());
            // Repeated unchanged low (60/100) must produce zero retries!
            let _ = edge.fw.snapshot().await;
            let _ = edge.fw.snapshot().await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert_eq!(
                bypass.catchups_completed_for_test(),
                2,
                "unchanged low status after persistent set_full must not busy-retry"
            );

            // Real capacity frees (50/100 < 60, fail_src cleared) WITHOUT reconnecting -> resumes!
            f.st().fail_src.clear();
            f.st().status_sets = vec![SetStatus {
                name: "picket4".into(),
                entries: 50,
                max: 100,
            }];
            let _ = edge.fw.snapshot().await;
            assert!(
                until(Duration::from_secs(3), || {
                    bypass.catchups_completed_for_test() == 3
                        && edge.allows.list()[0].addresses.contains(&src_new.to_string())
                        && edge.fw.holds_allow(&dev, &pkey("192.168.1.26", "93.184.216.132"))
                })
                .await
            );
            assert!(bypass.deferred_helper_epoch_for_test().is_none());
            assert_eq!(
                f.st().hellos,
                hellos_before,
                "capacity recovery must resume without reconnecting"
            );

            // Subsequent unchanged low status reports after recovery produce zero retries.
            let _ = edge.fw.snapshot().await;
            f.st().status_sets = vec![SetStatus {
                name: "picket4".into(),
                entries: 40,
                max: 100,
            }];
            let _ = edge.fw.snapshot().await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert_eq!(bypass.catchups_completed_for_test(), 3);

            rechecks.abort();
            ctl.abort();
            fast.abort();
        }

        // 2. Capacity recovery via `reconcile` (no `status` call, no reconnect): unchanged high
        //    dump produces zero retries; reduced dump resumes deferred expansion once.
        {
            let f = fake(Duration::ZERO);
            f.st().status_sets = vec![SetStatus {
                name: "picket4".into(),
                entries: 95,
                max: 100,
            }];
            let high_dump: Vec<SetEntry> = (0..95u32)
                .map(|i| SetEntry {
                    set: "picket4".into(),
                    src: Some(IpAddr::from((0x0a50_0000 | i).to_be_bytes())),
                    dst: "198.51.100.200".parse().unwrap(),
                    timeout_s: 300,
                })
                .collect();
            f.st().dump.insert("picket4".into(), high_dump.clone());
            f.st().fail_src = vec![src_new];
            let cfg = make_cfg();
            let (_dir, edge, bypass, rt) = crate::bypass::tests::build_offline_test_edge_with_fw_tuning(
                &cfg,
                FwTuning {
                    socket: f.path.clone(),
                    reconnect: (Duration::from_millis(20), Duration::from_millis(50)),
                    seed_wait: Duration::from_millis(200),
                    allow_ack: Duration::from_millis(300),
                    reconcile_every: Duration::from_secs(600),
                    ..FwTuning::default()
                },
            );
            edge.dns.interfaces.mark_unavailable();
            edge.neighbours.replace(&[(src1, mac), (src_new, mac)]);
            let mut stored = crate::allows::tests::allow("a-cap-rec", picket_api::logs::AllowKind::Ip, 1800);
            stored.device = dev.clone();
            stored.source_addr = src1.to_string();
            stored.target = dst.to_string();
            stored.addresses = vec![src1.to_string()];
            edge.allows.upsert(stored).unwrap();
            edge.active.store(Arc::new(ActiveState {
                dns: Some(rt),
                ..Default::default()
            }));
            edge.fw.config_active(&cfg);

            let ctl = tokio::spawn(Arc::clone(&edge.fw).run_control());
            let fast = tokio::spawn(Arc::clone(&edge.fw).run_fast());
            let rechecks = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));

            assert!(
                until(Duration::from_secs(3), || {
                    edge.fw.seeded.load(Relaxed) && edge.fw.helper_grant_ready()
                })
                .await
            );
            let hellos_before = f.st().hellos;
            edge.dns.interfaces.set_with_local_uncertainty(make_tbl(), false);
            assert!(
                until(Duration::from_secs(3), || bypass.catchups_completed_for_test()
                    == 1)
                .await
            );
            assert!(bypass.deferred_helper_epoch_for_test().is_some());

            // Reconcile while kernel dump is still 95/100 -> zero retries.
            let served_before = edge.fw.reconcile_served.load(Relaxed);
            edge.fw.reconcile_soon();
            assert!(
                until(Duration::from_secs(3), || {
                    edge.fw.reconcile_served.load(Relaxed) > served_before
                })
                .await
            );
            tokio::time::sleep(Duration::from_millis(40)).await;
            assert_eq!(bypass.catchups_completed_for_test(), 1);

            // Kernel dump drops to 10/100 (and shadow pruned/clear of filler) -> reconcile wakes
            // deferred expansion ONCE without any `status` call or reconnect!
            {
                let mut sh = edge.fw.shadow();
                let fillers: Vec<FwKey> = sh
                    .map
                    .keys()
                    .copied()
                    .filter(|k| k.dst == "198.51.100.200".parse::<IpAddr>().unwrap())
                    .collect();
                for k in fillers {
                    sh.remove(&k);
                }
            }
            f.st().dump.insert("picket4".into(), high_dump[..10].to_vec());
            f.st().fail_src.clear();
            let served_before = edge.fw.reconcile_served.load(Relaxed);
            edge.fw.reconcile_soon();
            assert!(
                until(Duration::from_secs(3), || {
                    edge.fw.reconcile_served.load(Relaxed) > served_before
                        && bypass.catchups_completed_for_test() == 2
                        && edge.allows.list()[0].addresses.contains(&src_new.to_string())
                        && edge.fw.holds_allow(&dev, &pkey("192.168.1.26", "93.184.216.132"))
                })
                .await
            );
            assert_eq!(f.st().hellos, hellos_before);
            assert!(bypass.deferred_helper_epoch_for_test().is_none());

            rechecks.abort();
            ctl.abort();
            fast.abort();
        }
    }

    /// An `ensure` queued behind a slow batch rebases its TTL to send time (`run_fast`), and one
    /// whose expiry has elapsed while queued is never sent, fails as `Permanent` (never arming
    /// helper retry), and rolls back cleanly while preserving predecessor allow ownership and DNS
    /// permissions.
    #[tokio::test]
    async fn queued_ensure_rebases_ttl_and_drops_elapsed_preserving_predecessor_and_dns() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let m = [0x02, 0, 0, 0, 0, 0x0e];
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
        let held = |xs: Vec<IpAddr>, dst: IpAddr, secs: u64| {
            let (c, f, dev) = (&c, &f, &dev);
            async move {
                let pause = Arc::new(Notify::new());
                f.st().pause_ensure = Some(Arc::clone(&pause));
                let (r, ()) = tokio::join!(c.grant_allow_checked(dev, &xs, dst, secs), async {
                    assert!(
                        until(Duration::from_secs(5), || !ops_on(f, &key(xs[63], dst))
                            .is_empty())
                        .await
                    );
                    assert!(ops_on(f, &key(xs[64], dst)).is_empty(), "the 65th waits");
                    c.skew_s.fetch_add(30, Relaxed);
                    pause.notify_one();
                });
                r
            }
        };

        // 1. 59s queued + 30s delay on first batch -> 65th pair rebased to true remaining ~28-29s.
        let dst1: IpAddr = "100.100.100.155".parse().unwrap();
        let xs1 = addrs(0x0a05_0000);
        held(xs1.clone(), dst1, 59).await.unwrap();
        let first = ops_on(&f, &key(xs1[0], dst1));
        let last = ops_on(&f, &key(xs1[64], dst1));
        assert!(first[0].0 && (58..=59).contains(&first[0].1), "{first:?}");
        assert!(last[0].0 && (28..=29).contains(&last[0].1), "rebased: {last:?}");

        // 2. 20s queued + 30s delay -> 65th pair elapsed before send: never ensured, fails as
        //    Permanent, undoes new pairs, and preserves both DNS permission (`xs[0]`) and
        //    predecessor allow ownership (`xs[1]`).
        let dst2: IpAddr = "100.100.100.156".parse().unwrap();
        let xs2 = addrs(0x0a06_0000);
        c.neighbours.replace(&[(xs2[0], m), (xs2[1], m)]);
        assert_eq!(ensure_mac(&c, xs2[0], m, dst2, 900).await.refusal, None);
        let cr: &FwClient = &c;
        let k0 = key(xs2[0], dst2);
        assert!(until(Duration::from_secs(5), move || !cr.inflight().contains_key(&k0)).await);
        c.grant_allow(&dev, &[xs2[1]], dst2, 120).await.unwrap();

        let err = held(xs2.clone(), dst2, 20)
            .await
            .expect_err("elapsed 65th op must fail grant");
        assert!(
            matches!(err, AllowGrantError::Permanent(ref msg) if msg.contains("expired before it was sent")),
            "elapsed queued ensure must fail as Permanent, got {err:?}"
        );
        let k64 = key(xs2[64], dst2);
        let k1 = key(xs2[1], dst2);
        let k2 = key(xs2[2], dst2);
        assert!(
            ops_on(&f, &k64).iter().all(|(is_ensure, _)| !*is_ensure),
            "elapsed 65th op must never be sent as Ensure: {:?}",
            ops_on(&f, &k64)
        );
        assert!(c.live_exp(&k64).is_none());
        assert!(c.live_exp(&k2).is_none(), "newly added pair must be undone");
        let e0 = c.shadow().get(&k0).copied();
        assert!(
            e0.is_some_and(|e| e.allow_owner.is_none() && e.dns_owner == Some(owner_of_mac(&m))),
            "DNS permission on xs[0] must stay: {e0:?}"
        );
        let e1 = c.shadow().get(&k1).copied();
        assert!(
            e1.is_some_and(|e| {
                let left = e.allow_exp.saturating_sub(c.now_s());
                e.allow_owner == Some(owner_of(&dev)) && (85..=91).contains(&left)
            }),
            "predecessor allow ownership and remaining TTL on xs[1] must stay: {e1:?}"
        );
    }

    /// An expired recordless shortening `Ensure` (e.g., revoking an 1800s IP allow while a short
    /// DNS permission remains, then delayed past the DNS TTL in the fast queue) MUST convert in
    /// place to `Delete` in FIFO order ahead of any trailing ops rather than being dropped and
    /// leaving the 1800s kernel entry active.
    #[tokio::test]
    async fn expired_shortening_ensure_converts_to_delete_preserving_fifo() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let m = [0x02, 0, 0, 0, 0, 0x21];
        let dev = crate::neighbours::format_mac(&m);
        let src: IpAddr = "192.168.1.41".parse().unwrap();
        let blocker_src: IpAddr = "192.168.1.42".parse().unwrap();
        let blocker_dst: IpAddr = "100.100.100.180".parse().unwrap();
        let dst1: IpAddr = "100.100.100.181".parse().unwrap();
        let dst2: IpAddr = "100.100.100.182".parse().unwrap();
        c.neighbours.replace(&[(src, m), (blocker_src, m)]);
        let short_fw = ProfileFirewall {
            grace_s: 0,
            confirm_before_answer: true,
            ..ProfileFirewall::default()
        };
        let key_of = |d: IpAddr| FwKey {
            set: SetId::P4,
            src: Some(src),
            dst: d,
        };
        let blocker_key = FwKey {
            set: SetId::P4,
            src: Some(blocker_src),
            dst: blocker_dst,
        };

        // Case A: 5s DNS + 1800s allow -> revoke queues shortening Ensure(6s) -> expires before
        // send -> converted to Delete so the 1800s kernel entry is removed.
        let k1 = key_of(dst1);
        let dev_key = DeviceKey::Mac(m);
        let addrs1 = [FwAddr {
            ip: dst1,
            client_ttl: 5,
        }];
        let out = c
            .ensure(&FwRequest {
                client: src,
                device: &dev_key,
                profile: "p",
                firewall: &short_fw,
                addrs: &addrs1,
            })
            .await;
        assert_eq!(out.refusal, None);
        assert!(until(Duration::from_secs(3), || !c.inflight().contains_key(&k1)).await);
        c.grant_allow(&dev, &[src], dst1, 1800).await.unwrap();

        let pause1 = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause1));
        let blocker = tokio::spawn({
            let c = Arc::clone(&c);
            let dev = dev.clone();
            async move { c.grant_allow(&dev, &[blocker_src], blocker_dst, 60).await }
        });
        assert!(until(Duration::from_secs(3), || !ops_on(&f, &blocker_key).is_empty()).await);

        c.revoke_allow(&dev, &[k1]);
        c.skew_s.fetch_add(15, Relaxed);
        pause1.notify_one();
        blocker.await.unwrap().unwrap();

        assert!(
            until(Duration::from_secs(3), || {
                ops_on(&f, &k1).last().is_some_and(|(is_e, _)| !*is_e)
            })
            .await,
            "expired shortening must send Delete: {:?}",
            ops_on(&f, &k1)
        );
        assert!(c.live_exp(&k1).is_none());

        // Case B: expired shortening followed by a newer Ensure(120s) for the same key ->
        // converted Delete lands strictly BEFORE the trailing Ensure(120s).
        let k2 = key_of(dst2);
        let addrs2 = [FwAddr {
            ip: dst2,
            client_ttl: 5,
        }];
        let out2 = c
            .ensure(&FwRequest {
                client: src,
                device: &dev_key,
                profile: "p",
                firewall: &short_fw,
                addrs: &addrs2,
            })
            .await;
        assert_eq!(out2.refusal, None);
        assert!(until(Duration::from_secs(3), || !c.inflight().contains_key(&k2)).await);
        c.grant_allow(&dev, &[src], dst2, 1800).await.unwrap();

        let pause2 = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause2));
        let blocker_before = ops_on(&f, &blocker_key).len();
        let blocker2 = tokio::spawn({
            let c = Arc::clone(&c);
            let dev = dev.clone();
            async move { c.grant_allow(&dev, &[blocker_src], blocker_dst, 60).await }
        });
        assert!(
            until(Duration::from_secs(3), || ops_on(&f, &blocker_key).len()
                > blocker_before)
            .await
        );

        let before_k2 = ops_on(&f, &k2).len();
        c.revoke_allow(&dev, &[k2]);
        c.skew_s.fetch_add(15, Relaxed);
        let trailing = tokio::spawn({
            let c = Arc::clone(&c);
            let dev = dev.clone();
            async move { c.grant_allow(&dev, &[src], dst2, 120).await }
        });
        assert!(until(Duration::from_secs(3), || c.holds_allow(&dev, &k2)).await);
        pause2.notify_one();
        blocker2.await.unwrap().unwrap();
        trailing.await.unwrap().unwrap();

        let tail = &ops_on(&f, &k2)[before_k2..];
        assert_eq!(tail.len(), 2, "expected [Delete, Ensure(120s)], got {tail:?}");
        assert!(
            !tail[0].0,
            "converted Delete must precede trailing Ensure: {tail:?}"
        );
        assert!(
            tail[1].0 && (115..=120).contains(&tail[1].1),
            "trailing Ensure must follow converted Delete with ~120s TTL: {tail:?}"
        );
        assert!(c.holds_allow(&dev, &k2));
    }

    /// Confirmed DNS answers keep full served-TTL coverage from response time:
    /// 1) An answer delayed in the fast queue dispatches with its full DNS lifetime (not shortened
    ///    by queue delay), and a longer-TTL waiter sharing that flight retries for its full TTL.
    /// 2) An answer whose helper ack arrives after clock advance leaves insufficient remaining
    ///    coverage retries within the ack deadline (succeeding if fresh coverage acks in time, or
    ///    refusing with `AckTimeout` when fresh coverage also falls short).
    #[tokio::test]
    async fn confirmed_dns_answer_matches_served_ttl_across_queue_and_ack_delays() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let m = [0x02, 0, 0, 0, 0, 0x22];
        let dev = crate::neighbours::format_mac(&m);
        let src: IpAddr = "192.168.1.43".parse().unwrap();
        let blocker_src: IpAddr = "192.168.1.44".parse().unwrap();
        let blocker_dst: IpAddr = "100.100.100.183".parse().unwrap();
        let dst1: IpAddr = "100.100.100.184".parse().unwrap();
        let dst2: IpAddr = "100.100.100.185".parse().unwrap();
        let dst3: IpAddr = "100.100.100.186".parse().unwrap();
        c.neighbours.replace(&[(src, m), (blocker_src, m)]);
        let fw_cfg = ProfileFirewall {
            grace_s: 0,
            confirm_before_answer: true,
            ..ProfileFirewall::default()
        };
        let key_of = |dst: IpAddr| FwKey {
            set: SetId::P4,
            src: Some(src),
            dst,
        };
        let blocker_key = FwKey {
            set: SetId::P4,
            src: Some(blocker_src),
            dst: blocker_dst,
        };

        // 1. Queued behind paused batch (3s delay): short (5s) answer dispatches full 6s timeout
        //    from send time and succeeds; longer (300s) shared-flight waiter retries for full 301s.
        let k1 = key_of(dst1);
        let pause1 = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause1));
        let blocker = tokio::spawn({
            let c = Arc::clone(&c);
            let dev = dev.clone();
            async move { c.grant_allow(&dev, &[blocker_src], blocker_dst, 60).await }
        });
        assert!(until(Duration::from_secs(3), || !ops_on(&f, &blocker_key).is_empty()).await);

        let short_task = tokio::spawn({
            let c = Arc::clone(&c);
            async move {
                let dk = DeviceKey::Mac(m);
                let addrs = [FwAddr {
                    ip: dst1,
                    client_ttl: 5,
                }];
                c.ensure(&FwRequest {
                    client: src,
                    device: &dk,
                    profile: "p",
                    firewall: &fw_cfg,
                    addrs: &addrs,
                })
                .await
            }
        });
        assert!(until(Duration::from_secs(3), || c.inflight().contains_key(&k1)).await);

        let long_task = tokio::spawn({
            let c = Arc::clone(&c);
            async move {
                let dk = DeviceKey::Mac(m);
                let addrs = [FwAddr {
                    ip: dst1,
                    client_ttl: 300,
                }];
                c.ensure(&FwRequest {
                    client: src,
                    device: &dk,
                    profile: "p",
                    firewall: &fw_cfg,
                    addrs: &addrs,
                })
                .await
            }
        });
        assert!(
            until(Duration::from_secs(3), || {
                c.inflight().get(&k1).is_some_and(|fl| fl.want >= c.now_s() + 250)
            })
            .await
        );

        c.skew_s.fetch_add(3, Relaxed);
        pause1.notify_one();
        blocker.await.unwrap().unwrap();

        let short_out = short_task.await.unwrap();
        let long_out = long_task.await.unwrap();
        assert_eq!(short_out.refusal, None, "queued 5s answer must dispatch full 6s");
        assert_eq!(long_out.refusal, None, "longer waiter must retry for full 301s");
        let ops1 = ops_on(&f, &k1);
        assert!(
            ops1[0].0 && ops1[0].1 == 6,
            "queued answer must send full 6s timeout, got {ops1:?}"
        );
        assert!(c.live_exp(&k1).is_some_and(|exp| exp >= c.now_s() + 300));

        // 2. Slow helper ack AFTER dispatch (3s elapsed between dispatch and ack): first ack leaves
        //    only 3s < 6s needed -> retries via `again`, receives prompt 6s ack, and succeeds.
        let k2 = key_of(dst2);
        let pause2 = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause2));
        let retry_task = tokio::spawn({
            let c = Arc::clone(&c);
            async move {
                let dk = DeviceKey::Mac(m);
                let addrs = [FwAddr {
                    ip: dst2,
                    client_ttl: 5,
                }];
                c.ensure(&FwRequest {
                    client: src,
                    device: &dk,
                    profile: "p",
                    firewall: &fw_cfg,
                    addrs: &addrs,
                })
                .await
            }
        });
        assert!(until(Duration::from_secs(3), || !ops_on(&f, &k2).is_empty()).await);
        c.skew_s.fetch_add(3, Relaxed);
        pause2.notify_one();
        let out2 = retry_task.await.unwrap();
        assert_eq!(out2.refusal, None, "retry within ack deadline must succeed");
        assert!(
            ops_on(&f, &k2).len() >= 2,
            "insufficient remaining TTL at ack time must trigger fresh ensure: {:?}",
            ops_on(&f, &k2)
        );
        assert!(c.live_exp(&k2).is_some_and(|exp| exp >= c.now_s() + 6));

        // 3. Both initial ack and retry ack lag by 3s -> refused with AckTimeout (never serves a
        //    5s TTL with only 3s of firewall coverage remaining).
        let k3 = key_of(dst3);
        let pause3a = Arc::new(Notify::new());
        let pause3b = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause3a));
        let refuse_task = tokio::spawn({
            let c = Arc::clone(&c);
            async move {
                let dk = DeviceKey::Mac(m);
                let addrs = [FwAddr {
                    ip: dst3,
                    client_ttl: 5,
                }];
                c.ensure(&FwRequest {
                    client: src,
                    device: &dk,
                    profile: "p",
                    firewall: &fw_cfg,
                    addrs: &addrs,
                })
                .await
            }
        });
        assert!(until(Duration::from_secs(3), || ops_on(&f, &k3).len() == 1).await);
        f.st().pause_ensure = Some(Arc::clone(&pause3b));
        c.skew_s.fetch_add(3, Relaxed);
        pause3a.notify_one();
        assert!(until(Duration::from_secs(3), || ops_on(&f, &k3).len() == 2).await);
        c.skew_s.fetch_add(3, Relaxed);
        pause3b.notify_one();
        let out3 = refuse_task.await.unwrap();
        assert_eq!(
            out3.refusal,
            Some(FwRefusal::AckTimeout),
            "cannot serve 5s TTL when remaining acked coverage is only 3s"
        );
    }

    /// Reconciliation shortenings (`reconcile_diff` -> `send_bulk` -> `prepare_ensure_batch`)
    /// convert to `Delete` in FIFO order if their deadline expires while queued, whereas expired
    /// missing-entry resends are dropped without sending.
    #[tokio::test]
    async fn reconcile_shortening_converts_to_delete_while_expired_resend_drops() {
        use picket_api::helper::SetEntry;

        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let m = [0x02, 0, 0, 0, 0, 0x25];
        let dev = crate::neighbours::format_mac(&m);
        let owner = owner_of(&dev);
        let src: IpAddr = "192.168.1.71".parse().unwrap();
        let blocker_src: IpAddr = "192.168.1.72".parse().unwrap();
        let blocker_dst: IpAddr = "100.100.100.190".parse().unwrap();
        let dst_shorten: IpAddr = "100.100.100.191".parse().unwrap();
        let dst_resend: IpAddr = "100.100.100.192".parse().unwrap();
        c.neighbours.replace(&[(src, m), (blocker_src, m)]);
        let k_shorten = FwKey {
            set: SetId::P4,
            src: Some(src),
            dst: dst_shorten,
        };
        let k_resend = FwKey {
            set: SetId::P4,
            src: Some(src),
            dst: dst_resend,
        };
        let blocker_key = FwKey {
            set: SetId::P4,
            src: Some(blocker_src),
            dst: blocker_dst,
        };

        // Kernel holds `k_shorten` for 90s while shadow holds only 3s (`d.longer`); `k_resend` is
        // in shadow for 10s but missing from kernel (`d.missing`, `> RECONCILE_SLACK`).
        let now = c.now_s();
        {
            let mut sh = c.shadow();
            sh.upsert(k_shorten, 0, Some(now + 3), owner, now.saturating_sub(10));
            sh.upsert(k_resend, 0, Some(now + 10), owner, now.saturating_sub(10));
        }
        f.st().dump.insert(
            "picket4".into(),
            vec![SetEntry {
                set: "picket4".into(),
                src: Some(src),
                dst: dst_shorten,
                timeout_s: 90,
            }],
        );
        // Pause fast queue so reconcile's `send_bulk` enqueues both ops behind the paused batch.
        let pause = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause));
        let blocker = tokio::spawn({
            let c = Arc::clone(&c);
            let dev = dev.clone();
            async move { c.grant_allow(&dev, &[blocker_src], blocker_dst, 60).await }
        });
        assert!(until(Duration::from_secs(3), || !ops_on(&f, &blocker_key).is_empty()).await);

        // Trigger reconcile; wait until reconcile served (send_bulk task spawned and queued ops).
        let served_before = c.reconcile_served.load(Relaxed);
        c.reconcile_soon();
        assert!(
            until(Duration::from_secs(3), || c.reconcile_served.load(Relaxed)
                > served_before)
            .await
        );
        // Allow `send_bulk` to push into `fast_tx` while still live, then expire BOTH before send.
        tokio::time::sleep(Duration::from_millis(30)).await;
        c.skew_s.fetch_add(15, Relaxed);
        pause.notify_one();
        blocker.await.unwrap().unwrap();

        assert!(
            until(Duration::from_secs(3), || {
                ops_on(&f, &k_shorten).iter().any(|(is_e, _)| !*is_e)
            })
            .await,
            "expired reconcile shortening must convert to Delete: {:?}",
            ops_on(&f, &k_shorten)
        );
        assert!(
            ops_on(&f, &k_resend).is_empty(),
            "expired reconcile missing-entry resend must be dropped without sending: {:?}",
            ops_on(&f, &k_resend)
        );
    }

    /// Clearing `has_share_blocked` happens under `share_blocked`'s mutex so a concurrent share
    /// refusal can never be hidden behind a false flag.
    #[tokio::test]
    async fn share_blocked_flag_stays_consistent_with_concurrent_refusal() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;

        let owner = owner_of("aa:bb:cc:dd:ee:99");
        // Arm the flag with an empty map (simulating an observer racing against empty map),
        // then check recovery: clears flag atomically under lock.
        c.has_share_blocked
            .store(true, std::sync::atomic::Ordering::Release);
        c.check_share_recovery();
        assert!(!c.has_share_blocked.load(std::sync::atomic::Ordering::Acquire));

        // Recording a refusal sets both the map entry and flag under lock; recovery wakes when
        // current share (0) < blocked_used (10).
        let ep_before = c.helper_ready_epoch();
        c.note_share_capacity_blocked(owner, SetId::P4, 10);
        assert!(c.has_share_blocked.load(std::sync::atomic::Ordering::Acquire));
        c.check_share_recovery();
        assert_ne!(c.helper_ready_epoch(), ep_before);
        assert!(!c.has_share_blocked.load(std::sync::atomic::Ordering::Acquire));

        // Concurrent `note_share_capacity_blocked` and `check_share_recovery` must never leave a
        // non-empty `share_blocked` map behind a `false` `has_share_blocked` flag.
        let c_ref = Arc::clone(&c);
        let writer = std::thread::spawn(move || {
            for i in 1..=200u64 {
                c_ref.note_share_capacity_blocked(owner.wrapping_add(i % 4), SetId::P4, 10);
            }
        });
        for _ in 0..200 {
            c.check_share_recovery();
        }
        writer.join().unwrap();
        let non_empty = !c
            .share_blocked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty();
        assert!(
            !non_empty || c.has_share_blocked.load(std::sync::atomic::Ordering::Acquire),
            "non-empty share_blocked must never have has_share_blocked == false"
        );
    }

    /// Barrier test: `grant_allow_checked_with_undo` registers its share refusal in
    /// `share_blocked` BEFORE releasing the shadow lock, so a concurrent pending DNS reservation
    /// release + `check_share_recovery` cannot interleave in the gap and miss the wakeup.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn share_refusal_registration_has_no_gap_before_concurrent_release() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        assert!(
            until(Duration::from_secs(5), || {
                c.reconcile_asked.load(Relaxed) >= 2 && !c.reconcile_due()
            })
            .await,
            "initial reconciles finished before barrier setup"
        );

        let mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x49];
        let dev = crate::neighbours::format_mac(&mac);
        let owner = owner_of(&dev);
        let src: IpAddr = "192.168.1.91".parse().unwrap();
        let dst: IpAddr = "93.184.216.191".parse().unwrap();
        c.neighbours.replace(&[(src, mac)]);

        // Fill `owner`'s share with SHARE - 1 live entries + 1 pending DNS reservation.
        {
            let now = c.now_s();
            let mut sh = c.shadow();
            for i in 0..(SHARE - 1) {
                let k = FwKey {
                    set: SetId::P4,
                    src: Some(src),
                    dst: IpAddr::from((0xc633_0000u32 + i).to_be_bytes()),
                };
                sh.upsert(k, 0, Some(now + 1800), owner, now);
            }
            sh.reserve(owner, SetId::P4);
            assert_eq!(
                sh.share_of(owner, SetId::P4) + sh.pending_of(owner, SetId::P4),
                SHARE
            );
        }

        // Hold `share_blocked` on a blocking thread and run both `grant_allow_checked` and the
        // concurrent reservation release on blocking threads so async worker threads are never
        // starved while synchronous mutexes are intentionally held across the barrier.
        let (locked_tx, locked_rx) = tokio::sync::oneshot::channel();
        let (unlock_tx, unlock_rx) = std::sync::mpsc::channel();
        let holder = tokio::task::spawn_blocking({
            let c = Arc::clone(&c);
            move || {
                let _sb_guard = c
                    .share_blocked
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                locked_tx.send(()).unwrap();
                unlock_rx.recv().unwrap();
            }
        });
        tokio::time::timeout(Duration::from_secs(2), locked_rx)
            .await
            .unwrap()
            .unwrap();

        let (grant_started_tx, grant_started_rx) = tokio::sync::oneshot::channel();
        let handle = tokio::runtime::Handle::current();
        let grant_task = tokio::task::spawn_blocking({
            let c = Arc::clone(&c);
            let dev = dev.clone();
            move || {
                grant_started_tx.send(()).unwrap();
                handle.block_on(c.grant_allow_checked(&dev, &[src], dst, 600))
            }
        });
        tokio::time::timeout(Duration::from_secs(2), grant_started_rx)
            .await
            .unwrap()
            .unwrap();
        let wait_end = Instant::now() + Duration::from_secs(2);
        let mut parked = false;
        while Instant::now() < wait_end {
            if c.shadow.try_lock().is_ok() {
                tokio::time::sleep(Duration::from_millis(2)).await;
                continue;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
            if c.shadow.try_lock().is_err() {
                parked = true;
                break;
            }
        }
        assert!(
            parked,
            "grant must hold shadow lock while registering share refusal"
        );

        let ep_before = c.helper_ready_epoch();
        let (rel_started_tx, rel_started_rx) = tokio::sync::oneshot::channel();
        let release_task = tokio::task::spawn_blocking({
            let c = Arc::clone(&c);
            move || {
                rel_started_tx.send(()).unwrap();
                c.shadow().release(owner, SetId::P4);
                c.check_share_recovery();
            }
        });
        tokio::time::timeout(Duration::from_secs(2), rel_started_rx)
            .await
            .unwrap()
            .unwrap();
        tokio::time::sleep(Duration::from_millis(15)).await;
        unlock_tx.send(()).unwrap();
        holder.await.unwrap();

        let err = grant_task.await.unwrap().expect_err("share-full grant must fail");
        assert!(matches!(err, AllowGrantError::Retryable(_)));
        release_task.await.unwrap();
        assert_ne!(
            c.helper_ready_epoch(),
            ep_before,
            "concurrent reservation release must observe registered share refusal and wake recovery"
        );
    }

    /// Multi-key confirmed DNS answers recheck ALL required keys against response-time TTL after
    /// all waits finish—covering both an earlier-acked key and a covered-entry fast-path key
    /// whose remaining coverage drops while a sibling key waits for its acknowledgement.
    #[tokio::test]
    async fn multi_key_confirmed_dns_answer_rechecks_earlier_and_covered_keys_at_response_time() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let m = [0x02, 0, 0, 0, 0, 0x26];
        let src: IpAddr = "192.168.1.48".parse().unwrap();
        let dst_early: IpAddr = "100.100.100.195".parse().unwrap();
        let dst_slow: IpAddr = "100.100.100.196".parse().unwrap();
        let dst_covered: IpAddr = "100.100.100.197".parse().unwrap();
        let dst_slow2: IpAddr = "100.100.100.198".parse().unwrap();
        c.neighbours.replace(&[(src, m)]);
        let fw_cfg = ProfileFirewall {
            grace_s: 0,
            confirm_before_answer: true,
            ..ProfileFirewall::default()
        };
        let key_of = |dst: IpAddr| FwKey {
            set: SetId::P4,
            src: Some(src),
            dst,
        };

        // Case 1: `dst_early` already confirmed (`exp = now + 6`), `dst_slow` is new and takes 3s
        // to ack -> after `dst_slow` acks, `dst_early` (covered-entry fast path!) only has 3s < 6s
        // left, so post-wait coverage recheck refreshes `dst_early` within the ack deadline!
        let k_cov = key_of(dst_covered);
        let k_slow2 = key_of(dst_slow2);
        let dk = DeviceKey::Mac(m);
        let pre = c
            .ensure(&FwRequest {
                client: src,
                device: &dk,
                profile: "p",
                firewall: &fw_cfg,
                addrs: &[FwAddr {
                    ip: dst_covered,
                    client_ttl: 5,
                }],
            })
            .await;
        assert_eq!(pre.refusal, None);
        let cov_ops_before = ops_on(&f, &k_cov).len();

        let pause1 = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause1));
        let task1 = tokio::spawn({
            let c = Arc::clone(&c);
            async move {
                let dk = DeviceKey::Mac(m);
                let addrs = [
                    FwAddr {
                        ip: dst_covered,
                        client_ttl: 5,
                    },
                    FwAddr {
                        ip: dst_slow2,
                        client_ttl: 5,
                    },
                ];
                c.ensure(&FwRequest {
                    client: src,
                    device: &dk,
                    profile: "p",
                    firewall: &fw_cfg,
                    addrs: &addrs,
                })
                .await
            }
        });
        assert!(until(Duration::from_secs(3), || !ops_on(&f, &k_slow2).is_empty()).await);
        c.skew_s.fetch_add(3, Relaxed);
        pause1.notify_one();
        let out1 = task1.await.unwrap();
        assert_eq!(out1.refusal, None, "refreshed covered key must allow answer");
        assert!(
            ops_on(&f, &k_cov).len() > cov_ops_before,
            "covered-entry key whose coverage dropped while sibling waited must be refreshed"
        );
        assert!(c.live_exp(&k_cov).is_some_and(|exp| exp >= c.now_s() + 6));
        assert!(c.live_exp(&k_slow2).is_some_and(|exp| exp >= c.now_s() + 6));

        // Case 2: Both keys wait (`dst_early` acks at t=0, `dst_slow` acks after +3s skew);
        // `dst_early` is refreshed after waits finish, and if that refresh ALSO lags +3s so
        // `dst_slow` drops below response-time coverage, the answer is refused with AckTimeout!
        let k_early = key_of(dst_early);
        let k_slow = key_of(dst_slow);
        // Pre-start an unpaused flight on `dst_early` via one call, while `dst_slow` pauses!
        let pre_early = tokio::spawn({
            let c = Arc::clone(&c);
            async move {
                let dk = DeviceKey::Mac(m);
                c.ensure(&FwRequest {
                    client: src,
                    device: &dk,
                    profile: "p",
                    firewall: &fw_cfg,
                    addrs: &[FwAddr {
                        ip: dst_early,
                        client_ttl: 5,
                    }],
                })
                .await
            }
        });
        assert_eq!(pre_early.await.unwrap().refusal, None);
        let pause2a = Arc::new(Notify::new());
        let pause2b = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause2a));
        let task2 = tokio::spawn({
            let c = Arc::clone(&c);
            async move {
                let dk = DeviceKey::Mac(m);
                let addrs = [
                    FwAddr {
                        ip: dst_early,
                        client_ttl: 5,
                    },
                    FwAddr {
                        ip: dst_slow,
                        client_ttl: 5,
                    },
                ];
                c.ensure(&FwRequest {
                    client: src,
                    device: &dk,
                    profile: "p",
                    firewall: &fw_cfg,
                    addrs: &addrs,
                })
                .await
            }
        });
        assert!(until(Duration::from_secs(3), || !ops_on(&f, &k_slow).is_empty()).await);
        let early_before = ops_on(&f, &k_early).len();
        f.st().pause_ensure = Some(Arc::clone(&pause2b));
        c.skew_s.fetch_add(3, Relaxed);
        pause2a.notify_one();
        // Post-wait recheck triggers refresh of `dst_early`; delay that refresh by 3s too ->
        // now `dst_slow` has only 3s left, so final response-time check refuses with AckTimeout!
        assert!(
            until(Duration::from_secs(3), || ops_on(&f, &k_early).len()
                > early_before)
            .await
        );
        c.skew_s.fetch_add(3, Relaxed);
        pause2b.notify_one();
        let out2 = task2.await.unwrap();
        assert_eq!(
            out2.refusal,
            Some(FwRefusal::AckTimeout),
            "multi-key answer must refuse when sibling coverage lapses during refresh"
        );
    }

    /// A non-refusing failure on a destination that does not require confirmation (e.g.
    /// `always_reachable`) must NOT skip `recheck_confirmed_coverage` for required keys in the
    /// same answer: a stale required key is still refreshed or refused with `AckTimeout`.
    #[tokio::test]
    async fn nonrefusing_sibling_failure_does_not_skip_confirmed_coverage_recheck() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        let open_cfg: EdgeConfig = serde_json::from_value(serde_json::json!({
            "firewall": {
                "interfaces": [{"name": "br0", "mode": "enforce"}],
                "always_reachable": ["203.0.113.0/24"],
                "ack_wait_ms": 1000,
            }
        }))
        .unwrap();
        c.prepare(&open_cfg).await.unwrap();
        c.config_active(&open_cfg);
        assert!(
            until(Duration::from_secs(5), || c.seeded.load(Relaxed)).await,
            "seeded"
        );

        let m = [0x02, 0, 0, 0, 0, 0x27];
        let src: IpAddr = "192.168.1.49".parse().unwrap();
        let dst_req: IpAddr = "100.100.100.194".parse().unwrap();
        let dst_open: IpAddr = "203.0.113.9".parse().unwrap();
        c.neighbours.replace(&[(src, m)]);
        let fw_cfg = ProfileFirewall {
            grace_s: 0,
            confirm_before_answer: true,
            ..ProfileFirewall::default()
        };
        let k_req = FwKey {
            set: SetId::P4,
            src: Some(src),
            dst: dst_req,
        };
        let k_open = FwKey {
            set: SetId::P4,
            src: Some(src),
            dst: dst_open,
        };

        // Pre-confirm required destination (`exp = now + 6`).
        let dk = DeviceKey::Mac(m);
        let pre = c
            .ensure(&FwRequest {
                client: src,
                device: &dk,
                profile: "p",
                firewall: &fw_cfg,
                addrs: &[FwAddr {
                    ip: dst_req,
                    client_ttl: 5,
                }],
            })
            .await;
        assert_eq!(pre.refusal, None);
        let req_ops_before = ops_on(&f, &k_req).len();

        // Fail `dst_open` (non-refusing because it is in `always_reachable`) after a +3s skew so
        // `dst_req` drops below response-time coverage (`3s < 6s`) while `dst_open` is awaited.
        let pause_open = Arc::new(Notify::new());
        {
            let mut st = f.st();
            st.fail_dst.push((dst_open, "backend_err".into()));
            st.pause_ensure = Some(Arc::clone(&pause_open));
        }
        let task = tokio::spawn({
            let c = Arc::clone(&c);
            async move {
                let dk = DeviceKey::Mac(m);
                let addrs = [
                    FwAddr {
                        ip: dst_req,
                        client_ttl: 5,
                    },
                    FwAddr {
                        ip: dst_open,
                        client_ttl: 5,
                    },
                ];
                c.ensure(&FwRequest {
                    client: src,
                    device: &dk,
                    profile: "p",
                    firewall: &fw_cfg,
                    addrs: &addrs,
                })
                .await
            }
        });
        assert!(until(Duration::from_secs(3), || !ops_on(&f, &k_open).is_empty()).await);
        // Pause the ensuing refresh of `dst_req` too and advance +3s so it also drops below
        // response-time coverage, proving pass 2 refuses instead of serving a stale entry.
        let pause_refresh = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause_refresh));
        c.skew_s.fetch_add(3, Relaxed);
        pause_open.notify_one();

        assert!(
            until(Duration::from_secs(3), || ops_on(&f, &k_req).len()
                > req_ops_before)
            .await,
            "non-refusing failure on always_reachable sibling must not skip coverage recheck"
        );
        c.skew_s.fetch_add(7, Relaxed);
        pause_refresh.notify_one();

        let out = task.await.unwrap();
        assert_eq!(
            out.refusal,
            Some(FwRefusal::AckTimeout),
            "answer must refuse when required key still lacks response-time coverage after non-refusing sibling failure"
        );
    }

    /// On a retry pass (`always == true`), `snapshot_confirmed` must capture newly confirmed
    /// held expiries even when `a.waits` is empty so a concurrent background extension before the
    /// final `recheck_confirmed_coverage` does not fall back to an older saved expiry and cause a
    /// false `AckTimeout`. On the initial zero-wait path (`always == false`), `a.confirmed` stays
    /// untouched.
    #[tokio::test]
    async fn retry_snapshot_preserves_newly_confirmed_expiry_when_waits_are_empty() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;

        let m = [0x02, 0, 0, 0, 0, 0x28];
        let src: IpAddr = "192.168.1.50".parse().unwrap();
        let dst: IpAddr = "100.100.100.193".parse().unwrap();
        c.neighbours.replace(&[(src, m)]);
        let dk = DeviceKey::Mac(m);
        let fw_cfg = ProfileFirewall {
            grace_s: 0,
            confirm_before_answer: true,
            ..ProfileFirewall::default()
        };
        let addrs = [FwAddr {
            ip: dst,
            client_ttl: 60,
        }];
        let req = FwRequest {
            client: src,
            device: &dk,
            profile: "p",
            firewall: &fw_cfg,
            addrs: &addrs,
        };
        let k = FwKey {
            set: SetId::P4,
            src: Some(src),
            dst,
        };
        let now = c.now_s();
        let owner = owner_of(&crate::neighbours::format_mac(&m));
        let older_exp = now + 3;
        let newer_exp = now + 120;

        let seq0 = {
            let mut sh = c.shadow();
            sh.upsert(k, newer_exp, None, owner, now);
            sh.key_shorten_seq(&k)
        };
        let mut a = Answer {
            req: &req,
            now,
            grace: 1,
            owner,
            mac: Some(m),
            confirm: Confirm::Unknown,
            waits: Vec::new(),
            failed: Vec::new(),
            helper: None,
            added: 0,
            confirmed: HashMap::from([(k, (older_exp, seq0))]),
        };

        {
            let sh = c.shadow();
            let inf = c.inflight();
            c.snapshot_confirmed(&sh, &inf, &mut a, &req, false);
            assert_eq!(
                a.confirmed.get(&k).copied(),
                Some((older_exp, seq0)),
                "initial zero-wait pass must skip snapshot"
            );
            c.snapshot_confirmed(&sh, &inf, &mut a, &req, true);
            assert_eq!(
                a.confirmed.get(&k).copied(),
                Some((newer_exp, seq0)),
                "retry pass must capture newly confirmed expiry even with empty waits"
            );
        }

        // Unrelated key activity (unconfirm, shortening, removal) must NOT invalidate `k`'s
        // saved confirmation when a concurrent background extension tags `k`.
        let k_other = FwKey {
            set: SetId::P4,
            src: Some(src),
            dst: "100.100.100.192".parse().unwrap(),
        };
        {
            let mut sh = c.shadow();
            sh.upsert(k_other, now + 200, None, owner, now);
            sh.unconfirm(&k_other);
            sh.set_exps(&k_other, now + 5, Some(owner), 0, None, now);
            sh.remove(&k_other);
            sh.upsert(k, now + 300, None, owner, now);
            let _ = sh.tag(&k);
        }
        c.recheck_confirmed_coverage(&mut a, &req, None);
        assert!(
            a.failed.is_empty(),
            "unrelated key invalidations must not discard `k`'s retry-snapshotted confirmation"
        );

        // Now simulate an acknowledged allow shortening below the required TTL followed by a
        // pending background extension: the pre-shortening saved confirmation must NOT survive.
        {
            let mut sh = c.shadow();
            sh.set_exps(&k, now + 10, Some(owner), 0, None, now);
            let shorten_tag = sh.tag(&k);
            sh.settle(&k, shorten_tag);
            sh.upsert(k, now + 300, None, owner, now);
            let _ = sh.tag(&k);
        }
        c.recheck_confirmed_coverage(&mut a, &req, None);
        assert_eq!(
            a.failed,
            vec![(dst, FwRefusal::AckTimeout)],
            "acknowledged shortening must invalidate pre-shortening saved confirmation"
        );
    }

    /// Repeated `set_full` refusals / `SET_FULL` events after a low-fill recovery MUST preserve
    /// `low_blocked_used` so unchanged fill reports never trigger a busy retry loop.
    #[tokio::test]
    async fn repeated_set_full_preserves_low_blocked_used_threshold() {
        use picket_api::helper::SetStatus;

        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;

        let report = |entries: u64| {
            c.note_fill_for_test(&[SetStatus {
                name: "picket4".into(),
                entries,
                max: 100,
            }]);
        };
        report(95);
        let ep_before_rec = c.helper_ready_epoch();
        report(60);
        let ep_after_rec = c.helper_ready_epoch();
        assert_ne!(ep_before_rec, ep_after_rec, "drop below 75% wakes once");

        // First refusal captures `recovered_at_used = 60` into `low_blocked_used`; second refusal
        // (e.g. async `SET_FULL` event) must preserve `low_blocked_used = Some(60)`.
        c.note_set_capacity_blocked(SetId::P4, None);
        c.note_set_capacity_blocked(SetId::P4, None);

        report(60);
        assert_eq!(
            c.helper_ready_epoch(),
            ep_after_rec,
            "unchanged 60/100 must NOT wake after repeated set_full"
        );
        report(50);
        assert_ne!(
            c.helper_ready_epoch(),
            ep_after_rec,
            "strictly lower 50/100 must wake once"
        );
    }

    /// When a device's allow expansion is blocked by its per-device `SHARE` cap (while total set
    /// fill stays well below 75%), freeing a slot for that device wakes deferred expansion even
    /// when another device fills a slot so total set fill is unchanged.
    #[tokio::test]
    async fn share_limited_expansion_wakes_on_device_share_drop_with_constant_set_fill() {
        use crate::edge::ActiveState;

        let f = fake(Duration::ZERO);
        let mac_a = [0x02, 0x00, 0x00, 0x00, 0x00, 0x31];
        let mac_b = [0x02, 0x00, 0x00, 0x00, 0x00, 0x32];
        let dev_a = crate::neighbours::format_mac(&mac_a);
        let dev_b = crate::neighbours::format_mac(&mac_b);
        let owner_a = owner_of(&dev_a);
        let owner_b = owner_of(&dev_b);
        let src_a1: IpAddr = "192.168.1.51".parse().unwrap();
        let src_a2: IpAddr = "192.168.1.52".parse().unwrap();
        let src_b: IpAddr = "192.168.1.53".parse().unwrap();
        let dst: IpAddr = "93.184.216.141".parse().unwrap();

        let cfg: EdgeConfig = serde_json::from_value(serde_json::json!({
            "edge": {"id": "e-01", "name": "test-edge", "platform": "debian"},
            "default_profile": "lan",
            "profiles": {
                "lan": {
                    "upstream_group": "g",
                    "temporary_allows": {
                        "self_service": true,
                        "ips": true,
                        "max_duration": "1h",
                        "max_active": 16,
                        "rate_per_hour": 64
                    }
                }
            },
            "upstreams": {"up1": {"addr": "1.1.1.1:53", "proto": "udp"}},
            "upstream_groups": {"g": {"upstreams": ["up1"], "strategy": "failover"}},
            "firewall": {
                "interfaces": [{"name": "br0", "mode": "enforce"}],
                "ack_wait_ms": 500
            }
        }))
        .unwrap();
        let (_dir, edge, bypass, rt) = crate::bypass::tests::build_offline_test_edge_with_fw_tuning(
            &cfg,
            FwTuning {
                socket: f.path.clone(),
                reconnect: (Duration::from_millis(20), Duration::from_millis(50)),
                seed_wait: Duration::from_millis(200),
                allow_ack: Duration::from_millis(300),
                reconcile_every: Duration::from_secs(600),
                ..FwTuning::default()
            },
        );
        let mut tbl = crate::dns::interfaces::Table::default();
        tbl.names.insert(2, Arc::from("br0"));
        tbl.addrs.insert("192.168.1.1".parse().unwrap(), 2);
        edge.dns.interfaces.mark_unavailable();
        edge.neighbours
            .replace(&[(src_a1, mac_a), (src_a2, mac_a), (src_b, mac_b)]);
        let mut stored = crate::allows::tests::allow("a-share-rec", picket_api::logs::AllowKind::Ip, 1800);
        stored.device = dev_a.clone();
        stored.source_addr = src_a1.to_string();
        stored.target = dst.to_string();
        stored.addresses = vec![src_a1.to_string()];
        edge.allows.upsert(stored).unwrap();
        edge.active.store(Arc::new(ActiveState {
            dns: Some(rt),
            ..Default::default()
        }));
        edge.fw.config_active(&cfg);

        // Fill device A's exact per-device share (SHARE = 4096) in shadow, including `(src_a1, dst)`
        // so only `src_a2` is an expansion candidate; total fill = 4096 << 75%.
        let mut filler_to_free = None;
        {
            let now = edge.fw.now_s();
            let mut sh = edge.fw.shadow();
            sh.upsert(
                FwKey {
                    set: SetId::P4,
                    src: Some(src_a1),
                    dst,
                },
                0,
                Some(now + 1800),
                owner_a,
                now,
            );
            for i in 1..SHARE {
                let k = FwKey {
                    set: SetId::P4,
                    src: Some(src_a1),
                    dst: IpAddr::from((0xc633_0000 | i).to_be_bytes()),
                };
                if i == 1 {
                    filler_to_free = Some(k);
                }
                sh.upsert(k, 0, Some(now + 1800), owner_a, now);
            }
        }
        let first_filler = filler_to_free.unwrap();

        let ctl = tokio::spawn(Arc::clone(&edge.fw).run_control());
        let fast = tokio::spawn(Arc::clone(&edge.fw).run_fast());
        let rechecks = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));
        assert!(
            until(Duration::from_secs(3), || {
                edge.fw.seeded.load(Relaxed) && edge.fw.helper_grant_ready()
            })
            .await
        );
        edge.dns.interfaces.set_with_local_uncertainty(tbl, false);
        assert!(
            until(Duration::from_secs(3), || bypass.catchups_completed_for_test()
                == 1)
            .await
        );
        assert!(bypass.deferred_helper_epoch_for_test().is_some());
        assert!(!edge.allows.list()[0].addresses.contains(&src_a2.to_string()));

        // Device B adds 1 slot while Device A revokes 1 slot -> total set fill is IDENTICAL (4096),
        // yet Device A's share drops 4096 -> 4095, waking deferred expansion ONCE!
        {
            let now = edge.fw.now_s();
            let mut sh = edge.fw.shadow();
            let b_key = FwKey {
                set: SetId::P4,
                src: Some(src_b),
                dst: "198.51.100.250".parse().unwrap(),
            };
            sh.upsert(b_key, 0, Some(now + 1800), owner_b, now);
        }
        edge.fw.revoke_allow(&dev_a, &[first_filler]);
        assert!(
            until(Duration::from_secs(3), || {
                bypass.catchups_completed_for_test() == 2
                    && edge.allows.list()[0].addresses.contains(&src_a2.to_string())
                    && edge
                        .fw
                        .holds_allow(&dev_a, &pkey("192.168.1.52", "93.184.216.141"))
            })
            .await
        );
        assert!(bypass.deferred_helper_epoch_for_test().is_none());

        rechecks.abort();
        ctl.abort();
        fast.abort();
    }

    /// A connected helper returning `no_set` and then reporting `RULES_REPAIRED` with the
    /// recreated set wakes rolled-back deferred allow expansion without any reconnect or neighbour
    /// event.
    #[tokio::test]
    async fn rules_repaired_with_recreated_set_wakes_deferred_expansion_after_no_set() {
        use crate::edge::ActiveState;

        let f = fake(Duration::ZERO);
        let mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x33];
        let dev = crate::neighbours::format_mac(&mac);
        let src1: IpAddr = "192.168.1.61".parse().unwrap();
        let src_new: IpAddr = "192.168.1.62".parse().unwrap();
        let dst: IpAddr = "93.184.216.142".parse().unwrap();
        f.st().fail_dst = vec![(dst, "no_set".into())];

        let cfg: EdgeConfig = serde_json::from_value(serde_json::json!({
            "edge": {"id": "e-01", "name": "test-edge", "platform": "debian"},
            "default_profile": "lan",
            "profiles": {
                "lan": {
                    "upstream_group": "g",
                    "temporary_allows": {
                        "self_service": true,
                        "ips": true,
                        "max_duration": "1h",
                        "max_active": 16,
                        "rate_per_hour": 64
                    }
                }
            },
            "upstreams": {"up1": {"addr": "1.1.1.1:53", "proto": "udp"}},
            "upstream_groups": {"g": {"upstreams": ["up1"], "strategy": "failover"}},
            "firewall": {
                "interfaces": [{"name": "br0", "mode": "enforce"}],
                "ack_wait_ms": 500
            }
        }))
        .unwrap();
        let (_dir, edge, bypass, rt) = crate::bypass::tests::build_offline_test_edge_with_fw_tuning(
            &cfg,
            FwTuning {
                socket: f.path.clone(),
                reconnect: (Duration::from_millis(20), Duration::from_millis(50)),
                seed_wait: Duration::from_millis(200),
                allow_ack: Duration::from_millis(300),
                reconcile_every: Duration::from_secs(600),
                ..FwTuning::default()
            },
        );
        let mut tbl = crate::dns::interfaces::Table::default();
        tbl.names.insert(2, Arc::from("br0"));
        tbl.addrs.insert("192.168.1.1".parse().unwrap(), 2);
        edge.dns.interfaces.mark_unavailable();
        edge.neighbours.replace(&[(src1, mac), (src_new, mac)]);
        let mut stored = crate::allows::tests::allow("a-noset-rec", picket_api::logs::AllowKind::Ip, 1800);
        stored.device = dev.clone();
        stored.source_addr = src1.to_string();
        stored.target = dst.to_string();
        stored.addresses = vec![src1.to_string()];
        edge.allows.upsert(stored).unwrap();
        edge.active.store(Arc::new(ActiveState {
            dns: Some(rt),
            ..Default::default()
        }));
        edge.fw.config_active(&cfg);

        let ctl = tokio::spawn(Arc::clone(&edge.fw).run_control());
        let fast = tokio::spawn(Arc::clone(&edge.fw).run_fast());
        let rechecks = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));
        assert!(
            until(Duration::from_secs(3), || {
                edge.fw.seeded.load(Relaxed) && edge.fw.helper_grant_ready()
            })
            .await
        );
        let hellos_before = f.st().hellos;
        edge.dns.interfaces.set_with_local_uncertainty(tbl, false);
        assert!(
            until(Duration::from_secs(3), || bypass.catchups_completed_for_test()
                == 1)
            .await
        );
        assert!(bypass.deferred_helper_epoch_for_test().is_some());
        assert!(!edge.allows.list()[0].addresses.contains(&src_new.to_string()));

        // Helper recreates `picket4` on the existing control connection (no reconnect!).
        f.st().fail_dst.clear();
        f.event(
            kind::RULES_REPAIRED,
            serde_json::json!({
                "missing": ["set:picket4"],
                "recreated_sets": ["picket4"],
                "gap_ms": 5
            }),
        );
        assert!(
            until(Duration::from_secs(3), || {
                bypass.catchups_completed_for_test() == 2
                    && edge.allows.list()[0].addresses.contains(&src_new.to_string())
                    && edge.fw.holds_allow(&dev, &pkey("192.168.1.62", "93.184.216.142"))
            })
            .await
        );
        assert_eq!(f.st().hellos, hellos_before, "recovered without reconnect");
        assert!(bypass.deferred_helper_epoch_for_test().is_none());

        rechecks.abort();
        ctl.abort();
        fast.abort();
    }
}
