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
//!   answer's family (the asking address first; the others only up to [`OTHERS_ENTRIES`]
//!   for one answer); `global` keys are the answer IP alone. Each client may hold at most a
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
//!   without an entry (a local network, the edge's own) is never waited for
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
//!   confirmed the key meanwhile. So does a `delete`, or an `ensure` that shortens or
//!   that no answer waits for, when the helper fails it: the kernel may not match the map. Such
//!   reconciles keep `drop_reconcile_every` (30 s) apart: a reconcile's re-sends fill the queue
//!   themselves, and a failure that persists fails them again.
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
//!   map has; because the kernel exposes only one expiry per entry, a surviving entry matched to
//!   a stored IP allow on its interface is attributed to that allow alone, so ending the allow
//!   closes it conservatively and the next qualifying DNS query restores access), then, once the
//!   clock is synchronised, active IP allows from
//!   `allows.json` are re-sent where the device is evidenced on the relevant link and the kernel
//!   lacks them or holds them for less, then a
//!   reconcile. `apply` goes out once a config is active and its UniFi networks, if it has any,
//!   were looked up once, and again after every reconnect. An `apply` that protects another
//!   interface triggers an expansion catch-up, replays stored allows, and schedules a reconcile:
//!   that interface's set is new.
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
//! - **No helper:** a config with no UniFi network policy that checks DNS or destination access
//!   runs without the helper: no connection, entries, seeding, reconcile or helper conditions. It
//!   replaces a config that used the helper only once the helper acks an `apply` with no
//!   interfaces. From the moment that `apply` is asked for, the running config's rules are held
//!   back ([`ReleaseHold`]): a re-apply still due (a wake taken late, a reconnect) can't put the
//!   jumps back behind it. If the empty `apply` fails, the running config's rules go out again.
//!   After a start without a stored config that needs the helper, the helper may still enforce an
//!   earlier one: once a config without the helper runs, an empty `apply` goes out over a connection
//!   of its own, until the helper took it ([`FwClient::policy_unread`]). It holds no config back.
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
//!   ([`FwClient::incompatible`] guards that write too). A config without the helper runs
//!   whatever the helper speaks.

pub mod conn;
pub mod local_dst;
pub mod shadow;

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use tokio::sync::{Notify, mpsc, oneshot, watch};

use picket_api::edge_config::{EdgeConfig, FwGranularity, FwMode, OnFull};
use picket_api::helper::{
    ApplyRequest, ApplyResponse, Conditions as HelperConditions, DeleteRequest, DumpRequest, DumpResponse,
    EnsureRequest, EnsureResponse, Frame, HelloRequest, HelloResponse, IfName, InterfaceMode, MAX_DUMP_LIMIT,
    MAX_TIMEOUT_S, PROTO_VERSION, RulesRepaired, SetFull, StatusResponse, error_code, kind, sets,
};
use picket_api::logs::event_kind;
use picket_api::session::{FwSetStats, FwStats, condition_kind};
use picket_api::time::Timestamp;

use crate::allows::AllowsStore;
use crate::assignment::Assignments;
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
use std::sync::PoisonError;

/// Most ops coalesced into one `ensure` or `delete` (edge-firewall.md §3 "Batching").
pub const BATCH: usize = 64;
/// Ops queued for the fast connection (README §2 Bounded).
pub const QUEUE: usize = 16_384;
/// The most entries one answer opens for its device's other addresses than the asking one, a quarter of
/// [`QUEUE`]: an answer can have hundreds of addresses, and so can a device. One left out gets its entries when it
/// asks itself.
const OTHERS_ENTRIES: usize = QUEUE / 4;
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

/// Where a per-device entry for one source address goes ([`FwClient::scope_of`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scope {
    /// The protected interface the address is verified on.
    On(IfName),
    /// Its interface isn't protected: Picket's rules never see its traffic.
    Unprotected,
    /// Its interface can't be told: no entry.
    Ambiguous,
}

/// What the active config asks of the firewall.
#[derive(Clone, Debug, Default)]
pub struct View {
    pub needed: bool,
    pub apply: ApplyRequest,
    pub modes: HashMap<String, FwMode>,
    /// Per-interface destination firewall policy for networks with `destination != Off`, combining
    /// each network's settings with the global `firewall.grace_s`.
    pub iface_policies: HashMap<String, picket_api::edge_config::NetworkFirewall>,
    /// Whether an answer on any network opens a destination for every device; unknown without a config.
    pub global_answers: Option<bool>,
    /// Global `firewall.grace_s`.
    pub grace_s: u32,
    /// The largest `ttl.max + grace_s` (+ 1 when any network confirms): the cap on dumped expiries.
    pub cap_s: u64,
    /// The config is active (apply goes out).
    pub active: bool,
    /// Any port-53 redirect check.
    pub redirect: bool,
    /// `firewall.ack_wait_ms`.
    pub ack_wait_ms: u32,
    /// The config's networks were never looked up ([`crate::network_dns::Ingress`]): nothing
    /// goes to the helper, which keeps the rules it has.
    pub unresolved: bool,
}

impl View {
    /// Whether DNS answers open entries on interface `name` (`None`: its policy isn't known).
    fn admits(&self, name: IfName) -> Option<bool> {
        self.iface_policies.get(name.as_str()).map(|p| p.add_entries)
    }

    /// Whether the policy lets DNS answers open nothing at `k`: on its interface, or for a key of every
    /// device on any network. A config that isn't active closes no such key, as an earlier one may run.
    fn closed_to_answers(&self, k: &FwKey) -> bool {
        match k.ingress {
            Some(i) => self.admits(i) == Some(false),
            None => !k.set.is_pair() && self.active && self.global_answers == Some(false),
        }
    }

    /// The view of `cfg` with no network resolved.
    pub fn of(cfg: &EdgeConfig) -> View {
        View::with(cfg, &crate::network_dns::Ingress::default())
    }

    /// The view of `cfg`, taking its interfaces and redirect checks from its UniFi network
    /// policies on the networks `ingress` resolves ([`crate::network_dns`]).
    pub fn with(cfg: &EdgeConfig, ingress: &crate::network_dns::Ingress) -> View {
        View::with_dot_managed(cfg, ingress, false)
    }

    /// Like [`View::with`], also setting [`ApplyRequest::unifi_dot_managed`].
    pub fn with_dot_managed(
        cfg: &EdgeConfig,
        ingress: &crate::network_dns::Ingress,
        unifi_dot_managed: bool,
    ) -> View {
        let (interfaces, redirect) = crate::network_dns::apply_parts(cfg, ingress);
        let grace_s = cfg.firewall.grace_s;
        let extra_confirm = u64::from(cfg.unifi.networks.iter().any(|n| n.confirm_before_answer));
        let max_ttl = cfg
            .profiles
            .values()
            .map(|p| u64::from(p.ttl.max.max(p.ttl.min)))
            .max()
            .unwrap_or(300);
        let cap_s = max_ttl + u64::from(grace_s) + extra_confirm;
        let mut iface_policies = HashMap::new();
        for p in &cfg.unifi.networks {
            if p.destination != FwMode::Off
                && let Ok(link) = ingress.link(&p.network)
            {
                iface_policies.insert(link.interface.clone(), p.firewall(grace_s));
            }
        }
        View {
            needed: cfg.needs_helper(),
            redirect: !redirect.is_empty(),
            modes: interfaces
                .iter()
                .map(|i: &InterfaceMode| (i.name.clone(), i.mode))
                .collect(),
            iface_policies,
            // From the config, not the resolved networks: one whose interface is away for a moment counts.
            global_answers: Some(cfg.unifi.networks.iter().any(|n| {
                n.destination != FwMode::Off && n.add_entries && n.granularity == FwGranularity::Global
            })),
            grace_s,
            apply: ApplyRequest {
                interfaces,
                redirect,
                unifi_dot_managed,
            },
            cap_s,
            active: false,
            ack_wait_ms: cfg.firewall.ack_wait_ms,
            unresolved: ingress.networks.is_empty() && crate::network_dns::policies(cfg).next().is_some(),
        }
    }
}

/// The helper's last report.
#[derive(Clone, Debug, Default)]
pub struct HelperState {
    pub connected: bool,
    pub rules_ok: bool,
    pub apply_error: Option<String>,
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
    /// Held until the op is complete ([`FwClient::queued`]).
    queued: Option<Arc<()>>,
    /// An `ensure`'s tag on the key's entry ([`Shadow::tag`]; 0: the map held no entry).
    tag: u16,
    /// How often the key's set had been recreated when the op was queued
    /// ([`FwClient::repairs`]).
    epoch: u32,
    /// An `ensure`'s absolute expiry ([`FwClient::now_s`] seconds; 0: none): the deadline its
    /// timeout was computed from. Rebased to remaining whole seconds at dispatch
    /// ([`FwClient::run_fast`]).
    until: u64,
    /// True when this `ensure` shortens an existing kernel entry, and so is cleanup should the
    /// helper fail it. A recordless one whose deadline passes while queued is converted to
    /// `Delete` in place by [`FwClient::prepare_ensure_batch`] (preserving FIFO order) rather
    /// than dropped.
    shortening: bool,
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
    Enforced(Option<IfName>),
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
    /// The owner observation of each source address ([`FwClient::observe`]), made once per pass
    /// over the answer's addresses: every key from that source reads the same one. Observing
    /// per key instead visits the source's flights once per answer address, quadratic in an
    /// answer with many address hints.
    observed: Observed,
    /// Where the client's own address is verified ([`Answer::client_scope`]), once worked out.
    client_scope: Option<Scope>,
}

/// How many sources' observations an answer's pass keeps inline.
const OBSERVED: usize = 8;

/// The owner observations an answer's pass made, by source address. The first [`OBSERVED`] are
/// held inline, so the usual answer allocates nothing for them; a device with more sources keeps
/// the rest in a map.
#[derive(Default)]
struct Observed {
    slots: [Option<(IpAddr, LinkOwner, u64, bool)>; OBSERVED],
    more: HashMap<IpAddr, (LinkOwner, u64, bool)>,
}

impl Observed {
    /// The pass's observation of `src`, made by `observe` the first time.
    fn get_or(
        &mut self,
        src: IpAddr,
        observe: impl FnOnce() -> (LinkOwner, u64, bool),
    ) -> (LinkOwner, u64, bool) {
        if let Some((_, owner, at, per_link)) = self.slots.iter().flatten().find(|(ip, ..)| *ip == src) {
            return (*owner, *at, *per_link);
        }
        if let Some(seen) = self.more.get(&src) {
            return *seen;
        }
        let seen = observe();
        match self.slots.iter_mut().find(|s| s.is_none()) {
            Some(slot) => *slot = Some((src, seen.0, seen.1, seen.2)),
            None => {
                self.more.insert(src, seen);
            }
        }
        seen
    }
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
            let v = c.view.load();
            let scope = self.client_scope(c, &v);
            self.confirm = match c.enforced_path(&v, scope) {
                Some(iface) => Confirm::Enforced(iface),
                None => Confirm::Open,
            };
        }
        matches!(self.confirm, Confirm::Enforced(_))
    }

    /// Where the client's own address is verified ([`FwClient::scope_of`], by its MAC and the
    /// interface the query arrived on), worked out once per answer: its entries are placed there,
    /// and whether they must be confirmed, and which destinations the rules let through without
    /// one, are read for that same interface (#729). Reading the confirmation by the address
    /// alone could name another network that holds the same subnet, one that only monitors.
    fn client_scope(&mut self, c: &FwClient, v: &View) -> Scope {
        *self
            .client_scope
            .get_or_insert_with(|| c.scope_of(v, self.req.client, self.mac, self.req.ingress))
    }

    /// Effective grace for an address served with `ttl`: the profile's `grace_s`, capped when
    /// `req.ttl_cap` limits total lifetime (temporary allows), plus the extra second required by
    /// `confirm_before_answer` ([`Self::until`]).
    fn grace_for(&self, ttl: u32) -> u64 {
        let base = u64::from(self.req.firewall.grace_s);
        let capped = match self.req.ttl_cap {
            Some(cap) => base.min(u64::from(cap.saturating_sub(ttl))),
            None => base,
        };
        capped + u64::from(self.req.firewall.confirm_before_answer)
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
    /// A delete or another `ensure` for the key was queued behind this flight's `ensure` (a
    /// revoke, a shortening, an undone grant, a reconcile's delete of a lapsed or moved entry, an
    /// IP allow's or a re-send's `ensure`): the kernel ends with what the later op carried, so
    /// the ack is followed by a correction, and the flight's waiters are settled by the
    /// correction's ack, as after a takeover.
    undercut: bool,
}

/// What the pending flights from one source address share.
#[derive(Default)]
struct SourceFlights {
    /// How many there are.
    count: usize,
    /// The device the neighbour table last had the address as while they were pending, and that
    /// observation's order ([`FwClient::next_sighting`]): the owner their acks are checked
    /// against if the address has left the table by then, unless a sighting since says otherwise
    /// (the last-seen record is bounded, and can be cleared meanwhile).
    seen: Option<(Mac, u64)>,
}

impl SourceFlights {
    /// Takes a sighting, never over a later one.
    fn saw(&mut self, sighting: (Mac, u64)) {
        if self.seen.is_none_or(|(_, since)| since < sighting.1) {
            self.seen = Some(sighting);
        }
    }
}

/// The flights by key, and what those from one source address share, so neither a sighting nor
/// an ack visits the source's other flights (an answer with many address hints has one flight
/// for each). Reads go through the map; flights come and go through these methods, which keep
/// `by_src` (only adding a flight allocates).
#[derive(Default)]
struct Flights {
    map: HashMap<FwKey, Flight>,
    by_src: HashMap<IpAddr, SourceFlights>,
    by_src_ingress: HashMap<(IpAddr, IfName), SourceFlights>,
}

impl std::ops::Deref for Flights {
    type Target = HashMap<FwKey, Flight>;
    fn deref(&self) -> &Self::Target {
        &self.map
    }
}

impl Flights {
    /// Adds a flight; `seen` is the latest sighting of its source it was checked against, and
    /// `seen_on_link` records whether that sighting came from a per-link neighbour entry.
    fn insert(
        &mut self,
        k: FwKey,
        f: Flight,
        seen: Option<(Mac, u64)>,
        seen_on_link: bool,
    ) -> Option<Flight> {
        let old = self.map.insert(k, f);
        if let Some(src) = k.src {
            let from = self.by_src.entry(src).or_default();
            if old.is_none() {
                from.count += 1;
            }
            if !seen_on_link && let Some(seen) = seen {
                from.saw(seen);
            }
            if let Some(ingress) = k.ingress {
                let from_link = self.by_src_ingress.entry((src, ingress)).or_default();
                if old.is_none() {
                    from_link.count += 1;
                }
                if seen_on_link && let Some(seen) = seen {
                    from_link.saw(seen);
                }
            }
        }
        old
    }

    /// Takes a flight out. Its source's sighting goes with the last one: read it first
    /// ([`Self::seen`], [`Self::seen_on`]).
    fn remove(&mut self, k: &FwKey) -> Option<Flight> {
        let old = self.map.remove(k);
        if old.is_some()
            && let Some(src) = k.src
        {
            if let Some(from) = self.by_src.get_mut(&src) {
                from.count -= 1;
                if from.count == 0 {
                    self.by_src.remove(&src);
                }
            }
            if let Some(ingress) = k.ingress
                && let Some(from_link) = self.by_src_ingress.get_mut(&(src, ingress))
            {
                from_link.count -= 1;
                if from_link.count == 0 {
                    self.by_src_ingress.remove(&(src, ingress));
                }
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

    /// Marks the flight for `k`, if there is one, as undercut ([`FwClient::undercut`]).
    fn undercut(&mut self, k: &FwKey) {
        if let Some(f) = self.map.get_mut(k) {
            f.correct = true;
            f.undercut = true;
        }
    }

    /// The latest linkless sighting of `src` its pending flights have.
    fn seen(&self, src: &IpAddr) -> Option<(Mac, u64)> {
        self.by_src.get(src)?.seen
    }

    /// The latest per-link sighting of `(src, ingress)` its pending flights have.
    fn seen_on(&self, src: &IpAddr, ingress: IfName) -> Option<(Mac, u64)> {
        self.by_src_ingress.get(&(*src, ingress))?.seen
    }
}

impl Flight {
    /// Whether its waiters are settled by a correction's ack rather than this flight's own: a
    /// takeover (a new generation) follows a move's delete, and an undercut one a revoke's, a
    /// shortening's or another op queued behind it; a first-discovery adoption needs no more than
    /// a plain follow-up.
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

/// Whether an owner the firewall gives for an address ([`FwClient::owner_mac_on`],
/// [`FwClient::owner_mac_in`]) is [`DISPUTED`] rather than a device.
pub(crate) fn is_disputed(mac: &Mac) -> bool {
    *mac == DISPUTED
}

/// Result of reading a source address's live neighbour ownership on an optional link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LinkOwner {
    /// Owned by this MAC on the queried link (or in the linkless table).
    On(Mac),
    /// Present in the per-link neighbour table on other link(s), NOT on the queried link.
    Elsewhere,
    /// Absent from the neighbour table.
    Absent,
}

/// Where the neighbour table has `ip` on `link` (overlapping networks, #729): `Some` with the
/// device it has it as there, or with `None` when it has the address on other links only. `None`
/// with no link, or no link entries for the address: the address's owner decides.
fn on_link(nb: &crate::neighbours::NeighbourMap, ip: &IpAddr, link: Option<u32>) -> Option<Option<Mac>> {
    let l = link?;
    let links = nb.links_of(ip);
    if links.is_empty() {
        return None;
    }
    Some(links.iter().find_map(|&(x, m)| (x == l).then_some(m)))
}

fn device_holds_link(nb: &crate::neighbours::NeighbourMap, ip: &IpAddr, live: bool, device: &str) -> bool {
    live && crate::neighbours::parse_mac(device).is_some_and(|d| nb.links_of(ip).iter().any(|&(_, m)| m == d))
}

#[expect(
    clippy::too_many_arguments,
    reason = "reconciles in-flight flights and sightings for one source IP under the caller's held lock"
)]
fn reconcile_inflight_for_ip(
    inflight: &mut Flights,
    keys: &mut std::collections::HashSet<FwKey>,
    ip: IpAddr,
    mac: Mac,
    adopt: bool,
    prune_sightings: bool,
    at: u64,
    key_mac: &impl Fn(&FwKey) -> Option<Mac>,
) {
    for (key, flight) in inflight.iter_mut().filter(|(k, _)| k.src == Some(ip)) {
        keys.insert(*key);
        let on = key_mac(key);
        let owner = on.map(|m| owner_of_mac(&m));
        if flight.dns_owner.is_none() && adopt && on == Some(mac) && !flight.revoked {
            flight.dns_owner = owner;
            flight.correct = true;
        } else if owner.is_none() || flight.dns_owner != owner {
            flight.revoked = true;
            flight.correct = true;
        }
    }
    if !prune_sightings {
        return;
    }
    // What the flights saw before this is the owner the address moved from. With the owner taken
    // from the records alone nothing says which came later, so it stays.
    if let Some(from) = inflight.by_src.get_mut(&ip) {
        from.seen = from.seen.filter(|&(seen, since)| seen == mac || since > at);
    }
    for k in keys.iter() {
        let Some(ing) = k.ingress else {
            continue;
        };
        let Some(from_link) = inflight.by_src_ingress.get_mut(&(ip, ing)) else {
            continue;
        };
        let on = key_mac(k);
        from_link.seen = from_link
            .seen
            .filter(|&(seen, since)| on == Some(seen) || since > at);
    }
}

/// The stored IP allows of one address pair, as a start finds them.
#[derive(Default)]
struct SeededAllow {
    owners: Vec<u64>,
    /// A device's allow of it has ended ([`crate::allows::AllowsFile::closing`]): on one of the
    /// interfaces the entry may be that one's.
    ended: bool,
}

fn match_seeded_allow_owner(allow: &SeededAllow, mac: Option<Mac>, has_link_info: bool) -> Option<u64> {
    let allow_owners = &allow.owners;
    if allow.ended && !has_link_info {
        return None;
    }
    match mac {
        Some(m) => {
            let owner = owner_of_mac(&m);
            allow_owners.contains(&owner).then_some(owner)
        }
        None if allow_owners.len() == 1 && !has_link_info => Some(allow_owners[0]),
        None => None,
    }
}

fn seed_unowned_dns(sh: &mut Shadow, k: FwKey, exp: u64, now: u64) {
    let owner_text = k.src.map(|s| s.to_string()).unwrap_or_default();
    let owner = owner_of(&owner_text);
    sh.upsert_dns(k, exp, owner, None, now);
    sh.mark_seeded(&k);
}

/// Room `last_seen` keeps spare for the query path's sightings ([`FwClient::observe`]).
const SIGHTING_ROOM: usize = 256;

/// The owner recorded for each address ([`FwClient::addr_owner`]), each with the order it was
/// recorded in. Bounded as the neighbour table is: at the bound the older half of the records
/// goes, so the newest ones (a dispute's watch side among them) stay (#129).
#[derive(Clone, Default)]
struct OwnerRecords {
    map: HashMap<IpAddr, (Mac, u64)>,
    by_link: HashMap<(u32, IpAddr), (Mac, u64)>,
    next: u64,
}

impl OwnerRecords {
    fn get(&self, ip: &IpAddr) -> Option<&Mac> {
        self.map.get(ip).map(|(mac, _)| mac)
    }

    fn get_on(&self, link: u32, ip: &IpAddr) -> Option<&Mac> {
        self.by_link.get(&(link, *ip)).map(|(mac, _)| mac)
    }

    /// Records `mac` as `ip`'s owner, the newest record; returns the owner it replaces.
    fn insert(&mut self, ip: IpAddr, mac: Mac) -> Option<Mac> {
        if self.map.len() >= crate::neighbours::MAX_ADDRESSES && !self.map.contains_key(&ip) {
            let mut ats: Vec<u64> = self.map.values().map(|&(_, at)| at).collect();
            let half = ats.len() / 2;
            let (_, floor, _) = ats.select_nth_unstable(half);
            let floor = *floor;
            self.map.retain(|_, &mut (_, at)| at >= floor);
        }
        self.next += 1;
        self.map.insert(ip, (mac, self.next)).map(|(old, _)| old)
    }

    /// Records `mac` as `(link, ip)`'s owner, the newest record; returns the owner it replaces.
    fn insert_on(&mut self, link: u32, ip: IpAddr, mac: Mac) -> Option<Mac> {
        if self.by_link.len() >= crate::neighbours::MAX_ADDRESSES && !self.by_link.contains_key(&(link, ip)) {
            let mut ats: Vec<u64> = self.by_link.values().map(|&(_, at)| at).collect();
            let half = ats.len() / 2;
            let (_, floor, _) = ats.select_nth_unstable(half);
            let floor = *floor;
            self.by_link.retain(|_, &mut (_, at)| at >= floor);
        }
        self.next += 1;
        self.by_link
            .insert((link, ip), (mac, self.next))
            .map(|(old, _)| old)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.map.len()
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

    fn send(&mut self, mut op: Op) {
        op.queued = Some(Arc::clone(&self.c.queued));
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
                op.queued = Some(Arc::clone(&self.c.queued));
                place.send(op);
            }
            Err(_) => {
                sh.refused(&op.key);
                // The kernel keeps the longer entry: the reconcile after the drain compares the
                // key even if it starts within the second the map changed it.
                if op.shortening {
                    sh.mark_seeded(&op.key);
                }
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
        for op in std::mem::take(&mut self.failed) {
            self.c.complete(op, &OpResult::Unreachable);
        }
        // The kernel missed these while ops queued before them may still be acked (and confirm
        // their keys): a reconcile compares the two once the queue has drained. The fast task
        // may have drained it since it refused them, and be waiting.
        self.c.dropped.store(true, Relaxed);
        self.c.dropped_now.notify_one();
    }
}

#[derive(Clone)]
struct CtlOut {
    raw: serde_json::Value,
    fw: Option<FwStats>,
}

type CtlReply = oneshot::Sender<Result<CtlOut, ConnError>>;

struct CtlReq {
    kind: &'static str,
    data: serde_json::Value,
    timeout: Duration,
    reply: CtlReply,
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
    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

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
    base: Instant,
    /// Seconds added to [`Self::now_s`] (tests: a fake clock).
    #[cfg(test)]
    skew_s: AtomicU64,
    shadow: Mutex<Shadow>,
    /// Keys an answer's `ensure` is out for: later answers wait on the same ack. Locked after
    /// the shadow map when both are held.
    inflight: Mutex<Flights>,
    view: ArcSwap<View>,
    needed: AtomicBool,
    /// The helper may still enforce a config of an earlier run ([`Self::policy_unread`]).
    unread: AtomicBool,
    wake: Notify,
    fast_tx: mpsc::Sender<Op>,
    /// Shared with every op on its way to the helper.
    queued: Arc<()>,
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
    /// Woken when `dropped` is set: a fast task waiting on the drained queue asks for the
    /// reconcile.
    dropped_now: Notify,
    /// The helper failed a `delete`, or an `ensure` that shortens or that no answer waits for,
    /// since a reconcile was last asked for on its account: the kernel may not match the map.
    compare_due: AtomicBool,
    seed_done: Notify,
    /// Woken when helper state affecting `Heartbeat::unifi_networks` changes (control connect,
    /// disconnect, policy apply, or helper `CONDITIONS` event).
    pub(crate) status_changed: Notify,
    /// A replay of the stored allows is due ([`Self::request_replay`]), and its wake-up.
    replay_due: AtomicBool,
    replay_ready: Notify,
    /// Destination protection became active on at least one interface: stored IP allows need an
    /// expansion catch-up for addresses observed while protection was off.
    expansion_catch_up: AtomicBool,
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
    apply_now: Notify,
    /// Monotonic count of [`Self::notify_apply`] calls, so `session` ignores a pre-apply permit
    /// already queued before an attempt while still honoring a later `config_active` of the same
    /// policy.
    apply_seq: AtomicU64,
    /// A config without the helper is taking over ([`ReleaseHold`]): the running config's rules
    /// don't go to the helper again.
    releasing: AtomicBool,
    /// The helper was sent an `apply` with no interfaces ([`Self::prepare`]), which removes the
    /// per-device sets: if running rules come back, on this connection or the next, their sets
    /// start empty.
    pair_sets_gone: AtomicBool,
    /// When the helper became unreachable (while needed), ms since `base`; 0: reachable.
    down_since: AtomicU64,
    full_event: Mutex<HashMap<SetId, Instant>>,
    /// The owner the neighbour watch last recorded for each address: a recorded owner that
    /// differs from the table's is a move maintenance hasn't handled yet, so the new owner
    /// mustn't adopt the address's unowned entries. Locked last (after the shadow map and
    /// `inflight`), and never with `last_seen`. Grants and accepted acks record owners too.
    addr_owner: Mutex<OwnerRecords>,
    /// The device each address was last seen with, kept while the address is out of the
    /// neighbour table ([`Self::owner_mac_on`]): what the watch records, and every owner a lookup
    /// found in the table (a move the watch missed is then still known), each with the
    /// `sightings` count it made. Locked last, and never with `addr_owner`.
    last_seen: Mutex<HashMap<IpAddr, (Mac, u64)>>,
    /// Per-link counterpart of [`Self::last_seen`] for addresses tracked in `NeighbourMap::links`,
    /// keeping overlapping-subnet observations isolated per interface.
    last_seen_on: Mutex<HashMap<(u32, IpAddr), (Mac, u64)>>,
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
    /// The config's networks, as last resolved ([`crate::network_dns`]).
    ingress: ArcSwap<crate::network_dns::Ingress>,
    /// The config whose rules are live, for re-deriving its view when `ingress` changes.
    live_cfg: arc_swap::ArcSwapOption<EdgeConfig>,
    /// Held while `view` is derived from `live_cfg` and `ingress` and stored, so a view derived
    /// from a superseded config or resolution is never stored after a newer one.
    publish: Mutex<()>,
    /// True only while UniFi's managed `PicketEdge:DNS-Ext:*` policies are verified armed across
    /// all zones, gating removal of IPv6 `:853/tcp` from `PICKET-DNS6`.
    unifi_dot_managed: AtomicBool,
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
            self.c.notify_apply();
        }
    }
}

impl FwClient {
    /// Where picket-edge-helper listens.
    pub fn helper_socket(&self) -> &std::path::Path {
        &self.tuning.socket
    }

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
            skew_s: AtomicU64::new(0),
            shadow: Mutex::new(Shadow::default()),
            inflight: Mutex::new(Flights::default()),
            view: ArcSwap::from_pointee(View::default()),
            ingress: ArcSwap::from_pointee(crate::network_dns::Ingress::default()),
            live_cfg: arc_swap::ArcSwapOption::empty(),
            publish: Mutex::new(()),
            unifi_dot_managed: AtomicBool::new(false),
            needed: AtomicBool::new(false),
            unread: AtomicBool::new(false),
            wake: Notify::new(),
            fast_tx: ftx,
            queued: Arc::new(()),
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
            dropped_now: Notify::new(),
            compare_due: AtomicBool::new(false),
            seed_done: Notify::new(),
            status_changed: Notify::new(),
            replay_due: AtomicBool::new(false),
            replay_ready: Notify::new(),
            expansion_catch_up: AtomicBool::new(false),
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
            apply_now: Notify::new(),
            apply_seq: AtomicU64::new(0),
            releasing: AtomicBool::new(false),
            pair_sets_gone: AtomicBool::new(false),
            down_since: AtomicU64::new(0),
            full_event: Mutex::new(HashMap::new()),
            addr_owner: Mutex::new(OwnerRecords::default()),
            last_seen: Mutex::new(HashMap::with_capacity(SIGHTING_ROOM)),
            last_seen_on: Mutex::new(HashMap::with_capacity(SIGHTING_ROOM)),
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

    /// Seconds since start on the monotonic clock, from 1 (a seeded entry's `changed` of 0 is
    /// before any reconcile).
    pub fn now_s(&self) -> u64 {
        let now = self.base.elapsed().as_secs() + 1;
        #[cfg(test)]
        let now = now + self.skew_s.load(Relaxed);
        now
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
        self.shadow.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn inflight(&self) -> std::sync::MutexGuard<'_, Flights> {
        self.inflight.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the running config needs the helper.
    pub fn needed(&self) -> bool {
        self.needed.load(Relaxed)
    }

    pub fn view(&self) -> Arc<View> {
        self.view.load_full()
    }

    /// The networks as last resolved ([`crate::network_dns`]).
    pub fn ingress(&self) -> Arc<crate::network_dns::Ingress> {
        self.ingress.load_full()
    }

    /// Whether UniFi's managed `PicketEdge:DNS-Ext:*` policies are currently verified armed
    /// across all zones (gating `PICKET-DNS6` `:853/tcp` removal in the helper).
    pub fn unifi_dot_managed(&self) -> bool {
        self.unifi_dot_managed.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Updates whether UniFi's managed firewall policies cover external `:853`, re-applying to
    /// the helper when the active request changes.
    pub fn set_unifi_dot_managed(&self, managed: bool) {
        let _publish = self.publishing();
        let prev = self
            .unifi_dot_managed
            .swap(managed, std::sync::atomic::Ordering::AcqRel);
        if prev == managed {
            return;
        }
        let cur = self.view.load_full();
        let Some(cfg) = self.live_cfg.load_full().filter(|_| cur.active) else {
            return;
        };
        let mut v = View::with_dot_managed(&cfg, &self.ingress.load(), managed);
        v.active = true;
        // [`Self::prepare`] may have let the next config's in.
        v.global_answers = v.global_answers.max(cur.global_answers);
        if v.apply == cur.apply && v.unresolved == cur.unresolved {
            return;
        }
        self.view.store(Arc::new(v));
        if self.needed() {
            self.mark_policy_waiting();
            self.notify_apply();
        }
    }

    fn notify_apply(&self) {
        self.apply_seq.fetch_add(1, std::sync::atomic::Ordering::Release);
        self.apply_now.notify_one();
    }

    /// Marks the connected helper state as waiting for a newly published policy until the
    /// control session confirms it.
    fn mark_policy_waiting(&self) {
        if !self.state.load().connected {
            return;
        }
        self.state.rcu(|cur| {
            if !cur.connected {
                return HelperState::clone(cur);
            }
            let mut st = HelperState::clone(cur);
            st.rules_ok = false;
            st.apply_error = Some("waiting for the firewall policy".into());
            st
        });
    }

    /// Looks the live config's networks up again: when that changes what the helper enforces,
    /// its rules go out again.
    pub fn refresh_ingress(&self, assignments: &Assignments) {
        let _publish = self.publishing();
        let cur = self.view.load_full();
        let Some(cfg) = self.live_cfg.load_full().filter(|_| cur.active) else {
            return;
        };
        self.resolve(&cfg, assignments);
        let mut v = View::with_dot_managed(&cfg, &self.ingress.load(), self.unifi_dot_managed());
        v.active = true;
        // [`Self::prepare`] may have let the next config's in.
        v.global_answers = v.global_answers.max(cur.global_answers);
        if v.apply == cur.apply && v.unresolved == cur.unresolved {
            return;
        }
        self.view.store(Arc::new(v));
        if self.needed() {
            self.mark_policy_waiting();
            self.notify_apply();
        }
    }

    /// Resolves `cfg`'s networks to the links holding them now. Without a fresh interface read the
    /// last resolution stays, and so does having none while no assignment came since the start.
    /// Called while publishing, so both are read then: a later call never publishes an older
    /// assignment.
    fn resolve(&self, cfg: &EdgeConfig, assignments: &Assignments) {
        let held = assignments.held();
        let last = self.ingress.load();
        let snap = self.interfaces.snapshot();
        let ing = match (&held, snap.fresh_table()) {
            (None, _) if last.networks.is_empty() && last.kept.is_empty() => return,
            (None, _) => last.unassigned(cfg),
            (Some(h), Some(table)) => crate::network_dns::ingress(cfg, Some(&h.assignment), table),
            // The helper keeps the last resolution; nothing is proven from it.
            (Some(_), None) => crate::network_dns::Ingress {
                stale: true,
                ..(**last).clone()
            },
        };
        self.ingress.store(Arc::new(ing));
    }

    /// The shadow map's live expiry for `k`, if any (tests, the extension's PTR probe).
    pub fn live_exp(&self, k: &FwKey) -> Option<u64> {
        let now = self.now_s();
        self.shadow().live(k, now).map(|e| e.exp())
    }

    /// Whether the device with key text `device` holds a live IP allow on `k` (on any interface,
    /// for a key that names none).
    pub fn holds_allow(&self, device: &str, k: &FwKey) -> bool {
        let now = self.now_s();
        let owner = owner_of(device);
        let sh = self.shadow();
        Self::held_keys(&sh, k).into_iter().any(|k| {
            sh.live(&k, now)
                .is_some_and(|e| e.allow_owner == Some(owner) && e.allow_exp > now)
        })
    }

    /// The map's keys `k` names: itself, or for a per-device key without an interface
    /// ([`crate::bypass::allow_keys`]) the source's keys to that destination on every interface
    /// (itself while the map holds none).
    fn held_keys(sh: &Shadow, k: &FwKey) -> Vec<FwKey> {
        match (k.ingress, k.src) {
            (None, Some(src)) if k.set.is_pair() => {
                let v: Vec<FwKey> = sh.keys_from(&src).filter(|x| k.covers(x)).collect();
                if v.is_empty() { vec![*k] } else { v }
            }
            _ => vec![*k],
        }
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
        ingress: &crate::network_dns::Ingress,
    ) -> Option<ManualFastBackend> {
        self.set_needed(true);
        self.ingress.store(Arc::new(ingress.clone()));
        self.view.store(Arc::new(View::with(cfg, ingress)));
        self.fast_up.store(true, std::sync::atomic::Ordering::Release);
        self.bump_helper_ready();
        let rx = self
            .fast_rx
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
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
            .unwrap_or_else(PoisonError::into_inner) = Some(Box::new(hook));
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
        self.set_capacity.lock().unwrap_or_else(PoisonError::into_inner)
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
        let mut g = self.share_blocked.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(prev) = g.get_mut(&(owner, set)) {
            // The latest one counts: an earlier one may be lower ([`Self::lower_share_blocked`]).
            *prev = share_used;
        } else if g.len() < MAX_SHARE_BLOCKED {
            g.insert((owner, set), share_used);
        }
        self.has_share_blocked
            .store(!g.is_empty(), std::sync::atomic::Ordering::Release);
    }

    /// Counts `owner`'s share as it is now as the one that was too full, if one was: for a grant
    /// undone under the shadow lock `sh` that will be tried again. The addresses refused beside it
    /// are tried with it, so the places it gives back don't wake them; one that opens later does.
    fn lower_share_blocked(&self, owner: u64, set: SetId, sh: &Shadow) {
        let used = sh.share_of(owner, set).saturating_add(sh.pending_of(owner, set));
        let mut g = self.share_blocked.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(blocked) = g.get_mut(&(owner, set)) {
            *blocked = (*blocked).min(used);
        }
    }

    fn check_share_recovery(&self) {
        if !self.has_share_blocked.load(std::sync::atomic::Ordering::Acquire) {
            return;
        }
        let recovered = {
            let sh = self.shadow();
            let mut g = self.share_blocked.lock().unwrap_or_else(PoisonError::into_inner);
            let before = g.len();
            g.retain(|&(owner, set), blocked| {
                let used = sh.share_of(owner, set).saturating_add(sh.pending_of(owner, set));
                let opened = used < *blocked;
                // A place taken since counts as one that can open.
                *blocked = used.max(*blocked);
                !opened
            });
            self.has_share_blocked
                .store(!g.is_empty(), std::sync::atomic::Ordering::Release);
            g.len() < before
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

    /// Retires interface-scoped pair entries from `shadow` for interfaces not in `protected`, and
    /// revokes any in-flight answer ensures for those interfaces so delayed acks cannot
    /// re-populate removed sets. Returns whether any shadow entries or flights were retired.
    fn retire_unprotected_interfaces(&self, protected: &BTreeSet<String>) -> bool {
        let mut sh = self.shadow();
        let removed = sh.retire_unprotected(protected);
        let mut fl = self.inflight();
        let mut revoked_flights = false;
        for (k, flight) in fl.iter_mut() {
            if k.set.is_pair() && k.ingress.is_some_and(|iface| !protected.contains(iface.as_str())) {
                flight.revoked = true;
                flight.correct = true;
                revoked_flights = true;
            }
        }
        drop(fl);
        drop(sh);
        if removed > 0 {
            self.check_share_recovery();
        }
        removed > 0 || revoked_flights
    }

    /// [`View::closed_to_answers`] now.
    fn closed_to_answers(&self, k: &FwKey) -> bool {
        self.view.load().closed_to_answers(k)
    }

    /// Closes what DNS answers opened where they open nothing now: what an earlier policy or run left
    /// there. A temporary allow stays.
    fn close_answers(&self) {
        let now = self.now_s();
        let mut out = Outbox::new(self);
        {
            let mut sh = self.shadow();
            // The policy now, which may be newer than the one just applied.
            let v = self.view.load_full();
            let closed = |k: &FwKey| v.closed_to_answers(k);
            let mut inf = self.inflight();
            for (_, flight) in inf.iter_mut().filter(|(k, _)| closed(k)) {
                flight.revoked = true;
                flight.correct = true;
            }
            let answers = sh.map.iter().filter(|(k, e)| e.dns_exp > 0 && closed(k));
            let answers: Vec<(FwKey, shadow::Entry)> = answers.map(|(k, e)| (*k, *e)).collect();
            for (k, e) in answers {
                if e.allow_exp > now {
                    sh.set_exps(&k, 0, None, e.allow_exp, e.allow_owner, now);
                    if e.allow_exp < e.exp() {
                        sh.unconfirm(&k);
                        out.ensure_shortening(&mut sh, k, e.allow_exp, now);
                    }
                } else {
                    inf.undercut(&k);
                    sh.remove(&k);
                    out.delete(k);
                }
            }
        }
        out.finish();
        self.check_share_recovery();
    }

    /// Updates shadow and reconcile/replay triggers after the helper acknowledges an `APPLY`.
    fn finish_applied_policy(&self, v: &View, protected: &mut BTreeSet<String>, had_apply: bool) {
        let now: BTreeSet<String> = v
            .modes
            .iter()
            .filter(|(_, m)| **m != FwMode::Off)
            .map(|(name, _)| name.clone())
            .collect();
        let retired = self.retire_unprotected_interfaces(&now);
        self.close_answers();
        let shrank = !protected.is_subset(&now);
        // The helper starts a newly protected interface with an empty set: what the
        // stored allows opened there goes in again. When protection expands on an already-running
        // session (e.g. turning destination protection on without reconnecting), also trigger an
        // expansion catch-up so stored IP allows expand to all device addresses. When protection
        // shrinks (or stale entries are retired after reconnect), reconcile promptly so any prior
        // `fw_drift` clears without waiting for the periodic reconcile interval.
        if !now.is_subset(protected) {
            if had_apply {
                self.expansion_catch_up
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                if self.helper_grant_ready() {
                    self.bump_helper_ready();
                }
            }
            self.request_replay();
        }
        if shrank || retired {
            self.reconcile_soon();
        }
        *protected = now;
    }

    /// Whether destination protection newly activated on an interface and stored IP allows still
    /// need an expansion catch-up.
    pub(crate) fn has_expansion_catch_up(&self) -> bool {
        self.expansion_catch_up.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Claims a pending expansion catch-up requested when destination protection became active.
    pub(crate) fn take_expansion_catch_up(&self) -> bool {
        self.expansion_catch_up
            .swap(false, std::sync::atomic::Ordering::SeqCst)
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
                    let mut g = self.share_blocked.lock().unwrap_or_else(PoisonError::into_inner);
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

    /// This start has no config that needs the helper, or read none. The helper keeps enforcing the
    /// last policy it got by itself, so once a config without the helper runs, the control task
    /// empties that policy ([`Self::empty_unread`]).
    pub fn policy_unread(&self) {
        self.unread.store(true, Relaxed);
        self.wake.notify_waiters();
    }

    /// Waits until a config needs the helper. While the running one doesn't, a policy the helper may
    /// still have from an earlier run is emptied, tried again until the helper took it. Only the
    /// control task does this, so a config that needs the helper sends its rules after it.
    async fn wait_needed_emptying(&self) {
        let mut pause = self.tuning.reconnect.0;
        let mut said = None;
        loop {
            let n = self.wake.notified();
            tokio::pin!(n);
            n.as_mut().enable();
            if self.needed() {
                return;
            }
            if !self.unread.load(Relaxed) || !self.view.load().active {
                n.await;
                continue;
            }
            // The socket is there only while a helper runs, and a machine may never have one.
            if !matches!(tokio::fs::try_exists(&self.tuning.socket).await, Ok(false)) {
                match self.empty_unread().await {
                    Ok(()) => continue,
                    Err(e) => {
                        if said.as_ref() != Some(&e) {
                            tracing::warn!("firewall rules of an earlier config may still be in force: {e}");
                            said = Some(e);
                        }
                    }
                }
            }
            tokio::select! {
                () = self.wait_needed() => return,
                () = tokio::time::sleep(pause) => {}
            }
            pause = (pause * 2).min(self.tuning.reconnect.1);
        }
    }

    /// Empties the policy the helper still has from a config this run didn't read, over a connection
    /// of its own: a control session would raise the helper's conditions, and stop the edge at a
    /// protocol mismatch. Ends early, with nothing sent, when a config needs the helper.
    async fn empty_unread(&self) -> Result<(), String> {
        let mut ignore = |_f: Frame| {};
        let greet = async {
            let mut c = Conn::connect(&self.tuning.socket, self.tuning.connect_timeout).await?;
            let hello: HelloResponse = c
                .request(
                    kind::HELLO,
                    &HelloRequest {
                        proto_version: PROTO_VERSION,
                        events: false,
                    },
                    self.tuning.request_timeout,
                    &mut |_f: Frame| {},
                )
                .await?;
            Ok::<_, ConnError>((c, hello))
        };
        let (mut c, hello) = tokio::select! {
            biased;
            () = self.wait_needed() => return Ok(()),
            r = greet => r.map_err(|e| e.to_string())?,
        };
        if hello.proto_version != PROTO_VERSION {
            return Err(format!(
                "picket-edge-helper speaks protocol {} (this edge: {PROTO_VERSION})",
                hello.proto_version
            ));
        }
        let r: ApplyResponse = c
            .request(
                kind::APPLY,
                &ApplyRequest::default(),
                self.tuning.apply_timeout,
                &mut ignore,
            )
            .await
            .map_err(|e| e.to_string())?;
        check_emptied(&r)?;
        self.unread.store(false, Relaxed);
        Ok(())
    }

    /// Before a config goes live (edge.md §3 step 2, §9).
    pub async fn prepare(&self, cfg: &EdgeConfig) -> Result<(), String> {
        if cfg.needs_helper() {
            // The running config's rules stay in force (and are what a reconnect re-applies)
            // until this one is active; with none running, this config's view serves seeding.
            {
                let _publish = self.publishing();
                let running = self.view.load_full();
                let v = View::with_dot_managed(cfg, &self.ingress.load(), self.unifi_dot_managed());
                if !running.active || !self.needed() {
                    self.view.store(Arc::new(v));
                } else if v.global_answers == Some(true) && running.global_answers == Some(false) {
                    // Its first answers come before [`Self::config_active`]; the running config asks
                    // for no such entry.
                    self.view.store(Arc::new(View {
                        global_answers: Some(true),
                        ..View::clone(&running)
                    }));
                }
            }
            self.set_needed(true);
            return match self.wait_seeded().await {
                Seeding::Incompatible(reason) => Err(reason),
                Seeding::Seeded | Seeding::Pending => Ok(()),
            };
        }
        if !self.needed() {
            let _publish = self.publishing();
            self.view.store(Arc::new(View::with_dot_managed(
                cfg,
                &self.ingress.load(),
                self.unifi_dot_managed(),
            )));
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
            Ok(out) => {
                let r: ApplyResponse = serde_json::from_value(out.raw)
                    .map_err(|e| format!("reading the helper's reply to the empty apply: {e}"))?;
                check_emptied(&r)?;
                self.unread.store(false, Relaxed);
                {
                    let _publish = self.publishing();
                    self.view.store(Arc::new(View::with_dot_managed(
                        cfg,
                        &self.ingress.load(),
                        self.unifi_dot_managed(),
                    )));
                    self.live_cfg.store(Some(Arc::new(cfg.clone())));
                }
                self.retire_unprotected_interfaces(&BTreeSet::new());
                self.set_needed(false);
                hold.done();
                Ok(())
            }
            Err(e) => Err(format!("removing the firewall rules first: {e}")),
        }
    }

    /// Once a config is active: its rules go to the helper (`apply`), now and after reconnects,
    /// on the links its networks have now.
    pub fn config_active(&self, cfg: &EdgeConfig, assignments: &Assignments) {
        let publish = self.publishing();
        let prev = self.view.load_full();
        self.resolve(cfg, assignments);
        let mut v = View::with_dot_managed(cfg, &self.ingress.load(), self.unifi_dot_managed());
        v.active = true;
        let changed = !prev.active || v.apply != prev.apply || v.unresolved != prev.unresolved;
        self.live_cfg.store(Some(Arc::new(cfg.clone())));
        let needed = v.needed;
        self.view.store(Arc::new(v));
        drop(publish);
        self.set_needed(needed);
        if needed {
            if changed {
                self.mark_policy_waiting();
            }
            self.close_answers();
            self.notify_apply();
        } else {
            // For a policy to empty ([`Self::wait_needed_emptying`]).
            self.wake.notify_waiters();
        }
    }

    /// Serializes deriving and storing `view` ([`Self::publish`]).
    fn publishing(&self) -> std::sync::MutexGuard<'_, ()> {
        self.publish.lock().unwrap_or_else(PoisonError::into_inner)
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

    /// Whether the helper has told which entries are open: the shadow map knows them.
    pub(crate) fn seeded(&self) -> bool {
        self.seeded.load(std::sync::atomic::Ordering::Acquire)
    }

    #[cfg(test)]
    pub(crate) fn set_seeded_for_test(&self, seeded: bool) {
        self.seeded.store(seeded, std::sync::atomic::Ordering::Release);
    }

    /// Why the helper is incompatible, once a connection found it speaking another protocol.
    pub fn incompatible(&self) -> Option<String> {
        if !self.mismatch.load(Relaxed) {
            return None;
        }
        let r = self
            .mismatch_reason
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        Some(r.unwrap_or_else(|| "picket-edge-helper speaks another protocol".into()))
    }

    /// A `hello` on `connection` answered with another protocol version: the first to see it
    /// records the reason, logs it and emits `helper_protocol_mismatch`; seed waiters wake.
    /// Returns the recorded reason.
    fn note_mismatch(&self, hello: &HelloResponse, connection: &'static str) -> String {
        let reason = {
            let mut g = self
                .mismatch_reason
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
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
    ) -> Result<CtlOut, ConnError> {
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
            queued: None,
            tag: 0,
            epoch: 0,
            until: 0,
            shortening: false,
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
        if op.kind == OpKind::Ensure && matches!(res, OpResult::Failed(x) if x == "set_full") {
            self.note_set_capacity_blocked(op.key.set, None);
        }
        // The helper failed a `delete` or an `ensure` that no answer will send again: the kernel
        // may hold the entry for longer than the map says, or lack it, so a reconcile compares
        // the two once the queue has drained, as after a refused op (persistent failures wait
        // `drop_reconcile_every` between passes). A missing set holds no entry, nor does a full
        // one refusing the `ensure` (it adds the entry only when it's absent), and neither would
        // take it on another pass.
        if (op.kind == OpKind::Delete || op.shortening || op.record.is_none())
            && matches!(res, OpResult::Failed(x) if x != error_code::NO_SET && x != "set_full")
        {
            self.compare_due.store(true, Relaxed);
        }
        let mut result = res.clone();
        let mut follow = Outbox::new(self);
        if op.kind == OpKind::Ensure {
            let now = self.now_s();
            let mut sh = self.shadow();
            let repaired = op.epoch != self.repairs(op.key.set);
            if *res == OpResult::Ok && !repaired && sh.settle(&op.key, op.tag) {
                sh.landed(&op.key, op.until, now);
            }
            // The flight leaves `inflight`, and its ack's owner is decided, under the inflight lock,
            // which every observation of the table holds ([`Self::observe`]): one made meanwhile
            // has reached the flight, or comes after the decision.
            let mut held = Some(self.inflight());
            let link = self.key_link(&op.key);
            let seen_ip = op.key.src.zip(held.as_ref()).and_then(|(ip, fl)| fl.seen(&ip));
            let seen_link = op
                .key
                .src
                .zip(op.key.ingress)
                .zip(held.as_ref())
                .and_then(|((ip, ing), fl)| fl.seen_on(&ip, ing));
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
                let want = flight.as_ref().map_or(r.dns_exp, |f| {
                    if f.generation == 0 && f.dns_owner == r.dns_owner {
                        f.want.max(r.dns_exp)
                    } else {
                        f.want
                    }
                });
                let mut dns_owner = flight.as_ref().map_or(r.dns_owner, |f| f.dns_owner);
                let revoked = flight.as_ref().is_some_and(|f| f.revoked);
                let (current, from_flight, per_link) = op
                    .key
                    .src
                    .zip(held.as_mut())
                    .map_or((LinkOwner::Absent, false, false), |(ip, fl)| {
                        self.ack_owner(fl, &ip, link, op.key.ingress, seen_ip, seen_link)
                    });
                let mut stale = revoked || matches!(current, LinkOwner::Elsewhere);
                let current_mac = match current {
                    LinkOwner::On(mac) => Some(mac),
                    LinkOwner::Elsewhere | LinkOwner::Absent => None,
                };
                if let (Some(ip), Some(mac)) = (op.key.src, current_mac) {
                    let owner = owner_of_mac(&mac);
                    let mut known = self.addr_owner.lock().unwrap_or_else(PoisonError::into_inner);
                    let prev_known = if per_link && let Some(l) = link {
                        known.get_on(l, &ip)
                    } else {
                        known.get(&ip)
                    };
                    if dns_owner.is_none() && !revoked && prev_known.is_none_or(|old| *old == mac) {
                        dns_owner = Some(owner); // first discovery of an address-scoped request
                    }
                    stale |= dns_owner != Some(owner);
                    if !stale {
                        if per_link && let Some(l) = link {
                            known.insert_on(l, ip, mac);
                        } else {
                            known.insert(ip, mac);
                        }
                    }
                    drop(known);
                    // The flights' owner, taken for an address out of the table, is a sighting
                    // too: a later lookup finds it rather than an older one.
                    if !stale && from_flight {
                        if per_link
                            && let Some(l) = link
                            && let Some((_, since)) = seen_link
                        {
                            self.saw_since_on(l, ip, mac, since);
                        } else if !per_link && let Some((_, since)) = seen_ip {
                            self.saw_since(ip, mac, since);
                        }
                    }
                }
                drop(held.take());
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
                    let disputed = current_mac.is_some_and(|m| is_disputed(&m));
                    if let Some(mac) = current_mac.filter(|m| !is_disputed(m)) {
                        self.reconcile_key(
                            &mut sh,
                            &mut self.inflight(),
                            &mut follow,
                            op.key,
                            mac,
                            false,
                            true,
                        );
                    } else {
                        if !disputed
                            && let Some(e) = sh.get(&op.key).copied()
                            && e.dns_owner == dns_owner
                        {
                            sh.set_exps(&op.key, 0, None, e.allow_exp, e.allow_owner, now);
                        }
                        if let Some(exp) = sh.live(&op.key, now).map(shadow::Entry::exp) {
                            follow.ensure_shortening(&mut sh, op.key, exp, now);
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
                    if let Some(mac) = current_mac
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
                    // Another `ensure` for the key was queued behind this one (an IP allow's, a
                    // re-send) and holds the key's tag: the helper applies it last, so the kernel
                    // ends with what it carried, which may be less than the map records now.
                    if sh.get(&op.key).is_some_and(|e| e.ext != 0 && e.ext != op.tag)
                        && let Some(f) = flight.as_mut()
                    {
                        f.correct = true;
                        f.undercut = true;
                    }
                    // Only a takeover or an undercut flight follows a delete or a later `ensure`
                    // ([`Flight::awaits_correction`]).
                    if let Some(mut f) = flight.take_if(|f| f.awaits_correction()) {
                        // A move queued a delete while this op awaited its ack, and a fresh
                        // current-owner request replaced the revoked flight (or a revoke, a
                        // shortening, an undone grant or another `ensure` changed the key behind
                        // it): the correction follows them even if the expiry matches. The flight's waiters
                        // are settled by the correction's own ack, not this one, so a refused
                        // correction can't report success; the key stays unconfirmed (later
                        // answers join the flight) until then.
                        f.correct = false;
                        f.undercut = false;
                        f.reserved = false; // the map counts the key now
                        f.want = want;
                        f.dns_owner = dns_owner;
                        let mut fix = Self::op(OpKind::Ensure, op.key, timeout_s(secs), None);
                        // It follows a delete or a lower `ensure`, and may lower what the kernel
                        // holds since (an op queued in between may have carried more).
                        fix.shortening = true;
                        fix.record = Some(Record {
                            dns_exp: want,
                            dns_owner,
                            owner: f.owner,
                            sent_exp: exp,
                            dns_timeout_s: if want > now {
                                timeout_s(want.saturating_sub(now))
                            } else {
                                0
                            },
                            reserved: false,
                        });
                        self.inflight().insert(
                            op.key,
                            f,
                            if per_link { seen_link } else { seen_ip },
                            per_link,
                        );
                        follow.push(&mut sh, fix);
                        confirmed = false;
                    } else if exp != r.sent_exp
                        || r.dns_owner != dns_owner
                        || flight.as_ref().is_some_and(|f| f.correct)
                    {
                        if exp < r.sent_exp {
                            follow.ensure_shortening(&mut sh, op.key, exp, now);
                        } else {
                            follow.ensure(&mut sh, op.key, exp, now);
                        }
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
                if let Some(exp) = sh.live(&op.key, now).map(shadow::Entry::exp) {
                    follow.ensure(&mut sh, op.key, exp, now);
                }
            }
            if confirmed {
                sh.confirm(&op.key);
            } else {
                sh.unconfirm(&op.key);
            }
            // An `ensure` no answer waits for that didn't land (failed, or lost with the
            // connection) leaves the kernel's entry, too long, too short or missing, for the
            // reconcile that follows, which skips keys changed since its dump began, in whole
            // seconds: one at once would skip this key, so let it compare the key. A later change
            // stamps the key again, and so does the ack of an `ensure` queued behind this one
            // ([`Shadow::landed`]). An answer's `ensure` whose ack a correction would have
            // followed is no different: the kernel may hold its longer expiry (the previous
            // owner's, after a takeover), and no correction comes now.
            let uncorrected = flight.as_ref().is_some_and(Flight::awaits_correction);
            if (op.record.is_none() || op.shortening || uncorrected) && *res != OpResult::Ok {
                sh.mark_seeded(&op.key);
            }
            let shorten_seq = sh.key_shorten_seq(&op.key);
            drop(sh);
            follow.finish();
            self.check_share_recovery();
            if let Some(f) = flight {
                f.tx.send_replace(Some(FlightResult {
                    generation: f.generation,
                    result: result.clone(),
                    // Nothing is vouched for by an ack from before the set was recreated.
                    acked: op.record.filter(|_| !repaired).map_or(0, |r| r.sent_exp),
                    shorten_seq,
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
                    if let Some((mut op, rx)) = self.build_bulk_op(&mut sh, &inf, bulk, now) {
                        op.queued = Some(Arc::clone(&self.queued));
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
    /// holds, else the client address alone (a client behind another L3 hop). The client address
    /// comes first.
    fn expand(&self, client: IpAddr, device: &crate::dns::profiles::DeviceKey, v4: bool) -> Vec<IpAddr> {
        let c = client.to_canonical();
        let mut out = Vec::new();
        if c.is_ipv4() == v4 {
            out.push(c);
        }
        if let crate::dns::profiles::DeviceKey::Mac(m) = device {
            out.extend(
                self.neighbours
                    .addresses_of(m)
                    .into_iter()
                    .filter(|a| a.is_ipv4() == v4 && *a != c),
            );
        }
        out
    }

    /// Whether Picket's rules decide what a client reaches (#133), given where its address is
    /// verified (`scope`, [`Self::scope_of`]: the interface its entries go to): that interface
    /// is in `enforce`. `Some` then, holding the interface. Where the interface can't be told,
    /// the rules are taken to decide whenever any interface enforces. That errs towards the
    /// check: an allow for an IP that wasn't blocked only adds an entry, and an answer that
    /// waits for an entry it didn't need is refused only when the entry fails.
    fn enforced_path(&self, v: &View, scope: Scope) -> Option<Option<IfName>> {
        if !v.needed || v.modes.is_empty() {
            return None;
        }
        match scope {
            Scope::On(name) => (v.modes.get(name.as_str()) == Some(&FwMode::Enforce)).then_some(Some(name)),
            Scope::Unprotected => None,
            Scope::Ambiguous => v.modes.values().any(|m| *m == FwMode::Enforce).then_some(None),
        }
    }

    /// Whether the rules let a client on `iface` reach `ip` without a timed entry: it is in one
    /// of UniFi's local networks, which never reach Picket's jump
    /// ([`local_dst`]): the interface's own snapshot decides; for an unknown interface, every
    /// enforcing interface's must agree. The snapshot counts while the helper is connected, or,
    /// with `stale`, for as long as the last one is held (until the next control session).
    /// Takes no lock.
    fn open_dst(&self, v: &View, iface: &Option<IfName>, ip: IpAddr, stale: bool) -> bool {
        let ip = ip.to_canonical();
        let st = self.state.load();
        if !(st.connected || stale) || st.local_dst.is_empty() {
            return false;
        }
        match iface {
            Some(name) => st.local_dst.contains(name.as_str(), ip),
            None => v
                .modes
                .iter()
                .filter(|(_, m)| **m == FwMode::Enforce)
                .all(|(name, _)| st.local_dst.contains(name, ip)),
        }
    }

    /// The keys an answer address needs, and whether the client's own per-device one was
    /// withheld: its interface can't be told ([`Scope::Ambiguous`]).
    fn keys(&self, a: &mut Answer<'_>, ip: IpAddr) -> (Vec<FwKey>, bool) {
        let req = a.req;
        let v4 = ip.is_ipv4();
        match req.firewall.granularity {
            FwGranularity::PerDevice => {
                let v = self.view.load();
                let own = a.client_scope(self, &v);
                let mac = match req.device {
                    crate::dns::profiles::DeviceKey::Mac(m) => Some(*m),
                    _ => None,
                };
                let client = req.client.to_canonical();
                let mut withheld = false;
                let mut keys = Vec::new();
                let mut others = OTHERS_ENTRIES / req.addrs.len().max(1);
                for src in self.expand(req.client, req.device, v4) {
                    let scope = if src == client {
                        own
                    } else if others == 0 {
                        continue;
                    } else {
                        self.scope_of(&v, src, mac, None)
                    };
                    match scope {
                        // The device's other address, on a network whose own policy lets no answer open
                        // anything.
                        Scope::On(ingress) if src != client && v.admits(ingress) != Some(true) => {}
                        Scope::On(ingress) => {
                            others -= usize::from(src != client);
                            keys.push(FwKey {
                                set: SetId::pair(v4),
                                src: Some(src),
                                dst: ip,
                                ingress: Some(ingress),
                            });
                        }
                        Scope::Unprotected => {}
                        // The device's other addresses only follow where they can be placed.
                        Scope::Ambiguous => withheld |= src == client,
                    }
                }
                (keys, withheld)
            }
            FwGranularity::Global => (
                vec![FwKey {
                    set: SetId::global(v4),
                    src: None,
                    dst: ip,
                    ingress: None,
                }],
                false,
            ),
        }
    }

    /// Where a per-device entry for `src` goes: the protected interface it is verified on
    /// (#729). A device's MAC places the address on the link the neighbour table holds it on
    /// for that MAC; otherwise the interface the query arrived on (`hint`), else the one
    /// connected subnet holding it (never for a link-local address). An address the neighbour
    /// table has for that MAC on two links, or on another link than the query came in on, or in
    /// two links' subnets equally, is ambiguous: the entry is withheld rather than granted where
    /// another device may use it. So is one whose link is unknown while several interfaces are
    /// protected (with just one, that is the only place its traffic meets Picket's rules), and one
    /// on a link the interface table can't name yet: that link may be any interface but the
    /// protected one. An address on an interface that isn't protected needs no entry.
    fn scope_of(&self, v: &View, src: IpAddr, mac: Option<Mac>, hint: Option<u32>) -> Scope {
        let nb = self.neighbours.snapshot();
        self.scope_of_in(v, &nb, src, mac, hint)
    }

    fn scope_of_in(
        &self,
        v: &View,
        nb: &crate::neighbours::NeighbourMap,
        src: IpAddr,
        mac: Option<Mac>,
        hint: Option<u32>,
    ) -> Scope {
        let src = src.to_canonical();
        let snap = self.interfaces.snapshot();
        let mut link = None;
        if let Some(m) = mac {
            let mut on = nb.links_of(&src).iter().filter(|(_, x)| *x == m).map(|(l, _)| *l);
            if let Some(l) = on.next() {
                if on.any(|x| x != l) {
                    return Scope::Ambiguous;
                }
                link = Some(l);
            }
        }
        match (link, hint) {
            (Some(l), Some(h)) if l != h => return Scope::Ambiguous,
            (None, Some(h)) => link = Some(h),
            _ => {}
        }
        // A link-local address names no link: every one has that network.
        let link_local = match src {
            IpAddr::V4(a) => a.is_link_local(),
            IpAddr::V6(a) => a.is_unicast_link_local(),
        };
        if link.is_none() && !link_local {
            match crate::dns::assigned::route_link(snap.last_table(), src) {
                Ok(l) => link = l,
                Err(()) => return Scope::Ambiguous,
            }
        }
        let scope = |name: &str| match v.modes.get(name) {
            Some(m) if *m != FwMode::Off => IfName::new(name).map_or(Scope::Ambiguous, Scope::On),
            _ => Scope::Unprotected,
        };
        // The last table read names it, as it places the client's address (a failed re-read
        // keeps it).
        if let Some(l) = link {
            return snap
                .last_table()
                .names
                .get(&l)
                .map_or(Scope::Ambiguous, |name| scope(name));
        }
        let mut protected = v.modes.iter().filter(|(_, m)| **m != FwMode::Off);
        match (protected.next(), protected.next()) {
            (None, _) => Scope::Unprotected,
            (Some((name, _)), None) => scope(name),
            _ => Scope::Ambiguous,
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
            && k.src.is_some_and(|src| {
                self.last_owner_on(&src, self.key_link(&k))
                    .is_some_and(|m| is_disputed(&m))
            })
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

    /// Whether the client's device, asking from a protected interface for an address that none of its
    /// own gets an entry for, may get one that does: it asks over IPv4 before the neighbour table has
    /// any IPv6 address of it there.
    fn awaits_address(&self, a: &mut Answer<'_>, ip: IpAddr) -> bool {
        let v = self.view.load();
        ip.is_ipv4() != a.req.client.to_canonical().is_ipv4()
            && matches!(a.client_scope(self, &v), Scope::On(_))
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
        // The policy may have changed since the query began.
        if self.closed_to_answers(&k) {
            if !self.goes_without(a, &k) {
                a.failed.push((ip, FwRefusal::AddressChanged));
            }
            return false;
        }
        let (now, owner) = (a.now, a.owner);
        let grace = a.grace_for(ttl);
        let fw_timeout = u64::from(ttl) + grace;
        let desired = now + fw_timeout;
        let hyst = grace.min(60u64.max(fw_timeout / 4));
        let dns_owner = a.mac.filter(|_| k.src.is_some()).map(|_| owner);
        let link = self.key_link(&k);
        // Without a MAC for `src` the requester can't be told from the address's last
        // owner; the pair is keyed by the address alone, and a later `Gained` for
        // another MAC still removes it (it's not adopted after a known move). The table is
        // read as one observation ([`Self::observe`]), which the address's other flights get;
        // one per source for the answer's pass ([`Answer::observed`]).
        // An address on several links (overlapping networks, #729) is read on the key's own: each
        // link's device owns what is placed there. Every key from one source in an answer has
        // the same interface ([`Self::keys`]), so the pass's one observation fits them all.
        let Some((seen, seen_on_link)) = self.check_key_source_owner(sh, inf, q, a, k, ip, link) else {
            return false;
        };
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
                        undercut: false,
                    },
                    seen,
                    seen_on_link,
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
        let mut failed: Vec<(FwKey, IpAddr, FwRefusal)> = Vec::new();
        for mut w in waits {
            let res = if down {
                let ready = w.rx.borrow().clone();
                if ready.is_none() {
                    if a.requires(self, w.ip) {
                        failed.push((w.key, w.ip, FwRefusal::HelperUnreachable));
                    }
                    continue;
                }
                ready
            } else {
                match tokio::time::timeout_at(deadline, w.rx.wait_for(|v| v.is_some())).await {
                    Ok(Ok(v)) => v.clone(),
                    // The fast task is gone.
                    Ok(Err(_)) => {
                        failed.push((w.key, w.ip, FwRefusal::HelperUnreachable));
                        continue;
                    }
                    // No ack in time: the entry is recorded when the ack comes, never before.
                    Err(_) => {
                        let why = if self.fast_up.load(Relaxed) {
                            FwRefusal::AckTimeout
                        } else {
                            FwRefusal::HelperUnreachable
                        };
                        failed.push((w.key, w.ip, why));
                        continue;
                    }
                }
            };
            let Some(r) = res else { continue };
            if r.generation != w.generation {
                failed.push((w.key, w.ip, FwRefusal::AddressChanged));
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
                            None => failed.push((w.key, w.ip, FwRefusal::AckTimeout)),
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
                    failed.push((w.key, w.ip, why));
                }
                OpResult::Unreachable => failed.push((w.key, w.ip, FwRefusal::HelperUnreachable)),
            }
        }
        for (k, ip, why) in failed {
            if !self.goes_without(a, &k) {
                a.failed.push((ip, why));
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
            for k in self.keys(a, ip).0 {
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

    /// Whether the policy, changed while the answer waited, lets answers open nothing on its client's
    /// network: like one that begins now, it goes without `k`. Not if only the scope of entries changed
    /// there, as the answer needs another one then.
    fn goes_without(&self, a: &mut Answer<'_>, k: &FwKey) -> bool {
        let v = self.view.load();
        v.closed_to_answers(k)
            && (k.set.is_pair()
                || match a.client_scope(self, &v) {
                    Scope::On(i) => v.admits(i) != Some(true),
                    Scope::Unprotected => true,
                    Scope::Ambiguous => false,
                })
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
            for k in self.keys(a, ip).0 {
                if self.goes_without(a, &k) {
                    continue;
                }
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

    /// Sends or joins what one address of the answer needs, and records the device's grant.
    fn address_step(
        &self,
        sh: &mut Shadow,
        inf: &mut Flights,
        q: &mut Outbox<'_>,
        a: &mut Answer<'_>,
        addr: &crate::dns::FwAddr,
    ) {
        let ip = addr.ip.to_canonical();
        if picket_api::is_unspecified(ip) || ip.is_multicast() {
            return;
        }
        let (keys, withheld) = self.keys(a, ip);
        // The grant follows only entries the device may hold (its share, the set's room), or waits
        // for the device's first address in the family, which gets its entry then.
        let mut granted = keys.is_empty() && self.awaits_address(a, ip);
        if withheld && a.requires(self, ip) {
            // The source's interface can't be told: no entry is granted, and an answer that needs
            // one isn't served.
            a.failed.push((ip, FwRefusal::AddressChanged));
        }
        for k in keys {
            granted |= self.key_step(sh, inf, q, a, k, ip, addr.client_ttl);
        }
        if granted && let (Some(m), FwGranularity::PerDevice) = (a.mac, a.req.firewall.granularity) {
            let desired = a.now + u64::from(addr.client_ttl) + a.grace_for(addr.client_ttl);
            sh.grant(m, SetId::pair(ip.is_ipv4()), ip, desired);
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
            observed: Observed::default(),
            client_scope: None,
        };
        // Each op completes in the fast task whatever happens to this answer (edge-firewall.md
        // §3): its ack records the entry, so a dropped answer leaves nothing stuck in flight.
        {
            let mut q = Outbox::new(self);
            let mut sh = self.shadow();
            let mut inf = self.inflight();
            for addr in req.addrs {
                self.address_step(&mut sh, &mut inf, &mut q, &mut a, addr);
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
                    a.observed = Observed::default();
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

    /// Whether `ip` counts as blocked for a device with addresses `clients` (edge.md §12 "IP
    /// allow"): for one of its addresses in `ip`'s family (the ones an IP allow grants), its
    /// interface is in `enforce`, the IP isn't in a local network, and the shadow map has neither
    /// a (client, IP) nor a global entry for it. A device with no address in `ip`'s family has
    /// nothing an allow could lift (#134 item 84).
    pub fn ip_blocked(&self, clients: &[IpAddr], ip: IpAddr) -> bool {
        self.ip_blocked_for(clients, ip, None)
    }

    pub(crate) fn ip_blocked_for(&self, clients: &[IpAddr], ip: IpAddr, mac: Option<Mac>) -> bool {
        let v = self.view.load();
        let ip = ip.to_canonical();
        let now = self.now_s();
        let v4 = ip.is_ipv4();
        let global = FwKey {
            set: SetId::global(v4),
            src: None,
            dst: ip,
            ingress: None,
        };
        let sh = self.shadow();
        if sh.live(&global, now).is_some() {
            return false;
        }
        if !v.needed || v.modes.is_empty() {
            return false;
        }
        let nb = self.neighbours.snapshot();
        let if_snap = self.interfaces.snapshot();
        let table = if_snap.last_table();
        clients
            .iter()
            .map(IpAddr::to_canonical)
            .filter(|c| c.is_ipv4() == v4)
            .any(|client| {
                // The interface the address is verified on decides both whether the rules apply
                // and which entry counts; where ambiguous, check each candidate enforcing
                // interface independently so an allow on one cannot hide a block on another.
                let scope = self.scope_of_in(&v, &nb, client, mac, None);
                let Some(iface) = self.enforced_path(&v, scope) else {
                    return false;
                };
                if let Some(name) = iface {
                    let pair = FwKey {
                        set: SetId::pair(v4),
                        src: Some(client),
                        dst: ip,
                        ingress: Some(name),
                    };
                    return !self.open_dst(&v, &Some(name), ip, false) && sh.live(&pair, now).is_none();
                }
                let mut candidates: Vec<IfName> = Vec::new();
                let mut all_links_named = false;
                if let Some(m) = mac {
                    let links: Vec<u32> = nb
                        .links_of(&client)
                        .iter()
                        .filter(|&&(_, x)| x == m)
                        .map(|&(l, _)| l)
                        .collect();
                    if !links.is_empty() && links.iter().all(|l| table.names.contains_key(l)) {
                        all_links_named = true;
                        for l in links {
                            if let Some(name) = table.names.get(&l)
                                && v.modes.get(&**name) == Some(&FwMode::Enforce)
                                && let Some(ifname) = IfName::new(name)
                                && !candidates.contains(&ifname)
                            {
                                candidates.push(ifname);
                            }
                        }
                    }
                }
                if !all_links_named {
                    candidates.extend(
                        v.modes
                            .iter()
                            .filter(|(_, m)| **m == FwMode::Enforce)
                            .filter_map(|(name, _)| IfName::new(name)),
                    );
                }
                candidates.into_iter().any(|name| {
                    let pair = FwKey {
                        set: SetId::pair(v4),
                        src: Some(client),
                        dst: ip,
                        ingress: Some(name),
                    };
                    !self.open_dst(&v, &Some(name), ip, false) && sh.live(&pair, now).is_none()
                })
            })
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

    /// Expands a stored IP allow to `addrs`. If the helper doesn't take it, the caller tries again:
    /// the places given back then are no room that opened ([`Self::lower_share_blocked`]).
    pub(crate) async fn grant_allow_checked(
        &self,
        owner_text: &str,
        addrs: &[IpAddr],
        ip: IpAddr,
        secs: u64,
    ) -> Result<Vec<FwKey>, AllowGrantError> {
        self.grant_allow_inner(owner_text, addrs, ip, secs, true)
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
        let nb = self.neighbours.snapshot();
        let mut owners = self.addr_owner.lock().unwrap_or_else(PoisonError::into_inner);
        for k in keys {
            let Some(ip) = k.src else { continue };
            if !nb.links_of(&ip).is_empty() {
                if let Some(l) = self.key_link(k)
                    && nb.mac_on(l, &ip) == Some(mac)
                    && owners.get_on(l, &ip).is_none()
                {
                    owners.insert_on(l, ip, mac);
                }
            } else if nb.by_ip.get(&ip) == Some(&mac) && owners.get(&ip).is_none() {
                owners.insert(ip, mac);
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
        self.grant_allow_inner(owner_text, addrs, ip, secs, false).await
    }

    async fn grant_allow_inner(
        &self,
        owner_text: &str,
        addrs: &[IpAddr],
        ip: IpAddr,
        secs: u64,
        tried_again: bool,
    ) -> Result<AllowGrantUndo, AllowGrantError> {
        if !self.needed() {
            return Err(AllowGrantError::Permanent("the firewall isn't in use".into()));
        }
        let ip = ip.to_canonical();
        let v4 = ip.is_ipv4();
        let device_mac = crate::neighbours::parse_mac(owner_text);
        // Each address's pair goes to the interface it is verified on (#729); one whose interface
        // can't be told gets none.
        let v = self.view.load();
        let mut withheld = false;
        let mut keys: Vec<FwKey> = Vec::new();
        for a in addrs
            .iter()
            .map(IpAddr::to_canonical)
            .filter(|a| a.is_ipv4() == v4)
        {
            match self.scope_of(&v, a, device_mac, None) {
                Scope::On(i) => keys.push(FwKey {
                    set: SetId::pair(v4),
                    src: Some(a),
                    dst: ip,
                    ingress: Some(i),
                }),
                Scope::Unprotected => {}
                Scope::Ambiguous => withheld = true,
            }
        }
        drop(v);
        if keys.is_empty() {
            return Err(AllowGrantError::Permanent(if withheld {
                "the device's network can't be verified".into()
            } else {
                "the device has no address in the IP's family".into()
            }));
        }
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
            if keys.iter().any(|k| !self.holds(owner, k)) {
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
            // recorded the address as seen with this device: [`Self::owner_mac_on`].)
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
            self.undo_allow(&keys, &prev, owner, allow_exp, tried_again);
            return Err(reason);
        }
        // Recheck ownership on each granted link after the ack wait: any key whose address moved
        // to another device or another network while the grant was in flight is retired on its
        // previous network immediately; keys still held by the device stay in `AllowGrantUndo`.
        let (kept_keys, kept_prev, moved_keys, moved_prev) = {
            let _sh = self.shadow();
            let mut kk = Vec::with_capacity(keys.len());
            let mut kp = Vec::with_capacity(prev.len());
            let mut mk = Vec::new();
            let mut mp = Vec::new();
            for (k, p) in keys.into_iter().zip(prev) {
                if self.holds(owner, &k) {
                    kk.push(k);
                    kp.push(p);
                } else {
                    mk.push(k);
                    mp.push(p);
                }
            }
            (kk, kp, mk, mp)
        };
        if !moved_keys.is_empty() {
            self.undo_allow(&moved_keys, &moved_prev, owner, allow_exp, false);
        }
        if let Some(first) = kept_keys.first() {
            self.note_set_grant_succeeded(first.set);
        }
        Ok(AllowGrantUndo {
            keys: kept_keys,
            prev: kept_prev,
            owner,
            attempted_exp: allow_exp,
            now_at_grant: now,
        })
    }

    /// True when `undo` still has at least one key held by `undo.owner` on its granted link.
    pub(crate) fn undo_still_held(&self, undo: &AllowGrantUndo) -> bool {
        let _sh = self.shadow();
        !undo.keys.is_empty() && undo.keys.iter().any(|k| self.holds(undo.owner, k))
    }

    /// True when every granted key in `keys` still belongs to `mac` on its granted link under
    /// `nb` (falling back to linkless `by_mac` when `nb.links` has no entries for that address).
    pub(crate) fn keys_held_on_link(
        &self,
        mac: Mac,
        keys: &[FwKey],
        nb: &crate::neighbours::NeighbourMap,
    ) -> bool {
        keys.iter().all(|k| {
            let Some(ip) = k.src else { return true };
            if !nb.links_of(&ip).is_empty() {
                self.key_link(k).and_then(|l| nb.mac_on(l, &ip)) == Some(mac)
            } else {
                nb.by_mac.get(&mac).is_some_and(|s| s.contains(&ip))
            }
        })
    }

    /// Rolls back a previously acknowledged [`Self::grant_allow_checked_with_undo`] using the
    /// exact pre-grant shadow state and monotonic clock, without disturbing superseding revokes,
    /// newer grants, confirmed ownership moves, or live DNS permissions.
    pub(crate) fn undo_granted_allow(&self, undo: &AllowGrantUndo) {
        self.undo_allow(&undo.keys, &undo.prev, undo.owner, undo.attempted_exp, false);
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
                if !send || new >= old {
                    continue;
                }
                self.undercut(k);
                let (tx, rx) = oneshot::channel();
                if new <= now {
                    sh.remove(k);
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
    /// may hand it back to the device it left. An address never seen in the
    /// table has no owner. Every answer the table gives is recorded as a sighting, so whichever
    /// path looks at an address while the table holds it (a grant, a replay, a re-time, a DNS
    /// answer's ack) keeps its owner known after it ages out, a move the watch missed included.
    /// With `link`, read on that link while the table has the address there ([`Self::observe`]).
    fn owner_state_on(&self, ip: &IpAddr, link: Option<u32>, ingress: Option<IfName>) -> LinkOwner {
        let ip = ip.to_canonical();
        match self.observe(&mut self.inflight(), ip, link, ingress, true).0 {
            LinkOwner::On(mac) => LinkOwner::On(mac),
            LinkOwner::Elsewhere => LinkOwner::Elsewhere,
            LinkOwner::Absent => self
                .last_owner_on(&ip, link)
                .map_or(LinkOwner::Absent, LinkOwner::On),
        }
    }

    #[cfg(test)]
    fn owner_mac_on(&self, ip: &IpAddr, link: Option<u32>) -> Option<crate::neighbours::Mac> {
        let ingress = link.and_then(|l| self.link_name(l));
        match self.owner_state_on(ip, link, ingress) {
            LinkOwner::On(mac) => Some(mac),
            LinkOwner::Elsewhere | LinkOwner::Absent => None,
        }
    }

    /// [`Self::owner_mac_on`] for the address alone (tests).
    #[cfg(test)]
    pub(crate) fn owner_mac(&self, ip: &IpAddr) -> Option<crate::neighbours::Mac> {
        self.owner_mac_on(ip, None)
    }

    /// The live/last-known ownership state of a per-device key's address where the key is placed.
    fn key_owner_state(&self, k: &FwKey) -> LinkOwner {
        let Some(src) = k.src else {
            return LinkOwner::Absent;
        };
        self.owner_state_on(&src, self.key_link(k), k.ingress)
    }

    /// The device a per-device key's address belongs to where the key is placed: its owner on the
    /// key's interface ([`Self::owner_mac_on`]). `None` for a key without a source.
    fn key_owner(&self, k: &FwKey) -> Option<crate::neighbours::Mac> {
        match self.key_owner_state(k) {
            LinkOwner::On(mac) => Some(mac),
            LinkOwner::Elsewhere | LinkOwner::Absent => None,
        }
    }

    /// The owner an answer's ack is checked against: [`Self::owner_state_on`], except that for an
    /// address out of the table the owner its flights saw it with (`seen`, with that
    /// observation's order) goes ahead of a last-seen record made before it, and of the
    /// watch's record. Also says whether the flights' owner was taken and whether per-link state
    /// governs this key.
    fn ack_owner(
        &self,
        flights: &mut Flights,
        ip: &IpAddr,
        link: Option<u32>,
        ingress: Option<IfName>,
        seen_ip: Option<(Mac, u64)>,
        seen_link: Option<(Mac, u64)>,
    ) -> (LinkOwner, bool, bool) {
        let ip = ip.to_canonical();
        match self.observe(flights, ip, link, ingress, true) {
            (LinkOwner::On(mac), _, per_link) => return (LinkOwner::On(mac), false, per_link),
            (LinkOwner::Elsewhere, _, per_link) => return (LinkOwner::Elsewhere, false, per_link),
            (LinkOwner::Absent, _, _) => {}
        }
        // Per-link departure and sighting state first, so losing both entries of a shared address
        // during an ack never lets another link's owner fail this link's ack.
        if let Some(l) = link {
            if let Some(mac) = self.neighbours.departed_on(l, &ip) {
                return (LinkOwner::On(mac), false, true);
            }
            let last_on = self
                .last_seen_on
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&(l, ip))
                .copied();
            let watch_on = self
                .addr_owner
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get_on(l, &ip)
                .copied();
            if seen_link.is_some() || last_on.is_some() || watch_on.is_some() {
                let (candidate, from_flight) = match (seen_link, last_on) {
                    (Some((_, since)), Some((mac, at))) if at > since => (Some(mac), false),
                    (Some((mac, _)), _) => (Some(mac), true),
                    (None, Some((mac, _))) => (Some(mac), false),
                    (None, None) => (None, false),
                };
                let owner = match (candidate, watch_on) {
                    (Some(c), Some(w)) if c != w => Some(DISPUTED),
                    (c, w) => c.or(w),
                };
                return (
                    owner.map_or(LinkOwner::Absent, LinkOwner::On),
                    from_flight && owner == candidate,
                    true,
                );
            }
        }
        // The owner it left the table with is newer than anything a flight saw while it was
        // in it.
        if let Some(mac) = self.neighbours.departed(&ip) {
            return (LinkOwner::On(mac), false, false);
        }
        let last = self
            .last_seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&ip)
            .copied();
        // Past the bound of departures: the newer of the flights' owner and the last sighting,
        // settled against the watch's record ([`Self::settle_with_watch`]).
        let (candidate, from_flight) = match (seen_ip, last) {
            (Some((_, since)), Some((mac, at))) if at > since => (Some(mac), false),
            (Some((mac, _)), _) => (Some(mac), true),
            (None, Some((mac, _))) => (Some(mac), false),
            (None, None) => (None, false),
        };
        let owner = self.settle_with_watch(&ip, candidate);
        (
            owner.map_or(LinkOwner::Absent, LinkOwner::On),
            from_flight && owner == candidate,
            false,
        )
    }

    /// [`Self::owner_mac_on`] against a snapshot of the neighbour table (a caller deciding several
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
            .unwrap_or_else(PoisonError::into_inner)
            .get(ip)
            .map(|&(mac, _)| mac);
        self.settle_with_watch(ip, seen)
    }

    /// Per-link counterpart of [`Self::last_owner`]: checks per-link departures, `last_seen_on`,
    /// and `addr_owner.by_link` first when `link` is given, falling back to linkless state only
    /// when no per-link history exists for `(link, ip)`.
    fn last_owner_on(&self, ip: &IpAddr, link: Option<u32>) -> Option<crate::neighbours::Mac> {
        if let Some(l) = link {
            if let Some(mac) = self.neighbours.departed_on(l, ip) {
                return Some(mac);
            }
            let seen_on = self
                .last_seen_on
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&(l, *ip))
                .map(|&(mac, _)| mac);
            let watch_on = self
                .addr_owner
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get_on(l, ip)
                .copied();
            if seen_on.is_some() || watch_on.is_some() {
                return match (seen_on, watch_on) {
                    (Some(c), Some(w)) if c != w => Some(DISPUTED),
                    (c, w) => c.or(w),
                };
            }
        }
        self.last_owner(ip)
    }

    fn can_adopt_unowned(
        &self,
        sh: &Shadow,
        k: &FwKey,
        src: IpAddr,
        link: Option<u32>,
        per_link: bool,
        current: Mac,
    ) -> bool {
        if !sh.get(k).is_some_and(|e| e.dns_owner.is_none()) {
            return false;
        }
        let known = self.addr_owner.lock().unwrap_or_else(PoisonError::into_inner);
        let prev = if per_link && let Some(l) = link {
            known.get_on(l, &src)
        } else {
            known.get(&src)
        };
        prev.is_none_or(|old| *old == current)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "checks source ownership for key_step under the caller's held locks"
    )]
    fn check_key_source_owner(
        &self,
        sh: &mut Shadow,
        inf: &mut Flights,
        q: &mut Outbox<'_>,
        a: &mut Answer<'_>,
        k: FwKey,
        ip: IpAddr,
        link: Option<u32>,
    ) -> Option<(Option<(Mac, u64)>, bool)> {
        let Some(src) = k.src else {
            return Some((None, false));
        };
        let (obs, at, per_link) = a
            .observed
            .get_or(src, || self.observe(inf, src, link, k.ingress, false));
        match obs {
            LinkOwner::Elsewhere => {
                a.failed.push((ip, FwRefusal::AddressChanged));
                None
            }
            LinkOwner::On(current) => {
                if owner_of_mac(&current) != a.owner {
                    a.failed.push((ip, FwRefusal::AddressChanged));
                    return None;
                }
                let adopt = self.can_adopt_unowned(sh, &k, src, link, per_link, current);
                self.reconcile_key(sh, inf, q, k, current, adopt, false);
                Some((Some((current, at)), per_link))
            }
            LinkOwner::Absent => Some((None, false)),
        }
    }

    /// `candidate` for the owner of an address with no departure, checked against the watch's
    /// record: [`DISPUTED`] when they name different devices, the record when there is no
    /// candidate.
    fn settle_with_watch(&self, ip: &IpAddr, candidate: Option<Mac>) -> Option<Mac> {
        let watch = self
            .addr_owner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(ip)
            .copied();
        match (candidate, watch) {
            (Some(c), Some(w)) if c != w => Some(DISPUTED),
            (c, w) => c.or(w),
        }
    }

    /// Whether the device with share `owner` may hold an allow on `k`: no other device owns its
    /// address where the key is placed ([`Self::key_owner_state`]), and the address has not moved
    /// onto another link.
    fn holds(&self, owner: u64, k: &FwKey) -> bool {
        match self.key_owner_state(k) {
            LinkOwner::On(mac) => owner_of_mac(&mac) == owner,
            LinkOwner::Elsewhere => false,
            LinkOwner::Absent => true,
        }
    }

    /// Records that `ip` was seen with `mac` now (tests).
    #[cfg(test)]
    fn saw(&self, ip: IpAddr, mac: Mac) {
        let mut g = self.last_seen.lock().unwrap_or_else(PoisonError::into_inner);
        let at = self.next_sighting();
        self.put_sighting(&mut g, ip, mac, at);
    }

    /// Records, as [`Self::observe`] does, an owner an answer's flight saw in the observation
    /// `since`, recorded
    /// with that observation's order (an ack can come after a later observation by another
    /// flight, which must still come out the newer), and not over a sighting recorded after it.
    fn saw_since(&self, ip: IpAddr, mac: Mac, since: u64) {
        let mut g = self.last_seen.lock().unwrap_or_else(PoisonError::into_inner);
        if g.get(&ip).is_none_or(|&(_, at)| at <= since) {
            self.put_sighting(&mut g, ip, mac, since);
        }
    }

    /// Per-link counterpart of [`Self::saw_since`].
    fn saw_since_on(&self, link: u32, ip: IpAddr, mac: Mac, since: u64) {
        let mut g = self.last_seen_on.lock().unwrap_or_else(PoisonError::into_inner);
        if g.get(&(link, ip)).is_none_or(|&(_, at)| at <= since) {
            self.put_sighting_on(&mut g, link, ip, mac, since);
        }
    }

    /// Reads the owner the neighbour table has for `ip` as one observation, and records it as
    /// seen. With `link`, when the neighbour table tracks per-link entries for `ip`, reads and
    /// records strictly on that link: returning [`LinkOwner::Elsewhere`] if `ip` is present only
    /// on other link(s) so a device moving networks cannot keep permission on its previous link.
    /// Returns `(owner_state, observation_order, per_link)`.
    fn observe(
        &self,
        flights: &mut Flights,
        ip: IpAddr,
        link: Option<u32>,
        ingress: Option<IfName>,
        off_path: bool,
    ) -> (LinkOwner, u64, bool) {
        let ip = ip.to_canonical();
        if let Some(l) = link
            && !self.neighbours.snapshot().links_of(&ip).is_empty()
        {
            return self.observe_linked(flights, ip, l, ingress, off_path);
        }
        self.observe_unlinked(flights, ip, link, ingress, off_path)
    }

    fn observe_linked(
        &self,
        flights: &mut Flights,
        ip: IpAddr,
        link: u32,
        ingress: Option<IfName>,
        off_path: bool,
    ) -> (LinkOwner, u64, bool) {
        let (state, at) = {
            let mut g = self.last_seen_on.lock().unwrap_or_else(PoisonError::into_inner);
            let at = self.next_sighting();
            self.between_order_and_read();
            let nb = self.neighbours.snapshot();
            let state = if nb.links_of(&ip).is_empty() {
                nb.by_ip
                    .get(&ip)
                    .copied()
                    .map_or(LinkOwner::Absent, LinkOwner::On)
            } else if let Some(mac) = nb.mac_on(link, &ip) {
                self.record_sighting_on(&mut g, link, ip, mac, at, off_path);
                LinkOwner::On(mac)
            } else {
                LinkOwner::Elsewhere
            };
            (state, at)
        };
        if let LinkOwner::On(mac) = state
            && let Some(ing) = ingress
        {
            Self::share_sighting_on(flights, ip, ing, mac, at);
        }
        (state, at, true)
    }

    fn observe_unlinked(
        &self,
        flights: &mut Flights,
        ip: IpAddr,
        link: Option<u32>,
        ingress: Option<IfName>,
        off_path: bool,
    ) -> (LinkOwner, u64, bool) {
        let (mac, at, links_present) = {
            let mut g = self.last_seen.lock().unwrap_or_else(PoisonError::into_inner);
            let at = self.next_sighting();
            self.between_order_and_read();
            let nb = self.neighbours.snapshot();
            let links_present = !nb.links_of(&ip).is_empty();
            let mac = if let Some(l) = link
                && links_present
            {
                // A linked entry appeared concurrently between the fast check and the lock.
                nb.mac_on(l, &ip)
            } else {
                nb.by_ip.get(&ip).copied()
            };
            if let Some(mac) = mac
                && (!links_present || link.is_none())
            {
                self.record_sighting(&mut g, ip, mac, at, off_path);
            }
            (mac, at, links_present)
        };
        if let Some(l) = link
            && links_present
        {
            let Some(mac) = mac else {
                return (LinkOwner::Elsewhere, at, true);
            };
            let mut g = self.last_seen_on.lock().unwrap_or_else(PoisonError::into_inner);
            self.put_sighting_on(&mut g, l, ip, mac, at);
            drop(g);
            if let Some(ing) = ingress {
                Self::share_sighting_on(flights, ip, ing, mac, at);
            }
            return (LinkOwner::On(mac), at, true);
        }
        if let Some(mac) = mac
            && !links_present
        {
            Self::share_sighting(flights, ip, mac, at);
        }
        (mac.map_or(LinkOwner::Absent, LinkOwner::On), at, false)
    }

    fn record_sighting(
        &self,
        g: &mut HashMap<IpAddr, (Mac, u64)>,
        ip: IpAddr,
        mac: Mac,
        at: u64,
        off_path: bool,
    ) {
        if off_path {
            self.put_sighting(g, ip, mac, at);
        } else if let Some(e) = g.get_mut(&ip) {
            *e = (mac, at);
        } else if g.len() < g.capacity() && g.len() <= crate::neighbours::MAX_ADDRESSES {
            g.insert(ip, (mac, at));
        }
    }

    fn record_sighting_on(
        &self,
        g: &mut HashMap<(u32, IpAddr), (Mac, u64)>,
        link: u32,
        ip: IpAddr,
        mac: Mac,
        at: u64,
        off_path: bool,
    ) {
        if off_path {
            self.put_sighting_on(g, link, ip, mac, at);
        } else if let Some(e) = g.get_mut(&(link, ip)) {
            *e = (mac, at);
        } else if g.len() < g.capacity() && g.len() <= crate::neighbours::MAX_ADDRESSES {
            g.insert((link, ip), (mac, at));
        }
    }

    /// The interface name of a link index, by the last interface read.
    #[cfg(test)]
    fn link_name(&self, link: u32) -> Option<IfName> {
        let snap = self.interfaces.snapshot();
        snap.last_table().names.get(&link).and_then(|n| IfName::new(n))
    }

    /// The neighbour-table link (interface index) of a per-device key's interface, by the last
    /// interface read: where its owner is read ([`Self::observe`]).
    fn key_link(&self, k: &FwKey) -> Option<u32> {
        let name = k.ingress?;
        let snap = self.interfaces.snapshot();
        snap.last_table()
            .names
            .iter()
            .find_map(|(l, n)| (**n == *name.as_str()).then_some(*l))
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

    /// Per-link counterpart of [`Self::put_sighting`].
    fn put_sighting_on(
        &self,
        g: &mut HashMap<(u32, IpAddr), (Mac, u64)>,
        link: u32,
        ip: IpAddr,
        mac: Mac,
        at: u64,
    ) {
        if let Some(e) = g.get_mut(&(link, ip)) {
            if e.1 < at {
                *e = (mac, at);
            }
            return;
        }
        if g.len() > crate::neighbours::MAX_ADDRESSES {
            let mut ats: Vec<u64> = g.values().map(|&(_, at)| at).collect();
            let from = ats.len() - crate::neighbours::MAX_ADDRESSES / 2;
            let (_, floor, _) = ats.select_nth_unstable(from);
            let floor = *floor;
            g.retain(|_, &mut (_, at)| at >= floor);
        }
        g.insert((link, ip), (mac, at));
        if g.capacity() - g.len() < SIGHTING_ROOM {
            g.reserve(SIGHTING_ROOM);
        }
    }

    /// Gives the observation `at` of `ip` with `mac` to the address's flights in `inflight` (held
    /// once for them all), never over a later one: their acks are checked against it
    /// ([`Self::ack_owner`]) however `last_seen` fares meanwhile (an eviction at its bound, or
    /// no room on the query path). Doesn't allocate.
    fn share_sighting(inflight: &mut Flights, ip: IpAddr, mac: Mac, at: u64) {
        if let Some(from) = inflight.by_src.get_mut(&ip) {
            from.saw((mac, at));
        }
    }

    /// Per-link counterpart of [`Self::share_sighting`].
    fn share_sighting_on(inflight: &mut Flights, ip: IpAddr, ingress: IfName, mac: Mac, at: u64) {
        if let Some(from) = inflight.by_src_ingress.get_mut(&(ip, ingress)) {
            from.saw((mac, at));
        }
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
    fn undo_allow(
        &self,
        keys: &[FwKey],
        prev: &[Option<shadow::Entry>],
        owner: u64,
        attempted_exp: u64,
        tried_again: bool,
    ) {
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
                // as for an address with no known owner. Moving onto another link (`Elsewhere`)
                // retires this link instead of restoring `old`.
                let current_owner = match self.key_owner_state(k) {
                    LinkOwner::On(mac) if is_disputed(&mac) => None,
                    LinkOwner::On(mac) => Some(Some(owner_of_mac(&mac))),
                    LinkOwner::Elsewhere => Some(None),
                    LinkOwner::Absent => None,
                };
                // A replacement can fail after maintenance has revoked the old device's
                // access. Its saved expiry is usable only by the address's current owner, and
                // only if that made this request too: another device's allow ended there when the
                // address left it, and nothing would end the entry if it came back with it.
                let restore = old.filter(|e| match current_owner {
                    None => true,
                    Some(Some(o)) => o == owner && e.allow_owner == Some(o),
                    Some(None) => false,
                });
                let allow = restore.map_or(0, |e| e.allow_exp);
                let exp = cur.dns_exp.max(allow);
                if exp < cur.exp() || exp <= now {
                    self.undercut(k);
                }
                if exp <= now {
                    sh.remove(k);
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
                    if exp < cur.exp() {
                        out.ensure_shortening(&mut sh, *k, exp, now);
                    } else {
                        out.ensure(&mut sh, *k, exp, now);
                    }
                }
            }
            // Only places this grant took, for addresses that are still the device's.
            let own = |(k, old): (&FwKey, &Option<shadow::Entry>)| old.is_none() && self.holds(owner, k);
            if tried_again
                && let Some(k) = keys.first()
                && keys.iter().zip(prev).all(own)
            {
                self.lower_share_blocked(owner, k.set, &sh);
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
        self.inflight().undercut(k);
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
    /// [`Self::revoke_allow`]), but only on a key `device` still holds the allow on and whose
    /// address no other device owns where the key is placed ([`Self::key_owner`]), checked under
    /// the shadow lock with the write, so an address move that lands meanwhile (its cleanup takes
    /// the same lock) can't leave the new owner's key with this device's expiry (allows are per
    /// device). Other keys are left as they are: their move cleanup has run or is queued behind
    /// this.
    pub fn retime_allow(&self, device: &str, keys: &[FwKey], secs: u64) {
        self.write_allow(keys, Some(secs), Some(device), true);
    }

    /// Recheck each installed allow on its own interface under the shadow lock.
    /// The device may still have the same address on another link. A disputed
    /// sighting alone does not prove a move.
    pub fn revoke_moved(&self, device: &str, keys: &[FwKey]) -> Vec<FwKey> {
        let owner = owner_of(device);
        let mut out = Outbox::new(self);
        let moved = {
            let mut sh = self.shadow();
            let nb = self.neighbours.snapshot();
            let moved: Vec<FwKey> = keys
                .iter()
                .flat_map(|k| Self::held_keys(&sh, k))
                .filter(|k| sh.get(k).is_some_and(|entry| entry.allow_owner == Some(owner)))
                .filter(|k| {
                    let Some(ip) = k.src else { return false };
                    match on_link(&nb, &ip, self.key_link(k)) {
                        Some(on) => on.is_none_or(|m| owner_of_mac(&m) != owner),
                        None => self
                            .key_owner(k)
                            .is_some_and(|m| !is_disputed(&m) && owner_of_mac(&m) != owner),
                    }
                })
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
        let keys: Vec<FwKey> = keys.iter().flat_map(|k| Self::held_keys(sh, k)).collect();
        for k in &keys {
            let Some(e) = sh.get(k).copied() else { continue };
            if let Some(owner) = guard {
                // A re-time that would keep the allow on longer skips an address another
                // device owns now (its move's cleanup takes the entry); one that ends it
                // sooner only narrows the device's own allow, and always goes ahead.
                let later = new_allow > e.allow_exp;
                let moved = on_its_address && later && !self.holds(owner, k);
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
            if send && (new < old || new <= now) {
                self.undercut(k);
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

    /// Replays stored allows and requests reconciliation. Returns false if replay must wait for readiness.
    pub fn replay(&self) -> bool {
        // Claim this request only once the worker can run it synchronously. A request arriving
        // during replay stays pending for another pass, even if this pass succeeds.
        self.replay_due.store(false, std::sync::atomic::Ordering::SeqCst);
        if !self.replay_allows() {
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
        use crate::bypass::{ExpandEligibility, expand_ip_allow_eligibility};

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
                if a.kind != picket_api::logs::AllowKind::Ip || a.over(now_wall) {
                    continue;
                }
                let Some(left) = u64::try_from((a.expires_at - now_wall).as_secs())
                    .ok()
                    .filter(|&s| s >= 1)
                else {
                    continue;
                };
                match expand_ip_allow_eligibility(&a.target, &self.interfaces) {
                    ExpandEligibility::Allowed(_) => {}
                    ExpandEligibility::Disallowed => continue,
                    ExpandEligibility::DeferredUncertain(_) => {
                        complete = false;
                        continue;
                    }
                }
                let allow_exp = now + left;
                let owner = owner_of(&a.device);
                let Some(mac) = crate::neighbours::parse_mac(&a.device) else {
                    continue;
                };
                let v = self.view.load();
                let nb = self.neighbours.snapshot();
                for k in crate::bypass::allow_keys(a) {
                    // Granted again on the interface the address is verified on now, only once
                    // live neighbour evidence confirms this device owns the address on that link.
                    let Some(src) = k.src else { continue };
                    let Scope::On(ingress) = self.scope_of_in(&v, &nb, src, Some(mac), None) else {
                        continue;
                    };
                    let k = FwKey {
                        ingress: Some(ingress),
                        ..k
                    };
                    let (obs, _, _) =
                        self.observe(&mut self.inflight(), src, self.key_link(&k), k.ingress, true);
                    if !matches!(obs, LinkOwner::On(m) if m == mac) {
                        continue;
                    }
                    let cur = sh.live(&k, now).map(shadow::Entry::exp).unwrap_or(0);
                    sh.upsert(k, 0, Some(allow_exp), owner, now);
                    if cur < allow_exp {
                        sh.unconfirm(&k);
                        out.ensure(&mut sh, k, allow_exp, now);
                    } else {
                        // Nothing was sent, so the reconcile after this replay compares the key:
                        // its interface's set may be new.
                        sh.mark_seeded(&k);
                    }
                }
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
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(f) = hook {
            f();
        }
    }

    #[cfg(not(test))]
    fn before_replay_lock(&self) {}

    // ------------------------------------------------------------------------------------------
    // Neighbour changes (edge-firewall.md §1)

    /// Reconciles one pair key under the shadow guard and the inflight guard (`inf`). DNS
    /// authorization is kept separately from share accounting and survives the bounded backfill
    /// table's caps. A `delete` it queues marks the flight of an answer whose `ensure` for the key
    /// awaits its ack as undercut ([`Self::undercut`]): removing the entry also clears the tag that
    /// ack would find, and the kernel ends without the entry the ack records.
    #[expect(
        clippy::too_many_arguments,
        reason = "reconciles one key under the caller's held shadow and inflight locks"
    )]
    fn reconcile_key(
        &self,
        sh: &mut Shadow,
        inf: &mut Flights,
        out: &mut Outbox<'_>,
        k: FwKey,
        mac: Mac,
        adopt: bool,
        force: bool,
    ) {
        let now = self.now_s();
        let Some(e) = sh.get(&k).copied() else {
            if force {
                inf.undercut(&k);
                out.delete(k);
            }
            return;
        };
        let owner = owner_of_mac(&mac);
        // A temporary allow alone opens anything where answers don't.
        let dns_exp = if self.closed_to_answers(&k) {
            0
        } else {
            sh.dns_exp_for(&k, &mac, now, adopt)
        };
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
            inf.undercut(&k);
            sh.remove(&k);
            out.delete(k);
        } else {
            // What stays serves only `owner` now (a move, an adoption), so that device pays for
            // it within its share, or loses it when it has no room left (edge-firewall.md §2).
            if e.owner != owner && !sh.transfer_owner(&k, owner) {
                inf.undercut(&k);
                sh.remove(&k);
                out.delete(k);
                return;
            }
            let dns_owner = (dns_exp > 0).then_some(owner);
            let allow_owner = e.allow_owner.filter(|_| allow_exp > 0);
            if (dns_exp, dns_owner, allow_exp, allow_owner)
                != (e.dns_exp, e.dns_owner, e.allow_exp, e.allow_owner)
            {
                sh.set_exps(&k, dns_exp, dns_owner, allow_exp, allow_owner, now);
            }
            if force || exp != e.exp() {
                sh.unconfirm(&k);
                // A forced re-send follows an address move or a stale ack: the kernel may hold
                // the previous owner's longer expiry even when the map's is unchanged, so it is
                // cleanup too, and a failure of it is reconciled at once.
                if force || exp < e.exp() {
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
    /// the old device's stored IP allows stop listing it. A change of one link's entry is
    /// reconciled the same way: each entry to the device its own link has the address as.
    pub fn neighbour_event(&self, ev: NeighbourEvent) {
        let (NeighbourEvent::Gained { mac: event_mac, ip }
        | NeighbourEvent::LinkChanged { mac: event_mac, ip }) = ev
        else {
            return;
        };
        if !self.needed() {
            return;
        }
        let ip = ip.to_canonical();
        let now = self.now_s();
        let mut out = Outbox::new(self);
        // The stored IP allows listing this address, found outside the shadow lock (the file can
        // hold MAX_ALLOWS records); which of them moved is decided under it, below.
        let ip_text = ip.to_string();
        let listing: Vec<crate::allows::StoredAllow> = self
            .allows
            .snapshot()
            .allows
            .iter()
            .filter(|a| {
                a.kind == picket_api::logs::AllowKind::Ip
                    && a.addresses.contains(&ip_text)
                    && crate::neighbours::parse_mac(&a.device).is_some()
            })
            .cloned()
            .collect();
        let moved_allows = {
            let mut sh = self.shadow();
            // Serialize the authoritative owner read with grants and cleanup. A new
            // owner's grant cannot land between this read and removal of old access.
            let (obs, at, _) = self.observe(&mut self.inflight(), ip, None, None, true);
            let now_mac = match obs {
                LinkOwner::On(m) => Some(m),
                LinkOwner::Elsewhere | LinkOwner::Absent => None,
            };
            let live = now_mac.is_some();
            let known = now_mac.or_else(|| self.neighbours.departed(&ip));
            let recorded = known.is_none().then(|| self.last_owner(&ip)).flatten();
            let mac = known.or(recorded).unwrap_or(event_mac);
            // A dispute is no proof of a move: it only refuses new grants ([`DISPUTED`]), and
            // the event, whose order is unknown, changes no existing access or stored allow.
            if is_disputed(&mac) {
                return;
            }
            let owner_text = crate::neighbours::format_mac(&mac);
            let nb = self.neighbours.snapshot();
            let adopt = self.record_addr_owners(ip, mac, recorded.is_none(), &nb);
            // With the address in the table, each link's device keeps what is placed on its link
            // (overlapping networks, #729): a key is reconciled to the device the table has the
            // address as on the key's link, and to the address's owner where it has none there.
            // Only the address's owner adopts unowned entries. A stored allow stays with a device
            // that still holds the address on a link.
            // A key on a link the table no longer has the address on, while it has it on another,
            // is nobody's: no device there to keep or adopt it.
            let key_mac = |k: &FwKey| match on_link(&nb, &ip, self.key_link(k).filter(|_| live)) {
                Some(on) => on,
                None => Some(mac),
            };
            let moved_allows: Vec<crate::allows::StoredAllow> = listing
                .into_iter()
                .filter(|a| a.device != owner_text && !device_holds_link(&nb, &ip, live, &a.device))
                .collect();
            let mut keys: std::collections::HashSet<FwKey> = sh.keys_from(&ip).collect();
            let mut inflight = self.inflight();
            reconcile_inflight_for_ip(
                &mut inflight,
                &mut keys,
                ip,
                mac,
                adopt,
                known.is_some(),
                at,
                &key_mac,
            );
            for k in keys {
                let force = inflight.get(&k).is_some_and(|f| f.revoked);
                match key_mac(&k) {
                    Some(on) => {
                        self.reconcile_key(&mut sh, &mut inflight, &mut out, k, on, adopt && on == mac, force)
                    }
                    None if sh.remove(&k).is_some() || force => {
                        inflight.undercut(&k);
                        out.delete(k);
                    }
                    None => {}
                }
            }
            drop(inflight);
            if live {
                self.backfill_live_owners(&mut sh, &mut out, &nb, ip, mac, event_mac, now);
            }
            moved_allows
        };
        out.finish();
        self.check_share_recovery();
        // The stored allows follow, in memory even when allows.json can't be written (retried
        // until it lands), so nothing later grants the old device's allow on this address again.
        if !moved_allows.is_empty() {
            self.allows.remove_address_held(&moved_allows, &ip_text);
        }
    }

    fn record_addr_owners(
        &self,
        ip: IpAddr,
        mac: Mac,
        may_adopt: bool,
        nb: &crate::neighbours::NeighbourMap,
    ) -> bool {
        let mut g = self.addr_owner.lock().unwrap_or_else(PoisonError::into_inner);
        for &(l, lm) in nb.links_of(&ip) {
            g.insert_on(l, ip, lm);
        }
        may_adopt && g.insert(ip, mac).is_none_or(|old| old == mac)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "backfills live owners under the caller's held shadow lock"
    )]
    fn backfill_live_owners(
        &self,
        sh: &mut Shadow,
        out: &mut Outbox<'_>,
        nb: &crate::neighbours::NeighbourMap,
        ip: IpAddr,
        mac: Mac,
        event_mac: Mac,
        now: u64,
    ) {
        let links = nb.links_of(&ip);
        if links.is_empty() || links.iter().any(|&(_, x)| x == mac) {
            self.backfill_grants(sh, out, nb, ip, mac, now);
        }
        if event_mac != mac && links.iter().any(|&(_, x)| x == event_mac) {
            self.backfill_grants(sh, out, nb, ip, event_mac, now);
        }
    }

    fn backfill_grants(
        &self,
        sh: &mut Shadow,
        out: &mut Outbox<'_>,
        nb: &crate::neighbours::NeighbourMap,
        ip: IpAddr,
        mac: Mac,
        now: u64,
    ) {
        let owner = owner_of_mac(&mac);
        let v4 = ip.is_ipv4();
        // The address follows the device's grants only on the interface it is verified on, and only
        // where answers open entries.
        let v = self.view.load();
        let Scope::On(ingress) = self.scope_of_in(&v, nb, ip, Some(mac), None) else {
            return;
        };
        if v.admits(ingress) != Some(true) {
            return;
        }
        for (set, dst, exp) in sh.grants_of(&mac, now) {
            if dst.is_ipv4() != v4 {
                continue;
            }
            let k = FwKey {
                set,
                src: Some(ip),
                dst,
                ingress: Some(ingress),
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
            // The previous owner's answer may still have its `ensure` out, and the kernel hold its
            // longer expiry although the map had no entry: the backfill is cleanup then, as a
            // forced re-send is ([`Self::reconcile_key`]).
            if self.inflight().get(&k).is_some_and(Flight::awaits_correction) {
                out.ensure_shortening(sh, k, exp, now);
            } else {
                out.ensure(sh, k, exp, now);
            }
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
        let known = self
            .addr_owner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let mut changed: HashMap<IpAddr, Mac> = map
            .by_ip
            .iter()
            .filter(|(ip, mac)| known.get(ip) != Some(*mac))
            .map(|(ip, mac)| (*ip, *mac))
            .collect();
        let sh = self.shadow();
        let now = self.now_s();
        // Each key against its own link's device, as the move handling reconciles it.
        let key_mac = |key: &FwKey, ip: &IpAddr| match on_link(map, ip, self.key_link(key)) {
            Some(on) => on,
            None => map.by_ip.get(ip).copied(),
        };
        for (key, entry) in &sh.map {
            if let Some(ip) = key.src
                && let Some(addr) = map.by_ip.get(&ip)
            {
                // A key on a link without the address is nobody's: the move handling removes it.
                let Some(mac) = &key_mac(key, &ip) else {
                    changed.insert(ip, *addr);
                    continue;
                };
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
                && let Some(addr) = map.by_ip.get(&ip)
                && (flight.revoked
                    || key_mac(key, &ip).is_none_or(|mac| flight.dns_owner != Some(owner_of_mac(&mac))))
            {
                changed.insert(ip, *addr);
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
        // Per family, which networks lack proven coverage, and why when nothing could be checked
        // (a table or the gateway's addresses can't be read): one network's gap never hides
        // behind another's redirect.
        for f in c.redirect_missing.iter().take(8) {
            let gaps: Vec<&picket_api::helper::DnsCoverage> = c
                .dns_coverage
                .iter()
                .filter(|d| &d.family == f && d.coverage == "missing")
                .take(64)
                .collect();
            let mut detail = serde_json::Map::new();
            if !gaps.is_empty() {
                detail.insert(
                    "interfaces".into(),
                    gaps.iter()
                        .map(|d| serde_json::Value::from(crate::diag::truncate(&d.interface, 32)))
                        .collect(),
                );
            }
            if let Some(why) = gaps.iter().find_map(|d| d.reason.as_deref()) {
                detail.insert("reason".into(), crate::diag::truncate(why, 160).into());
            }
            cur.push((
                condition_kind::REDIRECT_MISSING.into(),
                Some(crate::diag::truncate(f, 16)),
                (!detail.is_empty()).then_some(serde_json::Value::Object(detail)),
            ));
        }
        for f in c.unifi_conflict.iter().take(32) {
            cur.push((
                condition_kind::UNIFI_CONFLICT.into(),
                Some(crate::diag::truncate(f, 64)),
                None,
            ));
        }
        // Per interface, each family without an accepting jump and why, so one family's
        // protection is never read as both.
        for i in c.fw_layout_unknown.iter().take(64) {
            let families: serde_json::Map<String, serde_json::Value> = c
                .fw_networks
                .iter()
                .filter(|n| &n.interface == i)
                .filter_map(|n| {
                    let reason = n.reason.as_deref()?;
                    Some((
                        crate::diag::truncate(&n.family, 8),
                        crate::diag::truncate(reason, 160).into(),
                    ))
                })
                .take(2)
                .collect();
            cur.push((
                condition_kind::FW_LAYOUT_UNKNOWN.into(),
                Some(crate::diag::truncate(i, 32)),
                (!families.is_empty()).then_some(serde_json::Value::Object(families)),
            ));
        }
        for f in c.fw_catch_all.iter().take(128) {
            let key = format!(
                "{}:{}",
                crate::diag::truncate(&f.interface, 32),
                crate::diag::truncate(&f.family, 8)
            );
            cur.push((
                condition_kind::FW_CATCH_ALL.into(),
                Some(key),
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
        let recent = self
            .full_event
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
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
                    self.status_changed.notify_one();
                }
            }
            kind::SET_FULL => {
                if let Ok(s) = f.parse_data::<SetFull>()
                    && let Some(id) = SetId::from_name(&s.set)
                {
                    self.full_event
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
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
                    ("since_verified_ms", r.since_verified_ms.into()),
                ]);
                ff.insert(
                    "recreated_sets".into(),
                    recreated.iter().map(|s| s.name()).collect::<Vec<_>>().into(),
                );
                self.logs.event(event_kind::RULES_REPAIRED, ff);
                if recreated.is_empty() {
                    return;
                }
                {
                    let mut caps = self.set_capacity();
                    for s in &recreated {
                        caps[s.index()].blocked = false;
                        caps[s.index()].low_blocked_used = None;
                        caps[s.index()].recovered_at_used = None;
                    }
                }
                self.resend_recreated(&recreated);
                // A connected helper that returned `no_set` and then recreated the timed set
                // without reconnecting does not restore rolled-back deferred allow grants via
                // `send_bulk`; wake deferred retries once here.
                if self.helper_grant_ready() {
                    self.bump_helper_ready();
                }
            }
            _ => {}
        }
    }

    /// Sends every live key of sets the helper made anew, empty. Each counts as absent until its
    /// own re-send is acked; the re-send takes the key's expiry when its chunk goes out
    /// ([`Self::send_bulk`]).
    fn resend_recreated(self: &Arc<Self>, recreated: &[SetId]) {
        let ops: Vec<BulkOp> = {
            let mut sh = self.shadow();
            let now = self.now_s();
            let mut v = Vec::new();
            for s in recreated {
                // Under the map's lock, as an ack is taken ([`Self::complete`]): an
                // `ensure` queued before this may have gone into the set that is gone.
                self.repairs[s.index()].fetch_add(1, Relaxed);
                for (k, _) in sh.live_keys(*s, now) {
                    sh.unconfirm(&k);
                    v.push(BulkOp::Ensure(k));
                }
            }
            v
        };
        if ops.is_empty() {
            return;
        }
        let me = Arc::clone(self);
        tokio::spawn(async move {
            let n = ops.len();
            let failed = me.send_bulk(ops).await;
            if failed > 0 {
                // Those stay unconfirmed: answers send them again and wait.
                tracing::warn!("re-sending a recreated firewall set: {failed} of {n} entries not acked");
            }
        });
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
                        && (set.is_pair() == e.ingress.is_some())
                        && e.src.as_ref().is_none_or(fam_ok);
                    if ok && out.len() < 4 * sets::MAXELEM as usize {
                        out.push((
                            FwKey {
                                set,
                                src: e.src.map(|s| s.to_canonical()),
                                dst: e.dst.to_canonical(),
                                ingress: e.ingress,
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

    /// Seeds the shadow map from a dump.
    async fn seed(self: &Arc<Self>, c: &mut Conn) -> Result<(), ConnError> {
        let cap = self.view.load().cap_s.max(1);
        let mut all = Vec::new();
        for s in SetId::ALL {
            all.push((s, self.dump_set(c, s).await?));
        }
        let now = self.now_s();
        let mut sh = self.shadow();
        // Under the lock: an allow that ends, or an address that moves, after this closes its entry.
        let nb = self.neighbours.snapshot();
        let allowed = self.seeded_ip_allows();
        for (_, entries) in all {
            for (k, t) in entries {
                self.seed_entry(&mut sh, &nb, &allowed, k, t, now, cap);
            }
        }
        Ok(())
    }

    /// The devices whose stored IP allows list each key.
    fn seeded_ip_allows(&self) -> HashMap<FwKey, SeededAllow> {
        let stored = self.allows.snapshot();
        let mut allowed: HashMap<FwKey, SeededAllow> = HashMap::new();
        for c in &stored.closing {
            if let Some(k) = crate::bypass::allow_key(c.src, c.dst) {
                allowed.entry(k).or_default().ended = true;
            }
        }
        for a in stored
            .allows
            .iter()
            .filter(|a| a.kind == picket_api::logs::AllowKind::Ip)
        {
            let owner = owner_of(&a.device);
            for k in crate::bypass::allow_keys(a) {
                let owners = &mut allowed.entry(k).or_default().owners;
                if !owners.contains(&owner) {
                    owners.push(owner);
                }
            }
        }
        allowed
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "seeds one dumped entry under the caller's held shadow lock and snapshots"
    )]
    fn seed_entry(
        &self,
        sh: &mut Shadow,
        nb: &crate::neighbours::NeighbourMap,
        allowed: &HashMap<FwKey, SeededAllow>,
        k: FwKey,
        t: u32,
        now: u64,
        cap: u64,
    ) {
        if t == 0 || sh.live(&k, now).is_some() {
            // Permanent entries (not Picket's; reconcile deletes them) and keys already acked
            // while the dump was in flight are skipped.
            return;
        }
        let exp = now + u64::from(t).min(cap);
        let has_link_info = k
            .src
            .is_some_and(|src| k.ingress.is_some() && !nb.links_of(&src).is_empty());
        let mac = k.src.and_then(|src| {
            if has_link_info {
                nb.mac_on(self.key_link(&k)?, &src)
            } else {
                nb.by_ip.get(&src).copied()
            }
        });
        // An entry a stored IP allow lists is attributed to that allow when ownership on the
        // entry's own interface matches the allow's device, or when a single allow owner matches
        // the address pair and no neighbour/link evidence contradicts it. Where ownership is
        // ambiguous or contradicted, the entry isn't seeded and the reconcile right after deletes
        // it: kept as an answer's, it would become a DNS grant of whichever device has the address
        // now. An answer or the allow's replay opens it again for the device it belongs to.
        // Matched IP allows are seeded with `dns_exp = 0` (conservative closure when the allow
        // ends; the next qualifying DNS query restores it).
        if k.src.is_some() && self.allows.unknown() {
            // Any device's allow may have opened it. It goes the same way.
            return;
        }
        if let Some(allow) = allowed.get(&k.unscoped()) {
            if let Some(owner) = match_seeded_allow_owner(allow, mac, has_link_info) {
                sh.upsert(k, 0, Some(exp), owner, now);
                sh.mark_seeded(&k);
            }
            return;
        }
        if let Some(m) = mac {
            let owner = owner_of_mac(&m);
            sh.grant(m, k.set, k.dst, exp);
            sh.upsert_dns(k, exp, owner, Some(owner), now);
            sh.mark_seeded(&k);
            return;
        }
        seed_unowned_dns(sh, k, exp, now);
    }

    /// One reconcile pass over the four timed sets.
    async fn reconcile(self: &Arc<Self>, c: &mut Conn) -> Result<(), ConnError> {
        let asked = self.reconcile_asked.load(Relaxed);
        let start = self.now_s();
        let stored = self.allows.snapshot();
        // An `ensure` still on its way could open again, after the dump, what an allow that has ended had
        // opened.
        let settles = (stored.unknown || !stored.closing.is_empty()) && Arc::strong_count(&self.queued) == 1;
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
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .copied()
            .collect();
        let mut open = None;
        let d = {
            let mut sh = self.shadow();
            let d = reconcile_diff(&sh, &kernel, now, start, &inflight);
            if settles {
                open = Some(unaccounted(&sh, &kernel, now, start, &inflight, &d));
            }
            // The kernel lacks these, or holds them for less, until the re-send below is
            // acked: answers meanwhile send their own `ensure` and wait for it.
            for k in &d.short {
                sh.unconfirm(k);
            }
            self.prune_locked(&mut sh, now);
            d
        };
        if let Some(open) = open {
            self.allows.spawn_settle(stored, open);
        }
        self.check_share_recovery();
        // The ops carry no expiry: each takes the key's when its chunk goes out, preserving
        // shortening intent so expired reconcile shortenings convert to deletes.
        let mut ops: Vec<BulkOp> = d.deletes.iter().copied().map(BulkOp::Delete).collect();
        ops.extend(
            d.shortenings
                .iter()
                .map(|&(key, max_exp)| BulkOp::Shorten { key, max_exp }),
        );
        ops.extend(d.short.iter().copied().map(BulkOp::Ensure));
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
        let reconcile_sets: Vec<picket_api::helper::SetStatus> = {
            let caps = self.set_capacity();
            kernel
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
        self.note_fill(&reconcile_sets);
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
        let Some(mut rx) = self.ctl_rx.lock().unwrap_or_else(PoisonError::into_inner).take() else {
            std::future::pending::<()>().await;
            return Ok(());
        };
        let mut backoff = self.tuning.reconnect.0;
        loop {
            self.wait_needed_emptying().await;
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
            match self.session(&mut c, &mut rx, &mut backoff).await {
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
                    self.status_changed.notify_one();
                    self.note_reachable(false);
                }
            }
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(self.tuning.reconnect.1);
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

    /// One control session, until it ends. A compatible `hello` resets `backoff`, the wait
    /// before the next connection.
    async fn session(
        self: &Arc<Self>,
        c: &mut Conn,
        rx: &mut mpsc::Receiver<CtlReq>,
        backoff: &mut Duration,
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
        *backoff = self.tuning.reconnect.0;
        self.state.store(Arc::new(HelperState {
            connected: true,
            rules_ok: false,
            apply_error: Some("waiting for the firewall policy".into()),
            conditions: hello.conditions.clone(),
            local_dst: LocalNets::default(),
            pid: c.pid,
            helper_version: crate::diag::truncate(&hello.helper_version, 64),
        }));
        self.note_reachable(true);
        self.apply_conditions(&hello.conditions);
        self.status_changed.notify_one();
        self.note_fill(&hello.sets);
        if self.seeded.load(Relaxed) {
            // A reconnect: ops may have failed meanwhile, and a `rules_repaired` sent while
            // disconnected is lost; the reconcile finds and fixes both.
            self.reconcile_soon();
            if self.helper_grant_ready() {
                self.bump_helper_ready();
            }
        } else {
            self.seed(c).await?;
            // Without waiting for an `apply`, which needs the networks resolved.
            self.close_answers();
            self.seeded.store(true, std::sync::atomic::Ordering::Release);
            self.seed_done.notify_waiters();
            // Hand startup replay to `Bypass::run_rechecks` once the clock is synchronised so it
            // is serialized with allow changes and waits for ready policy and complete inventory.
            let me = Arc::clone(self);
            tokio::spawn(async move {
                while !me.clock.synced() {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
                me.request_replay();
                me.reconcile_soon();
            });
            if self.helper_grant_ready() {
                self.bump_helper_ready();
            }
            self.reconcile_soon();
        }
        let mut applied = false;
        let mut had_apply = false;
        let mut applied_req: Option<ApplyRequest> = None;
        let mut applied_seq = 0u64;
        let mut retry_at = None;
        // The interfaces the helper protects by this session's last `apply`.
        let mut protected: BTreeSet<String> = BTreeSet::new();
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
            let apply_seq = self.apply_seq.load(std::sync::atomic::Ordering::Acquire);
            let v = self.view.load_full();
            if v.active && !v.unresolved && !applied && retry_at.is_none() && !self.releasing.load(Relaxed) {
                let r: ApplyResponse = c
                    .request(kind::APPLY, &v.apply, self.tuning.apply_timeout, &mut on_event)
                    .await?;
                applied_seq = apply_seq;
                let latest = self.view.load_full();
                let superseded = self.releasing.load(Relaxed)
                    || !latest.active
                    || latest.unresolved
                    || latest.apply != v.apply;
                if r.ok {
                    applied_req = Some(v.apply.clone());
                    self.apply_conditions(&r.conditions);
                    self.finish_applied_policy(&v, &mut protected, had_apply);
                    had_apply = true;
                    if self.pair_sets_gone.swap(false, Relaxed) {
                        self.resend_recreated(&[SetId::P4, SetId::P6]);
                    }
                }
                if superseded {
                    applied = false;
                    retry_at = None;
                    self.state.rcu(|cur| {
                        let mut st = HelperState::clone(cur);
                        st.rules_ok = false;
                        st.apply_error = Some("waiting for the firewall policy".into());
                        st
                    });
                    self.status_changed.notify_one();
                    continue;
                }
                // The control session is still usable when a set reset fails.
                // Keep servicing status while waiting to retry the current policy.
                applied = r.ok;
                if !applied {
                    retry_at = Some(tokio::time::Instant::now() + Duration::from_secs(1));
                }
                self.state.rcu(|cur| {
                    let mut st = HelperState::clone(cur);
                    st.rules_ok = r.ok && r.rules_ok;
                    st.apply_error =
                        (!r.ok).then(|| format!("firewall policy pending: {}", r.pending.join(", ")));
                    st
                });
                self.status_changed.notify_one();
            }
            tokio::select! {
                req = rx.recv() => {
                    let Some(req) = req else { return Ok(()) };
                    if req.kind == kind::APPLY {
                        if req.reply.is_closed() {
                            // Given up while it was queued: sent now, it would remove the running
                            // rules, which may have gone out again already ([`ReleaseHold`]). One
                            // given up from here on is followed by them. (`status` is still sent:
                            // its answer updates more than its caller.)
                            continue;
                        }
                        // Only `prepare` sends one here, and always the empty one. Whatever the
                        // answer, the helper may have taken it: one it is slow over ends in an error.
                        protected.clear();
                        self.pair_sets_gone.store(true, Relaxed);
                    }
                    let r: Result<serde_json::Value, ConnError> =
                        c.request(req.kind, &req.data, req.timeout, &mut on_event).await;
                    let io = matches!(r, Err(ConnError::Io(_)));
                    let mut fw = None;
                    if let Ok(val) = &r {
                        match req.kind {
                            kind::APPLY => {
                                if let Ok(a) = serde_json::from_value::<ApplyResponse>(val.clone())
                                    && a.ok
                                {
                                    self.apply_conditions(&a.conditions);
                                    self.status_changed.notify_one();
                                }
                            }
                            kind::STATUS => {
                                if let Ok(s) = serde_json::from_value::<StatusResponse>(val.clone()) {
                                    let rj = self.rejects.fetch_add(s.rejects, Relaxed) + s.rejects;
                                    let mrj = self.mon_rejects.fetch_add(s.mon_rejects, Relaxed) + s.mon_rejects;
                                    let latest = self.view.load_full();
                                    let policy_current = applied_req
                                        .as_ref()
                                        .is_some_and(|a| *a == latest.apply)
                                        && latest.active
                                        && !latest.unresolved
                                        && !self.releasing.load(Relaxed);
                                    self.apply_conditions(&s.conditions);
                                    self.note_fill(&s.sets);
                                    self.state.rcu(|cur| {
                                        let mut st2 = HelperState::clone(cur);
                                        st2.rules_ok =
                                            policy_current && st2.apply_error.is_none() && s.rules_ok;
                                        st2
                                    });
                                    fw = Some(FwStats {
                                        sets: s
                                            .sets
                                            .iter()
                                            .map(|x| {
                                                (
                                                    x.name.clone(),
                                                    FwSetStats {
                                                        entries: x.entries,
                                                        max: x.max,
                                                    },
                                                )
                                            })
                                            .collect(),
                                        rejects: rj,
                                        mon_rejects: mrj,
                                    });
                                }
                            }
                            _ => {}
                        }
                    }
                    let reply = r.map(|raw| CtlOut { raw, fw });
                    #[expect(clippy::let_underscore_must_use, reason = "best-effort channel send; receiver may have dropped")]
                    let _ = req.reply.send(reply.clone());
                    if io {
                        return reply.map(|_| ());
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
                _ = self.apply_now.notified() => {
                    if self.apply_seq.load(std::sync::atomic::Ordering::Acquire) != applied_seq {
                        retry_at = None;
                        applied = false;
                    }
                }
                _ = tokio::time::sleep_until(retry_at.unwrap_or_else(tokio::time::Instant::now)), if retry_at.is_some() => {
                    retry_at = None;
                }
                _ = &mut wake => {}
            }
        }
    }

    /// The fast connection: coalesced `ensure` and `delete` batches, each op completed in
    /// [`Self::complete`]. It says `hello` first (without events) and is used only once the
    /// protocol version matches (edge-firewall.md §4).
    pub async fn run_fast(self: Arc<Self>) -> anyhow::Result<()> {
        let Some(mut rx) = self.fast_rx.lock().unwrap_or_else(PoisonError::into_inner).take() else {
            std::future::pending::<()>().await;
            return Ok(());
        };
        let mut held: VecDeque<Op> = VecDeque::new();
        let mut backoff = self.tuning.reconnect.0;
        // Ops failed since the last connection: the reconcile after a reconnect fixes them.
        let mut lost = false;
        // When a reconcile was last asked for on account of ops the full queue refused, or of
        // cleanup the helper failed.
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
                            self.fast_up.store(true, std::sync::atomic::Ordering::Release);
                            // Both connections work again. The control session says so only when
                            // it connects, which it doesn't do again if only this one failed.
                            if self.state.load().connected {
                                self.note_reachable(true);
                            }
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
                        // The queue has drained: what it refused while full, and cleanup the
                        // helper failed, is compared now, or once the last such reconcile is
                        // `drop_reconcile_every` old.
                        let due = drop_reconcile.map(|at| at + self.tuning.drop_reconcile_every);
                        let wait = (self.dropped.load(Relaxed) || self.compare_due.load(Relaxed))
                            && due.is_some_and(|d| d > tokio::time::Instant::now());
                        if !wait {
                            let refused = self.dropped.swap(false, Relaxed);
                            if self.compare_due.swap(false, Relaxed) || refused {
                                drop_reconcile = Some(tokio::time::Instant::now());
                                self.reconcile_soon();
                            }
                            // Only a drained queue has room for what it refused.
                            if refused {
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
                            () = self.dropped_now.notified() => continue,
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
                            self.complete(op, &res);
                        }
                    }
                    Err(ConnError::Helper { code, .. }) => {
                        for op in batch {
                            self.complete(op, &OpResult::Failed(code.clone()));
                        }
                    }
                    Err(e) => {
                        self.fast_up.store(false, std::sync::atomic::Ordering::Release);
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

    /// Rebases queued `Ensure` ops at dispatch time:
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
            self.complete(op, &OpResult::Unreachable);
            n += 1;
        }
        while let Ok(op) = rx.try_recv() {
            self.complete(op, &OpResult::Unreachable);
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
        self.prune_locked(&mut self.shadow(), now);
        self.check_share_recovery();
    }

    /// [`Self::prune`] under the shadow lock. An entry whose key has an answer's `ensure` out
    /// stays until its ack: an op queued behind that `ensure` (an IP allow's, a re-send) left its
    /// tag on the entry, and the ack must still find it to follow with a correction.
    fn prune_locked(&self, sh: &mut Shadow, now: u64) {
        let inf = self.inflight();
        sh.prune(now.saturating_sub(RECONCILE_SLACK), |k| inf.contains_key(k));
    }

    /// The heartbeat's helper fields: `status` (rejects growth, set fill, conditions), applied
    /// in control-session order before this returns.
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
        let fw = r.ok().and_then(|out| out.fw);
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
    deletes: Vec<FwKey>,
    /// The keys counted in `missing`.
    short: Vec<FwKey>,
    /// The keys counted in `longer`, with their shadow expiry when diffed (shortenings).
    shortenings: Vec<(FwKey, u64)>,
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
                        d.shortenings.push((*k, e.exp()));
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
                d.short.push(k);
            }
        }
    }
    d
}

/// The per-device entries of the kernel that the map doesn't hold as an answer's alone, by address pair:
/// what an allow that has ended opened may be among them. The map lets that go a little after the store.
fn unaccounted(
    sh: &Shadow,
    kernel: &[(SetId, Vec<(FwKey, u32)>)],
    now: u64,
    start: u64,
    inflight: &std::collections::HashSet<FwKey>,
    d: &Diff,
) -> std::collections::HashSet<crate::allows::Pair> {
    let longer: std::collections::HashSet<&FwKey> = d.shortenings.iter().map(|(k, _)| k).collect();
    let held = |k: &FwKey| {
        !longer.contains(k)
            && sh
                .live(k, now)
                .is_some_and(|e| e.allow_exp <= now && u64::from(e.changed) < start)
    };
    let dumped = kernel.iter().flat_map(|(_, entries)| entries).map(|(k, _)| k);
    // One in flight may reach the kernel after the dump.
    dumped
        .filter(|k| !held(k))
        .chain(inflight)
        .filter_map(|k| Some((k.src?, k.dst)))
        .collect()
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
    fn network_firewall(
        &self,
        network: Option<&str>,
        src: IpAddr,
        mac: Option<Mac>,
        ingress: Option<u32>,
        cfg: &EdgeConfig,
    ) -> picket_api::edge_config::NetworkFirewall {
        let grace_s = cfg.firewall.grace_s;
        if let Some(id) = network {
            return match cfg.unifi.networks.iter().find(|n| n.network == id) {
                Some(n) if n.destination != FwMode::Off => n.firewall(grace_s),
                _ => picket_api::edge_config::NetworkFirewall {
                    add_entries: false,
                    grace_s,
                    ..Default::default()
                },
            };
        }
        let v = self.0.view.load();
        match self.0.scope_of(&v, src, mac, ingress) {
            Scope::On(iface) => v.iface_policies.get(iface.as_str()).copied().unwrap_or(
                picket_api::edge_config::NetworkFirewall {
                    add_entries: false,
                    grace_s,
                    ..Default::default()
                },
            ),
            Scope::Unprotected | Scope::Ambiguous => picket_api::edge_config::NetworkFirewall {
                add_entries: false,
                grace_s,
                ..Default::default()
            },
        }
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
        {
            let _publish = self.0.publishing();
            self.0.view.store(Arc::new(v));
        }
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

/// Whether the helper took an `apply` with no interfaces, saved it and removed its rules.
fn check_emptied(r: &ApplyResponse) -> Result<(), String> {
    if !r.ok {
        return Err("the helper didn't take the apply with no interfaces".into());
    }
    if r.pending.iter().any(|p| p == "persist") {
        return Err("the helper didn't save the empty firewall policy".into());
    }
    if !r.rules_ok && !r.conditions.helper_disabled {
        return Err(format!(
            "the helper didn't finish removing the firewall rules: {}",
            r.pending.join(", ")
        ));
    }
    Ok(())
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
    use picket_api::edge_config::NetworkFirewall as ProfileFirewall;

    mod acks;
    mod allow_overlap;
    mod cleanup;
    mod confirm;
    mod ingress;
    mod move_overlap;
    mod sequences;

    #[test]
    fn helper_conditions_name_each_family_and_network_without_coverage() {
        use picket_api::helper::{DnsCoverage, FwNetwork};
        let (c, _rx, _d) = confirm::manual();
        let fw = |family: &str, reason: Option<&str>| FwNetwork {
            interface: "br0".into(),
            family: family.into(),
            state: if reason.is_some() { "unavailable" } else { "active" }.into(),
            reason: reason.map(str::to_string),
            ..Default::default()
        };
        let dns = |interface: &str, family: &str, coverage: &str| DnsCoverage {
            interface: interface.into(),
            family: family.into(),
            coverage: coverage.into(),
            listener: None,
            conntrack_pending: false,
            reason: None,
        };
        c.apply_conditions(&HelperConditions {
            redirect_missing: vec!["ipv6".into()],
            fw_layout_unknown: vec!["br0".into()],
            fw_networks: vec![
                fw("ipv4", None),
                fw("ipv6", Some("a RETURN rule below the block in X")),
            ],
            dns_coverage: vec![
                dns("br0", "ipv4", "redirect"),
                dns("br10", "ipv4", "redirect"),
                dns("br0", "ipv6", "redirect"),
                dns("br10", "ipv6", "missing"),
            ],
            ..Default::default()
        });
        let snap = c.conditions.snapshot();
        let detail = |kind: &str, key: &str| {
            snap.iter()
                .find(|x| x.kind == kind && x.key.as_deref() == Some(key))
                .and_then(|x| x.detail.clone())
        };
        // Only IPv6 lacks an accepting jump on br0: IPv4's protection is not reported as both.
        assert_eq!(
            detail(condition_kind::FW_LAYOUT_UNKNOWN, "br0"),
            Some(serde_json::json!({ "ipv6": "a RETURN rule below the block in X" }))
        );
        // Only br10 lacks IPv6 DNS coverage, and IPv4 is not reported at all.
        assert_eq!(
            detail(condition_kind::REDIRECT_MISSING, "ipv6"),
            Some(serde_json::json!({ "interfaces": ["br10"] }))
        );
        assert!(
            !c.conditions
                .is_set(condition_kind::REDIRECT_MISSING, Some("ipv4"))
        );

        // A family whose tables can't be read: every network unavailable and unverified, with why.
        let why = "the ipv4 filter table can't be read (exec_timeout)";
        let nat = "the ipv4 nat table can't be read (exec_timeout)";
        let mut v4 = fw("ipv4", Some(why));
        v4.interface = "br10".into();
        c.apply_conditions(&HelperConditions {
            redirect_missing: vec!["ipv4".into()],
            fw_layout_unknown: vec!["br10".into()],
            fw_networks: vec![v4, fw("ipv6", None)],
            dns_coverage: vec![
                DnsCoverage {
                    reason: Some(nat.into()),
                    ..dns("br0", "ipv4", "missing")
                },
                dns("br0", "ipv6", "redirect"),
            ],
            ..Default::default()
        });
        let snap = c.conditions.snapshot();
        let detail = |kind: &str, key: &str| {
            snap.iter()
                .find(|x| x.kind == kind && x.key.as_deref() == Some(key))
                .and_then(|x| x.detail.clone())
        };
        assert_eq!(
            detail(condition_kind::REDIRECT_MISSING, "ipv4"),
            Some(serde_json::json!({ "interfaces": ["br0"], "reason": nat }))
        );
        assert_eq!(
            detail(condition_kind::FW_LAYOUT_UNKNOWN, "br10"),
            Some(serde_json::json!({ "ipv4": why }))
        );
        // Recovered: the earlier family's alerts clear.
        assert!(
            !c.conditions
                .is_set(condition_kind::REDIRECT_MISSING, Some("ipv6"))
        );
        assert!(
            !c.conditions
                .is_set(condition_kind::FW_LAYOUT_UNKNOWN, Some("br0"))
        );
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
        /// Close the connection the next ensure comes on instead of answering it.
        drop_ensure: bool,
        dumps: usize,
        /// `dump`s held by `pause_dump` so far.
        dumps_held: usize,
        /// Every `apply`, in the order the helper got them.
        applies: Vec<ApplyRequest>,
        /// Hold the next `apply`'s response until notified (it is recorded first).
        pause_apply: Option<Arc<Notify>>,
        /// An `apply` without interfaces is answered `ok: false`.
        refuse_empty_apply: bool,
        refuse_policy: bool,
        /// Connections that ended.
        closed: usize,
        /// Connections that said `hello` with events.
        events: Vec<mpsc::UnboundedSender<Frame>>,
        /// Set fill entries reported by `hello` and `status` (empty: omit).
        status_sets: Vec<picket_api::helper::SetStatus>,
        /// UniFi's local networks reported by `hello`, `apply` and `status` conditions.
        local_dst: Vec<picket_api::helper::LocalDst>,
        /// Optional queued custom `apply` responses (popped in order before default response).
        apply_responses: VecDeque<picket_api::helper::ApplyResponse>,
        /// Optional frame written directly before the next `apply` response (same wire order).
        before_apply_reply: Option<Frame>,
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
                                serde_json::json!({
                                    "proto_version": proto,
                                    "rules_ok": true,
                                    "helper_version": "0.0.9",
                                    "sets": g.status_sets,
                                    "conditions": {"local_dst": g.local_dst},
                                })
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
                                let (pause, ok, local, custom, before) = {
                                    let mut g = st.lock().unwrap();
                                    let ok = !(g.refuse_policy
                                        || (g.refuse_empty_apply && r.interfaces.is_empty()));
                                    g.applies.push(r);
                                    (
                                        g.pause_apply.take(),
                                        ok,
                                        g.local_dst.clone(),
                                        g.apply_responses.pop_front(),
                                        g.before_apply_reply.take(),
                                    )
                                };
                                if let Some(p) = pause {
                                    p.notified().await;
                                }
                                if let Some(pre) = before
                                    && io
                                        .send(Bytes::from(serde_json::to_vec(&pre).unwrap()))
                                        .await
                                        .is_err()
                                {
                                    break;
                                }
                                if let Some(resp) = custom {
                                    serde_json::to_value(resp).unwrap()
                                } else {
                                    serde_json::json!({"ok": ok, "pending": if ok { vec![] } else { vec!["reset:test"] }, "rules_ok": true, "conditions": {"local_dst": local}})
                                }
                            }
                            kind::STATUS => {
                                let (sets, local) = {
                                    let g = st.lock().unwrap();
                                    (g.status_sets.clone(), g.local_dst.clone())
                                };
                                serde_json::json!({
                                    "rules_ok": true,
                                    "rejects": 2,
                                    "sets": sets,
                                    "conditions": {"local_dst": local},
                                })
                            }
                            kind::ENSURE | kind::DELETE => {
                                if f.kind == kind::ENSURE
                                    && std::mem::take(&mut st.lock().unwrap().drop_ensure)
                                {
                                    return;
                                }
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
        let dir = tempfile::tempdir_in(picket_api::socket_test_base()).unwrap();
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

    /// A firewall set that is nearly full is reported from 80 % on until it is below 75 %, each set by its own.
    #[tokio::test]
    async fn a_nearly_full_set_is_reported_until_there_is_room() {
        let c = client(std::path::Path::new("/nonexistent/helper.sock"));
        let report = |name: &str, entries: u64| {
            c.note_fill_for_test(&[picket_api::helper::SetStatus {
                name: name.into(),
                entries,
                max: 1000,
            }]);
            ["picket4", "picket6"].map(|s| c.conditions.is_set(condition_kind::FW_SET_FULL, Some(s)))
        };
        assert_eq!(report("picket4", 799), [false, false]);
        assert_eq!(report("picket4", 800), [true, false]);
        assert_eq!(report("picket4", 750), [true, false]);
        assert_eq!(report("picket4", 749), [false, false]);
        assert_eq!(report("picket6", 1000), [false, true]);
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
            "unifi": {"networks": [{"network": "lan", "destination": "enforce"}]},
            "firewall": {"ack_wait_ms": ack_wait_ms},
        }))
        .unwrap()
    }

    /// `br0` holding `lan`'s gateway (`192.168.1.1/24`).
    fn br0_table() -> crate::dns::interfaces::Table {
        crate::dns::interfaces::Table {
            names: [(2, Arc::from("br0"))].into_iter().collect(),
            addrs: [("192.168.1.1".parse().unwrap(), 2)].into_iter().collect(),
            nets: vec![("192.168.1.0/24".parse().unwrap(), 2)],
            ..Default::default()
        }
    }

    /// An assignment with `lan` on `192.168.1.1/24`.
    fn lan_assignments() -> Assignments {
        let all = Assignments::default();
        all.store(Some(crate::assignment::Held {
            lease: Default::default(),
            assignment: Arc::new(picket_api::unifi::Assignment {
                networks: vec![picket_api::unifi::NetworkAssignment {
                    id: "lan".into(),
                    subnets: vec!["192.168.1.1/24".into()],
                    ..Default::default()
                }],
                ..Default::default()
            }),
            paired: Default::default(),
            boot_expires: None,
        }));
        all
    }

    fn lan_ingress(cfg: &EdgeConfig) -> crate::network_dns::Ingress {
        let a = lan_assignments();
        let held = a.held();
        crate::network_dns::ingress(cfg, held.as_ref().map(|h| h.assignment.as_ref()), &br0_table())
    }

    /// Activates `cfg` with `br0` holding `lan`.
    fn activate_br0(c: &FwClient, cfg: &EdgeConfig) {
        c.interfaces.set(br0_table());
        c.config_active(cfg, &lan_assignments());
    }

    async fn ensure(c: &FwClient, fw: &ProfileFirewall, dst: &str, ttl: u32) -> FwOutcome {
        let dev = DeviceKey::Addr("192.168.1.10".parse().unwrap());
        let addrs = [FwAddr {
            ip: dst.parse().unwrap(),
            client_ttl: ttl,
        }];
        c.ensure(&FwRequest {
            client: "192.168.1.10".parse().unwrap(),
            ingress: None,
            device: &dev,
            profile: "p",
            firewall: fw,
            addrs: &addrs,
            ttl_cap: None,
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
            ingress: None,
            device: &device,
            profile: "p",
            firewall: &firewall,
            addrs: &addrs,
            ttl_cap: None,
        })
        .await
    }

    /// #2518: a device that asks for an IPv6 address over IPv4 before the neighbour table has any
    /// IPv6 address of it reaches the answer once it has one, and no other device does.
    #[tokio::test]
    async fn a_devices_first_ipv6_address_gets_the_answers_given_before_it() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b) = ([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]);
        let v4: IpAddr = "192.168.1.50".parse().unwrap();
        let (a6, b6): (IpAddr, IpAddr) = (
            "2001:db8:1::50".parse().unwrap(),
            "2001:db8:1::51".parse().unwrap(),
        );
        let dst: IpAddr = "2001:db8:ff::1".parse().unwrap();
        c.neighbours.replace(&[(v4, a)]);
        let out = ensure_mac(&c, v4, a, dst, 300).await;
        assert_eq!(out.refusal, None, "{out:?}");
        let key = |src| FwKey {
            set: SetId::P6,
            src: Some(src),
            dst,
            ingress: IfName::new("br0"),
        };
        for (mac, ip) in [(b, b6), (a, a6)] {
            c.neighbours.replace(&[(v4, a), (ip, mac)]);
            c.neighbour_event(NeighbourEvent::Gained { mac, ip });
        }
        assert!(c.live_exp(&key(a6)).is_some(), "backfilled");
        assert!(c.live_exp(&key(b6)).is_none(), "another device's address");
        assert!(until(Duration::from_secs(3), || !ops_on(&f, &key(a6)).is_empty()).await);
    }

    /// An answer with many addresses for a device with many takes only a part of the queue to the helper: the
    /// device's asking address gets every entry, and its others share the rest.
    #[tokio::test]
    async fn one_answer_leaves_room_in_the_queue_however_many_addresses_its_device_has() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        // Thousands of acks can take a busy machine longer than `ready` allows.
        c.prepare(&cfg(5000)).await.unwrap();
        activate_br0(&c, &cfg(5000));
        let mac = [0x02, 0, 0, 0, 0, 1];
        let own = |i: u32| {
            IpAddr::from(std::net::Ipv6Addr::from(
                (0x2001_0db8_0001_u128 << 80) | u128::from(i),
            ))
        };
        let far = |i: u32| {
            IpAddr::from(std::net::Ipv6Addr::from(
                (0x2001_0db8_00ff_u128 << 80) | u128::from(i),
            ))
        };
        let table: Vec<_> = (1..=1000).map(|i| (own(i), mac)).collect();
        c.neighbours.replace(&table);
        let device = DeviceKey::Mac(mac);
        let firewall = ProfileFirewall::default();
        // The address that asks comes last in the table.
        let ask = async |addrs: Vec<FwAddr>| {
            c.ensure(&FwRequest {
                client: own(1000),
                ingress: None,
                device: &device,
                profile: "p",
                firewall: &firewall,
                addrs: &addrs,
                ttl_cap: None,
            })
            .await
        };
        let addrs = |from: u32, n: u32| {
            (from..from + n)
                .map(|i| FwAddr {
                    ip: far(i),
                    client_ttl: 300,
                })
                .collect()
        };
        let key = |src, dst| FwKey {
            set: SetId::P6,
            src: Some(src),
            dst,
            ingress: IfName::new("br0"),
        };
        let out = ask(addrs(0, 256)).await;
        let added = usize::try_from(out.added).unwrap();
        assert_eq!(out.refusal, None, "{out:?}");
        assert!((0..256).all(|i| c.live_exp(&key(own(1000), far(i))).is_some()));
        assert_eq!(added, 256 + OTHERS_ENTRIES);
        // An answer as they usually are opens for every address of the device.
        let out = ask(addrs(1000, 4)).await;
        assert_eq!(out.added, 4 * 1000);
        assert_eq!(c.dropped_ops.load(Relaxed), 0);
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
                undercut: false,
            },
            None,
            false,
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
            modes: [("br0".to_string(), FwMode::Enforce)].into_iter().collect(),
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
            modes: [("br0".to_string(), FwMode::Enforce)].into_iter().collect(),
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
                ingress: None,
                device: &device,
                profile: "p",
                firewall: &firewall,
                addrs: &addrs,
                ttl_cap: None,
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
                ingress: None,
                device: &device,
                profile: "p",
                firewall: &firewall,
                addrs: &addrs,
                ttl_cap: None,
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
                    ingress: k.ingress,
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
                undercut: false,
            },
            None,
            false,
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
                        ingress: k.ingress,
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
                    ingress: None,
                    device: &device,
                    profile: "p",
                    firewall: &firewall,
                    addrs: &addrs,
                    ttl_cap: None,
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
                .short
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
        activate_br0(&c, &cfg(1000));
        let fw = ProfileFirewall::default();
        let o = ensure(&c, &fw, "1.1.1.1", 300).await;
        assert_eq!((o.added, o.late, o.servfail()), (1, false, false));
        let k = FwKey {
            set: SetId::P4,
            ingress: IfName::new("br0"),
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
    async fn temp_allow_ttl_cap_limits_grace_and_keeps_confirm_second() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        c.prepare(&cfg(1000)).await.unwrap();
        activate_br0(&c, &cfg(1000));
        let client_ip: IpAddr = "192.168.1.10".parse().unwrap();
        let dev = DeviceKey::Mac([0x02, 0, 0, 0, 0, 0x10]);
        let fw = ProfileFirewall::default(); // grace_s = 120, confirm_before_answer = false

        // 1. 60 s temp allow (57 s remaining, served TTL 57 s): grace is clamped to 0 so the
        //    ipset entry expires at ~57 s, not 57 + 120 = 177 s.
        let dst1: IpAddr = "198.51.100.1".parse().unwrap();
        let o = c
            .ensure(&FwRequest {
                client: client_ip,
                ingress: None,
                device: &dev,
                profile: "p",
                firewall: &fw,
                addrs: &[FwAddr {
                    ip: dst1,
                    client_ttl: 57,
                }],
                ttl_cap: Some(57),
            })
            .await;
        assert_eq!((o.added, o.late, o.servfail()), (1, false, false));
        let k1 = pkey("192.168.1.10", "198.51.100.1");
        let exp1 = c.live_exp(&k1).unwrap();
        assert!(
            (56..=58).contains(&(exp1 - c.now_s())),
            "capped temp allow must not add uncapped grace_s; got {}",
            exp1 - c.now_s()
        );

        // 2. Short upstream TTL (30 s) under a long temp allow (3600 s): keeps full 120 s grace.
        let dst2: IpAddr = "198.51.100.2".parse().unwrap();
        let o = c
            .ensure(&FwRequest {
                client: client_ip,
                ingress: None,
                device: &dev,
                profile: "p",
                firewall: &fw,
                addrs: &[FwAddr {
                    ip: dst2,
                    client_ttl: 30,
                }],
                ttl_cap: Some(3600),
            })
            .await;
        assert_eq!((o.added, o.late, o.servfail()), (1, false, false));
        let k2 = pkey("192.168.1.10", "198.51.100.2");
        let exp2 = c.live_exp(&k2).unwrap();
        assert!(
            (149..=151).contains(&(exp2 - c.now_s())),
            "long temp allow keeps normal grace_s; got {}",
            exp2 - c.now_s()
        );

        // 3. Partial remaining allow (80 s) with 30 s TTL: grace capped to 80 - 30 = 50 s.
        let dst3: IpAddr = "198.51.100.3".parse().unwrap();
        let o = c
            .ensure(&FwRequest {
                client: client_ip,
                ingress: None,
                device: &dev,
                profile: "p",
                firewall: &fw,
                addrs: &[FwAddr {
                    ip: dst3,
                    client_ttl: 30,
                }],
                ttl_cap: Some(80),
            })
            .await;
        assert_eq!((o.added, o.late, o.servfail()), (1, false, false));
        let k3 = pkey("192.168.1.10", "198.51.100.3");
        let exp3 = c.live_exp(&k3).unwrap();
        assert!(
            (79..=81).contains(&(exp3 - c.now_s())),
            "partial temp allow caps grace to remaining - ttl; got {}",
            exp3 - c.now_s()
        );

        // 4. confirm_before_answer keeps its +1 s outside the cap so ttl == cap confirms cleanly.
        let mut fw_confirm = fw;
        fw_confirm.confirm_before_answer = true;
        let dst4: IpAddr = "198.51.100.4".parse().unwrap();
        let o = c
            .ensure(&FwRequest {
                client: client_ip,
                ingress: None,
                device: &dev,
                profile: "p",
                firewall: &fw_confirm,
                addrs: &[FwAddr {
                    ip: dst4,
                    client_ttl: 57,
                }],
                ttl_cap: Some(57),
            })
            .await;
        assert_eq!((o.added, o.late, o.servfail()), (1, false, false));
        let k4 = pkey("192.168.1.10", "198.51.100.4");
        let exp4 = c.live_exp(&k4).unwrap();
        assert!(
            (57..=59).contains(&(exp4 - c.now_s())),
            "confirm_before_answer adds +1 s outside cap; got {}",
            exp4 - c.now_s()
        );
    }

    #[tokio::test]
    async fn a_late_ack_replies_anyway_and_ops_are_coalesced() {
        let f = fake(Duration::from_millis(300));
        let c = client(&f.path);
        c.prepare(&cfg(50)).await.unwrap();
        activate_br0(&c, &cfg(50));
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
            ingress: IfName::new("br0"),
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
        activate_br0(c, &cfg(1000));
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
                    ingress: IfName::new("br0"),
                    src: Some("192.168.1.10".parse().unwrap()),
                    dst: IpAddr::from(std::net::Ipv4Addr::from(0x0b00_0000 + i)),
                };
                sh.upsert(k, now + 600, None, 1, now);
            }
        }
        let before = f.st().ensured.len();
        f.event(
            kind::RULES_REPAIRED,
            serde_json::json!({"missing": ["set picket4"], "since_verified_ms": 5, "recreated_sets": ["picket4"]}),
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
        assert!(until(Duration::from_secs(60), || c.unconfirmed_count() == 0).await);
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
        assert_eq!(d.shortenings, vec![(seeded, now + 420)]);
        // Missing and well short of its expiry: ensured.
        let kernel = vec![(
            SetId::P4,
            vec![(lapsed, 2), (seeded, 420), (fresh, 5), (gone, 200)],
        )];
        sh.upsert(ending, now + 60, None, 1, 900);
        let d = reconcile_diff(&sh, &kernel, now, now, &Default::default());
        assert_eq!((d.missing, d.unknown, d.longer), (1, 1, 0), "{d:?}");
        assert_eq!(d.short, vec![ending]);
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
            ingress: IfName::new("br0"),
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
        // And one made while the clock was two days ahead.
        let mut ahead = stored.clone();
        let dst3: IpAddr = "100.100.100.103".parse().unwrap();
        (ahead.allow_id, ahead.target) = ("a-2".into(), dst3.to_string());
        ahead.created_at += jiff::SignedDuration::from_hours(48);
        ahead.expires_at += jiff::SignedDuration::from_hours(48);
        c.allows.upsert(stored).unwrap();
        c.allows.upsert(ahead).unwrap();
        c.replay_allows();
        assert!(c.live_exp(&key(y, dst3)).is_none(), "it is over");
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

    /// Issue #601: every key of an answer from one source reads one owner observation, so an
    /// answer with many addresses (an HTTPS record's hints) visits the source's flights once in
    /// its pass over them, not once per address. (Each ack still observes once, by design: it
    /// must see the owner as it is when the ack lands.) A device with more sources than are kept
    /// inline gets one observation per source too.
    #[tokio::test]
    async fn an_answer_observes_each_source_once_per_pass() {
        for sources in [1u8, 12] {
            observes_each_source_once(sources).await;
        }
    }

    async fn observes_each_source_once(sources: u8) {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let mac = [0x02, 0, 0, 0, 0, 2];
        let ip: IpAddr = "192.168.1.50".parse().unwrap();
        let own: Vec<(IpAddr, Mac)> = (0..sources)
            .map(|i| (IpAddr::from([192, 168, 1, 50 + i]), mac))
            .collect();
        c.neighbours.replace(&own);
        for &(ip, mac) in &own {
            c.neighbour_event(NeighbourEvent::Gained { mac, ip });
        }
        // Acks held, so only the pass's observations count.
        let pause = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause));
        let before = c.sightings.load(std::sync::atomic::Ordering::SeqCst);
        let answer = {
            let c = Arc::clone(&c);
            tokio::spawn(async move {
                let device = DeviceKey::Mac(mac);
                let firewall = ProfileFirewall::default();
                let addrs: Vec<FwAddr> = (0..=255u8)
                    .map(|i| FwAddr {
                        ip: IpAddr::from([100, 100, 100, i]),
                        client_ttl: 600,
                    })
                    .collect();
                c.ensure(&FwRequest {
                    client: ip,
                    ingress: None,
                    device: &device,
                    profile: "p",
                    firewall: &firewall,
                    addrs: &addrs,
                    ttl_cap: None,
                })
                .await
            })
        };
        let last = pkey("192.168.1.50", "100.100.100.255");
        assert!(until(Duration::from_secs(5), || c.inflight().contains_key(&last)).await);
        let made = c.sightings.load(std::sync::atomic::Ordering::SeqCst) - before;
        assert_eq!(
            made,
            u64::from(sources),
            "one observation per source for the pass, not one per address"
        );
        pause.notify_one();
        answer.await.unwrap();
        assert!(dns_granted(&c, &pkey("192.168.1.50", "100.100.100.7"), &mac));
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
        assert!(c.inflight().seen(&ip).is_some_and(|(o, _)| o == m));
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

    /// The watch's record keeps its newer half at its bound (#129): a dispute recorded after
    /// most of the other records stays disputed when newer records push the map past its
    /// bound, rather than the stale last sighting being taken as the owner.
    #[tokio::test]
    async fn a_dispute_survives_the_watch_records_bound() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b, m) = (
            [0x02, 0, 0, 0, 0, 1],
            [0x02, 0, 0, 0, 0, 2],
            [0x02, 0, 0, 0, 0, 9],
        );
        let x: IpAddr = "192.168.1.50".parse().unwrap();
        let max = crate::neighbours::MAX_ADDRESSES as u32;
        let other = |i: u32| IpAddr::from((0x0a00_0000 | i).to_be_bytes());
        // Older records of other addresses, nearly at the bound.
        for i in 0..max - 10 {
            c.addr_owner.lock().unwrap().insert(other(i), m);
        }
        // x moves from a to b and leaves the table; the watch hears of the move only then, and
        // x's departure is pushed out by others'.
        c.neighbours.replace(&[(x, a)]);
        assert_eq!(c.owner_mac(&x), Some(a));
        c.neighbours.replace(&[(x, b)]);
        c.neighbours.replace(&[]);
        c.neighbour_event(NeighbourEvent::Gained { mac: b, ip: x });
        for i in 0..=max {
            c.neighbours.apply(&[
                crate::neighbours::Change::Upsert { ip: other(i), mac: m },
                crate::neighbours::Change::Remove { ip: other(i) },
            ]);
        }
        assert!(c.owner_mac(&x).is_some_and(|o| is_disputed(&o)));
        // Newer records push the map past its bound.
        for i in max - 10..max + 10 {
            c.addr_owner.lock().unwrap().insert(other(i), m);
        }
        let len = c.addr_owner.lock().unwrap().len();
        assert!(len <= max as usize, "{len}");
        assert_eq!(c.addr_owner.lock().unwrap().get(&x), Some(&b));
        assert!(
            c.owner_mac(&x).is_some_and(|o| is_disputed(&o)),
            "x is still disputed"
        );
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

    /// What a source's flights share follows them as they come and go: their count, and the
    /// latest sighting, which goes with the last of them.
    #[test]
    fn a_sources_entry_follows_its_flights() {
        let flight = || Flight {
            tx: watch::channel(None).0,
            want: 0,
            dns_owner: None,
            revoked: false,
            correct: false,
            owner: 0,
            reserved: false,
            generation: 0,
            undercut: false,
        };
        let (a1, a2, b1) = (
            pkey("192.168.1.50", "100.100.100.100"),
            pkey("192.168.1.50", "100.100.100.101"),
            pkey("192.168.1.51", "100.100.100.100"),
        );
        let (a, b) = (a1.src.unwrap(), b1.src.unwrap());
        let (old, new) = (([2, 0, 0, 0, 0, 8], 1), ([2, 0, 0, 0, 0, 9], 2));
        let mut fl = Flights::default();
        assert!(fl.insert(a1, flight(), None, false).is_none());
        assert!(fl.insert(a2, flight(), Some(new), false).is_none());
        assert!(fl.insert(b1, flight(), None, false).is_none());
        assert!(
            fl.insert(a1, flight(), Some(old), false).is_some(),
            "a replaced flight"
        );
        assert_eq!((fl.by_src[&a].count, fl.seen(&a)), (2, Some(new)));
        assert_eq!((fl.by_src[&b].count, fl.seen(&b)), (1, None));
        assert!(fl.remove(&a1).is_some());
        assert!(fl.remove(&a1).is_none());
        assert_eq!((fl.by_src[&a].count, fl.seen(&a)), (1, Some(new)));
        assert!(fl.remove(&a2).is_some());
        assert!(!fl.by_src.contains_key(&a));
        assert!(fl.by_src.contains_key(&b));
    }

    /// A move handled once the address has left the table clears what its flights saw before:
    /// the owner it moved from doesn't go on to dispute the new owner's answer, made while the
    /// earlier flight is still out.
    #[tokio::test]
    async fn a_handled_move_clears_what_the_sources_flights_saw() {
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
        assert!(c.inflight().seen(&ip).is_some_and(|(o, _)| o == b));
        // ip moves to m and leaves the table before the watch's event for it arrives.
        c.neighbours.replace(&[(ip, m)]);
        c.neighbours.replace(&[]);
        c.neighbour_event(NeighbourEvent::Gained { mac: m, ip });
        assert_eq!(c.inflight().seen(&ip), None);
        // Its departure is pushed out by others', and the last-seen record evicted.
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
        c.last_seen.lock().unwrap().remove(&ip);
        let second = {
            let c = Arc::clone(&c);
            tokio::spawn(async move { ensure_mac(&c, ip, m, k2.dst, 600).await })
        };
        assert!(until(Duration::from_secs(5), || c.inflight().contains_key(&k2)).await);
        pause.notify_one();
        first.await.unwrap();
        second.await.unwrap();
        assert!(!dns_granted(&c, &k1, &b), "the address moved from b");
        assert!(dns_granted(&c, &k2, &m), "the watch's record says m");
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
            ingress: IfName::new("br0"),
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
                    ingress: IfName::new("br0"),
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
                ingress: IfName::new("br0"),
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
                    ingress: IfName::new("br0"),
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
                    ingress: IfName::new("br0"),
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
                        ingress: None,
                        device: &device,
                        profile: "p",
                        firewall: &ProfileFirewall::default(),
                        addrs: &addrs,
                        ttl_cap: None,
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
                    ingress: IfName::new("br0"),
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
                    ingress: IfName::new("br0"),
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
            ingress: None,
            device: &dev,
            profile: "p",
            firewall: &fw,
            addrs: &addrs,
            ttl_cap: None,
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
            ingress: IfName::new("br0"),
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
        activate_br0(&c, &cfg(50));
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
        let dir = tempfile::tempdir_in(picket_api::socket_test_base()).unwrap();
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
        w.c.config_active(&none, &Assignments::default());
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(f.st().hellos, 0);
        assert!(w.c.incompatible().is_none());
        assert!(w.mismatch_events().is_empty());
        assert!(!w.ctl.is_finished() && !w.fast.is_finished());
    }

    /// After a start without a stored config that needs the helper, a config without it runs at once,
    /// and the helper is asked for an `apply` with no interfaces until it took one. Then it is left
    /// alone.
    #[tokio::test]
    async fn a_config_without_the_helper_empties_a_policy_this_run_never_read() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        let none: EdgeConfig = serde_json::from_value(serde_json::json!({})).unwrap();
        c.policy_unread();
        f.st().refuse_empty_apply = true;
        c.prepare(&none).await.unwrap();
        assert!(f.st().applies.is_empty(), "no config runs yet");
        c.config_active(&none, &Assignments::default());
        assert!(until(Duration::from_secs(5), || f.st().applies.len() >= 2).await);
        assert!(c.unread.load(Relaxed), "the old rules may still be there");
        f.st().refuse_empty_apply = false;
        assert!(until(Duration::from_secs(5), || !c.unread.load(Relaxed)).await);
        assert!(!c.needed());
        // The control task is done with it: a config with the helper starts a session as ever.
        let taken = f.st().applies.len();
        assert!(f.st().applies.iter().all(|a| a.interfaces.is_empty()));
        c.prepare(&cfg(50)).await.unwrap();
        activate_br0(&c, &cfg(50));
        assert!(until(Duration::from_secs(5), || f.st().applies.len() > taken).await);
        assert!(!f.st().applies[taken].interfaces.is_empty());
    }

    /// Nobody to ask yet: a config without the helper still goes live, and the policy is emptied
    /// once a helper that speaks this protocol is there.
    #[tokio::test]
    async fn an_unread_policy_never_holds_a_config_back_without_a_compatible_helper() {
        let none: EdgeConfig = serde_json::from_value(serde_json::json!({})).unwrap();
        let f = fake(Duration::ZERO);
        f.st().proto = PROTO_VERSION + 1;
        let w = client_w(&f.path, |_| {});
        w.c.policy_unread();
        w.c.prepare(&none).await.unwrap();
        w.c.config_active(&none, &Assignments::default());
        assert!(until(Duration::from_secs(5), || f.st().hellos >= 2).await);
        assert!(f.st().applies.is_empty(), "nothing is sent to another protocol");
        assert!(w.c.incompatible().is_none() && !w.ctl.is_finished());
        f.st().proto = PROTO_VERSION;
        assert!(until(Duration::from_secs(5), || !w.c.unread.load(Relaxed)).await);

        let dir = tempfile::tempdir_in(picket_api::socket_test_base()).unwrap();
        let path = dir.path().join("late.sock");
        let c = client(&path);
        c.policy_unread();
        c.prepare(&none).await.unwrap();
        c.config_active(&none, &Assignments::default());
        let st = Arc::new(Mutex::new(FakeState::default()));
        let tasks = Arc::new(Mutex::new(Vec::new()));
        serve_fake(
            &path,
            &st,
            &Arc::new(AtomicUsize::new(0)),
            &Arc::new(AtomicUsize::new(0)),
            &tasks,
        );
        assert!(until(Duration::from_secs(5), || !c.unread.load(Relaxed)).await);
        assert_eq!(st.lock().unwrap().applies.len(), 1);
        assert!(!c.needed());
        for t in tasks.lock().unwrap().drain(..) {
            t.abort();
        }
    }

    /// A config that needs the helper has its rules sent, never an empty `apply`.
    #[tokio::test]
    async fn an_unread_policy_is_replaced_not_emptied_by_a_config_with_the_helper() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        c.policy_unread();
        c.prepare(&cfg(50)).await.unwrap();
        activate_br0(&c, &cfg(50));
        assert!(until(Duration::from_secs(5), || !f.st().applies.is_empty()).await);
        assert!(f.st().applies.iter().all(|a| !a.interfaces.is_empty()));
    }

    /// `helper_unreachable` ends when the fast connection is back, though the control connection
    /// never went away.
    #[tokio::test]
    async fn a_fast_connection_that_is_back_clears_helper_unreachable() {
        let f = fake(Duration::ZERO);
        let c = client_t(&f.path, |t| {
            t.seed_wait = Duration::from_secs(5);
            t.unreachable_after = Duration::ZERO;
        })
        .0;
        c.prepare(&cfg(50)).await.unwrap();
        assert_eq!(c.seeding(), Some(Seeding::Seeded));
        activate_br0(&c, &cfg(50));
        let unreachable = || c.conditions.is_set(condition_kind::HELPER_UNREACHABLE, None);
        assert!(!unreachable());
        // The fast connection breaks, and the next one's `hello` is held.
        let hello = Arc::new(Notify::new());
        f.st().pause_fast_hello = Some(Arc::clone(&hello));
        f.st().drop_ensure = true;
        let _ = ensure(&c, &ProfileFirewall::default(), "4.4.4.4", 300).await;
        assert!(until(Duration::from_secs(5), unreachable).await);
        hello.notify_one();
        assert!(until(Duration::from_secs(5), || !unreachable()).await);
        assert!(c.state.load().connected);
        assert_eq!(f.st().hellos, 3, "the control connection said hello once");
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
            activate_br0(&c, &with);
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

    /// A switch to a config without the helper is given up while its empty `apply` still waits for
    /// the session: it is never sent, so the running rules stay.
    #[tokio::test]
    async fn an_empty_apply_given_up_in_the_queue_is_never_sent() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        assert!(until(Duration::from_secs(5), || c.state.load().rules_ok).await);
        // The session is held in a `dump`.
        let dump = Arc::new(Notify::new());
        f.st().pause_dump = Some(Arc::clone(&dump));
        c.reconcile_soon();
        assert!(until(Duration::from_secs(5), || f.st().dumps_held > 0).await);
        let prep = {
            let c = Arc::clone(&c);
            tokio::spawn(async move { c.prepare(&EdgeConfig::default()).await })
        };
        let queued = || c.ctl_tx.capacity() < c.ctl_tx.max_capacity();
        assert!(until(Duration::from_secs(5), queued).await);
        prep.abort();
        assert!(prep.await.unwrap_err().is_cancelled());
        f.st().pause_dump = None;
        dump.notify_waiters();
        // Answered after everything queued before it.
        assert!(c.snapshot().await.fw.is_some());
        let applies = f.st().applies.clone();
        assert!(applies.iter().all(|a| !a.interfaces.is_empty()), "{applies:?}");
        assert!(c.needed() && !c.releasing.load(Relaxed));
    }

    #[tokio::test]
    async fn a_refused_policy_keeps_status_available_and_retries() {
        let f = fake(Duration::ZERO);
        f.st().refuse_policy = true;
        let c = client(&f.path);
        ready(&c).await;
        assert!(
            until(Duration::from_secs(5), || c
                .state
                .load()
                .apply_error
                .as_deref()
                .is_some_and(|s| s.contains("reset:test")))
            .await
        );
        assert!(c.snapshot().await.fw.is_some());
        assert!(!c.state.load().rules_ok);
        f.st().refuse_policy = false;
        assert!(until(Duration::from_secs(5), || c.state.load().rules_ok).await);
        assert!(c.state.load().apply_error.is_none());
        assert!(f.st().applies.len() >= 2);
    }

    #[tokio::test]
    async fn snapshot_reports_firewall_set_fill_per_set() {
        let f = fake(Duration::ZERO);
        f.st().status_sets = vec![
            picket_api::helper::SetStatus {
                name: sets::PICKET4.into(),
                entries: 262_144,
                max: sets::MAXELEM as u64,
            },
            picket_api::helper::SetStatus {
                name: sets::PICKET6.into(),
                entries: 12,
                max: sets::MAXELEM as u64,
            },
            picket_api::helper::SetStatus {
                name: sets::PICKET_G4.into(),
                entries: 0,
                max: sets::MAXELEM as u64,
            },
            picket_api::helper::SetStatus {
                name: sets::PICKET_G6.into(),
                entries: 0,
                max: sets::MAXELEM as u64,
            },
        ];
        let c = client(&f.path);
        ready(&c).await;
        let fw = c.snapshot().await.fw.expect("fw stats");
        assert_eq!(fw.sets.len(), 4);
        assert_eq!(
            fw.sets[sets::PICKET4],
            FwSetStats {
                entries: 262_144,
                max: sets::MAXELEM as u64,
            }
        );
        assert_eq!(
            fw.sets[sets::PICKET6],
            FwSetStats {
                entries: 12,
                max: sets::MAXELEM as u64,
            }
        );
        assert_eq!(
            fw.sets[sets::PICKET_G4],
            FwSetStats {
                entries: 0,
                max: sets::MAXELEM as u64,
            }
        );
        assert_eq!(
            fw.sets[sets::PICKET_G6],
            FwSetStats {
                entries: 0,
                max: sets::MAXELEM as u64,
            }
        );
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

    /// The helper takes the empty `apply`, dropping the per-device sets, but the switch fails (it
    /// couldn't save the empty policy). The running rules come back with empty sets, which the
    /// helper doesn't report as recreated: the entries go in again at once, a DNS answer's and an
    /// IP allow's, and count as missing until they are acked.
    #[tokio::test]
    async fn a_switch_that_fails_after_the_empty_apply_puts_the_entries_back() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let fw = ProfileFirewall::default();
        assert!(!ensure(&c, &fw, "2.2.2.2", 300).await.late);
        let (dns, allow) = (pkey("192.168.1.10", "2.2.2.2"), pkey("192.168.1.10", "3.3.3.3"));
        let from = [allow.src.unwrap()];
        let granted = c.grant_allow("02:00:00:00:00:01", &from, allow.dst, 600).await;
        assert_eq!(granted, Ok(vec![allow]));
        let confirmed = |k: &FwKey| c.shadow().get(k).is_some_and(|e| e.held(c.now_s() + 60));
        assert!(until(Duration::from_secs(5), || confirmed(&dns) && confirmed(&allow)).await);
        // The passes asked for by the seed and the first `apply` have run: none is due that could
        // put the entries back instead.
        assert!(
            until(Duration::from_secs(5), || {
                c.state.load().rules_ok && !c.reconcile_due()
            })
            .await
        );
        let dumps = f.st().dumps;

        let hold = Arc::new(Notify::new());
        {
            let mut st = f.st();
            st.log.clear();
            st.pause_ensure = Some(Arc::clone(&hold));
            st.apply_responses.push_back(ApplyResponse {
                ok: true,
                rules_ok: true,
                pending: vec!["persist".into()],
                ..Default::default()
            });
        }
        let none: EdgeConfig = serde_json::from_value(serde_json::json!({})).unwrap();
        c.prepare(&none).await.unwrap_err();
        assert!(until(Duration::from_secs(5), || !f.st().log.is_empty()).await);
        assert!(!confirmed(&dns) && !confirmed(&allow), "missing until acked");
        hold.notify_one();
        assert!(until(Duration::from_secs(5), || confirmed(&dns) && confirmed(&allow)).await);
        for k in [&dns, &allow] {
            assert!(
                matches!(ops_on(&f, k)[..], [(true, _)]),
                "sent once: {:?}",
                ops_on(&f, k)
            );
        }
        assert_eq!(f.st().dumps, dumps, "without a comparison");
        let st = f.st();
        let last = st.applies.last().unwrap();
        assert!(!last.interfaces.is_empty(), "the running rules are back");
    }

    #[tokio::test]
    async fn an_answer_that_times_out_isnt_taken_for_granted_and_a_reconnect_reconciles() {
        let f = fake(Duration::from_millis(300));
        let c = client(&f.path);
        c.prepare(&cfg(50)).await.unwrap();
        activate_br0(&c, &cfg(50));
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

    /// Each disconnect of an established control session is retried after the initial delay,
    /// however many came before it.
    #[tokio::test]
    async fn the_control_connection_returns_at_once_after_every_helper_restart() {
        let f = fake(Duration::ZERO);
        let (c, _ctl) = client_t(&f.path, |t| {
            t.reconnect = (Duration::from_millis(100), Duration::from_secs(60));
        });
        ready(&c).await;
        assert!(until(Duration::from_secs(5), || !f.st().applies.is_empty()).await);
        // A delay carried over and doubled each time would reach 3.2 s by the sixth restart.
        for n in 1..=6 {
            let applies = f.st().applies.len();
            f.restart();
            assert!(
                until(Duration::from_secs(2), || f.st().applies.len() > applies).await,
                "no `apply` soon after restart {n}"
            );
        }
    }

    /// Connections that end before the control `hello` is answered keep doubling the delay.
    #[tokio::test]
    async fn failed_control_handshakes_back_off() {
        let dir = tempfile::tempdir_in(picket_api::socket_test_base()).unwrap();
        let path = dir.path().join("h.sock");
        let l = UnixListener::bind(&path).unwrap();
        let (c, _ctl) = client_t(&path, |t| {
            t.reconnect = (Duration::from_millis(20), Duration::from_secs(10));
        });
        activate_br0(&c, &cfg(50));
        let mut hellos = Vec::new();
        tokio::time::timeout(Duration::from_secs(20), async {
            while hellos.len() < 6 {
                let (s, _) = l.accept().await.unwrap();
                let mut io = Framed::new(s, LengthDelimitedCodec::new());
                let Some(Ok(b)) = io.next().await else { continue };
                let f: Frame = serde_json::from_slice(&b).unwrap();
                // The fast connection asks for no events.
                if f.parse_data::<HelloRequest>().unwrap().events {
                    hellos.push(Instant::now());
                }
            }
        })
        .await
        .unwrap();
        for (n, w) in hellos.windows(2).enumerate() {
            let (gap, least) = (w[1] - w[0], Duration::from_millis(20 << n));
            assert!(gap >= least, "retry {n} after {gap:?}, not {least:?}");
        }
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
            ingress: IfName::new("br0"),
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
        let mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x99];
        let mut a = crate::allows::tests::allow("a-9", picket_api::logs::AllowKind::Ip, 600);
        a.device = crate::neighbours::format_mac(&mac);
        a.target = "100.64.0.2".into();
        a.addresses = vec!["192.168.1.10".into()];
        c.neighbours.replace(&[("192.168.1.10".parse().unwrap(), mac)]);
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
            ingress: IfName::new("br0"),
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
                    ingress: IfName::new("br0"),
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
            serde_json::json!({"missing": ["set picket4"], "since_verified_ms": 5, "recreated_sets": ["picket4"]}),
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
                ingress: IfName::new("br0"),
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
                    ingress: IfName::new("br0"),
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
            serde_json::json!({"missing": ["set picket4"], "since_verified_ms": 5, "recreated_sets": ["picket4"]}),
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
        // The kernel took the longer time for the first address, and its undo follows on its own.
        let undone = || {
            let k = keys.iter().find(|k| k.src == Some(x1)).unwrap();
            let ops = ops_on(&f, k);
            ops.iter().any(|(_, t)| *t > 601) && ops.last().is_some_and(|(is_e, t)| *is_e && *t <= 601)
        };
        assert!(
            until(Duration::from_secs(30), undone).await,
            "the kernel was never put back"
        );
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
                    ingress: IfName::new("br0"),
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
                ingress: None,
                device: &dev,
                profile: "p",
                firewall: &fw,
                addrs: &addrs,
                ttl_cap: None,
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

        // Start helper connection with `Interfaces` not read yet: `session()` completes
        // `seed()`, raises `request_replay()`, and MUST NOT prematurely run `replay_allows()`.
        c.prepare(&cfg(1000)).await.unwrap();
        c.config_active(&cfg(1000), &lan_assignments());
        assert!(
            until(Duration::from_secs(5), || c.seeded.load(Relaxed)).await,
            "seeded"
        );
        tokio::time::timeout(Duration::from_secs(2), c.wait_replay())
            .await
            .expect("initial seed must request serialized replay");
        assert!(
            c.live_exp(&pkey("192.168.1.10", "93.184.216.101")).is_none(),
            "startup seed must not bypass serialized replay or an unread inventory"
        );

        // `replay_allows()` fails closed under unread, stale, and truncated inventories.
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
        c.refresh_ingress(&lan_assignments());
        c.interfaces.mark_unavailable();
        c.replay_allows();
        assert!(
            c.live_exp(&pkey("192.168.1.10", "93.184.216.101")).is_none(),
            "stale unavailable inventory must block replay_allows"
        );
        c.interfaces.set_with_local_uncertainty(make_tbl(), false);
        c.clock.set(false);
        assert!(!c.replay_allows());
        assert!(
            c.live_exp(&pkey("192.168.1.10", "93.184.216.101")).is_none(),
            "an unsynchronised clock can't say what is left of an allow"
        );
        c.clock.set(true);
        c.interfaces.mark_unavailable();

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
            c_hook.allows.end(
                &["a-revoke".into()],
                picket_api::logs::AllowAction::Revoked,
                "test",
            );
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
            "edge": {"id": "e-01", "name": "test-edge"},
            "unifi": {
                "controller": {"generation": crate::testkit::GENERATION},
                "networks": [{"network": "lan", "destination": "enforce"}],
            },
            "profiles": {
                "lan": {
                    "upstream_group": "g",
                    "temporary_allows": {
                        "self_service": true,
                        "ips": true,
                        "max_duration": "1h"
                    }
                }
            },
            "upstreams": {"up1": {"addr": "1.1.1.1:53", "proto": "udp"}},
            "upstream_groups": {"g": {"upstreams": ["up1"], "strategy": "failover"}},
            "firewall": {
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
        neighbours.replace_on(&crate::bypass::tests::on_br0(&[(src1, mac), (src_new, mac)]));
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
        // In an activation's order: `prepare` has the firewall in use before the policy is live.
        // A catch-up that ran with the policy live and the firewall not in use would refuse
        // `src_new` for good, rather than defer it until the helper is back.
        fw.prepare(&edge_cfg).await.unwrap();
        edge.active.store(Arc::new(crate::bypass::tests::active(rt)));
        fw.config_active(&edge_cfg, &edge.assignment);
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
                "edge": {"id": "e-01", "name": "test-edge"},
                "unifi": {
                    "controller": {"generation": crate::testkit::GENERATION},
                    "networks": [{"network": "lan", "destination": "enforce"}],
                },
                "profiles": {
                    "lan": {
                        "upstream_group": "g",
                        "temporary_allows": {
                            "self_service": true,
                            "ips": ips,
                            "max_duration": "1h"
                        }
                    }
                },
                "upstreams": {"up1": {"addr": "1.1.1.1:53", "proto": "udp"}},
                "upstream_groups": {"g": {"upstreams": ["up1"], "strategy": "failover"}},
                "firewall": {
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
            edge.dns.interfaces.set_with_local_uncertainty(make_tbl(), false);
            edge.allows.upsert(make_allow("a-ok", dst_ok, 1800)).unwrap();
            edge.allows
                .upsert(make_allow("a-local", dst_local, 1800))
                .unwrap();
            edge.active.store(Arc::new(crate::bypass::tests::active(rt)));
            edge.fw.config_active(&cfg, &edge.assignment);
            edge.dns.interfaces.mark_unavailable();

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

            // Inventory recovers with live link evidence -> replay completes once, remote replayed, local never granted.
            edge.neighbours
                .replace_on(&crate::bypass::tests::on_br0(&[(src1, mac)]));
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
            edge.neighbours
                .replace_on(&crate::bypass::tests::on_br0(&[(src1, mac)]));
            edge.dns.interfaces.set_with_local_uncertainty(make_tbl(), false);
            edge.allows.upsert(make_allow("a-worker", dst_ok, 1800)).unwrap();
            edge.active.store(Arc::new(crate::bypass::tests::active(rt)));
            edge.fw.config_active(&cfg, &edge.assignment);
            edge.dns.interfaces.mark_unavailable();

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
            edge.neighbours
                .replace_on(&crate::bypass::tests::on_br0(&[(src1, mac)]));
            edge.dns.interfaces.set_with_local_uncertainty(make_tbl(), false);
            edge.allows.upsert(make_allow("a-pol", dst_ok, 1800)).unwrap();
            edge.allows.upsert(make_allow("a-loc", dst_local, 1800)).unwrap();
            edge.fw.config_active(&cfg_init, &edge.assignment);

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
            edge.active.store(Arc::new(crate::bypass::tests::active(rt_next)));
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
            edge.neighbours
                .replace_on(&crate::bypass::tests::on_br0(&[(src1, mac)]));
            edge.dns.interfaces.set_with_local_uncertainty(make_tbl(), false);
            edge.allows.upsert(make_allow("a-dup", dst_ok, 1800)).unwrap();
            edge.active.store(Arc::new(crate::bypass::tests::active(rt)));
            edge.fw.config_active(&cfg, &edge.assignment);
            edge.dns.interfaces.mark_unavailable();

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
        use picket_api::helper::{SetEntry, SetStatus};

        let make_cfg = || -> EdgeConfig {
            serde_json::from_value(serde_json::json!({
                "edge": {"id": "e-01", "name": "test-edge"},
                "unifi": {
                    "controller": {"generation": crate::testkit::GENERATION},
                    "networks": [{"network": "lan", "destination": "enforce"}],
                },
                "profiles": {
                    "lan": {
                        "upstream_group": "g",
                        "temporary_allows": {
                            "self_service": true,
                            "ips": true,
                            "max_duration": "1h"
                        }
                    }
                },
                "upstreams": {"up1": {"addr": "1.1.1.1:53", "proto": "udp"}},
                "upstream_groups": {"g": {"upstreams": ["up1"], "strategy": "failover"}},
                "firewall": {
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
            edge.dns.interfaces.set_with_local_uncertainty(make_tbl(), false);
            edge.neighbours
                .replace_on(&crate::bypass::tests::on_br0(&[(src1, mac), (src_new, mac)]));
            let mut stored =
                crate::allows::tests::allow("a-cap-status", picket_api::logs::AllowKind::Ip, 1800);
            stored.device = dev.clone();
            stored.source_addr = src1.to_string();
            stored.target = dst.to_string();
            stored.addresses = vec![src1.to_string()];
            edge.allows.upsert(stored).unwrap();
            edge.active.store(Arc::new(crate::bypass::tests::active(rt)));
            edge.fw.config_active(&cfg, &edge.assignment);
            edge.dns.interfaces.mark_unavailable();

            let ctl = tokio::spawn(Arc::clone(&edge.fw).run_control());
            let fast = tokio::spawn(Arc::clone(&edge.fw).run_fast());
            let rechecks = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));

            // Start-up settles first: the seed's two reconcile requests (the session's and the
            // one after the clock syncs) are served, and with them every start-up bump of the
            // helper epoch. A bump after catch-up 1 records its deferral would wake a second one.
            assert!(
                until(Duration::from_secs(3), || {
                    edge.fw.seeded.load(Relaxed)
                        && edge.fw.helper_grant_ready()
                        && edge.fw.reconcile_asked.load(Relaxed) >= 2
                        && !edge.fw.reconcile_due()
                })
                .await
            );
            let hellos_before = f.st().hellos;
            let state = || {
                format!(
                    "catch-ups {}, deferred helper epoch {:?}, helper epoch {}",
                    bypass.catchups_completed_for_test(),
                    bypass.deferred_helper_epoch_for_test(),
                    edge.fw.helper_ready_epoch(),
                )
            };
            edge.dns.interfaces.set_with_local_uncertainty(make_tbl(), false);
            assert!(
                until(Duration::from_secs(3), || bypass.catchups_completed_for_test()
                    == 1)
                .await,
                "{}",
                state()
            );
            assert!(bypass.deferred_helper_epoch_for_test().is_some(), "{}", state());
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
                    "high/above-clear status ({entries}/100) must not trigger retry: {}",
                    state()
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
                    ingress: IfName::new("br0"),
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
            edge.dns.interfaces.set_with_local_uncertainty(make_tbl(), false);
            edge.neighbours
                .replace_on(&crate::bypass::tests::on_br0(&[(src1, mac), (src_new, mac)]));
            let mut stored = crate::allows::tests::allow("a-cap-rec", picket_api::logs::AllowKind::Ip, 1800);
            stored.device = dev.clone();
            stored.source_addr = src1.to_string();
            stored.target = dst.to_string();
            stored.addresses = vec![src1.to_string()];
            edge.allows.upsert(stored).unwrap();
            edge.active.store(Arc::new(crate::bypass::tests::active(rt)));
            edge.fw.config_active(&cfg, &edge.assignment);
            edge.dns.interfaces.mark_unavailable();

            let ctl = tokio::spawn(Arc::clone(&edge.fw).run_control());
            let fast = tokio::spawn(Arc::clone(&edge.fw).run_fast());
            let rechecks = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));

            // Start-up settles first: the seed's two reconcile requests (the session's and the
            // one after the clock syncs) are served, and with them every start-up bump of the
            // helper epoch. A bump after catch-up 1 records its deferral would wake a second one.
            assert!(
                until(Duration::from_secs(3), || {
                    edge.fw.seeded.load(Relaxed)
                        && edge.fw.helper_grant_ready()
                        && edge.fw.reconcile_asked.load(Relaxed) >= 2
                        && !edge.fw.reconcile_due()
                })
                .await
            );
            let hellos_before = f.st().hellos;
            let state = || {
                format!(
                    "catch-ups {}, deferred helper epoch {:?}, helper epoch {}",
                    bypass.catchups_completed_for_test(),
                    bypass.deferred_helper_epoch_for_test(),
                    edge.fw.helper_ready_epoch(),
                )
            };
            edge.dns.interfaces.set_with_local_uncertainty(make_tbl(), false);
            assert!(
                until(Duration::from_secs(3), || bypass.catchups_completed_for_test()
                    == 1)
                .await,
                "{}",
                state()
            );
            assert!(bypass.deferred_helper_epoch_for_test().is_some(), "{}", state());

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
            ingress: IfName::new("br0"),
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
            ingress: IfName::new("br0"),
            src: Some(src),
            dst: d,
        };
        let blocker_key = FwKey {
            set: SetId::P4,
            ingress: IfName::new("br0"),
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
                ingress: None,
                device: &dev_key,
                profile: "p",
                firewall: &short_fw,
                addrs: &addrs1,
                ttl_cap: None,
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
                ingress: None,
                device: &dev_key,
                profile: "p",
                firewall: &short_fw,
                addrs: &addrs2,
                ttl_cap: None,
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
            ingress: IfName::new("br0"),
            src: Some(src),
            dst,
        };
        let blocker_key = FwKey {
            set: SetId::P4,
            ingress: IfName::new("br0"),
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
                    ingress: None,
                    device: &dk,
                    profile: "p",
                    firewall: &fw_cfg,
                    addrs: &addrs,
                    ttl_cap: None,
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
                    ingress: None,
                    device: &dk,
                    profile: "p",
                    firewall: &fw_cfg,
                    addrs: &addrs,
                    ttl_cap: None,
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
                    ingress: None,
                    device: &dk,
                    profile: "p",
                    firewall: &fw_cfg,
                    addrs: &addrs,
                    ttl_cap: None,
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
                    ingress: None,
                    device: &dk,
                    profile: "p",
                    firewall: &fw_cfg,
                    addrs: &addrs,
                    ttl_cap: None,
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
            ingress: IfName::new("br0"),
            src: Some(src),
            dst: dst_shorten,
        };
        let k_resend = FwKey {
            set: SetId::P4,
            ingress: IfName::new("br0"),
            src: Some(src),
            dst: dst_resend,
        };
        let blocker_key = FwKey {
            set: SetId::P4,
            ingress: IfName::new("br0"),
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
                ingress: IfName::new("br0"),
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
            .unwrap_or_else(PoisonError::into_inner)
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
        // The control task takes the shadow lock for each of these. Blocked on it while this test
        // holds the locks, it can leave no worker to run the timers the test waits on.
        assert!(
            until(Duration::from_secs(5), || {
                c.state.load().rules_ok && c.reconcile_asked.load(Relaxed) >= 2 && !c.reconcile_due()
            })
            .await,
            "the first apply and reconciles finished before barrier setup"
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
                    ingress: IfName::new("br0"),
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
                let _sb_guard = c.share_blocked.lock().unwrap_or_else(PoisonError::into_inner);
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
            ingress: IfName::new("br0"),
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
                ingress: None,
                device: &dk,
                profile: "p",
                firewall: &fw_cfg,
                addrs: &[FwAddr {
                    ip: dst_covered,
                    client_ttl: 5,
                }],
                ttl_cap: None,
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
                    ingress: None,
                    device: &dk,
                    profile: "p",
                    firewall: &fw_cfg,
                    addrs: &addrs,
                    ttl_cap: None,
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
                    ingress: None,
                    device: &dk,
                    profile: "p",
                    firewall: &fw_cfg,
                    addrs: &[FwAddr {
                        ip: dst_early,
                        client_ttl: 5,
                    }],
                    ttl_cap: None,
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
                    ingress: None,
                    device: &dk,
                    profile: "p",
                    firewall: &fw_cfg,
                    addrs: &addrs,
                    ttl_cap: None,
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

    /// A non-refusing failure on a destination that does not require confirmation (e.g. one of
    /// UniFi's local networks) must NOT skip `recheck_confirmed_coverage` for required keys in the
    /// same answer: a stale required key is still refreshed or refused with `AckTimeout`.
    #[tokio::test]
    async fn nonrefusing_sibling_failure_does_not_skip_confirmed_coverage_recheck() {
        let f = fake(Duration::ZERO);
        f.st().local_dst = vec![picket_api::helper::LocalDst {
            interface: "br0".into(),
            family: "ipv4".into(),
            set: "UBIOS_ALL_NETv4_br0".into(),
            nets: vec!["203.0.113.0/24".into()],
            unavailable: None,
        }];
        let c = client(&f.path);
        let open_cfg = cfg(1000);
        c.prepare(&open_cfg).await.unwrap();
        activate_br0(&c, &open_cfg);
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
            ingress: IfName::new("br0"),
            src: Some(src),
            dst: dst_req,
        };
        let k_open = FwKey {
            set: SetId::P4,
            ingress: IfName::new("br0"),
            src: Some(src),
            dst: dst_open,
        };

        // Pre-confirm required destination (`exp = now + 6`).
        let dk = DeviceKey::Mac(m);
        let pre = c
            .ensure(&FwRequest {
                client: src,
                ingress: None,
                device: &dk,
                profile: "p",
                firewall: &fw_cfg,
                addrs: &[FwAddr {
                    ip: dst_req,
                    client_ttl: 5,
                }],
                ttl_cap: None,
            })
            .await;
        assert_eq!(pre.refusal, None);
        let req_ops_before = ops_on(&f, &k_req).len();

        // Fail `dst_open` (non-refusing because it is a local network) after a +3s skew so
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
                    ingress: None,
                    device: &dk,
                    profile: "p",
                    firewall: &fw_cfg,
                    addrs: &addrs,
                    ttl_cap: None,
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
            "non-refusing failure on a local-network sibling must not skip coverage recheck"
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
            ingress: None,
            device: &dk,
            profile: "p",
            firewall: &fw_cfg,
            addrs: &addrs,
            ttl_cap: None,
        };
        let k = FwKey {
            set: SetId::P4,
            ingress: IfName::new("br0"),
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
            owner,
            mac: Some(m),
            confirm: Confirm::Unknown,
            waits: Vec::new(),
            failed: Vec::new(),
            helper: None,
            added: 0,
            confirmed: HashMap::from([(k, (older_exp, seq0))]),
            observed: Observed::default(),
            client_scope: None,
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
            ingress: IfName::new("br0"),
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
            "edge": {"id": "e-01", "name": "test-edge"},
            "unifi": {
                "controller": {"generation": crate::testkit::GENERATION},
                "networks": [{"network": "lan", "destination": "enforce"}],
            },
            "profiles": {
                "lan": {
                    "upstream_group": "g",
                    "temporary_allows": {
                        "self_service": true,
                        "ips": true,
                        "max_duration": "1h"
                    }
                }
            },
            "upstreams": {"up1": {"addr": "1.1.1.1:53", "proto": "udp"}},
            "upstream_groups": {"g": {"upstreams": ["up1"], "strategy": "failover"}},
            "firewall": {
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
        let make_tbl = || {
            let mut tbl = crate::dns::interfaces::Table::default();
            tbl.names.insert(2, Arc::from("br0"));
            tbl.addrs.insert("192.168.1.1".parse().unwrap(), 2);
            tbl
        };
        edge.dns.interfaces.set_with_local_uncertainty(make_tbl(), false);
        edge.neighbours
            .replace_on(&crate::bypass::tests::on_br0(&[(src_a1, mac_a), (src_b, mac_b)]));
        let mut stored = crate::allows::tests::allow("a-share-rec", picket_api::logs::AllowKind::Ip, 1800);
        stored.device = dev_a.clone();
        stored.source_addr = src_a1.to_string();
        stored.target = dst.to_string();
        stored.addresses = vec![src_a1.to_string()];
        edge.allows.upsert(stored).unwrap();
        edge.active.store(Arc::new(crate::bypass::tests::active(rt)));
        edge.fw.config_active(&cfg, &edge.assignment);

        let ctl = tokio::spawn(Arc::clone(&edge.fw).run_control());
        let fast = tokio::spawn(Arc::clone(&edge.fw).run_fast());
        let rechecks = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));
        assert!(
            until(Duration::from_secs(3), || {
                edge.fw.seeded.load(Relaxed)
                    && edge.fw.helper_grant_ready()
                    && edge.fw.state.load().rules_ok
                    && !edge.fw.replay_due.load(Relaxed)
                    && !edge.fw.reconcile_due()
            })
            .await
        );
        // Fill device A's exact per-device share ([`SHARE`]) in shadow, including `(src_a1, dst)`
        // so only `src_a2` is an expansion candidate; the total fill stays well below 75%. Only now
        // that the replay of the stored allows and the comparisons after startup have run: the
        // helper holds none of these, so a comparison would send them all again, and the
        // expansion's grant would time out behind them.
        let mut filler_to_free = None;
        {
            let now = edge.fw.now_s();
            let mut sh = edge.fw.shadow();
            sh.upsert(
                FwKey {
                    set: SetId::P4,
                    ingress: IfName::new("br0"),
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
                    ingress: IfName::new("br0"),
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

        // Device A gains an address: its share is full, so the expansion to it is deferred.
        let catchups = bypass.catchups_completed_for_test();
        edge.neighbours.replace_on(&crate::bypass::tests::on_br0(&[
            (src_a1, mac_a),
            (src_a2, mac_a),
            (src_b, mac_b),
        ]));
        assert!(
            until(Duration::from_secs(3), || {
                edge.fw.has_share_blocked.load(Relaxed) && bypass.deferred_helper_epoch_for_test().is_some()
            })
            .await
        );
        assert!(!edge.allows.list()[0].addresses.contains(&src_a2.to_string()));

        // Device B adds 1 slot while Device A revokes 1 slot -> total set fill is IDENTICAL,
        // yet Device A's share drops by one, waking deferred expansion ONCE!
        {
            let now = edge.fw.now_s();
            let mut sh = edge.fw.shadow();
            let b_key = FwKey {
                set: SetId::P4,
                ingress: IfName::new("br0"),
                src: Some(src_b),
                dst: "198.51.100.250".parse().unwrap(),
            };
            sh.upsert(b_key, 0, Some(now + 1800), owner_b, now);
        }
        edge.fw.revoke_allow(&dev_a, &[first_filler]);
        assert!(
            until(Duration::from_secs(3), || {
                bypass.catchups_completed_for_test() == catchups + 1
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

    /// Undoing an expansion the helper didn't take gives back the place it took in the device's
    /// share. That is no room that opened for the address refused beside it: a catch-up would begin
    /// again, without a limit. Room that opens for another reason does start one.
    #[tokio::test(start_paused = true)]
    async fn undoing_an_expansion_is_no_room_for_the_address_refused_beside_it() {
        // The device is re-checked once for each address it gains. A timeout is retried 4 times; a
        // refusal waits for the helper.
        undone_expansion(None, usize::MAX, 2 + 4).await;
        undone_expansion(Some("no_set"), usize::MAX, 2).await;
        // The helper takes the first address on the second retry: the other still waits for room.
        undone_expansion(None, 3, 4).await;
    }

    /// A device with one place left in its share gains two addresses, and the helper answers each
    /// of the first `untaken` `ensure`s with `refusal`, or not at all: `expected` are sent. Both
    /// addresses are added once another entry of the device ends.
    async fn undone_expansion(refusal: Option<&'static str>, untaken: usize, expected: usize) {
        let mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x34];
        let dev = crate::neighbours::format_mac(&mac);
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let (src, new_a, new_b) = (ip("192.168.1.71"), ip("192.168.1.72"), ip("192.168.1.73"));
        let dst = ip("93.184.216.143");
        let cfg: EdgeConfig = serde_json::from_value(serde_json::json!({
            "edge": {"id": "e-01", "name": "test-edge"},
            "unifi": {
                "controller": {"generation": crate::testkit::GENERATION},
                "networks": [{"network": "lan", "destination": "enforce"}],
            },
            "profiles": {"lan": {
                "upstream_group": "g",
                "temporary_allows": {"self_service": true, "ips": true, "max_duration": "1h"},
            }},
            "upstreams": {"up1": {"addr": "1.1.1.1:53", "proto": "udp"}},
            "upstream_groups": {"g": {"upstreams": ["up1"], "strategy": "failover"}},
        }))
        .unwrap();
        let (_dir, edge, bypass, rt) =
            crate::bypass::tests::build_offline_test_edge_with_fw_tuning(&cfg, FwTuning::default());
        let mut backend = edge
            .fw
            .enable_manual_backend_for_test(&cfg, &lan_ingress(&cfg))
            .unwrap();
        edge.active.store(Arc::new(crate::bypass::tests::active(rt)));
        edge.dns.interfaces.set_with_local_uncertainty(br0_table(), false);
        edge.neighbours
            .replace_on(&crate::bypass::tests::on_br0(&[(src, mac)]));
        let mut stored = crate::allows::tests::allow("a-one-place", picket_api::logs::AllowKind::Ip, 1800);
        stored.device = dev.clone();
        stored.source_addr = src.to_string();
        stored.target = dst.to_string();
        stored.addresses = vec![src.to_string()];
        edge.allows.upsert(stored).unwrap();
        // The device's share has one place left.
        let key = |src: IpAddr, dst: IpAddr| FwKey {
            set: SetId::P4,
            ingress: IfName::new("br0"),
            src: Some(src),
            dst,
        };
        let filler = |i: u32| key(src, IpAddr::from((0xc633_0000 | i).to_be_bytes()));
        {
            let now = edge.fw.now_s();
            let mut sh = edge.fw.shadow();
            sh.upsert(key(src, dst), 0, Some(now + 1800), owner_of(&dev), now);
            for i in 0..SHARE - 2 {
                sh.upsert(filler(i), 0, Some(now + 1800), owner_of(&dev), now);
            }
        }

        let untaken = Arc::new(AtomicUsize::new(untaken));
        let asked = Arc::new(AtomicUsize::new(0));
        let helper = tokio::spawn({
            let (untaken, asked) = (Arc::clone(&untaken), Arc::clone(&asked));
            async move {
                let mut unanswered = Vec::new();
                while let Some(op) = backend.recv().await {
                    if op.is_ensure() {
                        asked.fetch_add(1, Relaxed);
                    }
                    if op.is_delete() || asked.load(Relaxed) > untaken.load(Relaxed) {
                        op.ack_ok();
                    } else if let Some(reason) = refusal {
                        op.ack_failed(reason);
                    } else {
                        unanswered.push(op);
                    }
                }
            }
        });
        let rechecks = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));
        tokio::time::sleep(Duration::from_secs(1)).await; // flaky-ok: paused clock
        let catchups = bypass.catchups_completed_for_test();
        assert_eq!(asked.load(Relaxed), 0, "nothing to add yet");

        edge.neighbours.replace_on(&crate::bypass::tests::on_br0(&[
            (src, mac),
            (new_a, mac),
            (new_b, mac),
        ]));
        // Long past the last retry. On a paused clock this takes no time.
        tokio::time::sleep(Duration::from_secs(300)).await; // flaky-ok: paused clock
        assert_eq!(asked.load(Relaxed), expected, "{refusal:?}");
        assert_eq!(bypass.catchups_completed_for_test(), catchups);

        // An entry of the device ends, which makes room for both addresses.
        untaken.store(0, Relaxed);
        edge.fw.revoke_allow(&dev, &[filler(0)]);
        tokio::time::sleep(Duration::from_secs(1)).await; // flaky-ok: paused clock
        assert_eq!(bypass.catchups_completed_for_test(), catchups + 1);
        let addresses = &edge.allows.list()[0].addresses;
        assert!(addresses.contains(&new_a.to_string()) && addresses.contains(&new_b.to_string()));

        rechecks.abort();
        helper.abort();
    }

    /// Beside a refused address, an undone expansion hides only the place it took itself: room that
    /// opens in any other way is seen.
    #[tokio::test]
    async fn an_undone_expansion_hides_no_other_room() {
        use futures_util::FutureExt as _;

        #[derive(Clone, Copy, Debug, PartialEq)]
        enum Then {
            Nothing,
            /// Another grant takes the place given back, and an entry ends after that.
            Taken,
            /// The undone key had a DNS answer's entry already, which lapses meanwhile.
            Lapses,
            /// The undone key's address moves to another device meanwhile.
            Moves,
        }
        for then in [Then::Nothing, Then::Taken, Then::Lapses, Then::Moves] {
            let (c, mut rx, _d) = confirm::manual();
            let (mac, other) = ([0x02, 0, 0, 0, 0, 0x35], [0x02, 0, 0, 0, 0, 0x36]);
            let dev = crate::neighbours::format_mac(&mac);
            let owner = owner_of(&dev);
            let ip = |s: &str| s.parse::<IpAddr>().unwrap();
            let (a, b) = (ip("192.168.1.81"), ip("192.168.1.82"));
            let dst = "93.184.216.144";
            c.neighbours.replace(&[(a, mac), (b, mac)]);
            let filler = |i: u32| FwKey {
                dst: IpAddr::from((0xc633_0000 | i).to_be_bytes()),
                ..pkey("192.168.1.81", dst)
            };
            {
                let now = c.now_s();
                let mut sh = c.shadow();
                for i in 0..SHARE - 1 {
                    sh.upsert(filler(i), 0, Some(now + 1800), owner, now);
                }
                if then == Then::Lapses {
                    sh.upsert(pkey("192.168.1.81", dst), now + 5, None, owner, now);
                }
            }
            // `a` has the last place, and `b` is refused.
            let addrs = [a];
            let mut grant = Box::pin(c.grant_allow_checked(&dev, &addrs, ip(dst), 600));
            assert!((&mut grant).now_or_never().is_none());
            let op = rx.try_recv().unwrap();
            assert!(c.grant_allow_checked(&dev, &[b], ip(dst), 600).await.is_err());
            match then {
                Then::Nothing | Then::Taken => {}
                Then::Lapses => _ = c.skew_s.fetch_add(10, Relaxed),
                Then::Moves => c.neighbours.replace(&[(a, other), (b, mac)]),
            }
            let epoch = c.helper_ready_epoch();
            c.complete(op, &OpResult::Failed("no_set".into()));
            assert!(grant.await.is_err());
            let woke = c.helper_ready_epoch() != epoch;
            assert_eq!(woke, matches!(then, Then::Lapses | Then::Moves), "{then:?}");
            if then == Then::Taken {
                while rx.try_recv().is_ok() {}
                let mut grant = Box::pin(c.grant_allow_checked(&dev, &addrs, ip("93.184.216.145"), 600));
                assert!((&mut grant).now_or_never().is_none());
                c.complete(rx.try_recv().unwrap(), &OpResult::Ok);
                assert!(grant.await.is_ok());
                assert_eq!(c.helper_ready_epoch(), epoch, "the share is full again");
                c.revoke_allow(&dev, &[filler(0)]);
                assert_ne!(c.helper_ready_epoch(), epoch, "room for `b`");
            }
        }
    }

    /// A connected helper returning `no_set` and then reporting `RULES_REPAIRED` with the
    /// recreated set wakes rolled-back deferred allow expansion without any reconnect or neighbour
    /// event.
    #[tokio::test]
    async fn rules_repaired_with_recreated_set_wakes_deferred_expansion_after_no_set() {
        let f = fake(Duration::ZERO);
        let mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x33];
        let dev = crate::neighbours::format_mac(&mac);
        let src1: IpAddr = "192.168.1.61".parse().unwrap();
        let src_new: IpAddr = "192.168.1.62".parse().unwrap();
        let dst: IpAddr = "93.184.216.142".parse().unwrap();
        f.st().fail_dst = vec![(dst, "no_set".into())];

        let cfg: EdgeConfig = serde_json::from_value(serde_json::json!({
            "edge": {"id": "e-01", "name": "test-edge"},
            "unifi": {
                "controller": {"generation": crate::testkit::GENERATION},
                "networks": [{"network": "lan", "destination": "enforce"}],
            },
            "profiles": {
                "lan": {
                    "upstream_group": "g",
                    "temporary_allows": {
                        "self_service": true,
                        "ips": true,
                        "max_duration": "1h"
                    }
                }
            },
            "upstreams": {"up1": {"addr": "1.1.1.1:53", "proto": "udp"}},
            "upstream_groups": {"g": {"upstreams": ["up1"], "strategy": "failover"}},
            "firewall": {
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
        let make_tbl = || {
            let mut tbl = crate::dns::interfaces::Table::default();
            tbl.names.insert(2, Arc::from("br0"));
            tbl.addrs.insert("192.168.1.1".parse().unwrap(), 2);
            tbl
        };
        edge.dns.interfaces.set_with_local_uncertainty(make_tbl(), false);
        edge.neighbours
            .replace_on(&crate::bypass::tests::on_br0(&[(src1, mac), (src_new, mac)]));
        let mut stored = crate::allows::tests::allow("a-noset-rec", picket_api::logs::AllowKind::Ip, 1800);
        stored.device = dev.clone();
        stored.source_addr = src1.to_string();
        stored.target = dst.to_string();
        stored.addresses = vec![src1.to_string()];
        edge.allows.upsert(stored).unwrap();
        edge.active.store(Arc::new(crate::bypass::tests::active(rt)));
        edge.fw.config_active(&cfg, &edge.assignment);
        edge.dns.interfaces.mark_unavailable();

        let ctl = tokio::spawn(Arc::clone(&edge.fw).run_control());
        let fast = tokio::spawn(Arc::clone(&edge.fw).run_fast());
        let rechecks = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));
        assert!(
            until(Duration::from_secs(3), || {
                edge.fw.seeded.load(Relaxed) && edge.fw.helper_grant_ready() && edge.fw.state.load().rules_ok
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

        // Helper recreates `picket4` on the existing control connection (no reconnect!).
        f.st().fail_dst.clear();
        f.event(
            kind::RULES_REPAIRED,
            serde_json::json!({
                "missing": ["set:picket4"],
                "recreated_sets": ["picket4"],
                "since_verified_ms": 5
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

    #[tokio::test]
    async fn seed_overlapping_networks_revoking_one_allow_keeps_other_and_withholds_unestablished() {
        let f = fake(Duration::ZERO);
        let mac_a: Mac = [0x02, 0, 0, 0, 0, 0x1a];
        let mac_b: Mac = [0x02, 0, 0, 0, 0, 0x1b];
        let shared: IpAddr = "192.168.1.10".parse().unwrap();
        let unestablished: IpAddr = "192.168.1.99".parse().unwrap();
        let dst: IpAddr = "198.51.100.40".parse().unwrap();

        let k_a = FwKey {
            set: SetId::P4,
            src: Some(shared),
            dst,
            ingress: IfName::new("br0"),
        };
        let k_b = FwKey {
            set: SetId::P4,
            src: Some(shared),
            dst,
            ingress: IfName::new("br10"),
        };
        let k_unest = FwKey {
            set: SetId::P4,
            src: Some(unestablished),
            dst,
            ingress: IfName::new("br0"),
        };
        let other_ip: IpAddr = "192.168.1.73".parse().unwrap();
        let k_contradicted = FwKey {
            set: SetId::P4,
            src: Some(other_ip),
            dst,
            ingress: IfName::new("br10"),
        };

        f.st().dump.insert(
            sets::PICKET4.into(),
            vec![
                k_a.entry(300),
                k_b.entry(300),
                k_unest.entry(300),
                k_contradicted.entry(300),
            ],
        );

        let (c, _ctl) = client_h(&f.path);
        let mut tbl = crate::dns::interfaces::Table::default();
        tbl.names.insert(2, Arc::from("br0"));
        tbl.names.insert(3, Arc::from("br10"));
        tbl.addrs.insert("192.168.1.1".parse().unwrap(), 2);
        tbl.addrs.insert("192.168.1.254".parse().unwrap(), 3);
        let net4: ipnet::IpNet = "192.168.1.0/24".parse().unwrap();
        tbl.nets.push((net4, 2));
        tbl.nets.push((net4, 3));
        c.interfaces.set(tbl);
        c.neighbours
            .replace_on(&[(shared, mac_a, 2), (shared, mac_b, 3), (other_ip, mac_b, 3)]);

        let make_allow = |id: &str, dev: String, addrs: Vec<String>| {
            let mut a = crate::allows::tests::allow(id, picket_api::logs::AllowKind::Ip, 1800);
            a.device = dev;
            a.source_addr = shared.to_string();
            a.target = dst.to_string();
            a.addresses = addrs;
            a
        };
        let dev_a = crate::neighbours::format_mac(&mac_a);
        let dev_b = crate::neighbours::format_mac(&mac_b);
        c.allows
            .upsert(make_allow(
                "a-ov-a",
                dev_a.clone(),
                vec![
                    shared.to_string(),
                    unestablished.to_string(),
                    other_ip.to_string(),
                ],
            ))
            .unwrap();
        c.allows
            .upsert(make_allow(
                "a-ov-b",
                dev_b.clone(),
                vec![shared.to_string(), unestablished.to_string()],
            ))
            .unwrap();

        let cfg: EdgeConfig = serde_json::from_value(serde_json::json!({
            "unifi": {"networks": [
                {"network": "iot", "destination": "enforce"},
                {"network": "lan", "destination": "enforce"},
            ]},
            "firewall": {"ack_wait_ms": 3000},
        }))
        .unwrap();
        let mut a = crate::testkit::assignment("lan", vec![]);
        a.networks = vec![
            picket_api::unifi::NetworkAssignment {
                id: "iot".into(),
                subnets: vec!["192.168.1.1/24".into()],
                profile: Some("lan".into()),
                ..Default::default()
            },
            picket_api::unifi::NetworkAssignment {
                id: "lan".into(),
                subnets: vec!["192.168.1.254/24".into()],
                profile: Some("lan".into()),
                ..Default::default()
            },
        ];
        c.prepare(&cfg).await.unwrap();
        c.config_active(&cfg, &crate::testkit::assignments(a));
        assert!(until(Duration::from_secs(3), || c.seeded.load(Relaxed)).await);

        // Each network's entry is owned by the device on THAT link. An entry of an ambiguous source
        // (two owners, no link evidence), and one whose address another device has now, go.
        assert!(c.holds_allow(&dev_a, &k_a), "A owns br0 entry");
        assert!(c.holds_allow(&dev_b, &k_b), "B owns br10 entry");
        assert!(!c.holds_allow(&dev_a, &k_b), "A does not own br10 entry");
        assert!(!c.holds_allow(&dev_b, &k_a), "B does not own br0 entry");
        assert!(
            !c.holds_allow(&dev_a, &k_unest) && !c.holds_allow(&dev_b, &k_unest),
            "ambiguous source without link evidence must withhold ownership during seed"
        );
        assert!(
            !c.holds_allow(&dev_a, &k_contradicted) && !c.holds_allow(&dev_b, &k_contradicted),
            "contradicted allow entry must withhold allow ownership"
        );
        assert!(
            until(Duration::from_secs(3), || {
                let deleted = &f.st().deleted;
                [&k_unest, &k_contradicted]
                    .iter()
                    .all(|k| deleted.iter().any(|e| e.src == k.src))
            })
            .await,
            "the kernel's entries go"
        );
        // #2518: device B's next sight of the address must not make A's allow its own.
        c.neighbour_event(NeighbourEvent::Gained {
            mac: mac_b,
            ip: other_ip,
        });
        assert!(c.live_exp(&k_contradicted).is_none());
        assert!(
            c.shadow().grants_of(&mac_b, c.now_s()).is_empty(),
            "device A's stored IP allow must not be promoted into a DNS grant for device B"
        );

        // Revoking A's allow removes only br0's entry and leaves B's br10 entry intact.
        c.revoke_allow(&dev_a, &[k_a.unscoped()]);
        assert!(c.live_exp(&k_a).is_none(), "A's br0 entry revoked");
        assert!(c.holds_allow(&dev_b, &k_b), "B's br10 entry preserved");
        assert!(c.live_exp(&k_b).is_some());
    }

    /// #2544, #2518: before the firewall is seeded, an allow is revoked, and an address of another one
    /// turns up at another device. The seed takes neither entry for an answer's.
    #[tokio::test]
    async fn allows_that_change_before_the_seed_open_no_entry() {
        let f = fake(Duration::ZERO);
        let (revoked, moved, answer) = (
            pkey("192.168.1.50", "100.100.100.100"),
            pkey("192.168.1.51", "100.100.100.101"),
            pkey("192.168.1.50", "100.100.100.102"),
        );
        let dump = [revoked, moved, answer].iter().map(|k| k.entry(300)).collect();
        f.st().dump.insert(sets::PICKET4.into(), dump);
        let (a, b) = ([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]);
        let device = crate::neighbours::format_mac(&a);
        let (logs, _rx) = LogProducer::new("b".into(), Arc::default());
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("allows.json");
        let before = AllowsStore::load(&file, logs.clone());
        for (id, k) in [("a-revoked", &revoked), ("a-moved", &moved)] {
            let mut allow = crate::allows::tests::allow(id, picket_api::logs::AllowKind::Ip, 1800);
            allow.device.clone_from(&device);
            allow.target = k.dst.to_string();
            allow.addresses = vec![k.src.unwrap().to_string()];
            before.upsert(allow).unwrap();
        }
        let c = FwClient::new(
            FwTuning {
                socket: f.path.clone(),
                ..FwTuning::default()
            },
            Neighbours::new(),
            Interfaces::new(),
            Conditions::new(logs.clone()),
            logs.clone(),
            Clock::fixed(true),
            AllowsStore::load(&file, logs),
        );
        c.set_needed(true);
        c.neighbours
            .replace(&[(revoked.src.unwrap(), a), (moved.src.unwrap(), b)]);
        c.neighbour_event(NeighbourEvent::Gained {
            mac: b,
            ip: moved.src.unwrap(),
        });
        let action = picket_api::logs::AllowAction::Revoked;
        assert_eq!(c.allows.end(&["a-revoked".into()], action, "core").len(), 1);
        c.revoke_allow(&device, &[revoked.unscoped()]);
        assert!(c.allows.list()[0].addresses.is_empty(), "the address moved");
        let _ctl = tokio::spawn(Arc::clone(&c).run_control());
        let _fast = tokio::spawn(Arc::clone(&c).run_fast());
        ready(&c).await;
        assert!(c.live_exp(&revoked).is_none() && c.live_exp(&moved).is_none());
        assert!(c.live_exp(&answer).is_some());
        assert!(c.shadow().grants_of(&b, c.now_s()).is_empty());
        assert_eq!(c.shadow().grants_of(&a, c.now_s()).len(), 1, "the answer's alone");
        let gone = |k: &FwKey| f.st().deleted.iter().any(|e| e.dst == k.dst);
        assert!(until(Duration::from_secs(3), || gone(&revoked) && gone(&moved)).await);
    }

    /// With one device's allow ended, another's of the same address pair takes an entry only where the
    /// neighbour table places it: on the entry's own interface.
    #[test]
    fn an_ended_allow_leaves_its_entry_to_no_other_device() {
        let mac: Mac = [0x02, 0, 0, 0, 0, 2];
        let of = |ended| SeededAllow {
            owners: vec![owner_of_mac(&mac)],
            ended,
        };
        let owner = Some(owner_of_mac(&mac));
        assert_eq!(match_seeded_allow_owner(&of(false), None, false), owner);
        assert_eq!(match_seeded_allow_owner(&of(true), None, false), None);
        assert_eq!(match_seeded_allow_owner(&of(true), Some(mac), false), None);
        assert_eq!(match_seeded_allow_owner(&of(true), Some(mac), true), owner);
    }

    /// A revoked allow's entry outlives a restart in which nothing closed it: the next start still knows
    /// that it isn't an answer's, until a reconcile finds it gone.
    #[tokio::test]
    async fn a_revoked_allows_entry_is_closed_after_another_restart() {
        let f = fake(Duration::ZERO);
        let k = pkey("192.168.1.50", "100.100.100.100");
        f.st().dump.insert(sets::PICKET4.into(), vec![k.entry(300)]);
        let mac = [0x02, 0, 0, 0, 0, 1];
        let (logs, _rx) = LogProducer::new("b".into(), Arc::default());
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("allows.json");
        let load = || AllowsStore::load(&file, logs.clone());
        let mut allow = crate::allows::tests::allow("a-1", picket_api::logs::AllowKind::Ip, 1800);
        allow.device = crate::neighbours::format_mac(&mac);
        allow.target = k.dst.to_string();
        allow.addresses = vec![k.src.unwrap().to_string()];
        load().upsert(allow).unwrap();
        // The first start ends it, and stops before it reached the helper.
        let action = picket_api::logs::AllowAction::Revoked;
        assert_eq!(load().end(&["a-1".into()], action, "core").len(), 1);

        let c = FwClient::new(
            FwTuning {
                socket: f.path.clone(),
                ..FwTuning::default()
            },
            Neighbours::new(),
            Interfaces::new(),
            Conditions::new(logs.clone()),
            logs.clone(),
            Clock::fixed(true),
            load(),
        );
        c.neighbours.replace(&[(k.src.unwrap(), mac)]);
        let _ctl = tokio::spawn(Arc::clone(&c).run_control());
        let _fast = tokio::spawn(Arc::clone(&c).run_fast());
        ready(&c).await;
        assert!(c.live_exp(&k).is_none(), "no answer's");
        let deleted = || f.st().deleted.iter().any(|e| e.src == k.src);
        assert!(until(Duration::from_secs(3), deleted).await);
        assert_eq!(load().snapshot().closing.len(), 1, "not seen gone yet");
        // Nor with an op on its way to the helper.
        let op = Arc::clone(&c.queued);
        // Nor is one whose allow the map still holds: the revocation is on its way to it.
        {
            let mut sh = c.shadow();
            let now = c.now_s();
            sh.upsert(k, now + 300, Some(now + 300), owner_of_mac(&mac), now);
            sh.mark_seeded(&k);
            let kernel = [(SetId::P4, vec![(k, 300)])];
            let none = std::collections::HashSet::new();
            let d = reconcile_diff(&sh, &kernel, now, now + 1, &none);
            assert!(d.deletes.is_empty() && d.shortenings.is_empty());
            assert_eq!(unaccounted(&sh, &kernel, now, now + 1, &none, &d).len(), 1);
            sh.remove(&k);
        }
        f.st().dump.clear();
        c.reconcile_soon();
        assert!(until(Duration::from_secs(5), || !c.reconcile_due()).await);
        assert_eq!(load().snapshot().closing.len(), 1);
        drop(op);
        // Asked again: the one before may still be at work.
        let known = || {
            c.reconcile_soon();
            load().snapshot().closing.is_empty()
        };
        assert!(until(Duration::from_secs(5), known).await);
    }

    /// #2518: a start that can't tell which allows there were takes no device's entry for an answer's.
    #[tokio::test]
    async fn seed_with_unknown_allows_opens_no_entry() {
        let f = fake(Duration::ZERO);
        let k = pkey("192.168.1.50", "100.100.100.100");
        f.st().dump.insert(sets::PICKET4.into(), vec![k.entry(300)]);
        let (logs, _rx) = LogProducer::new("b".into(), Arc::default());
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("allows.json");
        std::fs::write(&file, b"{broken").unwrap();
        let c = FwClient::new(
            FwTuning {
                socket: f.path.clone(),
                ..FwTuning::default()
            },
            Neighbours::new(),
            Interfaces::new(),
            Conditions::new(logs.clone()),
            logs.clone(),
            Clock::fixed(true),
            AllowsStore::load(&file, logs),
        );
        let mac = [0x02, 0, 0, 0, 0, 1];
        c.neighbours.replace(&[(k.src.unwrap(), mac)]);
        let _ctl = tokio::spawn(Arc::clone(&c).run_control());
        let _fast = tokio::spawn(Arc::clone(&c).run_fast());
        ready(&c).await;
        assert!(c.live_exp(&k).is_none());
        assert!(c.shadow().grants_of(&mac, c.now_s()).is_empty());
        let deleted = || f.st().deleted.iter().any(|e| e.src == k.src);
        assert!(
            until(Duration::from_secs(3), deleted).await,
            "the kernel's goes too"
        );
        let known = || file.exists();
        assert!(until(Duration::from_secs(5), known).await, "the next start knows");
    }

    /// #2558: an answer given on one network opens nothing for the device's addresses on another whose
    /// policy lets answers open no entries: not for one it has there, nor for a new one, nor for what an
    /// earlier run left. A temporary allow does.
    #[tokio::test]
    async fn answers_open_nothing_on_a_network_with_entries_off() {
        let f = fake(Duration::ZERO);
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let (on, off, off2, on2) = (
            ip("192.168.1.50"),
            ip("192.168.2.50"),
            ip("192.168.2.51"),
            ip("192.168.1.51"),
        );
        let (dst, dst2) = (ip("100.100.100.100"), ip("100.100.100.101"));
        let key = |src: IpAddr, dst| FwKey {
            set: SetId::P4,
            src: Some(src),
            dst,
            ingress: IfName::new(if src == on || src == on2 { "br0" } else { "br2" }),
        };
        let left = ip("100.100.100.102");
        let dump = vec![key(on, left).entry(300), key(off, left).entry(300)];
        f.st().dump.insert(sets::PICKET4.into(), dump);

        let c = client(&f.path);
        let mut tbl = crate::dns::interfaces::Table::default();
        for (link, name, addr, net) in [
            (2, "br0", "192.168.1.1", "192.168.1.0/24"),
            (3, "br2", "192.168.2.1", "192.168.2.0/24"),
        ] {
            tbl.names.insert(link, Arc::from(name));
            tbl.addrs.insert(ip(addr), link);
            tbl.nets.push((net.parse().unwrap(), link));
        }
        c.interfaces.set(tbl);
        let mac: Mac = [0x02, 0, 0, 0, 0, 1];
        let mut at = vec![(on, mac, 2), (off, mac, 3)];
        c.neighbours.replace_on(&at);
        let cfg: EdgeConfig = serde_json::from_value(serde_json::json!({
            "unifi": {"networks": [
                {"network": "a", "destination": "enforce", "add_entries": true},
                {"network": "b", "destination": "enforce", "add_entries": false},
            ]},
            "firewall": {"ack_wait_ms": 3000},
        }))
        .unwrap();
        let mut a = crate::testkit::assignment("lan", vec![]);
        a.networks = [("a", "192.168.1.1/24"), ("b", "192.168.2.1/24")]
            .map(|(id, net)| picket_api::unifi::NetworkAssignment {
                id: id.into(),
                subnets: vec![net.into()],
                profile: Some("lan".into()),
                ..Default::default()
            })
            .into();
        c.prepare(&cfg).await.unwrap();
        c.config_active(&cfg, &crate::testkit::assignments(a));
        let gone = |k: FwKey| f.st().deleted.iter().any(|e| (e.src, e.dst) == (k.src, k.dst));
        assert!(until(Duration::from_secs(5), || gone(key(off, left))).await);
        assert!(c.live_exp(&key(off, left)).is_none());
        assert!(c.live_exp(&key(on, left)).is_some(), "the other network's stays");

        // One device on both networks.
        assert_eq!(ensure_mac(&c, on, mac, dst, 300).await.refusal, None);
        assert!(c.live_exp(&key(on, dst)).is_some());
        assert!(c.live_exp(&key(off, dst)).is_none());
        // It moves there, and back.
        for (new, link, opens) in [(off2, 3, false), (on2, 2, true)] {
            at.push((new, mac, link));
            c.neighbours.replace_on(&at);
            c.neighbour_event(NeighbourEvent::Gained { mac, ip: new });
            assert_eq!(c.live_exp(&key(new, dst)).is_some(), opens, "{new}");
        }

        // A query that began before entries were turned off there ends after it.
        assert_eq!(ensure_mac(&c, off, mac, dst, 300).await.refusal, None);
        assert!(c.live_exp(&key(off, dst)).is_none());

        // A temporary allow opens it there, and no answer's time is added to it.
        let device = crate::neighbours::format_mac(&mac);
        let keys = c.grant_allow(&device, &[on, off], dst2, 60).await.unwrap();
        assert_eq!(ensure_mac(&c, on, mac, dst2, 300).await.refusal, None);
        c.neighbour_event(NeighbourEvent::Gained { mac, ip: off });
        assert!(c.holds_allow(&device, &key(off, dst2)));
        c.revoke_allow(&device, &keys);
        assert!(c.live_exp(&key(off, dst2)).is_none());
        assert!(c.live_exp(&key(on, dst2)).is_some(), "the answer's");
    }

    #[tokio::test]
    async fn seed_dns_and_ip_allow_overlap_closes_conservatively_and_next_dns_restores() {
        let f = fake(Duration::ZERO);
        let mac_a: Mac = [0x02, 0, 0, 0, 0, 0x2a];
        let src: IpAddr = "192.168.1.20".parse().unwrap();
        let dst: IpAddr = "198.51.100.41".parse().unwrap();
        let k = pkey("192.168.1.20", "198.51.100.41");
        f.st().dump.insert(sets::PICKET4.into(), vec![k.entry(300)]);

        let (c, _ctl) = client_h(&f.path);
        let _fast = tokio::spawn(Arc::clone(&c).run_fast());
        let mut tbl = crate::dns::interfaces::Table::default();
        tbl.names.insert(2, Arc::from("br0"));
        tbl.addrs.insert("192.168.1.1".parse().unwrap(), 2);
        tbl.nets.push(("192.168.1.0/24".parse().unwrap(), 2));
        c.interfaces.set(tbl);
        c.neighbours.replace_on(&[(src, mac_a, 2)]);

        let dev_a = crate::neighbours::format_mac(&mac_a);
        let mut allow = crate::allows::tests::allow("a-overlap", picket_api::logs::AllowKind::Ip, 1800);
        allow.device = dev_a.clone();
        allow.source_addr = src.to_string();
        allow.target = dst.to_string();
        allow.addresses = vec![src.to_string()];
        c.allows.upsert(allow).unwrap();

        let cfg: EdgeConfig = serde_json::from_value(serde_json::json!({
            "unifi": {"networks": [{"network": "lan", "destination": "enforce"}]},
            "firewall": {"ack_wait_ms": 3000},
        }))
        .unwrap();
        let mut a = crate::testkit::assignment("lan", vec![]);
        a.networks[0].subnets = vec!["192.168.1.1/24".into()];
        c.prepare(&cfg).await.unwrap();
        c.config_active(&cfg, &crate::testkit::assignments(a));
        assert!(
            until(Duration::from_secs(3), || {
                c.seeded.load(Relaxed) && c.fast_up.load(Relaxed)
            })
            .await
        );

        // Seed conservatively records the overlapping entry as allow-only (dns_exp = None).
        {
            let sh = c.shadow();
            let e = sh.get(&k).expect("seeded entry present");
            assert_eq!(e.dns_exp, 0, "seed cannot prove DNS provenance");
            assert!(e.allow_exp > 0);
        }
        // Revoking the IP allow closes the entry conservatively and sends a kernel Delete.
        c.revoke_allow(&dev_a, &[k.unscoped()]);
        assert!(c.live_exp(&k).is_none());
        assert!(
            until(Duration::from_secs(2), || {
                f.st().deleted.iter().any(|e| e.dst == dst)
            })
            .await,
            "conservative closure deletes kernel entry"
        );

        // The next DNS answer restores the entry cleanly with DNS provenance.
        let dev_key = DeviceKey::Mac(mac_a);
        let addrs = [FwAddr {
            ip: dst,
            client_ttl: 300,
        }];
        let out = c
            .ensure(&FwRequest {
                client: src,
                ingress: Some(2),
                device: &dev_key,
                profile: "lan",
                firewall: &ProfileFirewall {
                    confirm_before_answer: true,
                    ..ProfileFirewall::default()
                },
                addrs: &addrs,
                ttl_cap: None,
            })
            .await;
        assert_eq!(out.refusal, None, "{out:?}");
        assert!(c.live_exp(&k).is_some());
        assert!(c.shadow().get(&k).unwrap().dns_exp > 0);
    }

    #[tokio::test]
    async fn enabling_destination_protection_expands_stored_ip_allows_without_reconnect_or_neighbour_event() {
        let f = fake(Duration::ZERO);
        let mac = crate::neighbours::parse_mac("aa:bb:cc:dd:ee:88").unwrap();
        let dev = crate::neighbours::format_mac(&mac);
        let src1: IpAddr = "192.168.1.71".parse().unwrap();
        let src2: IpAddr = "192.168.1.72".parse().unwrap();
        let dst: IpAddr = "93.184.216.155".parse().unwrap();

        let make_cfg = |dest_mode: &str| -> EdgeConfig {
            serde_json::from_value(serde_json::json!({
                "profiles": {
                    "lan": {
                        "temporary_allows": {
                            "self_service": true,
                            "max_duration": "1h",
                            "ips": true
                        }
                    }
                },
                "unifi": {
                    "controller": {"generation": crate::testkit::GENERATION},
                    "networks": [
                        {"network": crate::testkit::NETWORK, "redirect": true, "destination": dest_mode}
                    ]
                },
                "firewall": {"ack_wait_ms": 3000}
            }))
            .unwrap()
        };

        // Start with redirect enabled (helper connected!) and destination protection OFF.
        let cfg_off = make_cfg("off");
        let (_dir, edge, bypass, rt_off) = crate::bypass::tests::build_offline_test_edge_with_fw_tuning(
            &cfg_off,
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
        tbl.nets.push(("192.168.1.0/24".parse().unwrap(), 2));
        edge.dns.interfaces.set_with_local_uncertainty(tbl, false);
        edge.neighbours
            .replace_on(&crate::bypass::tests::on_br0(&[(src1, mac), (src2, mac)]));

        let mut stored =
            crate::allows::tests::allow("a-expand-on-enable", picket_api::logs::AllowKind::Ip, 1800);
        stored.device = dev.clone();
        stored.source_addr = src1.to_string();
        stored.target = dst.to_string();
        stored.addresses = vec![src1.to_string()];
        edge.allows.upsert(stored).unwrap();
        edge.active.store(Arc::new(crate::bypass::tests::active(rt_off)));
        edge.fw.config_active(&cfg_off, &edge.assignment);

        let ctl = tokio::spawn(Arc::clone(&edge.fw).run_control());
        let fast = tokio::spawn(Arc::clone(&edge.fw).run_fast());
        let rechecks = tokio::spawn(Arc::clone(&bypass).run_rechecks(Arc::clone(&edge)));
        assert!(
            until(Duration::from_secs(3), || {
                edge.fw.seeded.load(Relaxed) && edge.fw.state.load().rules_ok
            })
            .await
        );
        let hellos_before = f.st().hellos;
        assert!(!edge.allows.list()[0].addresses.contains(&src2.to_string()));

        // Turn destination protection ON for br0 without reconnecting or emitting neighbour events.
        let cfg_on = make_cfg("enforce");
        let rt_on = Arc::new(crate::dns::runtime::DnsRuntime::build(Arc::new(cfg_on.clone())).unwrap());
        edge.active.store(Arc::new(crate::bypass::tests::active(rt_on)));
        edge.fw.config_active(&cfg_on, &edge.assignment);

        assert!(
            until(Duration::from_secs(3), || {
                edge.allows.list()[0].addresses.contains(&src2.to_string())
                    && edge.fw.holds_allow(&dev, &pkey("192.168.1.71", "93.184.216.155"))
                    && edge.fw.holds_allow(&dev, &pkey("192.168.1.72", "93.184.216.155"))
            })
            .await,
            "enabling destination protection must expand stored IP allows to all device addresses: {:?}",
            edge.allows.list()
        );
        assert_eq!(f.st().hellos, hellos_before, "no helper reconnect occurred");

        rechecks.abort();
        ctl.abort();
        fast.abort();
    }

    #[tokio::test]
    async fn refused_apply_preserves_live_conditions() {
        let f = fake(Duration::ZERO);
        let (c, _ctl) = client_h(&f.path);
        let mut tbl = crate::dns::interfaces::Table::default();
        tbl.names.insert(2, Arc::from("br0"));
        tbl.addrs.insert("192.168.1.1".parse().unwrap(), 2);
        tbl.nets.push(("192.168.1.0/24".parse().unwrap(), 2));
        c.interfaces.set(tbl);

        // First apply succeeds with live conditions (`redirect_missing: ["ipv4"]`).
        f.st()
            .apply_responses
            .push_back(picket_api::helper::ApplyResponse {
                ok: true,
                rules_ok: true,
                pending: vec![],
                conditions: picket_api::helper::Conditions {
                    redirect_missing: vec!["ipv4".into()],
                    ..Default::default()
                },
            });
        let cfg1: EdgeConfig = serde_json::from_value(serde_json::json!({
            "unifi": {"networks": [{"network": "lan", "destination": "monitor"}]},
        }))
        .unwrap();
        let mut a = crate::testkit::assignment("lan", vec![]);
        a.networks[0].subnets = vec!["192.168.1.1/24".into()];
        let assign = crate::testkit::assignments(a);
        c.prepare(&cfg1).await.unwrap();
        c.config_active(&cfg1, &assign);
        assert!(
            until(Duration::from_secs(3), || {
                c.conditions
                    .is_set(condition_kind::REDIRECT_MISSING, Some("ipv4"))
            })
            .await,
            "initial live condition applied"
        );

        // Second apply is refused (`ok: false`) with empty default conditions: must NOT clear live conditions!
        f.st()
            .apply_responses
            .push_back(picket_api::helper::ApplyResponse {
                ok: false,
                rules_ok: false,
                pending: vec!["reset:picket4-br0:in_use".into()],
                conditions: picket_api::helper::Conditions::default(),
            });
        let applies_before = f.st().applies.len();
        let cfg2: EdgeConfig = serde_json::from_value(serde_json::json!({
            "unifi": {"networks": [{"network": "lan", "destination": "enforce"}]},
        }))
        .unwrap();
        c.config_active(&cfg2, &assign);
        assert!(
            until(Duration::from_secs(3), || {
                f.st().applies.len() > applies_before && c.state.load().apply_error.is_some()
            })
            .await,
            "refused apply recorded apply_error"
        );
        assert!(
            c.conditions
                .is_set(condition_kind::REDIRECT_MISSING, Some("ipv4")),
            "refused apply must not clear live conditions"
        );
    }

    #[tokio::test]
    async fn older_status_does_not_overwrite_newer_apply_result() {
        let f = fake(Duration::ZERO);
        let (c, _ctl) = client_h(&f.path);
        let mut tbl = crate::dns::interfaces::Table::default();
        tbl.names.insert(2, Arc::from("br0"));
        tbl.addrs.insert("192.168.1.1".parse().unwrap(), 2);
        tbl.nets.push(("192.168.1.0/24".parse().unwrap(), 2));
        c.interfaces.set(tbl);

        // Queue an older STATUS event (rules_ok=false, redirect_missing=["ipv4"]) directly before
        // the newer APPLY reply (rules_ok=true, redirect_missing=[]) on the same control stream.
        f.st().before_apply_reply = Some(Frame {
            kind: kind::STATUS.into(),
            id: None,
            data: serde_json::json!({
                "rules_ok": false,
                "rejects": 0,
                "conditions": {"redirect_missing": ["ipv4"]}
            }),
        });
        f.st()
            .apply_responses
            .push_back(picket_api::helper::ApplyResponse {
                ok: true,
                rules_ok: true,
                pending: vec![],
                conditions: picket_api::helper::Conditions::default(),
            });

        let cfg: EdgeConfig = serde_json::from_value(serde_json::json!({
            "unifi": {"networks": [{"network": "lan", "destination": "enforce"}]},
        }))
        .unwrap();
        let mut a = crate::testkit::assignment("lan", vec![]);
        a.networks[0].subnets = vec!["192.168.1.1/24".into()];
        c.prepare(&cfg).await.unwrap();
        c.config_active(&cfg, &crate::testkit::assignments(a));

        assert!(
            until(Duration::from_secs(3), || {
                !f.st().applies.is_empty() && c.state.load().rules_ok
            })
            .await
        );
        // Yield briefly to confirm no out-of-order background status task overwrites the apply state.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(c.state.load().rules_ok);
        assert!(
            !c.conditions
                .is_set(condition_kind::REDIRECT_MISSING, Some("ipv4"))
        );
    }

    #[tokio::test]
    async fn prepare_rejects_empty_apply_when_persist_is_pending() {
        let f = fake(Duration::ZERO);
        let (c, _ctl) = client_h(&f.path);
        let no_helper: EdgeConfig = serde_json::from_value(serde_json::json!({})).unwrap();

        // 1. pending includes "persist" -> rejected.
        c.set_needed(true);
        f.st()
            .apply_responses
            .push_back(picket_api::helper::ApplyResponse {
                ok: true,
                rules_ok: true,
                pending: vec!["persist".into()],
                conditions: Default::default(),
            });
        assert!(
            c.prepare(&no_helper).await.is_err(),
            "prepare must fail when empty apply reports pending persist"
        );

        // 2. rules_ok=false while not disabled -> rejected.
        c.set_needed(true);
        f.st()
            .apply_responses
            .push_back(picket_api::helper::ApplyResponse {
                ok: true,
                rules_ok: false,
                pending: vec![],
                conditions: Default::default(),
            });
        assert!(
            c.prepare(&no_helper).await.is_err(),
            "prepare must fail when empty apply has rules_ok=false and helper is enabled"
        );

        // 3. rules_ok=false only because helper is disabled (and no persist pending) -> accepted.
        c.set_needed(true);
        f.st()
            .apply_responses
            .push_back(picket_api::helper::ApplyResponse {
                ok: true,
                rules_ok: false,
                pending: vec![],
                conditions: picket_api::helper::Conditions {
                    helper_disabled: true,
                    ..Default::default()
                },
            });
        c.prepare(&no_helper)
            .await
            .expect("disabled helper with persisted empty apply is accepted");
        assert!(!c.needed());
    }

    #[tokio::test]
    async fn superseded_apply_does_not_report_rules_ok_while_newer_policy_waits() {
        let f = fake(Duration::ZERO);
        let (c, _ctl) = client_h(&f.path);
        let mut tbl = crate::dns::interfaces::Table::default();
        tbl.names.insert(2, Arc::from("br0"));
        tbl.addrs.insert("192.168.1.1".parse().unwrap(), 2);
        tbl.nets.push(("192.168.1.0/24".parse().unwrap(), 2));
        c.interfaces.set(tbl);

        let pause1 = Arc::new(Notify::new());
        f.st().pause_apply = Some(Arc::clone(&pause1));
        let mut a = crate::testkit::assignment("lan", vec![]);
        a.networks[0].subnets = vec!["192.168.1.1/24".into()];
        let assign = crate::testkit::assignments(a);

        // Apply #1 (Monitor) is held in flight.
        let cfg1: EdgeConfig = serde_json::from_value(serde_json::json!({
            "unifi": {"networks": [{"network": "lan", "destination": "monitor"}]},
        }))
        .unwrap();
        c.prepare(&cfg1).await.unwrap();
        c.config_active(&cfg1, &assign);
        assert!(until(Duration::from_secs(3), || f.st().applies.len() == 1).await);

        // Supersede with policy #2 (Enforce) before apply #1 replies, and pause apply #2 too!
        let pause2 = Arc::new(Notify::new());
        f.st().pause_apply = Some(Arc::clone(&pause2));
        let cfg2: EdgeConfig = serde_json::from_value(serde_json::json!({
            "unifi": {"networks": [{"network": "lan", "destination": "enforce"}]},
        }))
        .unwrap();
        c.config_active(&cfg2, &assign);

        // Release apply #1 (which responds ok=true, rules_ok=true), while apply #2 is still held.
        pause1.notify_one();
        assert!(
            until(Duration::from_secs(3), || f.st().applies.len() == 2).await,
            "newer policy apply #2 started"
        );
        assert!(
            !c.state.load().rules_ok,
            "superseded apply #1 must not mark rules_ok true while newer policy waits"
        );

        // Once apply #2 completes, rules_ok becomes true.
        pause2.notify_one();
        assert!(until(Duration::from_secs(3), || c.state.load().rules_ok).await);
    }
}
