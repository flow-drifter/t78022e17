//! The live side of edges (core.md §4, api.md §3): one session per edge, the registry of pinned
//! keys the edge port checks on every request, and each edge's last reported state.
//!
//! - **One session per edge:** a newer session replaces the older, which is told to close; a
//!   message from a replaced session changes nothing ([`Hub::is_current`]).
//! - **`changed`:** each session has a `watch` slot holding the newest ETag to announce, so a
//!   slow session holds one pending message, never a queue (README §2, Bounded).
//! - **Live state** ([`EdgeLive`]) is what the edge last reported: the hello, the last
//!   heartbeat, its conditions, `have`, `applied`, `versions`. It is written by the database
//!   writer right after the commit that stored it, so it follows `edge_status` in commit order,
//!   and it is loaded from `edge_status` at start, so a restart forgets nothing the edge said.
//! - **Key changes** (api.md §1): a session registers only while the registry pins its key to
//!   its edge (checked under the sessions lock, so a refresh that follows closes it), and a
//!   registry refresh closes every session whose key went away. An admission's early registry
//!   entry is skipped when a refresh ran since its database read ([`Hub::note_registered`]), so a
//!   replaced key never returns to the registry.
//! - **Session message rates:** an edge's heartbeat is stored at most once per
//!   [`HEARTBEAT_STORE_EVERY`], counted from the arrival of the last stored one; one arriving
//!   sooner only updates the live copy, and the next one after the interval is stored (running
//!   totals lose nothing). One naming a new redirect target gets a dedicated early store per
//!   interval, and controller state transitions (NAT results/rules or controller write results)
//!   share a separate bounded allowance of [`HEARTBEAT_NAT_EARLY_MAX`] early stores per interval,
//!   and active UniFi assignment changes get their own bounded allowance of
//!   [`HEARTBEAT_ASSIGNMENT_EARLY_MAX`] early stores per interval so controller NAT transitions
//!   cannot starve assignment status updates (or a new listener target) while keeping database
//!   writes bounded.
//!   Hellos are admitted per edge by a token bucket ([`HELLO_BURST`], [`HELLO_REFILL`]), so a reconnect loop can't add boots
//!   or tie up the writer; a hello takes a token only once its key is checked
//!   ([`Hub::register`]), so a replaced key can't spend the edge's share.
//! - **Incarnations:** each registration (an edge registered with a key) has a number from a
//!   counter that only grows, given by the refresh that first finds it ([`Incarnations`]). A
//!   refresh runs on the writer with every commit, so a deletion and a re-creation with the same
//!   id and key, or a key changed away and back, give a new number, and an edit that leaves the
//!   edge's key as it was keeps it. What must not outlive its registration (a CSR's certificate
//!   and allowance, `edge_api::api`) is bound to the number. Rows are followed one by one: a row
//!   that can't be read makes only its own edge's registration unknown (every edge missing from
//!   the rows, when its id can't be read), and the others keep their numbers. When the rows can't
//!   be read at all, the numbers are doubted until they can, and every registration then gets a
//!   new one.
//! - **Diagnostics** (#418): core asks a connected edge for one page of its diagnostic lines at a
//!   time over its session ([`Hub::diag_page`]): one request in flight per edge and
//!   [`DIAG_IN_FLIGHT`] across edges (more are told `busy`), each with [`DIAG_DEADLINE`]. The
//!   request goes through its own channel beside `changed`, and the reply is handed over without
//!   waiting, so neither holds up `changed`, heartbeats or pings. A reply is taken only by the
//!   session it was asked of: one from a replaced or ended session is dropped, and the reader
//!   waiting on it is told the session ended.
//! - Every map here holds at most one entry per registered edge.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use jiff::Timestamp;
use picket_api::logs::Versions;
use picket_api::session::{Applied, Condition, ExternalHealthEntry, Have, Heartbeat, Hello};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;

/// An edge's heartbeats are stored at most this often; the edge sends one every 30 s, so a
/// slightly shorter interval leaves room for jitter.
pub const HEARTBEAT_STORE_EVERY: std::time::Duration = std::time::Duration::from_secs(20);
/// Most controller-state-change heartbeats (NAT transitions or controller write results) stored
/// sooner than [`HEARTBEAT_STORE_EVERY`] before normal interval pacing resumes (separate from the
/// dedicated early slot reserved for a new redirect target so controller churn cannot delay a
/// listener target update). Three covers marker reservation, controller acceptance, and final
/// verification in one flow.
pub const HEARTBEAT_NAT_EARLY_MAX: u8 = 3;
/// Most UniFi assignment-change heartbeats stored sooner than [`HEARTBEAT_STORE_EVERY`] before
/// normal interval pacing resumes, kept separate from [`HEARTBEAT_NAT_EARLY_MAX`] so a single
/// bind's NAT transitions (marker reservation, controller acceptance, verification) cannot starve
/// assignment status updates.
pub const HEARTBEAT_ASSIGNMENT_EARLY_MAX: u8 = 3;

/// Most Guard status-change heartbeats stored sooner than [`HEARTBEAT_STORE_EVERY`].
pub const HEARTBEAT_GUARD_EARLY_MAX: u8 = 3;

/// Reasons a heartbeat may be stored ahead of [`HEARTBEAT_STORE_EVERY`].
#[derive(Clone, Copy, Debug, Default)]
pub struct HeartbeatEarly {
    pub new_target: bool,
    pub controller_changed: bool,
    pub assignment_changed: bool,
    pub guard_changed: bool,
}

#[derive(Clone, Copy, Debug)]
struct StoredHeartbeat {
    last: tokio::time::Instant,
    target_early: bool,
    nat_early: u8,
    assignment_early: u8,
    guard_early: u8,
}
/// Hellos an edge may send in a burst (each is a session start: a boot row, a transaction) …
pub const HELLO_BURST: f64 = 10.0;
/// … and how often it earns one more. The edge reconnects with backoff from 1 s to 60 s, so a
/// healthy edge never meets the limit. Policy choice: the spec gives no number.
pub const HELLO_REFILL: std::time::Duration = std::time::Duration::from_secs(30);

/// Diagnostic pages being read from edges at once (one per edge at most).
pub const DIAG_IN_FLIGHT: usize = 4;
/// How long core waits for an edge's page.
pub const DIAG_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);
/// How long core waits for an edge's on-demand proxy probe reply.
pub const PROXY_PROBE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(6);
/// Maximum concurrent proxy probes in flight per edge.
const MAX_PROXY_PROBES_PER_EDGE: usize = 4;

/// Why [`Hub::diag_page`] got no page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiagFailure {
    /// The edge has no session.
    Offline,
    /// A page is being read from this edge already, or [`DIAG_IN_FLIGHT`] from edges.
    Busy,
    /// No reply within [`DIAG_DEADLINE`].
    TimedOut,
    /// The session ended (or was replaced) before it replied.
    Ended,
    /// The edge didn't know the cursor.
    BadCursor,
}

/// Clears a diagnostic request from its session's slot when the reader stops waiting.
struct DiagInFlight<'a> {
    hub: &'a Hub,
    edge: &'a str,
    session: u64,
    id: u64,
}

impl Drop for DiagInFlight<'_> {
    fn drop(&mut self) {
        if let Ok(mut s) = self.hub.sessions.lock()
            && let Some(slot) = s.get_mut(self.edge).filter(|slot| slot.id == self.session)
            && slot.diag_pending.as_ref().is_some_and(|(id, _)| *id == self.id)
        {
            slot.diag_pending = None;
        }
    }
}

struct ProbeInFlight<'a> {
    hub: &'a Hub,
    edge: &'a str,
    session: u64,
    id: String,
}

impl Drop for ProbeInFlight<'_> {
    fn drop(&mut self) {
        if let Ok(mut s) = self.hub.sessions.lock()
            && let Some(slot) = s.get_mut(self.edge).filter(|slot| slot.id == self.session)
        {
            slot.probe_pending.remove(&self.id);
        }
    }
}

/// Why [`Hub::register`] gave a hello no session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The registry no longer pins the connection's key to the edge (api.md §1 Key change).
    NotRegistered,
    /// The edge has no hello token left (README §2, Bounded); it retries with its backoff.
    TooManyHellos,
}

/// What core keeps of an edge's hello (`edge_status.hello_json`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default)]
pub struct HelloInfo {
    pub edge_version: String,
    pub arch: String,
    pub os: String,
    pub kernel: String,
    pub firmware: Option<String>,
    /// When `firmware` last changed (shown with the firmware).
    pub firmware_changed_at: Option<String>,
    pub mem_total: Option<u64>,
    /// Lookup module IDs available to synchronous providers, as the hello listed them.
    pub lookup_modules: Vec<String>,
    pub updates_enabled: bool,
    /// The release the edge won't install (`picket_api::session::Hello::blocked_release`), as last
    /// reported: a heartbeat updates it.
    pub blocked_release: Option<String>,
    pub boot: String,
    pub starts: u32,
    /// When core received the hello.
    pub at: String,
    /// The session's peer address.
    pub addr: Option<String>,
}

impl HelloInfo {
    pub fn from_hello(h: &Hello, previous: Option<&HelloInfo>, now: &str, addr: Option<String>) -> Self {
        let firmware_changed_at = match previous {
            Some(p) if p.firmware == h.firmware => p.firmware_changed_at.clone(),
            _ => Some(now.to_string()),
        };
        Self {
            edge_version: h.edge_version.clone(),
            arch: h.arch.clone(),
            os: h.os.clone(),
            kernel: h.kernel.clone(),
            firmware: h.firmware.clone(),
            firmware_changed_at,
            mem_total: h.mem_total,
            lookup_modules: h.lookup_modules.clone(),
            updates_enabled: h.updates_enabled,
            blocked_release: h.blocked_release.clone(),
            boot: h.boot.clone(),
            starts: h.starts,
            at: now.to_string(),
            addr,
        }
    }
}

/// The latest terminal update outcome core holds for an edge (`edge_status.update_result_json`),
/// replaced only by a later `at`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default)]
pub struct UpdateRecord {
    pub result_id: String,
    /// `ok` or `failed`.
    pub outcome: String,
    pub version: String,
    pub at: String,
    /// The stage a failed update ended at.
    pub stage: Option<String>,
}

/// What an edge last reported.
#[derive(Clone, Debug, Default)]
pub struct EdgeLive {
    pub hello: Option<HelloInfo>,
    /// Registered key of the session that supplied the hello (core-local evidence).
    pub hello_key: Option<String>,
    pub heartbeat: Option<Arc<Heartbeat>>,
    /// When core received the last heartbeat in this process (`None` after a restart until one
    /// arrives).
    pub heartbeat_at: Option<Timestamp>,
    /// When core received the last stored heartbeat (`edge_status.heartbeat_at`).
    pub stored_heartbeat_at: Option<Timestamp>,
    /// Controller NAT results as last stored (`on_hello` or a stored heartbeat; persisted in
    /// `edge_status.applied_json`), so unstored timestamp-only heartbeats do not shift `nat[].at`
    /// and a restart after a hello does not resurrect older heartbeat results.
    pub stored_controller_nat: std::collections::BTreeMap<String, picket_api::unifi_nat::NatResult>,
    /// The last hello or heartbeat (wall clock, for display and after a restart).
    pub last_seen: Option<Timestamp>,
    /// The last heartbeat on the monotonic clock (README §2 Clocks); `None` after a restart
    /// until one arrives.
    pub last_seen_mono: Option<tokio::time::Instant>,
    pub conditions: Vec<Condition>,
    pub external_health: Vec<ExternalHealthEntry>,
    pub applied: Applied,
    pub have: Have,
    pub versions: Option<Versions>,
    pub update: Option<UpdateRecord>,
    /// The interface report the edge last sent (#125): a hello's (or none), then whatever a
    /// heartbeat brought since. Never part of `heartbeat`.
    pub interfaces: Option<Arc<picket_api::session::InterfaceReport>>,
    /// True while `interfaces` is newer than the stored copy (a heartbeat that wasn't stored
    /// brought it); the next stored heartbeat saves it.
    pub interfaces_unsaved: bool,
    /// The last `cert_roots` of the edge's hello or heartbeat (api.md §3): listener id → root of
    /// the certificate it serves. Kept in memory only, and read only while the edge has a session
    /// (`lanca::rotation::listener_certs`); `None` before the first report since start.
    pub cert_roots: Option<std::collections::BTreeMap<String, String>>,
}

struct Slot {
    id: u64,
    /// The key the session's connection presented.
    fingerprint: String,
    addr: SocketAddr,
    since: Timestamp,
    boot: String,
    changed: watch::Sender<Option<String>>,
    close: CancellationToken,
    /// Diagnostic requests for the session to send (at most the one in flight).
    diag: mpsc::Sender<picket_api::diag::Request>,
    /// The request in flight, and where its reply goes.
    diag_pending: Option<(u64, oneshot::Sender<picket_api::diag::Reply>)>,
    /// On-demand proxy probe requests for the session to send.
    probe: mpsc::Sender<picket_api::session::ProxyProbeRequest>,
    /// Proxy probes in flight on this session, keyed by request id.
    probe_pending: HashMap<String, oneshot::Sender<picket_api::session::ProxyProbeReply>>,
}

/// A session's link to the hub.
pub struct SessionHandle {
    pub id: u64,
    /// The newest ETag to announce with `changed`.
    pub changed: watch::Receiver<Option<String>>,
    /// Cancelled when a newer session replaces this one, or the edge's key goes away.
    pub close: CancellationToken,
    /// Diagnostic requests to send to the edge ([`Hub::diag_page`]).
    pub diag: mpsc::Receiver<picket_api::diag::Request>,
    /// Proxy probe requests to send to the edge ([`Hub::probe_proxy`]).
    pub probe: mpsc::Receiver<picket_api::session::ProxyProbeRequest>,
}

/// A connected session, for display.
#[derive(Clone, Debug, Serialize, schemars::JsonSchema)]
pub struct SessionInfo {
    pub addr: String,
    pub since: String,
    pub boot: String,
}

/// A registered edge as the edge port pins it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registered {
    pub id: String,
    pub name: String,
    pub fingerprint: String,
}

/// One edge's registration as the registry knows it: its key, its incarnation, and the
/// incarnation its lineage began with (`since`). A lineage is unbroken while each change of
/// number happened only because continuity couldn't be told (the rows, or this edge's row,
/// couldn't be read for a while) and the edge came back with the same key: its CSR count carries
/// over (`edge_api::api::CsrLimiter`), though requests pinned before stay unconfirmed.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Lineage {
    key: String,
    n: u64,
    since: u64,
}

/// Each registered edge's registration and its incarnation ([`Hub::incarnations`]), as the last
/// refresh found them. Registrations are read row by row: a row that can't be read leaves the
/// others as they are, and only its own edge's registration unknown.
#[derive(Clone, Debug, Default)]
pub struct Incarnations {
    by_edge: HashMap<String, Lineage>,
    /// Edges whose row is there but whose key can't be read: their registration isn't known.
    unknown: HashSet<String>,
    /// A row's id can't be read: an edge missing from `by_edge` may be that row.
    ids_unreadable: bool,
    /// What an edge whose registration is unknown now was when last known, to renew it should
    /// it come back with the same key: at most one per edge known before, and at most
    /// [`SUSPENDED_MAX`] (the newest kept).
    suspended: HashMap<String, Lineage>,
    /// The next number to give: every number below it has been given.
    next: u64,
    /// The registrations couldn't be read at all since: what changed meanwhile isn't known
    /// (`by_edge` holds what was known before).
    doubted: bool,
    /// Counts the snapshots published: one that read the rows while it stayed the same can judge
    /// them by it ([`Incarnations::generation`]).
    generation: u64,
}

/// Most registrations kept suspended ([`Incarnations`]): as many as core registers at once. Past
/// it (many edges deleted while some row's id stays unreadable) the oldest are let go; one of
/// those that comes back readable starts a lineage of its own (a whole allowance, and requests
/// pinned before it refused rather than retried).
pub const SUSPENDED_MAX: usize = crate::config::validate::MAX_ENTITIES;

/// What [`Incarnations::status`] says of an edge registered with a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Registration {
    /// That is its registration, this incarnation of it.
    Current(u64),
    /// It isn't: the edge is gone, or registered with another key.
    Gone,
    /// Can't be told now: its row (or the rows) can't be read.
    Unknown,
}

impl Incarnations {
    /// Whether `edge` is registered with `key`, and which incarnation of that registration.
    pub fn status(&self, edge: &str, key: &str) -> Registration {
        if self.doubted {
            return Registration::Unknown;
        }
        match self.by_edge.get(edge) {
            Some(l) if l.key == key => Registration::Current(l.n),
            Some(_) => Registration::Gone,
            None if self.ids_unreadable || self.unknown.contains(edge) => Registration::Unknown,
            None => Registration::Gone,
        }
    }

    /// What a request of `edge` with `key` pinned to `incarnation` may rely on now: `Current`
    /// when that is still its registration; `Unknown` when that can't be told, also when the
    /// pin is of an earlier incarnation of the same lineage (the edge came back with the same key
    /// after its registration couldn't be read: whether it is the same one isn't known, so the
    /// request is neither granted nor refused as if its key had gone); `Gone` otherwise.
    pub fn pinned(&self, edge: &str, key: &str, incarnation: u64) -> Registration {
        match self.status(edge, key) {
            Registration::Current(n) if n == incarnation => Registration::Current(n),
            Registration::Current(_) if self.renews(edge, incarnation) => Registration::Unknown,
            Registration::Current(_) | Registration::Gone => Registration::Gone,
            Registration::Unknown => Registration::Unknown,
        }
    }

    /// True when `incarnation` is an earlier number of `edge`'s current lineage: its CSR count
    /// carries over to the current one.
    pub fn renews(&self, edge: &str, incarnation: u64) -> bool {
        !self.doubted
            && self
                .by_edge
                .get(edge)
                .is_some_and(|l| l.since <= incarnation && incarnation < l.n)
    }

    /// The incarnation of `edge` registered with `key`, while that is known to be its
    /// registration; `None` otherwise.
    pub fn of(&self, edge: &str, key: &str) -> Option<u64> {
        match self.status(edge, key) {
            Registration::Current(n) => Some(n),
            Registration::Gone | Registration::Unknown => None,
        }
    }

    /// The incarnation of `edge` now, whatever its key, while known.
    pub fn current(&self, edge: &str) -> Option<u64> {
        (!self.doubted)
            .then(|| self.by_edge.get(edge).map(|l| l.n))
            .flatten()
    }

    /// True while the registrations couldn't be read at all (the refresh's query failed).
    pub fn doubted(&self) -> bool {
        self.doubted
    }

    /// Which snapshot this is: a later one has a larger generation.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Tests: the registrations kept suspended.
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn suspended(&self) -> usize {
        self.suspended.len()
    }

    /// True when `incarnation` of `edge` is over: given before this snapshot, and not of the
    /// edge's current lineage nor of the one kept suspended for it (a lineage let go past
    /// [`SUSPENDED_MAX`] is over too, so its count goes). An incarnation never returns, so this
    /// holds for good.
    pub fn ended(&self, edge: &str, incarnation: u64) -> bool {
        if self.doubted || incarnation >= self.next {
            return false;
        }
        self.by_edge
            .get(edge)
            .or_else(|| self.suspended.get(edge))
            .is_none_or(|lineage| !(lineage.since..=lineage.n).contains(&incarnation))
    }

    /// The incarnations after a refresh that read `known` (each edge's id and key) and found
    /// `unknown` (edges whose key it couldn't read), `ids_unreadable` when a row's id couldn't be
    /// read (a key read that isn't a key counts as one that couldn't be read). A registration
    /// known before and still as it was keeps its number. One whose
    /// continuity couldn't be told meanwhile (the rows couldn't be read at all, or its own row,
    /// or it was missing while an id couldn't be read) and that comes back with the same key gets
    /// the next number in the same lineage; any other (a new edge, a new key, an edge re-created
    /// after its deletion was seen) the next number in a lineage of its own. What an edge that
    /// is unknown now was, when last known, is kept to renew it.
    fn followed(
        &self,
        known: &HashMap<String, String>,
        unknown: HashSet<String>,
        ids_unreadable: bool,
    ) -> Self {
        // What each edge was when last known, and whether its continuity since is unknown.
        let last_known = |id: &str| -> Option<(&Lineage, bool)> {
            match self.by_edge.get(id) {
                Some(l) => Some((l, self.doubted)),
                None => self.suspended.get(id).map(|l| (l, true)),
            }
        };
        let mut next = self.next;
        let mut by_edge = HashMap::with_capacity(known.len());
        for (id, key) in known {
            let lineage = match last_known(id) {
                Some((l, false)) if l.key == *key => l.clone(),
                was => {
                    let n = next;
                    next += 1;
                    let since = match was {
                        Some((l, true)) if l.key == *key => l.since,
                        _ => n,
                    };
                    Lineage {
                        key: key.clone(),
                        n,
                        since,
                    }
                }
            };
            by_edge.insert(id.clone(), lineage);
        }
        let mut suspended = HashMap::new();
        for id in self.by_edge.keys().chain(self.suspended.keys()) {
            if !known.contains_key(id)
                && (ids_unreadable || unknown.contains(id))
                && let Some((l, _)) = last_known(id)
            {
                suspended.insert(id.clone(), l.clone());
            }
        }
        if suspended.len() > SUSPENDED_MAX {
            let mut newest: Vec<(String, Lineage)> = suspended.into_iter().collect();
            newest.sort_unstable_by_key(|(_, l)| std::cmp::Reverse(l.n));
            newest.truncate(SUSPENDED_MAX);
            suspended = newest.into_iter().collect();
        }
        Self {
            by_edge,
            unknown,
            ids_unreadable,
            suspended,
            next,
            doubted: false,
            generation: self.generation + 1,
        }
    }
}

/// Why a registry refresh failed ([`Hub::refresh_registry`]).
enum RefreshFailed {
    /// The rows couldn't be read at all: the incarnations are doubted.
    Query(rusqlite::Error),
    /// Some rows couldn't be read: the others' incarnations were followed.
    Rows(rusqlite::Error),
}

/// Each `edges` row's id and key, each read on its own: the edges with both (id → key), those
/// whose key can't be read, and whether some row's id can't be read. Fails only when the rows
/// can't be read at all.
fn read_identities(c: &Connection) -> rusqlite::Result<(HashMap<String, String>, HashSet<String>, bool)> {
    let mut st = c.prepare("SELECT id, key_sha256 FROM edges")?;
    let rows = st.query_map([], |r| Ok((r.get::<_, String>(0), r.get::<_, String>(1))))?;
    let (mut known, mut unknown, mut ids_unreadable) = (HashMap::new(), HashSet::new(), false);
    for row in rows {
        match row? {
            (Ok(id), Ok(key)) => match super::normalize_key(&key) {
                Ok(key) => {
                    known.insert(id, key);
                }
                // Text that isn't a key: as unreadable as one that can't be decoded.
                Err(_) => {
                    unknown.insert(id);
                }
            },
            (Ok(id), Err(_)) => {
                unknown.insert(id);
            }
            (Err(_), _) => ids_unreadable = true,
        }
    }
    Ok((known, unknown, ids_unreadable))
}

/// Where the registry stood when an admission read the database ([`Hub::registry_generation`]):
/// its refreshes, and the notes each edge has had since the last one.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RegistryGeneration {
    refreshes: u64,
    notes: Arc<HashMap<String, u64>>,
}

impl RegistryGeneration {
    fn notes_of(&self, edge: &str) -> u64 {
        self.notes.get(edge).copied().unwrap_or(0)
    }
}

/// Sessions, live state and the key registry.
pub struct Hub {
    sessions: Mutex<HashMap<String, Slot>>,
    live: Mutex<HashMap<String, EdgeLive>>,
    next: AtomicU64,
    /// Fingerprint → edge, refreshed from `edges` after every configuration commit.
    registry: ArcSwap<HashMap<String, Registered>>,
    /// What the registry has been through; held while the registry is replaced, so an
    /// admission's early entry and a refresh never interleave.
    registry_gen: Mutex<RegistryGeneration>,
    /// Set when a commit's refresh failed: the registry may still hold a key the commit replaced
    /// or deleted, so admissions ask the database instead until a refresh succeeds.
    registry_stale: AtomicBool,
    /// Each registration's incarnation, replaced whole by each refresh (lock-free to read).
    incarnations: ArcSwap<Incarnations>,
    /// Each edge's last stored heartbeat and early-store allowances within the current interval.
    stored_heartbeat: Mutex<HashMap<String, StoredHeartbeat>>,
    /// What tests set in place of [`HEARTBEAT_STORE_EVERY`].
    #[cfg(feature = "testkit")]
    heartbeat_every: Mutex<Option<std::time::Duration>>,
    /// Each edge's hello tokens and when they were last topped up.
    hellos: Mutex<HashMap<String, (tokio::time::Instant, f64)>>,
    #[cfg(feature = "testkit")]
    hellos_refused: AtomicU64,
    /// [`DIAG_IN_FLIGHT`] permits.
    diag_slots: Arc<Semaphore>,
}

impl Default for Hub {
    fn default() -> Self {
        Self {
            sessions: Default::default(),
            live: Default::default(),
            next: AtomicU64::new(0),
            registry: Default::default(),
            registry_gen: Default::default(),
            registry_stale: AtomicBool::new(false),
            incarnations: Default::default(),
            stored_heartbeat: Default::default(),
            #[cfg(feature = "testkit")]
            heartbeat_every: Mutex::default(),
            hellos: Default::default(),
            #[cfg(feature = "testkit")]
            hellos_refused: AtomicU64::new(0),
            diag_slots: Arc::new(Semaphore::new(DIAG_IN_FLIGHT)),
        }
    }
}

impl Hub {
    pub fn new() -> Self {
        Self::default()
    }

    // -- registry ----------------------------------------------------------------------------

    /// Re-reads the registered keys; closes the sessions of edges whose key went away or
    /// changed (api.md §1 Key change: the old key is refused from now on), and gives each new
    /// registration its incarnation ([`Incarnations`]). A row that can't be read fails the
    /// refresh (the registry stays as it was, stale), but the registrations whose id and key can
    /// be read are followed all the same, so one bad row leaves the others' incarnations as they
    /// are; only a refresh that can't read the rows at all leaves them doubted until one can.
    pub fn refresh_registry(&self, c: &Connection) -> rusqlite::Result<()> {
        match self.read_registry(c) {
            Ok(()) => Ok(()),
            Err(RefreshFailed::Rows(e)) => Err(e),
            Err(RefreshFailed::Query(e)) => {
                let _g = self
                    .registry_gen
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let now = self.incarnations.load_full();
                if !now.doubted {
                    self.incarnations.store(Arc::new(Incarnations {
                        doubted: true,
                        generation: now.generation + 1,
                        ..Incarnations::clone(&now)
                    }));
                }
                Err(e)
            }
        }
    }

    /// Each registration's incarnation now: a lock-free snapshot.
    pub fn incarnations(&self) -> Arc<Incarnations> {
        self.incarnations.load_full()
    }

    fn read_registry(&self, c: &Connection) -> Result<(), RefreshFailed> {
        let mut st = c
            .prepare("SELECT id, name, key_sha256 FROM edges")
            .map_err(RefreshFailed::Query)?;
        let mut map: HashMap<String, Registered> = HashMap::new();
        let mut unreadable = None;
        for row in st
            .query_map([], |r| {
                Ok(Registered {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    fingerprint: r.get(2)?,
                })
            })
            .map_err(RefreshFailed::Query)?
        {
            match row {
                Ok(e) => {
                    map.insert(e.fingerprint.clone(), e);
                }
                Err(e) => {
                    unreadable.get_or_insert(e);
                }
            }
        }
        let by_id: HashMap<String, String> = map
            .values()
            .map(|e| (e.id.clone(), e.fingerprint.clone()))
            .collect();
        // A row that can't be read fails the refresh (the registry stays as it was, marked
        // stale), never a map missing that edge, which would read as its deletion. The rows that
        // were read still end the sessions of keys they replaced, as a full refresh would; and
        // the ids and keys, read on their own, end the sessions of edges deleted and of an
        // unreadable row's edge whose key is readable and changed. Only an edge whose key can't
        // be read keeps its session; so does every edge missing from the rows when an id can't
        // be read either, as a deleted edge can't be told from it then.
        if let Some(e) = unreadable {
            let present: Option<HashMap<String, Option<String>>> = c
                .prepare("SELECT id, key_sha256 FROM edges")
                .and_then(|mut st| {
                    st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1).ok())))?
                        .collect::<rusqlite::Result<_>>()
                })
                .ok();
            self.retain_sessions(|edge, fingerprint| match (by_id.get(edge), &present) {
                (Some(fp), _) => fp == fingerprint,
                (None, None) => true,
                (None, Some(p)) => match p.get(edge) {
                    None => false,
                    Some(Some(key)) => key == fingerprint,
                    Some(None) => true,
                },
            });
            if let (Some(p), Ok(mut l)) = (&present, self.live.lock()) {
                l.retain(|edge, _| p.contains_key(edge));
            }
            // The registrations whose id and key can be read are followed as a full refresh
            // would follow them; an edge whose key can't be read, or every edge missing from them
            // when an id can't be read, is unknown until its row can be read again.
            let (known, unknown, ids_unreadable) = read_identities(c).map_err(RefreshFailed::Query)?;
            let _g = self
                .registry_gen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let was = self.incarnations.load_full();
            self.incarnations
                .store(Arc::new(was.followed(&known, unknown, ids_unreadable)));
            return Err(RefreshFailed::Rows(e));
        }
        // The new registry first, then the sessions: a session registering meanwhile either sees
        // the new registry (and is refused) or is closed below (it checks under the same lock).
        {
            let mut g = self
                .registry_gen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.registry.store(Arc::new(map));
            g.refreshes += 1;
            g.notes = Default::default();
            self.registry_stale.store(false, Ordering::Release);
            // An unchanged registration keeps its number; a new one (a new edge, a new key, an
            // edge re-created) gets the next ([`Incarnations::followed`]).
            // A key read that isn't a key leaves its edge's registration unknown, as one that
            // couldn't be decoded would.
            let (mut known, mut unparseable) = (HashMap::with_capacity(by_id.len()), HashSet::new());
            for (id, fp) in &by_id {
                match super::normalize_key(fp) {
                    Ok(key) => {
                        known.insert(id.clone(), key);
                    }
                    Err(_) => {
                        unparseable.insert(id.clone());
                    }
                }
            }
            let was = self.incarnations.load_full();
            self.incarnations
                .store(Arc::new(was.followed(&known, unparseable, false)));
        }
        self.retain_sessions(|edge, fingerprint| by_id.get(edge).is_some_and(|fp| fp == fingerprint));
        if let Ok(mut l) = self.live.lock() {
            l.retain(|edge, _| by_id.contains_key(edge));
        }
        if let Ok(mut m) = self.stored_heartbeat.lock() {
            m.retain(|edge, _| by_id.contains_key(edge));
        }
        if let Ok(mut m) = self.hellos.lock() {
            m.retain(|edge, _| by_id.contains_key(edge));
        }
        Ok(())
    }

    fn retain_sessions(&self, keep: impl Fn(&str, &str) -> bool) {
        if let Ok(mut sessions) = self.sessions.lock() {
            sessions.retain(|edge, slot| {
                let retained = keep(edge, &slot.fingerprint);
                if !retained {
                    slot.close.cancel();
                }
                retained
            });
        }
    }

    /// Where the registry stands: read it before the database read that
    /// [`Hub::note_registered`] reports.
    pub fn registry_generation(&self) -> RegistryGeneration {
        self.registry_gen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Adds an edge the database says is registered (the edge port's admission) to the registry
    /// before the next refresh would. `generation` is [`Hub::registry_generation`] from before
    /// that database read. When a refresh ran since, or a failed one ([`Hub::mark_registry_stale`]),
    /// or another note for the same edge, the read may predate a key change already applied, so
    /// nothing is added (that registry is newer). Without the last, an old key read just before a
    /// key change committed, and noted after the new key was, would put the old key back (#102).
    /// Notes for other edges don't count: they can't change this edge's key.
    pub fn note_registered(&self, e: &Registered, generation: &RegistryGeneration) {
        let mut g = self
            .registry_gen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if g.refreshes != generation.refreshes
            || g.notes_of(&e.id) != generation.notes_of(&e.id)
            || self.registry.load().get(&e.fingerprint) == Some(e)
        {
            return;
        }
        let mut m = HashMap::clone(&self.registry.load());
        m.retain(|_, v| v.id != e.id);
        m.insert(e.fingerprint.clone(), e.clone());
        self.registry.store(Arc::new(m));
        *Arc::make_mut(&mut g.notes).entry(e.id.clone()).or_default() += 1;
        drop(g);
    }

    /// A commit's refresh failed: until a refresh succeeds the registry may hold a key the commit
    /// replaced or deleted, so admissions ask the database ([`Hub::registry_stale`]), and a
    /// database read from before the commit can't be noted.
    /// Set under the sessions lock, as [`Hub::register`] checks it: a session registers either
    /// before the mark, as a hello just before the commit would, or sees it.
    pub fn mark_registry_stale(&self) {
        let _sessions = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut g = self
            .registry_gen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.refreshes += 1;
        g.notes = Default::default();
        self.registry_stale.store(true, Ordering::Release);
    }

    /// What the registry says of `fingerprint`, read as one registry with its stale mark (under
    /// the lock every change to either holds): `None` while it's stale and vouches for nothing,
    /// so the caller asks the database; else the edge holding the key, if any.
    pub fn vouched(&self, fingerprint: &str) -> Option<Option<Registered>> {
        let _g = self
            .registry_gen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (!self.registry_stale()).then(|| self.registered(fingerprint))
    }

    /// True from a failed refresh ([`Hub::mark_registry_stale`]) until one succeeds.
    pub fn registry_stale(&self) -> bool {
        self.registry_stale.load(Ordering::Acquire)
    }

    /// True while the registry pins `fingerprint` to `edge`.
    pub fn pins(&self, edge: &str, fingerprint: &str) -> bool {
        self.registry
            .load()
            .get(fingerprint)
            .is_some_and(|r| r.id == edge)
    }

    /// The edge holding `fingerprint` now, if any.
    pub fn registered(&self, fingerprint: &str) -> Option<Registered> {
        self.registry.load().get(fingerprint).cloned()
    }

    /// A registered edge's name.
    pub fn name_of(&self, edge: &str) -> Option<String> {
        self.registry
            .load()
            .values()
            .find(|e| e.id == edge)
            .map(|e| e.name.clone())
    }

    /// Every registered edge id.
    pub fn edge_ids(&self) -> Vec<String> {
        let mut v: Vec<String> = self.registry.load().values().map(|e| e.id.clone()).collect();
        v.sort();
        v
    }

    // -- sessions ----------------------------------------------------------------------------

    /// Registers a new session for `edge` on a connection that presented `fingerprint`,
    /// replacing (and closing) an older one. Refused when the registry no longer pins that key
    /// to the edge (replaced or deleted while the session waited for its hello; api.md §1): the
    /// check runs under the sessions lock, after which a registry refresh closes the session.
    /// Only then does the hello take one of the edge's tokens ([`Hub::admit_hello`]), so hellos
    /// of a replaced key never spend the edge's share (README §2, Bounded), and a refused hello
    /// replaces nothing. While the registry is stale ([`Hub::registry_stale`]) its pins vouch for
    /// nothing: only a key the database confirmed during this hello registers, `confirmed` being
    /// [`Hub::registry_generation`] from before that read, and only while no refresh (failed or
    /// not) has run since: a read from before a key change's commit confirms nothing.
    pub fn register(
        &self,
        edge: &str,
        fingerprint: &str,
        confirmed: Option<&RegistryGeneration>,
        addr: SocketAddr,
        boot: &str,
        now: Timestamp,
    ) -> Result<SessionHandle, Refused> {
        let mut sessions = self.sessions.lock().map_err(|_| Refused::NotRegistered)?;
        {
            // One view of the registry: a refresh replaces the map, moves the count on and clears
            // the stale mark under this lock, a note replaces the map under it, and the stale mark
            // is set under it (and the sessions lock held here). So the pin, the mark and the
            // count read below are the same registry's, never an old pin with a newer mark.
            let g = self
                .registry_gen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !self.pins(edge, fingerprint)
                || (self.registry_stale() && confirmed.is_none_or(|c| c.refreshes != g.refreshes))
            {
                return Err(Refused::NotRegistered);
            }
        }
        if !self.admit_hello(edge) {
            return Err(Refused::TooManyHellos);
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed) + 1;
        let (tx, rx) = watch::channel(None);
        let (diag_tx, diag_rx) = mpsc::channel(1);
        let (probe_tx, probe_rx) = mpsc::channel(MAX_PROXY_PROBES_PER_EDGE);
        let close = CancellationToken::new();
        let slot = Slot {
            id,
            fingerprint: fingerprint.to_string(),
            addr,
            since: now,
            boot: boot.to_string(),
            changed: tx,
            close: close.clone(),
            diag: diag_tx,
            diag_pending: None,
            probe: probe_tx,
            probe_pending: HashMap::new(),
        };
        if let Some(old) = sessions.insert(edge.to_string(), slot) {
            old.close.cancel();
        }
        Ok(SessionHandle {
            id,
            changed: rx,
            close,
            diag: diag_rx,
            probe: probe_rx,
        })
    }

    // -- session message rates ---------------------------------------------------------------

    /// True when `edge`'s heartbeat that arrived at `arrived` should be stored: none stored yet,
    /// or the last stored one arrived at least the interval ago. A new redirect target
    /// (`new_target`) gets one dedicated early store per interval, meaningful controller
    /// transitions (`controller_changed`: NAT results/rules or controller write results) share a
    /// separate bounded allowance of [`HEARTBEAT_NAT_EARLY_MAX`] early stores per interval, and
    /// active UniFi assignment transitions (`assignment_changed`) get their own bounded allowance
    /// of [`HEARTBEAT_ASSIGNMENT_EARLY_MAX`] so NAT phases in a binding flow cannot starve
    /// assignment persistence or redirect target updates.
    pub fn heartbeat_due(&self, edge: &str, arrived: tokio::time::Instant, early: HeartbeatEarly) -> bool {
        let every = self.heartbeat_interval();
        self.stored_heartbeat
            .lock()
            .map(|m| {
                m.get(edge).is_none_or(|s| {
                    arrived.saturating_duration_since(s.last) >= every
                        || (early.new_target && !s.target_early)
                        || (early.controller_changed && s.nat_early < HEARTBEAT_NAT_EARLY_MAX)
                        || (early.assignment_changed && s.assignment_early < HEARTBEAT_ASSIGNMENT_EARLY_MAX)
                        || (early.guard_changed && s.guard_early < HEARTBEAT_GUARD_EARLY_MAX)
                })
            })
            .unwrap_or(true)
    }

    /// Records that a heartbeat of `edge` that arrived at `arrived` was stored. The interval
    /// runs from its arrival, not from its commit, so a writer running behind doesn't make the
    /// next heartbeat early.
    pub fn heartbeat_stored(&self, edge: &str, arrived: tokio::time::Instant, early: HeartbeatEarly) {
        if let Ok(mut m) = self.stored_heartbeat.lock() {
            let every = self.heartbeat_interval();
            m.entry(edge.to_string())
                .and_modify(|s| {
                    if arrived.saturating_duration_since(s.last) >= every {
                        s.target_early = false;
                        s.nat_early = 0;
                        s.assignment_early = 0;
                        s.guard_early = 0;
                    } else if early.new_target && !s.target_early {
                        s.target_early = true;
                    } else if early.controller_changed && s.nat_early < HEARTBEAT_NAT_EARLY_MAX {
                        s.nat_early = s.nat_early.saturating_add(1);
                    } else if early.assignment_changed && s.assignment_early < HEARTBEAT_ASSIGNMENT_EARLY_MAX
                    {
                        s.assignment_early = s.assignment_early.saturating_add(1);
                    } else if early.guard_changed && s.guard_early < HEARTBEAT_GUARD_EARLY_MAX {
                        s.guard_early = s.guard_early.saturating_add(1);
                    }
                    s.last = s.last.max(arrived);
                })
                .or_insert(StoredHeartbeat {
                    last: arrived,
                    target_early: false,
                    nat_early: 0,
                    assignment_early: 0,
                    guard_early: 0,
                });
        }
    }

    /// How often an edge's heartbeats are stored ([`HEARTBEAT_STORE_EVERY`]).
    pub fn heartbeat_interval(&self) -> std::time::Duration {
        #[cfg(feature = "testkit")]
        if let Some(every) = *self
            .heartbeat_every
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            return every;
        }
        HEARTBEAT_STORE_EVERY
    }

    /// Sets how often heartbeats are stored (tests send several in a row).
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn set_heartbeat_interval(&self, every: std::time::Duration) {
        *self
            .heartbeat_every
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(every);
    }

    /// Takes one of `edge`'s hello tokens; false when it has none left (the session is refused
    /// and the edge retries with its backoff).
    pub fn admit_hello(&self, edge: &str) -> bool {
        let now = tokio::time::Instant::now();
        let ok = match self.hellos.lock() {
            Ok(mut m) => {
                let (at, tokens) = m.entry(edge.to_string()).or_insert((now, HELLO_BURST));
                let earned = now.duration_since(*at).as_secs_f64() / HELLO_REFILL.as_secs_f64();
                *tokens = (*tokens + earned).min(HELLO_BURST);
                *at = now;
                if *tokens >= 1.0 {
                    *tokens -= 1.0;
                    true
                } else {
                    false
                }
            }
            Err(_) => false,
        };
        #[cfg(feature = "testkit")]
        if !ok {
            self.hellos_refused.fetch_add(1, Ordering::Relaxed);
        }
        ok
    }

    /// Hellos refused for their edge's rate since start.
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn hellos_refused(&self) -> u64 {
        self.hellos_refused.load(Ordering::Relaxed)
    }

    /// Removes the session `id` of `edge` if it is still the current one; returns whether it was.
    pub fn unregister(&self, edge: &str, id: u64) -> bool {
        match self.sessions.lock() {
            Ok(mut s) => {
                if s.get(edge).is_some_and(|slot| slot.id == id) {
                    s.remove(edge);
                    true
                } else {
                    false
                }
            }
            Err(_) => false,
        }
    }

    /// True while session `id` is `edge`'s current session.
    pub fn is_current(&self, edge: &str, id: u64) -> bool {
        self.sessions
            .lock()
            .map(|s| s.get(edge).is_some_and(|slot| slot.id == id))
            .unwrap_or(false)
    }

    /// Announces a new ETag to `edge`'s session, if it has one.
    pub fn notify_changed(&self, edge: &str, etag: &str) {
        if let Ok(s) = self.sessions.lock()
            && let Some(slot) = s.get(edge)
        {
            slot.changed.send_replace(Some(etag.to_string()));
        }
    }

    // -- diagnostics (#418) -----------------------------------------------------------------

    /// One page of `edge`'s diagnostic lines, asked of its session (module docs).
    pub async fn diag_page(
        &self,
        edge: &str,
        query: picket_api::diag::Query,
    ) -> Result<picket_api::diag::Page, DiagFailure> {
        use picket_api::diag::{ReplyError, Request};
        let Ok(_permit) = Arc::clone(&self.diag_slots).try_acquire_owned() else {
            return Err(DiagFailure::Busy);
        };
        let (session, id, rx) = {
            let mut sessions = self.sessions.lock().map_err(|_| DiagFailure::Offline)?;
            let slot = sessions.get_mut(edge).ok_or(DiagFailure::Offline)?;
            if slot.diag_pending.is_some() {
                return Err(DiagFailure::Busy);
            }
            let id = self.next.fetch_add(1, Ordering::Relaxed) + 1;
            // Full only while the session hasn't sent an earlier request yet: still busy.
            slot.diag
                .try_send(Request { id, query })
                .map_err(|_| DiagFailure::Busy)?;
            let (tx, rx) = oneshot::channel();
            slot.diag_pending = Some((id, tx));
            (slot.id, id, rx)
        };
        // However this ends (a reply, the deadline, the caller gone), the request is no longer
        // in flight.
        let _clear = DiagInFlight {
            hub: self,
            edge,
            session,
            id,
        };
        let reply = match tokio::time::timeout(DIAG_DEADLINE, rx).await {
            Err(_) => return Err(DiagFailure::TimedOut),
            Ok(Err(_)) => return Err(DiagFailure::Ended),
            Ok(Ok(r)) => r,
        };
        match (reply.error, reply.page) {
            (Some(ReplyError::BadCursor), _) => Err(DiagFailure::BadCursor),
            (Some(ReplyError::Busy), _) => Err(DiagFailure::Busy),
            (None, Some(page)) => Ok(page),
            // A reply with neither: the edge said nothing usable.
            (None, None) => Err(DiagFailure::Ended),
        }
    }

    /// Hands `reply`, from session `session` of `edge`, to the reader waiting on it; dropped when
    /// that session isn't current or asked for no such page.
    pub fn diag_reply(&self, edge: &str, session: u64, reply: picket_api::diag::Reply) {
        let waiting = self.sessions.lock().ok().and_then(|mut s| {
            let slot = s.get_mut(edge).filter(|slot| slot.id == session)?;
            match &slot.diag_pending {
                Some((id, _)) if *id == reply.id => slot.diag_pending.take().map(|(_, tx)| tx),
                _ => None,
            }
        });
        if let Some(tx) = waiting {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the reader may have stopped waiting"
            )]
            let _ = tx.send(reply);
        }
    }

    /// Asks `edge`'s active session to run a single on-demand connectivity probe of `proxy`.
    pub async fn probe_proxy(
        &self,
        edge: &str,
        proxy_id: &str,
        proxy: picket_api::edge_config::Proxy,
    ) -> (picket_api::session::ProxyProbeState, Option<String>) {
        use picket_api::session::{ProxyProbeRequest, ProxyProbeState};
        let (session, id, rx) = {
            let Ok(mut sessions) = self.sessions.lock() else {
                return (
                    ProxyProbeState::Offline,
                    Some("gateway session table unavailable".into()),
                );
            };
            let Some(slot) = sessions.get_mut(edge) else {
                return (ProxyProbeState::Offline, Some("gateway is offline".into()));
            };
            if slot.probe_pending.len() >= MAX_PROXY_PROBES_PER_EDGE {
                return (
                    ProxyProbeState::Unavailable,
                    Some("too many proxy probes in flight on this gateway".into()),
                );
            }
            let id = (self.next.fetch_add(1, Ordering::Relaxed) + 1).to_string();
            let req = ProxyProbeRequest {
                id: id.clone(),
                proxy_id: proxy_id.to_owned(),
                proxy,
            };
            if slot.probe.try_send(req).is_err() {
                return (
                    ProxyProbeState::Unavailable,
                    Some("gateway probe queue is busy".into()),
                );
            }
            let (tx, rx) = oneshot::channel();
            slot.probe_pending.insert(id.clone(), tx);
            (slot.id, id, rx)
        };
        let _clear = ProbeInFlight {
            hub: self,
            edge,
            session,
            id,
        };
        match tokio::time::timeout(PROXY_PROBE_DEADLINE, rx).await {
            Err(_) => (
                ProxyProbeState::Unavailable,
                Some("gateway did not answer the proxy probe in time".into()),
            ),
            Ok(Err(_)) => (
                ProxyProbeState::Offline,
                Some("gateway session ended before answering the probe".into()),
            ),
            Ok(Ok(reply)) => (reply.state, reply.reason),
        }
    }

    /// Delivers `reply` from session `session` of `edge` to the caller awaiting it.
    pub fn proxy_probe_reply(&self, edge: &str, session: u64, reply: picket_api::session::ProxyProbeReply) {
        let waiting = self.sessions.lock().ok().and_then(|mut s| {
            let slot = s.get_mut(edge).filter(|slot| slot.id == session)?;
            slot.probe_pending.remove(&reply.id)
        });
        if let Some(tx) = waiting {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "caller may have timed out before probe reply arrived"
            )]
            let _ = tx.send(reply);
        }
    }

    /// `edge`'s connected session, if any.
    pub fn session(&self, edge: &str) -> Option<SessionInfo> {
        self.sessions.lock().ok()?.get(edge).map(|s| SessionInfo {
            addr: s.addr.to_string(),
            since: crate::util::ts(&s.since),
            boot: s.boot.clone(),
        })
    }

    /// True while `edge` has a connected session (without copying the session's details, as
    /// [`Hub::session`] does).
    pub fn connected(&self, edge: &str) -> bool {
        self.sessions.lock().is_ok_and(|s| s.contains_key(edge))
    }

    // -- live state --------------------------------------------------------------------------

    /// A copy of `edge`'s live state.
    pub fn live(&self, edge: &str) -> EdgeLive {
        self.live
            .lock()
            .ok()
            .and_then(|l| l.get(edge).cloned())
            .unwrap_or_default()
    }

    /// A key replacement keeps the edge ID and its history. Only use the
    /// last hello for device capabilities if it came from this registration.
    pub(super) fn live_with_hello_for(&self, edge: &str, fingerprint: &str) -> EdgeLive {
        let mut live = self.live(edge);
        if live.hello_key.as_deref() != Some(fingerprint) {
            live.hello = None;
        }
        live
    }

    /// The root of the certificate `edge` last reported its TLS listener `listener` serves
    /// ([`EdgeLive::cert_roots`]), read in place: the LAN CA's per-listener views and the DNSSEC
    /// validator's choice of listener ask for every listener they consider, so they don't copy
    /// the rest of the edge's live state ([`Hub::live`]) each time.
    pub fn cert_root(&self, edge: &str, listener: &str) -> Option<String> {
        self.live
            .lock()
            .ok()?
            .get(edge)?
            .cert_roots
            .as_ref()?
            .get(listener)
            .cloned()
    }

    /// Every edge's live state.
    pub fn all_live(&self) -> Vec<(String, EdgeLive)> {
        let mut v: Vec<(String, EdgeLive)> = self
            .live
            .lock()
            .map(|l| l.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v
    }

    /// Changes `edge`'s live state. Call on the database writer, right after the commit that
    /// stored the change, so the copy follows the database in commit order.
    pub fn update_live(&self, edge: &str, f: impl FnOnce(&mut EdgeLive)) {
        if let Ok(mut l) = self.live.lock() {
            // A deleted edge's entry is dropped at the next registry refresh.
            f(l.entry(edge.to_string()).or_default());
        }
    }

    /// Loads every edge's stored status (at start). A read that fails is an error, and nothing is
    /// loaded: a map without some edges would pass for a complete one. A stored value that can't be
    /// understood counts as missing, as the edge reports it again.
    pub fn load_live(&self, c: &Connection) -> rusqlite::Result<()> {
        let health = |r: &rusqlite::Row<'_>| -> rusqlite::Result<(String, ExternalHealthEntry)> {
            let status: String = r.get(2)?;
            let checked_at_unix: i64 = r.get(5)?;
            let max_age_secs: Option<i64> = r.get(6)?;
            Ok((
                r.get(0)?,
                ExternalHealthEntry {
                    name: r.get(1)?,
                    status: picket_api::session::ExternalHealthStatus::parse(&status)
                        .unwrap_or(picket_api::session::ExternalHealthStatus::Invalid),
                    version: r.get(3)?,
                    summary: r.get(4)?,
                    checked_at_unix: u64::try_from(checked_at_unix).unwrap_or(0),
                    max_age_secs: max_age_secs.and_then(|v| u64::try_from(v).ok()),
                },
            ))
        };
        let mut ext_by_edge: HashMap<String, Vec<ExternalHealthEntry>> = HashMap::new();
        {
            let mut st = c.prepare(
                "SELECT edge_id, name, status, version, summary, checked_at_unix, max_age_secs
                 FROM edge_external_health
                 ORDER BY edge_id, name",
            )?;
            let mut rows = st.query([])?;
            while let Some(r) = rows.next()? {
                if let Ok((edge, entry)) = health(r) {
                    ext_by_edge.entry(edge).or_default().push(entry);
                }
            }
        }
        fn parse<T: for<'de> Deserialize<'de>>(r: &rusqlite::Row<'_>, i: usize) -> Option<T> {
            let stored = r.get_ref(i).ok()?.as_bytes_or_null().ok()??;
            serde_json::from_slice(stored).ok()
        }
        fn time(r: &rusqlite::Row<'_>, i: usize) -> Option<Timestamp> {
            crate::util::parse_ts(r.get_ref(i).ok()?.as_str_or_null().ok()??)
        }
        let mut st = c.prepare(
            "SELECT s.edge_id, s.last_seen, s.versions_json, s.conditions_json, s.heartbeat_json,
                    s.heartbeat_at, s.applied_json, s.update_result_json, s.hello_json, s.interfaces_json
             FROM edge_status s JOIN edges e ON e.id = s.edge_id",
        )?;
        let mut rows = st.query([])?;
        let mut map = HashMap::new();
        while let Some(r) = rows.next()? {
            let edge: String = r.get(0)?;
            let heartbeat: Option<Heartbeat> = parse(r, 4);
            let applied: Applied = parse(r, 6).unwrap_or_default();
            let stored_controller_nat = applied.controller_nat.clone();
            let external_health = ext_by_edge.remove(&edge).unwrap_or_default();
            let live = EdgeLive {
                hello: parse(r, 8),
                // The key that sent the hello, stored with it.
                hello_key: parse::<serde_json::Value>(r, 8)
                    .and_then(|h| h["reported_key"].as_str().map(str::to_owned)),
                applied,
                have: heartbeat.as_ref().map(|h| h.have.clone()).unwrap_or_default(),
                heartbeat: heartbeat.map(Arc::new),
                heartbeat_at: None,
                stored_heartbeat_at: time(r, 5),
                stored_controller_nat,
                last_seen: time(r, 1),
                last_seen_mono: None,
                conditions: parse(r, 3).unwrap_or_default(),
                external_health,
                versions: parse(r, 2),
                update: parse(r, 7),
                interfaces: parse(r, 9).map(Arc::new),
                interfaces_unsaved: false,
                // Memory only: the edge reports it again in its next hello.
                cert_roots: None,
            };
            map.insert(edge, live);
        }
        if let Ok(mut l) = self.live.lock() {
            *l = map;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn edges(rows: &[(&str, &str)]) -> Connection {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch("CREATE TABLE edges (id TEXT, name TEXT, key_sha256 TEXT)")
            .unwrap();
        for (id, fp) in rows {
            c.execute("INSERT INTO edges VALUES (?1, ?1, ?2)", rusqlite::params![id, fp])
                .unwrap();
        }
        c
    }

    fn addr() -> SocketAddr {
        "127.0.0.1:1".parse().unwrap()
    }

    #[test]
    fn an_admission_read_before_a_key_change_never_restores_the_old_key() {
        // api.md §1 Key change (review A1b): the edge port reads the key's edge from the database,
        // then notes it in the registry; a key change committed and refreshed in between must win.
        let hub = Hub::new();
        hub.refresh_registry(&edges(&[("e1", "SHA256:old")])).unwrap();
        let old = Registered {
            id: "e1".into(),
            name: "e1".into(),
            fingerprint: "SHA256:old".into(),
        };
        let seen = hub.registry_generation();
        hub.refresh_registry(&edges(&[("e1", "SHA256:new")])).unwrap();
        hub.note_registered(&old, &seen);
        assert!(hub.registered("SHA256:old").is_none());
        assert!(hub.pins("e1", "SHA256:new"));
        // Without a refresh in between, the note is kept.
        let seen = hub.registry_generation();
        let other = Registered {
            id: "e2".into(),
            name: "e2".into(),
            fingerprint: "SHA256:e2".into(),
        };
        hub.note_registered(&other, &seen);
        assert!(hub.pins("e2", "SHA256:e2"));
    }

    #[test]
    fn notes_for_one_edge_never_restore_its_old_key_nor_drop_another_edges() {
        // #102: an old key read before a key change and noted after the new key was is dropped
        // (with no refresh between them: the commit's refresh failed), while a note for another
        // edge read at the same time still lands.
        let hub = Hub::new();
        hub.refresh_registry(&edges(&[])).unwrap();
        let reg = |id: &str, fp: &str| Registered {
            id: id.into(),
            name: id.into(),
            fingerprint: fp.into(),
        };
        let (old_read, new_read, other_read) = (
            hub.registry_generation(),
            hub.registry_generation(),
            hub.registry_generation(),
        );
        hub.note_registered(&reg("e1", "SHA256:new"), &new_read);
        hub.note_registered(&reg("e1", "SHA256:old"), &old_read);
        hub.note_registered(&reg("e2", "SHA256:e2"), &other_read);
        assert!(hub.pins("e1", "SHA256:new"));
        assert!(hub.registered("SHA256:old").is_none());
        assert!(hub.pins("e2", "SHA256:e2"), "another edge's note still lands");
    }

    #[test]
    fn a_row_that_cant_be_read_fails_the_refresh() {
        // #102: a refresh missing an edge would read as its deletion (its session closed, its
        // retention input gone) and clear the stale mark: a row that can't be read fails it.
        let hub = Hub::new();
        hub.refresh_registry(&edges(&[
            ("e1", "SHA256:e1"),
            ("e2", "SHA256:e2"),
            ("e3", "SHA256:e3"),
            ("e4", "SHA256:e4"),
        ]))
        .unwrap();
        let rotated = hub
            .register("e1", "SHA256:e1", None, addr(), "b1", Timestamp::now())
            .unwrap();
        let unread = hub
            .register("e2", "SHA256:e2", None, addr(), "b1", Timestamp::now())
            .unwrap();
        let deleted = hub
            .register("e3", "SHA256:e3", None, addr(), "b1", Timestamp::now())
            .unwrap();
        let unread_rotated = hub
            .register("e4", "SHA256:e4", None, addr(), "b1", Timestamp::now())
            .unwrap();
        let c = edges(&[("e1", "SHA256:e1-new")]);
        c.execute("INSERT INTO edges VALUES ('e2', NULL, 'SHA256:e2')", [])
            .unwrap();
        c.execute("INSERT INTO edges VALUES ('e4', NULL, 'SHA256:e4-new')", [])
            .unwrap();
        assert!(hub.refresh_registry(&c).is_err());
        assert!(hub.pins("e2", "SHA256:e2"), "the registry stays as it was");
        assert!(
            rotated.close.is_cancelled(),
            "a key the rows read replaced still ends its session"
        );
        assert!(
            deleted.close.is_cancelled(),
            "an edge deleted still ends its session"
        );
        assert!(
            unread_rotated.close.is_cancelled(),
            "an unreadable row whose key reads and changed still ends its session"
        );
        assert!(
            !unread.close.is_cancelled(),
            "an edge whose row wasn't read keeps its session"
        );
        assert_eq!(
            hub.vouched("SHA256:e2").flatten().map(|r| r.id),
            Some("e2".into())
        );
        hub.mark_registry_stale();
        assert!(hub.vouched("SHA256:e2").is_none(), "stale: vouches for nothing");
    }

    #[test]
    fn a_failed_refresh_marks_the_registry_stale_until_one_succeeds() {
        // #102: a read from before a commit whose refresh failed is never noted, and admissions
        // ask the database until a refresh succeeds.
        let hub = Hub::new();
        hub.refresh_registry(&edges(&[("e1", "SHA256:old")])).unwrap();
        let before = hub.registry_generation();
        hub.mark_registry_stale();
        assert!(hub.registry_stale());
        hub.note_registered(
            &Registered {
                id: "e2".into(),
                name: "e2".into(),
                fingerprint: "SHA256:e2".into(),
            },
            &before,
        );
        assert!(
            hub.registered("SHA256:e2").is_none(),
            "read before the failed refresh"
        );
        // Its pins vouch for nothing: a hello that found its key pinned before the mark (and so
        // asked no database), or whose database read came before it, is refused when it
        // registers after it, before it takes a token; only a key the database confirmed since
        // registers.
        assert_eq!(
            hub.register("e1", "SHA256:old", None, addr(), "b1", Timestamp::now())
                .err(),
            Some(Refused::NotRegistered)
        );
        assert_eq!(
            hub.register("e1", "SHA256:old", Some(&before), addr(), "b1", Timestamp::now())
                .err(),
            Some(Refused::NotRegistered),
            "confirmed by a read from before the mark"
        );
        let since = hub.registry_generation();
        assert!(
            hub.register("e1", "SHA256:old", Some(&since), addr(), "b2", Timestamp::now())
                .is_ok()
        );
        hub.refresh_registry(&edges(&[("e1", "SHA256:new")])).unwrap();
        assert!(!hub.registry_stale());
        assert!(hub.pins("e1", "SHA256:new"));
    }

    /// A stored report that can't be parsed is a missing one, whatever is wrong with it. A row that
    /// can't be read is an error, and leaves what was loaded before.
    #[test]
    fn a_failed_read_of_the_stored_status_loads_nothing() {
        let mut c = Connection::open_in_memory().unwrap();
        crate::db::schema::create(&mut c, &crate::db::schema::CORE).unwrap();
        c.execute_batch(
            r#"INSERT INTO edges(id, name, key_sha256, settings_json, created_at) VALUES
                 ('good', 'good', 'k1', '{}', ''), ('cut', 'cut', 'k2', '{}', ''),
                 ('typed', 'typed', 'k3', '{}', ''), ('bytes', 'bytes', 'k4', '{}', '');
               INSERT INTO edge_status(edge_id, last_seen, hello_json) VALUES
                 ('good', '2026-12-01T00:00:00Z', '{"arch": "x86_64", "reported_key": "k1"}'),
                 ('cut', '2026-12-01T00:00:00Z', '{'),
                 ('typed', '2026-12-01T00:00:00Z', '{"arch": "x86_64", "reported_key": 3}'),
                 ('bytes', '2026-12-01T00:00:00Z', CAST(x'7bff' AS TEXT));
               INSERT INTO edge_external_health(edge_id, name, status, checked_at_unix) VALUES
                 ('good', 'a', 'ok', 1), ('good', 'b', 'ok', 1);"#,
        )
        .unwrap();
        let hub = Hub::new();
        hub.load_live(&c).unwrap();
        let live = |id: &str| hub.live(id);
        for (id, hello, key) in [
            ("good", true, Some("k1")),
            ("cut", false, None),
            ("typed", true, None),
            ("bytes", false, None),
        ] {
            assert!(live(id).last_seen.is_some(), "{id}");
            assert_eq!(live(id).hello.is_some(), hello, "{id}");
            assert_eq!(live(id).hello_key.as_deref(), key, "{id}");
        }
        assert_eq!(live("good").external_health.len(), 2);

        // A damaged value is missing too.
        c.execute_batch(
            "UPDATE edge_external_health SET summary = CAST(x'ff' AS TEXT) WHERE name = 'b';
             UPDATE edge_status SET last_seen = CAST(x'ff' AS TEXT) WHERE edge_id = 'typed';",
        )
        .unwrap();
        hub.load_live(&c).unwrap();
        assert_eq!(live("good").external_health.len(), 1);
        assert!(live("typed").last_seen.is_none() && live("typed").hello.is_some());

        // A view that fails at a later row stands for a table whose next page can't be read.
        for (table, columns) in [
            (
                "edge_status",
                "CASE edge_id WHEN 'typed' THEN json_extract('{', '$.x') ELSE last_seen END AS last_seen,
                 versions_json, conditions_json, heartbeat_json, heartbeat_at, applied_json,
                 update_result_json, hello_json, interfaces_json",
            ),
            (
                "edge_external_health",
                "name, CASE name WHEN 'b' THEN json_extract('{', '$.x') ELSE status END AS status,
                 version, summary, checked_at_unix, max_age_secs",
            ),
        ] {
            let tx = c.unchecked_transaction().unwrap();
            tx.execute_batch(&format!(
                "ALTER TABLE {table} RENAME TO stored;
                 CREATE VIEW {table} AS SELECT edge_id, {columns} FROM stored;"
            ))
            .unwrap();
            hub.load_live(&tx).unwrap_err();
            assert_eq!(hub.all_live().len(), 4, "{table}: what was loaded stays");
            tx.rollback().unwrap();
        }
    }

    #[test]
    fn a_session_registers_only_while_its_key_is_pinned() {
        // api.md §1 Key change (review A1a): a session that waited for its hello across a key
        // change or a deletion doesn't register; one registered just before is closed.
        let hub = Hub::new();
        hub.refresh_registry(&edges(&[("e1", "SHA256:old"), ("e2", "SHA256:e2")]))
            .unwrap();
        let before = hub
            .register("e1", "SHA256:old", None, addr(), "b1", Timestamp::now())
            .unwrap();
        hub.refresh_registry(&edges(&[("e1", "SHA256:new")])).unwrap();
        assert!(before.close.is_cancelled());
        assert_eq!(
            hub.register("e1", "SHA256:old", None, addr(), "b1", Timestamp::now())
                .err(),
            Some(Refused::NotRegistered)
        );
        assert_eq!(
            hub.register("e2", "SHA256:e2", None, addr(), "b1", Timestamp::now())
                .err(),
            Some(Refused::NotRegistered),
            "deleted"
        );
        assert!(
            hub.register("e1", "SHA256:new", None, addr(), "b2", Timestamp::now())
                .is_ok()
        );
    }

    #[test]
    fn heartbeats_are_stored_once_per_interval_and_hellos_are_rationed() {
        let hub = Hub::new();
        let first = tokio::time::Instant::now();
        let every = hub.heartbeat_interval();
        let plain = HeartbeatEarly::default();
        let nat = HeartbeatEarly {
            controller_changed: true,
            ..Default::default()
        };
        let asgn = HeartbeatEarly {
            assignment_changed: true,
            ..Default::default()
        };
        let target = HeartbeatEarly {
            new_target: true,
            ..Default::default()
        };
        assert!(hub.heartbeat_due("e1", first, plain));
        hub.heartbeat_stored("e1", first, plain);
        assert!(!hub.heartbeat_due("e1", first + every / 2, plain));
        assert!(hub.heartbeat_due("e2", first, plain));
        // NAT transitions get their own bounded early allowance that cannot starve assignments or
        // a new target.
        let mut last = first;
        for step in 1..=u32::from(HEARTBEAT_NAT_EARLY_MAX) {
            let early = first + std::time::Duration::from_secs(u64::from(step));
            assert!(!hub.heartbeat_due("e1", early, plain));
            assert!(hub.heartbeat_due("e1", early, nat), "nat early #{step}");
            hub.heartbeat_stored("e1", early, nat);
            last = early;
        }
        assert!(
            !hub.heartbeat_due("e1", last + std::time::Duration::from_secs(1), nat),
            "NAT early allowance is bounded"
        );
        // Even after NAT early stores are exhausted, assignment transitions still get their own
        // bounded allowance immediately.
        for step in 1..=u32::from(HEARTBEAT_ASSIGNMENT_EARLY_MAX) {
            let early = last + std::time::Duration::from_secs(u64::from(step));
            assert!(hub.heartbeat_due("e1", early, asgn), "assignment early #{step}");
            hub.heartbeat_stored("e1", early, asgn);
        }
        last += std::time::Duration::from_secs(u64::from(HEARTBEAT_ASSIGNMENT_EARLY_MAX));
        assert!(
            !hub.heartbeat_due("e1", last + std::time::Duration::from_secs(1), asgn),
            "assignment early allowance is bounded"
        );
        // Even after NAT and assignment early stores are exhausted, a newly proved redirect target
        // still gets its dedicated early store immediately, once per interval.
        let target_at = last + std::time::Duration::from_secs(2);
        assert!(hub.heartbeat_due("e1", target_at, target));
        hub.heartbeat_stored("e1", target_at, target);
        assert!(
            !hub.heartbeat_due("e1", target_at + every / 2, target),
            "target early allowance is one per interval"
        );
        let after_interval = target_at + every;
        assert!(hub.heartbeat_due("e1", after_interval, plain));
        hub.heartbeat_stored("e1", after_interval, plain);
        assert!(
            hub.heartbeat_due("e1", after_interval + every / 2, target),
            "target allowance resets after a full interval"
        );
        assert!(
            hub.heartbeat_due("e1", after_interval + every / 2, nat),
            "NAT allowance resets after a full interval"
        );
        assert!(
            hub.heartbeat_due("e1", after_interval + every / 2, asgn),
            "assignment allowance resets after a full interval"
        );
        let admitted = (0..50).filter(|_| hub.admit_hello("e1")).count();
        assert_eq!(admitted, HELLO_BURST as usize);
        assert!(hub.admit_hello("e2"), "each edge has its own share");
        assert_eq!(hub.hellos_refused(), 50 - HELLO_BURST as u64);
    }
}
