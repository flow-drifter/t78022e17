//! The edge's UniFi controller worker (#729).
//!
//! The edge's config carries `unifi.controller` once it is connected: it has its own controller,
//! with a single site, and holds its API key (resolved from its secrets envelope, never stored
//! elsewhere). One task makes every request, reads and core's writes alike, one at a time;
//! nothing on the DNS path waits on it.
//!
//! - **Reads** ([`read`]): on start, after each core (re)connect, every `refresh_s` (5 minutes
//!   by default), on core's `controller_refresh` request, on a webhook hint ([`webhook`]),
//!   when only a read can show that a clock that was ahead is right again ([`crate::assignment`]), and
//!   shortly after the neighbour table shows a MAC the last read didn't know, or an IPv4 address
//!   for a known MAC that the last read didn't give it (a move, or an address reused); an IPv6
//!   address the read didn't give a known MAC asks at most once a minute ([`hints::PACED_EVERY`]),
//!   as do a redirect of Picket's that the helper no longer finds and a redirected network that the
//!   helper finds in another firewall zone;
//!   a DNS refusal a newer read may lift first after a minute, then backing off to `refresh_s`
//!   while the same sources stay refused ([`hints::Refusals`]). Hints are coalesced:
//!   a read starts no sooner than [`Timing::coalesce`] after the hint and [`Timing::min_gap`]
//!   after the last read. A failed read is retried after about ten seconds,
//!   backing off to `refresh_s`; a MAC still unresolved after a read is retried once.
//! - **Inventory** goes to core whole (`POST /v1/unifi/inventory`, gzip JSON) over the edge's
//!   own session client, complete or not: core builds assignments only from complete reads, and
//!   takes an incomplete one for status. `applied.controller_refresh` names a refresh request once
//!   core stored a read it started as the snapshot; one core kept its older snapshot over is
//!   retried as an incomplete read is.
//! - **Writes** ([`mod@write`]) are made once each, in manifest order, and reported in
//!   `applied.controller_writes` until the manifest drops them. A write asked under another
//!   controller generation than the config in force waits (core's manifest can run ahead of the
//!   config); one needing a capability the last complete read didn't find fails without
//!   a request. Core's grant is confirmed afresh right before each write request ([`may_write`]).
//!   A write is marked as started in
//!   `state.json` before its request goes out: one the edge stopped during is reported
//!   `interrupted`, never sent again.
//! - **Topology** ([`topology`]): after a complete read, in the same pass, the site's
//!   controller history (its event list and wired port timeline, [`ports`]) since the end core
//!   acknowledged, and the read's moves, go to core as one timestamped batch
//!   (`POST /v1/unifi/topology`), separately from the inventory. `port_history` says whether
//!   the site's port timeline could be read.
//! - **NAT** ([`nat`]): core's port-53 redirect intents (`requests.controller_nat`) are desired
//!   state. A pass runs after each complete read, when the intents or the rules core lists
//!   change, and soon again after a failure; each intent's result goes to
//!   `applied.controller_nat`, each rule Picket created to `applied.controller_nat_rules`. A
//!   rule is removed only when core asks for it by marker or it is a duplicate, and only
//!   once proven Picket's.
//! - **Conditions:** `unifi_controller`, keyed by the last read's error code, until a complete
//!   read; `unifi_nat`, keyed by each NAT state that needs attention.

pub mod cleanup;
pub mod client;
pub mod dns_allow;
pub mod dns_firewall;
pub mod hints;
pub mod ids;
pub mod nat;
mod pictures;
pub mod ports;
pub mod read;
pub mod topology;
pub mod webhook;
pub mod write;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed, Ordering::SeqCst};
use std::time::Duration;

use arc_swap::ArcSwap;
use bytes::Bytes;
use tokio::sync::{Notify, broadcast};
use tokio::time::Instant;

use dns_allow::Redirects;
use ids::Ids;
use picket_api::session::condition_kind::{UNIFI_CONTROLLER, UNIFI_NAT};
use picket_api::time::Timestamp;
use picket_api::unifi::{
    ControllerAuthority, ControllerConfig, ControllerError, ControllerWrite, Inventory,
    MAX_CONTROLLER_WRITES, RETRY_S, WriteResult, WriteState, inventory_fits,
};
use picket_api::unifi::{Topology, TopologyAck};
use picket_api::unifi_nat::{NatIntent, NatRepair, NatResult, NatRule, NatState, RuleState, nat_description};
use picket_unifi::ledger::{
    LedgerConsole, ManagedOwner, ResourceKind, StateLedger, TrackedResource, UntrackedResource,
};

use crate::core_client::ClientError;
use crate::edge::{CoreState, Edge};
use crate::neighbours::{NeighbourEvent, format_mac};

use self::client::{ControllerClient, code};

/// Core's requests for this edge's controller, as the latest manifest carries them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ControllerRequests {
    /// At most [`MAX_CONTROLLER_WRITES`], each that parsed.
    pub writes: Vec<ControllerWrite>,
    pub refresh: Option<String>,
    /// Core's grant of writes to the controller in force (`requests.controller_authority`):
    /// `None` when the manifest carries none, or one that doesn't parse.
    pub authority: Option<ControllerAuthority>,
    /// The NAT intents, each that parsed.
    pub nat: Vec<NatIntent>,
    /// The rules Picket created that core knows of, each that parsed.
    pub nat_rules: Vec<NatRule>,
}

/// The `unifi_controller` condition of a read core answered with a refusal it would repeat.
const CORE_REFUSED: &str = "core_refused";

/// What the convergence loop and the webhook share with the worker.
#[derive(Default)]
pub struct Controller {
    requests: ArcSwap<ControllerRequests>,
    /// Set by core's latest manifest at least once: until then nothing is pruned from
    /// `applied.controller_writes`.
    requests_known: AtomicBool,
    hinted: AtomicBool,
    /// The DNS path refused a source that a newer read may place: the last one's key, `0` for
    /// none ([`Self::note_unresolved`]).
    unresolved: AtomicU64,
    wake: Notify,
}

impl Controller {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// The requests of the latest manifest (the convergence loop, on each fetch).
    pub fn set_requests(&self, r: ControllerRequests) {
        let first = !self.requests_known.load(SeqCst);
        if first || **self.requests.load() != r {
            self.requests.store(Arc::new(r));
            // Known only once stored: results are pruned against them.
            self.requests_known.store(true, SeqCst);
            self.wake.notify_one();
        }
    }

    pub fn requests(&self) -> Arc<ControllerRequests> {
        self.requests.load_full()
    }

    /// A reply without policy (release-only) supersedes the last manifest: its grant goes, the
    /// rest stays as it was.
    pub fn withdraw(&self) {
        let r = self.requests.load_full();
        if r.authority.is_some() {
            self.set_requests(ControllerRequests {
                authority: None,
                ..ControllerRequests::clone(&r)
            });
        }
    }

    /// A hint that the controller changed (a webhook), or that a read is needed: read soon.
    pub fn hint(&self) {
        self.hinted.store(true, SeqCst);
        self.wake.notify_one();
    }

    /// Wakes the worker (for example after an update trial is confirmed so deferred writes run).
    pub fn wake(&self) {
        self.wake.notify_one();
    }

    /// The DNS path refused a source that a newer read may place: an unknown network, or a
    /// device whose adoption is pending or unreported. `key` names the source and reason; the
    /// worker paces the reads these ask for ([`hints::Refusals`]) and collects one key at a time,
    /// the last noted. No lock, no allocation, and one atomic read while the same key waits.
    pub fn note_unresolved(&self, key: u64) {
        let key = key.max(1);
        if self.unresolved.load(Relaxed) != key && self.unresolved.swap(key, Relaxed) == 0 {
            self.wake.notify_one();
        }
    }
}

/// The worker's pacing.
#[derive(Clone, Copy, Debug)]
pub struct Timing {
    /// Least time between the start of one read and the next a hint starts.
    pub min_gap: Duration,
    /// How long a hint waits for others to join it.
    pub coalesce: Duration,
    /// How often the worker checks the config, the API key and the core session.
    pub tick: Duration,
    /// The longest one read may take.
    pub read_deadline: Duration,
    /// The first retry after a failed read (then doubling up to `refresh_s`).
    pub retry: Duration,
    /// The shortest periodic reconciliation honoured.
    pub min_refresh: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            min_gap: Duration::from_secs(10),
            coalesce: Duration::from_secs(2),
            tick: Duration::from_secs(5),
            read_deadline: Duration::from_secs(300),
            retry: Duration::from_secs(u64::from(RETRY_S)),
            min_refresh: Duration::from_secs(60),
        }
    }
}

/// Most MACs remembered as recently seen and not yet known to the controller.
const MAX_PENDING_MACS: usize = 1024;

/// `${secret:name}` → `name`.
fn secret_name(r: &str) -> Option<&str> {
    r.strip_prefix(picket_lookup::secrets::SECRET_PREFIX)?
        .strip_suffix('}')
}

fn result(state: WriteState, error: Option<ControllerError>, created: Option<String>) -> WriteResult {
    WriteResult {
        state,
        error,
        created,
        at: jiff::Timestamp::now().as_second(),
    }
}

fn failed(e: ControllerError) -> WriteResult {
    result(WriteState::Failed, Some(e), None)
}

/// Whether `authority` lets the edge write to the controller of `cfg`.
fn granted(cfg: &ControllerConfig, authority: Option<&ControllerAuthority>) -> bool {
    authority.is_some_and(|a| a.generation == cfg.generation && a.url == cfg.url)
}

/// Whether the edge may still write to the controller `built` names, checked right before each
/// write request goes out: the config in force still names that controller, as `built` has it,
/// core's latest requests still grant writes to it, and core confirms that grant now, and still
/// asks for `write` when one is named ([`current_requests`]). A config activated, or a grant
/// revoked, while a pass is under way stops what is left of the pass. A grant from a manifest
/// fetched earlier is never enough on its own: an edge cut off from core, whose designation
/// moved meanwhile, writes nothing more. A request already sent may still finish.
pub async fn may_write(
    edge: &Edge,
    built: &ControllerConfig,
    write: Option<&ControllerWrite>,
) -> Result<(), ControllerError> {
    confirmed_requests(edge, built, write).await.map(|_| ())
}

const REDIRECTS_CHANGED: &str = "core changed the redirect requests";
const IN_TRIAL: &str = "writes are paused during an unconfirmed update trial";

fn refused(m: &str) -> ControllerError {
    ControllerError::new(code::NOT_GRANTED, m)
}

/// The part of [`may_write`] that asks core nothing: whether what this edge holds now, the config in
/// force and core's latest manifest, still allows the write.
fn still_granted(
    edge: &Edge,
    built: &ControllerConfig,
    write: Option<&ControllerWrite>,
) -> Result<(), ControllerError> {
    if edge.state.is_trial() {
        return Err(refused(IN_TRIAL));
    }
    let active = edge.active();
    let same = active
        .config
        .as_ref()
        .and_then(|c| c.policy.unifi.controller.as_ref())
        == Some(built);
    let held = edge.controller.requests();
    if !same || !granted(built, held.authority.as_ref()) {
        return Err(refused("writes to this controller aren't granted now"));
    }
    if write.is_some_and(|w| !held.writes.contains(w)) {
        return Err(refused("core no longer asks for this write"));
    }
    Ok(())
}

async fn confirmed_requests(
    edge: &Edge,
    built: &ControllerConfig,
    write: Option<&ControllerWrite>,
) -> Result<ControllerRequests, ControllerError> {
    if edge.state.is_trial() {
        return Err(refused(IN_TRIAL));
    }
    let now = current_requests(edge).await?;
    still_granted(edge, built, write)?;
    if !granted(built, now.authority.as_ref()) {
        return Err(refused("core no longer grants writes to this controller"));
    }
    if write.is_some_and(|w| !now.writes.contains(w)) {
        return Err(refused("core no longer asks for this write"));
    }
    Ok(now)
}

/// Core's controller requests as its manifest has them now, fetched for a write about to go
/// out. A release-only reply names no config and grants nothing. No answer is `unconfirmed`.
async fn current_requests(edge: &Edge) -> Result<ControllerRequests, ControllerError> {
    let unconfirmed = |m: String| ControllerError::new(code::UNCONFIRMED, m);
    let core = edge
        .core
        .load_full()
        .ok_or_else(|| unconfirmed("core isn't set up".into()))?;
    let key = picket_api::edge_api::keys::config(&edge.identity.fp_path());
    let reply = core
        .get_with_receipt(&key, None, crate::convergence::MAX_CONFIG)
        .await
        .map_err(|e| {
            unconfirmed(format!(
                "core couldn't confirm the grant: {}",
                crate::diag::cap(e)
            ))
        })?;
    let crate::core_client::ObjectReply::Body { bytes, .. } = reply.0 else {
        return Err(unconfirmed("core sent no manifest".into()));
    };
    let v: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|e| unconfirmed(format!("core's manifest isn't JSON: {}", crate::diag::cap(e))))?;
    if v.get("config").is_none_or(serde_json::Value::is_null) {
        return Ok(ControllerRequests::default());
    }
    Ok(crate::convergence::requests_of(&v).controller)
}

/// [`may_write`] as the gate of one controller write.
struct Fence<'a> {
    edge: &'a Edge,
    cfg: &'a ControllerConfig,
    write: &'a ControllerWrite,
}

#[async_trait::async_trait]
impl write::Gate for Fence<'_> {
    async fn check(&self) -> Result<(), ControllerError> {
        may_write(self.edge, self.cfg, Some(self.write)).await
    }

    fn still_open(&self) -> Result<(), ControllerError> {
        still_granted(self.edge, self.cfg, Some(self.write))
    }
}

/// Gzip JSON of the inventory, within core's bounds ([`inventory_fits`]): one over them goes without
/// its site, incomplete and `truncated`, and `inv` becomes what was sent.
pub fn encode(inv: &mut Inventory) -> std::io::Result<Bytes> {
    let mut json = serde_json::to_vec(&*inv).map_err(std::io::Error::other)?;
    if let Err(over) = inventory_fits(&json) {
        inv.site = None;
        inv.complete = false;
        inv.error = Some(ControllerError::new(
            code::TRUNCATED,
            format!("the site is too large for core: {over}"),
        ));
        json = serde_json::to_vec(&*inv).map_err(std::io::Error::other)?;
    }
    gzip(&json)
}

/// Unexpected NAT redirect gap currently being tracked until full repair is verified.
#[derive(Clone, Debug)]
struct ActiveNatGap {
    detected_at: String,
    detected_mono: Instant,
    unprotected_from: Option<String>,
    uninterrupted_protection: bool,
}

/// The worker.
pub struct Worker {
    edge: Arc<Edge>,
    t: Timing,
    /// The config the client was built from, and the BLAKE3 of the key it holds.
    built: Option<(ControllerConfig, blake3::Hash)>,
    client: Option<Arc<ControllerClient>>,
    next_read: Option<Instant>,
    last_read: Option<Instant>,
    backoff: Duration,
    /// Core refused the last read it answered because its own clock isn't synchronised.
    clock_refused: bool,
    /// Core refused the last read it answered, and would refuse one like it: without a read it
    /// stores, the assignment runs out.
    refused: Option<ControllerError>,
    /// Core refused the last topology batch it answered.
    topology_refused: bool,
    /// When the log last said that the client event list took too long.
    slow_history: Option<Instant>,
    /// The last complete read.
    last: Option<Arc<Inventory>>,
    /// When `last` was read.
    last_at: Option<Instant>,
    known_macs: HashSet<String>,
    /// The IPv4 addresses the last complete read gave each client.
    known_v4: HashMap<String, BTreeSet<std::net::Ipv4Addr>>,
    /// And its IPv6 addresses.
    known_v6: HashMap<String, BTreeSet<std::net::Ipv6Addr>>,
    /// Pacing of reads triggered by new IPv6 addresses.
    v6: hints::Paced,
    /// The redirects the helper doesn't find, and the reads they ask for.
    redirects_missing: hints::MissingRedirects,
    zones: hints::Zones,
    zone_reads: hints::Paced,
    redirect_reads: hints::Paced,
    /// Pacing of DNS refusals.
    refusals: hints::Refusals,
    /// MACs the neighbour table showed that the last read didn't know.
    pending_macs: BTreeSet<String>,
    retried_macs: HashSet<String>,
    /// The `controller_refresh` request a read is owed to.
    refresh: Option<String>,
    /// The `unifi_controller` keys held.
    held: BTreeSet<String>,
    session_since: Option<Timestamp>,
    neighbours: broadcast::Receiver<NeighbourEvent>,
    topology: topology::Tracker,
    /// When the next NAT pass is due, the intents the last one served, and its retry delay.
    nat_due: Option<Instant>,
    nat_seen: Option<(Vec<NatIntent>, Vec<NatRule>, Option<ControllerAuthority>)>,
    nat_backoff: Duration,
    /// The `unifi_nat` keys held for NAT redirects.
    nat_held: BTreeSet<String>,
    /// Untracked `PicketEdge:` NAT rules found on the last live controller read (alert-only).
    nat_untracked: Vec<UntrackedResource>,
    /// When the next managed DNS firewall policy pass is due, the authority and redirects it last
    /// ran under, and its retry delay.
    dns_fw_due: Option<Instant>,
    dns_fw_seen: Option<(Option<ControllerAuthority>, Redirects)>,
    dns_fw_backoff: Duration,
    /// The `unifi_nat` keys held for managed DNS firewall policies (disjoint from `nat_held`).
    dns_fw_held: BTreeSet<String>,
    /// Last known DPI-disabled status (preserved if a transient `rest/setting` read fails).
    dns_fw_dpi_disabled: bool,
    /// Fields of Picket's policies that it doesn't know, from the last pass that could tell.
    dns_fw_unknown: BTreeSet<String>,
    /// Redirected networks whose DNS UniFi's firewall may drop, and the redirects this is about.
    dns_fw_blocked: Vec<dns_allow::Blocked>,
    dns_fw_checked: Option<Redirects>,
    /// Networks whose redirect keeps its port until UniFi's firewall lets the new one through.
    dns_fw_outdated: BTreeSet<String>,
    /// Untracked `PicketEdge:` firewall policies found on the last pass (alert-only).
    dns_fw_untracked: Vec<UntrackedResource>,
    /// True when the last successful DNS firewall pass verified gateway DNS block policies and ordering.
    dns_fw_gateway_armed: bool,
    /// Monotonic time of the last successful DNS firewall verification pass.
    dns_fw_verified_at: Option<Instant>,
    /// Monotonic time of the last DNS firewall pass where gateway `:53` protection was missing,
    /// unreadable, or required repair/reordering.
    dns_fw_last_gap_at: Option<Instant>,
    /// Last verified `(target, rule_id, verified_at)` per NAT intent key.
    nat_verified: BTreeMap<String, (std::net::SocketAddr, Option<String>, Instant)>,
    /// Active unexpected NAT redirect gaps awaiting full controller + helper + firewall verification.
    nat_gaps: BTreeMap<String, ActiveNatGap>,
    /// When a NAT pass first failed to read the controller since each intent key was last
    /// verified: where an exposure window starts if the rule turns out changed once it is read.
    nat_unread_since: BTreeMap<String, String>,
    /// Creates without an id that no rule answers to yet ([`nat::Context::absent`]).
    nat_absent: BTreeMap<String, i64>,
    /// What UniFi calls the site and networks of [`Self::last`].
    ids: Arc<Ids>,
    /// NAT rules and policies that kept a field through Picket's write.
    nat_stuck: nat::Stuck,
    dns_fw_stuck: dns_firewall::Stuck,
    /// Policies missing from UniFi's lists ([`dns_firewall::Absent::since`]).
    dns_fw_absent: BTreeMap<String, i64>,
    /// Write results not yet in `state.json` (a save failed): saved before any other write.
    unsaved: BTreeMap<String, WriteResult>,
    /// Started markers of writes that didn't run, left in `state.json` by a failed save: removed
    /// before any other write, even once the manifest has dropped the write.
    unstarted: BTreeSet<String>,
    /// Startup interrupted-write recovery succeeded (or found nothing left from an earlier run).
    interrupted_recovered: bool,
    /// The fetch of the pictures core asked for, one at a time and never waited for.
    pictures: tokio::task::JoinSet<()>,
    /// The log says that the console's list of device models can't be read.
    pictures_unreadable: Arc<std::sync::atomic::AtomicBool>,
}

/// Wakes `heartbeat_now` once when dropped if any controller write result was persisted.
struct HeartbeatWakeGuard {
    edge: Arc<Edge>,
    armed: bool,
}

impl Drop for HeartbeatWakeGuard {
    fn drop(&mut self) {
        if self.armed {
            self.edge.heartbeat_now.notify_one();
        }
    }
}

impl Worker {
    pub fn new(edge: Arc<Edge>, t: Timing) -> Self {
        let neighbours = edge.neighbours.subscribe();
        Self {
            edge,
            t,
            built: None,
            client: None,
            next_read: None,
            last_read: None,
            backoff: t.retry,
            clock_refused: false,
            refused: None,
            topology_refused: false,
            slow_history: None,
            last: None,
            last_at: None,
            known_macs: HashSet::new(),
            known_v4: HashMap::new(),
            known_v6: HashMap::new(),
            v6: hints::Paced::default(),
            redirects_missing: hints::MissingRedirects::default(),
            zones: hints::Zones::default(),
            zone_reads: hints::Paced::default(),
            redirect_reads: hints::Paced::default(),
            refusals: hints::Refusals::default(),
            pending_macs: BTreeSet::new(),
            retried_macs: HashSet::new(),
            refresh: None,
            held: BTreeSet::new(),
            session_since: None,
            neighbours,
            topology: topology::Tracker::default(),
            nat_due: None,
            nat_seen: None,
            nat_backoff: t.retry,
            nat_held: BTreeSet::new(),
            nat_untracked: Vec::new(),
            dns_fw_due: None,
            dns_fw_unknown: BTreeSet::new(),
            dns_fw_blocked: Vec::new(),
            dns_fw_checked: None,
            dns_fw_outdated: BTreeSet::new(),
            dns_fw_seen: None,
            dns_fw_backoff: t.retry,
            dns_fw_held: BTreeSet::new(),
            dns_fw_dpi_disabled: false,
            dns_fw_untracked: Vec::new(),
            dns_fw_gateway_armed: false,
            dns_fw_verified_at: None,
            dns_fw_last_gap_at: None,
            nat_verified: BTreeMap::new(),
            nat_gaps: BTreeMap::new(),
            nat_unread_since: BTreeMap::new(),
            nat_absent: BTreeMap::new(),
            nat_stuck: BTreeMap::new(),
            ids: Arc::default(),
            dns_fw_stuck: dns_firewall::Stuck::default(),
            dns_fw_absent: BTreeMap::new(),
            unsaved: BTreeMap::new(),
            unstarted: BTreeSet::new(),
            interrupted_recovered: false,
            pictures: tokio::task::JoinSet::new(),
            pictures_unreadable: Arc::default(),
        }
    }

    pub async fn run(mut self) -> anyhow::Result<()> {
        self.recover_interrupted().await;
        loop {
            let now = Instant::now();
            let wake = self
                .next_read
                .map_or(now + self.t.tick, |n| n.min(now + self.t.tick));
            tokio::select! {
                () = tokio::time::sleep_until(wake) => {}
                () = self.edge.controller.wake.notified() => {}
                ev = self.neighbours.recv() => self.on_neighbour(ev),
            }
            self.step().await;
        }
    }

    /// Updates `state.json`, logging a warning on failure. Returns whether the save succeeded.
    async fn save_state(&self, f: impl FnOnce(&mut crate::state::State) + Send + 'static) -> bool {
        match self.edge.state.update_async(f).await {
            Ok(()) => true,
            Err(e) => {
                tracing::warn!("writing state.json: {}", crate::diag::cap_chain(&e));
                false
            }
        }
    }

    /// Writes marked started that have no result: the edge stopped during them. Retries across
    /// steps if saving `state.json` fails at startup, until recovery succeeds.
    async fn recover_interrupted(&mut self) -> bool {
        if self.interrupted_recovered {
            return true;
        }
        let st = self.edge.state.get();
        if st.unifi_writes_started.is_empty() {
            self.interrupted_recovered = true;
            return true;
        }
        let saved = self
            .save_state(|s| {
                for id in std::mem::take(&mut s.unifi_writes_started) {
                    s.applied.controller_writes.entry(id).or_insert_with(|| {
                        failed(ControllerError::new(
                            code::INTERRUPTED,
                            "the edge stopped during the write; read the controller before retrying",
                        ))
                    });
                }
            })
            .await;
        if saved {
            self.interrupted_recovered = true;
            self.edge.heartbeat_now.notify_one();
        }
        saved
    }

    fn on_neighbour(&mut self, ev: Result<NeighbourEvent, broadcast::error::RecvError>) {
        if let Err(broadcast::error::RecvError::Closed) = ev {
            self.neighbours = self.edge.neighbours.subscribe();
            return;
        }
        if self.client.is_none() {
            return;
        }
        match ev {
            Ok(NeighbourEvent::Gained { mac, ip }) => {
                let m = format_mac(&mac);
                // Unknown, or a known client at an IPv4 address the read didn't give it (it
                // moved, or took another's). A new IPv6 address waits longer: temporary ones
                // come and go.
                let (changed, v6) = if self.known_macs.contains(&m) {
                    match ip.to_canonical() {
                        std::net::IpAddr::V4(v4) => (
                            self.known_v4.get(&m).is_some_and(|known| !known.contains(&v4)),
                            false,
                        ),
                        std::net::IpAddr::V6(v6) => (
                            false,
                            !v6.is_unicast_link_local()
                                && self.known_v6.get(&m).is_none_or(|known| !known.contains(&v6)),
                        ),
                    }
                } else {
                    (true, false)
                };
                if self.last.is_some() && (changed || v6) && self.pending_macs.len() < MAX_PENDING_MACS {
                    self.pending_macs.insert(m);
                    if changed {
                        self.soon();
                    } else {
                        self.soon_v6();
                    }
                }
            }
            Ok(NeighbourEvent::LinkChanged { mac, ip }) => {
                if self.last.is_some()
                    && self.pending_macs.len() < MAX_PENDING_MACS
                    && self
                        .edge
                        .neighbours
                        .snapshot()
                        .links_of(&ip)
                        .iter()
                        .any(|&(_, m)| m == mac)
                {
                    let m = format_mac(&mac);
                    if !self.known_macs.contains(&m) {
                        self.pending_macs.insert(m);
                    }
                }
                self.soon();
            }
            Ok(NeighbourEvent::Lost { .. }) => {}
            Err(broadcast::error::RecvError::Lagged(_)) => self.soon(),
            Err(broadcast::error::RecvError::Closed) => {
                self.neighbours = self.edge.neighbours.subscribe();
            }
        }
    }

    /// A read for a new IPv6 address: as [`Self::soon`], but at most every [`hints::PACED_EVERY`].
    fn soon_v6(&mut self) {
        let at = self.v6.schedule(self.earliest_read());
        self.read_by(at);
    }

    /// A read soon, coalesced with others.
    fn soon(&mut self) {
        self.read_by(self.earliest_read());
    }

    fn earliest_read(&self) -> Instant {
        let now = Instant::now();
        (now + self.t.coalesce).max(self.last_read.map_or(now, |l| l + self.t.min_gap))
    }

    fn read_by(&mut self, at: Instant) {
        self.next_read = Some(self.next_read.map_or(at, |n| n.min(at)));
    }

    /// A read soon, at most every [`hints::PACED_EVERY`], when the helper no longer finds a redirect
    /// that Picket has a rule for in UniFi: someone may have changed it there, and the network's
    /// clients have no DNS until it is put back. The same when a redirected network is in another firewall
    /// zone, which may block its DNS until Picket's policy there lets it through.
    fn check_redirects(&mut self, req: &ControllerRequests) {
        let Some((cfg, _)) = &self.built else {
            return;
        };
        let missing = crate::network_dns::missing_redirects(&self.edge);
        let st = self.edge.state.get();
        let has_rule =
            |n: &str| live_rules(req, &st).any(|r| r.network == n && r.generation == cfg.generation);
        if self.redirects_missing.note(missing, has_rule) {
            let at = self.redirect_reads.schedule(self.earliest_read());
            self.read_by(at);
        }
        // Paced apart: UniFi's change of zone can make the redirect go missing for a moment too.
        if self.zones.note(crate::network_dns::zone_chains(&self.edge)) {
            let at = self.zone_reads.schedule(self.earliest_read());
            self.read_by(at);
        }
    }

    /// The controller config the active config gives this edge. The outer `None`: no config runs,
    /// which says nothing about the controller.
    fn config(&self) -> Option<Option<ControllerConfig>> {
        let active = self.edge.active();
        Some(active.config.as_ref()?.policy.unifi.controller.clone())
    }

    /// Builds (or drops) the client for the config and key in force. `Err`: the config can't be
    /// used.
    fn sync_client(&mut self, cfg: Option<ControllerConfig>) -> Result<(), ControllerError> {
        let Some(cfg) = cfg else {
            self.built = None;
            self.client = None;
            self.pictures.abort_all();
            self.next_read = None;
            self.v6.clear_pending();
            self.redirect_reads.clear_pending();
            self.zone_reads.clear_pending();
            self.last = None;
            (self.refused, self.topology_refused) = (None, false);
            return Ok(());
        };
        let name = secret_name(&cfg.api_key)
            .ok_or_else(|| ControllerError::new(code::NO_SECRET, "the API key must be a secret reference"))?;
        let held = self.edge.secrets.held();
        // The key only with the config it was sealed for: the envelope travels apart.
        if cfg.api_key_revision.is_empty() || held.revisions.get(name) != Some(&cfg.api_key_revision) {
            return Err(ControllerError::new(
                code::NO_SECRET,
                "the API key's secret on this edge isn't the revision this config was made for",
            ));
        }
        let key = held.values.get(name).ok_or_else(|| {
            ControllerError::new(code::NO_SECRET, "the API key's secret has no value on this edge")
        })?;
        let hash = blake3::hash(key.as_bytes());
        if self.built.as_ref().is_some_and(|(c, h)| *c == cfg && *h == hash) {
            return Ok(());
        }
        self.client = None;
        self.pictures.abort_all();
        self.last = None;
        self.last_at = None;
        self.topology.clear();
        self.refusals = hints::Refusals::default();
        // What core said of another controller's reads says nothing of this one's.
        (self.refused, self.topology_refused) = (None, false);
        let c = ControllerClient::new(&cfg, key)?;
        self.client = Some(Arc::new(c));
        self.built = Some((cfg, hash));
        self.backoff = self.t.retry;
        self.next_read = Some(Instant::now());
        self.dns_fw_due = None;
        self.dns_fw_seen = None;
        self.dns_fw_backoff = self.t.retry;
        self.dns_fw_dpi_disabled = false;
        self.dns_fw_gateway_armed = false;
        self.dns_fw_verified_at = None;
        self.dns_fw_checked = None;
        self.dns_fw_outdated.clear();
        self.nat_verified.clear();
        self.nat_gaps.clear();
        self.nat_unread_since.clear();
        self.edge.fw.set_unifi_dot_managed(false);
        Ok(())
    }

    fn set_condition(&mut self, e: Option<&ControllerError>) {
        let key = e.map(|e| e.code.clone());
        for k in std::mem::take(&mut self.held) {
            if Some(&k) != key.as_ref() {
                self.edge.conditions.clear(UNIFI_CONTROLLER, Some(&k));
            }
        }
        if let Some(e) = e {
            self.edge.conditions.set(
                UNIFI_CONTROLLER,
                Some(&e.code),
                Some(serde_json::json!({ "detail": crate::diag::truncate(&e.detail, 256) })),
            );
            self.held.insert(e.code.clone());
        }
    }

    /// One pass: config, triggers, writes, then a read when one is due.
    pub async fn step(&mut self) {
        let _ = self.recover_interrupted().await;
        // Before any return below: a pass that makes no writes still clears a marker left over.
        let _ = self.save_unstarted().await;
        let running = self.config();
        let runs = running.is_some();
        let cfg = running.flatten();
        let connected = cfg.is_some();
        if let Err(e) = self.sync_client(cfg) {
            self.client = None;
            self.built = None;
            // Nothing can read: a deadline left in the past would wake the worker without end.
            self.next_read = None;
            self.v6.clear_pending();
            self.redirect_reads.clear_pending();
            self.zone_reads.clear_pending();
            self.edge.fw.set_unifi_dot_managed(false);
            self.set_condition(Some(&e));
            return;
        }
        if !connected {
            self.set_condition(None);
            self.edge.controller.unresolved.store(0, Relaxed);
            // Core keeps every rule Picket created and shows what is left to clean up; this
            // edge only reports, with every heartbeat, the creates core may not have heard of.
            self.nat_untracked.clear();
            self.set_nat_condition(&BTreeMap::new(), &BTreeMap::new());
            self.dns_fw_untracked.clear();
            self.dns_fw_unknown.clear();
            self.dns_fw_blocked.clear();
            self.dns_fw_checked = None;
            self.dns_fw_dpi_disabled = false;
            self.dns_fw_gateway_armed = false;
            self.nat_verified.clear();
            self.nat_gaps.clear();
            self.nat_unread_since.clear();
            self.edge.fw.set_unifi_dot_managed(false);
            self.set_dns_fw_condition(None, false, None);
            self.dns_fw_due = None;
            self.dns_fw_seen = None;
            let st = self.edge.state.get();
            // A stored config may only start later, with its controller and any open gap.
            if runs
                && (!st.applied.controller_nat.is_empty()
                    || st.applied.controller_nat_rules != st.unifi_nat
                    || st.unifi_nat_repairs.values().any(|r| !r.fully_verified))
            {
                let wal = st.unifi_nat.clone();
                self.save_state(move |s| {
                    s.applied.controller_nat.clear();
                    s.applied.controller_nat_rules = wal;
                    s.unifi_nat_repairs.retain(|_, r| r.fully_verified);
                })
                .await;
            }
            self.nat_seen = None;
            return;
        }
        let held = self.edge.assignment.held();
        self.refusals
            .assignment(held.as_ref().map(|h| h.lease.id.as_str()));
        let refused = self.edge.controller.unresolved.swap(0, Relaxed);
        if refused != 0
            && let Some((cfg, _)) = &self.built
            && self.refusals.refusal(
                Instant::now(),
                refused,
                Duration::from_secs(u64::from(cfg.refresh_s)).max(self.t.min_refresh),
            )
        {
            self.soon();
        }
        // A core (re)connect: read again so core has a current inventory.
        let s = self.edge.session.load();
        if s.state == CoreState::Connected && self.session_since != Some(s.since) {
            self.session_since = Some(s.since);
            self.soon();
        }
        if self.edge.controller.hinted.swap(false, SeqCst) {
            self.soon();
        }
        let req = self.edge.controller.requests();
        self.check_redirects(&req);
        let applied = self.edge.state.get().applied.clone();
        if let Some(r) = req.refresh.as_ref()
            && applied.controller_refresh.as_ref() != Some(r)
            && self.refresh.as_ref() != Some(r)
        {
            self.refresh = Some(r.clone());
            self.soon();
        }
        // Never mutate UniFi or sweep previous-release tracked IDs during an unconfirmed edge
        // update trial (see docs/decisions/0250-production-upgrades.md).
        let in_trial = self.edge.state.is_trial();
        if !in_trial {
            self.writes(&req).await;
        }
        if self.next_read.is_some_and(|n| Instant::now() >= n) {
            self.read_and_send().await;
        }
        if !in_trial {
            // Before the NAT pass: UniFi's firewall lets a redirect's new port through before the
            // redirect moves to it.
            let redirects = self.redirects(&req);
            if self
                .dns_fw_seen
                .as_ref()
                .is_none_or(|(a, r)| *a != req.authority || *r != redirects)
            {
                self.dns_fw_due = Some(Instant::now());
            }
            if self.dns_fw_due.is_some_and(|n| Instant::now() >= n) {
                self.dns_fw_pass(&req, redirects).await;
            }
            if self
                .nat_seen
                .as_ref()
                .is_none_or(|(i, r, a)| *i != req.nat || *r != req.nat_rules || *a != req.authority)
            {
                self.nat_due = Some(Instant::now());
            }
            if self.nat_due.is_some_and(|n| Instant::now() >= n) {
                self.nat_pass(&req).await;
            }
        }
        self.prune().await;
    }

    /// The networks redirected under the controller generation in force, and the ports their DNS
    /// arrives on.
    fn redirects(&self, req: &ControllerRequests) -> Redirects {
        let Some((cfg, _)) = &self.built else {
            return Redirects::default();
        };
        let st = self.edge.state.get();
        let held = self.edge.dns.listeners.held_targets();
        Redirects {
            ids: Arc::clone(&self.ids),
            ..Redirects::new(
                &cfg.generation,
                &req.nat,
                live_rules(req, &st),
                held.iter().map(std::net::SocketAddr::port),
            )
        }
    }

    /// One pass over core's NAT intents and the rules Picket created ([`nat`]).
    async fn nat_pass(&mut self, req: &ControllerRequests) {
        let st = self.edge.state.get();
        if req.nat.is_empty()
            && req.nat_rules.is_empty()
            && st.unifi_nat.is_empty()
            && st.applied.controller_nat.is_empty()
            && st.applied.controller_nat_rules.is_empty()
        {
            self.nat_seen = Some((Vec::new(), Vec::new(), req.authority.clone()));
            self.nat_due = None;
            self.set_nat_condition(&BTreeMap::new(), &BTreeMap::new());
            return;
        }
        let (Some(client), Some((cfg, _))) = (self.client.clone(), self.built.clone()) else {
            return;
        };
        if !granted(&cfg, req.authority.as_ref()) {
            self.nat_seen = Some((req.nat.clone(), req.nat_rules.clone(), req.authority.clone()));
            self.nat_due = None;
            return;
        }
        // The site's path name comes from a complete read (one is due on start).
        let Some(last) = self.last.clone() else {
            if self.next_read.is_none() {
                self.soon();
            }
            self.nat_due = None;
            // Due again once a complete read is at hand, even with nothing else changed.
            self.nat_seen = None;
            return;
        };
        let ctx = nat::Context {
            site: last.site.as_ref().map(|s| s.name.clone()),
            generation: cfg.generation.clone(),
            now: jiff::Timestamp::now().as_second(),
            boot: crate::assignment::Now::read().boot,
            absent: std::mem::take(&mut self.nat_absent),
            removed: st
                .applied
                .controller_nat_rules
                .iter()
                .filter(|(_, r)| r.state == RuleState::Removed && r.generation == cfg.generation)
                .map(|(m, _)| m.clone())
                .collect(),
            stuck: self.nat_stuck.clone(),
            ids: Arc::clone(&self.ids),
        };
        let store = StateStore(Arc::clone(&self.edge), cfg.clone(), req);
        // Without a target a rule stays where it is: where UniFi's firewall lets it through.
        let mut intents = req.nat.clone();
        for i in intents
            .iter_mut()
            .filter(|i| self.dns_fw_outdated.contains(&i.network))
        {
            let port = i.target.map(|t| t.port());
            // Core's list and what it hasn't acknowledged keep a rule's target while UniFi's rules
            // can't be read.
            let moves = |r: &NatRule| r.key == i.key && r.target.is_some_and(|t| Some(t.port()) != port);
            if live_rules(req, &st).any(moves) {
                i.target = None;
            }
        }
        let mut out = nat::reconcile(&client, &ctx, &intents, &req.nat_rules, &st.unifi_nat, &store).await;
        self.nat_absent.clone_from(&out.absent);
        if out.read_ok {
            self.nat_stuck = std::mem::take(&mut out.stuck);
        }
        // Re-read persisted repairs after the async reconcile so any AckNatRepairs delivered while
        // talking to the controller are not overwritten.
        let fresh_repairs = self.edge.state.get().unifi_nat_repairs.clone();
        let carried_verified: BTreeMap<String, String> = fresh_repairs
            .iter()
            .filter(|(_, r)| r.fully_verified)
            .map(|(k, r)| (k.clone(), r.detected_at.clone()))
            .collect();
        let mut pending_repairs = self.correlate_nat_repairs(
            &cfg,
            &intents,
            &fresh_repairs,
            &st.applied.controller_nat,
            &mut out,
        );
        if out.read_ok {
            if !self.edge.state.is_trial() {
                self.sync_nat_ledger(&cfg, ctx.site.as_deref(), &out.rules, &out.live_descriptions)
                    .await;
            }
            self.set_nat_untracked(&cfg, ctx.site.as_deref(), out.untracked, true)
                .await;
        }
        self.set_nat_condition(&out.results, &out.rules);
        let nat_changed =
            picket_api::unifi_nat::nat_results_changed(&st.applied.controller_nat, &out.results)
                || picket_api::unifi_nat::nat_rules_changed(&st.applied.controller_nat_rules, &out.rules)
                || fresh_repairs != pending_repairs;
        let (mut results, rules) = (out.results, out.rules);
        let saved = self
            .save_state(move |s| {
                // Never resurrect a verified incident that AckNatRepairs removed concurrently.
                pending_repairs.retain(|k, r| {
                    if !r.fully_verified {
                        return true;
                    }
                    match carried_verified.get(k) {
                        Some(prev_at) if *prev_at == r.detected_at => s
                            .unifi_nat_repairs
                            .get(k)
                            .is_some_and(|cur| cur.detected_at == *prev_at),
                        _ => true,
                    }
                });
                for (k, res) in &mut results {
                    if let Some(rep) = &res.repaired
                        && rep.fully_verified
                        && !pending_repairs.contains_key(k)
                    {
                        res.repaired = None;
                    }
                }
                s.applied.controller_nat = results;
                s.applied.controller_nat_rules = rules;
                s.unifi_nat_repairs = pending_repairs;
            })
            .await;
        if saved && nat_changed {
            self.edge.heartbeat_now.notify_one();
        }
        self.nat_seen = Some((req.nat.clone(), req.nat_rules.clone(), req.authority.clone()));
        let every = Duration::from_secs(u64::from(cfg.refresh_s)).max(self.t.min_refresh);
        let now = Instant::now();
        if out.retry {
            self.nat_due = Some(now + self.nat_backoff);
            self.nat_backoff = (self.nat_backoff * 2).min(every);
        } else {
            self.nat_backoff = self.t.retry;
            self.nat_due = Some(now + every);
        }
    }

    /// One pass reconciling managed UniFi Zone-Based Firewall policies blocking non-Picket DNS,
    /// DoT, DoQ, and DoH across every non-Gateway/non-External zone ([`dns_firewall`]).
    async fn dns_fw_pass(&mut self, req: &ControllerRequests, redirects: Redirects) {
        let (Some(client), Some((cfg, _))) = (self.client.clone(), self.built.clone()) else {
            return;
        };
        if !granted(&cfg, req.authority.as_ref()) {
            self.dns_fw_untracked.clear();
            self.dns_fw_unknown.clear();
            // What UniFi blocks stays so without this edge's writes: say so while it redirects.
            if redirects.networks.is_empty() {
                self.dns_fw_blocked.clear();
            }
            self.dns_fw_checked = None;
            self.dns_fw_dpi_disabled = false;
            self.dns_fw_gateway_armed = false;
            self.dns_fw_verified_at = None;
            self.edge.fw.set_unifi_dot_managed(false);
            if self.set_dns_fw_condition(None, false, None) {
                self.edge.heartbeat_now.notify_one();
            }
            self.dns_fw_seen = Some((req.authority.clone(), redirects));
            self.dns_fw_due = None;
            return;
        }
        let Some(last) = self.last.clone() else {
            if self.next_read.is_none() {
                self.soon();
            }
            self.dns_fw_due = None;
            self.dns_fw_seen = None;
            return;
        };
        let Some(site) = last.site.as_ref() else {
            self.dns_fw_due = None;
            self.dns_fw_seen = None;
            return;
        };
        let existing = self
            .load_ledger(&cfg, Some(&site.name), ResourceKind::FirewallPolicy)
            .await;
        let gate = DnsFirewallGate(Arc::clone(&self.edge), cfg.clone(), &req.nat);
        let absent = dns_firewall::Absent {
            boot: crate::assignment::Now::read().boot,
            since: self.dns_fw_absent.clone(),
        };
        let out = match &existing {
            Some(existing) => {
                dns_firewall::reconcile(
                    &client,
                    &site.name,
                    existing,
                    &redirects,
                    &self.dns_fw_stuck,
                    &absent,
                    &gate,
                )
                .await
            }
            // Without its records, Picket would make a second copy of a policy an administrator
            // took over.
            None => dns_firewall::Outcome {
                error: Some(ControllerError::new(
                    code::INCONSISTENT,
                    "the console's address changed, and UniFi doesn't show exactly one connected gateway to tell \
                     whether it is the same console",
                )),
                // Their policies may let through only the port in use now: the redirects stay on it.
                redirects_outdated: redirects.networks.keys().cloned().collect(),
                retry: true,
                ..Default::default()
            },
        };
        let existing = existing.unwrap_or_default();
        let now_mono = Instant::now();
        self.dns_fw_gateway_armed = out.read_ok && out.gateway_dns_armed;
        self.dns_fw_verified_at = out.read_ok.then_some(now_mono);
        if !out.read_ok || !out.gateway_dns_armed || out.gateway_dns_repaired {
            self.dns_fw_last_gap_at = Some(now_mono);
        }
        self.edge
            .fw
            .set_unifi_dot_managed(out.read_ok && out.external_dot_armed);
        if out.read_ok {
            self.dns_fw_stuck = out.stuck;
            // The list came after other requests, which can take long: what it lacks is missing from now on.
            let boot = crate::assignment::Now::read().boot;
            let since = |id: &String| self.dns_fw_absent.get(id).copied().unwrap_or(boot);
            self.dns_fw_absent = out
                .absent
                .into_keys()
                .map(|id| (id.clone(), since(&id)))
                .collect();
            if !self.edge.state.is_trial() {
                self.sync_ledger(
                    &cfg,
                    Some(&site.name),
                    ResourceKind::FirewallPolicy,
                    out.tracked,
                    &out.live_names,
                )
                .await;
            }
            self.dns_fw_untracked = out.untracked;
        }
        if let Some(unknown) = out.unknown_fields {
            self.dns_fw_unknown = unknown;
        } else if out.unsupported.is_some() {
            self.dns_fw_unknown.clear();
        }
        if let Some(disabled) = out.dpi_disabled {
            self.dns_fw_dpi_disabled = disabled;
        }
        let err = out.error.as_ref().filter(|e| e.code != code::NOT_GRANTED);
        let mut outdated = out.redirects_outdated;
        if out.redirects_blocked.is_none() {
            // Nothing shows an earlier refusal is over.
            outdated.extend(self.dns_fw_outdated.iter().cloned());
        }
        if out.redirects_blocked.is_none()
            && self.dns_fw_checked.as_ref() != Some(&redirects)
            && existing
                .iter()
                .any(|t| !t.released && dns_firewall::is_redirect_policy(t))
        {
            outdated.extend(redirects.networks.keys().cloned());
        }
        if outdated != self.dns_fw_outdated {
            self.dns_fw_outdated = outdated;
            self.nat_due = Some(now_mono);
        }
        if let Some(blocked) = out.redirects_blocked {
            self.dns_fw_blocked = blocked;
            self.dns_fw_checked = Some(redirects.clone());
        } else if let Some(e) = err
            && self.dns_fw_checked.as_ref() != Some(&redirects)
        {
            self.dns_fw_blocked = redirects.all_blocked(&format!(
                "Picket couldn't check UniFi's policies: {} ({})",
                e.detail, e.code
            ));
        }
        let changed = self.set_dns_fw_condition(out.unsupported.as_deref(), self.dns_fw_dpi_disabled, err);
        if changed {
            self.edge.heartbeat_now.notify_one();
        }
        self.dns_fw_seen = Some((req.authority.clone(), redirects));
        let every = Duration::from_secs(u64::from(cfg.refresh_s)).max(self.t.min_refresh);
        let now = Instant::now();
        if out.retry {
            self.dns_fw_due = Some(now + self.dns_fw_backoff);
            self.dns_fw_backoff = (self.dns_fw_backoff * 2).min(every);
        } else {
            self.dns_fw_backoff = self.t.retry;
            self.dns_fw_due = Some(now + every);
        }
    }

    /// The generation Core lets the edge write under now, if it is `cfg`'s: Core has then seen that
    /// `cfg`'s address reaches the console the generation is of.
    fn proven_generation(&self, cfg: &ControllerConfig) -> Option<String> {
        granted(cfg, self.edge.controller.requests().authority.as_ref()).then(|| cfg.generation.clone())
    }

    /// The console the last complete read came from.
    fn console(&self) -> Option<LedgerConsole> {
        let site = self.last.as_ref()?.site.as_ref()?;
        read::console(&site.id, &site.devices)
    }

    /// The tracked and released entries of `kind` in `unifi-state.json`, none if the ledger belongs to
    /// another controller or site than `cfg`'s and `site`. `None` when that can't be told now.
    async fn load_ledger(
        &self,
        cfg: &ControllerConfig,
        site: Option<&str>,
        kind: ResourceKind,
    ) -> Option<Vec<TrackedResource>> {
        let path = self.edge.layout.unifi_state_json();
        let url = cfg.url.clone();
        let console = self.console();
        let proven = self.proven_generation(cfg);
        let site = site.map(str::to_owned);
        tokio::task::spawn_blocking(move || {
            let Ok(ledger) = StateLedger::load(&path, ManagedOwner::Edge) else {
                return Some(Vec::new());
            };
            let matches = |c| ledger_matches_controller(&ledger, &url, site.as_deref(), c, proven.as_deref());
            if !matches(console.as_ref()) {
                // At another address only the console tells whose the ledger is.
                let unclear = console.is_none() && matches(ledger.console.as_ref());
                return (!unclear).then(Vec::new);
            }
            Some(ledger.resources.into_iter().filter(|r| r.kind == kind).collect())
        })
        .await
        .unwrap_or_else(|_| Some(Vec::new()))
    }

    /// Notes the redirect rules in `found` that are left over, from an earlier core.db say: neither Core
    /// nor this pass knows them, nor does the ledger as released, which it keeps after Core dismissed
    /// the rule. Unless Core has `told` which rules it knows, any rule on the ledger is accounted for.
    /// The last list stays while whose the ledger is can't be told.
    async fn set_nat_untracked(
        &mut self,
        cfg: &ControllerConfig,
        site: Option<&str>,
        found: Vec<UntrackedResource>,
        told: bool,
    ) {
        let Some(recorded) = self.load_ledger(cfg, site, ResourceKind::NatRule).await else {
            return;
        };
        let accounted = |u: &UntrackedResource| {
            recorded
                .iter()
                .any(|r| (r.released || !told) && r.unifi_id == u.unifi_id)
        };
        self.nat_untracked = found.into_iter().filter(|u| !accounted(u)).collect();
    }

    /// Persists the edge's tracked and released resources of `kind` to `unifi-state.json`
    /// atomically: `tracked`, and those recorded before that `live_names` still shows on the
    /// controller, so a wiped Core DB or a dismissed released rule never drops an ID that cleanup
    /// needs. Keeps every other kind and each entry's `extra` fields.
    ///
    /// Called only after the live list was read and outside an unconfirmed update trial, so an
    /// outage or a rollback never wipes tracked IDs.
    async fn sync_ledger(
        &self,
        cfg: &ControllerConfig,
        site: Option<&str>,
        kind: ResourceKind,
        tracked: Vec<TrackedResource>,
        live_names: &BTreeMap<String, String>,
    ) {
        let path = self.edge.layout.unifi_state_json();
        let url = cfg.url.clone();
        let console = self.console();
        let proven = self.proven_generation(cfg);
        let generation = cfg.generation.clone();
        let site = site.map(str::to_owned);
        let live_names = live_names.clone();

        let res = tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
            let mut ledger = match StateLedger::load(&path, ManagedOwner::Edge) {
                Ok(l) => l,
                Err(e) => {
                    // Never clobber a newer-format or damaged ledger (e.g. after rollback to an
                    // older release). Keep the on-disk file intact for inspection or re-upgrade.
                    tracing::warn!(
                        "preserving {}: refusing to overwrite unreadable/unsupported ledger ({e})",
                        path.display()
                    );
                    return Ok(());
                }
            };
            if !ledger_matches_controller(
                &ledger,
                &url,
                site.as_deref(),
                console.as_ref(),
                proven.as_deref(),
            ) {
                tracing::warn!(
                    "preserving {}: recorded controller/site differs from active controller; run cleanup-unifi against the previous controller first",
                    path.display()
                );
                return Ok(());
            }
            merge_ledger(&mut ledger.resources, kind, tracked, &live_names);
            ledger.controller_url = Some(url);
            // The gateway may be missing from one read, while it restarts say.
            ledger.console = console.or(ledger.console.take());
            ledger.controller_generation = Some(generation);
            ledger.site = site;
            ledger.sort_entries();
            ledger.save_or_remove_atomic(&path, 0o640)?;
            Ok(())
        })
        .await;
        match res {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                tracing::warn!("writing unifi-state.json: {}", crate::diag::cap_chain(&e));
            }
            Err(e) => {
                tracing::warn!("unifi-state.json task failed: {e}");
            }
        }
    }

    /// Updates `unifi_nat` conditions owned by the managed DNS firewall policy reconciler.
    /// Returns whether the set of active DNS firewall condition keys changed.
    fn set_dns_fw_condition(
        &mut self,
        unsupported: Option<&str>,
        dpi_disabled: bool,
        err: Option<&ControllerError>,
    ) -> bool {
        let mut next: BTreeMap<&'static str, serde_json::Value> = BTreeMap::new();
        if let Some(msg) = unsupported {
            next.insert(
                "dns_firewall_unsupported",
                serde_json::json!({ "detail": crate::diag::truncate(msg, 256) }),
            );
        }
        if dpi_disabled {
            next.insert(
                "dns_firewall_dpi_disabled",
                serde_json::json!({
                    "detail": "UniFi Deep Packet Inspection (DPI) is disabled; DoH firewall policies cannot inspect encrypted DNS until DPI is enabled"
                }),
            );
        }
        if let Some(e) = err {
            next.insert(
                "dns_firewall_failed",
                serde_json::json!({
                    "code": e.code,
                    "detail": crate::diag::truncate(&e.detail, 256),
                }),
            );
        }
        if !self.dns_fw_unknown.is_empty() {
            let fields = self.dns_fw_unknown.iter().take(8);
            next.insert(
                "dns_firewall_unknown_field",
                serde_json::json!({
                    "fields": fields.map(|f| crate::diag::truncate(f, 64)).collect::<Vec<_>>(),
                }),
            );
        }
        if !self.dns_fw_untracked.is_empty() {
            let resources: Vec<_> = self
                .dns_fw_untracked
                .iter()
                .take(16)
                .map(|u| {
                    serde_json::json!({
                        "kind": u.kind.as_str(),
                        "unifi_id": crate::diag::cap(&u.unifi_id),
                        "name": crate::diag::truncate(&u.name, 64),
                    })
                })
                .collect();
            next.insert(
                "dns_firewall_untracked",
                serde_json::json!({
                    "count": self.dns_fw_untracked.len(),
                    "resources": resources,
                }),
            );
        }
        if !self.dns_fw_blocked.is_empty() {
            // Core drops a detail over 4 KiB, and the names with it.
            let mut room = 3500usize;
            let blocked: Vec<_> = self
                .dns_fw_blocked
                .iter()
                .map(|b| {
                    let names: Vec<_> = b.networks.iter().map(|n| crate::diag::truncate(n, 32)).collect();
                    serde_json::json!({
                        "zone": b.zone.as_deref().map(|z| crate::diag::truncate(z, 32)),
                        "networks": names,
                        "ports": b.ports,
                        "why": crate::diag::truncate(&b.why, 256),
                    })
                })
                .take_while(|b| {
                    let size = b.to_string().len();
                    let fits = size <= room;
                    room = room.saturating_sub(size);
                    fits
                })
                .collect();
            next.insert(
                "dns_firewall_redirect_blocked",
                serde_json::json!({ "count": self.dns_fw_blocked.len(), "blocked": blocked }),
            );
        }
        let next_keys: BTreeSet<String> = next.keys().map(|k| (*k).to_owned()).collect();
        let changed = next_keys != self.dns_fw_held;
        for k in std::mem::take(&mut self.dns_fw_held) {
            if !next.contains_key(k.as_str()) {
                self.edge.conditions.clear(UNIFI_NAT, Some(&k));
            }
        }
        for (k, detail) in next {
            self.edge.conditions.set(UNIFI_NAT, Some(k), Some(detail));
            self.dns_fw_held.insert(k.to_owned());
        }
        changed
    }

    /// Takes up the unrepaired gap that `state.json` holds for `key`, unless one is tracked already
    /// or it is of another controller generation. Protection isn't known to have held since it was
    /// found, so it counts as interrupted, and the DNS firewall is checked again now.
    fn restore_persisted_nat_gap(
        &mut self,
        key: &str,
        generation: &str,
        persisted_repairs: &BTreeMap<String, NatRepair>,
        now_mono: Instant,
    ) {
        if self.nat_gaps.contains_key(key) {
            return;
        }
        let Some(saved) = persisted_repairs.get(key) else {
            return;
        };
        if saved.fully_verified || (!saved.generation.is_empty() && saved.generation != generation) {
            return;
        }
        self.dns_fw_due = Some(now_mono);
        self.nat_gaps.insert(
            key.to_owned(),
            ActiveNatGap {
                detected_at: saved.detected_at.clone(),
                detected_mono: now_mono,
                unprotected_from: saved
                    .unprotected_from
                    .clone()
                    .or_else(|| Some(saved.detected_at.clone())),
                uninterrupted_protection: false,
            },
        );
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "correlates one NAT pass result with helper and firewall state"
    )]
    fn record_unexpected_nat_gap(
        &mut self,
        intent: &NatIntent,
        res: &NatResult,
        read_ok: bool,
        controller_ok: bool,
        redirect_proven: bool,
        gateway_armed: bool,
        now_mono: Instant,
        now_ts: &str,
    ) {
        if self.nat_gaps.contains_key(&intent.key) {
            return;
        }
        let prev = self.nat_verified.get(&intent.key);
        if !unexpected_nat_gap(prev, intent.target, read_ok, controller_ok, redirect_proven, res) {
            return;
        }
        // Force a fresh gateway DNS firewall pass after gap detection so a stale flag or
        // pre-NAT firewall repair can never certify uninterrupted protection.
        self.dns_fw_due = Some(now_mono);
        let prev_verified_mono = prev.map(|(_, _, t)| *t);
        // A change found once the controller is readable again may date from any time it wasn't,
        // and nothing shows the firewall covered that time.
        let unread_since = self.nat_unread_since.get(&intent.key);
        let fw_clean_since_last_verified = unread_since.is_none()
            && gateway_armed
            && prev_verified_mono.is_some_and(|t| self.dns_fw_last_gap_at.is_none_or(|gap_at| gap_at < t));
        let unprotected_from = unread_since.map_or(now_ts, String::as_str);
        self.nat_gaps.insert(
            intent.key.clone(),
            ActiveNatGap {
                detected_at: now_ts.to_owned(),
                detected_mono: now_mono,
                unprotected_from: (!fw_clean_since_last_verified).then(|| unprotected_from.to_owned()),
                uninterrupted_protection: fw_clean_since_last_verified,
            },
        );
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "evaluates one active NAT repair gap with timing, helper, and firewall state"
    )]
    fn evaluate_active_nat_gap(
        &mut self,
        intent: &NatIntent,
        generation: &str,
        controller_ok: bool,
        helper_ok: bool,
        gateway_armed: bool,
        now_mono: Instant,
        now_ts: &str,
        res: &mut NatResult,
        next_persisted: &mut BTreeMap<String, NatRepair>,
    ) -> bool {
        let Some(gap) = self.nat_gaps.get_mut(&intent.key) else {
            return false;
        };
        let gateway_fresh = self.dns_fw_verified_at.is_some_and(|t| t >= gap.detected_mono);
        let fw_had_gap = !gateway_armed
            || self
                .dns_fw_last_gap_at
                .is_some_and(|gap_at| gap_at >= gap.detected_mono);
        if fw_had_gap {
            gap.uninterrupted_protection = false;
            gap.unprotected_from
                .get_or_insert_with(|| gap.detected_at.clone());
        }
        if !gateway_fresh {
            self.dns_fw_due = Some(now_mono);
        }
        let fully_verified = controller_ok && helper_ok && gateway_fresh && gateway_armed;
        let repair = if fully_verified {
            let uninterrupted = gap.uninterrupted_protection;
            NatRepair {
                generation: generation.to_owned(),
                detected_at: gap.detected_at.clone(),
                verified_at: Some(now_ts.to_owned()),
                unprotected_from: gap.unprotected_from.clone(),
                protected_at: (!uninterrupted).then(|| now_ts.to_owned()),
                uninterrupted_protection: uninterrupted,
                fully_verified: true,
            }
        } else {
            NatRepair {
                generation: generation.to_owned(),
                detected_at: gap.detected_at.clone(),
                verified_at: None,
                unprotected_from: gap.unprotected_from.clone(),
                protected_at: None,
                uninterrupted_protection: false,
                fully_verified: false,
            }
        };
        res.repaired = Some(repair.clone());
        next_persisted.insert(intent.key.clone(), repair);
        if fully_verified {
            if let Some(target) = intent.target {
                self.nat_verified
                    .insert(intent.key.clone(), (target, res.rule_id.clone(), now_mono));
            }
            self.nat_gaps.remove(&intent.key);
        }
        !fully_verified
    }

    /// Correlates NAT pass results with helper TCP/UDP redirect coverage and UniFi gateway DNS
    /// firewall ordering to distinguish planned changes from unexpected gaps, preserve pre-repair
    /// exposure evidence, and persist incidents until Core acknowledges them.
    fn correlate_nat_repairs(
        &mut self,
        cfg: &ControllerConfig,
        intents: &[NatIntent],
        persisted_repairs: &BTreeMap<String, NatRepair>,
        prev_applied: &BTreeMap<String, NatResult>,
        out: &mut nat::Outcome,
    ) -> BTreeMap<String, NatRepair> {
        let active_keys: HashSet<&str> = intents
            .iter()
            .filter(|i| i.generation == cfg.generation)
            .map(|i| i.key.as_str())
            .collect();
        self.nat_verified.retain(|k, _| active_keys.contains(k.as_str()));
        self.nat_gaps.retain(|k, _| active_keys.contains(k.as_str()));
        self.nat_unread_since
            .retain(|k, _| active_keys.contains(k.as_str()));

        // A rule that UniFi only gave another id is the one verified before.
        for (_, id, _) in self.nat_verified.values_mut() {
            if let Some(new) = id.as_ref().and_then(|id| out.new_ids.get(id)) {
                *id = Some(new.clone());
            }
        }

        let now_mono = Instant::now();
        let now_ts = picket_api::time::format_micros(&jiff::Timestamp::now());
        let net_statuses = crate::network_dns::report(&self.edge);
        let redirects = crate::network_dns::redirects(&self.edge);
        let proves = |statuses: &[picket_api::unifi_nat::NetworkStatus], intent: &NatIntent| {
            statuses
                .iter()
                .find(|n| n.network == intent.network)
                .and_then(|n| n.families.iter().find(|f| f.family == intent.family))
                .is_some_and(|f| f.dns.redirected() && intent.target.is_some() && f.target == intent.target)
        };
        let gateway_armed = self.dns_fw_gateway_armed;
        let mut next_persisted = persisted_repairs.clone();
        // Drop stale unverified gaps whose intent or controller generation is no longer active;
        // retain completed verified incidents until Core acknowledges them.
        next_persisted.retain(|k, r| {
            r.fully_verified
                || (active_keys.contains(k.as_str())
                    && (r.generation.is_empty() || r.generation == cfg.generation))
        });

        for intent in intents.iter().filter(|i| i.generation == cfg.generation) {
            let Some(res) = out.results.get_mut(&intent.key) else {
                continue;
            };
            // Verifying a repair takes the helper's whole status; only a redirect the helper
            // no longer proves can start a gap while the controller can't be read.
            let helper_ok = proves(&net_statuses, intent);
            let redirect_proven = proves(&redirects, intent);
            let controller_ok = out.read_ok && res.state == NatState::Verified;

            self.restore_persisted_nat_gap(&intent.key, &cfg.generation, persisted_repairs, now_mono);
            self.record_unexpected_nat_gap(
                intent,
                res,
                out.read_ok,
                controller_ok,
                redirect_proven,
                gateway_armed,
                now_mono,
                &now_ts,
            );
            if controller_ok {
                self.nat_unread_since.remove(&intent.key);
            } else if !out.read_ok && self.nat_verified.contains_key(&intent.key) {
                self.nat_unread_since
                    .entry(intent.key.clone())
                    .or_insert_with(|| now_ts.clone());
            }

            if self.nat_gaps.contains_key(&intent.key) {
                if self.evaluate_active_nat_gap(
                    intent,
                    &cfg.generation,
                    controller_ok,
                    helper_ok,
                    gateway_armed,
                    now_mono,
                    &now_ts,
                    res,
                    &mut next_persisted,
                ) {
                    out.retry = true;
                }
            } else {
                // Keep reporting any persisted verified incident until Core acknowledges it.
                if let Some(saved) = next_persisted.get(&intent.key) {
                    res.repaired = Some(saved.clone());
                }
                if controller_ok && let Some(target) = intent.target {
                    self.nat_verified
                        .insert(intent.key.clone(), (target, res.rule_id.clone(), now_mono));
                }
            }
        }

        // Preserve any unacknowledged verified incidents even if their intent has since been removed.
        for (key, repair) in &next_persisted {
            if repair.fully_verified
                && !out.results.contains_key(key)
                && let Some(prev_res) = prev_applied.get(key)
            {
                let mut carried = prev_res.clone();
                carried.repaired = Some(repair.clone());
                out.results.insert(key.clone(), carried);
            }
        }
        next_persisted
    }

    /// [`Self::sync_ledger`] for the edge's owned UniFi NAT rules.
    async fn sync_nat_ledger(
        &self,
        cfg: &ControllerConfig,
        site: Option<&str>,
        rules: &BTreeMap<String, NatRule>,
        live_descriptions: &BTreeMap<String, String>,
    ) {
        let tracked = rules
            .values()
            .filter(|r| {
                matches!(
                    r.state,
                    RuleState::Owned
                        | RuleState::Creating
                        | RuleState::Unproven
                        | RuleState::Unknown
                        | RuleState::Released
                )
            })
            .filter_map(|r| {
                let id = r.rule_id.as_ref()?;
                let name = live_descriptions
                    .get(id)
                    .cloned()
                    .unwrap_or_else(|| nat_description(None, r.family));
                let mut extra = BTreeMap::new();
                if let Some(target) = r.target {
                    extra.insert("target".to_owned(), serde_json::Value::String(target.to_string()));
                }
                Some(TrackedResource {
                    logical_key: format!("nat:{}:{}", r.network, r.family.as_str()),
                    kind: ResourceKind::NatRule,
                    unifi_id: id.clone(),
                    name: Some(name),
                    site: site.map(str::to_owned),
                    marker: Some(r.marker.clone()),
                    released: r.state == RuleState::Released,
                    networks: BTreeMap::new(),
                    extra,
                })
            })
            .collect();
        self.sync_ledger(cfg, site, ResourceKind::NatRule, tracked, live_descriptions)
            .await;
    }

    /// `unifi_nat`, keyed by each state that needs attention, naming its intent keys or rule
    /// markers (and `untracked` for Pass 2 alert-only untracked `PicketEdge:` NAT rules).
    fn set_nat_condition(
        &mut self,
        results: &BTreeMap<String, NatResult>,
        rules: &BTreeMap<String, NatRule>,
    ) {
        let mut by: BTreeMap<&'static str, Vec<&str>> = BTreeMap::new();
        for (k, r) in results {
            let key = match r.state {
                NatState::Conflict => "conflict",
                NatState::CleanupPending => "cleanup_pending",
                // Core took the grant or the request back: not a fault to look for in UniFi. The next
                // pass goes on.
                NatState::Failed if r.error.as_ref().is_some_and(|e| e.code == code::NOT_GRANTED) => continue,
                NatState::Failed => "failed",
                NatState::Accepted => "unverified",
                NatState::Missing => "missing",
                NatState::Unsupported => "unsupported",
                NatState::Verified | NatState::NoTarget => continue,
            };
            by.entry(key).or_default().push(k.as_str());
        }
        // A rule to remove that isn't gone yet, or one Picket can't prove gone.
        for (m, r) in rules {
            let stuck = match r.state {
                RuleState::Owned | RuleState::Unknown => r.remove,
                RuleState::Unproven | RuleState::Released => true,
                RuleState::Creating | RuleState::Removed => false,
            };
            if stuck {
                by.entry("cleanup_pending").or_default().push(m.as_str());
            }
        }
        let has_untracked = !self.nat_untracked.is_empty();
        for k in std::mem::take(&mut self.nat_held) {
            let still_held = (k == "untracked" && has_untracked) || by.contains_key(k.as_str());
            if !still_held {
                self.edge.conditions.clear(UNIFI_NAT, Some(&k));
            }
        }
        for (k, keys) in by {
            self.edge.conditions.set(
                UNIFI_NAT,
                Some(k),
                Some(serde_json::json!({ "keys": keys.iter().take(16).collect::<Vec<_>>() })),
            );
            self.nat_held.insert(k.to_owned());
        }
        if has_untracked {
            let resources: Vec<_> = self
                .nat_untracked
                .iter()
                .take(16)
                .map(|u| {
                    serde_json::json!({
                        "kind": u.kind.as_str(),
                        "unifi_id": crate::diag::cap(&u.unifi_id),
                        "name": crate::diag::truncate(&u.name, 64),
                    })
                })
                .collect();
            self.edge.conditions.set(
                UNIFI_NAT,
                Some("untracked"),
                Some(serde_json::json!({
                    "count": self.nat_untracked.len(),
                    "resources": resources,
                })),
            );
            self.nat_held.insert("untracked".to_owned());
        }
    }

    /// Saves the write results a failed save left over. True when none is left; sets `saved_any`
    /// when a non-empty batch was persisted.
    async fn save_results(&mut self, saved_any: &mut bool) -> bool {
        if self.unsaved.is_empty() {
            return true;
        }
        let results = self.unsaved.clone();
        if !self
            .save_state(move |s| {
                for (id, res) in results {
                    s.unifi_writes_started.retain(|x| *x != id);
                    s.applied.controller_writes.insert(id, res);
                }
            })
            .await
        {
            return false;
        }
        self.unsaved.clear();
        *saved_any = true;
        true
    }

    /// Removes the started markers a failed save left over. True when none is left.
    async fn save_unstarted(&mut self) -> bool {
        if self.unstarted.is_empty() {
            return true;
        }
        let ids = self.unstarted.clone();
        if !self
            .save_state(move |s| s.unifi_writes_started.retain(|x| !ids.contains(x)))
            .await
        {
            return false;
        }
        self.unstarted.clear();
        true
    }

    /// Checks whether a write can run now, must wait for a fresh complete read, or fails locally
    /// without contacting the controller.
    fn write_gate(
        &mut self,
        w: &picket_api::unifi::ControllerWrite,
        recent: bool,
    ) -> Result<Option<ControllerError>, ()> {
        if let Err(e) = write::check(w) {
            return Ok(Some(e));
        }
        match &self.last {
            // Wait for a complete read (one is due on start).
            None => {
                if self.next_read.is_none() {
                    self.soon();
                }
                Err(())
            }
            // Reads have been failing for a while: what it found may be gone. Wait
            // for the retries already due to succeed.
            Some(_) if !recent => Err(()),
            Some(l) if !write::supported(&w.op, &l.capabilities) => Ok(Some(ControllerError::new(
                code::UNSUPPORTED,
                "the controller has no client groups or device tags for this write",
            ))),
            Some(l) if l.site.as_ref().is_none_or(|s| s.id != w.site) => Ok(Some(ControllerError::new(
                code::NOT_FOUND,
                "the write's site isn't the one this edge reads",
            ))),
            Some(_) => Ok(None),
        }
    }

    /// Makes the manifest's writes not yet acted on, coalescing the heartbeat wake to at most one
    /// notification when the pass finishes so a multi-write batch does not exhaust Core's
    /// early-heartbeat budget.
    async fn writes(&mut self, req: &ControllerRequests) {
        let mut wake = HeartbeatWakeGuard {
            edge: Arc::clone(&self.edge),
            armed: false,
        };
        // A result the controller gave is kept until it is saved, and is never made again; a marker
        // left by a write that didn't run goes before any other write.
        if !self.save_results(&mut wake.armed).await || !self.save_unstarted().await {
            return;
        }
        let Some(client) = self.client.clone() else { return };
        let Some((cfg, _)) = self.built.clone() else {
            return;
        };
        if !self.recover_interrupted().await {
            return;
        }
        let mut wrote = false;
        // The site and capabilities as a recent complete read of this controller found them.
        let every = Duration::from_secs(u64::from(cfg.refresh_s)).max(self.t.min_refresh);
        let recent = self.last_at.is_some_and(|at| at.elapsed() < every * 3);
        for w in req.writes.iter().take(MAX_CONTROLLER_WRITES) {
            let st = self.edge.state.get();
            if st.applied.controller_writes.contains_key(&w.id) || st.unifi_writes_started.contains(&w.id) {
                continue;
            }
            // Asked under another controller: never made with this one. The config catches up
            // (or the manifest drops it).
            if w.generation != cfg.generation {
                continue;
            }
            // Core's grant names another controller, or none (its requests can run ahead of the
            // config, or behind it): wait as for another generation.
            if !granted(&cfg, req.authority.as_ref()) {
                continue;
            }
            // Gates first, with nothing sent: the write itself, then what the controller can do.
            let Ok(gate) = self.write_gate(w, recent) else {
                break;
            };
            let res = match gate {
                Some(e) => failed(e),
                None => {
                    let name = self
                        .last
                        .as_ref()
                        .and_then(|l| l.site.as_ref().filter(|s| s.id == w.site))
                        .map(|s| s.name.clone())
                        .unwrap_or_default();
                    // Core confirms now that it grants writes and still asks for this one;
                    // otherwise the write waits, unmarked, for the next pass.
                    if let Err(e) = may_write(&self.edge, &cfg, Some(w)).await {
                        tracing::debug!(code = %e.code, "a controller write waits: {}", e.detail);
                        break;
                    }
                    let id = w.id.clone();
                    if !self.save_state(move |s| s.unifi_writes_started.push(id)).await {
                        continue;
                    }
                    wrote = true;
                    let gate = Fence {
                        edge: &self.edge,
                        cfg: &cfg,
                        write: w,
                    };
                    match write::apply(&client, &name, w, &gate).await {
                        Ok(d) if d.verified => result(WriteState::Verified, None, d.created),
                        // Accepted, kept with what it created so a later read can verify it.
                        Ok(d) => result(
                            WriteState::Accepted,
                            Some(d.error.unwrap_or_else(|| {
                                ControllerError::new(code::MISMATCH, "the read-back doesn't show it yet")
                            })),
                            d.created,
                        ),
                        // Core couldn't confirm its grant before a request, which wasn't sent:
                        // the write waits for the next pass, as above (a merge stopped between
                        // its requests goes on from there).
                        Err(e) if e.code == code::UNCONFIRMED => {
                            tracing::debug!("a controller write waits: {}", e.detail);
                            // A failed save leaves the marker, which skips the write: a later pass
                            // removes it.
                            self.unstarted.insert(w.id.clone());
                            self.save_unstarted().await;
                            break;
                        }
                        Err(e) => failed(e),
                    }
                }
            };
            self.unsaved.insert(w.id.clone(), res);
            if !self.save_results(&mut wake.armed).await {
                break;
            }
        }
        if wrote {
            // Core sees the change in the next inventory, not only in `applied`.
            self.soon();
        }
    }

    /// Drops results of writes the manifest no longer carries.
    async fn prune(&self) {
        if !self.edge.controller.requests_known.load(SeqCst) {
            return;
        }
        // The latest manifest's: one may have come while this pass read the controller, and a
        // write whose result goes would be made again.
        let req = self.edge.controller.requests();
        let ids: HashSet<&str> = req.writes.iter().map(|w| w.id.as_str()).collect();
        let st = self.edge.state.get();
        if st
            .applied
            .controller_writes
            .keys()
            .all(|k| ids.contains(k.as_str()))
        {
            return;
        }
        let keep: HashSet<String> = ids.iter().map(|s| (*s).to_owned()).collect();
        self.save_state(move |s| s.applied.controller_writes.retain(|k, _| keep.contains(k)))
            .await;
    }

    /// Writes the controller accepted that this complete read shows done.
    async fn reverify(&self, inv: &Inventory) {
        let req = self.edge.controller.requests();
        let st = self.edge.state.get();
        let mut verified = Vec::new();
        for w in &req.writes {
            let Some(r) = st.applied.controller_writes.get(&w.id) else {
                continue;
            };
            // A list the controller didn't give shows no membership gone.
            if r.state != WriteState::Accepted || !write::supported(&w.op, &inv.capabilities) {
                continue;
            }
            if inv
                .site
                .as_ref()
                .filter(|s| s.id == w.site)
                .is_some_and(|s| w.op.confirmed_by(s))
            {
                verified.push(w.id.clone());
            }
        }
        if verified.is_empty() {
            return;
        }
        self.save_state(move |s| {
            for id in verified {
                if let Some(r) = s.applied.controller_writes.get_mut(&id)
                    && r.state == WriteState::Accepted
                {
                    r.state = WriteState::Verified;
                    r.error = None;
                }
            }
        })
        .await;
    }

    /// Pass 2 untracked NAT scan and empty-manifest ledger sync after a complete controller read.
    async fn reconcile_live_nat_after_read(
        &mut self,
        cfg: &ControllerConfig,
        inv: &Inventory,
        nat_rules: &[nat::Rule],
    ) {
        let st = self.edge.state.get();
        let req = self.edge.controller.requests();
        let mut known = st.applied.controller_nat_rules.clone();
        for (m, r) in &st.unifi_nat {
            known.entry(m.clone()).or_insert_with(|| r.clone());
        }
        for r in &req.nat_rules {
            known.entry(r.marker.clone()).or_insert_with(|| r.clone());
        }
        let site_name = inv.site.as_ref().map(|s| s.name.as_str());
        if !self.edge.state.is_trial()
            && self.edge.controller.requests_known.load(SeqCst)
            && req.nat.is_empty()
            && req.nat_rules.is_empty()
            && st.unifi_nat.is_empty()
            && st.applied.controller_nat_rules.is_empty()
        {
            let live_descriptions: BTreeMap<String, String> = nat_rules
                .iter()
                .map(|r| (r.id.clone(), r.description().to_owned()))
                .collect();
            self.sync_nat_ledger(cfg, site_name, &BTreeMap::new(), &live_descriptions)
                .await;
        }
        // As in `nat_pass`, but only with Core's grant, which comes with its list of the rules it
        // knows: without one, a rule on the ledger may be missing here because Core is away.
        let told = granted(cfg, req.authority.as_ref());
        let found = nat::find_untracked(nat_rules, &known, site_name);
        self.set_nat_untracked(cfg, site_name, found, told).await;
        self.set_nat_condition(&st.applied.controller_nat, &st.applied.controller_nat_rules);
    }

    /// Writes, redirects and firewall policies wait for the next complete read.
    fn forget_site(&mut self) {
        self.last = None;
        self.last_at = None;
        self.nat_due = None;
        self.dns_fw_due = None;
    }

    /// A read that Core found unclear may be another console's: nothing is done by it, and the edge holds the
    /// reason.
    fn drop_unclear(&mut self, inv: &mut Inventory, ack: Option<&mut picket_api::unifi::InventoryAck>) {
        if let Some(e) = ack.and_then(|a| a.unclear.take()) {
            self.set_condition(Some(&e));
            inv.complete = false;
            inv.error = Some(e);
            self.forget_site();
        }
    }

    async fn read_and_send(&mut self) {
        let (Some(client), Some((cfg, _))) = (self.client.clone(), self.built.clone()) else {
            self.next_read = None;
            return;
        };
        let Some(core) = self.edge.core.load_full() else {
            // Nowhere to send it: read once core is set up.
            self.next_read = Some(Instant::now() + self.t.tick);
            return;
        };
        let refresh = self.refresh.clone();
        let pending: Vec<String> = std::mem::take(&mut self.pending_macs).into_iter().collect();
        let read_start = Instant::now();
        self.last_read = Some(read_start);
        self.v6.on_read(read_start);
        self.redirect_reads.on_read(read_start);
        self.zone_reads.on_read(read_start);
        self.refusals.on_read(read_start);
        let read_id = picket_api::ids::new_id64();
        let started_boot = crate::assignment::Now::read().boot;
        let clock_synced = self.edge.clock.synced();
        let started_at = Timestamp::now();
        let memory = self.edge.state.get().unifi_ids.clone();
        let (mut inv, found) = match tokio::time::timeout(
            self.t.read_deadline,
            read::read_all(&client, &cfg, read_id.clone(), memory.as_ref()),
        )
        .await
        {
            Ok(pair) => pair,
            Err(_) => (
                Inventory {
                    read_id,
                    generation: cfg.generation.clone(),
                    url: cfg.url.clone(),
                    started_at,
                    observed_at: Timestamp::now().max(started_at),
                    error: Some(ControllerError::new(code::TIMEOUT, "the read took too long")),
                    ..Default::default()
                },
                read::Found::default(),
            ),
        };
        inv.clock_synced = clock_synced;
        let mut batches = if inv.complete {
            let (batches, history) = self.topology_batches(&client, &inv, &found.ids).await;
            inv.capabilities.port_history = history;
            batches
        } else {
            Vec::new()
        };
        // What core is sent decides: a read cut to fit is an incomplete one here too.
        let body = encode(&mut inv);
        if !inv.complete {
            batches.clear();
        }
        if inv.error.is_some() {
            self.set_condition(inv.error.as_ref());
        }
        if inv
            .error
            .as_ref()
            .is_some_and(|e| e.code == picket_api::unifi::MULTI_SITE)
        {
            // A controller reporting multiple sites invalidates any cached single-site state
            // immediately so writes, NAT and DNS firewall passes cannot act on stale site info.
            self.forget_site();
        }
        if inv.complete {
            self.edge.assignment.record_boot_read(&inv.read_id, started_boot);
            self.remember_devices(&inv);
            self.reverify(&inv).await;
            self.last = Some(Arc::new(inv.clone()));
            self.ids = Arc::new(found.ids);
            self.last_at = Some(Instant::now());
            // A network may have moved to another firewall zone, which the read doesn't show.
            if self.dns_fw_due.is_none()
                || self
                    .dns_fw_seen
                    .as_ref()
                    .is_some_and(|(_, r)| !r.networks.is_empty())
            {
                self.dns_fw_due = Some(Instant::now());
            }
            // The redirects are checked after each complete read, whatever asked for it.
            self.nat_due = Some(Instant::now());
        }
        let mut ack = match body {
            Ok(body) => self.post_inventory(&core, body).await,
            Err(e) => {
                tracing::warn!("encoding the controller read: {}", crate::diag::cap(e));
                None
            }
        };
        let (sent, stored) = (ack.is_some(), ack.as_ref().is_some_and(|a| a.stored));
        self.drop_unclear(&mut inv, ack.as_mut());
        if inv.complete
            && let Some(ref nat_rules) = found.nat
        {
            self.reconcile_live_nat_after_read(&cfg, &inv, nat_rules).await;
        }
        self.fetch_pictures(&client, &core, &inv, ack);
        if inv.error.is_none() {
            let refused = self.refused.clone();
            self.set_condition(refused.as_ref());
        }
        let now = Instant::now();
        let every = Duration::from_secs(u64::from(cfg.refresh_s)).max(self.t.min_refresh);
        if inv.complete && sent {
            self.remember_ids(&inv, memory.as_ref()).await;
            self.send_topology(&core, batches).await;
        }
        // A complete read core kept its older snapshot over (it lacks a capability that one had)
        // answers no refresh: it is retried as an incomplete one is.
        if inv.complete && stored {
            self.backoff = self.t.retry;
            self.next_read = Some(now + every);
            if let Some(r) = refresh {
                if self.refresh.as_ref() == Some(&r) {
                    self.refresh = None;
                }
                self.save_state(move |s| s.applied.controller_refresh = Some(r))
                    .await;
            }
            // MACs the neighbour table showed that this read still doesn't know: once more,
            // shortly, in case the controller hadn't seen them yet.
            let unresolved: Vec<String> = pending
                .into_iter()
                .filter(|m| !self.known_macs.contains(m) && !self.retried_macs.contains(m))
                .collect();
            if !unresolved.is_empty() {
                if self.retried_macs.len() > MAX_PENDING_MACS {
                    self.retried_macs.clear();
                }
                self.retried_macs.extend(unresolved);
                self.next_read = Some(now + self.t.retry);
            }
        } else {
            self.next_read = Some(now + self.backoff);
            self.backoff = (self.backoff * 2).min(every);
        }
    }

    /// Remembers the ids of a read core took, so that a later one doesn't need UniFi to name the old ones.
    async fn remember_ids(&self, inv: &Inventory, memory: Option<&ids::Memory>) {
        let devices = inv.site.as_ref().map_or(&[][..], |s| &s.devices);
        let gateways: Vec<&str> = read::connected_gateways(devices).collect();
        if gateways.is_empty() {
            return;
        }
        let next = self.ids.remember(memory, &inv.generation, &gateways);
        if next.as_ref() != memory {
            self.save_state(move |s| s.unifi_ids = next).await;
        }
    }

    /// Fetches the pictures core would like, on a connection of their own, unless it still does so.
    /// Core asks again for those it isn't sent.
    fn fetch_pictures(
        &mut self,
        client: &ControllerClient,
        core: &Arc<crate::core_client::CoreClient>,
        inv: &Inventory,
        ack: Option<picket_api::unifi::InventoryAck>,
    ) {
        let (Some(site), Some(wanted)) = (&inv.site, ack.map(|a| a.pictures)) else {
            return;
        };
        while self.pictures.try_join_next().is_some() {}
        if wanted.is_empty() || !self.pictures.is_empty() {
            return;
        }
        let (client, core, site) = (client.separate(), Arc::clone(core), site.name.clone());
        let generation = inv.generation.clone();
        let unreadable = Arc::clone(&self.pictures_unreadable);
        self.pictures.spawn(async move {
            let found = pictures::fetch(&client, generation, &site, wanted, &unreadable).await;
            if found.pictures.is_empty() {
                return;
            }
            let sent = match serde_json::to_vec(&found)
                .map_err(Into::into)
                .and_then(|b| gzip(&b))
            {
                Ok(body) => core.post_unifi_pictures(body).await.map_err(crate::diag::cap),
                Err(e) => Err(crate::diag::cap(e)),
            };
            if let Err(e) = sent {
                tracing::debug!("sending the pictures of UniFi devices: {e}");
            }
        });
    }

    /// Sends a read to core: its acknowledgement, once it took the read.
    async fn post_inventory(
        &mut self,
        core: &crate::core_client::CoreClient,
        body: Bytes,
    ) -> Option<picket_api::unifi::InventoryAck> {
        match core.post_unifi_inventory(body).await {
            Ok(ack) => {
                self.clock_refused = false;
                self.refused = None;
                Some(ack)
            }
            Err(e @ ClientError::Rejected { .. }) => {
                tracing::warn!("sending the controller read: {e}; reading again later");
                let why = match &e {
                    ClientError::Rejected { code, .. } if code == "future" => {
                        "this gateway's clock is ahead of core's".into()
                    }
                    e => e.to_string(),
                };
                self.refused = Some(ControllerError::new(CORE_REFUSED, why));
                None
            }
            // Said once, not on every retry: nothing else on the edge names the cause.
            Err(e @ ClientError::CoreClock) if !self.clock_refused => {
                self.clock_refused = true;
                tracing::warn!(
                    "core refused the controller read; it can't renew the UniFi assignment, and DNS is refused once that expires: {e}"
                );
                None
            }
            Err(e) => {
                tracing::debug!("sending the controller read: {e}");
                None
            }
        }
    }

    fn remember_devices(&mut self, inv: &Inventory) {
        self.known_macs = inv
            .site
            .iter()
            .flat_map(|s| {
                s.clients
                    .iter()
                    .map(|c| c.mac.clone())
                    .chain(s.devices.iter().map(|d| d.mac.clone()))
            })
            .collect();
        self.known_v4 = inv
            .site
            .iter()
            .flat_map(|s| &s.clients)
            .map(|c| {
                let v4 = c
                    .ips
                    .iter()
                    .filter_map(|a| match a {
                        std::net::IpAddr::V4(v) => Some(*v),
                        std::net::IpAddr::V6(_) => None,
                    })
                    .collect();
                (c.mac.clone(), v4)
            })
            .collect();
        self.known_v6 = inv
            .site
            .iter()
            .flat_map(|s| &s.clients)
            .map(|c| {
                let v6 = c
                    .ips
                    .iter()
                    .filter_map(|a| match a {
                        std::net::IpAddr::V6(v) => Some(*v),
                        std::net::IpAddr::V4(_) => None,
                    })
                    .collect();
                (c.mac.clone(), v6)
            })
            .collect();
    }
}

impl Worker {
    /// The site's topology batch from a complete read (module docs of [`topology`]), with what
    /// core's acknowledgement moves; and whether the site's port timeline could be read.
    async fn topology_batches(
        &mut self,
        client: &ControllerClient,
        inv: &Inventory,
        ids: &Ids,
    ) -> (Vec<Batch>, bool) {
        let mut cursors = self.edge.state.get().unifi_topology_cursor.clone();
        let generation = inv.generation.as_str();
        let at_ms = inv.observed_at.as_millisecond();
        let now_ms = jiff::Timestamp::now().as_millisecond().max(at_ms);
        if self.edge.clock.synced() && crate::state::TopologyCursor::forget_ahead(&mut cursors, now_ms) {
            self.save_state(move |s| {
                crate::state::TopologyCursor::forget_ahead(&mut s.unifi_topology_cursor, now_ms);
            })
            .await;
        }
        let mut supported = inv.site.is_some();
        let mut out = Vec::new();
        // History is optional. A slow controller must not delay a completed inventory
        // for a full read deadline per endpoint: it gets ten seconds.
        let budget = self.t.read_deadline.min(Duration::from_secs(10));
        if let Some(site) = &inv.site {
            let end = Instant::now() + budget;
            let (since, gap) = topology::history_start(
                crate::state::TopologyCursor::get(cursors.as_ref(), generation, &site.id),
                now_ms,
            );
            let half = end - budget / 2;
            let warned = &mut self.slow_history;
            let list = match topology::read_history(client, &site.name, since, now_ms, half, ids, warned)
                .await
            {
                Ok(h) => Some(h),
                Err(e) => {
                    tracing::debug!(code = %e.code, "reading the controller history; read again next time");
                    None
                }
            };
            let devices = site
                .devices
                .iter()
                .map(|d| (d.mac.clone(), d.uplink.switch_mac.clone()))
                .collect();
            let ports = ports::read_ports(client, &site.name, since, now_ms, &devices, end).await;
            let (history, cursor) = topology::combine(since, now_ms, list, ports);
            supported &= history.supported;
            let mut places = topology::places(site);
            let base = self.topology.base(generation, &site.id, at_ms);
            let (snapshot, macs) = topology::snapshot(base, &places, Some(&history), &inv.read_id, at_ms);
            let drop_from_base = topology::post_snapshot_changed(&places, &history, at_ms);
            let mut b = topology::batch(
                picket_api::ids::new_id64(),
                generation,
                &site.id,
                Some((&inv.read_id, at_ms, snapshot)),
                Some(history),
                gap,
            );
            b.snapshot_macs = macs;
            let ports = self
                .topology
                .pending_ports(generation, &site.id, &b.events, now_ms);
            let mut held = topology::stale(&places, Some(&ports), at_ms);
            let started_ms = inv.started_at.as_millisecond();
            for (m, p) in topology::roamed(&places, &b.events, started_ms, at_ms) {
                held.entry(m).or_insert(p);
            }
            for m in drop_from_base {
                places.remove(&m);
            }
            b.events.retain(|e| {
                e.source != picket_api::unifi::TopologySource::Snapshot || !held.contains_key(&e.mac)
            });
            out.push(Batch {
                topology: b,
                places,
                held,
                ports,
                cursor: cursor.map(|through_ms| crate::state::HistoryCursor {
                    through_ms,
                    caught_up: through_ms >= now_ms,
                    resume_ms: None,
                }),
            });
        }
        (out, supported)
    }

    /// Sends each batch; one core acknowledged moves the site's snapshot base and cursor.
    async fn send_topology(&mut self, core: &crate::core_client::CoreClient, batches: Vec<Batch>) {
        for Batch {
            topology: b,
            places,
            held,
            ports,
            cursor,
        } in batches
        {
            let body = match serde_json::to_vec(&b)
                .map_err(std::io::Error::other)
                .and_then(|j| gzip(&j))
            {
                Ok(b) => b,
                Err(e) => {
                    tracing::warn!("encoding the topology: {}", crate::diag::cap(e));
                    continue;
                }
            };
            let sent = core.post_unifi_topology(body).await;
            if sent.is_ok() {
                self.topology_refused = false;
            }
            match sent {
                Ok(TopologyAck { batch_id, .. }) if batch_id == b.batch_id => {
                    if let Some(at) = b.snapshot_ms {
                        self.topology
                            .acknowledged(&b.generation, &b.site, at, places, held, ports);
                    }
                    if let Some(to) = cursor {
                        let (generation, site) = (b.generation.clone(), b.site.clone());
                        self.save_state(move |s| {
                            crate::state::TopologyCursor::advance(
                                &mut s.unifi_topology_cursor,
                                &generation,
                                &site,
                                to,
                            );
                        })
                        .await;
                    }
                }
                Ok(_) => tracing::warn!("core acknowledged another topology batch; sending again later"),
                // Said once: the same batch or one like it goes out after every read.
                Err(e @ ClientError::Rejected { .. }) if !self.topology_refused => {
                    self.topology_refused = true;
                    tracing::warn!(
                        "sending the UniFi connection history: {e}, so core can't tell where devices were connected; it is sent again after each controller read"
                    );
                }
                Err(e) => tracing::debug!("sending the topology: {e}"),
            }
        }
    }
}

/// The site's topology batch, and what core's acknowledgement of it moves: the snapshot base
/// (`places`, with the places `held` back as core keeps them) and the cursor.
struct Batch {
    topology: Topology,
    places: BTreeMap<String, topology::Place>,
    held: BTreeMap<String, Option<topology::Place>>,
    ports: HashMap<String, topology::PortSeen>,
    cursor: Option<crate::state::HistoryCursor>,
}

/// Gzip `bytes`.
fn gzip(bytes: &[u8]) -> std::io::Result<Bytes> {
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(bytes)?;
    Ok(Bytes::from(gz.finish()?))
}

/// The NAT rules core hasn't acknowledged, in `state.json`.
/// `state.json`, and the controller the pass was started for ([`may_write`]).
struct StateStore<'a>(Arc<Edge>, ControllerConfig, &'a ControllerRequests);

impl StateStore<'_> {
    /// Whether `now` still has the redirect requests this pass works from.
    fn unchanged(&self, now: &ControllerRequests) -> Result<(), ControllerError> {
        if now.nat != self.2.nat || now.nat_rules != self.2.nat_rules {
            return Err(refused(REDIRECTS_CHANGED));
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl nat::Store for StateStore<'_> {
    fn reserved(&self, rule: &NatRule) -> bool {
        self.2.nat_rules.iter().any(|r| {
            r.marker == rule.marker
                && r.key == rule.key
                && r.generation == rule.generation
                && !r.remove
                && r.rule_id.is_none()
        })
    }

    async fn save(&self, local: &BTreeMap<String, NatRule>) -> Result<(), String> {
        let local = local.clone();
        self.0
            .state
            .update_async(move |s| s.unifi_nat = local)
            .await
            .map_err(|e| crate::diag::cap_chain(&e))
    }

    async fn may_write(&self) -> Result<(), ControllerError> {
        self.unchanged(&confirmed_requests(&self.0, &self.1, None).await?)
    }

    fn still_open(&self) -> Result<(), ControllerError> {
        still_granted(&self.0, &self.1, None)?;
        self.unchanged(&self.0.controller.requests())
    }
}

/// Replaces the entries of `kind` in `resources` with `tracked` and those of the rest that
/// `live_names` holds, under their live names.
fn merge_ledger(
    resources: &mut Vec<TrackedResource>,
    kind: ResourceKind,
    tracked: Vec<TrackedResource>,
    live_names: &BTreeMap<String, String>,
) {
    let (old, mut merged): (Vec<_>, Vec<_>) = std::mem::take(resources)
        .into_iter()
        .partition(|r| r.kind == kind);
    let mut stored = HashMap::new();
    for r in &old {
        stored.insert((r.unifi_id.clone(), r.site.clone()), r.extra.clone());
    }
    let ids: HashSet<&str> = tracked.iter().map(|r| r.unifi_id.as_str()).collect();
    for mut r in old {
        if !ids.contains(r.unifi_id.as_str())
            && let Some(name) = live_names.get(&r.unifi_id)
        {
            r.name = Some(name.clone());
            merged.push(r);
        }
    }
    for mut entry in tracked {
        if let Some(mut extra) = stored.get(&(entry.unifi_id.clone(), entry.site.clone())).cloned() {
            // A NAT rule's own fields (its target) are newer than the stored ones; a firewall
            // policy has none of its own.
            if kind == ResourceKind::NatRule {
                extra.extend(entry.extra);
            }
            entry.extra = extra;
        }
        merged.push(entry);
    }
    *resources = merged;
}

/// Whether `ledger` belongs to `(url, site)`: its entries may be used there, and it may be updated
/// without clobbering resources tracked on a different controller or site. Another origin is the same
/// controller if it reaches the recorded `console`, or if Core has `proven` the generation recorded
/// there. Empty ledgers always match.
fn ledger_matches_controller(
    ledger: &StateLedger,
    url: &str,
    site: Option<&str>,
    console: Option<&LedgerConsole>,
    proven: Option<&str>,
) -> bool {
    if ledger.resources.is_empty() {
        return true;
    }
    let same_console = console.is_some() && console == ledger.console.as_ref()
        || proven.is_some() && proven == ledger.controller_generation.as_deref();
    if !same_console && let Some(recorded_url) = ledger.controller_url.as_deref() {
        let want = picket_unifi::client::Origin::parse(url).ok();
        let have = picket_unifi::client::Origin::parse(recorded_url).ok();
        if want.is_none() || have.is_none() || want != have {
            return false;
        }
    }
    if let (Some(want_site), Some(have_site)) = (site, ledger.site.as_deref())
        && want_site != have_site
    {
        return false;
    }
    true
}

/// The redirect rules Picket has in UniFi, by core's list and this edge's record of what core hasn't
/// acknowledged. Core's list keeps `remove`, but doesn't say that the edge found a rule gone or
/// taken over.
fn live_rules<'a>(
    req: &'a ControllerRequests,
    st: &'a crate::state::State,
) -> impl Iterator<Item = &'a NatRule> {
    let lost = |r: &NatRule| {
        st.applied.controller_nat_rules.get(&r.marker).is_some_and(|a| {
            a.generation == r.generation
                && !matches!(
                    a.state,
                    RuleState::Owned | RuleState::Creating | RuleState::Unknown
                )
        })
    };
    let unlisted = |m: &String| !req.nat_rules.iter().any(|r| r.marker == *m);
    req.nat_rules.iter().filter(move |r| !lost(r)).chain(
        st.unifi_nat
            .iter()
            .filter(move |(m, _)| unlisted(m))
            .map(|(_, r)| r),
    )
}

/// Write-authority gate for managed DNS firewall policies ([`may_write`]), and the redirects core
/// asked for when the pass began: a policy lets their DNS through.
struct DnsFirewallGate<'a>(Arc<Edge>, ControllerConfig, &'a [NatIntent]);

impl DnsFirewallGate<'_> {
    fn unchanged(&self, now: &ControllerRequests) -> Result<(), ControllerError> {
        if now.nat != self.2 {
            return Err(refused(REDIRECTS_CHANGED));
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl dns_firewall::Gate for DnsFirewallGate<'_> {
    async fn may_write(&self) -> Result<(), ControllerError> {
        self.unchanged(&confirmed_requests(&self.0, &self.1, None).await?)
    }

    fn still_open(&self) -> Result<(), ControllerError> {
        still_granted(&self.0, &self.1, None)?;
        self.unchanged(&self.0.controller.requests())
    }
}

/// Runs the worker. The webhook listener, when `edge.json` enables one, is managed alongside the
/// DNS listeners ([`webhook::serve_until`]).
pub async fn run(edge: Arc<Edge>, t: Timing) -> anyhow::Result<()> {
    Worker::new(edge, t).run().await
}

/// Whether a NAT pass shows an unexpected gap in a redirect the controller last verified (`prev`)
/// at the target the intent still names: the rule is missing, changed or replaced. While the
/// controller can't be read, nothing shows the rule changed: only the helper's proof of the
/// redirect in the gateway's kernel keeps it counted as in place, and without that proof (the
/// redirect missing, the helper unreachable) it counts as lost.
fn unexpected_nat_gap(
    prev: Option<&(std::net::SocketAddr, Option<String>, Instant)>,
    target: Option<std::net::SocketAddr>,
    read_ok: bool,
    controller_ok: bool,
    redirect_proven: bool,
    res: &NatResult,
) -> bool {
    let Some((prev_target, prev_id, _)) = prev else {
        return false;
    };
    if target != Some(*prev_target) {
        return false;
    }
    if !read_ok {
        return !redirect_proven;
    }
    !controller_ok || res.drift || *prev_id != res.rule_id
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Right before a redirect or a firewall policy is written, the edge looks at what it holds
    /// itself: a grant, a controller or a redirect that is gone since core confirmed them ends it.
    #[tokio::test]
    async fn a_write_is_called_off_once_the_edge_holds_no_grant_for_it() {
        // A short path: the admin socket's has a limit.
        let dir = tempfile::tempdir_in(picket_api::socket_test_base()).unwrap();
        let config = dir.path().join("edge.json");
        std::fs::write(&config, br#"{"ap_guard": {"enabled": false}}"#).unwrap();
        for d in ["data", "run"] {
            std::fs::create_dir_all(dir.path().join(d)).unwrap();
        }
        let running = crate::service::start(
            crate::service::Options {
                config: Some(config),
                data_dir: Some(dir.path().join("data")),
                runtime_dir: dir.path().join("run"),
            },
            crate::service::Tuning {
                interfaces: Some(crate::dns::interfaces::Interfaces::simulated(Default::default())),
                neighbours: Some(crate::neighbours::Neighbours::new()),
                clock: Some(crate::clock::Clock::fixed(true)),
                service: Some(false),
                ..Default::default()
            },
            |_| {},
        )
        .await
        .unwrap();
        let edge = &running.edge;
        let built = ControllerConfig {
            generation: "gen1".into(),
            url: "https://192.0.2.10".into(),
            ..Default::default()
        };
        let publish = |controller: &ControllerConfig| {
            let mut policy = picket_api::edge_config::EdgeConfig::default();
            policy.unifi.controller = Some(controller.clone());
            edge.publish_active(Arc::new(crate::edge::ActiveState {
                config: Some(Arc::new(crate::desired::Desired::from_policy(policy))),
                ..(*edge.active()).clone()
            }));
        };
        let intent = NatIntent {
            key: "k4".into(),
            generation: "gen1".into(),
            edge: "e1".into(),
            network: "n1".into(),
            network_name: None,
            family: picket_api::unifi_nat::Family::Ipv4,
            target: Some("192.0.2.1:53".parse().unwrap()),
        };
        let asked = ControllerRequests {
            authority: Some(ControllerAuthority {
                generation: "gen1".into(),
                url: built.url.clone(),
            }),
            nat: vec![intent],
            ..Default::default()
        };
        let redirect = StateStore(Arc::clone(edge), built.clone(), &asked);
        let policy = DnsFirewallGate(Arc::clone(edge), built.clone(), &asked.nat);
        let open = || {
            let codes = [
                nat::Store::still_open(&redirect),
                dns_firewall::Gate::still_open(&policy),
            ]
            .map(|r| r.err().map(|e| e.code));
            assert_eq!(codes[0], codes[1]);
            assert!(codes[0].as_deref().is_none_or(|c| c == code::NOT_GRANTED));
            codes[0].is_none()
        };
        publish(&built);
        edge.controller.set_requests(asked.clone());
        assert!(open());

        edge.controller.set_requests(ControllerRequests {
            nat: vec![],
            ..asked.clone()
        });
        assert!(!open(), "the redirect is no longer wanted");
        edge.controller.set_requests(asked.clone());
        publish(&ControllerConfig {
            generation: "gen2".into(),
            ..built.clone()
        });
        assert!(!open(), "another controller is in force");
        publish(&built);
        assert!(open());
        edge.controller.withdraw();
        assert!(!open(), "the grant is withdrawn");
        running.shutdown().await;
    }

    fn tracked(kind: ResourceKind, id: &str, extra: &[(&str, &str)]) -> TrackedResource {
        TrackedResource {
            logical_key: format!("key:{id}"),
            kind,
            unifi_id: id.into(),
            name: Some("recorded".into()),
            site: Some("default".into()),
            marker: None,
            released: false,
            networks: BTreeMap::new(),
            extra: extra.iter().map(|(k, v)| ((*k).into(), (*v).into())).collect(),
        }
    }

    /// Only entries of the kind written change: of the recorded ones, those still live stay under
    /// their live name and the rest go. A NAT rule's own `extra` fields win over the stored ones;
    /// a firewall policy keeps the stored ones.
    #[test]
    fn a_ledger_merge_keeps_other_kinds_live_entries_and_extra_fields() {
        use ResourceKind::{DnsRecord, FirewallPolicy, NatRule};
        let live = BTreeMap::from([("live".to_owned(), "renamed".to_owned())]);
        let stored = [("target", "old"), ("later", "kept")];
        for (kind, other, target) in [(NatRule, FirewallPolicy, "new"), (FirewallPolicy, NatRule, "old")] {
            let mut all = vec![
                tracked(kind, "mine", &stored),
                tracked(kind, "live", &[]),
                tracked(kind, "gone", &[]),
                tracked(other, "gone", &[]),
                tracked(DnsRecord, "gone", &[]),
            ];
            merge_ledger(
                &mut all,
                kind,
                vec![tracked(kind, "mine", &[("target", "new")])],
                &live,
            );
            let mut renamed = tracked(kind, "live", &[]);
            renamed.name = Some("renamed".into());
            let want = [
                tracked(other, "gone", &[]),
                tracked(DnsRecord, "gone", &[]),
                renamed,
                tracked(kind, "mine", &[("target", target), ("later", "kept")]),
            ];
            assert_eq!(all, want, "{kind:?}");
        }
    }

    /// A recorded address that can't be parsed belongs to no controller, whether the ledger is
    /// read or written. Another address is the same controller only with the recorded site and
    /// gateway: a console restored from a backup keeps the site's id.
    #[test]
    fn a_ledger_matches_only_its_own_controller_and_site() {
        let url = "https://192.0.2.1";
        let mut l = StateLedger::new(ManagedOwner::Edge);
        l.controller_url = Some("not an address".into());
        assert!(
            ledger_matches_controller(&l, url, None, None, None),
            "nothing is recorded"
        );
        l.resources.push(tracked(ResourceKind::NatRule, "a", &[]));
        l.site = Some("default".into());
        assert!(!ledger_matches_controller(&l, url, Some("default"), None, None));
        l.controller_url = Some("https://192.0.2.1:443/".into());
        assert!(ledger_matches_controller(&l, url, Some("default"), None, None));
        assert!(!ledger_matches_controller(&l, url, Some("other"), None, None));

        let console = |site_id: &str, gateway_mac: &str| LedgerConsole {
            site_id: site_id.into(),
            gateway_mac: gateway_mac.into(),
        };
        let here = console("s1", "f0:00:00:00:00:01");
        let elsewhere = |l: &StateLedger, site: &str, c: Option<&LedgerConsole>| {
            ledger_matches_controller(l, "https://192.0.2.2", Some(site), c, None)
        };
        assert!(!elsewhere(&l, "default", None));
        assert!(!elsewhere(&l, "default", Some(&here)), "no console is recorded");
        l.console = Some(here.clone());
        assert!(elsewhere(&l, "default", Some(&here)));
        assert!(!elsewhere(&l, "other", Some(&here)));
        assert!(!elsewhere(&l, "default", None));
        let restored = console("s1", "f0:00:00:00:00:09");
        assert!(!elsewhere(&l, "default", Some(&restored)));
        assert!(!elsewhere(
            &l,
            "default",
            Some(&console("s2", "f0:00:00:00:00:01"))
        ));

        // Core has judged the address: the generation it lets the edge write under is recorded.
        l.controller_generation = Some("g1".into());
        let proven = |site: &str, generation: &str| {
            ledger_matches_controller(&l, "https://192.0.2.2", Some(site), None, Some(generation))
        };
        assert!(proven("default", "g1"));
        assert!(!proven("default", "g2") && !proven("other", "g1"));
    }

    const TARGET: &str = "192.0.2.1:5353";

    fn verified(id: &str) -> (std::net::SocketAddr, Option<String>, Instant) {
        (TARGET.parse().unwrap(), Some(id.into()), Instant::now())
    }

    fn read(state: NatState, id: Option<&str>) -> NatResult {
        NatResult {
            state,
            rule_id: id.map(Into::into),
            ..Default::default()
        }
    }

    /// What a pass that couldn't read the controller reports for every intent.
    fn unread() -> NatResult {
        read(NatState::Failed, None)
    }

    fn gap(
        prev: Option<&(std::net::SocketAddr, Option<String>, Instant)>,
        read_ok: bool,
        redirect_proven: bool,
        res: &NatResult,
    ) -> bool {
        let controller_ok = read_ok && res.state == NatState::Verified;
        unexpected_nat_gap(
            prev,
            Some(TARGET.parse().unwrap()),
            read_ok,
            controller_ok,
            redirect_proven,
            res,
        )
    }

    #[test]
    fn an_unreadable_controller_is_no_gap_while_the_helper_proves_the_redirect() {
        let prev = verified("r1");
        assert!(!gap(Some(&prev), false, true, &unread()));
        // Read again with the same rule: nothing was missing, nothing is recreated.
        assert!(!gap(
            Some(&prev),
            true,
            true,
            &read(NatState::Verified, Some("r1"))
        ));
    }

    #[test]
    fn an_unreadable_controller_without_helper_proof_is_a_gap() {
        // The helper reports the redirect missing, or can't be reached: protection is unknown.
        assert!(gap(Some(&verified("r1")), false, false, &unread()));
    }

    #[test]
    fn nothing_verified_before_is_no_gap() {
        // An edge whose first reads fail has nothing a gap could interrupt.
        assert!(!gap(None, false, false, &unread()));
        assert!(!gap(None, true, false, &read(NatState::Accepted, Some("r2"))));
    }

    #[test]
    fn a_rule_read_back_missing_changed_or_replaced_is_a_gap() {
        let prev = verified("r1");
        // Recreated under another id.
        assert!(gap(
            Some(&prev),
            true,
            true,
            &read(NatState::Verified, Some("r2"))
        ));
        // Gone, a create awaiting its read-back.
        assert!(gap(Some(&prev), true, true, &read(NatState::Accepted, None)));
        // Changed in UniFi and put back.
        let mut drift = read(NatState::Verified, Some("r1"));
        drift.drift = true;
        assert!(gap(Some(&prev), true, true, &drift));
    }

    #[test]
    fn a_planned_target_change_is_no_gap() {
        let prev = verified("r1");
        let res = read(NatState::Accepted, None);
        let other = Some("192.0.2.1:5454".parse().unwrap());
        assert!(!unexpected_nat_gap(Some(&prev), other, true, false, false, &res));
        assert!(!unexpected_nat_gap(
            Some(&prev),
            None,
            false,
            false,
            false,
            &unread()
        ));
    }
}
