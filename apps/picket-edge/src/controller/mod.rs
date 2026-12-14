//! The designated edge's UniFi controller worker (#729).
//!
//! The edge whose config carries `unifi.controller` holds the controller's API key (resolved
//! from its secrets envelope, never stored elsewhere) and is the only one that talks to the
//! controller. One task makes every request, reads and core's writes alike, one at a time,
//! across all sites; nothing on the DNS path waits on it.
//!
//! - **Reads** ([`read`]): on start, after each core (re)connect, every `refresh_s` (5 minutes
//!   by default), on core's `controller_refresh` request, on a webhook hint ([`webhook`]), and
//!   shortly after the neighbour table shows a MAC the last read didn't know, or an IPv4 address
//!   for a known MAC that the last read didn't give it (a move, or an address reused); an IPv6
//!   address the read didn't give a known MAC, or a DNS refusal a newer read may lift, asks at
//!   most once a minute ([`hints::V6_EVERY`], [`hints::REFUSAL_EVERY`]). Hints are coalesced:
//!   a read starts no sooner than [`Timing::coalesce`] after the hint and [`Timing::min_gap`]
//!   after the last read. A failed read is retried after about ten seconds,
//!   backing off to `refresh_s`; a MAC still unresolved after a read is retried once.
//! - **Inventory** goes to core whole (`POST /v1/unifi/inventory`, gzip JSON) over the edge's
//!   own session client, complete or not: core builds assignments only from complete reads, and
//!   takes an incomplete one for status. `applied.controller_refresh` names a refresh request once
//!   a read it started was sent.
//! - **Writes** ([`mod@write`]) are made once each, in manifest order, and reported in
//!   `applied.controller_writes` until the manifest drops them. A write asked under another
//!   controller generation than the config in force waits (core's manifest can run ahead of the
//!   config); one needing a capability or role the last complete read didn't find fails without
//!   a request. Core's grant is confirmed afresh right before each write request ([`may_write`]).
//!   A write is marked as started in
//!   `state.json` before its request goes out: one the edge stopped during is reported
//!   `interrupted`, never sent again.
//! - **Topology** ([`topology`]): after a complete read, in the same pass, each site's
//!   controller history (its event list and wired port timeline, [`ports`]) since the end core
//!   acknowledged, and the read's moves, go to core as one timestamped batch per site
//!   (`POST /v1/unifi/topology`), separately from the inventory. `port_history` says whether
//!   every site's port timeline could be read.
//! - **NAT** ([`nat`]): core's port-53 redirect intents (`requests.controller_nat`) are desired
//!   state. A pass runs after each complete read, when the intents or the rules core lists
//!   change, and soon again after a failure; each intent's result goes to
//!   `applied.controller_nat`, each rule Picket created to `applied.controller_nat_rules`. A
//!   rule is removed only when core asks for it by marker, and only once proven Picket's.
//! - **Conditions:** `unifi_controller`, keyed by the last read's error code, until a complete
//!   read; `unifi_nat`, keyed by each NAT state that needs attention.
//! - **Other integrated edges** run the same worker without a controller: they hint core that a
//!   read is due ([`hints`]), and core asks the designated edge.

pub mod client;
pub mod hints;
pub mod nat;
pub mod ports;
pub mod read;
pub mod topology;
pub mod webhook;
pub mod write;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed, Ordering::SeqCst};
use std::time::Duration;

use arc_swap::ArcSwap;
use bytes::Bytes;
use tokio::sync::{Notify, broadcast};
use tokio::time::Instant;

use picket_api::session::condition_kind::{UNIFI_CONTROLLER, UNIFI_NAT};
use picket_api::time::Timestamp;
use picket_api::unifi::{
    ControllerAuthority, ControllerConfig, ControllerError, ControllerWrite, Inventory,
    MAX_CONTROLLER_WRITES, MAX_INVENTORY_BYTES, RETRY_S, Role, WriteResult, WriteState,
};
use picket_api::unifi::{Topology, TopologyAck};
use picket_api::unifi_nat::{NatIntent, NatResult, NatRule, NatState, RuleState};

use crate::core_client::ClientError;
use crate::edge::{CoreState, Edge};
use crate::neighbours::{NeighbourEvent, format_mac};

use self::client::{ControllerClient, code};

/// Core's requests to the designated edge, as the latest manifest carries them.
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

/// What the convergence loop and the webhook share with the worker.
#[derive(Default)]
pub struct Controller {
    requests: ArcSwap<ControllerRequests>,
    /// Set by core's latest manifest at least once: until then nothing is pruned from
    /// `applied.controller_writes`.
    requests_known: AtomicBool,
    hinted: AtomicBool,
    /// The DNS path refused a source that a newer read may place ([`Self::note_unresolved`]).
    unresolved: AtomicBool,
    /// The read hint this edge's heartbeat carries (`unifi_hint`, [`hints`]).
    hint: arc_swap::ArcSwapOption<String>,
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

    /// A hint that the controller changed (a webhook): read soon.
    pub fn hint(&self) {
        self.hinted.store(true, SeqCst);
        self.wake.notify_one();
    }

    /// The DNS path refused a source that a newer read may place: an unknown network, or a
    /// device whose adoption is pending or unreported. Sets a flag the worker paces
    /// ([`hints::REFUSAL_EVERY`]); no lock, no allocation, and one atomic read while it is set.
    pub fn note_unresolved(&self) {
        if !self.unresolved.load(Relaxed) && !self.unresolved.swap(true, Relaxed) {
            self.wake.notify_one();
        }
    }

    /// The read hint for the next heartbeat (`unifi_hint`).
    pub fn hint_id(&self) -> Option<String> {
        self.hint.load().as_deref().cloned()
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
    /// The longest one read may take, all sites.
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
    cfg.writes && authority.is_some_and(|a| a.writes && a.generation == cfg.generation)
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

async fn confirmed_requests(
    edge: &Edge,
    built: &ControllerConfig,
    write: Option<&ControllerWrite>,
) -> Result<ControllerRequests, ControllerError> {
    let refused = |m: &str| ControllerError::new(code::WRITES_DISABLED, m);
    let now = current_requests(edge).await?;
    let active = edge.active();
    let same = active
        .config
        .as_ref()
        .and_then(|c| c.policy.unifi.controller.as_ref())
        == Some(built);
    if !same || !granted(built, edge.controller.requests().authority.as_ref()) {
        return Err(refused("writes to this controller aren't granted now"));
    }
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
}

/// Gzip JSON of the inventory, within core's bound: one over it goes without its sites,
/// incomplete and `truncated`, and `inv` becomes what was sent.
pub fn encode(inv: &mut Inventory) -> std::io::Result<Bytes> {
    let mut json = serde_json::to_vec(&*inv).map_err(std::io::Error::other)?;
    if json.len() > MAX_INVENTORY_BYTES {
        inv.sites.clear();
        inv.complete = false;
        inv.error = Some(ControllerError::new(
            code::TRUNCATED,
            format!("the read is over {MAX_INVENTORY_BYTES} bytes"),
        ));
        json = serde_json::to_vec(&*inv).map_err(std::io::Error::other)?;
    }
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&json)?;
    Ok(Bytes::from(gz.finish()?))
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
    /// The last complete read.
    last: Option<Arc<Inventory>>,
    /// When `last` was read.
    last_at: Option<Instant>,
    known_macs: HashSet<String>,
    /// The IPv4 addresses the last complete read gave each client.
    known_v4: HashMap<String, BTreeSet<std::net::Ipv4Addr>>,
    /// And its IPv6 addresses.
    known_v6: HashMap<String, BTreeSet<std::net::Ipv6Addr>>,
    /// When a read for a new IPv6 address was last set.
    last_v6: Option<Instant>,
    /// Pacing of DNS refusals here, and an undesignated edge's hints.
    hints: hints::Hints,
    /// The active config makes this edge the designated one.
    designated: bool,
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
    /// The `unifi_nat` keys held.
    nat_held: BTreeSet<String>,
    /// Write results not yet in `state.json` (a save failed): saved before any other write.
    unsaved: BTreeMap<String, WriteResult>,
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
            last: None,
            last_at: None,
            known_macs: HashSet::new(),
            known_v4: HashMap::new(),
            known_v6: HashMap::new(),
            last_v6: None,
            hints: hints::Hints::default(),
            designated: false,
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
            unsaved: BTreeMap::new(),
        }
    }

    pub async fn run(mut self) -> anyhow::Result<()> {
        self.recover_interrupted().await;
        loop {
            let now = Instant::now();
            let wake = [self.next_read, self.hints.next(self.t.retry)]
                .into_iter()
                .flatten()
                .fold(now + self.t.tick, Instant::min);
            tokio::select! {
                () = tokio::time::sleep_until(wake) => {}
                () = self.edge.controller.wake.notified() => {}
                ev = self.neighbours.recv() => self.on_neighbour(ev),
            }
            self.step().await;
        }
    }

    /// Writes marked started that have no result: the edge stopped during them.
    async fn recover_interrupted(&self) {
        let st = self.edge.state.get();
        if st.unifi_writes_started.is_empty() {
            return;
        }
        let r = self
            .edge
            .state
            .update_async(|s| {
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
        if let Err(e) = r {
            tracing::warn!("writing state.json: {}", crate::diag::cap_chain(&e));
        }
    }

    fn on_neighbour(&mut self, ev: Result<NeighbourEvent, broadcast::error::RecvError>) {
        if let Err(broadcast::error::RecvError::Closed) = ev {
            self.neighbours = self.edge.neighbours.subscribe();
            return;
        }
        if !self.designated {
            match ev {
                Ok(NeighbourEvent::Gained { mac, ip }) => self.undesignated_gain(mac, ip, false),
                Ok(NeighbourEvent::LinkChanged { mac, ip }) => self.undesignated_gain(mac, ip, true),
                // Missed changes: hint once rather than guess which.
                Err(_) if crate::assignment::integrated(&self.edge) => {
                    self.hints
                        .schedule(hints::Change::Mapping, Instant::now(), self.t.coalesce);
                }
                _ => {}
            }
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
                            !is_link_local(v6)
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
            Ok(NeighbourEvent::LinkChanged { .. }) => self.soon(),
            Ok(NeighbourEvent::Lost { .. }) => {}
            Err(broadcast::error::RecvError::Lagged(_)) => self.soon(),
            Err(broadcast::error::RecvError::Closed) => {
                self.neighbours = self.edge.neighbours.subscribe();
            }
        }
    }

    /// A neighbour gain on an integrated edge without the controller ([`hints`]): only an
    /// address in one of the assignment's local networks counts.
    fn undesignated_gain(&mut self, mac: crate::neighbours::Mac, ip: std::net::IpAddr, moved: bool) {
        let Some(held) = self.edge.assignment.held() else {
            return;
        };
        let ip = ip.to_canonical();
        let scoped = held
            .assignment
            .networks
            .iter()
            .filter(|n| !n.routed)
            .flat_map(|n| &n.subnets)
            .any(|s| picket_api::unifi::subnet_contains(s, ip));
        if !scoped {
            return;
        }
        let links: Vec<u32> = self
            .edge
            .neighbours
            .snapshot()
            .links_of(&ip)
            .iter()
            .filter(|(_, m)| *m == mac)
            .map(|(l, _)| *l)
            .collect();
        let c = self.hints.gained(mac, ip, &links);
        self.hints.schedule(
            if moved { hints::Change::Mapping } else { c },
            Instant::now(),
            self.t.coalesce,
        );
    }

    /// A read for a new IPv6 address: as [`Self::soon`], but at most every [`hints::V6_EVERY`].
    fn soon_v6(&mut self) {
        let now = Instant::now();
        let earliest = (now + self.t.coalesce).max(self.last_read.map_or(now, |l| l + self.t.min_gap));
        let at = hints::v6_deadline(self.last_v6, now, earliest);
        self.last_v6 = Some(at);
        self.next_read = Some(self.next_read.map_or(at, |n| n.min(at)));
    }

    /// An undesignated edge's step ([`hints`]).
    fn undesignated_step(&mut self) {
        if !crate::assignment::integrated(&self.edge) {
            self.hints.clear();
            self.edge.controller.hint.store(None);
            self.edge.controller.unresolved.store(false, Relaxed);
            return;
        }
        let now = Instant::now();
        if self.edge.controller.unresolved.swap(false, Relaxed) && self.hints.refusal(now) {
            self.hints.schedule(hints::Change::Mapping, now, self.t.coalesce);
        }
        let held = self.edge.assignment.held();
        // A read in the hint's own second may have finished before the hint went: it counts
        // only from the next second.
        let answered = |sent_s: i64| held.as_ref().is_some_and(|h| h.lease.observed_at > sent_s);
        if self
            .hints
            .fire(now, jiff::Timestamp::now().as_second(), answered, self.t.retry)
        {
            let id = format!("{:016x}", rand::random::<u64>());
            self.edge.controller.hint.store(Some(Arc::new(id)));
            self.edge.heartbeat_now.notify_one();
        }
    }

    /// A read soon, coalesced with others.
    fn soon(&mut self) {
        let now = Instant::now();
        let at = (now + self.t.coalesce).max(self.last_read.map_or(now, |l| l + self.t.min_gap));
        self.next_read = Some(self.next_read.map_or(at, |n| n.min(at)));
    }

    /// The controller config the active config gives this edge.
    fn config(&self) -> Option<ControllerConfig> {
        self.edge
            .active()
            .config
            .as_ref()?
            .policy
            .unifi
            .controller
            .clone()
    }

    /// Builds (or drops) the client for the config and key in force. `Err`: the config can't be
    /// used.
    fn sync_client(&mut self, cfg: Option<ControllerConfig>) -> Result<(), ControllerError> {
        let Some(cfg) = cfg else {
            self.built = None;
            self.client = None;
            self.next_read = None;
            self.last = None;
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
        self.last = None;
        self.last_at = None;
        self.topology.clear();
        let c = ControllerClient::new(&cfg, key)?;
        self.client = Some(Arc::new(c));
        self.built = Some((cfg, hash));
        self.backoff = self.t.retry;
        self.next_read = Some(Instant::now());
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
        let cfg = self.config();
        let designated = cfg.is_some();
        self.designated = designated;
        if designated && self.hints.next(self.t.retry).is_some() {
            self.hints.clear();
            self.edge.controller.hint.store(None);
        }
        if let Err(e) = self.sync_client(cfg) {
            self.client = None;
            self.built = None;
            // Nothing can read: a deadline left in the past would wake the worker without end.
            self.next_read = None;
            self.set_condition(Some(&e));
            return;
        }
        if !designated {
            self.set_condition(None);
            self.undesignated_step();
            // Core keeps every rule Picket created and shows what is left to clean up; this
            // edge only reports, with every heartbeat, the creates core may not have heard of.
            self.set_nat_condition(&BTreeMap::new(), &BTreeMap::new());
            let st = self.edge.state.get();
            if !st.applied.controller_nat.is_empty() || st.applied.controller_nat_rules != st.unifi_nat {
                let wal = st.unifi_nat.clone();
                if let Err(e) = self
                    .edge
                    .state
                    .update_async(move |s| {
                        s.applied.controller_nat.clear();
                        s.applied.controller_nat_rules = wal;
                    })
                    .await
                {
                    tracing::warn!("writing state.json: {}", crate::diag::cap_chain(&e));
                }
            }
            self.nat_seen = None;
            return;
        }
        if self.edge.controller.unresolved.swap(false, Relaxed) && self.hints.refusal(Instant::now()) {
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
        let applied = self.edge.state.get().applied.clone();
        if let Some(r) = req.refresh.as_ref()
            && applied.controller_refresh.as_ref() != Some(r)
            && self.refresh.as_ref() != Some(r)
        {
            self.refresh = Some(r.clone());
            self.soon();
        }
        self.writes(&req).await;
        if self.next_read.is_some_and(|n| Instant::now() >= n) {
            self.read_and_send().await;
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
        self.prune().await;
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
        // The role and the sites' path names come from a complete read (one is due on start).
        let Some(last) = self.last.clone() else {
            self.soon();
            self.nat_due = None;
            // Due again once a complete read is at hand, even with nothing else changed.
            self.nat_seen = None;
            return;
        };
        let ctx = nat::Context {
            sites: last
                .sites
                .iter()
                .map(|s| (s.id.clone(), s.name.clone()))
                .collect(),
            writes: granted(&cfg, req.authority.as_ref()),
            role: last.capabilities.role,
            generation: cfg.generation.clone(),
            now: jiff::Timestamp::now().as_second(),
        };
        let store = StateStore(Arc::clone(&self.edge), cfg.clone(), req);
        let out = nat::reconcile(&client, &ctx, &req.nat, &req.nat_rules, &st.unifi_nat, &store).await;
        self.set_nat_condition(&out.results, &out.rules);
        let new_reservation = out.rules.values().any(|r| {
            r.state == RuleState::Creating && !st.applied.controller_nat_rules.contains_key(&r.marker)
        });
        let (results, rules) = (out.results, out.rules);
        if let Err(e) = self
            .edge
            .state
            .update_async(move |s| {
                s.applied.controller_nat = results;
                s.applied.controller_nat_rules = rules;
            })
            .await
        {
            tracing::warn!("writing state.json: {}", crate::diag::cap_chain(&e));
        }
        if new_reservation {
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

    /// `unifi_nat`, keyed by each state that needs attention, naming its intent keys or rule
    /// markers.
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
                NatState::Failed => "failed",
                NatState::Accepted => "unverified",
                NatState::Missing => "missing",
                NatState::ReadOnly => "read_only",
                NatState::WritesDisabled => "writes_disabled",
                NatState::Unsupported => "unsupported",
                NatState::Verified | NatState::Present | NatState::NoTarget => continue,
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
        for k in std::mem::take(&mut self.nat_held) {
            if !by.contains_key(k.as_str()) {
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
    }

    /// Saves the write results a failed save left over. True when none is left.
    async fn save_results(&mut self) -> bool {
        if self.unsaved.is_empty() {
            return true;
        }
        let results = self.unsaved.clone();
        let r = self
            .edge
            .state
            .update_async(move |s| {
                for (id, res) in results {
                    s.unifi_writes_started.retain(|x| *x != id);
                    s.applied.controller_writes.insert(id, res);
                }
            })
            .await;
        match r {
            Ok(()) => {
                self.unsaved.clear();
                true
            }
            Err(e) => {
                tracing::warn!("writing state.json: {}", crate::diag::cap_chain(&e));
                false
            }
        }
    }

    /// Makes the manifest's writes not yet acted on.
    async fn writes(&mut self, req: &ControllerRequests) {
        // A result the controller gave is kept until it is saved, and is never made again.
        if !self.save_results().await {
            return;
        }
        let Some(client) = self.client.clone() else { return };
        let Some((cfg, _)) = self.built.clone() else {
            return;
        };
        let mut wrote = false;
        // The role and capabilities as a recent complete read of this controller found them.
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
            let authority = req.authority.as_ref();
            if authority.is_none_or(|a| a.generation != cfg.generation) {
                continue;
            }
            // Gates first, with nothing sent: Picket's switch, then the key's role.
            let gate = if !granted(&cfg, authority) {
                Some(ControllerError::new(
                    code::WRITES_DISABLED,
                    "writes are off for this controller",
                ))
            } else if let Err(e) = write::check(w) {
                Some(e)
            } else {
                match &self.last {
                    // Wait for a complete read to learn the role (one is due on start).
                    None => {
                        self.soon();
                        return;
                    }
                    // Reads have been failing for a while: the role it found may be gone. Wait
                    // for the retries already due to succeed.
                    Some(_) if !recent => return,
                    Some(l) if l.capabilities.role != Role::Admin => Some(ControllerError::new(
                        code::READ_ONLY,
                        "the API key's role doesn't permit writes",
                    )),
                    Some(l) if !write::supported(&w.op, &l.capabilities) => Some(ControllerError::new(
                        code::UNSUPPORTED,
                        "the controller has no client groups or device tags for this write",
                    )),
                    Some(l) if !l.sites.iter().any(|s| s.id == w.site) => Some(ControllerError::new(
                        code::NOT_FOUND,
                        "the write's site isn't one this edge reads",
                    )),
                    Some(_) => None,
                }
            };
            let res = match gate {
                Some(e) => failed(e),
                None => {
                    let name = self
                        .last
                        .as_ref()
                        .and_then(|l| l.sites.iter().find(|s| s.id == w.site))
                        .map(|s| s.name.clone())
                        .unwrap_or_default();
                    // Core confirms now that it grants writes and still asks for this one;
                    // otherwise the write waits, unmarked, for the next pass.
                    if let Err(e) = may_write(&self.edge, &cfg, Some(w)).await {
                        tracing::debug!(code = %e.code, "a controller write waits: {}", e.detail);
                        break;
                    }
                    let id = w.id.clone();
                    if let Err(e) = self
                        .edge
                        .state
                        .update_async(move |s| s.unifi_writes_started.push(id))
                        .await
                    {
                        tracing::warn!("writing state.json: {}", crate::diag::cap_chain(&e));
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
                        Err(e) => failed(e),
                    }
                }
            };
            self.unsaved.insert(w.id.clone(), res);
            if !self.save_results().await {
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
        if let Err(e) = self
            .edge
            .state
            .update_async(move |s| s.applied.controller_writes.retain(|k, _| keep.contains(k)))
            .await
        {
            tracing::warn!("writing state.json: {}", crate::diag::cap_chain(&e));
        }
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
                .sites
                .iter()
                .find(|s| s.id == w.site)
                .is_some_and(|s| write::confirms(&w.op, s, r.created.as_deref()))
            {
                verified.push(w.id.clone());
            }
        }
        if verified.is_empty() {
            return;
        }
        if let Err(e) = self
            .edge
            .state
            .update_async(move |s| {
                for id in verified {
                    if let Some(r) = s.applied.controller_writes.get_mut(&id)
                        && r.state == WriteState::Accepted
                    {
                        r.state = WriteState::Verified;
                        r.error = None;
                    }
                }
            })
            .await
        {
            tracing::warn!("writing state.json: {}", crate::diag::cap_chain(&e));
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
        self.last_read = Some(Instant::now());
        let read_id = format!("{:016x}", rand::random::<u64>());
        let started_at = Timestamp::now();
        let mut inv = match tokio::time::timeout(
            self.t.read_deadline,
            read::read(&client, &cfg, read_id.clone()),
        )
        .await
        {
            Ok(inv) => inv,
            Err(_) => Inventory {
                read_id,
                generation: cfg.generation.clone(),
                started_at,
                observed_at: Timestamp::now().max(started_at),
                error: Some(ControllerError::new(code::TIMEOUT, "the read took too long")),
                ..Default::default()
            },
        };
        let mut batches = if inv.complete {
            let (batches, history) = self.topology_batches(&client, &inv).await;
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
        self.set_condition(inv.error.as_ref());
        if inv.complete {
            self.remember_devices(&inv);
            self.reverify(&inv).await;
            self.last = Some(Arc::new(inv.clone()));
            self.last_at = Some(Instant::now());
        }
        let sent = match body {
            Ok(body) => match core.post_unifi_inventory(body).await {
                Ok(()) => true,
                Err(ClientError::Status(s @ (400 | 413))) => {
                    tracing::warn!("core refused the controller read ({s}); reading again later");
                    false
                }
                Err(e) => {
                    tracing::debug!("sending the controller read: {e}");
                    false
                }
            },
            Err(e) => {
                tracing::warn!("encoding the controller read: {}", crate::diag::cap(e));
                false
            }
        };
        let now = Instant::now();
        let every = Duration::from_secs(u64::from(cfg.refresh_s)).max(self.t.min_refresh);
        if inv.complete && sent {
            self.send_topology(&core, batches).await;
            self.backoff = self.t.retry;
            self.next_read = Some(now + every);
            if let Some(r) = refresh {
                if self.refresh.as_ref() == Some(&r) {
                    self.refresh = None;
                }
                if let Err(e) = self
                    .edge
                    .state
                    .update_async(move |s| s.applied.controller_refresh = Some(r))
                    .await
                {
                    tracing::warn!("writing state.json: {}", crate::diag::cap_chain(&e));
                }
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

    fn remember_devices(&mut self, inv: &Inventory) {
        self.known_macs = inv
            .sites
            .iter()
            .flat_map(|s| {
                s.clients
                    .iter()
                    .map(|c| c.mac.clone())
                    .chain(s.devices.iter().map(|d| d.mac.clone()))
            })
            .collect();
        self.known_v4 = inv
            .sites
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
            .sites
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
    /// Each site's topology batch from a complete read (module docs of [`topology`]), with what
    /// core's acknowledgement moves; and whether every site's port timeline could be read.
    async fn topology_batches(&mut self, client: &ControllerClient, inv: &Inventory) -> (Vec<Batch>, bool) {
        let cursors = self.edge.state.get().unifi_topology_cursor.clone();
        let generation = inv.generation.as_str();
        let at_ms = inv.observed_at.as_millisecond();
        let now_ms = jiff::Timestamp::now().as_millisecond().max(at_ms);
        let mut supported = !inv.sites.is_empty();
        let mut out = Vec::new();
        // History is optional. A slow controller must not delay a completed inventory
        // for a full read deadline per endpoint per site. Share ten seconds across
        // all sites, carrying unused time to the next one.
        let deadline = Instant::now() + self.t.read_deadline.min(Duration::from_secs(10));
        for (index, site) in inv.sites.iter().enumerate() {
            let remaining = u32::try_from(inv.sites.len() - index).unwrap_or(u32::MAX);
            let budget = deadline.saturating_duration_since(Instant::now()) / remaining;
            let end = Instant::now() + budget;
            let (since, gap) = topology::history_start(
                crate::state::TopologyCursor::get(cursors.as_ref(), generation, &site.id),
                now_ms,
            );
            let list = match tokio::time::timeout(
                budget / 2,
                topology::read_history(client, &site.name, since, now_ms),
            )
            .await
            {
                Ok(Ok(h)) => Some(h),
                Ok(Err(e)) => {
                    tracing::debug!(code = %e.code, "reading the controller history; read again next time");
                    None
                }
                Err(_) => None,
            };
            let devices = site
                .devices
                .iter()
                .map(|d| (d.mac.clone(), d.uplink.switch_mac.clone()))
                .collect();
            let ports = ports::read_ports(client, &site.name, since, now_ms, &devices, end).await;
            let (history, cursor) = topology::combine(since, now_ms, list, ports);
            supported &= history.supported;
            let places = topology::places(site);
            let base = self.topology.base(generation, &site.id, at_ms);
            let (snapshot, macs) = topology::snapshot(base, &places, &inv.read_id, at_ms);
            let mut b = topology::batch(
                format!("{:016x}", rand::random::<u64>()),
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
            let held = topology::stale(&places, Some(&ports), at_ms);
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
                }),
            });
        }
        (out, supported)
    }

    /// Sends each batch; one core acknowledged moves its site's snapshot base and cursor.
    async fn send_topology(&mut self, core: &crate::core_client::CoreClient, batches: Vec<Batch>) {
        for Batch {
            topology: b,
            places,
            held,
            ports,
            cursor,
        } in batches
        {
            let body = match encode_json(&b) {
                Ok(b) => b,
                Err(e) => {
                    tracing::warn!("encoding the topology: {}", crate::diag::cap(e));
                    continue;
                }
            };
            match core.post_unifi_topology(body).await {
                Ok(TopologyAck { batch_id, .. }) if batch_id == b.batch_id => {
                    if let Some(at) = b.snapshot_ms {
                        self.topology
                            .acknowledged(&b.generation, &b.site, at, places, held, ports);
                    }
                    if let Some(to) = cursor {
                        let (generation, site) = (b.generation.clone(), b.site.clone());
                        if let Err(e) = self
                            .edge
                            .state
                            .update_async(move |s| {
                                crate::state::TopologyCursor::advance(
                                    &mut s.unifi_topology_cursor,
                                    &generation,
                                    &site,
                                    to,
                                );
                            })
                            .await
                        {
                            tracing::warn!("writing state.json: {}", crate::diag::cap_chain(&e));
                        }
                    }
                }
                Ok(_) => tracing::warn!("core acknowledged another topology batch; sending again later"),
                Err(e) => tracing::debug!("sending the topology: {e}"),
            }
        }
    }
}

/// One site's topology batch, and what core's acknowledgement of it moves: the snapshot base
/// (`places`, with the places `held` back as core keeps them) and the cursor.
struct Batch {
    topology: Topology,
    places: BTreeMap<String, topology::Place>,
    held: BTreeMap<String, Option<topology::Place>>,
    ports: HashMap<String, topology::PortSeen>,
    cursor: Option<crate::state::HistoryCursor>,
}

/// `fe80::/10`: a link's own, never one a read lists.
fn is_link_local(a: std::net::Ipv6Addr) -> bool {
    a.segments()[0] & 0xffc0 == 0xfe80
}

/// Gzip JSON of `v`.
fn encode_json<T: serde::Serialize>(v: &T) -> std::io::Result<Bytes> {
    let json = serde_json::to_vec(v).map_err(std::io::Error::other)?;
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&json)?;
    Ok(Bytes::from(gz.finish()?))
}

/// The NAT rules core hasn't acknowledged, in `state.json`.
/// `state.json`, and the controller the pass was started for ([`may_write`]).
struct StateStore<'a>(Arc<Edge>, ControllerConfig, &'a ControllerRequests);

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
        let now = confirmed_requests(&self.0, &self.1, None).await?;
        if now.nat != self.2.nat || now.nat_rules != self.2.nat_rules {
            return Err(ControllerError::new(
                code::UNCONFIRMED,
                "Core changed the redirect requests",
            ));
        }
        Ok(())
    }
}

/// Runs the worker. The webhook listener, when `edge.json` enables one, is its own task
/// ([`webhook::run`]).
pub async fn run(edge: Arc<Edge>, t: Timing) -> anyhow::Result<()> {
    Worker::new(edge, t).run().await
}
