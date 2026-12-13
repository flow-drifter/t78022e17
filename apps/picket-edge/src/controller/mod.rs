//! The designated edge's UniFi controller worker (#729).
//!
//! The edge whose config carries `unifi.controller` holds the controller's API key (resolved
//! from its secrets envelope, never stored elsewhere) and is the only one that talks to the
//! controller. One task makes every request, reads and core's writes alike, one at a time,
//! across all sites; nothing on the DNS path waits on it.
//!
//! - **Reads** ([`read`]): on start, after each core (re)connect, every `refresh_s` (5 minutes
//!   by default), on core's `controller_refresh` request, on a webhook hint ([`webhook`]), and
//!   shortly after the neighbour table shows an address for a MAC the last read didn't know.
//!   Hints are coalesced: a read starts no sooner than [`Timing::coalesce`] after the hint and
//!   [`Timing::min_gap`] after the last read. A failed read is retried after about ten seconds,
//!   backing off to `refresh_s`; a MAC still unknown after a read is retried once.
//! - **Inventory** goes to core whole (`POST /v1/unifi/inventory`, gzip JSON) over the edge's
//!   own session client, complete or not: core builds assignments only from complete reads, and
//!   takes an incomplete one for status. `applied.controller_refresh` names a refresh request once
//!   a read it started was sent.
//! - **Writes** ([`write`]) are made once each, in manifest order, and reported in
//!   `applied.controller_writes` until the manifest drops them. A write is marked as started in
//!   `state.json` before its request goes out: one the edge stopped during is reported
//!   `interrupted`, never sent again.
//! - **NAT** ([`nat`]): core's port-53 redirect intents (`requests.controller_nat`) are desired
//!   state. A pass runs after each complete read, when the intents change, and soon again after
//!   a failure; each intent's result goes to `applied.controller_nat`. Rules Picket owns are
//!   kept in `state.json` (`unifi_nat`); one whose key no manifest lists any more is removed,
//!   but only once a manifest whose intents all parsed has been seen.
//! - **Conditions:** `unifi_controller`, keyed by the last read's error code, until a complete
//!   read; `unifi_nat`, keyed by each NAT state that needs attention.

pub mod client;
pub mod nat;
pub mod read;
pub mod webhook;
pub mod write;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::time::Duration;

use arc_swap::ArcSwap;
use bytes::Bytes;
use tokio::sync::{Notify, broadcast};
use tokio::time::Instant;

use picket_api::session::condition_kind::{UNIFI_CONTROLLER, UNIFI_NAT};
use picket_api::time::Timestamp;
use picket_api::unifi::{
    ControllerConfig, ControllerError, ControllerWrite, Inventory, MAX_CONTROLLER_WRITES,
    MAX_INVENTORY_BYTES, RETRY_S, Role, WriteResult, WriteState,
};
use picket_api::unifi_nat::{NatIntent, NatResult, NatState};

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
    /// The NAT intents, each that parsed.
    pub nat: Vec<NatIntent>,
    /// Every NAT intent parsed, within its bound: only then may a key's absence decommission
    /// the rule Picket owns under it.
    pub nat_complete: bool,
}

/// What the convergence loop and the webhook share with the worker.
#[derive(Default)]
pub struct Controller {
    requests: ArcSwap<ControllerRequests>,
    /// Set by core's latest manifest at least once: until then nothing is pruned from
    /// `applied.controller_writes`.
    requests_known: AtomicBool,
    hinted: AtomicBool,
    wake: Notify,
}

impl Controller {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// The requests of the latest manifest (the convergence loop, on each fetch).
    pub fn set_requests(&self, r: ControllerRequests) {
        let first = !self.requests_known.swap(true, SeqCst);
        if first || **self.requests.load() != r {
            self.requests.store(Arc::new(r));
            self.wake.notify_one();
        }
    }

    pub fn requests(&self) -> Arc<ControllerRequests> {
        self.requests.load_full()
    }

    /// A hint that the controller changed (a webhook): read soon.
    pub fn hint(&self) {
        self.hinted.store(true, SeqCst);
        self.wake.notify_one();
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

/// Gzip JSON of the inventory, within core's bound: one over it goes without its sites,
/// incomplete and `truncated`.
pub fn encode(inv: &Inventory) -> std::io::Result<Bytes> {
    let mut json = serde_json::to_vec(inv).map_err(std::io::Error::other)?;
    if json.len() > MAX_INVENTORY_BYTES {
        let mut small = inv.clone();
        small.sites.clear();
        small.complete = false;
        small.error = Some(ControllerError::new(
            code::TRUNCATED,
            format!("the read is over {MAX_INVENTORY_BYTES} bytes"),
        ));
        json = serde_json::to_vec(&small).map_err(std::io::Error::other)?;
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
    known_macs: HashSet<String>,
    /// MACs the neighbour table showed that the last read didn't know.
    pending_macs: BTreeSet<String>,
    retried_macs: HashSet<String>,
    /// The `controller_refresh` request a read is owed to.
    refresh: Option<String>,
    /// The `unifi_controller` keys held.
    held: BTreeSet<String>,
    session_since: Option<Timestamp>,
    neighbours: broadcast::Receiver<NeighbourEvent>,
    /// When the next NAT pass is due, the intents the last one served, and its retry delay.
    nat_due: Option<Instant>,
    nat_seen: Option<Vec<NatIntent>>,
    nat_backoff: Duration,
    /// The `unifi_nat` keys held.
    nat_held: BTreeSet<String>,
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
            known_macs: HashSet::new(),
            pending_macs: BTreeSet::new(),
            retried_macs: HashSet::new(),
            refresh: None,
            held: BTreeSet::new(),
            session_since: None,
            neighbours,
            nat_due: None,
            nat_seen: None,
            nat_backoff: t.retry,
            nat_held: BTreeSet::new(),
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
        if self.client.is_none() {
            return;
        }
        match ev {
            Ok(NeighbourEvent::Gained { mac, .. }) => {
                let m = format_mac(&mac);
                if self.last.is_some()
                    && !self.known_macs.contains(&m)
                    && self.pending_macs.len() < MAX_PENDING_MACS
                {
                    self.pending_macs.insert(m);
                    self.soon();
                }
            }
            Ok(NeighbourEvent::Lost { .. }) => {}
            Err(broadcast::error::RecvError::Lagged(_)) => self.soon(),
            Err(broadcast::error::RecvError::Closed) => {
                self.neighbours = self.edge.neighbours.subscribe();
            }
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
        let key = held.values.get(name).ok_or_else(|| {
            ControllerError::new(code::NO_SECRET, "the API key's secret has no value on this edge")
        })?;
        let hash = blake3::hash(key.as_bytes());
        if self.built.as_ref().is_some_and(|(c, h)| *c == cfg && *h == hash) {
            return Ok(());
        }
        self.client = None;
        self.last = None;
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
        if let Err(e) = self.sync_client(cfg) {
            self.client = None;
            self.built = None;
            self.set_condition(Some(&e));
            return;
        }
        if !designated {
            self.set_condition(None);
            // Rules Picket still owns can't be removed without the controller: say so.
            let owned = self.edge.state.get().unifi_nat.clone();
            let pending: BTreeMap<String, NatResult> = owned
                .into_iter()
                .map(|(k, o)| {
                    let r = NatResult {
                        state: NatState::CleanupPending,
                        rule_id: o.rule_id,
                        error: Some(ControllerError::new(
                            code::NOT_FOUND,
                            "this edge no longer reaches the controller",
                        )),
                        ..Default::default()
                    };
                    (k, r)
                })
                .collect();
            self.set_nat_condition(&pending);
            return;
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
        if self.nat_seen.as_ref() != Some(&req.nat) {
            self.nat_due = Some(Instant::now());
        }
        if self.nat_due.is_some_and(|n| Instant::now() >= n) {
            self.nat_pass(&req).await;
        }
        self.prune(&req).await;
    }

    /// One pass over core's NAT intents and the rules Picket owns ([`nat`]).
    async fn nat_pass(&mut self, req: &ControllerRequests) {
        let st = self.edge.state.get();
        if req.nat.is_empty() && st.unifi_nat.is_empty() && st.applied.controller_nat.is_empty() {
            self.nat_seen = Some(Vec::new());
            self.nat_due = None;
            self.set_nat_condition(&BTreeMap::new());
            return;
        }
        let (Some(client), Some((cfg, _))) = (self.client.clone(), self.built.clone()) else {
            return;
        };
        // The role and the sites' path names come from a complete read (one is due on start).
        let Some(last) = self.last.clone() else {
            self.soon();
            self.nat_due = None;
            return;
        };
        let ctx = nat::Context {
            sites: last
                .sites
                .iter()
                .map(|s| (s.id.clone(), s.name.clone()))
                .collect(),
            writes: cfg.writes,
            role: last.capabilities.role,
            now: jiff::Timestamp::now().as_second(),
        };
        let decommission = self.edge.controller.requests_known.load(SeqCst) && req.nat_complete;
        let store = StateStore(Arc::clone(&self.edge));
        let out = nat::reconcile(
            &client,
            &ctx,
            &req.nat,
            st.unifi_nat.clone(),
            decommission,
            &store,
        )
        .await;
        self.set_nat_condition(&out.results);
        let results = out.results;
        if let Err(e) = self
            .edge
            .state
            .update_async(move |s| s.applied.controller_nat = results)
            .await
        {
            tracing::warn!("writing state.json: {}", crate::diag::cap_chain(&e));
        }
        self.nat_seen = Some(req.nat.clone());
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

    /// `unifi_nat`, keyed by each state that needs attention, naming its keys.
    fn set_nat_condition(&mut self, results: &BTreeMap<String, NatResult>) {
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

    /// Makes the manifest's writes not yet acted on.
    async fn writes(&mut self, req: &ControllerRequests) {
        let Some(client) = self.client.clone() else { return };
        let Some((cfg, _)) = self.built.clone() else {
            return;
        };
        let mut wrote = false;
        for w in req.writes.iter().take(MAX_CONTROLLER_WRITES) {
            let st = self.edge.state.get();
            if st.applied.controller_writes.contains_key(&w.id) || st.unifi_writes_started.contains(&w.id) {
                continue;
            }
            // Gates first, with nothing sent: Picket's switch, then the key's role.
            let gate = if !cfg.writes {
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
                    Some(l) if l.capabilities.role != Role::Admin => Some(ControllerError::new(
                        code::READ_ONLY,
                        "the API key's role doesn't permit writes",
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
                    match write::apply(&client, &name, w).await {
                        Ok(d) if d.verified => result(WriteState::Verified, None, d.created),
                        Ok(d) => result(
                            WriteState::Accepted,
                            Some(ControllerError::new(
                                code::MISMATCH,
                                "the read-back doesn't show it yet",
                            )),
                            d.created,
                        ),
                        Err(e) => failed(e),
                    }
                }
            };
            let id = w.id.clone();
            if let Err(e) = self
                .edge
                .state
                .update_async(move |s| {
                    s.unifi_writes_started.retain(|x| *x != id);
                    s.applied.controller_writes.insert(id, res);
                })
                .await
            {
                tracing::warn!("writing state.json: {}", crate::diag::cap_chain(&e));
            }
        }
        if wrote {
            // Core sees the change in the next inventory, not only in `applied`.
            self.soon();
        }
    }

    /// Drops results of writes the manifest no longer carries.
    async fn prune(&self, req: &ControllerRequests) {
        if !self.edge.controller.requests_known.load(SeqCst) {
            return;
        }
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
            if r.state != WriteState::Accepted {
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
        let inv = match tokio::time::timeout(self.t.read_deadline, read::read(&client, &cfg, read_id.clone()))
            .await
        {
            Ok(inv) => inv,
            Err(_) => Inventory {
                read_id,
                started_at: Timestamp::now(),
                observed_at: Timestamp::now(),
                error: Some(ControllerError::new(code::TIMEOUT, "the read took too long")),
                ..Default::default()
            },
        };
        self.set_condition(inv.error.as_ref());
        if inv.complete {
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
            self.reverify(&inv).await;
            self.last = Some(Arc::new(inv.clone()));
        }
        let sent = match encode(&inv) {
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
}

/// The owned NAT rules in `state.json`.
struct StateStore(Arc<Edge>);

#[async_trait::async_trait]
impl nat::Store for StateStore {
    async fn save(&self, owned: &BTreeMap<String, nat::Owned>) -> Result<(), String> {
        let owned = owned.clone();
        self.0
            .state
            .update_async(move |s| s.unifi_nat = owned)
            .await
            .map_err(|e| crate::diag::cap_chain(&e))
    }
}

/// Runs the worker. The webhook listener, when `edge.json` enables one, is its own task
/// ([`webhook::run`]).
pub async fn run(edge: Arc<Edge>, t: Timing) -> anyhow::Result<()> {
    Worker::new(edge, t).run().await
}
