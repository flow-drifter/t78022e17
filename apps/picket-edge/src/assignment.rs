//! The UniFi assignment an integrated edge applies (#729): fetched by the id the manifest names,
//! verified, stored, and used only while its lease holds.
//!
//! - **Fetch:** `assignments/<fp>/<id>.json`, at most [`MAX_ASSIGNMENT`] bytes; its BLAKE3 must
//!   be the id, and it must be for the edge's own site. It is stored as it came
//!   (`assignments/<id>.json`, 0600) and its lease recorded in `state.json`, then swapped in
//!   whole, so a start without core applies the same assignment under the same lease.
//! - **Lease:** a later manifest naming the same assignment with a new lease renews it without a
//!   fetch. A manifest naming another assignment replaces the held one once the new one is
//!   fetched, verified and stored ([`converge`]). Meanwhile the held one, its lease still
//!   holding, grants as it would have had the manifest come a fetch later, and only for the
//!   site and config it was confirmed under: a changed config (or a held one loaded at start)
//!   stops it at once. Its lease leaves `state.json` before the fetch and a failed fetch stops
//!   it, so neither a restart nor an error brings back what core superseded. A manifest with
//!   none, or a config without a site, drops it at once.
//! - **Use:** only for the site of the active config, while the clock is synchronised, no
//!   earlier than the read the lease rests on ([`MAX_SKEW_S`] aside) and before the lease's
//!   `expires_at`. Time only moves forward for a lease: the latest synchronised time it was
//!   judged at is kept ([`Assignments::usable`]) and stored in `state.json` when the lease ends
//!   and every [`FLOOR_EVERY`], so a clock set back, here or across a restart, never revives a
//!   lease that ended. A restart never renews a lease: the stored one keeps its end, and a
//!   manifest's older lease for the same assignment doesn't replace a newer one.
//!   `unifi_assignment` says why integrated access is refused: `missing`, `expired` or
//!   `unverifiable`.
//! - **Applied:** `have.assignment` names the assignment only while it grants under the active
//!   config and that config serves every profile it names: one that waits for its config, a
//!   held config or a failed download is never reported as applied.
//! - **Allows:** temporary allows are checked again whenever the assignment in use changes or
//!   stops granting (its lease ends, the clock can't be trusted).
//!
//! Profile selection from the assignment is the DNS path's ([`Assignments::usable`]).

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering::Relaxed};
use std::time::Duration;

use anyhow::{Result, anyhow};
use arc_swap::ArcSwapOption;
use tokio::sync::Notify;

use picket_api::edge_api::keys;
use picket_api::session::condition_kind::UNIFI_ASSIGNMENT;
use picket_api::unifi::{Assignment, AssignmentLease, MAX_MAX_AGE_S};

use crate::core_client::{CoreClient, ObjectReply};
use crate::edge::Edge;
use crate::fsutil::{self, WriteOpts};
use crate::paths::DataLayout;
use crate::state::State;

/// Most bytes of one assignment.
pub const MAX_ASSIGNMENT: u64 = 16 << 20;
/// How often the lease is checked against the clock.
pub const CHECK_EVERY: Duration = Duration::from_secs(15);
/// How far a synchronised clock may be behind the read a lease rests on (the read's time is the
/// reading edge's): further, and the lease is refused as unverifiable.
pub const MAX_SKEW_S: i64 = 60;
/// How often, at most, the time a lease was last judged at is stored while it grants: a restart
/// with a clock set back extends a lease by no more than this.
pub const FLOOR_EVERY: i64 = 15 * 60;

/// Why integrated access is refused (`unifi_assignment`'s key).
pub mod refusal {
    pub const MISSING: &str = "missing";
    pub const EXPIRED: &str = "expired";
    pub const UNVERIFIABLE: &str = "unverifiable";
}

/// An assignment with its lease.
#[derive(Debug)]
pub struct Held {
    pub lease: AssignmentLease,
    pub assignment: Arc<Assignment>,
    /// The active config's id (`config_version`) when the manifest last named this assignment:
    /// `None` for one loaded at start. A replacement is fetched with this one still granting
    /// only under that config.
    pub config: Option<String>,
}

/// The assignment held now.
#[derive(Default)]
pub struct Assignments {
    held: ArcSwapOption<Held>,
    /// Wakes the lease check.
    pub changed: Notify,
    /// The latest synchronised time (Unix seconds) a lease was judged at, here or by an earlier
    /// run: a lease ends by it, whatever the clock says later.
    floor: AtomicI64,
}

impl Assignments {
    /// From what the last run stored (verified), or none.
    pub fn load(layout: &DataLayout, state: &State) -> Arc<Self> {
        let s = Arc::new(Self::default());
        s.floor.store(state.unifi_clock_floor.unwrap_or(0), Relaxed);
        if let Some(lease) = state.unifi_assignment.as_ref().filter(|l| lease_ok(l))
            && let Some(bytes) = load_file(layout, &lease.id)
        {
            match serde_json::from_slice::<Assignment>(&bytes) {
                Ok(a) => s.held.store(Some(Arc::new(Held {
                    lease: lease.clone(),
                    assignment: Arc::new(a),
                    config: None,
                }))),
                Err(e) => tracing::warn!(
                    "the stored UniFi assignment doesn't parse: {}",
                    crate::diag::cap(e)
                ),
            }
        }
        s
    }

    pub fn held(&self) -> Option<Arc<Held>> {
        self.held.load_full()
    }

    /// The assignment if it may grant access now: one for `site` (the active config's), the
    /// clock synchronised (`synced`), `now` (Unix seconds) not before its read and, by the
    /// latest synchronised time seen, before its lease ends. Otherwise why not ([`refusal`]).
    /// On the query path: nothing allocated, no lock.
    pub fn usable(&self, site: Option<&str>, synced: bool, now: i64) -> Result<Arc<Held>, &'static str> {
        let h = self.held().ok_or(refusal::MISSING)?;
        if site != Some(h.assignment.site.as_str()) {
            return Err(refusal::MISSING);
        }
        if !synced || now.saturating_add(MAX_SKEW_S) < h.lease.observed_at {
            return Err(refusal::UNVERIFIABLE);
        }
        if self.observe(now) >= h.lease.expires_at {
            return Err(refusal::EXPIRED);
        }
        Ok(h)
    }

    /// Notes synchronised time `now`: the latest one seen, never less than what was stored.
    fn observe(&self, now: i64) -> i64 {
        let f = self.floor.load(Relaxed);
        if now > f {
            // Once a second or so: a store, not a write per query.
            self.floor.fetch_max(now, Relaxed);
            now
        } else {
            f
        }
    }

    /// The latest synchronised time a lease was judged at.
    pub fn floor(&self) -> i64 {
        self.floor.load(Relaxed)
    }

    fn store(&self, h: Option<Held>) {
        self.held.store(h.map(Arc::new));
        self.changed.notify_one();
    }
}

/// A lease the edge can hold: an id, and an end after its read no later than the longest
/// lifetime core grants.
pub fn lease_ok(l: &AssignmentLease) -> bool {
    picket_api::ids::is_object_id(&l.id)
        && l.expires_at > l.observed_at
        && l.expires_at.saturating_sub(l.observed_at) <= i64::try_from(MAX_MAX_AGE_S).unwrap_or(i64::MAX)
}

/// `assignments/` under the data directory.
pub fn dir(layout: &DataLayout) -> std::path::PathBuf {
    layout.root.join("assignments")
}

fn load_file(layout: &DataLayout, id: &str) -> Option<Vec<u8>> {
    if !picket_api::ids::is_object_id(id) {
        return None;
    }
    let b = fsutil::read_nofollow_bounded(&dir(layout).join(format!("{id}.json")), MAX_ASSIGNMENT).ok()?;
    (picket_api::ids::object_id(&b) == id).then_some(b)
}

/// Deletes stored assignments other than `keep`.
fn prune(layout: &DataLayout, keep: Option<&str>) {
    let Ok(rd) = std::fs::read_dir(dir(layout)) else {
        return;
    };
    for e in rd.flatten() {
        let name = e.file_name();
        let name = name.to_string_lossy();
        if keep.is_some_and(|k| name == format!("{k}.json")) {
            continue;
        }
        #[expect(clippy::let_underscore_must_use, reason = "best-effort cleanup")]
        let _ = std::fs::remove_file(e.path());
    }
}

/// Parses `bytes` as assignment `id` for `site`.
pub fn verify(bytes: &[u8], id: &str, site: &str) -> Result<Assignment> {
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_ASSIGNMENT {
        return Err(anyhow!("the assignment is over {MAX_ASSIGNMENT} bytes"));
    }
    if picket_api::ids::object_id(bytes) != id {
        return Err(anyhow!("the assignment isn't the one the manifest names"));
    }
    let a: Assignment = serde_json::from_slice(bytes).map_err(|e| {
        anyhow!(
            "the assignment doesn't parse: {}",
            crate::convergence::json_error(&e)
        )
    })?;
    if a.site != site {
        return Err(anyhow!("the assignment is for another site"));
    }
    Ok(a)
}

/// Drops the held assignment (and what is stored of it).
async fn drop_held(edge: &Edge) -> Result<()> {
    if edge.assignment.held().is_none() && edge.state.get().unifi_assignment.is_none() {
        return Ok(());
    }
    edge.assignment.store(None);
    edge.state.update_async(|s| s.unifi_assignment = None).await?;
    let layout = edge.layout.clone();
    tokio::task::spawn_blocking(move || prune(&layout, None)).await?;
    Ok(())
}

/// Brings the held assignment to what the manifest names. `site`: the edge's site when it is
/// integrated. Called on every convergence round; does nothing when they agree already.
///
/// Another assignment is fetched, verified and stored before it replaces the held one in a
/// single swap, so queries see one or the other, never neither. Meanwhile the held one keeps
/// granting only if its lease still holds for `site` under the config it was last confirmed
/// with: one paired with an earlier config (a config that changed with the assignment may be
/// incompatible with it) stops at once. Its lease is taken out of `state.json` before the
/// fetch, so a restart meanwhile doesn't bring the superseded one back; a fetch that fails
/// stops it too.
pub async fn converge(
    edge: &Edge,
    client: &CoreClient,
    lease: Option<&AssignmentLease>,
    site: Option<&str>,
) -> Result<()> {
    let (Some(site), Some(lease)) = (site, lease) else {
        return drop_held(edge).await;
    };
    if !lease_ok(lease) {
        drop_held(edge).await?;
        return Err(anyhow!(
            "the manifest's assignment lease isn't one the edge can hold"
        ));
    }
    let config = edge.active().config_version.clone();
    let held = edge.assignment.held();
    if let Some(h) = &held
        && h.lease.id == lease.id
        && h.assignment.site == site
    {
        // A lease older than the one held (a manifest replayed, or core's clock set back) never
        // replaces it: the held one keeps its end.
        if lease.observed_at < h.lease.observed_at {
            return Err(anyhow!("the manifest's lease is older than the one held"));
        }
        if h.lease != *lease {
            let l = lease.clone();
            let floor = edge.assignment.floor();
            edge.state
                .update_async(move |s| {
                    s.unifi_assignment = Some(l);
                    s.unifi_clock_floor = Some(floor);
                })
                .await?;
        }
        if h.lease != *lease || h.config != config {
            edge.assignment.store(Some(Held {
                lease: lease.clone(),
                assignment: Arc::clone(&h.assignment),
                config,
            }));
        }
        return Ok(());
    }
    // Another assignment. The held one bridges the fetch only for this site and config.
    if held.is_some_and(|h| h.assignment.site != site || h.config != config) {
        edge.assignment.store(None);
    }
    if edge.state.get().unifi_assignment.is_some() {
        edge.state.update_async(|s| s.unifi_assignment = None).await?;
    }
    match stage(edge, client, lease, site).await {
        Ok(a) => {
            edge.assignment.store(Some(Held {
                lease: lease.clone(),
                assignment: Arc::new(a),
                config,
            }));
            Ok(())
        }
        Err(e) => {
            if edge.assignment.held().is_some() {
                edge.assignment.store(None);
            }
            Err(e)
        }
    }
}

/// Fetches and verifies assignment `lease.id` for `site`, then stores it with its lease: what a
/// restart applies from then on.
async fn stage(edge: &Edge, client: &CoreClient, lease: &AssignmentLease, site: &str) -> Result<Assignment> {
    let key = keys::assignment(&edge.identity.fp_path(), &lease.id);
    let bytes = match client.get_object(&key, None, MAX_ASSIGNMENT).await {
        Ok(ObjectReply::Body { bytes, .. }) => bytes,
        Ok(ObjectReply::NotModified) => return Err(anyhow!("core answered 304 to a fetch without an ETag")),
        Err(e) => return Err(anyhow!("fetching the assignment: {e}")),
    };
    let a = verify(&bytes, &lease.id, site)?;
    let layout = edge.layout.clone();
    let id = lease.id.clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let d = dir(&layout);
        fsutil::create_dir_all_mode(&d, 0o700)?;
        fsutil::atomic_write(&d.join(format!("{id}.json")), &bytes, WriteOpts::mode(0o600))?;
        Ok(())
    })
    .await??;
    let l = lease.clone();
    let floor = edge.assignment.floor();
    edge.state
        .update_async(move |s| {
            s.unifi_assignment = Some(l);
            s.unifi_clock_floor = Some(floor);
        })
        .await?;
    let layout = edge.layout.clone();
    let keep = lease.id.clone();
    tokio::task::spawn_blocking(move || prune(&layout, Some(&keep))).await?;
    Ok(a)
}

/// [`converge`], then the temporary allows again when the assignment in use changed: another
/// one may take a profile away from a device, and none takes them all.
pub async fn converge_and_recheck(
    edge: &Edge,
    client: &CoreClient,
    lease: Option<&AssignmentLease>,
    site: Option<&str>,
) -> Result<()> {
    let before = in_use(edge);
    let r = converge(edge, client, lease, site).await;
    if in_use(edge) != before {
        edge.bypass.recheck_all(edge).await;
    }
    r
}

/// The assignment granting now (its id), as [`have`] without the profile check.
fn in_use(edge: &Edge) -> Option<String> {
    edge.assignment
        .usable(active_site(edge).as_deref(), edge.clock.synced(), now())
        .ok()
        .map(|h| h.lease.id.clone())
}

/// The active config's UniFi site: the edge is integrated when it names one.
pub fn active_site(edge: &Edge) -> Option<String> {
    edge.active()
        .config
        .as_ref()
        .and_then(|c| c.policy.unifi.site.clone())
}

/// Whether the active config makes this edge integrated (names its site).
pub fn integrated(edge: &Edge) -> bool {
    active_site(edge).is_some()
}

/// Holds or clears `unifi_assignment` for the state now; true while the assignment grants.
pub fn check(edge: &Edge) -> bool {
    let keys = [refusal::MISSING, refusal::EXPIRED, refusal::UNVERIFIABLE];
    let site = active_site(edge);
    let state = site
        .as_deref()
        .map(|s| edge.assignment.usable(Some(s), edge.clock.synced(), now()));
    let why = state.as_ref().and_then(|r| r.as_ref().err().copied());
    // Conflicts the assignment in use no longer has (or all, with none in use) clear.
    crate::dns::assigned::sweep_conflicts(
        edge,
        state
            .as_ref()
            .and_then(|r| r.as_ref().ok())
            .map(|h| &*h.assignment),
    );
    for k in keys {
        if Some(k) != why {
            edge.conditions.clear(UNIFI_ASSIGNMENT, Some(k));
        }
    }
    if let Some(k) = why {
        let h = edge.assignment.held();
        edge.conditions.set(
            UNIFI_ASSIGNMENT,
            Some(k),
            Some(serde_json::json!({
                "assignment": h.as_ref().map(|h| h.lease.id.clone()),
                "expires_at": h.as_ref().map(|h| h.lease.expires_at),
            })),
        );
    }
    matches!(state, Some(Ok(_)))
}

/// `have.assignment`: the assignment the edge applies now. Only one that grants under the
/// active config, and only once that config serves every profile it names: an assignment that
/// waits for its config isn't applied yet.
pub fn have(edge: &Edge) -> Option<String> {
    let active = edge.active();
    let site = active.config.as_ref()?.policy.unifi.site.as_deref()?;
    let rt = active.dns.as_ref()?;
    let h = edge
        .assignment
        .usable(Some(site), edge.clock.synced(), now())
        .ok()?;
    let a = &h.assignment;
    let served = a
        .networks
        .iter()
        .flat_map(|n| n.profile.iter().chain(&n.additional))
        .chain(a.clients.iter().flat_map(|c| &c.profiles))
        .chain(a.devices.iter().flat_map(|d| &d.profiles))
        .all(|p| rt.profile(p).is_some());
    served.then(|| h.lease.id.clone())
}

fn now() -> i64 {
    jiff::Timestamp::now().as_second()
}

/// Keeps `unifi_assignment` current: on every change, clock change, when the lease ends and
/// every [`CHECK_EVERY`]. An assignment that stops granting while held (its lease ended, the
/// clock can't be trusted, its site is no longer the active one) has its temporary allows
/// checked again; a change of the assignment itself is [`converge_and_recheck`]'s. The time it
/// was judged at is stored when the lease ends and every [`FLOOR_EVERY`].
pub async fn run(edge: Arc<Edge>) -> Result<()> {
    let mut clock = edge.clock.subscribe();
    let mut seen: Option<(String, bool)> = None;
    let mut stored = edge.state.get().unifi_clock_floor.unwrap_or(0);
    loop {
        let grants = check(&edge);
        let held = edge.assignment.held();
        let now_seen = held.as_ref().map(|h| (h.lease.id.clone(), grants));
        if let (Some((was, true)), Some((id, false))) = (&seen, &now_seen)
            && was == id
        {
            edge.bypass.recheck_all(&edge).await;
        }
        seen = now_seen;
        let floor = edge.assignment.floor();
        let ended = held.as_ref().is_some_and(|h| floor >= h.lease.expires_at);
        if held.is_some() && floor > stored && (ended || floor - stored >= FLOOR_EVERY) {
            match edge
                .state
                .update_async(move |s| {
                    s.unifi_clock_floor = Some(floor.max(s.unifi_clock_floor.unwrap_or(0)))
                })
                .await
            {
                Ok(()) => stored = floor,
                Err(e) => tracing::warn!("writing state.json: {}", crate::diag::cap_chain(&e)),
            }
        }
        // Wake when the lease ends, not up to a check later.
        let wait = held
            .filter(|_| grants)
            .and_then(|h| u64::try_from(h.lease.expires_at.saturating_sub(now())).ok())
            .map_or(CHECK_EVERY, |s| CHECK_EVERY.min(Duration::from_secs(s)));
        tokio::select! {
            () = edge.assignment.changed.notified() => {}
            r = clock.changed() => { if r.is_err() { tokio::time::sleep(CHECK_EVERY).await; } }
            () = tokio::time::sleep(wait) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lease(id: &str, expires_at: i64) -> AssignmentLease {
        AssignmentLease {
            id: id.into(),
            observed_at: expires_at - 3600,
            expires_at,
        }
    }

    fn held(id: &str, site: &str, observed_at: i64, expires_at: i64) -> Option<Held> {
        Some(Held {
            lease: AssignmentLease {
                id: id.into(),
                observed_at,
                expires_at,
            },
            assignment: Arc::new(Assignment {
                site: site.into(),
                ..Default::default()
            }),
            config: None,
        })
    }

    #[test]
    fn an_assignment_grants_only_while_its_lease_holds_on_a_synced_clock() {
        let a = Assignments::default();
        let s1 = Some("s1");
        assert_eq!(a.usable(s1, true, 100).unwrap_err(), refusal::MISSING);
        a.store(held(&"a".repeat(64), "s1", 0, 1000));
        assert!(a.usable(s1, true, 999).is_ok());
        assert_eq!(a.usable(s1, false, 999).unwrap_err(), refusal::UNVERIFIABLE);
        // Only for the active config's site.
        assert_eq!(a.usable(Some("s2"), true, 999).unwrap_err(), refusal::MISSING);
        assert_eq!(a.usable(None, true, 999).unwrap_err(), refusal::MISSING);
        assert_eq!(a.usable(s1, true, 1000).unwrap_err(), refusal::EXPIRED);
    }

    /// A lease ends by the latest synchronised time seen: a clock set back, before or after a
    /// restart, doesn't revive it, and a clock behind the read the lease rests on can't grant.
    #[test]
    fn time_only_moves_forward_for_a_lease() {
        let a = Assignments::default();
        let s1 = Some("s1");
        a.store(held(&"a".repeat(64), "s1", 500, 1000));
        assert!(a.usable(s1, true, 900).is_ok());
        assert_eq!(a.usable(s1, true, 1000).unwrap_err(), refusal::EXPIRED);
        assert_eq!(
            a.usable(s1, true, 900).unwrap_err(),
            refusal::EXPIRED,
            "a clock set back doesn't revive it"
        );
        assert_eq!(a.floor(), 1000);
        // Before its read (past the skew allowed): unverifiable.
        let b = Assignments::default();
        b.store(held(&"a".repeat(64), "s1", 500, 1000));
        assert!(b.usable(s1, true, 500 - MAX_SKEW_S).is_ok());
        assert_eq!(
            b.usable(s1, true, 499 - MAX_SKEW_S).unwrap_err(),
            refusal::UNVERIFIABLE
        );
        // An unsynchronised clock moves nothing.
        assert_eq!(b.usable(s1, false, 5000).unwrap_err(), refusal::UNVERIFIABLE);
        assert!(b.usable(s1, true, 600).is_ok());
        // After a restart, from what was stored.
        let tmp = tempfile::tempdir().unwrap();
        let layout = DataLayout::new(tmp.path());
        let state = State {
            unifi_clock_floor: Some(1000),
            ..Default::default()
        };
        let c = Assignments::load(&layout, &state);
        c.store(held(&"a".repeat(64), "s1", 500, 1000));
        assert_eq!(c.usable(s1, true, 900).unwrap_err(), refusal::EXPIRED);
        // A later lease from a later read grants again.
        c.store(held(&"a".repeat(64), "s1", 990, 2000));
        assert!(c.usable(s1, true, 1001).is_ok());
    }

    #[test]
    fn leases_are_bounded() {
        let id = "b".repeat(64);
        assert!(lease_ok(&lease(&id, 10_000)));
        assert!(!lease_ok(&AssignmentLease {
            id: id.clone(),
            observed_at: 10,
            expires_at: 10,
        }));
        assert!(!lease_ok(&AssignmentLease {
            id: id.clone(),
            observed_at: 0,
            expires_at: i64::try_from(MAX_MAX_AGE_S).unwrap() + 1,
        }));
        assert!(!lease_ok(&lease("../x", 10_000)));
    }

    #[test]
    fn stored_assignments_reload_verified_and_keep_their_lease() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = DataLayout::new(tmp.path());
        let a = Assignment {
            site: "s1".into(),
            ..Default::default()
        };
        let bytes = serde_json::to_vec(&a).unwrap();
        let id = picket_api::ids::object_id(&bytes);
        assert!(verify(&bytes, &id, "s1").is_ok());
        assert!(verify(&bytes, &id, "s2").is_err(), "another site's");
        assert!(
            verify(&bytes, &"0".repeat(64), "s1").is_err(),
            "not the one named"
        );
        std::fs::create_dir_all(dir(&layout)).unwrap();
        std::fs::write(dir(&layout).join(format!("{id}.json")), &bytes).unwrap();
        let state = State {
            unifi_assignment: Some(lease(&id, 5000)),
            ..Default::default()
        };
        let held = Assignments::load(&layout, &state).held().unwrap();
        assert_eq!(held.lease.expires_at, 5000, "a restart never renews the lease");
        assert_eq!(held.assignment.site, "s1");
        std::fs::write(dir(&layout).join(format!("{id}.json")), b"{}").unwrap();
        assert!(
            Assignments::load(&layout, &state).held().is_none(),
            "a changed file isn't used"
        );
    }
}
