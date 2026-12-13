//! The UniFi assignment an integrated edge applies (#729): fetched by the id the manifest names,
//! verified, stored, and used only while its lease holds.
//!
//! - **Fetch:** `assignments/<fp>/<id>.json`, at most [`MAX_ASSIGNMENT`] bytes; its BLAKE3 must
//!   be the id, and it must be for the edge's own site. It is stored as it came
//!   (`assignments/<id>.json`, 0600) and its lease recorded in `state.json`, then swapped in
//!   whole, so a start without core applies the same assignment under the same lease.
//! - **Lease:** a later manifest naming the same assignment with a new lease renews it without a
//!   fetch. A manifest naming another assignment stops the held one at once: what core built
//!   since may take access away, so the edge refuses until the new one is in. A manifest with
//!   none, or a config without a site, drops it.
//! - **Use:** only while the clock is synchronised and before the lease's `expires_at`. A restart
//!   never renews a lease: the stored one keeps its end. `unifi_assignment` says why integrated
//!   access is refused: `missing`, `expired` or `unverifiable`.
//!
//! Profile selection from the assignment is the DNS path's ([`Assignments::usable`]).

use std::sync::Arc;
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
}

/// The assignment held now.
#[derive(Default)]
pub struct Assignments {
    held: ArcSwapOption<Held>,
    /// Wakes the lease check.
    pub changed: Notify,
}

impl Assignments {
    /// From what the last run stored (verified), or none.
    pub fn load(layout: &DataLayout, state: &State) -> Arc<Self> {
        let s = Arc::new(Self::default());
        if let Some(lease) = state.unifi_assignment.as_ref().filter(|l| lease_ok(l))
            && let Some(bytes) = load_file(layout, &lease.id)
        {
            match serde_json::from_slice::<Assignment>(&bytes) {
                Ok(a) => s.held.store(Some(Arc::new(Held {
                    lease: lease.clone(),
                    assignment: Arc::new(a),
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

    /// The assignment if it may grant access now: the clock synchronised (`synced`) and `now`
    /// (Unix seconds) before its lease ends. Otherwise why not ([`refusal`]).
    pub fn usable(&self, synced: bool, now: i64) -> Result<Arc<Held>, &'static str> {
        let h = self.held().ok_or(refusal::MISSING)?;
        if !synced {
            return Err(refusal::UNVERIFIABLE);
        }
        if now >= h.lease.expires_at {
            return Err(refusal::EXPIRED);
        }
        Ok(h)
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
    if let Some(h) = edge.assignment.held()
        && h.lease.id == lease.id
        && h.assignment.site == site
    {
        if h.lease != *lease {
            let l = lease.clone();
            edge.state
                .update_async(move |s| s.unifi_assignment = Some(l))
                .await?;
            edge.assignment.store(Some(Held {
                lease: lease.clone(),
                assignment: Arc::clone(&h.assignment),
            }));
        }
        return Ok(());
    }
    // Another assignment: the held one stops granting now, after a restart too.
    if edge.assignment.held().is_some() {
        edge.assignment.store(None);
    }
    if edge.state.get().unifi_assignment.is_some() {
        edge.state.update_async(|s| s.unifi_assignment = None).await?;
    }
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
    edge.state
        .update_async(move |s| s.unifi_assignment = Some(l))
        .await?;
    let layout = edge.layout.clone();
    let keep = lease.id.clone();
    tokio::task::spawn_blocking(move || prune(&layout, Some(&keep))).await?;
    edge.assignment.store(Some(Held {
        lease: lease.clone(),
        assignment: Arc::new(a),
    }));
    // Another assignment may take a profile away from a device: its temporary allows are
    // checked again under it.
    edge.bypass.recheck_all(edge).await;
    Ok(())
}

/// Whether the active config makes this edge integrated (names its site).
pub fn integrated(edge: &Edge) -> bool {
    edge.active()
        .config
        .as_ref()
        .is_some_and(|c| c.policy.unifi.site.is_some())
}

/// Holds or clears `unifi_assignment` for the state now.
pub fn check(edge: &Edge) {
    let keys = [refusal::MISSING, refusal::EXPIRED, refusal::UNVERIFIABLE];
    let state = integrated(edge).then(|| edge.assignment.usable(edge.clock.synced(), now()));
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
}

/// `have.assignment`: the assignment the edge applies now.
pub fn have(edge: &Edge) -> Option<String> {
    edge.assignment
        .usable(edge.clock.synced(), now())
        .ok()
        .map(|h| h.lease.id.clone())
}

fn now() -> i64 {
    jiff::Timestamp::now().as_second()
}

/// Keeps `unifi_assignment` current: on every change, clock change and every [`CHECK_EVERY`].
pub async fn run(edge: Arc<Edge>) -> Result<()> {
    let mut clock = edge.clock.subscribe();
    loop {
        check(&edge);
        tokio::select! {
            () = edge.assignment.changed.notified() => {}
            r = clock.changed() => { if r.is_err() { tokio::time::sleep(CHECK_EVERY).await; } }
            () = tokio::time::sleep(CHECK_EVERY) => {}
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

    #[test]
    fn an_assignment_grants_only_while_its_lease_holds_on_a_synced_clock() {
        let a = Assignments::default();
        assert_eq!(a.usable(true, 100).unwrap_err(), refusal::MISSING);
        a.store(Some(Held {
            lease: lease(&"a".repeat(64), 1000),
            assignment: Arc::default(),
        }));
        assert!(a.usable(true, 999).is_ok());
        assert_eq!(a.usable(true, 1000).unwrap_err(), refusal::EXPIRED);
        assert_eq!(a.usable(false, 999).unwrap_err(), refusal::UNVERIFIABLE);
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
