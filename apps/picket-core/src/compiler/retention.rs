//! Retention of bundle versions and their blobs, and of key hits (storage.md §4), hooks of the
//! hourly retention job (heavy lane, P3; clock gated there).
//!
//! A version is **in use** while it is a bundle's current head, pinned (`edge_pins`: core served
//! an edge an object naming it), named in an edge's current config object, or listed by an edge
//! as active or previous (`edge_status`, short ids, any part of a head). Each run stamps the
//! versions in use with `last_used_at`; a version not in use goes once `last_used_at` (or, for one
//! no edge ran, the time it stopped being current) is older than `retention.bundle_versions`.
//! Its `bundle_version_blobs` rows go with it, and a bundle blob nothing names
//! (`crate::blobs::unreferenced`: no retained version, nor a row of another kind) is deleted
//! (its row, then its file) once it is an hour old and no build in progress names it
//! (`bundle_build_blobs`: a build registers its blobs there before writing their files and marks
//! the older ones its head reuses, so a build between writing its files and its commit never
//! loses one; a failed or interrupted build's mark goes and its files are collected like any).
//! The files go in the same writer turn as their rows, right after the commit: a build that
//! registers the same content meanwhile (its registration is a write) comes after the file is
//! gone, so it writes the file again rather than finding it present and then losing it.
//!
//! **Key hits** ([`KeyHitRetention`]): a `bundle_key_hits` row is kept while its key is in its
//! bundle (storage.md §4). Each run walks the hits in primary-key order, [`CHUNK`] a step, and
//! deletes those whose key is no longer among the bundle's compiled keys (asked of its key
//! set), a deleted bundle's with them. A hit stored without its key can't be
//! matched and goes too; the next block on that key stores it again, with its key. The hits of
//! a bundle whose key set is damaged stay until its full build replaced the set: the set can't
//! say which keys it holds (decision 0060 §8).

use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;
use rusqlite::params;

use super::keyset::KeySet;
use crate::retention::{CHUNK, RetentionHook};
use crate::scheduler::{BoxFuture, Step};
use crate::state::AppState;

/// The retention hook for bundle versions.
pub struct BundleRetention(crate::retention::Versions);

impl BundleRetention {
    /// Over the bundle versions and blobs `v` names.
    pub fn new(v: crate::retention::Versions) -> Self {
        Self(v)
    }

    /// With core's own.
    pub fn of(state: &AppState) -> Self {
        Self::new(crate::retention::Versions::of(state))
    }
}

/// The retention hook for `bundle_key_hits` (module docs).
pub struct KeyHitRetention {
    db: crate::db::Db,
    /// The key sets a hit's key is looked up in.
    keys: super::keyset::Keys,
    /// The last hit a step checked; the next step starts after it. A run cut short resumes there,
    /// and a finished run starts the next from the beginning.
    after: std::sync::Mutex<Option<(String, Vec<u8>)>>,
}

impl KeyHitRetention {
    /// Over `core.db` (`db`) and the key sets `keys`.
    pub fn new(db: crate::db::Db, keys: super::keyset::Keys) -> Self {
        Self {
            db,
            keys,
            after: std::sync::Mutex::default(),
        }
    }

    /// With core's own key sets.
    pub fn of(state: &AppState) -> Self {
        Self::new(state.db.clone(), state.keys.clone())
    }
}

impl RetentionHook for KeyHitRetention {
    fn name(&self) -> &str {
        "bundle_key_hits"
    }

    fn step<'a>(&'a self, _cx: &'a crate::retention::RetentionCx) -> BoxFuture<'a, Result<Step>> {
        Box::pin(async move {
            let after = self.after.lock().map(|g| g.clone()).unwrap_or_default();
            let keys = self.keys.clone();
            let next = self
                .db
                .write(move |c| {
                    let tx = c.transaction()?;
                    let (bundle, hash) = after.unwrap_or_default();
                    let hits: Vec<(String, Vec<u8>, Option<String>)> = {
                        let mut st = tx.prepare_cached(
                            "SELECT h.bundle_id, h.hash128, h.key
                             FROM bundle_key_hits h WHERE (h.bundle_id, h.hash128) > (?1, ?2)
                             ORDER BY h.bundle_id, h.hash128 LIMIT ?3",
                        )?;
                        st.query_map(params![bundle, hash, CHUNK], |r| {
                            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                        })?
                        .collect::<rusqlite::Result<_>>()?
                    };
                    // Each hit with whether its bundle still has its key. A damaged key set
                    // can't say (its files fail a read, or a start found them so and installed
                    // none, and every key would read as gone): its hits stay until the full
                    // build that ends the mark.
                    let mut rows: Vec<(String, Vec<u8>, bool)> = Vec::with_capacity(hits.len());
                    for (b, h, key) in hits {
                        let kept = if keys.damage(&b).is_some() {
                            true
                        } else {
                            match &key {
                                Some(k) => match keys.head(&tx, &b).has(k) {
                                    Ok(has) => has,
                                    // The read found the damage, and marked the set.
                                    Err(_) if keys.damage(&b).is_some() => true,
                                    Err(e) => return Err(e),
                                },
                                None => false,
                            }
                        };
                        rows.push((b, h, kept));
                    }
                    {
                        let mut del = tx.prepare_cached(
                            "DELETE FROM bundle_key_hits WHERE bundle_id = ?1 AND hash128 = ?2",
                        )?;
                        for (b, h, _) in rows.iter().filter(|r| !r.2) {
                            del.execute(params![b, h])?;
                        }
                    }
                    tx.commit()?;
                    let full = crate::util::sat_i64(rows.len()) >= CHUNK;
                    Ok::<_, anyhow::Error>(rows.pop().filter(|_| full).map(|(b, h, _)| (b, h)))
                })
                .await?;
            let more = next.is_some();
            if let Ok(mut g) = self.after.lock() {
                *g = next;
            }
            Ok(if more { Step::More } else { Step::Done })
        })
    }
}

/// Unreferenced bundle blobs younger than this stay (a build between writing and committing).
const BLOB_GRACE: jiff::SignedDuration = jiff::SignedDuration::from_hours(1);
/// Blobs one step deletes: their files go inside the writer's turn, so few at a time.
const BLOB_CHUNK: i64 = 1_000;

/// The short head ids a `versions` block names per bundle (every part).
fn versions_heads(v: &picket_api::logs::Versions, out: &mut BTreeMap<String, BTreeSet<String>>) {
    for (b, bv) in &v.bundles {
        bundle_heads(bv, out.entry(b.clone()).or_default());
    }
}

/// The short head ids one bundle's `versions` entry names (every part).
pub(crate) fn bundle_heads(bv: &picket_api::logs::BundleVersion, e: &mut BTreeSet<String>) {
    match bv {
        picket_api::logs::BundleVersion::Plain(h) => {
            e.insert(h.clone());
        }
        picket_api::logs::BundleVersion::Parts(p) => {
            e.insert(p.head.clone());
            e.extend(p.shards.values().cloned());
            e.extend(p.ip_shards.values().cloned());
            e.extend(p.segments.values().cloned());
            // The heads whose overrides an activation layer holds (#153 §6.8).
            e.extend(p.transition.iter().cloned());
            for c in p.cold_shards.values() {
                match c {
                    picket_api::logs::ColdShardVersion::One(h) => {
                        e.insert(h.clone());
                    }
                    picket_api::logs::ColdShardVersion::Moving(hs) => e.extend(hs.iter().cloned()),
                }
            }
            // Union mode's retained version (#153 §6.8; the edge retains one level).
            if let Some(prev) = &p.previous {
                bundle_heads(prev, e);
            }
        }
    }
}

impl RetentionHook for BundleRetention {
    fn name(&self) -> &str {
        "bundles"
    }

    fn step<'a>(&'a self, cx: &'a crate::retention::RetentionCx) -> BoxFuture<'a, Result<Step>> {
        Box::pin(async move {
            let window = cx.settings.retention.bundle_versions.as_duration();
            let log_window = cx.settings.retention.query_logs.as_duration();
            let now = cx.clock.now();
            let cutoff = crate::util::ts(&crate::util::window_start(now, window));
            let log_cutoff = crate::util::ts(&crate::util::window_start(now, log_window));
            let grace = crate::util::ts(&picket_api::time::saturating_sub(now, BLOB_GRACE));
            let now_s = crate::util::ts(&now);
            let named = self.named_heads();
            let data_dir = self.0.data_dir.clone();
            let more = self
                .0.db
                .write(move |c| {
                    let tx = c.transaction()?;
                    let reported = reported_heads(&tx)?;
                    // Bundle heads referenced by open/pending activation windows (#153 §4).
                    let pinned = crate::logs::transition_check::pinned_revisions(&tx, &log_cutoff)?;
                    stamp_in_use(&tx, &now_s, &named, &reported, &pinned.bundles)?;
                    // Versions out of use past the window.
                    let mut gone: Vec<(String, String)> = {
                        const TS_EXPR: &str = "coalesce(last_used_at, superseded_at, published_at)";
                        if let Some((year, rest)) = crate::blobs::parse_negative_year_ts(&cutoff) {
                            let mut st = tx.prepare_cached(&format!(
                                "SELECT bundle_id, head_id FROM bundle_versions
                                 WHERE {}
                                   AND NOT EXISTS (SELECT 1 FROM bundle_builds b WHERE b.bundle_id = bundle_versions.bundle_id
                                                     AND b.head_id = bundle_versions.head_id)
                                   AND NOT EXISTS (SELECT 1 FROM edge_pins p WHERE p.kind = 'bundle'
                                                     AND p.target = bundle_versions.bundle_id AND p.id = bundle_versions.head_id)
                                 LIMIT ?3",
                                crate::blobs::negative_year_before_sql(TS_EXPR, "?1", "?2")
                            ))?;
                            st.query_map(params![year, rest, CHUNK], |r| Ok((r.get(0)?, r.get(1)?)))?
                                .collect::<rusqlite::Result<_>>()?
                        } else {
                            let mut st = tx.prepare_cached(
                                "SELECT bundle_id, head_id FROM bundle_versions
                                 WHERE coalesce(last_used_at, superseded_at, published_at) < ?1
                                   AND NOT EXISTS (SELECT 1 FROM bundle_builds b WHERE b.bundle_id = bundle_versions.bundle_id
                                                     AND b.head_id = bundle_versions.head_id)
                                   AND NOT EXISTS (SELECT 1 FROM edge_pins p WHERE p.kind = 'bundle'
                                                     AND p.target = bundle_versions.bundle_id AND p.id = bundle_versions.head_id)
                                 LIMIT ?2",
                            )?;
                            st.query_map(params![cutoff, CHUNK], |r| Ok((r.get(0)?, r.get(1)?)))?
                                .collect::<rusqlite::Result<_>>()?
                        }
                    };
                    gone.retain(|bh| !pinned.bundles.contains(bh));
                    drop_versions(&tx, &gone)?;
                    // Bundle blobs nothing names: no retained version or build in progress, nor
                    // a row of another kind naming the same bytes (`crate::blobs` Collection).
                    let blobs = crate::blobs::unreferenced(
                        &tx,
                        &[crate::blobs::kind::BUNDLE],
                        Some(&grace),
                        BLOB_CHUNK,
                    )?;
                    for b in &blobs {
                        tx.execute("DELETE FROM blobs WHERE blake3 = ?1", [b])?;
                    }
                    tx.commit()?;
                    // Still in the writer's turn (module docs): no build can register one of
                    // these between the commit and the removal.
                    remove_unreferenced_blobs(&data_dir, &blobs);
                    let more = crate::util::sat_i64(gone.len()) >= CHUNK || crate::util::sat_i64(blobs.len()) >= BLOB_CHUNK;
                    Ok::<_, anyhow::Error>(more)
                })
                .await?;
            Ok(if more { Step::More } else { Step::Done })
        })
    }
}

impl BundleRetention {
    /// Heads named in the configs core serves now.
    fn named_heads(&self) -> Vec<(String, String)> {
        let mut named = Vec::new();
        for e in self.0.edges.hub.edge_ids() {
            if let Some(p) = self.0.edges.publisher.current(&e) {
                named.extend(p.manifest.bundles.iter().map(|(b, h)| (b.clone(), h.clone())));
            }
        }
        named
    }
}

/// Short ids edges report active or previous, per bundle.
fn reported_heads(tx: &rusqlite::Transaction<'_>) -> Result<BTreeMap<String, BTreeSet<String>>> {
    let mut reported: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut st = tx.prepare("SELECT versions_json, previous_versions_json FROM edge_status")?;
    let mut rows = st.query([])?;
    while let Some(r) = rows.next()? {
        for i in 0..2 {
            if let Some(s) = r.get::<_, Option<String>>(i)?
                && let Ok(v) = serde_json::from_str::<picket_api::logs::Versions>(&s)
            {
                versions_heads(&v, &mut reported);
            }
        }
    }
    Ok(reported)
}

/// Marks `now` as the last use of every version a build, a pin, a served config (`named`), an
/// edge's report (`reported`, by short id) or an open activation window (`pinned`) holds.
fn stamp_in_use(
    tx: &rusqlite::Transaction<'_>,
    now: &str,
    named: &[(String, String)],
    reported: &BTreeMap<String, BTreeSet<String>>,
    pinned: &BTreeSet<(String, String)>,
) -> Result<()> {
    let mut stamp = tx.prepare_cached(
        "UPDATE bundle_versions SET last_used_at = ?3 WHERE bundle_id = ?1 AND head_id = ?2",
    )?;
    let mut stamp_short = tx.prepare_cached(
        "UPDATE bundle_versions SET last_used_at = ?3 WHERE bundle_id = ?1 AND substr(head_id, 1, length(?2)) = ?2",
    )?;
    tx.execute(
        "UPDATE bundle_versions SET last_used_at = ?1 WHERE EXISTS (SELECT 1 FROM bundle_builds b
           WHERE b.bundle_id = bundle_versions.bundle_id AND b.head_id = bundle_versions.head_id)",
        [now],
    )?;
    tx.execute(
        "UPDATE bundle_versions SET last_used_at = ?1 WHERE EXISTS (SELECT 1 FROM edge_pins p
           WHERE p.kind = 'bundle' AND p.target = bundle_versions.bundle_id AND p.id = bundle_versions.head_id)",
        [now],
    )?;
    for (b, h) in named {
        stamp.execute(params![b, h, now])?;
    }
    for (b, hs) in reported {
        for h in hs.iter().filter(|h| h.len() >= 8) {
            stamp_short.execute(params![b, h, now])?;
        }
    }
    for (b, h) in pinned {
        stamp.execute(params![b, h, now])?;
    }
    Ok(())
}

/// Deletes versions `gone`, releasing their blobs' references.
fn drop_versions(tx: &rusqlite::Transaction<'_>, gone: &[(String, String)]) -> Result<()> {
    for (b, h) in gone {
        tx.execute(
            "UPDATE blobs SET refcount = max(refcount - 1, 0) WHERE blake3 IN
               (SELECT blake3 FROM bundle_version_blobs WHERE bundle_id = ?1 AND head_id = ?2)",
            params![b, h],
        )?;
        tx.execute(
            "DELETE FROM bundle_version_blobs WHERE bundle_id = ?1 AND head_id = ?2",
            params![b, h],
        )?;
        tx.execute(
            "DELETE FROM bundle_versions WHERE bundle_id = ?1 AND head_id = ?2",
            params![b, h],
        )?;
    }
    Ok(())
}

fn remove_unreferenced_blobs(data_dir: &std::path::Path, blobs: &[String]) {
    for b in blobs {
        if let Ok(p) = crate::blobs::path(data_dir, b)
            && let Err(e) = std::fs::remove_file(&p)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(
                blob = %b,
                path = %p.display(),
                error = %e,
                "cannot remove unreferenced bundle blob"
            );
        }
    }
}
