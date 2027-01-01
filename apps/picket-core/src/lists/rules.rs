//! Suricata rules files, with the signatures of `suricata` feeds as their publishers wrote them:
//!
//! - `GET /lists/suricata/all.rules`: of every feed, whatever bundle it is in. Rules depend on
//!   flowbits that rules of other feeds set, so this is the file for a sensor.
//! - `GET /lists/<bundle>.rules`: of one bundle's member feeds.
//! - `<file>.md5`: the MD5 of the file as it is now, by which `suricata-update` sees that its copy is
//!   still current.
//!
//! A feed whose `modes.suricata` is `drop` (Ignore) takes no part. A signature that its publisher
//! disabled is a comment (`# alert …`), as in the publisher's file: `suricata-update` enables the
//! ones whose flowbits an enabled rule checks.
//!
//! Each contributing feed is emitted after a `# picket feed: <id>` line, in the bundle's feed order
//! (by id in the file of all feeds), with its signatures sorted by `(gid, sid)`. Of equal
//! `(gid, sid)` the higher `rev` wins, then the first feed, as in `suricata-update`, whether or not
//! one is disabled.
//!
//! A file without signatures is `404 Not Found`, unless it was served with some before
//! (`suricata_rules_served`): then it is served empty, since `suricata-update` keeps its old rules
//! after an error.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};

use crate::config::model::{BundleDef, BundlePurpose, FeedDef, FeedFormat, Mode, Model};
use crate::modules::download::StagedFile;
use crate::modules::download::ctx::{SyncStageWriter, stage_sync_in};
use crate::modules::download::emerging_threats::md5::Md5;
use crate::state::SharedState;

/// Signatures fetched per SQLite page while writing a bundle's rules file.
const PAGE_SIZE: usize = 512;

/// The name of the file of all feeds. No bundle id has a `/`.
const ALL: &str = "suricata/all";

/// Which rules file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    All,
    Bundle(String),
}

impl Target {
    /// Reads a file's name (its path under `/lists/` without `.rules`).
    pub fn parse(name: &str) -> Option<Target> {
        match name {
            ALL => Some(Target::All),
            id => super::serve::segment_ok(id).then(|| Target::Bundle(id.to_string())),
        }
    }

    fn name(&self) -> &str {
        match self {
            Target::All => ALL,
            Target::Bundle(id) => id,
        }
    }

    /// The file's URL path on the downloads ports.
    pub fn path(&self) -> String {
        format!("/lists/{}.rules", self.name())
    }

    /// The feeds whose signatures it has, in its order; `None` for an unknown bundle.
    fn feeds(&self, model: &Model) -> Option<Vec<String>> {
        match self {
            Target::All => {
                let feeds = model.feeds.iter().filter(|(_, d)| keeps_signatures(d));
                Some(feeds.map(|(id, _)| id.clone()).collect())
            }
            Target::Bundle(id) => model.bundles.get(id).map(|def| rules_feeds(def, model)),
        }
    }
}

fn keeps_signatures(d: &FeedDef) -> bool {
    d.format == FeedFormat::Suricata && d.modes.suricata.mode != Mode::Drop
}

/// The `suricata` member feeds of a bundle that retain original signatures (`modes.suricata != drop`),
/// in bundle definition order.
pub fn rules_feeds(def: &BundleDef, model: &Model) -> Vec<String> {
    if matches!(
        def.purpose,
        BundlePurpose::Reference | BundlePurpose::LookupScope | BundlePurpose::Ignore
    ) {
        return Vec::new();
    }
    def.feeds
        .iter()
        .filter(|f| model.feeds.get(&f.feed).is_some_and(keeps_signatures))
        .map(|f| f.feed.clone())
        .collect()
}

/// The rules file's URL path when core serves one for the bundle: `sig_counts` has the feeds with any
/// signature (`suricata_sigs::active_counts_by_feed`), `served` is [`served`].
pub fn url_path(
    def: &BundleDef,
    model: &Model,
    sig_counts: &BTreeMap<String, u64>,
    served: &BTreeSet<String>,
) -> Option<String> {
    let has_sigs = rules_feeds(def, model).iter().any(|f| sig_counts.contains_key(f));
    (has_sigs || served.contains(&def.id)).then(|| Target::Bundle(def.id.clone()).path())
}

/// The names of the files that were served with signatures (`suricata_rules_served`).
pub fn served(c: &rusqlite::Connection) -> rusqlite::Result<BTreeSet<String>> {
    c.prepare_cached("SELECT name FROM suricata_rules_served")?
        .query_map([], |r| r.get(0))?
        .collect()
}

fn rules_etag(metas: &[(String, String)]) -> String {
    let mut h = blake3::Hasher::new();
    for (feed, digest) in metas {
        h.update(feed.as_bytes());
        h.update(b"\0");
        h.update(digest.as_bytes());
        h.update(b"\n");
    }
    format!("\"{}\"", h.finalize().to_hex())
}

/// The digest of each feed's signatures, for the feeds that have any.
fn load_active_metas(c: &rusqlite::Connection, feeds: &[String]) -> rusqlite::Result<Vec<(String, String)>> {
    let mut active = Vec::new();
    for feed in feeds {
        if let (_, Some(d)) = crate::feeds::suricata_sigs::feed_meta(c, feed)? {
            active.push((feed.clone(), d));
        }
    }
    Ok(active)
}

/// A rules file as last written, kept until its content changes so that any number of downloads
/// read one copy. Deleted when dropped; a download under way keeps reading it.
pub struct RulesFile {
    etag: String,
    md5: String,
    file: StagedFile,
}

/// Name → its rules file. Held while a file is written, so one is written at a time.
pub type RulesFiles = std::collections::HashMap<String, RulesFile>;

/// Writes a rules file and takes its MD5.
struct Out {
    file: SyncStageWriter,
    md5: Md5,
}

impl Out {
    fn write(&mut self, b: &[u8]) -> std::io::Result<()> {
        self.md5.update(b);
        self.file.write(b)
    }
}

type BestRevMap = std::collections::HashMap<(u32, u32), (u32, usize)>;

fn compute_best_revs(
    conn: &rusqlite::Connection,
    snap_metas: &[(String, String)],
) -> rusqlite::Result<Option<BestRevMap>> {
    if snap_metas.len() <= 1 {
        return Ok(None);
    }
    let mut map: BestRevMap = std::collections::HashMap::new();
    for (fi, (feed, _)) in snap_metas.iter().enumerate() {
        let sids = crate::feeds::suricata_sigs::feed_sids_revs(conn, feed)?;
        for (gid, sid, rev) in sids {
            map.entry((gid, sid))
                .and_modify(|e| {
                    if rev > e.0 {
                        *e = (rev, fi);
                    }
                })
                .or_insert((rev, fi));
        }
    }
    Ok(Some(map))
}

fn write_feed_rules(
    conn: &rusqlite::Connection,
    fi: usize,
    feed: &str,
    best_rev: Option<&BestRevMap>,
    out: &mut Out,
) -> anyhow::Result<()> {
    let mut after: Option<(u32, u32)> = None;
    let mut header_emitted = false;
    loop {
        let page = crate::feeds::suricata_sigs::feed_signatures_page(conn, feed, after, PAGE_SIZE)?;
        let count = page.len();
        for (gid, sid, raw, disabled) in page {
            after = Some((gid, sid));
            if best_rev.is_some_and(|best| best.get(&(gid, sid)).is_none_or(|e| e.1 != fi)) {
                continue;
            }
            if !header_emitted {
                out.write(format!("# picket feed: {feed}\n").as_bytes())?;
                header_emitted = true;
            }
            if disabled {
                out.write(b"# ")?;
            }
            out.write(raw.as_bytes())?;
            out.write(b"\n")?;
        }
        if count < PAGE_SIZE {
            return Ok(());
        }
    }
}

/// A rules file as it is now.
struct Current {
    etag: String,
    md5: String,
    file: std::fs::File,
    /// It has no signature.
    empty: bool,
}

/// `name`'s rules file, written first if the one in `files` is missing or out of date. `None` when no
/// feed has a signature and it was never `served` with one.
fn current_file(
    conn: &rusqlite::Connection,
    staging: &Path,
    name: &str,
    feeds: &[String],
    served: bool,
    files: &mut RulesFiles,
) -> anyhow::Result<Option<Current>> {
    // Single SQLite read snapshot so the ETag, SID deduplication, and pages all reflect one
    // consistent state.
    let _snap = conn.unchecked_transaction()?;
    let metas = load_active_metas(conn, feeds)?;
    let empty = metas.is_empty();
    if empty && !served {
        files.remove(name);
        return Ok(None);
    }
    let etag = rules_etag(&metas);
    if files.get(name).is_none_or(|f| f.etag != etag) {
        files.remove(name);
        let mut out = Out {
            file: stage_sync_in(staging, &name.replace('/', "-"), u64::MAX)?,
            md5: Md5::new(), // NOSONAR: suricata-update compares a file's MD5, only to see whether it changed
        };
        if empty {
            out.write(b"# no signatures\n")?;
        }
        // When multiple feeds contribute, resolve `(gid, sid)` winners using only integer
        // `(gid, sid, rev)` tuples (never holding raw signature strings in memory).
        let best_rev = compute_best_revs(conn, &metas)?;
        for (fi, (feed, _)) in metas.iter().enumerate() {
            write_feed_rules(conn, fi, feed, best_rev.as_ref(), &mut out)?;
        }
        let written = RulesFile {
            etag,
            md5: out.md5.finalize_hex(),
            file: out.file.finish()?,
        };
        files.insert(name.to_string(), written);
    }
    let Some(f) = files.get(name) else { return Ok(None) };
    Ok(Some(Current {
        etag: f.etag.clone(),
        md5: f.md5.clone(),
        file: std::fs::File::open(f.file.path())?,
        empty,
    }))
}

/// Records that `target` was served with signatures. A bundle deleted meanwhile gets no row.
async fn record_served(s: &SharedState, target: &Target) -> anyhow::Result<()> {
    let name = target.name().to_string();
    s.db.write(move |c| {
        c.execute(
            "INSERT OR IGNORE INTO suricata_rules_served(name)
             SELECT ?1 WHERE ?1 = ?2 OR EXISTS (SELECT 1 FROM bundles WHERE id = ?1)",
            [name.as_str(), ALL],
        )?;
        Ok::<_, anyhow::Error>(())
    })
    .await
}

fn not_modified_if_matched(headers: &HeaderMap, quoted: &str) -> Option<Response> {
    let matched = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| crate::edge_api::objects::tag_matches(v, quoted.trim_matches('"')));
    if !matched {
        return None;
    }
    let mut r = StatusCode::NOT_MODIFIED.into_response();
    if let Ok(v) = HeaderValue::from_str(quoted) {
        r.headers_mut().insert(header::ETAG, v);
    }
    Some(r)
}

/// `GET /lists/<name>.rules`, or its MD5 (`GET /lists/<name>.rules.md5`).
///
/// Checks `If-None-Match` against per-feed cached signature digests before reading any signature
/// rows (O(feeds) memory for `304 Not Modified`). A full response streams the file, which is written
/// once per version: how fast a client reads never holds a blocking thread, a database connection or
/// its snapshot.
pub async fn get(s: &SharedState, target: Target, checksum: bool, headers: &HeaderMap) -> Response {
    let name = target.name();
    // Analysis's copy of the model: anyone on the network may ask, for a name that doesn't exist too.
    let feeds = match s.analysis.model(s).await {
        Ok(model) => target.feeds(&model),
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let nothing_to_serve = || {
        // The file of a bundle that is gone. While another is being written it stays, for a later
        // request to remove.
        if let Ok(mut files) = s.lists.rules_files.try_lock() {
            files.remove(name);
        }
        StatusCode::NOT_FOUND.into_response()
    };
    let Some(feeds) = feeds else {
        return nothing_to_serve();
    };

    // Fast path: check O(feeds) cached signature metadata for 404 / 304 without reading rows.
    let (feeds_check, id) = (feeds.clone(), name.to_string());
    let read = s.db.read(move |c| {
        // One snapshot, so that the ETag is of one version.
        let _snap = c.unchecked_transaction()?;
        let served = served(c)?.contains(&id);
        Ok::<_, anyhow::Error>((load_active_metas(c, &feeds_check)?, served))
    });
    let Ok((metas, served)) = read.await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    if metas.is_empty() && !served {
        return nothing_to_serve();
    }
    if !checksum && let Some(r) = not_modified_if_matched(headers, &rules_etag(&metas)) {
        return r;
    }

    // Waiting for another file to be written holds no thread or database connection.
    let mut files = s.lists.rules_files.clone().lock_owned().await;
    let staging = s.data_dir.join("staging");
    let id = name.to_string();
    // The read owns the lock: a client that goes away can't start a second write beside it.
    let file =
        s.db.read(move |c| current_file(c, &staging, &id, &feeds, served, &mut files))
            .await;
    let current = match file {
        Ok(Some(f)) => f,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            tracing::warn!(%name, error = %format!("{e:#}"), "cannot write a Suricata rules file");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    };
    // Also for a checksum: a sensor whose copy matches doesn't fetch the file.
    if !served
        && !current.empty
        && let Err(e) = record_served(s, &target).await
    {
        tracing::warn!(%name, error = %format!("{e:#}"), "cannot record that a Suricata rules file was served");
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    if checksum {
        return ([(header::CACHE_CONTROL, "no-cache")], current.md5 + "\n").into_response();
    }
    if let Some(r) = not_modified_if_matched(headers, &current.etag) {
        return r;
    }

    let Ok((body, len)) = crate::web::download::file_body(current.file, None) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let mut r = Response::new(body);
    let hs = r.headers_mut();
    hs.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    hs.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    hs.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    if let Ok(v) = HeaderValue::from_str(&current.etag) {
        hs.insert(header::ETAG, v);
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::model::{BundleFeed, FeedDef, ModeSpec};

    #[test]
    fn rules_feeds_respect_suricata_mode_and_active_counts() {
        let mut model = Model::default();
        for (id, format, mode) in [
            ("et", FeedFormat::Suricata, Mode::Replace),
            ("hz", FeedFormat::Adblock, Mode::Replace),
            ("et2", FeedFormat::Suricata, Mode::Aggregate),
            ("et-drop", FeedFormat::Suricata, Mode::Drop),
        ] {
            let mut f = FeedDef {
                id: id.into(),
                format,
                ..FeedDef::default()
            };
            f.modes.suricata = ModeSpec {
                mode,
                expire_after: None,
            };
            model.feeds.insert(id.into(), f);
        }
        let member = |f: &str| BundleFeed {
            feed: f.into(),
            ..serde_json::from_value(serde_json::json!({"feed": f})).unwrap()
        };
        let mut def: BundleDef =
            serde_json::from_value(serde_json::json!({"id": "b", "purpose": "block"})).unwrap();
        def.feeds = vec![member("et2"), member("hz"), member("et-drop"), member("et")];
        assert_eq!(rules_feeds(&def, &model), ["et2", "et"]);
        assert_eq!(Target::All.feeds(&model).unwrap(), ["et", "et2"]);
        let none = BTreeSet::new();
        let mut counts = BTreeMap::new();
        assert_eq!(url_path(&def, &model, &counts, &none), None);
        let was = BTreeSet::from(["b".to_string()]);
        assert_eq!(
            url_path(&def, &model, &counts, &was).as_deref(),
            Some("/lists/b.rules")
        );
        // Disabled signatures only: a sensor may need them for rules of another source.
        counts.insert("et".into(), 0);
        assert_eq!(
            url_path(&def, &model, &counts, &none).as_deref(),
            Some("/lists/b.rules")
        );
        def.purpose = BundlePurpose::Reference;
        assert_eq!(url_path(&def, &model, &counts, &none), None);
        def.purpose = BundlePurpose::Block;
        def.feeds = vec![member("et-drop")];
        counts.insert("et-drop".into(), 5);
        assert_eq!(url_path(&def, &model, &counts, &none), None);
    }
}
