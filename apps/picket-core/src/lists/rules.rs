//! Suricata original-signature files: `GET /lists/<bundle>.rules` serves the active original
//! Suricata signatures of a bundle's `suricata` member feeds whose `modes.suricata` is not
//! `drop` (Ignore), honoring `replace`, `aggregate` (with `(gid, sid)`/`rev` deduplication and
//! `expire_after`), and `drop`.
//!
//! Each contributing feed with at least one active original signature is emitted after a
//! `# picket feed: <id>` line in the bundle's feed order, with its signatures sorted
//! deterministically by `(gid, sid)`. When a bundle has no eligible feeds with active signatures
//! (including when all Suricata sources are set to Ignore or have expired/empty outputs), the
//! endpoint returns `404 Not Found` and `BundleStatus.rules_file` is `None`.

use std::path::Path;

use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};

use crate::config::model::{BundleDef, BundlePurpose, FeedFormat, Mode, Model};
use crate::modules::download::StagedFile;
use crate::modules::download::ctx::{SyncStageWriter, stage_sync_in};
use crate::state::SharedState;

/// Signatures fetched per SQLite page while writing a bundle's rules file.
const PAGE_SIZE: usize = 512;

/// The `suricata` member feeds of a bundle that retain original signatures (`modes.suricata != drop`),
/// in bundle definition order.
pub fn rules_feeds(def: &BundleDef, model: &Model) -> Vec<String> {
    if matches!(def.purpose, BundlePurpose::Reference | BundlePurpose::LookupScope) {
        return Vec::new();
    }
    def.feeds
        .iter()
        .filter(|f| {
            model
                .feeds
                .get(&f.feed)
                .is_some_and(|d| d.format == FeedFormat::Suricata && d.modes.suricata.mode != Mode::Drop)
        })
        .map(|f| f.feed.clone())
        .collect()
}

/// The rules file's URL path when the bundle has eligible feeds with at least one active original
/// signature.
pub fn url_path(
    def: &BundleDef,
    model: &Model,
    active_sig_counts: &std::collections::BTreeMap<String, u64>,
) -> Option<String> {
    let has_sigs = rules_feeds(def, model)
        .iter()
        .any(|f| active_sig_counts.get(f).copied().unwrap_or(0) > 0);
    has_sigs.then(|| format!("/lists/{}.rules", def.id))
}

fn bundle_rules_etag(metas: &[(String, String)]) -> String {
    let mut h = blake3::Hasher::new();
    for (feed, digest) in metas {
        h.update(feed.as_bytes());
        h.update(b"\0");
        h.update(digest.as_bytes());
        h.update(b"\n");
    }
    format!("\"{}\"", h.finalize().to_hex())
}

fn load_active_metas(c: &rusqlite::Connection, feeds: &[String]) -> rusqlite::Result<Vec<(String, String)>> {
    let mut active = Vec::new();
    for feed in feeds {
        let (count, digest) = crate::feeds::suricata_sigs::feed_meta(c, feed)?;
        if count > 0
            && let Some(d) = digest
        {
            active.push((feed.clone(), d));
        }
    }
    Ok(active)
}

/// A bundle's rules file as last written, kept until its content changes so that any number of
/// downloads read one copy. Deleted when dropped; a download under way keeps reading it.
pub struct RulesFile {
    etag: String,
    file: StagedFile,
}

/// Bundle → its rules file. Held while a file is written, so one is written at a time.
pub type RulesFiles = std::collections::HashMap<String, RulesFile>;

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
    out: &mut SyncStageWriter,
) -> anyhow::Result<()> {
    let mut after: Option<(u32, u32)> = None;
    let mut header_emitted = false;
    loop {
        let page = crate::feeds::suricata_sigs::feed_signatures_page(conn, feed, after, PAGE_SIZE)?;
        let count = page.len();
        for (gid, sid, raw) in page {
            after = Some((gid, sid));
            if best_rev.is_some_and(|best| best.get(&(gid, sid)).is_none_or(|e| e.1 != fi)) {
                continue;
            }
            if !header_emitted {
                out.write(format!("# picket feed: {feed}\n").as_bytes())?;
                header_emitted = true;
            }
            out.write(raw.as_bytes())?;
            out.write(b"\n")?;
        }
        if count < PAGE_SIZE {
            return Ok(());
        }
    }
}

/// The `ETag` and an open handle of `bundle`'s rules file, written first if the one in `files` is
/// missing or out of date. `None` when no feed has an active signature.
fn current_file(
    conn: &rusqlite::Connection,
    staging: &Path,
    bundle: &str,
    feeds: &[String],
    files: &mut RulesFiles,
) -> anyhow::Result<Option<(String, std::fs::File)>> {
    // Single SQLite read snapshot so the ETag, SID deduplication, and pages all reflect one
    // consistent state.
    let _snap = conn.unchecked_transaction()?;
    let metas = load_active_metas(conn, feeds)?;
    if metas.is_empty() {
        files.remove(bundle);
        return Ok(None);
    }
    let etag = bundle_rules_etag(&metas);
    if let Some(f) = files.get(bundle).filter(|f| f.etag == etag) {
        return Ok(Some((etag, std::fs::File::open(f.file.path())?)));
    }
    files.remove(bundle);
    let mut out = stage_sync_in(staging, bundle, u64::MAX)?;
    // When multiple feeds contribute, resolve `(gid, sid)` winners using only integer
    // `(gid, sid, rev)` tuples (never holding raw signature strings in memory).
    let best_rev = compute_best_revs(conn, &metas)?;
    for (fi, (feed, _)) in metas.iter().enumerate() {
        write_feed_rules(conn, fi, feed, best_rev.as_ref(), &mut out)?;
    }
    let file = out.finish()?;
    let open = std::fs::File::open(file.path())?;
    let saved = RulesFile {
        etag: etag.clone(),
        file,
    };
    files.insert(bundle.to_string(), saved);
    Ok(Some((etag, open)))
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

/// `GET /lists/<bundle>.rules`.
///
/// Checks `If-None-Match` against per-feed cached signature digests before reading any signature
/// rows (O(feeds) memory for `304 Not Modified`). A full response streams the bundle's rules file,
/// which is written once per version: how fast a client reads never holds a blocking thread, a
/// database connection or its snapshot.
pub async fn get(s: &SharedState, bundle: &str, headers: &HeaderMap) -> Response {
    // Only the feeds are kept: a request may wait below, and each loads a model of its own.
    let feeds = match s.config.model().await {
        Ok(model) => model
            .bundles
            .get(bundle)
            .map_or_else(Vec::new, |def| rules_feeds(def, &model)),
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let nothing_to_serve = || {
        // The file of a bundle that no longer has rules. While another is being written it stays,
        // for a later request to remove.
        if let Ok(mut files) = s.lists.rules_files.try_lock() {
            files.remove(bundle);
        }
        StatusCode::NOT_FOUND.into_response()
    };
    if feeds.is_empty() {
        return nothing_to_serve();
    }

    // Fast path: check O(feeds) cached signature metadata for 404 / 304 without reading rows.
    let feeds_check = feeds.clone();
    let Ok(metas) =
        s.db.read(move |c| Ok::<_, anyhow::Error>(load_active_metas(c, &feeds_check)?))
            .await
    else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    if metas.is_empty() {
        return nothing_to_serve();
    }
    let fast_etag = bundle_rules_etag(&metas);
    if let Some(r) = not_modified_if_matched(headers, &fast_etag) {
        return r;
    }

    // Waiting for another file to be written holds no thread or database connection.
    let mut files = s.lists.rules_files.clone().lock_owned().await;
    let staging = s.data_dir.join("staging");
    let id = bundle.to_string();
    // The read owns the lock: a client that goes away can't start a second write beside it.
    let file =
        s.db.read(move |c| current_file(c, &staging, &id, &feeds, &mut files))
            .await;
    let (quoted, file) = match file {
        Ok(Some(f)) => f,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            tracing::warn!(%bundle, error = %format!("{e:#}"), "cannot write a bundle's rules file");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    };
    if let Some(r) = not_modified_if_matched(headers, &quoted) {
        return r;
    }
    let etag = HeaderValue::from_str(&quoted).ok();

    let Ok((body, len)) = crate::web::download::file_body(file, None) else {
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
    if let Some(v) = etag {
        hs.insert(header::ETAG, v);
    }
    r
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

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
        let mut counts = BTreeMap::new();
        assert_eq!(url_path(&def, &model, &counts), None);
        counts.insert("et".into(), 3);
        assert_eq!(url_path(&def, &model, &counts).as_deref(), Some("/lists/b.rules"));
        def.purpose = BundlePurpose::Reference;
        assert_eq!(url_path(&def, &model, &counts), None);
        def.purpose = BundlePurpose::Block;
        def.feeds = vec![member("et-drop")];
        counts.insert("et-drop".into(), 5);
        assert_eq!(url_path(&def, &model, &counts), None);
    }
}
