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

use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;

use crate::config::model::{BundleDef, BundlePurpose, FeedFormat, Mode, Model};
use crate::state::SharedState;

/// Signatures fetched per SQLite page while streaming `/lists/<bundle>.rules`.
const STREAM_PAGE_SIZE: usize = 512;
/// Response chunk target size before flushing to the HTTP body channel.
const CHUNK_BYTES: usize = 64 * 1024;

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

fn open_read_conn(state: &SharedState) -> anyhow::Result<rusqlite::Connection> {
    let c = rusqlite::Connection::open_with_flags(
        state.db.path(),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    c.busy_timeout(std::time::Duration::from_secs(30))?;
    Ok(c)
}

struct ChunkWriter {
    tx: tokio::sync::mpsc::Sender<Result<Bytes, std::io::Error>>,
    buf: Vec<u8>,
}

impl ChunkWriter {
    fn new(tx: tokio::sync::mpsc::Sender<Result<Bytes, std::io::Error>>) -> Self {
        Self {
            tx,
            buf: Vec::with_capacity(CHUNK_BYTES),
        }
    }

    fn flush(&mut self) -> Result<(), ()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let chunk = Bytes::from(std::mem::take(&mut self.buf));
        self.tx.blocking_send(Ok(chunk)).map_err(|_| ())
    }

    fn push(&mut self, bytes: &[u8]) -> Result<(), ()> {
        self.buf.extend_from_slice(bytes);
        if self.buf.len() >= CHUNK_BYTES {
            self.flush()?;
        }
        Ok(())
    }
}

type BestRevMap = std::collections::HashMap<(u32, u32), (u32, usize)>;

fn compute_best_revs(
    conn: &rusqlite::Connection,
    snap_metas: &[(String, String)],
) -> Result<Option<BestRevMap>, ()> {
    if snap_metas.len() <= 1 {
        return Ok(None);
    }
    let mut map: BestRevMap = std::collections::HashMap::new();
    for (fi, (feed, _)) in snap_metas.iter().enumerate() {
        let sids = crate::feeds::suricata_sigs::feed_sids_revs(conn, feed).map_err(|_| ())?;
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

fn stream_feed_rules(
    conn: &rusqlite::Connection,
    fi: usize,
    feed: &str,
    best_rev: Option<&BestRevMap>,
    writer: &mut ChunkWriter,
) -> Result<(), ()> {
    let mut after: Option<(u32, u32)> = None;
    let mut header_emitted = false;
    loop {
        let page = crate::feeds::suricata_sigs::feed_signatures_page(conn, feed, after, STREAM_PAGE_SIZE)
            .map_err(|_| ())?;
        if page.is_empty() {
            break;
        }
        let count = page.len();
        for (gid, sid, raw) in page {
            after = Some((gid, sid));
            if best_rev.is_some_and(|best| best.get(&(gid, sid)).is_none_or(|e| e.1 != fi)) {
                continue;
            }
            if !header_emitted {
                writer.push(b"# picket feed: ")?;
                writer.push(feed.as_bytes())?;
                writer.push(b"\n")?;
                header_emitted = true;
            }
            writer.push(raw.as_bytes())?;
            writer.push(b"\n")?;
        }
        if count < STREAM_PAGE_SIZE {
            break;
        }
    }
    Ok(())
}

fn stream_bundle_rules(
    conn: &rusqlite::Connection,
    feeds: &[String],
    head_tx: tokio::sync::oneshot::Sender<Option<String>>,
    writer: &mut ChunkWriter,
) -> Result<(), ()> {
    // Single SQLite read snapshot so the ETag, SID deduplication, and streamed pages all
    // reflect one consistent state.
    let _snap = conn.unchecked_transaction().map_err(|_| ())?;
    let snap_metas = load_active_metas(conn, feeds).map_err(|_| ())?;
    if snap_metas.is_empty() {
        if head_tx.send(None).is_err() {
            return Ok(());
        }
        return Ok(());
    }
    let etag = bundle_rules_etag(&snap_metas);
    if head_tx.send(Some(etag)).is_err() {
        return Ok(());
    }
    // When multiple feeds contribute, resolve `(gid, sid)` winners using only integer
    // `(gid, sid, rev)` tuples (never holding raw signature strings in memory).
    let best_rev = compute_best_revs(conn, &snap_metas)?;
    for (fi, (feed, _)) in snap_metas.iter().enumerate() {
        stream_feed_rules(conn, fi, feed, best_rev.as_ref(), writer)?;
    }
    writer.flush()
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
/// rows (O(feeds) memory for `304 Not Modified`), and streams full responses in bounded pages
/// under a single SQLite read snapshot so concurrent sensor downloads never buffer whole feeds.
pub async fn get(s: &SharedState, bundle: &str, headers: &HeaderMap) -> Response {
    let Ok(model) = s.config.model().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let feeds = model
        .bundles
        .get(bundle)
        .map_or_else(Vec::new, |def| rules_feeds(def, &model));
    if feeds.is_empty() {
        return StatusCode::NOT_FOUND.into_response();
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
        return StatusCode::NOT_FOUND.into_response();
    }
    let fast_etag = bundle_rules_etag(&metas);
    if let Some(r) = not_modified_if_matched(headers, &fast_etag) {
        return r;
    }

    let Ok(conn) = open_read_conn(s) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let (head_tx, head_rx) = tokio::sync::oneshot::channel::<Option<String>>();

    tokio::task::spawn_blocking(move || {
        let mut writer = ChunkWriter::new(tx.clone());
        if stream_bundle_rules(&conn, &feeds, head_tx, &mut writer).is_err() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort error send; receiver may have dropped"
            )]
            let _ = tx.blocking_send(Err(std::io::Error::other("rules stream stopped")));
        }
    });

    let Ok(snap_etag) = head_rx.await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Some(quoted) = snap_etag else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if let Some(r) = not_modified_if_matched(headers, &quoted) {
        return r;
    }
    let etag = HeaderValue::from_str(&quoted).ok();

    let stream = futures_util::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|x| (x, rx)) });
    let mut r = Response::new(Body::from_stream(stream));
    let hs = r.headers_mut();
    hs.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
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
