//! Suricata rules files: `GET /lists/<bundle>.rules` serves a bundle's `suricata` member feeds
//! as written, each feed's current download (the latest applied source run's, which retention
//! always keeps) after a `# picket feed: <id>` line, in the bundle's order. A download that run
//! read in another format (a feed whose format was just changed to `suricata`) isn't served: the
//! feed shows only its line until the re-read accepts the download as Suricata. The rules Picket can
//! express are also the feeds' `dns` and `ip` entries (picket-rules `suricata`); this file keeps
//! every rule for a Suricata engine to load.
//!
//! Like the browser lists (and behind the same `lists.allow_networks` rule), a bundle that isn't
//! a reference or lookup-scope bundle has a file when one of its feeds is a `suricata` feed;
//! other paths are `404`. The file is read from the stored downloads on each request: `ETag` is
//! the BLAKE3 of the feeds and downloads it names, so a matching `If-None-Match` is `304`
//! without reading them.

use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;

use crate::config::model::{BundleDef, BundlePurpose, FeedFormat, Model};
use crate::state::SharedState;

/// The `suricata` member feeds of a bundle with a rules file, in definition order (module docs).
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
                .is_some_and(|d| d.format == FeedFormat::Suricata)
        })
        .map(|f| f.feed.clone())
        .collect()
}

/// The rules file's URL path, when the bundle has one.
pub fn url_path(def: &BundleDef, model: &Model) -> Option<String> {
    (!rules_feeds(def, model).is_empty()).then(|| format!("/lists/{}.rules", def.id))
}

/// `GET /lists/<bundle>.rules`.
pub async fn get(s: &SharedState, bundle: &str, headers: &HeaderMap) -> Response {
    let Ok(model) = s.config.model().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let feeds = match model.bundles.get(bundle) {
        Some(def) => rules_feeds(def, &model),
        None => Vec::new(),
    };
    if feeds.is_empty() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let files =
        s.db.read(move |c| {
            feeds
                .into_iter()
                .map(|f| {
                    // Only a download read as Suricata: after a format edit, the previous
                    // download waits for the re-read that accepts it as `suricata`.
                    let blob = crate::feeds::store::latest_applied_blob(c, &f)?
                        .filter(|r| {
                            r.params
                                .as_ref()
                                .is_some_and(|p| p.format == FeedFormat::Suricata)
                        })
                        .and_then(|r| r.blob);
                    Ok((f, blob))
                })
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(anyhow::Error::from)
        })
        .await;
    let Ok(files) = files else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let mut h = blake3::Hasher::new();
    for (feed, blob) in &files {
        h.update(format!("{feed}\t{}\n", blob.as_deref().unwrap_or("-")).as_bytes());
    }
    let quoted = format!("\"{}\"", h.finalize().to_hex());
    let etag = HeaderValue::from_str(&quoted).ok();
    if headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| crate::edge_api::objects::tag_matches(v, quoted.trim_matches('"')))
    {
        let mut r = StatusCode::NOT_MODIFIED.into_response();
        if let Some(v) = etag {
            r.headers_mut().insert(header::ETAG, v);
        }
        return r;
    }
    let (tx, rx) = tokio::sync::mpsc::channel::<std::io::Result<Bytes>>(8);
    let data_dir = s.data_dir.clone();
    tokio::task::spawn_blocking(move || {
        if let Err(e) = write(&data_dir, &files, &tx)
            && !tx.is_closed()
        {
            tracing::warn!(error = %e, "cannot read a feed download for a Suricata rules file");
            // The response ends with an error, so the client sees a cut file, not a short one.
            #[expect(clippy::let_underscore_must_use, reason = "the client may have gone")]
            let _ = tx.blocking_send(Err(e));
        }
    });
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

/// Sends the file in chunks: each feed's line, then its download's text.
fn write(
    data_dir: &std::path::Path,
    files: &[(String, Option<String>)],
    tx: &tokio::sync::mpsc::Sender<std::io::Result<Bytes>>,
) -> std::io::Result<()> {
    let send = |b: Vec<u8>| {
        tx.blocking_send(Ok(Bytes::from(b)))
            .map_err(|_| std::io::Error::other("the client went away"))
    };
    for (feed, blob) in files {
        send(format!("# picket feed: {feed}\n").into_bytes())?;
        let Some(blob) = blob else { continue };
        let mut text = crate::blobs::open_text(data_dir, blob)?;
        let mut last = b'\n';
        loop {
            let mut buf = vec![0u8; 64 * 1024];
            let n = std::io::Read::read(&mut text, &mut buf)?;
            if n == 0 {
                break;
            }
            buf.truncate(n);
            last = buf.last().copied().unwrap_or(last);
            send(buf)?;
        }
        if last != b'\n' {
            send(b"\n".to_vec())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::model::{BundleFeed, FeedDef};

    #[test]
    fn rules_feeds_are_the_suricata_members() {
        let mut model = Model::default();
        for (id, format) in [
            ("et", FeedFormat::Suricata),
            ("hz", FeedFormat::Adblock),
            ("et2", FeedFormat::Suricata),
        ] {
            model.feeds.insert(
                id.into(),
                FeedDef {
                    id: id.into(),
                    format,
                    ..FeedDef::default()
                },
            );
        }
        let member = |f: &str| BundleFeed {
            feed: f.into(),
            ..serde_json::from_value(serde_json::json!({"feed": f})).unwrap()
        };
        let mut def: BundleDef =
            serde_json::from_value(serde_json::json!({"id": "b", "purpose": "block"})).unwrap();
        def.feeds = vec![member("et2"), member("hz"), member("et")];
        assert_eq!(rules_feeds(&def, &model), ["et2", "et"]);
        assert_eq!(url_path(&def, &model).as_deref(), Some("/lists/b.rules"));
        def.purpose = BundlePurpose::Reference;
        assert_eq!(url_path(&def, &model), None);
        def.purpose = BundlePurpose::Block;
        def.feeds = vec![member("hz")];
        assert_eq!(url_path(&def, &model), None);
    }
}
