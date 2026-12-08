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
    // One blocking task per chunk, never one held while a slow client reads: a reader the list
    // guard admits can't tie up core's blocking threads.
    let reader = Reader {
        data_dir: s.data_dir.clone(),
        files: files.into(),
        open: None,
    };
    let stream = futures_util::stream::unfold(Some(reader), |reader| async move {
        let reader = reader?;
        match tokio::task::spawn_blocking(move || reader.step()).await {
            Ok((reader, Some(Ok(b)))) => Some((Ok(b), Some(reader))),
            Ok((_, Some(Err(e)))) => {
                tracing::warn!(error = %e, "cannot read a feed download for a Suricata rules file");
                // The response ends with an error, so the client sees a cut file, not a short one.
                Some((Err(e), None))
            }
            Ok((_, None)) => None,
            Err(e) => Some((Err(std::io::Error::other(e)), None)),
        }
    });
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

/// The file being read: each feed's line, then its download's text, a chunk per step.
struct Reader {
    data_dir: std::path::PathBuf,
    files: std::collections::VecDeque<(String, Option<String>)>,
    /// The download being read, and the last byte sent from it.
    open: Option<(crate::blobs::Text, u8)>,
}

impl Reader {
    /// The next chunk (`None` at the end), with the reader to continue from.
    fn step(mut self) -> (Reader, Option<std::io::Result<Bytes>>) {
        if let Some((mut text, last)) = self.open.take() {
            let mut buf = vec![0u8; 64 * 1024];
            return match std::io::Read::read(&mut text, &mut buf) {
                Ok(0) if last != b'\n' => (self, Some(Ok(Bytes::from_static(b"\n")))),
                Ok(0) => self.step(),
                Ok(n) => {
                    buf.truncate(n);
                    let last = buf.last().copied().unwrap_or(last);
                    self.open = Some((text, last));
                    (self, Some(Ok(Bytes::from(buf))))
                }
                Err(e) => (self, Some(Err(e))),
            };
        }
        let Some((feed, blob)) = self.files.pop_front() else {
            return (self, None);
        };
        if let Some(blob) = blob {
            match crate::blobs::open_text(&self.data_dir, &blob) {
                Ok(text) => self.open = Some((text, b'\n')),
                Err(e) => return (self, Some(Err(e))),
            }
        }
        (self, Some(Ok(Bytes::from(format!("# picket feed: {feed}\n")))))
    }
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
