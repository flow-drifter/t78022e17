//! The UI API of instance backup and recovery history (decision record 0240):
//! `GET instance/backup` and `GET instance/recovery`.

use std::sync::Arc;

use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use schemars::JsonSchema;
use serde::Serialize;

use super::Operation;
use crate::error::CoreError;
use crate::state::SharedState;
use crate::web::error::ApiError;

/// The media types a backup is sent as.
pub const MEDIA: &[&str] = &["application/zstd", "application/octet-stream"];

const BACKUP_BUSY: &str = "another backup is being downloaded; wait for it to finish";

fn other(e: anyhow::Error) -> ApiError {
    ApiError::from(CoreError::Other(e))
}

/// Builds a safe, bounded download filename for `Content-Disposition`: keeps up to 16 safe ASCII
/// identifier characters so an edited or non-ASCII marker id cannot inject header syntax or split
/// UTF-8 boundaries.
fn backup_filename(instance_id: &str, now: &picket_api::time::Timestamp) -> String {
    let short: String = instance_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(16)
        .collect();
    let id = if short.is_empty() {
        "instance"
    } else {
        short.as_str()
    };
    format!("picket-backup-{id}-{}.tar.zst", now.strftime("%Y%m%d-%H%M%S"))
}

/// `GET instance/backup`: a backup of the instance, streamed as it is written (module docs of
/// [`super::backup`]). `409` while another one is downloaded; `507` without room on the data
/// disk for the snapshot's copy of `core.db` and the margin. A download that takes no chunk for
/// [`super::STREAM_IDLE`] is ended, and the response then fails rather than ending short.
pub async fn get_backup(
    axum::extract::State(s): axum::extract::State<SharedState>,
) -> Result<axum::response::Response, ApiError> {
    let slot = s
        .recovery
        .begin_backup()
        .ok_or_else(|| ApiError::new(StatusCode::CONFLICT, "busy", BACKUP_BUSY))?;
    // The snapshot holds what the database and its write-ahead log hold together.
    let dir = s.data_dir.clone();
    let margins = s.recovery.margins();
    tokio::task::spawn_blocking(move || super::check_snapshot_room(&dir, margins))
        .await
        .map_err(|e| other(anyhow::anyhow!("the backup's space check stopped: {e}")))?
        .map_err(|room| {
            ApiError::new(
                StatusCode::INSUFFICIENT_STORAGE,
                "no_room",
                room.shortage_message(),
            )
        })?;
    let origin = super::backup::Origin {
        data_dir: s.data_dir.clone(),
        store_root: s.entries.registry().root().to_path_buf(),
        core: Some(s.clone()),
    };
    // The capture runs to its end in a task of its own, holding the backup's slot and the
    // rotation lock (a rotation commits its root and renames its files together: none runs
    // meanwhile), even when the request goes away: a blocking capture isn't cancelled with it.
    let st = s.clone();
    let (snap, slot) = tokio::spawn(async move {
        let _rotation = st.lanca_rt.hold().await;
        let snap = tokio::task::spawn_blocking(move || super::backup::snapshot(&origin)).await;
        (snap, slot)
    })
    .await
    .map_err(|e| other(anyhow::anyhow!("the backup's snapshot stopped: {e}")))?;
    let snap = snap
        .map_err(|e| other(anyhow::anyhow!("the backup's snapshot stopped: {e}")))?
        .map_err(other)?;
    let name = backup_filename(&s.marker.instance_id, &s.clock.now());
    let body = stream(snap, slot, s.recovery.stream_idle());
    Ok((
        [
            (header::CONTENT_TYPE, "application/zstd".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{name}\""),
            ),
            (header::CACHE_CONTROL, "no-store".to_string()),
        ],
        body,
    )
        .into_response())
}

/// The compressed archive as a response body: written on a blocking thread into a channel of
/// chunks. The thread ends when the archive is written, when the response is gone, or when the
/// response takes no chunk for `idle`; the snapshot and the slot go with it. A failure sends an
/// error, so the client sees a failed download, never a short archive.
fn stream(snap: super::backup::Snapshot, slot: super::Slot, idle: std::time::Duration) -> axum::body::Body {
    let (tx, rx) = tokio::sync::mpsc::channel::<std::io::Result<bytes::Bytes>>(4);
    let handle = tokio::runtime::Handle::current();
    // Why the download ended early, beside the data: set without waiting for room in a channel a
    // client may not be draining, so the worker always ends (and frees the slot), and the body
    // then fails rather than ending as if complete.
    let failed: Arc<std::sync::Mutex<Option<String>>> = Arc::default();
    let failed_w = failed.clone();
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let w = ChannelWriter {
            tx,
            handle: handle.clone(),
            idle,
            buf: Vec::with_capacity(CHUNK),
        };
        let mut w = std::io::BufWriter::with_capacity(CHUNK, w);
        let r = snap.write(&mut w).and_then(|n| {
            use std::io::Write;
            w.flush()?;
            Ok(n)
        });
        // The outcome is stored while `w` still holds the channel open: the body reads the slot
        // only once the channel closed, so it never ends clean after a failure.
        match &r {
            Ok(n) => tracing::info!(bytes = n, "a backup was downloaded"),
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), "a backup's download ended early");
                *failed_w.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(format!("{e:#}"));
            }
        }
        drop(w);
        drop(snap);
    });
    let chunks = futures_util::stream::unfold(Some(rx), move |rx| {
        let failed = failed.clone();
        async move {
            let mut rx = rx?;
            match rx.recv().await {
                Some(c) => Some((c, Some(rx))),
                None => failed
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
                    .map(|e| (Err(std::io::Error::other(e)), None)),
            }
        }
    });
    axum::body::Body::from_stream(chunks)
}

const CHUNK: usize = 256 * 1024;

struct ChannelWriter {
    tx: tokio::sync::mpsc::Sender<std::io::Result<bytes::Bytes>>,
    handle: tokio::runtime::Handle,
    idle: std::time::Duration,
    buf: Vec<u8>,
}

impl std::io::Write for ChannelWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.buf.extend_from_slice(buf);
        if self.buf.len() >= CHUNK {
            self.flush()?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let chunk = bytes::Bytes::from(std::mem::replace(&mut self.buf, Vec::with_capacity(CHUNK)));
        match self
            .handle
            .block_on(tokio::time::timeout(self.idle, self.tx.send(Ok(chunk))))
        {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err(std::io::Error::other("the download's client went away")),
            Err(_) => Err(std::io::Error::other(format!(
                "the download took no data for {} s",
                self.idle.as_secs()
            ))),
        }
    }
}

/// `GET instance/recovery`: the recovery or upgrade under way, if any, and the last ones.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct RecoveryView {
    /// The operation under way, if any (only while startup has not yet confirmed an install).
    pub current: Option<Operation>,
    /// The last operations that ended, newest first: the last 5, and any older one whose parked
    /// state is still kept.
    pub recent: Vec<Operation>,
    /// The dataset this core serves: a new one after each recovery.
    pub dataset: String,
}

pub async fn get_recovery(
    axum::extract::State(s): axum::extract::State<SharedState>,
) -> Result<axum::Json<RecoveryView>, ApiError> {
    let dir = s.data_dir.clone();
    let st = tokio::task::spawn_blocking(move || super::read_state(&dir))
        .await
        .map_err(|e| other(anyhow::anyhow!("{e}")))?
        .map_err(other)?;
    Ok(axum::Json(RecoveryView {
        current: st.current,
        recent: st.recent,
        dataset: s.recovery.dataset.clone(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_filename_keeps_valid_short_id_and_sanitizes_untrusted_values() {
        let now = crate::util::parse_ts("2026-12-20T01:02:03.000000Z").unwrap();
        assert_eq!(
            backup_filename("0123456789abcdef9999999999999999", &now),
            "picket-backup-0123456789abcdef-20261220-010203.tar.zst"
        );
        // Header injection, path traversal, quotes and control characters are stripped and bounded.
        let crafted = backup_filename("bad\"\r\nX-Injected: 1/../../etc/passwd", &now);
        assert_eq!(crafted, "picket-backup-badX-Injected1et-20261220-010203.tar.zst");
        assert!(
            !crafted
                .chars()
                .any(|c| c.is_control() || matches!(c, '"' | '/' | '\\'))
        );
        // Multi-byte UTF-8 straddling byte 16 never panics or leaks unbounded input.
        let unicode = format!("a{}", "é".repeat(40));
        assert_eq!(
            backup_filename(&unicode, &now),
            "picket-backup-a-20261220-010203.tar.zst"
        );
        // All non-ASCII / punctuation falls back cleanly.
        assert_eq!(
            backup_filename("ééé\"/\r\n", &now),
            "picket-backup-instance-20261220-010203.tar.zst"
        );
        // Long ASCII ids are capped to 16 chars.
        let long = "a".repeat(10_000);
        assert_eq!(
            backup_filename(&long, &now),
            format!("picket-backup-{}-20261220-010203.tar.zst", "a".repeat(16))
        );
    }
}
