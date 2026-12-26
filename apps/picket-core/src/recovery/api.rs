//! The UI API of instance backup and recovery history (decision record 0240):
//! `GET instance/backup` and `GET instance/recovery`.

use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use schemars::JsonSchema;
use serde::Serialize;

use super::Operation;
use crate::error::CoreError;
use crate::state::SharedState;
use crate::web::download::BodyWriter;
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
/// [`super::STREAM_IDLE`], or is slower than 64 kbit/s on average, is ended, and the response then
/// fails rather than ending short.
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
    // The reason goes to the administrator: a damaged file's names it and says what to do.
    let snap = snap
        .map_err(|e| other(anyhow::anyhow!("the backup's snapshot stopped: {e}")))?
        .map_err(|e| {
            let why = format!("cannot take the backup: {e:#}");
            tracing::error!(error = %why, "a backup failed");
            ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "backup_failed", why)
        })?;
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
/// client takes the chunks too slowly ([`BodyWriter::send`]); the snapshot and the slot go with it.
/// After a failure the client sees a failed download, never a short archive.
fn stream(snap: super::backup::Snapshot, slot: super::Slot, idle: std::time::Duration) -> axum::body::Body {
    let (body, response) = crate::web::download::body(4);
    tokio::task::spawn_blocking(move || {
        let slot = slot;
        let mut w = ChannelWriter {
            body,
            idle,
            buf: Vec::with_capacity(CHUNK),
        };
        let r = snap.write(&mut w).and_then(|n| {
            use std::io::Write;
            w.flush()?;
            Ok(n)
        });
        // Before the response ends: its client may ask for another backup at once.
        drop(snap);
        drop(slot);
        match r {
            Ok(n) => {
                tracing::info!(bytes = n, "a backup was downloaded");
                w.body.finish();
            }
            Err(e) => tracing::warn!(error = %format!("{e:#}"), "a backup's download ended early"),
        }
    });
    response
}

const CHUNK: usize = 256 * 1024;

struct ChannelWriter {
    body: BodyWriter,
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
        let chunk = std::mem::replace(&mut self.buf, Vec::with_capacity(CHUNK));
        self.body.send_blocking(chunk, self.idle)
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
