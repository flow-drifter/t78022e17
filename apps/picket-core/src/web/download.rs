//! Response bodies for downloads that a slow client can't hold on to: each gives up what it holds
//! (a file, a blocking thread, a slot) after a time limit, and then fails rather than ending as if
//! the file were whole.

use std::collections::HashMap;
use std::fs::File;
use std::os::unix::fs::{FileExt as _, MetadataExt as _};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError, Weak};
use std::time::Duration;

use axum::body::Body;
use bytes::Bytes;
use tokio::sync::mpsc;

/// How long any file download may take, besides the time its size allows ([`MIN_RATE`]).
const FILE_GRACE: Duration = Duration::from_secs(60);
/// The average rate in bytes per second below which a download is ended: 64 kbit/s, far
/// slower than a usable network link. An open download keeps a replaced file on the disk, so it
/// can't go on for ever, whether its client stopped reading or takes a few bytes at a time.
const MIN_RATE: u64 = 8_000;
/// Bytes read from a file at a time.
const FILE_CHUNK: usize = 4 * 1024;

/// What a [`body`] is written to. Dropping it without [`BodyWriter::finish`] fails the response.
pub struct BodyWriter {
    tx: mpsc::Sender<Bytes>,
    whole: Arc<AtomicBool>,
    /// Bytes sent with [`BodyWriter::send`], and the time spent waiting for the client to take them.
    sent: u64,
    waited: Duration,
}

impl BodyWriter {
    /// Sends a chunk. An error when the client went away or took no chunk
    /// for `idle`, or takes them slower than [`MIN_RATE`].
    pub async fn send(&mut self, chunk: impl Into<Bytes>, idle: Duration) -> std::io::Result<()> {
        let chunk = chunk.into();
        self.sent += chunk.len() as u64;
        let slowest = idle + Duration::from_secs(self.sent / MIN_RATE);
        let limit = idle.min(slowest.saturating_sub(self.waited));
        let start = tokio::time::Instant::now();
        let result = tokio::time::timeout(limit, self.tx.send(chunk)).await;
        self.waited += start.elapsed();
        match result {
            Ok(sent) => sent.map_err(|_| std::io::Error::other("the download's client went away")),
            Err(_) => {
                tracing::warn!(limit_s = limit.as_secs(), "a download stalled");
                Err(std::io::Error::other("the download stalled"))
            }
        }
    }

    /// [`BodyWriter::send`] from a blocking thread.
    pub fn send_blocking(&mut self, chunk: impl Into<Bytes>, idle: Duration) -> std::io::Result<()> {
        tokio::runtime::Handle::current().block_on(self.send(chunk, idle))
    }

    /// The body is complete.
    pub fn finish(self) {
        // Stored while `tx` still holds the channel open: the body reads it once the channel closes.
        self.whole.store(true, Ordering::Release);
    }
}

/// A body of the chunks sent to the writer, `capacity` of them waiting at most.
pub fn body(capacity: usize) -> (BodyWriter, Body) {
    let (tx, rx) = mpsc::channel(capacity);
    let whole = Arc::new(AtomicBool::new(false));
    let writer = BodyWriter {
        tx,
        whole: whole.clone(),
        sent: 0,
        waited: Duration::ZERO,
    };
    let chunks = futures_util::stream::unfold(Some(rx), move |rx| {
        let whole = whole.clone();
        async move {
            let mut rx = rx?;
            match rx.recv().await {
                Some(c) => Some((Ok(c), Some(rx))),
                None if whole.load(Ordering::Acquire) => None,
                None => Some((Err(std::io::Error::other("the download stopped early")), None)),
            }
        }
    });
    (writer, Body::from_stream(chunks))
}

/// Open files by device and inode.
type OpenFiles = HashMap<(u64, u64), Weak<File>>;

/// The files being downloaded.
static OPEN: LazyLock<Mutex<OpenFiles>> = LazyLock::new(Mutex::default);

/// The handle other downloads of the same file already use, or `file`: however many downloads
/// clients open, core holds one descriptor per file.
fn shared(file: File, meta: &std::fs::Metadata) -> Arc<File> {
    let key = (meta.dev(), meta.ino());
    let mut open = OPEN.lock().unwrap_or_else(PoisonError::into_inner);
    // While its handle is open, no other file can take its inode.
    if let Some(f) = open.get(&key).and_then(Weak::upgrade) {
        return f;
    }
    open.retain(|_, f| f.strong_count() > 0);
    let file = Arc::new(file);
    open.insert(key, Arc::downgrade(&file));
    file
}

/// The first `len` bytes of `file` (all of it for `None`) and their count, read a small chunk at a
/// time as the client takes them (a client may open thousands of downloads), for at most the time
/// their count allows.
pub fn file_body(file: File, len: Option<u64>) -> std::io::Result<(Body, u64)> {
    let meta = file.metadata()?;
    let len = len.unwrap_or(meta.len());
    let file = shared(file, &meta);
    let (writer, body) = body(1);
    let limit = FILE_GRACE + Duration::from_secs(len / MIN_RATE);
    tokio::spawn(async move {
        let send = async {
            let mut at = 0;
            while at < len {
                // A chunk is read only once there is room for it.
                let Ok(room) = writer.tx.reserve().await else {
                    return Ok(false);
                };
                let mut chunk = vec![0; FILE_CHUNK.min(usize::try_from(len - at).unwrap_or(FILE_CHUNK))];
                let file = file.clone();
                let chunk =
                    tokio::task::spawn_blocking(move || file.read_exact_at(&mut chunk, at).map(|()| chunk))
                        .await
                        .map_err(std::io::Error::other)??;
                at += chunk.len() as u64;
                room.send(chunk.into());
            }
            Ok::<_, std::io::Error>(true)
        };
        match tokio::time::timeout(limit, send).await {
            Ok(Ok(true)) => writer.finish(),
            Ok(Ok(false)) => {}
            Ok(Err(e)) => tracing::warn!(error = %e, "cannot read a file being downloaded"),
            Err(_) => tracing::debug!(limit_s = limit.as_secs(), "a file download took too long"),
        }
    });
    Ok((body, len))
}

#[cfg(test)]
mod tests {
    use futures_util::StreamExt as _;

    use super::*;

    const LEN: usize = 1024 * 1024;

    fn file() -> File {
        let f = tempfile::tempfile().unwrap();
        f.write_all_at(&vec![b'x'; LEN], 0).unwrap();
        f
    }

    /// Reads the body with a pause before each chunk: the bytes read, and whether it ended whole.
    async fn read(body: Body, pause: Duration) -> (usize, bool) {
        let mut chunks = body.into_data_stream();
        let mut n = 0;
        loop {
            tokio::time::sleep(pause).await; // flaky-ok: paused clock
            match chunks.next().await {
                Some(Ok(c)) => n += c.len(),
                Some(Err(_)) => return (n, false),
                None => return (n, true),
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_client_gets_the_whole_file() {
        // 256 chunks of 4 KiB in 128 s: 8 KiB/s.
        let (body, len) = file_body(file(), None).unwrap();
        assert_eq!(len, LEN as u64);
        assert_eq!(read(body, Duration::from_millis(500)).await, (LEN, true));
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_trickles_or_stalls_is_ended_with_an_error() {
        for pause in [Duration::from_secs(5), Duration::from_secs(3600)] {
            let (n, whole) = read(file_body(file(), None).unwrap().0, pause).await;
            assert!(!whole && n < LEN, "{pause:?}: {n}");
        }
    }

    /// Sends 64 chunks of 256 KiB, as a backup does, to a client that takes one each `pause`.
    async fn sent_at(pause: Duration) -> bool {
        const CHUNK: usize = 256 * 1024;
        let (mut writer, body) = body(4);
        let client = tokio::spawn(read(body, pause));
        let sending = async move {
            for _ in 0..64 {
                writer.send(vec![b'x'; CHUNK], Duration::from_secs(60)).await?;
            }
            // Dropped without this after a failure, which ends the client's body.
            writer.finish();
            Ok::<_, std::io::Error>(())
        };
        let sent = sending.await.is_ok();
        let (n, whole) = client.await.unwrap();
        assert_eq!((sent, n == 64 * CHUNK), (whole, whole));
        whole
    }

    #[tokio::test(start_paused = true)]
    async fn a_writer_ends_by_the_average_rate_and_not_the_total_time() {
        // 10 KiB/s: 27 minutes in all.
        assert!(sent_at(Duration::from_millis(25_600)).await);
        // 5 KiB/s, always within the idle limit.
        assert!(!sent_at(Duration::from_millis(51_200)).await);
    }

    #[tokio::test]
    async fn downloads_of_one_file_share_its_handle() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("list");
        let open = || {
            let f = File::open(&path).unwrap();
            let meta = f.metadata().unwrap();
            shared(f, &meta)
        };
        std::fs::write(&path, "one").unwrap();
        let (a, b) = (open(), open());
        assert!(Arc::ptr_eq(&a, &b));
        // A new version is another file; the old one stays readable.
        std::fs::write(dir.path().join("new"), "two").unwrap();
        std::fs::rename(dir.path().join("new"), &path).unwrap();
        assert!(!Arc::ptr_eq(&a, &open()));
        let mut old = [0; 3];
        a.read_exact_at(&mut old, 0).unwrap();
        assert_eq!(&old, b"one");
    }

    // On the real clock: a paused one stands still while a blocking thread runs.
    #[tokio::test]
    async fn a_stalled_blocking_writer_gives_up_and_the_body_fails() {
        let (mut writer, body) = body(1);
        let sent = tokio::task::spawn_blocking(move || {
            (0..9)
                .take_while(|_| {
                    writer
                        .send_blocking(vec![b'x'; 10], Duration::from_millis(50))
                        .is_ok()
                })
                .count()
        });
        assert_eq!(sent.await.unwrap(), 1);
        assert_eq!(read(body, Duration::ZERO).await, (10, false));
    }
}
