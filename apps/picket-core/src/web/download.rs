//! Response bodies for downloads that a slow client can't hold on to: each gives up what it holds
//! (a file, a blocking thread, a slot) after a time limit, and then fails rather than ending as if
//! the file were whole.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::body::Body;
use bytes::Bytes;
use futures_util::StreamExt as _;
use tokio::sync::mpsc;

/// How long any file download may take, besides the time its size allows ([`MIN_RATE`]).
const FILE_GRACE: Duration = Duration::from_secs(60);
/// The average rate in bytes per second below which a file download is ended: 64 kbit/s, far
/// slower than a usable network link. An open download keeps a replaced file on the disk, so it
/// can't go on for ever, whether its client stopped reading or takes a few bytes at a time.
const MIN_RATE: u64 = 8 * 1024;

/// What a [`body`] is written to. Dropping it without [`BodyWriter::finish`] fails the response.
pub struct BodyWriter {
    tx: mpsc::Sender<Bytes>,
    whole: Arc<AtomicBool>,
}

impl BodyWriter {
    /// Sends a chunk from a blocking thread. An error when the client went away or took no chunk
    /// for `idle`.
    pub fn send_blocking(&self, chunk: impl Into<Bytes>, idle: Duration) -> std::io::Result<()> {
        let send = async { tokio::time::timeout(idle, self.tx.send(chunk.into())).await };
        match tokio::runtime::Handle::current().block_on(send) {
            Ok(sent) => sent.map_err(|_| std::io::Error::other("the download's client went away")),
            Err(_) => {
                tracing::warn!(idle_s = idle.as_secs(), "a download stalled");
                Err(std::io::Error::other("the download stalled"))
            }
        }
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

/// The `len` bytes of `file`, read a small chunk at a time as the client takes them (a client may
/// open thousands of downloads), for at most the time `len` allows.
pub fn file_body(file: tokio::fs::File, len: u64) -> Body {
    let (writer, body) = body(1);
    let limit = FILE_GRACE + Duration::from_secs(len / MIN_RATE);
    tokio::spawn(async move {
        let mut chunks = tokio_util::io::ReaderStream::new(file);
        let send = async {
            // A chunk is read only once there is room for it.
            while let Ok(room) = writer.tx.reserve().await {
                match chunks.next().await {
                    Some(Ok(chunk)) => room.send(chunk),
                    Some(Err(e)) => {
                        tracing::warn!(error = %e, "cannot read a file being downloaded");
                        return false;
                    }
                    None => return true,
                }
            }
            false
        };
        match tokio::time::timeout(limit, send).await {
            Ok(true) => writer.finish(),
            Ok(false) => {}
            Err(_) => tracing::debug!(limit_s = limit.as_secs(), "a file download took too long"),
        }
    });
    body
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEN: usize = 1024 * 1024;

    async fn file() -> tokio::fs::File {
        use std::io::{Seek as _, Write as _};
        let mut f = tempfile::tempfile().unwrap();
        f.write_all(&vec![b'x'; LEN]).unwrap();
        f.rewind().unwrap();
        tokio::fs::File::from_std(f)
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
        let body = file_body(file().await, LEN as u64);
        assert_eq!(read(body, Duration::from_millis(500)).await, (LEN, true));
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_trickles_or_stalls_is_ended_with_an_error() {
        for pause in [Duration::from_secs(5), Duration::from_secs(3600)] {
            let (n, whole) = read(file_body(file().await, LEN as u64), pause).await;
            assert!(!whole && n < LEN, "{pause:?}: {n}");
        }
    }

    // On the real clock: a paused one stands still while a blocking thread runs.
    #[tokio::test]
    async fn a_stalled_blocking_writer_gives_up_and_the_body_fails() {
        let (writer, body) = body(1);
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
