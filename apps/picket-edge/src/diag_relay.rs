//! The relay socket (#248, [`picket_api::diag_relay`]): picket-edge-helper and
//! picket-edge-update send their diagnostic lines here, one per datagram, and the service writes
//! them as its own ([`crate::diag_log`]): to the SSD while it passes, else to stderr.
//!
//! Bound at `<runtime_dir>/diag.sock` (`0660`) only while the service routes its lines
//! ([`crate::diag_log::routed`]); otherwise the senders find no socket and keep their stderr.
//! At exit [`stop`] unlinks it first, so a sender falls back to its stderr from then on, and
//! waits for the reader to write what is still queued. A datagram sent in the instant between a
//! sender resolving the path and the unlink may still land after the last read and be lost.

use std::fs;
use std::io;
use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use picket_api::diag_relay::{MAX_DATAGRAM, SOCKET_NAME};

/// How long the reader waits for a datagram before it looks whether [`stop`] was asked for.
const POLL: Duration = Duration::from_millis(200);

/// The bound socket, until [`stop`].
static BOUND: Mutex<Option<Bound>> = Mutex::new(None);

/// A bound relay socket and the thread reading it.
struct Bound {
    path: PathBuf,
    stop: Arc<AtomicBool>,
    reader: JoinHandle<()>,
}

/// Binds `<runtime_dir>/diag.sock` and reads it on its own thread. A stale socket from an
/// earlier run is replaced; any other file there is left alone and fails the bind.
pub fn start(runtime_dir: &Path) -> io::Result<()> {
    let bound = bind(runtime_dir, crate::diag_log::relayed)?;
    *BOUND.lock().unwrap_or_else(PoisonError::into_inner) = Some(bound);
    Ok(())
}

/// Unlinks the socket, then waits for the reader to write the datagrams still queued on it
/// (before the final flush).
pub fn stop() {
    let bound = BOUND.lock().unwrap_or_else(PoisonError::into_inner).take();
    if let Some(b) = bound {
        b.stop();
    }
}

/// Binds the socket with its mode set before it appears under its name (bound to a temporary
/// name, chmod'd there, then renamed over `diag.sock`, as [`crate::admin::bind`] does), and
/// starts a thread passing each datagram, cleaned, to `sink`.
fn bind(runtime_dir: &Path, sink: impl Fn(Vec<u8>) + Send + 'static) -> io::Result<Bound> {
    let path = runtime_dir.join(SOCKET_NAME);
    match fs::symlink_metadata(&path) {
        Ok(m) if m.file_type().is_socket() => {}
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} exists and isn't a socket", path.display()),
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let tmp = runtime_dir.join(crate::fsutil::tmp_name(SOCKET_NAME));
    let sock = UnixDatagram::bind(crate::admin::sun_path(&tmp)?)?;
    // The helper reaches it through its group `picket`; the updater is root.
    let placed = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o660))
        .and_then(|()| sock.set_read_timeout(Some(POLL)))
        .and_then(|()| fs::rename(&tmp, &path));
    if let Err(e) = placed {
        #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    let stop = Arc::new(AtomicBool::new(false));
    let s = Arc::clone(&stop);
    let reader = std::thread::Builder::new()
        .name("diag-relay".into())
        .spawn(move || read(&sock, &s, sink));
    match reader {
        Ok(reader) => Ok(Bound { path, stop, reader }),
        Err(e) => {
            #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
            let _ = fs::remove_file(&path);
            Err(e)
        }
    }
}

impl Bound {
    /// Unlinks the socket, then joins the reader once it has read what is queued.
    fn stop(self) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a socket left behind is replaced at the next start"
        )]
        let _ = fs::remove_file(&self.path);
        self.stop.store(true, Ordering::Relaxed);
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a reader that panicked has already reported it through the panic hook"
        )]
        let _ = self.reader.join();
    }
}

/// Reads datagrams until the socket fails, or, once `stop` is set, until none are queued.
fn read(sock: &UnixDatagram, stop: &AtomicBool, sink: impl Fn(Vec<u8>)) {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        match sock.recv(&mut buf) {
            Ok(n) => {
                if let Some(line) = clean(buf.get(..n).unwrap_or_default()) {
                    sink(line);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
            }
            Err(_) => return,
        }
    }
}

/// A datagram as text that stays one record: invalid UTF-8 and control characters other than
/// newlines and tabs replaced, ending in one newline. `None` for an empty datagram.
fn clean(b: &[u8]) -> Option<Vec<u8>> {
    if b.is_empty() {
        return None;
    }
    let text: String = String::from_utf8_lossy(b)
        .chars()
        .map(|c| match c {
            '\n' | '\t' => c,
            c if c.is_control() => ' ',
            c => c,
        })
        .collect();
    let mut out = text.trim_end_matches('\n').as_bytes().to_vec();
    out.push(b'\n');
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleans_datagrams_into_one_record() {
        assert_eq!(
            clean(b"picket-edge-helper: a\x1b[0m\r\n\n").unwrap(),
            b"picket-edge-helper: a [0m \n"
        );
        assert_eq!(clean(b"two\nlines").unwrap(), b"two\nlines\n");
        assert_eq!(clean(b"\xff").unwrap(), "\u{fffd}\n".as_bytes());
        assert_eq!(clean(b""), None, "an empty datagram is no line");
    }

    #[test]
    fn replaces_only_a_stale_socket() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join(SOCKET_NAME);
        fs::write(&path, b"").unwrap();
        assert_eq!(start(d.path()).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert!(path.is_file(), "left alone");
        assert_eq!(
            fs::read_dir(d.path()).unwrap().count(),
            1,
            "no temporary socket left"
        );
    }

    #[test]
    fn binds_for_the_group_and_unlinks_at_stop() {
        let d = tempfile::tempdir_in(picket_api::socket_test_base()).unwrap();
        let path = d.path().join(SOCKET_NAME);
        // A socket an earlier run left behind is replaced.
        drop(UnixDatagram::bind(&path).unwrap());
        start(d.path()).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o660);
        assert_eq!(fs::read_dir(d.path()).unwrap().count(), 1, "renamed into place");
        let tx = UnixDatagram::unbound().unwrap();
        tx.send_to(b"picket-edge-update: queued\n", &path).unwrap();
        stop();
        assert!(!path.exists());
        // Senders now find no socket and keep their stderr.
        assert!(tx.send_to(b"late\n", &path).is_err());
    }

    #[test]
    fn stop_writes_what_is_queued_and_joins_the_reader() {
        let d = tempfile::tempdir_in(picket_api::socket_test_base()).unwrap();
        let path = d.path().join(SOCKET_NAME);
        let got = Arc::new(Mutex::new(Vec::new()));
        let g = Arc::clone(&got);
        let bound = bind(d.path(), move |line| g.lock().unwrap().push(line)).unwrap();
        let tx = UnixDatagram::unbound().unwrap();
        tx.send_to(b"one\n", &path).unwrap();
        tx.send_to(b"", &path).unwrap();
        tx.send_to(b"two", &path).unwrap();
        let started = std::time::Instant::now();
        bound.stop();
        // Joined: every queued line is written, the empty datagram skipped, and no reader left.
        assert!(started.elapsed() < POLL * 10, "{:?}", started.elapsed());
        assert_eq!(*got.lock().unwrap(), [b"one\n".to_vec(), b"two\n".to_vec()]);
        assert_eq!(Arc::strong_count(&got), 1, "the reader's sink is dropped");
    }
}
