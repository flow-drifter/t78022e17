//! Diagnostics relayed to picket-edge (#248). The edge's service decides where diagnostic lines
//! go: `<ssd_dir>/logs/edge.log` while its SSD passes its checks, else stderr (the journal, on
//! UniFi the eMMC). picket-edge-helper and picket-edge-update don't check the SSD themselves:
//! they send each line as one datagram to the socket the service binds in its runtime directory
//! ([`SOCKET_NAME`]), and the service writes it as one of its own. A line the socket doesn't
//! take (no service, a full queue) goes to their own stderr, as before.
//!
//! The socket is `0660` in the service's runtime directory (`picket:picket`, `0770`): the
//! helper reaches it through its supplementary group `picket`, the updater as root. Each sender
//! starts its lines with its own name; the service only makes them one-line-safe.
//!
//! picket-edge-update doesn't depend on this crate: it mirrors [`DEFAULT_SOCKET`],
//! [`MAX_DATAGRAM`] and [`LOOSE_BITS`] (a test there checks they match).

use std::io::{self, IsTerminal as _, Write as _};
use std::os::unix::net::UnixDatagram;
use std::path::PathBuf;

/// The socket's name in the edge's runtime directory.
pub const SOCKET_NAME: &str = "diag.sock";
/// The socket under the edge's default runtime directory (`/run/picket`).
pub const DEFAULT_SOCKET: &str = "/run/picket/diag.sock";
/// The longest datagram: a sender cuts longer text, the service reads no more.
pub const MAX_DATAGRAM: usize = 16 << 10;
/// Mode bits the service refuses on `<ssd_dir>/logs` and its `edge.log`: group and others may at
/// most read the logs (`0750` / `0640`, as created).
pub const LOOSE_BITS: u32 = 0o027;

/// One process's way to the edge's relay socket.
pub struct Relay {
    /// `None` when stderr is a terminal: an interactive run keeps its lines there.
    sock: Option<UnixDatagram>,
    path: PathBuf,
}

impl Relay {
    /// Relays to `path`, unless stderr is a terminal.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        let sock = (!io::stderr().is_terminal())
            .then(|| {
                let s = UnixDatagram::unbound().ok()?;
                // Never wait on the service: a full queue sends the line to stderr instead.
                s.set_nonblocking(true).ok()?;
                Some(s)
            })
            .flatten();
        Self {
            sock,
            path: path.into(),
        }
    }

    /// Whether lines are relayed at all (stderr isn't a terminal).
    pub fn relays(&self) -> bool {
        self.sock.is_some()
    }

    /// Sends `line` to the service (cut to [`MAX_DATAGRAM`]), or to stderr if it isn't taken.
    pub fn send(&self, line: &[u8]) {
        let cut = line.get(..MAX_DATAGRAM).unwrap_or(line);
        if let Some(s) = &self.sock
            && s.send_to(cut, &self.path).is_ok_and(|n| n == cut.len())
        {
            return;
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "nowhere left to report a failed stderr write"
        )]
        let _ = io::stderr().lock().write_all(line);
    }
}

/// A panic as one record: what the default hook prints (thread, place, message, and a backtrace
/// when `RUST_BACKTRACE` asks for one), ending in a newline.
pub fn panic_text(info: &std::panic::PanicHookInfo<'_>) -> String {
    let thread = std::thread::current();
    let mut s = format!("thread '{}' {info}", thread.name().unwrap_or("<unnamed>"));
    let bt = std::backtrace::Backtrace::capture();
    if bt.status() == std::backtrace::BacktraceStatus::Captured {
        s.push_str("\nstack backtrace:\n");
        s.push_str(&bt.to_string());
    }
    if !s.ends_with('\n') {
        s.push('\n');
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relays_whole_lines_and_cuts_long_ones() {
        let d = tempfile::tempdir_in(crate::socket_test_base()).unwrap();
        let path = d.path().join(SOCKET_NAME);
        let rx = UnixDatagram::bind(&path).unwrap();
        // Built directly: the test runner's stderr may be a terminal.
        let relay = Relay {
            sock: Some(UnixDatagram::unbound().unwrap()),
            path: path.clone(),
        };
        assert!(relay.relays());
        relay.send(b"picket-edge-helper: one\n");
        let mut buf = vec![0u8; MAX_DATAGRAM + 1];
        let n = rx.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"picket-edge-helper: one\n");
        relay.send(&vec![b'x'; MAX_DATAGRAM + 100]);
        assert_eq!(rx.recv(&mut buf).unwrap(), MAX_DATAGRAM);
    }

    #[test]
    fn panic_text_names_the_thread_and_place() {
        let got = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let g = std::sync::Arc::clone(&got);
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| *g.lock().unwrap() = panic_text(info)));
        let r = std::thread::Builder::new()
            .name("worker".into())
            .spawn(|| panic!("boom"))
            .unwrap()
            .join();
        std::panic::set_hook(prev);
        assert!(r.is_err());
        let text = got.lock().unwrap().clone();
        assert!(text.starts_with("thread 'worker' panicked at "), "{text}");
        assert!(text.contains("boom\n"), "{text}");
    }
}
