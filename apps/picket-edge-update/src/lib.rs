//! picket-edge-update: the root installer and updater (edge.md §14–§15, edge-unifi.md §2,
//! security.md §3). A small oneshot with no DNS, network, TLS or async code; its normal
//! dependencies are allowlisted (build-and-test.md §4).
//!
//! # The contract with picket-edge
//!
//! picket-edge is untrusted as seen by the updater (README §2): everything it writes is checked
//! for size and syntax, opened with `O_NOFOLLOW` relative to a directory the updater opened, and
//! never written to. The paths are in [`platform::LAYOUT`].
//!
//! **The edge writes** (under `data_dir`, from `edge.json`, default `/data/picket/var`):
//! - `releases/pending.json` carries the signed manifest, signature, offer digest,
//!   target version, local transfer ID, optional request ID and downgrade source.
//!   The edge writes it
//!   atomically (up to 512 KiB including JSON escaping) only while no
//!   `pending.json` exists (`picket-edge-update.path` starts the updater on `PathExists=`). The
//!   lock owner retires the request once the result is durable and the edge no longer
//!   needs rollback. A lock timeout leaves the request and result alone. A replacement
//!   request written during the run (another inode) stays for the next run.
//!   Anything that isn't a regular file, isn't JSON or names an invalid version ends with
//!   `stage: "pending"`.
//! - `releases/guard.json` ([`guard`]) has the form of `pending.json` and asks to update this gateway's
//!   own `picket-unifi-guard` to the edge's release. The guard itself lies where the edge downloaded it,
//!   in `ap-guards/bin/<manifest digest>/`. The updater deletes the request whatever comes of it.
//! - `.update-ready.json` holds the candidate's `ready_version` and the updater's
//!   random `result_id`. The updater also checks the edge service is active.
//!
//! **The updater writes**:
//! - `/data/picket/bin/update-result.json` (`root:picket`, 0640, tmp → rename):
//!   `{"result_id": "<16 hex>", "request_id": <copied from pending.json>, "transfer_id"?: <u64>,
//!   "outcome": "ok" | "failed", "stage"?: "stage" | "verify" | "units" | "readiness" |
//!   "rollback" | "superseded" | "pending", "version": "X.Y.Z" (empty for an invalid
//!   pending.json), "at": "<RFC 3339, µs, Z>", "previous"?: [<earlier results>]}`. Each run
//!   writes at most one result, with a fresh random `result_id`, and keeps earlier results in a
//!   bounded `previous` list so a later outcome cannot hide an unimported failure. A terminal
//!   result retires the request. Transport and local staging failures are retryable. See
//!   docs/edge-release.md for the socket protocol and the difference between starting a download
//!   and completing a handoff.
//! - `/data/picket/bin/<version>/` and the four binaries inside it are `root:picket` 0755.
//!   The root-owned `bin/current` symlink points to `<version>`. Only the current and
//!   previous versions are kept.
//! - The units in `/etc/systemd/system` ([`units`]): the edge runs as
//!   `bin/current/picket-edge run --config <edge.json> --data-dir <data_dir>`, `Type=notify`; the
//!   update service as `bin/current/picket-edge-update --data-dir <data_dir>`, the `data_dir` its units
//!   were written for ([`cli`]).
//! - On `install` only: `<data_dir>/ssd-id` and `<ssd_dir>/.picket-ssd`, both `picket:picket`
//!   0640 holding the same 32 lowercase hex digits and a newline (edge-unifi.md §1).
//!
//! **Readiness** requires the matching report within 120 seconds of a service restart.
//! The candidate first proves it can serve the previous policy offline. See docs/edge-release.md.

#![cfg_attr(
    test,
    allow(
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        clippy::disallowed_methods,
        reason = "test code may cast freely; non-test code denies lossy casts"
    )
)]
#![doc(html_no_source)]

pub mod accounts;
pub mod api;
pub mod cli;
pub mod error;
pub mod fsx;
pub mod guard;
pub mod hostinfo;
pub mod install;
pub mod lock;
pub mod platform;
pub mod release;
pub mod result;
pub mod snapshot;
pub mod system;
pub mod systemd;
pub mod uninstall;
pub mod units;
pub mod update;

#[cfg(test)]
mod testing;
#[cfg(test)]
mod tests;

/// This binary's release version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(all(target_os = "linux", feature = "package-ci"))]
#[path = "../../../build-support/e2_package_version.rs"]
mod e2_package_version;

fn release_version() -> &'static str {
    #[cfg(all(target_os = "linux", feature = "package-ci"))]
    if let Some(version) = e2_package_version::stamped_version(api::is_release_version) {
        return version;
    }
    VERSION
}

/// Whether [`log`] relays to the edge ([`relay_logs`]).
static RELAY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// From now on, [`log`] and panics go to the edge's diagnostics relay (#248,
/// `picket_api::diag_relay`), which writes them to the SSD while it passes, else to the journal;
/// a line the relay doesn't take goes to stderr. Only the update the service runs relays: the
/// other commands' callers read their stderr. Not when stderr is a terminal (a manual run).
pub fn relay_logs() {
    use std::io::IsTerminal as _;
    if std::io::stderr().is_terminal() {
        return;
    }
    RELAY.store(true, std::sync::atomic::Ordering::Relaxed);
    std::panic::set_hook(Box::new(|info| {
        let thread = std::thread::current();
        let mut text = format!(
            "picket-edge-update: thread '{}' {info}",
            thread.name().unwrap_or("<unnamed>")
        );
        let bt = std::backtrace::Backtrace::capture();
        if bt.status() == std::backtrace::BacktraceStatus::Captured {
            text.push_str(&format!("\nstack backtrace:\n{bt}"));
        }
        emit(&text);
    }));
}

/// `text` for a terminal or a log line, with every control character replaced. For names and messages
/// that didn't come from the updater itself.
pub(crate) fn printable(text: &str) -> String {
    text.replace(char::is_control, "\u{fffd}")
}

/// One line to the journal (stderr under systemd), or to the edge's relay ([`relay_logs`]).
pub fn log(msg: &str) {
    emit(&format!("picket-edge-update: {msg}"));
}

fn emit(line: &str) {
    let mut line = line.to_owned();
    if !line.ends_with('\n') {
        line.push('\n');
    }
    if RELAY.load(std::sync::atomic::Ordering::Relaxed)
        && relay(std::path::Path::new(api::DIAG_SOCKET), line.as_bytes())
    {
        return;
    }
    #[expect(
        clippy::let_underscore_must_use,
        reason = "nowhere left to report a failed stderr write; a panic here would abort"
    )]
    let _ = std::io::Write::write_all(&mut std::io::stderr().lock(), line.as_bytes());
}

/// Sends `line` (cut to the relay's limit) as one datagram to `socket`, never waiting on the
/// edge.
fn relay(socket: &std::path::Path, line: &[u8]) -> bool {
    let cut = line.get(..api::MAX_DIAG_DATAGRAM).unwrap_or(line);
    std::os::unix::net::UnixDatagram::unbound().is_ok_and(|s| {
        s.set_nonblocking(true).is_ok() && s.send_to(cut, socket).is_ok_and(|n| n == cut.len())
    })
}

#[cfg(test)]
mod relay_tests {
    #[test]
    fn relays_one_datagram_or_reports_it_wasnt_taken() {
        let d = tempfile::tempdir_in(picket_api::socket_test_base()).unwrap();
        let path = d.path().join("diag.sock");
        assert!(!super::relay(&path, b"x\n"), "no edge: stderr");
        let rx = std::os::unix::net::UnixDatagram::bind(&path).unwrap();
        assert!(super::relay(&path, b"picket-edge-update: one\n"));
        let mut buf = vec![0u8; super::api::MAX_DIAG_DATAGRAM + 1];
        let n = rx.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"picket-edge-update: one\n");
        assert!(super::relay(
            &path,
            &vec![b'x'; super::api::MAX_DIAG_DATAGRAM + 1]
        ));
        assert_eq!(rx.recv(&mut buf).unwrap(), super::api::MAX_DIAG_DATAGRAM);
    }
}
