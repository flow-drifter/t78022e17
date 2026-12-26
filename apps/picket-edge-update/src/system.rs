//! Everything the updater asks of the host, behind one trait so tests can run every step against
//! a temporary root with a fake systemd (`crate::testing::FakeSystem`).
//!
//! The real implementation runs the system's own tools (`systemctl`, `systemd-sysusers`,
//! `systemd-analyze`, `ubnt-device-info`) with a clean environment, a timeout and an output cap
//! (README §2, Bounded), and reads `/proc` directly.

use std::fs::{File, Metadata};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

/// A finished command.
#[derive(Clone, Debug, Default)]
pub struct CmdOutput {
    /// The exit code; `None` if a signal ended it.
    pub status: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl CmdOutput {
    pub fn success(&self) -> bool {
        self.status == Some(0)
    }

    /// The first line of stdout, trimmed (`systemctl is-enabled` and `is-active` print one word).
    pub fn word(&self) -> &str {
        self.stdout.lines().next().unwrap_or("").trim()
    }
}

/// Why a bounded command failed.
#[derive(Debug)]
pub enum RunError {
    Spawn(io::Error),
    Timeout,
    OutputTooLarge,
    Io(io::Error),
}

impl std::fmt::Display for RunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RunError::Spawn(e) => write!(f, "couldn't start: {e}"),
            RunError::Timeout => f.write_str("timed out"),
            RunError::OutputTooLarge => f.write_str("output over the cap"),
            RunError::Io(e) => write!(f, "{e}"),
        }
    }
}

/// The host as the updater sees it.
pub trait System {
    /// `systemctl <args>`. `Err` only if it couldn't run or timed out; a non-zero exit is in the
    /// output.
    fn systemctl(&self, args: &[&str]) -> io::Result<CmdOutput>;
    /// `systemd-sysusers <conf>` (edge-unifi.md §2 step 3).
    fn sysusers(&self, conf: &Path) -> io::Result<CmdOutput>;
    /// `systemd-analyze verify <units>`: advisory, after `install` writes units.
    fn analyze_verify(&self, units: &[PathBuf]) -> io::Result<CmdOutput>;
    /// `ubnt-device-info model` (edge-unifi.md §1).
    fn device_model(&self) -> io::Result<String>;
    /// Runs `<exe> units --data-dir <data_dir>` as root: 10 s timeout, 1 MiB output cap. Returns
    /// stdout of a successful run.
    fn run_units(&self, exe: &Path, data_dir: &str) -> Result<Vec<u8>, RunError>;
    /// Runs `program`, as `user` (a UID and GID, with no other group) if given: one of the
    /// release's own programs, or a system tool. `Err` only if it couldn't run or timed out.
    fn run(&self, program: &Path, args: &[&str], user: Option<(u32, u32)>) -> io::Result<CmdOutput>;
    /// Effective UID 0.
    fn is_root(&self) -> bool;
    /// The system was booted with systemd (`/run/systemd/system` is a directory, as `sd_booted`).
    fn booted_with_systemd(&self) -> bool;
    /// Wall-clock time, for result timestamps only.
    fn now(&self) -> SystemTime;
    /// A monotonic clock, for every timeout (README §2, Clocks).
    fn monotonic(&self) -> Duration;
    fn sleep(&self, d: Duration);
    /// `/proc/sys/kernel/random/boot_id`.
    fn boot_id(&self) -> io::Result<String>;
    /// The architecture name release signatures carry (`aarch64`, `x86_64`).
    fn host_arch(&self) -> String;
    fn random_u64(&self) -> io::Result<u64>;
    /// Accept one edge connection under the root-owned bin directory.
    fn release_stream(&self, bin: &crate::fsx::Dir, gid: u32) -> io::Result<UnixStream>;
    /// `fchown` of an open file or directory; `logical` names it for logs and the fake.
    fn chown(&self, file: &File, logical: &Path, uid: u32, gid: u32) -> io::Result<()>;
    /// The owner of a file, from its metadata (the fake keeps its own record).
    fn owner(&self, meta: &Metadata, logical: &Path) -> (u32, u32);
    /// Mount ID of an open file or directory (matching field 1 of `/proc/self/mountinfo`).
    /// The real system reads `mnt_id:` from `/proc/self/fdinfo/<fd>`, which works across all
    /// filesystems including Btrfs subvolumes where `st_dev` can differ from `mountinfo`.
    /// The fake derives it from its mount table or per-inode test overrides.
    fn mount_id(&self, file: &File, meta: &Metadata, logical: &Path) -> Option<u32>;
    /// `/proc/self/mountinfo`.
    fn mountinfo(&self) -> io::Result<String>;
    /// A named point between steps. The real system does nothing; the fake can fail or simulate
    /// a crash there, to test interrupted runs.
    fn checkpoint(&self, _at: &'static str) -> io::Result<()> {
        Ok(())
    }
}

/// A fixed `PATH` for the tools the updater runs, so the caller's environment can't pick them.
pub const SAFE_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Timeouts and caps for the commands the real system runs.
pub const SYSTEMCTL_TIMEOUT: Duration = Duration::from_secs(300);
pub const TOOL_TIMEOUT: Duration = Duration::from_secs(60);
/// For [`System::run`]: `remove-ap-guards` may wait a minute or two for each access point.
pub const RUN_TIMEOUT: Duration = Duration::from_secs(1800);
pub const MODEL_TIMEOUT: Duration = Duration::from_secs(10);
pub const UNITS_TIMEOUT: Duration = Duration::from_secs(10);
pub const UNITS_OUTPUT_CAP: usize = 1024 * 1024;
const OUTPUT_CAP: usize = 1024 * 1024;
const STDERR_CAP: usize = 64 * 1024;
const POLL_INTERVAL: Duration = Duration::from_millis(10);
const INITIAL_EXIT_BACKOFF: Duration = Duration::from_millis(1);
const MAX_EXIT_BACKOFF: Duration = Duration::from_millis(50);
/// The mount table is the kernel's, but every read is bounded (README §2).
const MOUNTINFO_CAP: u64 = 16 * 1024 * 1024;

/// The host.
pub struct RealSystem {
    start: Instant,
    pub units_timeout: Duration,
    pub units_cap: usize,
}

impl Default for RealSystem {
    fn default() -> Self {
        RealSystem {
            start: Instant::now(),
            units_timeout: UNITS_TIMEOUT,
            units_cap: UNITS_OUTPUT_CAP,
        }
    }
}

fn tool(program: &str) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_clear()
        .env("PATH", SAFE_PATH)
        .env("LC_ALL", "C")
        .env("SYSTEMD_PAGER", "")
        .env("SYSTEMD_COLORS", "0")
        .current_dir("/");
    cmd
}

/// From util-linux, which UniFi OS and Debian have.
const SETSID: &str = "/usr/bin/setsid";

/// `program` as another user, in a session of its own without a terminal. `setsid` replaces itself
/// with the program as long as it doesn't lead a process group, so the child to kill on a timeout
/// stays the same: don't add `process_group(0)`, with which it would fork.
fn as_user(program: &Path, args: &[&str], (uid, gid): (u32, u32)) -> Command {
    use std::os::unix::process::CommandExt;
    let mut cmd = tool(SETSID);
    // As root, std also clears the supplementary groups.
    cmd.arg(program).args(args).uid(uid).gid(gid);
    cmd
}

fn to_output(b: Bounded) -> CmdOutput {
    CmdOutput {
        status: b.status.code(),
        stdout: String::from_utf8_lossy(&b.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&b.stderr).into_owned(),
    }
}

fn run_err_to_io(e: RunError) -> io::Error {
    match e {
        RunError::Spawn(e) | RunError::Io(e) => e,
        other => io::Error::other(other.to_string()),
    }
}

impl System for RealSystem {
    fn systemctl(&self, args: &[&str]) -> io::Result<CmdOutput> {
        let mut cmd = tool("systemctl");
        // Never wait for a password agent: nobody answers a root oneshot.
        cmd.arg("--no-ask-password").args(args);
        run_bounded(cmd, SYSTEMCTL_TIMEOUT, OUTPUT_CAP)
            .map(to_output)
            .map_err(run_err_to_io)
    }

    fn sysusers(&self, conf: &Path) -> io::Result<CmdOutput> {
        let mut cmd = tool("systemd-sysusers");
        cmd.arg(conf);
        run_bounded(cmd, TOOL_TIMEOUT, OUTPUT_CAP)
            .map(to_output)
            .map_err(run_err_to_io)
    }

    fn analyze_verify(&self, units: &[PathBuf]) -> io::Result<CmdOutput> {
        let mut cmd = tool("systemd-analyze");
        cmd.arg("verify").args(units);
        run_bounded(cmd, TOOL_TIMEOUT, OUTPUT_CAP)
            .map(to_output)
            .map_err(run_err_to_io)
    }

    fn device_model(&self) -> io::Result<String> {
        let mut cmd = tool("ubnt-device-info");
        cmd.arg("model");
        let out = run_bounded(cmd, MODEL_TIMEOUT, 4096)
            .map(to_output)
            .map_err(run_err_to_io)?;
        if !out.success() {
            return Err(io::Error::other(format!(
                "ubnt-device-info model failed: {}",
                out.stderr.trim()
            )));
        }
        Ok(out.stdout.trim().to_string())
    }

    fn run_units(&self, exe: &Path, data_dir: &str) -> Result<Vec<u8>, RunError> {
        let mut cmd = tool(&exe.to_string_lossy());
        cmd.args(["units", "--data-dir", data_dir]);
        let out = run_bounded(cmd, self.units_timeout, self.units_cap)?;
        if !out.status.success() {
            return Err(RunError::Io(io::Error::other(format!(
                "exited with {}: {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ))));
        }
        Ok(out.stdout)
    }

    fn run(&self, program: &Path, args: &[&str], user: Option<(u32, u32)>) -> io::Result<CmdOutput> {
        let cmd = match user {
            Some(ids) => as_user(program, args, ids),
            None => {
                let mut cmd = tool(&program.to_string_lossy());
                cmd.args(args);
                cmd
            }
        };
        run_bounded(cmd, RUN_TIMEOUT, OUTPUT_CAP)
            .map(to_output)
            .map_err(|e| match e {
                RunError::Spawn(e) if user.is_some() => io::Error::new(e.kind(), format!("{SETSID}: {e}")),
                e => run_err_to_io(e),
            })
    }

    fn is_root(&self) -> bool {
        euid_from_status(&std::fs::read_to_string("/proc/self/status").unwrap_or_default()) == Some(0)
    }

    fn booted_with_systemd(&self) -> bool {
        std::fs::metadata("/run/systemd/system").is_ok_and(|m| m.is_dir())
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "RealSystem wall clock implementation; tests inject FakeSystem"
    )]
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }

    fn monotonic(&self) -> Duration {
        self.start.elapsed()
    }

    fn sleep(&self, d: Duration) {
        thread::sleep(d);
    }

    fn boot_id(&self) -> io::Result<String> {
        Ok(std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?
            .trim()
            .to_string())
    }

    fn host_arch(&self) -> String {
        std::env::consts::ARCH.to_string()
    }

    fn random_u64(&self) -> io::Result<u64> {
        let mut b = [0u8; 8];
        File::open("/dev/urandom")?.read_exact(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn release_stream(&self, bin: &crate::fsx::Dir, gid: u32) -> io::Result<UnixStream> {
        use crate::release::SOCKET;
        let path = bin.at(SOCKET)?;
        bin.remove(SOCKET)?;
        let listener = UnixListener::bind(&path)?;
        let result = (|| {
            std::os::unix::fs::chown(&path, None, Some(gid))?;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660))?;
            listener.set_nonblocking(true)?;
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                match listener.accept() {
                    Ok((stream, _)) => return Ok(stream),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
                if Instant::now() >= deadline {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "edge did not connect"));
                }
                thread::sleep(Duration::from_millis(50));
            }
        })();
        bin.remove(SOCKET)?;
        result
    }

    fn chown(&self, file: &File, _logical: &Path, uid: u32, gid: u32) -> io::Result<()> {
        std::os::unix::fs::fchown(file, Some(uid), Some(gid))
    }

    fn owner(&self, meta: &Metadata, _logical: &Path) -> (u32, u32) {
        (meta.uid(), meta.gid())
    }

    fn mount_id(&self, file: &File, _meta: &Metadata, _logical: &Path) -> Option<u32> {
        let mut text = String::new();
        let n = File::open(format!("/proc/self/fdinfo/{}", file.as_raw_fd()))
            .ok()?
            .take(64 * 1024 + 1)
            .read_to_string(&mut text)
            .ok()?;
        if n > 64 * 1024 {
            return None;
        }
        parse_fdinfo_mount_id(&text)
    }

    fn mountinfo(&self) -> io::Result<String> {
        let mut text = String::new();
        let n = File::open("/proc/self/mountinfo")?
            .take(MOUNTINFO_CAP + 1)
            .read_to_string(&mut text)?;
        if n as u64 > MOUNTINFO_CAP {
            return Err(io::Error::other(format!(
                "/proc/self/mountinfo is larger than {MOUNTINFO_CAP} bytes"
            )));
        }
        Ok(text)
    }
}

/// Parses `mnt_id:` from `/proc/self/fdinfo/<fd>` (proc(5)), matching field 1 of
/// `/proc/self/mountinfo`.
pub fn parse_fdinfo_mount_id(text: &str) -> Option<u32> {
    text.lines()
        .find_map(|line| line.strip_prefix("mnt_id:")?.trim().parse::<u32>().ok())
}

/// The effective UID from `/proc/self/status` (`Uid: real effective saved fs`).
pub fn euid_from_status(status: &str) -> Option<u32> {
    let line = status.lines().find(|l| l.starts_with("Uid:"))?;
    line.split_whitespace().nth(2)?.parse().ok()
}

/// A finished bounded command.
pub struct Bounded {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

enum Msg {
    Out(io::Result<(Vec<u8>, bool)>),
    Err(io::Result<(Vec<u8>, bool)>),
}

/// Reads a pipe to EOF keeping at most `cap` bytes. With `stop_at_cap`, stops reading as soon as
/// the cap is passed (and says so); otherwise drains and discards the excess, so the child never
/// blocks on a full pipe.
fn read_pipe(mut r: impl Read, cap: usize, stop_at_cap: bool) -> io::Result<(Vec<u8>, bool)> {
    let mut out = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    let mut over = false;
    loop {
        let n = match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        let room = cap.saturating_sub(out.len());
        if n > room {
            over = true;
            out.extend_from_slice(&buf[..room]);
            if stop_at_cap {
                break;
            }
        } else {
            out.extend_from_slice(&buf[..n]);
        }
    }
    Ok((out, over))
}

/// Waits for one pipe reader, then collects any other result already queued.
fn collect_pipe_output(
    rx: &mpsc::Receiver<Msg>,
    mut wait: Duration,
    stdout: &mut Option<Vec<u8>>,
    stderr: &mut Option<Vec<u8>>,
) -> Result<(), RunError> {
    while stdout.is_none() || stderr.is_none() {
        match rx.recv_timeout(wait) {
            Ok(Msg::Out(Ok((_, true)))) => return Err(RunError::OutputTooLarge),
            Ok(Msg::Out(Ok((buf, false)))) => *stdout = Some(buf),
            Ok(Msg::Err(Ok((buf, _)))) => *stderr = Some(buf),
            Ok(Msg::Out(Err(e)) | Msg::Err(Err(e))) => return Err(RunError::Io(e)),
            Err(mpsc::RecvTimeoutError::Timeout) => break,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(RunError::Io(io::Error::other(
                    "output reader terminated before EOF",
                )));
            }
        }
        wait = Duration::ZERO;
    }
    Ok(())
}

/// Runs a command with stdin closed, a timeout and a stdout cap. On timeout or overflow the child
/// is killed. std can't signal a process group, so a grandchild the child left behind survives
/// until the updater's oneshot ends and systemd stops its control group (`KillMode=` default);
/// a grandchild holding the pipe open only makes this call time out.
pub fn run_bounded(cmd: Command, timeout: Duration, cap: usize) -> Result<Bounded, RunError> {
    run_bounded_with_observer(cmd, timeout, cap, |_| {})
}

fn run_bounded_with_observer(
    mut cmd: Command,
    timeout: Duration,
    cap: usize,
    mut on_wait: impl FnMut(Option<Duration>),
) -> Result<Bounded, RunError> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(RunError::Spawn)?;
    let deadline = Instant::now() + timeout;
    // Two readers, one message each: the bound is the message count, so no send blocks.
    let (tx, rx) = mpsc::sync_channel(2);
    if let Some(out) = child.stdout.take() {
        let tx = tx.clone();
        thread::spawn(move || {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort channel send; receiver may have dropped"
            )]
            let _ = tx.send(Msg::Out(read_pipe(out, cap, true)));
        });
    }
    if let Some(err) = child.stderr.take() {
        thread::spawn(move || {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort channel send; receiver may have dropped"
            )]
            let _ = tx.send(Msg::Err(read_pipe(err, STDERR_CAP, false)));
        });
    } else {
        drop(tx);
    }
    let mut stdout = None;
    let mut stderr = None;
    let mut status = None;
    let mut exit_backoff = INITIAL_EXIT_BACKOFF;
    let fail = |child: &mut std::process::Child, e: RunError| {
        #[expect(clippy::let_underscore_must_use, reason = "best-effort child process cleanup")]
        let _ = child.kill();
        #[expect(clippy::let_underscore_must_use, reason = "best-effort child process cleanup")]
        let _ = child.wait();
        Err(e)
    };
    loop {
        if stdout.is_none() || stderr.is_none() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            on_wait(None);
            if let Err(e) = collect_pipe_output(&rx, POLL_INTERVAL.min(remaining), &mut stdout, &mut stderr) {
                return fail(&mut child, e);
            }
        }
        if status.is_none() {
            status = match child.try_wait() {
                Ok(s) => s,
                Err(e) => return fail(&mut child, RunError::Io(e)),
            };
        }
        if let (Some(s), Some(_), Some(_)) = (status, &stdout, &stderr) {
            return Ok(Bounded {
                status: s,
                stdout: stdout.unwrap_or_default(),
                stderr: stderr.unwrap_or_default(),
            });
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return fail(&mut child, RunError::Timeout);
        }
        // Both output streams reached EOF while the child is still running: back off until exit
        // or the original deadline rather than busy-spinning on a disconnected channel.
        if stdout.is_some() && stderr.is_some() {
            let sleep_for = exit_backoff.min(remaining);
            on_wait(Some(sleep_for));
            thread::sleep(sleep_for);
            exit_backoff = exit_backoff.saturating_mul(2).min(MAX_EXIT_BACKOFF);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn euid() {
        let s = "Name:\tx\nUid:\t1000\t0\t0\t0\nGid:\t1000\t1000\t1000\t1000\n";
        assert_eq!(euid_from_status(s), Some(0));
        assert_eq!(euid_from_status("Uid:\t5\t7\t5\t5\n"), Some(7));
        assert_eq!(euid_from_status("nothing"), None);
    }

    fn sh(script: &str) -> Command {
        let mut c = Command::new("/bin/sh");
        c.arg("-c").arg(script);
        c
    }

    #[test]
    fn bounded_success_and_caps() {
        let out = run_bounded(sh("printf hello; printf oops >&2"), Duration::from_secs(5), 100).unwrap();
        assert!(out.status.success());
        assert_eq!(out.stdout, b"hello");
        assert_eq!(out.stderr, b"oops");
        // Over the stdout cap: killed and refused.
        let r = run_bounded(sh("head -c 5000 /dev/zero"), Duration::from_secs(5), 1000);
        assert!(matches!(r, Err(RunError::OutputTooLarge)), "{:?}", r.err());
        // Exactly at the cap is fine.
        let out = run_bounded(sh("head -c 1000 /dev/zero"), Duration::from_secs(5), 1000).unwrap();
        assert_eq!(out.stdout.len(), 1000);
    }

    /// The real `setsid`, as this user: the program is the child itself, leads a session of its own
    /// without a terminal, and goes when the run is given up.
    #[test]
    fn as_another_user_the_program_has_a_session_of_its_own() {
        let me = std::fs::metadata("/proc/self").unwrap();
        let ids = (me.uid(), me.gid());
        let sh = Path::new("/bin/sh");
        let script = "read -r stat < /proc/$$/stat; echo \"$$ ${stat##*) }\"; echo oops >&2; exit 7";
        let out = RealSystem::default().run(sh, &["-c", script], Some(ids)).unwrap();
        assert_eq!((out.status, out.stderr.as_str()), (Some(7), "oops\n"));
        // pid, state, ppid, pgrp, session, tty
        let f: Vec<&str> = out.stdout.split_whitespace().collect();
        assert_eq!((f[3], f[4], f[5]), (f[0], f[0], "0"), "{}", out.stdout);

        let tmp = tempfile::tempdir().unwrap();
        let pid = tmp.path().join("pid");
        let script = r#"echo $$ > "$0.new"; mv "$0.new" "$0"; exec sleep 600"#;
        let cmd = as_user(sh, &["-c", script, pid.to_str().unwrap()], ids);
        let r = run_bounded_with_observer(cmd, Duration::from_millis(100), 1000, |_| {
            // However slow its start is, the time runs out only once the program runs.
            let start = Instant::now();
            while !pid.exists() {
                assert!(
                    start.elapsed() < Duration::from_secs(60),
                    "the program didn't start"
                );
                thread::yield_now();
            }
        });
        assert!(matches!(r, Err(RunError::Timeout)), "{:?}", r.err());
        let pid = std::fs::read_to_string(pid).unwrap();
        assert!(!Path::new("/proc").join(pid.trim()).exists(), "{pid} still runs");
    }

    #[test]
    fn bounded_timeout() {
        let t = Instant::now();
        let r = run_bounded(sh("exec sleep 30"), Duration::from_millis(300), 100);
        assert!(matches!(r, Err(RunError::Timeout)));
        assert!(t.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn bounded_closed_output_waits_with_backoff_until_exit() {
        for exit_code in [0, 7] {
            let tmp = tempfile::tempdir().unwrap();
            let release = tmp.path().join("release");
            let mut cmd = sh(r#"printf final-out; printf final-err >&2; exec 1>&- 2>&-
                   while [ ! -f "$RELEASE_FILE" ]; do sleep 0.01; done
                   exit "$EXIT_CODE""#);
            cmd.env("RELEASE_FILE", &release)
                .env("EXIT_CODE", exit_code.to_string());

            let mut waits = Vec::new();
            let out = run_bounded_with_observer(cmd, Duration::from_secs(10), 100, |wait| {
                if waits.is_empty() && wait.is_some() {
                    std::fs::write(&release, []).unwrap();
                }
                if wait.is_some() || !waits.is_empty() {
                    waits.push(wait);
                }
            })
            .unwrap();
            assert_eq!(out.status.code(), Some(exit_code));
            assert_eq!(out.stdout, b"final-out");
            assert_eq!(out.stderr, b"final-err");
            assert_eq!(waits.first(), Some(&Some(INITIAL_EXIT_BACKOFF)));
            assert!(
                waits
                    .iter()
                    .all(|w| w.is_some_and(|d| !d.is_zero() && d <= MAX_EXIT_BACKOFF))
            );
        }
    }

    #[test]
    fn bounded_closed_output_preserves_deadline_and_cleans_up_on_timeout() {
        let tmp = tempfile::tempdir().unwrap();
        let stat_path = tmp.path().join("child.stat");
        let mut cmd = sh(
            r#"IFS= read -r stat < "/proc/$$/stat" && printf '%s\n' "$stat" > "$STAT_FILE" || exit 1
               exec 1>&- 2>&-
               exec sleep 30"#,
        );
        cmd.env("STAT_FILE", &stat_path);

        let timeout = Duration::from_secs(1);
        let start = Instant::now();
        let result = run_bounded(cmd, timeout, 100);
        assert!(matches!(result, Err(RunError::Timeout)), "{:?}", result.err());
        let elapsed = start.elapsed();
        assert!(
            elapsed >= timeout && elapsed < Duration::from_secs(10),
            "{elapsed:?}"
        );

        // /proc keeps a zombie's stat (including its start time) until its parent reaps it.
        let before = std::fs::read_to_string(stat_path).unwrap();
        let pid: u32 = before.split_once(' ').unwrap().0.parse().unwrap();
        fn start_time(stat: &str) -> &str {
            stat.rsplit_once(')')
                .unwrap()
                .1
                .split_whitespace()
                .nth(19)
                .unwrap()
        }
        match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(after) => assert_ne!(
                start_time(&before),
                start_time(&after),
                "child {pid} was not reaped"
            ),
            Err(e) => assert_eq!(e.kind(), io::ErrorKind::NotFound),
        }
    }

    /// The real `units` runner: a release whose `units` prints too much, hangs or fails is
    /// refused (edge.md §14 step 3).
    #[test]
    fn real_units_runner() {
        let tmp = tempfile::tempdir().unwrap();
        let write = |name: &str, body: &str| {
            use std::os::unix::fs::PermissionsExt;
            let p = tmp.path().join(name);
            std::fs::write(&p, body).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            p
        };
        let real = RealSystem {
            units_timeout: Duration::from_millis(500),
            units_cap: 2048,
            ..Default::default()
        };
        // Another test forking while a script here is still open for writing makes its exec fail
        // with ETXTBSY until that child execs; try again then.
        struct Retrying(RealSystem);
        impl Retrying {
            fn run_units(&self, exe: &Path) -> Result<Vec<u8>, RunError> {
                for _ in 0..100 {
                    match self.0.run_units(exe, "/data/x") {
                        Err(RunError::Spawn(e)) if e.raw_os_error() == Some(26) => {
                            thread::sleep(Duration::from_millis(10));
                        }
                        r => return r,
                    }
                }
                self.0.run_units(exe, "/data/x")
            }
        }
        let sys = Retrying(real);
        // Check the environment with shell builtins. A separate pipeline of tools can
        // exhaust the short command deadline on a busy runner.
        const RESPONSE: &str = r#"{"format":1,"units":{}}"#;
        let ok = write(
            "ok",
            &format!(
                r#"#!/bin/sh
[ "$*" = "units --data-dir /data/x" ] || exit 9
[ "$PATH" = "{SAFE_PATH}" ] || exit 10
[ "$LC_ALL" = C ] || exit 11
[ -z "${{HOME+x}}" ] || exit 12
printf '%s' '{RESPONSE}'
"#,
            ),
        );
        assert_eq!(sys.run_units(&ok).unwrap(), RESPONSE.as_bytes());
        let big = write("big", "#!/bin/sh\nprintf '%4096s' x\n");
        assert!(matches!(sys.run_units(&big), Err(RunError::OutputTooLarge)));
        let slow = write("slow", "#!/bin/sh\nexec sleep 30\n");
        assert!(matches!(sys.run_units(&slow), Err(RunError::Timeout)));
        let bad = write("bad", "#!/bin/sh\necho no >&2\nexit 3\n");
        assert!(matches!(sys.run_units(&bad), Err(RunError::Io(_))));
        assert!(matches!(
            sys.run_units(&tmp.path().join("missing")),
            Err(RunError::Spawn(_))
        ));
    }

    #[test]
    fn fdinfo_mount_id_matches_mountinfo() {
        assert_eq!(
            parse_fdinfo_mount_id("pos:\t0\nflags:\t0100002\nmnt_id:\t40\nino:\t12\n"),
            Some(40)
        );
        assert_eq!(parse_fdinfo_mount_id("pos:\t0\n"), None);
        assert_eq!(parse_fdinfo_mount_id("mnt_id:\tnotanumber\n"), None);
        let root_file = File::open("/").unwrap();
        let meta = root_file.metadata().unwrap();
        let sys = RealSystem::default();
        let id = sys.mount_id(&root_file, &meta, Path::new("/")).unwrap();
        let mounts = crate::hostinfo::parse_mountinfo(&sys.mountinfo().unwrap());
        let root_mount = crate::hostinfo::mount_by_id(&mounts, id).unwrap();
        assert_eq!(root_mount.mount_point, "/");
    }
}
