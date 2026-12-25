//! Starting system tools as root without anything inherited from the caller's environment.

//!
//! Every wait has a limit: at boot UniFi's network and console wait for the guard.

use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::{OnceLock, mpsc};
use std::thread;
use std::time::{Duration, Instant};

/// A fixed `PATH` for the tools the guard runs, so the caller's environment can't pick them. It is
/// the updater's, and holds every directory of the default `PATH` systemd gives the guard's units.
const SAFE_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// How long a tool may take, if its caller sets nothing else.
const TOOL_LIMIT: Duration = Duration::from_secs(30);
/// What each step still gets once the time of the whole run is used up.
const LAST_STEPS: Duration = Duration::from_secs(1);

static RUN_ENDS: OnceLock<Instant> = OnceLock::new();

/// Limits all waits of this run together, so that it fails by itself, with a report and its
/// changes rolled back, before systemd ends it or stops waiting for it.
pub fn limit_run(total: Duration) {
    RUN_ENDS.get_or_init(|| Instant::now() + total);
}

/// What is left for this run, if it is limited.
fn time_left() -> Option<Duration> {
    let ends = RUN_ENDS.get()?;
    Some(ends.saturating_duration_since(Instant::now()))
}

/// When a wait that may take `limit` ends.
pub fn deadline(limit: Duration) -> Instant {
    let left = time_left().map_or(limit, |left| left.max(LAST_STEPS));
    Instant::now() + limit.min(left)
}

/// Like [`deadline`], for a lock: half of what is left stays for what comes after it, which in
/// `apply` is the removal of a routing rule UniFi's network service can't start with.
pub fn lock_deadline(limit: Duration) -> Instant {
    let left = time_left().map_or(limit, |left| left / 2);
    Instant::now() + limit.min(left)
}

/// Fails unless this run has time left for a series of requests to the UniFi API. Once begun, the
/// series must not be cut short: a rule for one WAN without the other's looks complete later, and
/// what UniFi created must be recorded.
pub fn ensure_time_for_unifi() -> anyhow::Result<()> {
    if time_left().is_some_and(|left| left < Duration::from_secs(240)) {
        anyhow::bail!("too little of the time for this run is left to change anything in UniFi");
    }
    Ok(())
}

/// Whether `err` comes from a tool that was given up on.
pub fn timed_out(err: &anyhow::Error) -> bool {
    err.chain()
        .filter_map(|cause| cause.downcast_ref::<io::Error>())
        .any(|cause| cause.kind() == io::ErrorKind::TimedOut)
}

/// A [`Command`] whose [`output`](Self::output) and [`status`](Self::status) have a limit.
pub struct SystemCommand {
    cmd: Command,
    limit: Duration,
}

/// A command for `program`, found on [`SAFE_PATH`], that sees only `PATH` and `LC_ALL=C`: the
/// guard reads the tools' output, which must not depend on the caller's locale.
pub fn system_command(program: &str) -> SystemCommand {
    let mut cmd = Command::new(program);
    cmd.env_clear().env("PATH", SAFE_PATH).env("LC_ALL", "C");
    SystemCommand::new(cmd, TOOL_LIMIT)
}

impl SystemCommand {
    pub fn new(mut cmd: Command, limit: Duration) -> Self {
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        Self { cmd, limit }
    }

    pub fn arg(&mut self, arg: impl AsRef<OsStr>) -> &mut Self {
        self.cmd.arg(arg);
        self
    }

    pub fn args(&mut self, args: impl IntoIterator<Item = impl AsRef<OsStr>>) -> &mut Self {
        self.cmd.args(args);
        self
    }

    pub fn stdin(&mut self, stdin: Stdio) -> &mut Self {
        self.cmd.stdin(stdin);
        self
    }

    pub fn stdout(&mut self, stdout: Stdio) -> &mut Self {
        self.cmd.stdout(stdout);
        self
    }

    pub fn stderr(&mut self, stderr: Stdio) -> &mut Self {
        self.cmd.stderr(stderr);
        self
    }

    pub fn limit(&mut self, limit: Duration) -> &mut Self {
        self.limit = limit;
        self
    }

    /// Starts it without a limit, for a tool that runs on.
    pub fn spawn(&mut self) -> io::Result<Child> {
        self.cmd.spawn()
    }

    pub fn status(&mut self) -> io::Result<ExitStatus> {
        self.output().map(|out| out.status)
    }

    pub fn output(&mut self) -> io::Result<Output> {
        self.output_for("")
    }

    /// Gives it `input` and waits for its end. One that takes too long is killed and left alone: a
    /// process that hangs in the kernel doesn't end even then.
    pub fn output_for(&mut self, input: &str) -> io::Result<Output> {
        let ends = deadline(self.limit);
        if !input.is_empty() {
            self.cmd.stdin(Stdio::piped());
        }
        let mut child = self.cmd.spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            let input = input.to_owned();
            // A tool that ends without reading all of it says why itself.
            thread::spawn(move || drop(stdin.write_all(input.as_bytes())));
        }
        let stdout = read_all(child.stdout.take());
        let stderr = read_all(child.stderr.take());
        let mut wait = || -> io::Result<Output> {
            let left = || ends.saturating_duration_since(Instant::now());
            let late = |_| io::Error::from(io::ErrorKind::TimedOut);
            let stdout = stdout.recv_timeout(left()).map_err(late)??;
            let stderr = stderr.recv_timeout(left()).map_err(late)??;
            // It has closed its output, so it ends any moment.
            loop {
                if let Some(status) = child.try_wait()? {
                    return Ok(Output {
                        status,
                        stdout,
                        stderr,
                    });
                }
                if left().is_zero() {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                thread::sleep(Duration::from_millis(2));
            }
        };
        wait().map_err(|err| {
            drop(child.kill());
            // `watch` runs on, and must not collect them.
            thread::spawn(move || drop(child.wait()));
            if err.kind() == io::ErrorKind::TimedOut {
                return io::Error::new(err.kind(), "it did not end in time and was given up on");
            }
            err
        })
    }
}

/// Reads `pipe` to its end on a thread, which stays behind if that never comes.
fn read_all(pipe: Option<impl Read + Send + 'static>) -> mpsc::Receiver<io::Result<Vec<u8>>> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buf = Vec::new();
        let read = pipe.map_or(Ok(0), |mut pipe| pipe.read_to_end(&mut buf));
        // Nobody listens any more once it was given up on.
        drop(tx.send(read.map(|_| buf)));
    });
    rx
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::env;

    use super::*;

    #[test]
    fn a_tool_that_hangs_is_given_up_on() {
        for script in ["sleep 60", "exec >&- 2>&-; sleep 60"] {
            let started = Instant::now();
            let err = system_command("sh")
                .args(["-c", script])
                .limit(Duration::from_millis(50))
                .output()
                .unwrap_err();
            assert!(started.elapsed() < Duration::from_secs(30), "{script}");
            let err = anyhow::Error::new(err).context("failed to run it");
            assert!(timed_out(&err), "{script}: {err:#}");
        }
        assert!(!timed_out(&anyhow::anyhow!("other")));
        let missing = system_command("no-such-tool-of-picket").output().unwrap_err();
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn a_tool_gets_its_input_and_returns_all_of_its_output() {
        let input = "a line that is long enough\n".repeat(20_000);
        let out = system_command("cat").output_for(&input).unwrap();
        assert!(out.status.success());
        assert_eq!(out.stdout, input.as_bytes());
        // One that doesn't read it still returns its own result.
        let out = system_command("false").output_for(&input).unwrap();
        assert!(!out.status.success());
    }

    #[test]
    fn a_system_command_sees_only_the_fixed_variables() {
        // Cargo sets this for the test, so there is something to inherit.
        assert!(env::var_os("CARGO_MANIFEST_DIR").is_some());
        let out = system_command("env").output().unwrap();
        assert!(out.status.success());
        let stdout = String::from_utf8(out.stdout).unwrap();
        let path = format!("PATH={SAFE_PATH}");
        assert_eq!(
            stdout.lines().collect::<BTreeSet<_>>(),
            BTreeSet::from(["LC_ALL=C", path.as_str()])
        );
    }
}
