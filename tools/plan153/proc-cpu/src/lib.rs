//! Whole-process nanosecond CPU clock helper backed by POSIX/Linux `clock_getcpuclockid(pid)` +
//! `clock_gettime`.
//!
//! Unlike sweeping `/proc/<pid>/task/*/sched` at window endpoints, the kernel process CPU clock
//! aggregates runtime across ALL threads of the process — including worker threads born and
//! retired strictly inside the measurement window — with nanosecond precision and without
//! requiring `CONFIG_SCHED_DEBUG` (`/proc/<pid>/task/*/sched`, absent on some embedded kernels).
//!
//! Kept in its own excluded crate under `tools/plan153/` so workspace crates retain
//! `unsafe_code = "forbid"`.

use std::io;
#[cfg(unix)]
use std::os::fd::BorrowedFd;

/// Kernel filesystem identity returned by Linux `BTRFS_IOC_FS_INFO` on an open Btrfs file
/// descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BtrfsFsInfo {
    /// Canonical lowercase UUID string (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`) matching Linux
    /// `/sys/fs/btrfs/<fsid>`.
    pub fsid: String,
    /// Number of backing devices reported by the kernel for this mounted Btrfs filesystem.
    pub num_devices: u64,
}

fn format_uuid_lower(raw: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        raw[0],
        raw[1],
        raw[2],
        raw[3],
        raw[4],
        raw[5],
        raw[6],
        raw[7],
        raw[8],
        raw[9],
        raw[10],
        raw[11],
        raw[12],
        raw[13],
        raw[14],
        raw[15],
    )
}

#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
mod imp {
    use super::{BtrfsFsInfo, format_uuid_lower};
    #[cfg(not(target_env = "musl"))]
    use std::ffi::c_ulong;
    use std::ffi::{c_int, c_long, c_void};
    use std::io;
    use std::os::fd::{AsRawFd, BorrowedFd};

    #[cfg(target_env = "musl")]
    type IoctlRequest = c_int;
    #[cfg(not(target_env = "musl"))]
    type IoctlRequest = c_ulong;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Timespec {
        tv_sec: c_long,
        tv_nsec: c_long,
    }

    #[repr(C, align(8))]
    struct BtrfsFsInfoBuf([u8; 1024]);

    // POSIX `clock_getcpuclockid`, `clock_gettime`, and Linux `ioctl` live directly in `libc.so.6`
    // on glibc >= 2.17 (both x86_64-unknown-linux-gnu and aarch64-unknown-linux-gnu) and musl.
    const CLOCK_THREAD_CPUTIME_ID: c_int = 3;
    // `_IOR(0x94, 31, struct btrfs_ioctl_fs_info_args)` (1024-byte struct).
    // Generic Linux uses a 2-bit direction field (`_IOC_READ = 2 << 30`, giving `0x8400_941F`);
    // powerpc64, mips64, and sparc64 use a 3-bit direction field (`_IOC_READ = 2 << 29`, giving
    // `0x4400_941F`).
    #[cfg(not(any(
        target_arch = "powerpc64",
        target_arch = "mips64",
        target_arch = "sparc64"
    )))]
    const BTRFS_IOC_FS_INFO_RAW: u32 = 0x8400_941F;
    #[cfg(any(
        target_arch = "powerpc64",
        target_arch = "mips64",
        target_arch = "sparc64"
    ))]
    const BTRFS_IOC_FS_INFO_RAW: u32 = 0x4400_941F;

    unsafe extern "C" {
        fn clock_getcpuclockid(pid: c_int, clock_id: *mut c_int) -> c_int;
        fn clock_gettime(clock_id: c_int, tp: *mut Timespec) -> c_int;
        fn ioctl(fd: c_int, request: IoctlRequest, ...) -> c_int;
    }

    fn read_clock_ns(clock_id: c_int) -> io::Result<u64> {
        let mut ts = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `clock_id` is a valid POSIX/Linux clock ID and `ts` is a valid writable
        // `Timespec`.
        let rc = unsafe { clock_gettime(clock_id, &mut ts) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        if ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1_000_000_000 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "clock_gettime returned out-of-range timespec: sec={} nsec={}",
                    ts.tv_sec, ts.tv_nsec
                ),
            ));
        }
        let secs = u64::try_from(ts.tv_sec)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "negative timespec tv_sec"))?;
        let nsecs = u64::try_from(ts.tv_nsec)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "negative timespec tv_nsec"))?;
        secs.checked_mul(1_000_000_000)
            .and_then(|s| s.checked_add(nsecs))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "CPU clock nanoseconds overflow"))
    }

    pub(super) fn read_cpu_ns(raw_pid: c_int) -> io::Result<u64> {
        let mut clock_id: c_int = 0;
        // SAFETY: `clock_id` is a valid writable pointer; `clock_getcpuclockid` returns 0 or a
        // positive POSIX errno value directly.
        let rc = unsafe { clock_getcpuclockid(raw_pid, &mut clock_id) };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        read_clock_ns(clock_id)
    }

    pub(super) fn read_thread_cpu_ns() -> io::Result<u64> {
        read_clock_ns(CLOCK_THREAD_CPUTIME_ID)
    }

    pub(super) fn read_btrfs_fs_info(fd: BorrowedFd<'_>) -> io::Result<BtrfsFsInfo> {
        let mut buf = BtrfsFsInfoBuf([0u8; 1024]);
        let req = BTRFS_IOC_FS_INFO_RAW as IoctlRequest;
        // SAFETY: `fd` is a valid borrowed file descriptor, `BTRFS_IOC_FS_INFO` writes a
        // 1024-byte `struct btrfs_ioctl_fs_info_args` into `buf.0` (8-byte aligned), and the
        // return code is checked before inspecting any output fields.
        let rc = unsafe { ioctl(fd.as_raw_fd(), req, buf.0.as_mut_ptr().cast::<c_void>()) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        let num_devices = u64::from_ne_bytes(
            buf.0[8..16]
                .try_into()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "short btrfs fs_info"))?,
        );
        let raw_fsid: [u8; 16] = buf.0[16..32]
            .try_into()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "short btrfs fsid"))?;
        if num_devices == 0 || raw_fsid == [0u8; 16] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid BTRFS_IOC_FS_INFO kernel response",
            ));
        }
        Ok(BtrfsFsInfo {
            fsid: format_uuid_lower(&raw_fsid),
            num_devices,
        })
    }
}

#[cfg(not(all(target_os = "linux", target_pointer_width = "64")))]
mod imp {
    use super::BtrfsFsInfo;
    use std::io;
    #[cfg(unix)]
    use std::os::fd::BorrowedFd;

    pub(super) fn read_cpu_ns(_raw_pid: i32) -> io::Result<u64> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "process CPU clock helper requires 64-bit Linux",
        ))
    }

    pub(super) fn read_thread_cpu_ns() -> io::Result<u64> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "thread CPU clock helper requires 64-bit Linux",
        ))
    }

    #[cfg(unix)]
    pub(super) fn read_btrfs_fs_info(_fd: BorrowedFd<'_>) -> io::Result<BtrfsFsInfo> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "BTRFS_IOC_FS_INFO helper requires 64-bit Linux",
        ))
    }
}

/// Returns total CPU time in nanoseconds consumed by the calling process across all live and
/// retired threads.
pub fn self_cpu_ns() -> io::Result<u64> {
    imp::read_cpu_ns(0)
}

/// Returns CPU time in nanoseconds consumed by the calling thread (`CLOCK_THREAD_CPUTIME_ID`).
pub fn thread_cpu_ns() -> io::Result<u64> {
    imp::read_thread_cpu_ns()
}

/// Queries live kernel Btrfs filesystem identity (`fsid` UUID + `num_devices`) directly on an open
/// file descriptor via `BTRFS_IOC_FS_INFO`. Fails closed on non-Btrfs descriptors (typically
/// `ENOTTY`).
#[cfg(unix)]
pub fn btrfs_fs_info_from_fd(fd: BorrowedFd<'_>) -> io::Result<BtrfsFsInfo> {
    imp::read_btrfs_fs_info(fd)
}

/// Returns total CPU time in nanoseconds consumed by process `pid` across all live and retired
/// threads. Fails closed if `pid == 0`, cannot be encoded in a Linux CPU clock ID (`pid >
/// (i32::MAX as u32 >> 3)`), does not exist (`ESRCH`), or is not readable (`EPERM`).
///
/// Note: on Linux, `clock_getcpuclockid(pid)` still succeeds for an unreaped zombie child; callers
/// measuring a child process must verify child liveness (e.g. `try_wait()` returning `Ok(None)`)
/// **after** taking the final CPU reading.
pub fn process_cpu_ns(pid: u32) -> io::Result<u64> {
    if pid == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "process_cpu_ns requires a non-zero pid (use self_cpu_ns for the calling process)",
        ));
    }
    // Dynamic Linux CPU clocks use a signed clock ID with three low bits for the clock type.
    if pid > (i32::MAX as u32 >> 3) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("pid {pid} does not fit a process CPU clock ID"),
        ));
    }
    imp::read_cpu_ns(pid as i32)
}

/// Computes elapsed CPU time in milliseconds between two readings from [`self_cpu_ns`] or
/// [`process_cpu_ns`], failing closed if the clock regressed (`end_ns < start_ns`).
pub fn cpu_delta_ms(start_ns: u64, end_ns: u64) -> io::Result<f64> {
    let delta_ns = end_ns.checked_sub(start_ns).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("process CPU clock regressed: {start_ns} ns -> {end_ns} ns"),
        )
    })?;
    Ok(delta_ns as f64 / 1_000_000.0)
}

#[cfg(test)]
mod tests {
    use super::{
        btrfs_fs_info_from_fd, cpu_delta_ms, format_uuid_lower, process_cpu_ns, self_cpu_ns, thread_cpu_ns,
    };
    use std::collections::BTreeSet;
    use std::hint::black_box;
    use std::io::{self, BufRead, BufReader, Write};
    use std::os::fd::AsFd;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::PathBuf;
    use std::process::{Child, Command, ExitStatus, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    const WORKER_CTL_SOCK_ENV: &str = "PLAN153_PROC_CPU_CTL_SOCK";
    const WORKER_FAULT_ENV: &str = "PLAN153_PROC_CPU_FAULT";
    static NEXT_SOCK_ID: AtomicU64 = AtomicU64::new(0);

    struct SocketPathGuard {
        path: PathBuf,
    }

    impl SocketPathGuard {
        fn new() -> Self {
            let seq = NEXT_SOCK_ID.fetch_add(1, Ordering::Relaxed);
            let name = format!("p153-proc-cpu-{}-{seq}.sock", std::process::id());
            let candidate = std::env::temp_dir().join(&name);
            let path = if candidate.as_os_str().len() < 95 {
                candidate
            } else {
                PathBuf::from("/tmp").join(name)
            };
            let _ = std::fs::remove_file(&path);
            Self { path }
        }
    }

    impl Drop for SocketPathGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    struct ChildGuard {
        child: Option<Child>,
        grace: Duration,
    }

    impl ChildGuard {
        fn new(child: Child, grace: Duration) -> Self {
            Self {
                child: Some(child),
                grace,
            }
        }

        fn id(&self) -> u32 {
            self.child.as_ref().expect("child already reaped").id()
        }

        fn is_live_owned(&self) -> bool {
            self.child.is_some()
        }

        fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
            match self.child.as_mut() {
                Some(c) => {
                    let status = c.try_wait()?;
                    if status.is_some() {
                        self.child = None;
                    }
                    Ok(status)
                }
                None => Ok(None),
            }
        }

        /// Waits up to `timeout` for the child to exit cleanly, retaining ownership of `self.child`
        /// on timeout or polling error so `Drop` still kills and reaps the child.
        fn wait_exit_bounded(&mut self, timeout: Duration) -> Result<ExitStatus, String> {
            let deadline = Instant::now() + timeout;
            loop {
                match self.try_wait() {
                    Ok(Some(status)) => return Ok(status),
                    Ok(None) => {
                        if self.child.is_none() {
                            return Err("worker child already reaped".into());
                        }
                        if Instant::now() >= deadline {
                            return Err(format!(
                                "timed out after {timeout:?} waiting for worker child exit"
                            ));
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => return Err(format!("poll worker child exit: {e}")),
                }
            }
        }

        fn reap(&mut self) {
            let Some(mut child) = self.child.take() else {
                return;
            };
            let deadline = Instant::now() + self.grace;
            loop {
                match child.try_wait() {
                    Ok(Some(_)) => return,
                    Ok(None) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    _ => {
                        let _ = child.kill();
                        let _ = child.wait();
                        return;
                    }
                }
            }
        }
    }

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            self.reap();
        }
    }

    struct WorkerChildHandle {
        _sock_guard: SocketPathGuard,
        child: ChildGuard,
        reader: BufReader<UnixStream>,
        writer: UnixStream,
    }

    impl WorkerChildHandle {
        fn spawn(
            fault_mode: Option<&str>,
            accept_timeout: Duration,
            io_timeout: Duration,
        ) -> Result<Self, (Option<u32>, String)> {
            let sock_guard = SocketPathGuard::new();
            let listener = UnixListener::bind(&sock_guard.path)
                .map_err(|e| (None, format!("bind worker control socket: {e}")))?;
            listener
                .set_nonblocking(true)
                .map_err(|e| (None, format!("configure worker control listener: {e}")))?;

            let mut cmd = Command::new(
                std::env::current_exe().map_err(|e| (None, format!("resolve current_exe: {e}")))?,
            );
            cmd.args([
                "--exact",
                "tests::mid_window_worker_child_helper",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(WORKER_CTL_SOCK_ENV, &sock_guard.path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());
            if let Some(mode) = fault_mode {
                cmd.env(WORKER_FAULT_ENV, mode);
            } else {
                cmd.env_remove(WORKER_FAULT_ENV);
            }

            let mut child = ChildGuard::new(
                cmd.spawn()
                    .map_err(|e| (None, format!("spawn worker child helper: {e}")))?,
                Duration::from_millis(50),
            );
            let pid = Some(child.id());

            let deadline = Instant::now() + accept_timeout;
            let stream = loop {
                match listener.accept() {
                    Ok((s, _)) => break s,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        if let Some(status) = child
                            .try_wait()
                            .map_err(|e| (pid, format!("poll worker child: {e}")))?
                        {
                            return Err((pid, format!("worker child exited before connecting: {status}")));
                        }
                        if Instant::now() >= deadline {
                            return Err((pid, "timed out waiting for worker child to connect".into()));
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => {
                        return Err((pid, format!("accept worker control socket: {e}")));
                    }
                }
            };
            stream
                .set_nonblocking(false)
                .map_err(|e| (pid, format!("set blocking on worker socket: {e}")))?;
            stream
                .set_read_timeout(Some(io_timeout))
                .map_err(|e| (pid, format!("set worker read timeout: {e}")))?;
            stream
                .set_write_timeout(Some(io_timeout))
                .map_err(|e| (pid, format!("set worker write timeout: {e}")))?;
            let writer = stream
                .try_clone()
                .map_err(|e| (pid, format!("clone worker socket: {e}")))?;
            let mut reader = BufReader::new(stream);

            let mut line = String::new();
            let n = reader
                .read_line(&mut line)
                .map_err(|e| (pid, format!("read READY from worker child: {e}")))?;
            if n == 0 {
                return Err((pid, "worker child closed control socket before READY".into()));
            }
            if line.trim() != "READY" {
                return Err((pid, format!("unexpected READY token: {:?}", line.trim())));
            }

            Ok(Self {
                _sock_guard: sock_guard,
                child,
                reader,
                writer,
            })
        }

        fn pid(&self) -> u32 {
            self.child.id()
        }

        fn send_cmd(&mut self, cmd: &str) -> io::Result<()> {
            writeln!(self.writer, "{cmd}")?;
            self.writer.flush()
        }

        fn expect_line(&mut self, expected: &str) -> Result<(), String> {
            let mut line = String::new();
            let n = self
                .reader
                .read_line(&mut line)
                .map_err(|e| format!("read {expected} from worker child: {e}"))?;
            if n == 0 {
                return Err(format!("worker child closed control socket before {expected}"));
            }
            if line.trim() != expected {
                return Err(format!(
                    "expected {expected:?} from worker child, got {:?}",
                    line.trim()
                ));
            }
            Ok(())
        }
    }

    fn list_tids(pid: u32) -> BTreeSet<u32> {
        std::fs::read_dir(format!("/proc/{pid}/task"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_str().unwrap().parse::<u32>().unwrap())
            .collect()
    }

    /// Burns CPU until this thread's own `CLOCK_THREAD_CPUTIME_ID` advances by at least
    /// `target_cpu_ns` (bounded by `wall_cap`), so retired-thread CPU controls remain reliable
    /// even under heavy host CPU contention.
    fn burn_cpu_ns(target_cpu_ns: u64, wall_cap: Duration) -> u64 {
        let start_cpu = thread_cpu_ns().expect("read thread CPU clock");
        let wall_deadline = Instant::now() + wall_cap;
        let mut acc = 1u64;
        loop {
            for _ in 0..10_000 {
                acc = acc.wrapping_mul(6364136223846793005).wrapping_add(1);
            }
            black_box(acc);
            let elapsed_cpu = thread_cpu_ns()
                .expect("read thread CPU clock")
                .saturating_sub(start_cpu);
            if elapsed_cpu >= target_cpu_ns {
                return elapsed_cpu;
            }
            assert!(
                Instant::now() < wall_deadline,
                "thread failed to accrue {target_cpu_ns} ns CPU within {wall_cap:?} wall cap (accrued {elapsed_cpu} ns)"
            );
        }
    }

    #[test]
    fn rejects_zero_pid_and_clock_regression() {
        let err = process_cpu_ns(0).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        // Every PID above `(i32::MAX as u32 >> 3)` (0x0FFF_FFFF) overflows the 28-bit positive
        // dynamic CPU clock PID field and would either become a non-negative fixed clock ID
        // (such as `(1 << 29) - 1` aliasing `CLOCK_PROCESS_CPUTIME_ID`) or alias a lower PID
        // (`self_pid + (1 << 29)`).
        let max_encodable = i32::MAX as u32 >> 3;
        for invalid in [
            max_encodable + 1,
            (1u32 << 29) - 1,
            std::process::id() + (1u32 << 29),
            u32::MAX,
        ] {
            assert_eq!(
                process_cpu_ns(invalid).unwrap_err().kind(),
                io::ErrorKind::InvalidInput,
                "expected InvalidInput for non-encodable pid {invalid:#x}"
            );
        }

        // The exact maximum encodable PID passes validation and reaches the kernel (`ESRCH`).
        assert_eq!(
            process_cpu_ns(max_encodable).unwrap_err().raw_os_error(),
            Some(3),
            "expected ESRCH from kernel for max encodable pid {max_encodable:#x}"
        );

        // `process_cpu_ns(self_pid)` agrees monotonically with `self_cpu_ns()`, and
        // `thread_cpu_ns()` advances monotonically when burning CPU.
        let s0 = self_cpu_ns().unwrap();
        let p1 = process_cpu_ns(std::process::id()).unwrap();
        let s2 = self_cpu_ns().unwrap();
        assert!(s0 <= p1 && p1 <= s2, "expected s0 <= p1 <= s2: {s0}, {p1}, {s2}");
        let t0 = thread_cpu_ns().unwrap();
        let burned = burn_cpu_ns(2_000_000, Duration::from_secs(5));
        let t1 = thread_cpu_ns().unwrap();
        assert!(burned >= 2_000_000 && t1.saturating_sub(t0) >= 2_000_000);

        let err = cpu_delta_ms(100, 99).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(cpu_delta_ms(100, 100).unwrap(), 0.0);
        assert!((cpu_delta_ms(1_000_000, 3_500_000).unwrap() - 2.5).abs() < 1e-12);
    }

    #[test]
    #[ignore = "child helper invoked by child_process_captures_mid_window_retired_worker_and_rejects_exited_pid"]
    fn mid_window_worker_child_helper() {
        let sock_path = std::env::var_os(WORKER_CTL_SOCK_ENV)
            .expect("PLAN153_PROC_CPU_CTL_SOCK must be set by parent test");
        let fault_mode = std::env::var(WORKER_FAULT_ENV).ok();
        match fault_mode.as_deref() {
            Some("exit_early") => std::process::exit(42),
            Some("drop_after_connect") => {
                let s = UnixStream::connect(&sock_path).unwrap();
                drop(s);
                // Keep child alive until parent observes EOF and `ChildGuard` reaps it so a
                // scheduling delay never turns this case into `exited before connecting`.
                std::thread::sleep(Duration::from_secs(30));
                return;
            }
            Some("stall_before_ready") => {
                let _s = UnixStream::connect(&sock_path).unwrap();
                std::thread::sleep(Duration::from_secs(30));
                return;
            }
            Some("stall_after_bye") | None => {}
            Some(other) => panic!("unknown worker fault mode: {other}"),
        }

        let stream = UnixStream::connect(&sock_path).expect("connect to parent control socket");
        stream.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        stream.set_write_timeout(Some(Duration::from_secs(20))).unwrap();
        let mut writer = stream.try_clone().unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();

        writeln!(writer, "READY").unwrap();
        writer.flush().unwrap();

        line.clear();
        let n = reader.read_line(&mut line).unwrap();
        assert!(n > 0 && line.trim() == "GO", "expected GO command, got {line:?}");

        if fault_mode.as_deref() != Some("stall_after_bye") {
            let tids_before = list_tids(std::process::id());
            let h = std::thread::spawn(|| {
                burn_cpu_ns(80_000_000, Duration::from_secs(15));
            });
            h.join().unwrap();
            // Wait for Linux to finish reaping the retired worker from `/proc/self/task` so start
            // and end TID sets are identical before the parent takes its end reading.
            let deadline = Instant::now() + Duration::from_secs(5);
            while list_tids(std::process::id()) != tids_before && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(2));
            }
        }

        writeln!(writer, "DONE").unwrap();
        writer.flush().unwrap();

        line.clear();
        let _ = reader.read_line(&mut line);
        if fault_mode.as_deref() == Some("stall_after_bye") {
            // Hang intentionally after receiving `BYE` to verify bounded parent exit wait and
            // retained cleanup ownership on timeout.
            std::thread::sleep(Duration::from_secs(30));
        }
    }

    #[test]
    fn child_process_captures_mid_window_retired_worker_and_rejects_exited_pid() {
        let mut worker = WorkerChildHandle::spawn(None, Duration::from_secs(20), Duration::from_secs(20))
            .expect("spawn and handshake worker child");
        let pid = worker.pid();

        let tids_before = list_tids(pid);
        let cpu0 = process_cpu_ns(pid).unwrap();
        worker.send_cmd("GO").unwrap();
        worker.expect_line("DONE").unwrap();

        let tids_after = list_tids(pid);
        let cpu1 = process_cpu_ns(pid).unwrap();
        let delta_ms = cpu_delta_ms(cpu0, cpu1).unwrap();

        // Start and end TID sets are identical (a TID-set sweep would see zero worker threads),
        // yet `clock_getcpuclockid(pid)` MUST capture the retired worker's 80 ms CPU burn.
        assert_eq!(
            tids_before, tids_after,
            "expected identical start/end TID sets after mid-window worker retirement"
        );
        assert!(
            delta_ms >= 40.0,
            "process_cpu_ns missed mid-window retired worker CPU: delta_ms={delta_ms:.3}"
        );

        worker.send_cmd("BYE").unwrap();

        // Wait until the child has exited into unreaped zombie state (`State: Z`) to verify the
        // exact final-boundary contract: Linux's `clock_getcpuclockid(pid)` still succeeds on an
        // unreaped zombie, so callers MUST check `try_wait()` after the final CPU read.
        let z_deadline = Instant::now() + Duration::from_secs(5);
        let mut observed_zombie = false;
        while Instant::now() < z_deadline {
            if let Ok(status_txt) = std::fs::read_to_string(format!("/proc/{pid}/status"))
                && status_txt.lines().any(|l| l.starts_with("State:\tZ"))
            {
                observed_zombie = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(
            observed_zombie,
            "child pid {pid} did not enter unreaped zombie state (State: Z) before deadline"
        );
        let zombie_cpu = process_cpu_ns(pid).expect("kernel clock still reads unreaped zombie");
        assert!(zombie_cpu >= cpu1);
        let exited = worker
            .child
            .try_wait()
            .unwrap()
            .expect("try_wait after final CPU read must observe exited child");
        assert!(exited.success(), "child helper failed: {exited}");

        // After exit + reap, `process_cpu_ns` must fail closed (`ESRCH`).
        let err = process_cpu_ns(pid).unwrap_err();
        assert_eq!(
            err.raw_os_error(),
            Some(3),
            "expected ESRCH after child exit, got {err:?}"
        );
    }

    #[test]
    fn child_handshake_failure_and_timeout_reap_child() {
        for (fault, accept_to, io_to, expected_substr) in [
            (
                "exit_early",
                Duration::from_secs(5),
                Duration::from_secs(2),
                "exited before connecting",
            ),
            (
                "drop_after_connect",
                Duration::from_secs(5),
                Duration::from_secs(2),
                "closed control socket before READY",
            ),
            (
                "stall_before_ready",
                Duration::from_secs(5),
                Duration::from_millis(200),
                "read READY from worker child",
            ),
        ] {
            let Err((pid, err)) = WorkerChildHandle::spawn(Some(fault), accept_to, io_to) else {
                panic!("expected handshake failure for fault={fault}");
            };
            assert!(
                err.contains(expected_substr),
                "fault={fault}: unexpected error {err:?}"
            );
            let pid = pid.expect("child should have spawned before failing handshake");
            assert_eq!(
                process_cpu_ns(pid).unwrap_err().raw_os_error(),
                Some(3),
                "fault={fault}: ChildGuard must kill and reap child pid {pid} before returning"
            );
        }
    }

    #[test]
    fn child_post_bye_stall_times_out_and_reaps_child() {
        let mut worker = WorkerChildHandle::spawn(
            Some("stall_after_bye"),
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .expect("spawn stall_after_bye worker child");
        let pid = worker.pid();
        worker.send_cmd("GO").unwrap();
        worker.expect_line("DONE").unwrap();
        worker.send_cmd("BYE").unwrap();

        let t0 = Instant::now();
        let err = worker
            .child
            .wait_exit_bounded(Duration::from_millis(200))
            .expect_err("stalled post-BYE child must time out");
        let elapsed = t0.elapsed();
        assert!(
            err.contains("timed out"),
            "expected timeout error after post-BYE stall, got {err:?}"
        );
        assert!(
            elapsed >= Duration::from_millis(180) && elapsed < Duration::from_secs(5),
            "post-BYE wait_exit_bounded did not honor short timeout budget: elapsed={elapsed:?}"
        );
        assert!(
            worker.child.is_live_owned(),
            "ChildGuard must retain child ownership after wait_exit_bounded timeout"
        );
        assert!(
            process_cpu_ns(pid).is_ok(),
            "stalled child pid {pid} should remain owned until guard drop"
        );

        drop(worker);
        assert_eq!(
            process_cpu_ns(pid).unwrap_err().raw_os_error(),
            Some(3),
            "dropping guard after post-BYE timeout must kill and reap pid {pid}"
        );
    }

    #[test]
    fn self_cpu_clock_captures_mid_window_retired_worker() {
        let c0 = self_cpu_ns().unwrap();
        let h = std::thread::spawn(|| {
            burn_cpu_ns(60_000_000, Duration::from_secs(15));
        });
        h.join().unwrap();
        let c1 = self_cpu_ns().unwrap();
        let delta_ms = cpu_delta_ms(c0, c1).unwrap();
        assert!(
            delta_ms >= 30.0,
            "self_cpu_ns missed retired worker CPU: delta_ms={delta_ms:.3}"
        );
    }

    #[test]
    fn btrfs_fs_info_formats_uuid_and_rejects_non_btrfs_fd() {
        let sample: [u8; 16] = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
        ];
        assert_eq!(format_uuid_lower(&sample), "01234567-89ab-cdef-fedc-ba9876543210");

        // `/proc` is guaranteed procfs (non-Btrfs), so `BTRFS_IOC_FS_INFO` must fail closed.
        let proc_dir = std::fs::File::open("/proc").expect("open /proc directory");
        let err = btrfs_fs_info_from_fd(proc_dir.as_fd())
            .expect_err("BTRFS_IOC_FS_INFO must fail on non-Btrfs /proc fd");
        assert!(
            err.raw_os_error().is_some(),
            "expected OS ioctl error on /proc fd, got {err:?}"
        );
    }
}
