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

#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
mod imp {
    use std::ffi::{c_int, c_long};
    use std::io;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Timespec {
        tv_sec: c_long,
        tv_nsec: c_long,
    }

    // POSIX `clock_getcpuclockid` and `clock_gettime` live directly in `libc.so.6` on glibc >= 2.17
    // (both x86_64-unknown-linux-gnu and aarch64-unknown-linux-gnu) and musl.
    unsafe extern "C" {
        fn clock_getcpuclockid(pid: c_int, clock_id: *mut c_int) -> c_int;
        fn clock_gettime(clock_id: c_int, tp: *mut Timespec) -> c_int;
    }

    pub(super) fn read_cpu_ns(raw_pid: c_int) -> io::Result<u64> {
        let mut clock_id: c_int = 0;
        // SAFETY: `clock_id` is a valid writable pointer; `clock_getcpuclockid` returns 0 or a
        // positive POSIX errno value directly.
        let rc = unsafe { clock_getcpuclockid(raw_pid, &mut clock_id) };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }

        let mut ts = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `clock_id` was just returned by `clock_getcpuclockid`, and `ts` is a valid
        // writable `Timespec`.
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
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "process CPU nanoseconds overflow"))
    }
}

#[cfg(not(all(target_os = "linux", target_pointer_width = "64")))]
mod imp {
    use std::io;

    pub(super) fn read_cpu_ns(_raw_pid: i32) -> io::Result<u64> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "process CPU clock helper requires 64-bit Linux",
        ))
    }
}

/// Returns total CPU time in nanoseconds consumed by the calling process across all live and
/// retired threads.
pub fn self_cpu_ns() -> io::Result<u64> {
    imp::read_cpu_ns(0)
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
    use super::{cpu_delta_ms, process_cpu_ns, self_cpu_ns};
    use std::collections::BTreeSet;
    use std::hint::black_box;
    use std::io::{self, BufRead, BufReader, Write};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    fn list_tids(pid: u32) -> BTreeSet<u32> {
        std::fs::read_dir(format!("/proc/{pid}/task"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_str().unwrap().parse::<u32>().unwrap())
            .collect()
    }

    fn burn_cpu(min_wall: Duration) {
        let end = Instant::now() + min_wall;
        let mut acc = 1u64;
        while Instant::now() < end {
            for _ in 0..10_000 {
                acc = acc.wrapping_mul(6364136223846793005).wrapping_add(1);
            }
            black_box(acc);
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

        // `process_cpu_ns(self_pid)` agrees monotonically with `self_cpu_ns()`.
        let s0 = self_cpu_ns().unwrap();
        let p1 = process_cpu_ns(std::process::id()).unwrap();
        let s2 = self_cpu_ns().unwrap();
        assert!(s0 <= p1 && p1 <= s2, "expected s0 <= p1 <= s2: {s0}, {p1}, {s2}");

        let err = cpu_delta_ms(100, 99).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(cpu_delta_ms(100, 100).unwrap(), 0.0);
        assert!((cpu_delta_ms(1_000_000, 3_500_000).unwrap() - 2.5).abs() < 1e-12);
    }

    #[test]
    #[ignore = "child helper invoked by child_process_captures_mid_window_retired_worker_and_rejects_exited_pid"]
    fn mid_window_worker_child_helper() {
        let mut stdin = io::stdin().lock();
        let mut stdout = io::stdout().lock();
        let mut line = String::new();

        writeln!(stdout, "READY").unwrap();
        stdout.flush().unwrap();

        line.clear();
        stdin.read_line(&mut line).unwrap();

        let tids_before = list_tids(std::process::id());
        let h = std::thread::spawn(|| {
            burn_cpu(Duration::from_millis(80));
        });
        h.join().unwrap();
        // Wait for Linux to finish reaping the retired worker from `/proc/self/task` so start
        // and end TID sets are identical before the parent takes its end reading.
        let deadline = Instant::now() + Duration::from_secs(2);
        while list_tids(std::process::id()) != tids_before && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(2));
        }

        writeln!(stdout, "DONE").unwrap();
        stdout.flush().unwrap();

        line.clear();
        let _ = stdin.read_line(&mut line);
    }

    #[test]
    fn child_process_captures_mid_window_retired_worker_and_rejects_exited_pid() {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::mid_window_worker_child_helper",
                "--ignored",
                "--nocapture",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let pid = child.id();
        let mut child_in = child.stdin.take().unwrap();
        let mut child_out = BufReader::new(child.stdout.take().unwrap());

        let mut line = String::new();
        loop {
            line.clear();
            let n = child_out.read_line(&mut line).unwrap();
            assert!(n > 0, "child exited before READY");
            if line.trim() == "READY" {
                break;
            }
        }

        let tids_before = list_tids(pid);
        let cpu0 = process_cpu_ns(pid).unwrap();
        writeln!(child_in, "GO").unwrap();
        child_in.flush().unwrap();

        loop {
            line.clear();
            let n = child_out.read_line(&mut line).unwrap();
            assert!(n > 0, "child exited before DONE");
            if line.trim() == "DONE" {
                break;
            }
        }

        let tids_after = list_tids(pid);
        let cpu1 = process_cpu_ns(pid).unwrap();
        let delta_ms = cpu_delta_ms(cpu0, cpu1).unwrap();

        // Start and end TID sets are identical (a TID-set sweep would see zero worker threads),
        // yet `clock_getcpuclockid(pid)` MUST capture the retired worker's ~80 ms CPU burn.
        assert_eq!(
            tids_before, tids_after,
            "expected identical start/end TID sets after mid-window worker retirement"
        );
        assert!(
            delta_ms >= 40.0,
            "process_cpu_ns missed mid-window retired worker CPU: delta_ms={delta_ms:.3}"
        );

        writeln!(child_in, "BYE").unwrap();
        child_in.flush().unwrap();
        drop(child_in);

        // Wait until the child has exited into unreaped zombie state (`State: Z`) to verify the
        // exact final-boundary contract: Linux's `clock_getcpuclockid(pid)` still succeeds on an
        // unreaped zombie, so callers MUST check `try_wait()` after the final CPU read.
        let z_deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < z_deadline {
            if let Ok(status_txt) = std::fs::read_to_string(format!("/proc/{pid}/status"))
                && status_txt.lines().any(|l| l.starts_with("State:\tZ"))
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        let zombie_cpu = process_cpu_ns(pid).expect("kernel clock still reads unreaped zombie");
        assert!(zombie_cpu >= cpu1);
        let exited = child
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
    fn self_cpu_clock_captures_mid_window_retired_worker() {
        let c0 = self_cpu_ns().unwrap();
        let h = std::thread::spawn(|| {
            burn_cpu(Duration::from_millis(60));
        });
        h.join().unwrap();
        let c1 = self_cpu_ns().unwrap();
        let delta_ms = cpu_delta_ms(c0, c1).unwrap();
        assert!(
            delta_ms >= 30.0,
            "self_cpu_ns missed retired worker CPU: delta_ms={delta_ms:.3}"
        );
    }
}
