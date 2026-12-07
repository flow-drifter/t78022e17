//! Everything the helper does to the system goes through [`Backend`]: ipset over netlink,
//! iptables by exec, the gateway's addresses, clocks and the files in `<helper_dir>`. The real
//! implementation is [`RealBackend`]; `fake::FakeBackend` (feature `testkit`) backs the tests, so
//! the protocol and the state machine run without root or `CAP_NET_ADMIN`.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::ipset::client::NetlinkIpset;
use crate::ipset::{AgedAddResult, CreateSpec, Elem, IpsetError, Member, SetHeader, SetMember};
use crate::iptables::exec;
use crate::iptables::nat::IfAddr;
use crate::iptables::{ExecError, Family, TableName};

/// One add or delete. Set names are always one of Picket's eight (validated before this).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SetOp {
    pub set: &'static str,
    pub elem: Elem,
    /// Timeout for an add to a timed set; `None` for the static and exempt sets.
    pub timeout: Option<u32>,
}

/// One timed control-path add whose remaining TTL is computed right before its outgoing netlink
/// datagram chunk is sent (after socket open/negotiation and after any prior chunk ACK waits).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgedAddOp {
    pub set: &'static str,
    pub elem: Elem,
}

pub trait Backend: Send + Sync + 'static {
    // ipset, control path (its own netlink socket)
    fn ipset_header(&self, name: &str) -> Result<Option<SetHeader>, IpsetError>;
    /// Reads `name`'s header within an optional absolute monotonic `deadline` (`mono()`) and
    /// cancellation flag.
    fn ipset_header_before(
        &self,
        name: &str,
        deadline: Option<Duration>,
        cancelled: Option<&AtomicBool>,
    ) -> Result<Option<SetHeader>, IpsetError> {
        if cancelled.is_some_and(|c| c.load(Ordering::Acquire)) || deadline.is_some_and(|d| self.mono() >= d)
        {
            return Err(IpsetError::Timeout);
        }
        self.ipset_header(name)
    }
    fn ipset_create(&self, spec: &CreateSpec) -> Result<(), IpsetError>;
    fn ipset_destroy(&self, name: &str) -> Result<(), IpsetError>;
    fn ipset_list(&self, name: &str, sink: &mut dyn FnMut(Member)) -> Result<SetHeader, IpsetError> {
        self.ipset_list_observed(name, &mut |m, _| sink(m))
    }
    /// Lists `name`, delivering each member alongside the monotonic timestamp (`mono()`) sampled
    /// when the kernel reply datagram carrying that member was received, before user-space decode
    /// and callback fan-out.
    fn ipset_list_observed(
        &self,
        name: &str,
        sink: &mut dyn FnMut(Member, Duration),
    ) -> Result<SetHeader, IpsetError>;
    /// Lists `name` within an optional absolute monotonic `deadline` (`mono()`) and cancellation
    /// flag.
    fn ipset_list_observed_before(
        &self,
        name: &str,
        deadline: Option<Duration>,
        cancelled: Option<&AtomicBool>,
        sink: &mut dyn FnMut(Member, Duration),
    ) -> Result<SetHeader, IpsetError> {
        if cancelled.is_some_and(|c| c.load(Ordering::Acquire)) || deadline.is_some_and(|d| self.mono() >= d)
        {
            return Err(IpsetError::Timeout);
        }
        self.ipset_list_observed(name, sink)
    }
    fn ipset_list_sets(&self, name: &str, sink: &mut dyn FnMut(SetMember)) -> Result<SetHeader, IpsetError>;
    fn ipset_add_ctl(&self, ops: &[SetOp]) -> Vec<Result<(), IpsetError>>;
    /// Adds timed entries on the control socket, computing each entry's remaining lifetime via
    /// `timeout_at(index, mono())` right before its outgoing datagram chunk is sent (after socket
    /// setup/negotiation and earlier chunk ACK waits). Entries returning `None` or `< 1 s` are
    /// skipped.
    fn ipset_add_ctl_aged(
        &self,
        ops: &[AgedAddOp],
        timeout_at: &mut dyn FnMut(usize, Duration) -> Option<Duration>,
    ) -> Vec<AgedAddResult>;
    /// Adds timed entries on the control socket within an optional absolute monotonic `deadline`.
    fn ipset_add_ctl_aged_before(
        &self,
        ops: &[AgedAddOp],
        deadline: Option<Duration>,
        timeout_at: &mut dyn FnMut(usize, Duration) -> Option<Duration>,
    ) -> Vec<AgedAddResult> {
        if deadline.is_some_and(|d| self.mono() >= d) {
            return vec![AgedAddResult::Err(IpsetError::Timeout); ops.len()];
        }
        self.ipset_add_ctl_aged(ops, timeout_at)
    }
    fn ipset_del_ctl(&self, ops: &[SetOp]) -> Vec<Result<(), IpsetError>>;
    /// Deletes entries on the control socket within an optional absolute monotonic `deadline` and
    /// cancellation flag.
    fn ipset_del_ctl_before(
        &self,
        ops: &[SetOp],
        deadline: Option<Duration>,
        cancelled: Option<&AtomicBool>,
    ) -> Vec<Result<(), IpsetError>> {
        if cancelled.is_some_and(|c| c.load(Ordering::Acquire)) || deadline.is_some_and(|d| self.mono() >= d)
        {
            return vec![Err(IpsetError::Timeout); ops.len()];
        }
        self.ipset_del_ctl(ops)
    }
    /// Deletes entries on the control socket within `deadline`/`cancelled`, re-checking
    /// `allow_send()` while holding the same control serialization lock as
    /// [`Backend::ipset_create`]/[`Backend::ipset_destroy`] (before opening, before every chunk,
    /// and on every retry) so stale cleanup never submits deletions into a replacement set.
    fn ipset_del_ctl_guarded(
        &self,
        ops: &[SetOp],
        deadline: Option<Duration>,
        cancelled: Option<&AtomicBool>,
        allow_send: &dyn Fn() -> bool,
    ) -> Vec<Result<(), IpsetError>> {
        if !allow_send() {
            return vec![Err(IpsetError::Timeout); ops.len()];
        }
        self.ipset_del_ctl_before(ops, deadline, cancelled)
    }

    // ipset, fast path (`ensure`, `delete`, the watchdog probe; its own netlink socket)
    fn ipset_add(&self, ops: &[SetOp]) -> Vec<Result<(), IpsetError>>;
    fn ipset_del(&self, ops: &[SetOp]) -> Vec<Result<(), IpsetError>>;
    fn ipset_probe(&self) -> Result<(), IpsetError>;

    // iptables and addresses
    /// `iptables-save` output, with bytes that aren't UTF-8 escaped ([`exec::save_text`]).
    fn save(&self, family: Family, table: TableName) -> Result<String, ExecError>;
    /// Runs `iptables-restore --noflush` on `text`, escapes undone ([`exec::restore_bytes`]).
    fn restore(&self, family: Family, text: &str) -> Result<(), ExecError>;
    fn addresses(&self) -> Result<Vec<IfAddr>, ExecError>;

    // clocks
    /// Wall clock, Unix milliseconds.
    fn wall_ms(&self) -> i64;
    /// Monotonic time since an arbitrary origin.
    fn mono(&self) -> Duration;
    /// System uptime (`/proc/uptime`).
    fn uptime(&self) -> Option<Duration>;

    // files in the state directory
    fn read_file(&self, name: &str, max: u64) -> io::Result<Option<Vec<u8>>>;
    fn open_file(&self, name: &str) -> io::Result<Option<Box<dyn Read + Send>>>;
    /// Writes `name` atomically: `name.tmp`, fsync, rename, fsync of the directory.
    fn write_file(
        &self,
        name: &str,
        write: &mut dyn FnMut(&mut dyn Write) -> io::Result<()>,
    ) -> io::Result<()>;
    fn remove_file(&self, name: &str) -> io::Result<()>;
}

/// Exec limits.
const SAVE_TIMEOUT: Duration = Duration::from_secs(15);
const SAVE_MAX: usize = 32 << 20;
/// `-w 5` waits up to 5 s for the lock, plus the restore itself.
const RESTORE_TIMEOUT: Duration = Duration::from_secs(20);
const IP_TIMEOUT: Duration = Duration::from_secs(5);
const IP_MAX: usize = 4 << 20;

struct CtlState {
    busy: bool,
    sock: Option<NetlinkIpset>,
}

/// Exclusive socket slot supporting both unbounded and deadline-bounded acquisition so a
/// contended `dump` cannot wait on the shared control lock past its request deadline.
struct CtlSlot {
    state: Mutex<CtlState>,
    cv: Condvar,
}

struct CtlGuard<'a> {
    slot: &'a CtlSlot,
    sock: Option<NetlinkIpset>,
}

impl CtlSlot {
    fn new() -> Self {
        Self {
            state: Mutex::new(CtlState {
                busy: false,
                sock: None,
            }),
            cv: Condvar::new(),
        }
    }

    fn acquire(&self) -> CtlGuard<'_> {
        let mut g = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        while g.busy {
            g = self.cv.wait(g).unwrap_or_else(PoisonError::into_inner);
        }
        g.busy = true;
        let sock = g.sock.take();
        CtlGuard { slot: self, sock }
    }

    fn acquire_before(
        &self,
        mut now: impl FnMut() -> Duration,
        deadline: Option<Duration>,
        cancelled: Option<&AtomicBool>,
    ) -> Result<CtlGuard<'_>, IpsetError> {
        let is_cancelled = || cancelled.is_some_and(|c| c.load(Ordering::Acquire));
        if is_cancelled() {
            return Err(IpsetError::Timeout);
        }
        if deadline.is_none() && cancelled.is_none() {
            return Ok(self.acquire());
        }
        let mut g = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if is_cancelled() {
                return Err(IpsetError::Timeout);
            }
            if !g.busy {
                if deadline.is_some_and(|limit| now() >= limit) {
                    return Err(IpsetError::Timeout);
                }
                g.busy = true;
                let sock = g.sock.take();
                return Ok(CtlGuard { slot: self, sock });
            }
            let wait = match deadline {
                Some(limit) => match limit.checked_sub(now()).filter(|d| !d.is_zero()) {
                    Some(rem) if cancelled.is_some() => rem.min(Duration::from_millis(50)),
                    Some(rem) => rem,
                    None => return Err(IpsetError::Timeout),
                },
                None => Duration::from_millis(50),
            };
            let (next, _) = self
                .cv
                .wait_timeout(g, wait)
                .unwrap_or_else(PoisonError::into_inner);
            g = next;
        }
    }
}

impl Drop for CtlGuard<'_> {
    fn drop(&mut self) {
        let mut g = self.slot.state.lock().unwrap_or_else(PoisonError::into_inner);
        g.sock = self.sock.take();
        g.busy = false;
        self.slot.cv.notify_all();
    }
}

/// Shared host `CLOCK_MONOTONIC` duration, consistent across helper restarts and `picket-edge`.
pub(crate) fn system_mono() -> Duration {
    let ts = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    let secs = u64::try_from(ts.tv_sec).unwrap_or(0);
    let nanos = u32::try_from(ts.tv_nsec).unwrap_or(0);
    Duration::new(secs, nanos)
}

pub struct RealBackend {
    fast: CtlSlot,
    ctl: CtlSlot,
    state_dir: PathBuf,
}

impl RealBackend {
    pub fn new(state_dir: PathBuf) -> Self {
        Self {
            fast: CtlSlot::new(),
            ctl: CtlSlot::new(),
            state_dir,
        }
    }

    /// Runs `f` on a socket, opening it if needed; after an I/O error or timeout the socket is
    /// dropped and reopened next time, so a confused socket can't wedge the helper.
    fn with<T>(
        slot: &CtlSlot,
        f: impl FnOnce(&mut NetlinkIpset) -> Result<T, IpsetError>,
    ) -> Result<T, IpsetError> {
        let mut g = slot.acquire();
        let sock = match g.sock.take() {
            Some(s) => s,
            None => NetlinkIpset::open()?,
        };
        let r = f(g.sock.insert(sock));
        if r.as_ref().is_err_and(IpsetError::is_transport) {
            g.sock = None;
        }
        r
    }

    fn batch(slot: &CtlSlot, ops: &[SetOp], add: bool) -> Vec<Result<(), IpsetError>> {
        const CHUNK: usize = 64;
        if ops.is_empty() {
            return Vec::new();
        }
        let mut g = slot.acquire();
        let sock = match g.sock.take() {
            Some(s) => s,
            None => match NetlinkIpset::open() {
                Ok(s) => s,
                Err(e) => return vec![Err(e); ops.len()],
            },
        };
        let sock = g.sock.insert(sock);
        let mut out = Vec::with_capacity(ops.len());
        let mut add_buf: Vec<(&str, Elem, Option<u32>)> =
            Vec::with_capacity(if add { ops.len().min(CHUNK) } else { 0 });
        let mut del_buf: Vec<(&str, Elem)> = Vec::with_capacity(if add { 0 } else { ops.len().min(CHUNK) });
        for chunk in ops.chunks(CHUNK) {
            let r = if add {
                add_buf.clear();
                add_buf.extend(chunk.iter().map(|o| (o.set, o.elem, o.timeout)));
                sock.add(&add_buf)
            } else {
                del_buf.clear();
                del_buf.extend(chunk.iter().map(|o| (o.set, o.elem)));
                sock.del(&del_buf)
            };
            let transport = r
                .iter()
                .find_map(|x| x.as_ref().err().filter(|e| e.is_transport()).cloned());
            out.extend(r);
            if let Some(e) = transport {
                g.sock = None;
                out.extend(std::iter::repeat_n(Err(e), ops.len().saturating_sub(out.len())));
                break;
            }
        }
        out
    }

    fn with_deadline<T>(
        slot: &CtlSlot,
        deadline: Option<Duration>,
        cancelled: Option<&AtomicBool>,
        f: impl FnOnce(&mut NetlinkIpset, &mut dyn FnMut() -> Duration, Option<Duration>) -> Result<T, IpsetError>,
    ) -> Result<T, IpsetError> {
        let mut g = slot.acquire_before(system_mono, deadline, cancelled)?;
        let eff_deadline = deadline.or_else(|| cancelled.map(|_| Duration::MAX));
        let mut eff_now = || {
            if cancelled.is_some_and(|c| c.load(Ordering::Acquire)) {
                Duration::MAX
            } else {
                system_mono()
            }
        };
        let sock = match g.sock.take() {
            Some(s) => s,
            None => NetlinkIpset::open_before(&mut eff_now, eff_deadline)?,
        };
        let sock = g.sock.insert(sock);
        let r = f(sock, &mut eff_now, eff_deadline);
        if r.as_ref().is_err_and(IpsetError::is_transport) || sock.reset_timeout().is_err() {
            g.sock = None;
        }
        r
    }

    fn open_ctl_sock_before<'a>(
        g: &'a mut CtlGuard<'_>,
        eff_now: &mut dyn FnMut() -> Duration,
        eff_deadline: Option<Duration>,
    ) -> Result<&'a mut NetlinkIpset, IpsetError> {
        let sock = match g.sock.take() {
            Some(s) => s,
            None => NetlinkIpset::open_before(eff_now, eff_deadline)?,
        };
        Ok(g.sock.insert(sock))
    }

    fn batch_del_before(
        slot: &CtlSlot,
        ops: &[SetOp],
        deadline: Option<Duration>,
        cancelled: Option<&AtomicBool>,
        allow_send: &dyn Fn() -> bool,
    ) -> Vec<Result<(), IpsetError>> {
        if ops.is_empty() {
            return Vec::new();
        }
        let mut g = match slot.acquire_before(system_mono, deadline, cancelled) {
            Ok(g) => g,
            Err(e) => return vec![Err(e); ops.len()],
        };
        if !allow_send() {
            return vec![Err(IpsetError::Timeout); ops.len()];
        }
        let eff_deadline = deadline.or_else(|| cancelled.map(|_| Duration::MAX));
        let mut eff_now = || {
            if cancelled.is_some_and(|c| c.load(Ordering::Acquire)) {
                Duration::MAX
            } else {
                system_mono()
            }
        };
        let sock = match Self::open_ctl_sock_before(&mut g, &mut eff_now, eff_deadline) {
            Ok(s) => s,
            Err(e) => return vec![Err(e); ops.len()],
        };
        const CHUNK: usize = 64;
        let mut out = Vec::with_capacity(ops.len());
        let mut del_buf: Vec<(&str, Elem)> = Vec::with_capacity(ops.len().min(CHUNK));
        let mut drop_sock = false;
        for chunk in ops.chunks(CHUNK) {
            if !allow_send() {
                out.extend(std::iter::repeat_n(
                    Err(IpsetError::Timeout),
                    ops.len().saturating_sub(out.len()),
                ));
                break;
            }
            del_buf.clear();
            del_buf.extend(chunk.iter().map(|o| (o.set, o.elem)));
            let r = sock.del_before(&del_buf, &mut eff_now, eff_deadline);
            let transport = r
                .iter()
                .find_map(|x| x.as_ref().err().filter(|e| e.is_transport()).cloned());
            out.extend(r);
            if let Some(e) = transport {
                drop_sock = true;
                out.extend(std::iter::repeat_n(Err(e), ops.len().saturating_sub(out.len())));
                break;
            }
        }
        if drop_sock || sock.reset_timeout().is_err() {
            g.sock = None;
        }
        out
    }

    fn path(&self, name: &str) -> PathBuf {
        self.state_dir.join(name)
    }
}

fn tool(family: Family, base: &str) -> String {
    match family {
        Family::V4 => format!("ip{base}"),
        Family::V6 => format!("ip6{base}"),
    }
}

impl Backend for RealBackend {
    fn ipset_header(&self, name: &str) -> Result<Option<SetHeader>, IpsetError> {
        Self::with(&self.ctl, |s| s.header(name))
    }
    fn ipset_header_before(
        &self,
        name: &str,
        deadline: Option<Duration>,
        cancelled: Option<&AtomicBool>,
    ) -> Result<Option<SetHeader>, IpsetError> {
        Self::with_deadline(&self.ctl, deadline, cancelled, |s, now, dl| {
            s.header_before(name, now, dl)
        })
    }
    fn ipset_create(&self, spec: &CreateSpec) -> Result<(), IpsetError> {
        Self::with(&self.ctl, |s| s.create(spec))
    }
    fn ipset_destroy(&self, name: &str) -> Result<(), IpsetError> {
        Self::with(&self.ctl, |s| s.destroy(name))
    }
    fn ipset_list_observed(
        &self,
        name: &str,
        sink: &mut dyn FnMut(Member, Duration),
    ) -> Result<SetHeader, IpsetError> {
        self.ipset_list_observed_before(name, None, None, sink)
    }
    fn ipset_list_observed_before(
        &self,
        name: &str,
        deadline: Option<Duration>,
        cancelled: Option<&AtomicBool>,
        sink: &mut dyn FnMut(Member, Duration),
    ) -> Result<SetHeader, IpsetError> {
        Self::with_deadline(&self.ctl, deadline, cancelled, |s, now, dl| {
            s.list_observed_before(name, now, dl, sink)
        })
    }
    fn ipset_list_sets(&self, name: &str, sink: &mut dyn FnMut(SetMember)) -> Result<SetHeader, IpsetError> {
        Self::with(&self.ctl, |s| s.list_sets(name, sink))
    }
    fn ipset_add_ctl(&self, ops: &[SetOp]) -> Vec<Result<(), IpsetError>> {
        Self::batch(&self.ctl, ops, true)
    }
    fn ipset_add_ctl_aged(
        &self,
        ops: &[AgedAddOp],
        timeout_at: &mut dyn FnMut(usize, Duration) -> Option<Duration>,
    ) -> Vec<AgedAddResult> {
        self.ipset_add_ctl_aged_before(ops, None, timeout_at)
    }
    fn ipset_add_ctl_aged_before(
        &self,
        ops: &[AgedAddOp],
        deadline: Option<Duration>,
        timeout_at: &mut dyn FnMut(usize, Duration) -> Option<Duration>,
    ) -> Vec<AgedAddResult> {
        if ops.is_empty() {
            return Vec::new();
        }
        let mut g = match self.ctl.acquire_before(system_mono, deadline, None) {
            Ok(g) => g,
            Err(e) => return vec![AgedAddResult::Err(e); ops.len()],
        };
        let sock = match g.sock.take() {
            Some(s) => s,
            None => match NetlinkIpset::open_before(&mut system_mono, deadline) {
                Ok(s) => s,
                Err(e) => return vec![AgedAddResult::Err(e); ops.len()],
            },
        };
        let sock = g.sock.insert(sock);
        let v: Vec<(&str, Elem)> = ops.iter().map(|o| (o.set, o.elem)).collect();
        let r = sock.add_aged_before(&v, &mut system_mono, deadline, timeout_at);
        let reset_err = deadline.is_some() && sock.reset_timeout().is_err();
        if reset_err
            || r.iter()
                .any(|x| matches!(x, AgedAddResult::Err(e) if e.is_transport()))
        {
            g.sock = None;
        }
        r
    }
    fn ipset_del_ctl(&self, ops: &[SetOp]) -> Vec<Result<(), IpsetError>> {
        Self::batch(&self.ctl, ops, false)
    }
    fn ipset_del_ctl_before(
        &self,
        ops: &[SetOp],
        deadline: Option<Duration>,
        cancelled: Option<&AtomicBool>,
    ) -> Vec<Result<(), IpsetError>> {
        Self::batch_del_before(&self.ctl, ops, deadline, cancelled, &|| true)
    }
    fn ipset_del_ctl_guarded(
        &self,
        ops: &[SetOp],
        deadline: Option<Duration>,
        cancelled: Option<&AtomicBool>,
        allow_send: &dyn Fn() -> bool,
    ) -> Vec<Result<(), IpsetError>> {
        Self::batch_del_before(&self.ctl, ops, deadline, cancelled, allow_send)
    }
    fn ipset_add(&self, ops: &[SetOp]) -> Vec<Result<(), IpsetError>> {
        Self::batch(&self.fast, ops, true)
    }
    fn ipset_del(&self, ops: &[SetOp]) -> Vec<Result<(), IpsetError>> {
        Self::batch(&self.fast, ops, false)
    }
    fn ipset_probe(&self) -> Result<(), IpsetError> {
        Self::with(&self.fast, |s| s.probe())
    }

    fn save(&self, family: Family, table: TableName) -> Result<String, ExecError> {
        // iptables-save reads each table atomically and never waits on the xtables lock, so the
        // 2 s re-assert keeps reading while another writer holds it; -c adds the counters.
        let cmd = tool(family, "tables-save");
        let args: &[&str] = match table {
            TableName::Filter => &["-c", "-t", "filter"],
            TableName::Nat => &["-t", "nat"],
        };
        let out = exec::run(&cmd, args, None, SAVE_TIMEOUT, SAVE_MAX)?;
        Ok(exec::save_text(out.stdout))
    }

    fn restore(&self, family: Family, text: &str) -> Result<(), ExecError> {
        let cmd = tool(family, "tables-restore");
        // Bytes of rules read from the kernel that aren't UTF-8 go back as they came.
        let bytes = exec::restore_bytes(text);
        exec::run(
            &cmd,
            &["--noflush", "-w", "5"],
            Some(&bytes),
            RESTORE_TIMEOUT,
            64 * 1024,
        )
        .map(|_| ())
    }

    fn addresses(&self) -> Result<Vec<IfAddr>, ExecError> {
        let out = exec::run("ip", &["-j", "addr", "show"], None, IP_TIMEOUT, IP_MAX)?;
        exec::parse_ip_addr_json(&out.stdout)
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "RealBackend wall clock implementation; tests inject a fake clock"
    )]
    fn wall_ms(&self) -> i64 {
        match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(d) => i64::try_from(d.as_millis()).unwrap_or(i64::MAX),
            Err(e) => -i64::try_from(e.duration().as_millis()).unwrap_or(i64::MAX),
        }
    }
    fn mono(&self) -> Duration {
        system_mono()
    }
    fn uptime(&self) -> Option<Duration> {
        let s = fs::read_to_string("/proc/uptime").ok()?;
        let secs: f64 = s.split_whitespace().next()?.parse().ok()?;
        (secs.is_finite() && secs >= 0.0).then(|| Duration::from_secs_f64(secs))
    }

    fn read_file(&self, name: &str, max: u64) -> io::Result<Option<Vec<u8>>> {
        match File::open(self.path(name)) {
            Ok(f) => {
                let mut v = Vec::new();
                f.take(max + 1).read_to_end(&mut v)?;
                if v.len() as u64 > max {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("{name} is too large"),
                    ));
                }
                Ok(Some(v))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
    fn open_file(&self, name: &str) -> io::Result<Option<Box<dyn Read + Send>>> {
        match File::open(self.path(name)) {
            Ok(f) => Ok(Some(Box::new(io::BufReader::with_capacity(64 * 1024, f)))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
    fn write_file(
        &self,
        name: &str,
        write: &mut dyn FnMut(&mut dyn Write) -> io::Result<()>,
    ) -> io::Result<()> {
        let tmp = self.path(&format!("{name}.tmp"));
        let res = (|| {
            let f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            let mut w = io::BufWriter::with_capacity(64 * 1024, f);
            write(&mut w)?;
            let f = w.into_inner().map_err(|e| e.into_error())?;
            f.sync_all()?;
            fs::rename(&tmp, self.path(name))?;
            File::open(&self.state_dir)?.sync_all()
        })();
        if res.is_err() {
            #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
            let _ = fs::remove_file(&tmp);
        }
        res
    }
    fn remove_file(&self, name: &str) -> io::Result<()> {
        match fs::remove_file(self.path(name)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            r => r,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::time::Instant;

    use super::*;

    #[test]
    fn state_files_are_written_atomically_and_privately() {
        let dir = tempfile::tempdir().unwrap();
        let b = RealBackend::new(dir.path().to_path_buf());
        assert!(b.read_file("rules.json", 100).unwrap().is_none());
        assert!(b.open_file("rules.json").unwrap().is_none());
        b.remove_file("rules.json").unwrap();
        b.write_file("rules.json", &mut |w| w.write_all(b"{}")).unwrap();
        assert_eq!(b.read_file("rules.json", 100).unwrap().unwrap(), b"{}");
        let mode = fs::metadata(dir.path().join("rules.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        // A write that fails part-way keeps the old file and leaves no temporary file.
        let failed = b.write_file("rules.json", &mut |w| {
            w.write_all(b"partial")?;
            Err(io::Error::other("no space left on device"))
        });
        assert!(failed.is_err());
        assert_eq!(b.read_file("rules.json", 100).unwrap().unwrap(), b"{}");
        assert!(!dir.path().join("rules.json.tmp").exists());
        // Over the cap: refused, never truncated.
        assert!(b.read_file("rules.json", 1).is_err());
        let mut s = String::new();
        b.open_file("rules.json")
            .unwrap()
            .unwrap()
            .read_to_string(&mut s)
            .unwrap();
        assert_eq!(s, "{}");
        b.remove_file("rules.json").unwrap();
        assert!(b.read_file("rules.json", 100).unwrap().is_none());
    }

    #[test]
    fn ctl_slot_acquire_before_respects_deadline_when_held() {
        let slot = std::sync::Arc::new(CtlSlot::new());
        let origin = Instant::now();

        // Already-elapsed deadline fails immediately even when uncontended.
        let expired = slot.acquire_before(|| origin.elapsed(), Some(Duration::ZERO), None);
        assert!(matches!(expired, Err(IpsetError::Timeout)));

        // While held by another caller, `acquire_before` waits only up to `deadline` and returns
        // `Timeout` without blocking past it.
        let guard = slot.acquire();
        let waiter_slot = std::sync::Arc::clone(&slot);
        let handle = std::thread::spawn(move || {
            let start = Instant::now();
            let deadline = origin.elapsed() + Duration::from_millis(40);
            let res = waiter_slot.acquire_before(|| origin.elapsed(), Some(deadline), None);
            (
                res.is_err(),
                matches!(res, Err(IpsetError::Timeout)),
                start.elapsed(),
            )
        });
        let (is_err, is_timeout, waited) = handle.join().unwrap();
        assert!(is_err && is_timeout);
        assert!(
            waited < Duration::from_secs(1),
            "bounded wait must not hang on held ctl slot: {waited:?}"
        );

        // Cancellation while contended aborts promptly even with a generous deadline.
        let cancel = std::sync::Arc::new(AtomicBool::new(false));
        let cancel_bg = std::sync::Arc::clone(&cancel);
        let waiter_slot2 = std::sync::Arc::clone(&slot);
        let handle2 = std::thread::spawn(move || {
            let start = Instant::now();
            let deadline = origin.elapsed() + Duration::from_secs(5);
            let res = waiter_slot2.acquire_before(|| origin.elapsed(), Some(deadline), Some(&cancel_bg));
            (matches!(res, Err(IpsetError::Timeout)), start.elapsed())
        });
        std::thread::sleep(Duration::from_millis(20));
        cancel.store(true, Ordering::Release);
        let (timed_out, waited2) = handle2.join().unwrap();
        assert!(timed_out);
        assert!(
            waited2 < Duration::from_secs(1),
            "cancelled wait must stop promptly: {waited2:?}"
        );

        // Once released, a subsequent bounded acquisition succeeds cleanly.
        drop(guard);
        let deadline = origin.elapsed() + Duration::from_secs(2);
        let ok = slot.acquire_before(|| origin.elapsed(), Some(deadline), None);
        assert!(ok.is_ok());
    }

    #[test]
    fn ctl_slot_serializes_guarded_del_behind_set_creation_incarnation_bump() {
        use std::sync::atomic::AtomicU64;
        use std::sync::{Arc, mpsc};

        let slot = Arc::new(CtlSlot::new());
        let incarnation = Arc::new(AtomicU64::new(1));
        let origin = Instant::now();

        // Creator bumps incarnation before holding `CtlSlot` (as `Engine::create_set` does).
        incarnation.fetch_add(1, Ordering::SeqCst);
        let create_guard = slot.acquire();

        let (entered_tx, entered_rx) = mpsc::channel();
        let (acq_tx, acq_rx) = mpsc::channel();
        let del_slot = Arc::clone(&slot);
        let del_inc = Arc::clone(&incarnation);
        let deleter = std::thread::spawn(move || {
            entered_tx.send(()).unwrap();
            let deadline = origin.elapsed() + Duration::from_secs(2);
            let _g = del_slot
                .acquire_before(|| origin.elapsed(), Some(deadline), None)
                .unwrap();
            // Checked while holding the same `CtlSlot` as `ipset_create`.
            let observed = del_inc.load(Ordering::SeqCst);
            acq_tx.send(observed).unwrap();
        });

        entered_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("waiter thread entered");
        assert!(
            acq_rx.recv_timeout(Duration::from_millis(30)).is_err(),
            "guarded delete must stay blocked while creator holds CtlSlot"
        );
        incarnation.fetch_add(1, Ordering::SeqCst);
        drop(create_guard);

        let observed = acq_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("waiter must acquire CtlSlot after creator releases it");
        deleter.join().unwrap();
        assert_eq!(
            observed, 3,
            "guarded delete acquiring CtlSlot after creator release must observe post-create incarnation 3"
        );
    }
}
