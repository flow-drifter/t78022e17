//! Everything the helper does to the system goes through [`Backend`]: ipset over netlink,
//! iptables by exec, the gateway's addresses, clocks and the files in `<helper_dir>`. The real
//! implementation is [`RealBackend`]; `fake::FakeBackend` (feature `testkit`) backs the tests, so
//! the protocol and the state machine run without root or `CAP_NET_ADMIN`.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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
    /// Reads `name`'s header within an optional absolute monotonic `deadline` (`mono()`).
    fn ipset_header_before(
        &self,
        name: &str,
        deadline: Option<Duration>,
    ) -> Result<Option<SetHeader>, IpsetError> {
        if deadline.is_some_and(|d| self.mono() >= d) {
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
    /// Lists `name` within an optional absolute monotonic `deadline` (`mono()`).
    fn ipset_list_observed_before(
        &self,
        name: &str,
        deadline: Option<Duration>,
        sink: &mut dyn FnMut(Member, Duration),
    ) -> Result<SetHeader, IpsetError> {
        if deadline.is_some_and(|d| self.mono() >= d) {
            return Err(IpsetError::Timeout);
        }
        self.ipset_list_observed(name, sink)
    }
    fn ipset_list_sets(&self, name: &str, sink: &mut dyn FnMut(SetMember)) -> Result<SetHeader, IpsetError>;
    fn ipset_add_ctl(&self, ops: &[SetOp]) -> Vec<Result<(), IpsetError>>;
    /// Adds timed entries on the control socket, computing each entry's TTL via
    /// `timeout_at(index, mono())` right before its outgoing datagram chunk is sent (after socket
    /// setup/negotiation and earlier chunk ACK waits). Entries returning `None` are skipped.
    fn ipset_add_ctl_aged(
        &self,
        ops: &[AgedAddOp],
        timeout_at: &mut dyn FnMut(usize, Duration) -> Option<u32>,
    ) -> Vec<AgedAddResult>;
    fn ipset_del_ctl(&self, ops: &[SetOp]) -> Vec<Result<(), IpsetError>>;
    /// Deletes entries on the control socket within an optional absolute monotonic `deadline`.
    fn ipset_del_ctl_before(&self, ops: &[SetOp], deadline: Option<Duration>) -> Vec<Result<(), IpsetError>> {
        if deadline.is_some_and(|d| self.mono() >= d) {
            return vec![Err(IpsetError::Timeout); ops.len()];
        }
        self.ipset_del_ctl(ops)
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

pub struct RealBackend {
    fast: Mutex<Option<NetlinkIpset>>,
    ctl: Mutex<Option<NetlinkIpset>>,
    state_dir: PathBuf,
    origin: Instant,
}

impl RealBackend {
    pub fn new(state_dir: PathBuf) -> Self {
        Self {
            fast: Mutex::new(None),
            ctl: Mutex::new(None),
            state_dir,
            origin: Instant::now(),
        }
    }

    /// Runs `f` on a socket, opening it if needed; after an I/O error or timeout the socket is
    /// dropped and reopened next time, so a confused socket can't wedge the helper.
    fn with<T>(
        slot: &Mutex<Option<NetlinkIpset>>,
        f: impl FnOnce(&mut NetlinkIpset) -> Result<T, IpsetError>,
    ) -> Result<T, IpsetError> {
        let mut g = slot.lock().unwrap_or_else(|p| p.into_inner());
        let sock = match g.take() {
            Some(s) => s,
            None => NetlinkIpset::open()?,
        };
        let r = f(g.insert(sock));
        if r.as_ref().is_err_and(IpsetError::is_transport) {
            *g = None;
        }
        r
    }

    fn batch(slot: &Mutex<Option<NetlinkIpset>>, ops: &[SetOp], add: bool) -> Vec<Result<(), IpsetError>> {
        let mut g = slot.lock().unwrap_or_else(|p| p.into_inner());
        let sock = match g.take() {
            Some(s) => s,
            None => match NetlinkIpset::open() {
                Ok(s) => s,
                Err(e) => return vec![Err(e); ops.len()],
            },
        };
        let sock = g.insert(sock);
        let r = if add {
            let v: Vec<(&str, Elem, Option<u32>)> = ops.iter().map(|o| (o.set, o.elem, o.timeout)).collect();
            sock.add(&v)
        } else {
            let v: Vec<(&str, Elem)> = ops.iter().map(|o| (o.set, o.elem)).collect();
            sock.del(&v)
        };
        if r.iter().any(|x| x.as_ref().is_err_and(IpsetError::is_transport)) {
            *g = None;
        }
        r
    }

    fn with_deadline<T>(
        slot: &Mutex<Option<NetlinkIpset>>,
        origin: Instant,
        deadline: Option<Duration>,
        f: impl FnOnce(&mut NetlinkIpset) -> Result<T, IpsetError>,
    ) -> Result<T, IpsetError> {
        let mut g = slot.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let sock = match g.take() {
            Some(s) => s,
            None => NetlinkIpset::open_before(&mut || origin.elapsed(), deadline)?,
        };
        let sock = g.insert(sock);
        let r = f(sock);
        if r.as_ref().is_err_and(IpsetError::is_transport) || sock.reset_timeout().is_err() {
            *g = None;
        }
        r
    }

    fn batch_del_before(
        slot: &Mutex<Option<NetlinkIpset>>,
        origin: Instant,
        ops: &[SetOp],
        deadline: Option<Duration>,
    ) -> Vec<Result<(), IpsetError>> {
        if ops.is_empty() {
            return Vec::new();
        }
        let mut g = slot.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let sock = match g.take() {
            Some(s) => s,
            None => match NetlinkIpset::open_before(&mut || origin.elapsed(), deadline) {
                Ok(s) => s,
                Err(e) => return vec![Err(e); ops.len()],
            },
        };
        let sock = g.insert(sock);
        let v: Vec<(&str, Elem)> = ops.iter().map(|o| (o.set, o.elem)).collect();
        let r = sock.del_before(&v, &mut || origin.elapsed(), deadline);
        if r.iter().any(|x| x.as_ref().is_err_and(IpsetError::is_transport)) || sock.reset_timeout().is_err()
        {
            *g = None;
        }
        r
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
    ) -> Result<Option<SetHeader>, IpsetError> {
        let origin = self.origin;
        Self::with_deadline(&self.ctl, origin, deadline, |s| {
            s.header_before(name, &mut || origin.elapsed(), deadline)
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
        self.ipset_list_observed_before(name, None, sink)
    }
    fn ipset_list_observed_before(
        &self,
        name: &str,
        deadline: Option<Duration>,
        sink: &mut dyn FnMut(Member, Duration),
    ) -> Result<SetHeader, IpsetError> {
        let origin = self.origin;
        Self::with_deadline(&self.ctl, origin, deadline, |s| {
            s.list_observed_before(name, &mut || origin.elapsed(), deadline, sink)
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
        timeout_at: &mut dyn FnMut(usize, Duration) -> Option<u32>,
    ) -> Vec<AgedAddResult> {
        if ops.is_empty() {
            return Vec::new();
        }
        let origin = self.origin;
        let mut g = self.ctl.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let sock = match g.take() {
            Some(s) => s,
            None => match NetlinkIpset::open() {
                Ok(s) => s,
                Err(e) => return vec![AgedAddResult::Err(e); ops.len()],
            },
        };
        let sock = g.insert(sock);
        let v: Vec<(&str, Elem)> = ops.iter().map(|o| (o.set, o.elem)).collect();
        let r = sock.add_aged(&v, &mut || origin.elapsed(), timeout_at);
        if r.iter()
            .any(|x| matches!(x, AgedAddResult::Err(e) if e.is_transport()))
        {
            *g = None;
        }
        r
    }
    fn ipset_del_ctl(&self, ops: &[SetOp]) -> Vec<Result<(), IpsetError>> {
        Self::batch(&self.ctl, ops, false)
    }
    fn ipset_del_ctl_before(&self, ops: &[SetOp], deadline: Option<Duration>) -> Vec<Result<(), IpsetError>> {
        Self::batch_del_before(&self.ctl, self.origin, ops, deadline)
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
        self.origin.elapsed()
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
}
