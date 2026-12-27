//! Everything the helper does to the system goes through [`Backend`]: ipset over netlink,
//! iptables by exec, the gateway's addresses, clocks and the files in `<helper_dir>`. The real
//! implementation is [`RealBackend`]; `fake::FakeBackend` (feature `testkit`) backs the tests, so
//! the protocol and the state machine run without root or `CAP_NET_ADMIN`.

use std::borrow::Cow;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ipnet::IpNet;
use picket_helper_api::helper::{IfName, sets};
use rustix::fs::OFlags;
use rustix::io::Errno;

use crate::ipset::client::NetlinkIpset;
use crate::ipset::{CreateSpec, Elem, IpsetError, Member, SetHeader, SetMember};
use crate::iptables::exec;
use crate::iptables::nat::IfAddr;
use crate::iptables::{ExecError, Family, TableName};
use std::sync::PoisonError;

/// One add or delete. Set names are always one of Picket's own (validated before this).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SetOp {
    pub set: &'static str,
    /// For `picket4`/`picket6`: the interface whose kernel set the entry is in
    /// ([`sets::pair_set`]).
    pub ingress: Option<IfName>,
    pub elem: Elem,
    /// Timeout for an add to a timed set; `None` for a permanent entry.
    pub timeout: Option<u32>,
}

impl SetOp {
    /// The kernel set the op goes to.
    pub fn kernel_set(&self) -> Cow<'static, str> {
        kernel_set(self.set, self.ingress.as_ref())
    }
}

/// The kernel set of `set`'s entries granted on `ingress`: its own name for any set but
/// `picket4`/`picket6`.
pub fn kernel_set(set: &'static str, ingress: Option<&IfName>) -> Cow<'static, str> {
    match ingress {
        Some(i) if set == sets::PICKET4 => Cow::Owned(sets::pair_set(true, i)),
        Some(i) if set == sets::PICKET6 => Cow::Owned(sets::pair_set(false, i)),
        _ => Cow::Borrowed(set),
    }
}

pub trait Backend: Send + Sync + 'static {
    // ipset, control path (its own netlink socket)
    fn ipset_header(&self, name: &str) -> Result<Option<SetHeader>, IpsetError>;
    fn ipset_create(&self, spec: &CreateSpec) -> Result<(), IpsetError>;
    fn ipset_destroy(&self, name: &str) -> Result<(), IpsetError>;
    fn ipset_list(&self, name: &str, sink: &mut dyn FnMut(Member)) -> Result<SetHeader, IpsetError>;
    fn ipset_list_sets(&self, name: &str, sink: &mut dyn FnMut(SetMember)) -> Result<SetHeader, IpsetError>;
    fn ipset_add_ctl(&self, ops: &[SetOp]) -> Vec<Result<(), IpsetError>>;
    fn ipset_del_ctl(&self, ops: &[SetOp]) -> Vec<Result<(), IpsetError>>;

    // ipset, fast path (`ensure`, `delete`, the watchdog probe; its own netlink socket)
    fn ipset_add(&self, ops: &[SetOp]) -> Vec<Result<(), IpsetError>>;
    fn ipset_del(&self, ops: &[SetOp]) -> Vec<Result<(), IpsetError>>;
    fn ipset_probe(&self) -> Result<(), IpsetError>;
    /// [`Self::ipset_header`] on the fast path's socket.
    fn ipset_fill(&self, name: &str) -> Result<Option<SetHeader>, IpsetError>;

    // iptables and addresses
    /// `iptables-save` output, with bytes that aren't UTF-8 escaped ([`exec::save_text`]).
    fn save(&self, family: Family, table: TableName) -> Result<String, ExecError>;
    /// `ebtables -t <table> -L` output.
    fn bridge_table(&self, table: &str) -> Result<String, ExecError>;
    /// Runs `iptables-restore --noflush` on `text`, escapes undone ([`exec::restore_bytes`]).
    fn restore(&self, family: Family, text: &str) -> Result<(), ExecError>;
    fn addresses(&self) -> Result<Vec<IfAddr>, ExecError>;
    /// Whether the kernel counts the packets of each connection (`nf_conntrack_acct`).
    fn conntrack_accounting(&self) -> io::Result<bool>;
    /// Flushes UDP/TCP port-53 conntrack flows originating from `src_nets` in `family` after a
    /// DNS redirect rule is added, removed, moved, or bypassed, and those from link-local sources
    /// that one of `answering` answers.
    fn flush_dns_conntrack(
        &self,
        family: Family,
        src_nets: &[IpNet],
        answering: &[IpAddr],
    ) -> Result<(), ExecError>;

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
const BRIDGE_TIMEOUT: Duration = Duration::from_secs(5);
const BRIDGE_MAX: usize = 4 << 20;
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
        let mut g = slot.lock().unwrap_or_else(PoisonError::into_inner);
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
        let mut g = slot.lock().unwrap_or_else(PoisonError::into_inner);
        let sock = match g.take() {
            Some(s) => s,
            None => match NetlinkIpset::open() {
                Ok(s) => s,
                Err(e) => return vec![Err(e); ops.len()],
            },
        };
        let sock = g.insert(sock);
        let names: Vec<Cow<'static, str>> = ops.iter().map(SetOp::kernel_set).collect();
        let r = if add {
            let v: Vec<(&str, Elem, Option<u32>)> = ops
                .iter()
                .zip(&names)
                .map(|(o, n)| (&**n, o.elem, o.timeout))
                .collect();
            sock.add(&v)
        } else {
            let v: Vec<(&str, Elem)> = ops.iter().zip(&names).map(|(o, n)| (&**n, o.elem)).collect();
            sock.del(&v)
        };
        if r.iter().any(|x| x.as_ref().is_err_and(IpsetError::is_transport)) {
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
    fn ipset_create(&self, spec: &CreateSpec) -> Result<(), IpsetError> {
        Self::with(&self.ctl, |s| s.create(spec))
    }
    fn ipset_destroy(&self, name: &str) -> Result<(), IpsetError> {
        Self::with(&self.ctl, |s| s.destroy(name))
    }
    fn ipset_list(&self, name: &str, sink: &mut dyn FnMut(Member)) -> Result<SetHeader, IpsetError> {
        Self::with(&self.ctl, |s| s.list(name, sink))
    }
    fn ipset_list_sets(&self, name: &str, sink: &mut dyn FnMut(SetMember)) -> Result<SetHeader, IpsetError> {
        Self::with(&self.ctl, |s| s.list_sets(name, sink))
    }
    fn ipset_add_ctl(&self, ops: &[SetOp]) -> Vec<Result<(), IpsetError>> {
        Self::batch(&self.ctl, ops, true)
    }
    fn ipset_del_ctl(&self, ops: &[SetOp]) -> Vec<Result<(), IpsetError>> {
        Self::batch(&self.ctl, ops, false)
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
    fn ipset_fill(&self, name: &str) -> Result<Option<SetHeader>, IpsetError> {
        Self::with(&self.fast, |s| s.header(name))
    }

    fn save(&self, family: Family, table: TableName) -> Result<String, ExecError> {
        // iptables-save reads each table atomically and never waits on the xtables lock, so the
        // 2 s re-assert keeps reading while another writer holds it; -c adds the counters.
        let cmd = tool(family, "tables-save");
        let args: &[&str] = match table {
            TableName::Filter => &["-c", "-t", "filter"],
            _ => &["-t", table.as_str()],
        };
        let out = exec::run(&cmd, args, None, SAVE_TIMEOUT, SAVE_MAX)?;
        Ok(exec::save_text(out.stdout))
    }

    fn bridge_table(&self, table: &str) -> Result<String, ExecError> {
        let out = exec::run("ebtables", &["-t", table, "-L"], None, BRIDGE_TIMEOUT, BRIDGE_MAX)?;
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

    fn conntrack_accounting(&self) -> io::Result<bool> {
        Ok(fs::read_to_string("/proc/sys/net/netfilter/nf_conntrack_acct")?.trim() == "1")
    }

    fn flush_dns_conntrack(
        &self,
        family: Family,
        src_nets: &[IpNet],
        answering: &[IpAddr],
    ) -> Result<(), ExecError> {
        exec::flush_dns_conntrack(family, src_nets, answering)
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
        let Some(f) = open_state_file(&self.path(name))? else {
            return Ok(None);
        };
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
    fn open_file(&self, name: &str) -> io::Result<Option<Box<dyn Read + Send>>> {
        Ok(open_state_file(&self.path(name))?
            .map(|f| Box::new(io::BufReader::with_capacity(64 * 1024, f)) as Box<dyn Read + Send>))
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
            let f = w.into_inner().map_err(std::io::IntoInnerError::into_error)?;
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

/// Opens the state file at `path`, if there is one. Uninstalling runs this as root in a directory
/// the helper's account owns, so it follows no link, waits on no FIFO and takes only a regular file.
/// Anything else is as damaged as a file with the wrong contents.
fn open_state_file(path: &Path) -> io::Result<Option<File>> {
    let not_regular = || io::Error::new(io::ErrorKind::InvalidData, "not a regular file");
    let flags = OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let f = match OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits().cast_signed())
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.raw_os_error() == Some(Errno::LOOP.raw_os_error()) => return Err(not_regular()),
        Err(e) => return Err(e),
    };
    if !f.metadata()?.is_file() {
        return Err(not_regular());
    }
    Ok(Some(f))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    /// Without its rules file the helper starts with no rules, so only a missing one counts as none.
    #[test]
    fn a_state_file_that_cant_be_read_is_not_a_missing_one() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        fs::write(&file, b"{}").unwrap();
        // Its folder is a file.
        let b = RealBackend::new(file);
        assert!(b.read_file("rules.json", 100).is_err());
        assert!(b.open_file("rules.json").is_err());
        assert!(b.remove_file("rules.json").is_err());
        // As large as allowed.
        let b = RealBackend::new(dir.path().to_path_buf());
        assert_eq!(b.read_file("file", 2).unwrap().unwrap(), b"{}");
        assert_eq!(
            b.read_file("file", 1).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    /// Uninstalling reads the state as root from a directory the helper's account owns.
    #[test]
    fn a_state_file_must_be_a_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let b = RealBackend::new(dir.path().to_path_buf());
        fs::write(dir.path().join("elsewhere"), b"{}").unwrap();
        std::os::unix::fs::symlink("elsewhere", dir.path().join("link")).unwrap();
        // std can't make a FIFO.
        let made = std::process::Command::new("mkfifo")
            .arg(dir.path().join("fifo"))
            .status()
            .unwrap();
        assert!(made.success());
        for name in ["link", "fifo"] {
            let read = b.read_file(name, 100).unwrap_err();
            let opened = b.open_file(name).err().unwrap();
            for e in [read, opened] {
                assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{name}: {e}");
            }
        }
    }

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
