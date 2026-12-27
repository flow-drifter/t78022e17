//! The fast path (edge-firewall.md §3–§4): `ensure` and `delete` from any connection, and the
//! watchdog probe, on one dedicated thread with its own netlink socket. Nothing slow runs here —
//! no exec, no dump, no file I/O — so an `ensure` never waits behind a `dump` page, an `apply` or
//! an `iptables-restore` waiting for the xtables lock, and a hang here (a stalled netlink call)
//! stops the watchdog pings.
//!
//! Every protected interface has per-device sets of its own, each with room for [`sets::MAXELEM`]
//! entries. The edge keeps a family's sets within that many together. The worker, which adds nearly
//! all of them, looks after a limit well above it ([`PairSets`]): a safety net for the kernel's memory
//! and the size of the snapshot, which a normal edge never reaches.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::mpsc::{SyncSender, TrySendError, sync_channel};
use std::time::{Duration, Instant};

use picket_helper_api::helper::{EnsureResponse, EntryFailure, IfName, MAX_TIMEOUT_S, SetEntry, sets};
use tokio::sync::oneshot;

use crate::backend::{Backend, SetOp, kernel_set};
use crate::engine::Cmd;
use crate::ipset::proto::IPSET_ERR_HASH_FULL;
use crate::ipset::{Elem, IpsetError};
use crate::shared::{Shared, WAKE_FAST};

/// Most entries in one `ensure` or `delete` (the edge coalesces ≤ 64; a re-send after a
/// recreated set may be larger). A frame of this many entries stays far below 1 MiB.
pub const MAX_ENTRIES: usize = 4096;
/// Jobs queued for the worker; with one request in flight per connection and a handful of
/// connections, this never fills unless the worker is stuck.
const QUEUE: usize = 32;
/// At most one `set_full` event per set this often from failed adds.
const SET_FULL_EVERY: Duration = Duration::from_secs(10);
/// At most one re-assert trigger this often from adds that found no set.
const NO_SET_EVERY: Duration = Duration::from_secs(1);

/// The most entries of a family's per-device sets together: twice what the edge ever holds.
const MAX_PAIRS: u64 = 2 * sets::MAXELEM as u64;
/// The most memory of theirs. An entry takes 224 bytes at most (IPv6, alone in its hash bucket; IPv4
/// 128), so MAXELEM of them 59 MB over any number of sets, and 79 MB with a third more expired ones.
/// The kernel keeps nearly empty buckets, so this follows the sum of the sets' highest fills ever, at about
/// 112 bytes an entry, and only making the sets anew frees it. There is room for nine networks that
/// each once held MAXELEM. A limit only where [`memory_is_counted`], or
/// where the kernel doesn't count the entries.
const MAX_PAIR_BYTES: u64 = 256 << 20;
/// Adds to a family after which its sets are looked at again: the kernel walks them for that.
const LOOK_AFTER: usize = 32_768;
/// How often they are looked at while over the limit, or while one can't be read.
const LOOK_EVERY: Duration = Duration::from_secs(1);

/// Whether the kernel's figure for a set's memory can be a limit. Before "netfilter: ipset: Fix "INFO: rcu
/// detected stall in hash_xxx" reports" (5.6, and 5.4.24 and 5.5.8) the memory of a bucket whose entries
/// had all expired was never taken off it, so it reached the limit after weeks of normal use. Since then
/// at most 64 bytes of such a bucket stay on it, seldom enough for decades. A release that says nothing
/// usable counts as an old one.
fn memory_is_counted(release: &str) -> bool {
    let end = release.find(|c: char| !c.is_ascii_digit() && c != '.');
    let mut parts = release[..end.unwrap_or(release.len())]
        .split('.')
        .map(|p| p.parse::<u32>().ok());
    let mut next = || parts.next().flatten();
    match (next(), next(), next()) {
        (Some(5), Some(4), Some(patch)) => patch >= 24,
        (Some(5), Some(5), Some(patch)) => patch >= 8,
        (Some(major), Some(minor), _) => (major, minor) >= (5, 6),
        _ => false,
    }
}

pub enum Job {
    Ensure(Vec<SetEntry>, oneshot::Sender<EnsureResponse>),
    Delete(Vec<SetEntry>, oneshot::Sender<EnsureResponse>),
    /// Round trip through the fast netlink socket; the answer is whether the kernel replied.
    Probe(oneshot::Sender<Result<(), IpsetError>>),
}

#[derive(Clone)]
pub struct FastHandle {
    tx: SyncSender<Job>,
}

impl FastHandle {
    /// Queues a job; `Err` if the worker is gone or its queue is full.
    pub fn submit(&self, job: Job) -> Result<(), &'static str> {
        match self.tx.try_send(job) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => Err("busy"),
            Err(TrySendError::Disconnected(_)) => Err("fast worker stopped"),
        }
    }
}

/// Checks one entry against the rules the helper enforces (edge-firewall.md §4): only the four
/// timed sets, the set's family, a source and the interface it is granted on for `per_device`
/// sets and neither for `global` ones, and `timeout_s` clamped to whole seconds in
/// 1–2,147,483 (0 would make an entry permanent). An entry is granted on one interface only:
/// its kernel set is matched on that interface's traffic alone, so the same source address on
/// another network never gets it. An interface without such a set (not protected) has no
/// entries: the add fails `no_set`.
pub fn to_op(e: &SetEntry, with_timeout: bool) -> Result<SetOp, &'static str> {
    let (set, pair, v4) = match e.set.as_str() {
        sets::PICKET4 => (sets::PICKET4, true, true),
        sets::PICKET6 => (sets::PICKET6, true, false),
        sets::PICKET_G4 => (sets::PICKET_G4, false, true),
        sets::PICKET_G6 => (sets::PICKET_G6, false, false),
        _ => return Err("invalid_set"),
    };
    let fam_ok = |ip: &IpAddr| ip.is_ipv4() == v4;
    if !fam_ok(&e.dst) {
        return Err("invalid_family");
    }
    let elem = match (pair, e.src) {
        (true, Some(src)) if fam_ok(&src) => Elem::host_pair(src, e.dst),
        (true, Some(_)) => return Err("invalid_family"),
        (true, None) => return Err("missing_src"),
        (false, None) => Elem::ip(e.dst),
        (false, Some(_)) => return Err("unexpected_src"),
    };
    match (pair, e.ingress) {
        (true, None) => return Err("missing_ingress"),
        (false, Some(_)) => return Err("unexpected_ingress"),
        _ => {}
    }
    let timeout = with_timeout.then(|| e.timeout_s.clamp(1, MAX_TIMEOUT_S));
    Ok(SetOp {
        set,
        ingress: e.ingress,
        elem,
        timeout,
    })
}

/// One family's per-device sets, all interfaces together.
#[derive(Default)]
struct PairSets {
    /// The interfaces whose sets count: those protected at a look or that entries were added on, until
    /// their set is gone.
    on: HashSet<IfName>,
    /// Adds since the last look.
    added: usize,
    looked: Option<Duration>,
    /// Look again after [`LOOK_EVERY`].
    again: bool,
    full: bool,
}

struct Worker<B: Backend> {
    b: Arc<B>,
    shared: Arc<Shared>,
    engine: SyncSender<Cmd>,
    last_full: HashMap<&'static str, Instant>,
    last_trigger: Option<Instant>,
    /// IPv4's and IPv6's.
    pairs: [PairSets; 2],
    /// Whether their memory is a limit too ([`memory_is_counted`]).
    by_memory: bool,
}

/// Where [`Worker::pairs`] has the family of a per-device `op`; `None` for a global one.
fn pair_family(op: &SetOp) -> Option<usize> {
    op.ingress.map(|_| usize::from(op.set == sets::PICKET6))
}

impl<B: Backend> Worker<B> {
    /// Whether a family's per-device sets hold more than they may, so that nothing is added to them. The
    /// first look comes with the first add. A set that can't be read counts for nothing, so it never
    /// keeps adds out.
    fn over_limit(&mut self, family: usize) -> bool {
        let now = self.b.mono();
        let p = &mut self.pairs[family];
        let due = match p.looked {
            Some(at) => p.added >= LOOK_AFTER || (p.again && now.saturating_sub(at) >= LOOK_EVERY),
            None => true,
        };
        if !due {
            return p.full;
        }
        p.on.extend(crate::server::protected(&self.shared.snapshot().interfaces));
        let set = [sets::PICKET4, sets::PICKET6][family];
        let (mut entries, mut bytes, mut unread) = (0u64, 0u64, false);
        let mut by_memory = self.by_memory;
        for i in p.on.clone() {
            match self.b.ipset_fill(&kernel_set(set, Some(&i))) {
                Ok(Some(h)) => {
                    // Kernels before 4.10 leave the count out, and add up the memory afresh each time.
                    by_memory |= h.elements.is_none();
                    entries += u64::from(h.elements.unwrap_or(0));
                    bytes += u64::from(h.memsize.unwrap_or(0));
                }
                Ok(None) => {
                    p.on.remove(&i);
                }
                Err(e) => {
                    unread = true;
                    // The others would each wait as long.
                    if e.is_transport() {
                        break;
                    }
                }
            }
        }
        let full = entries > MAX_PAIRS || (by_memory && bytes > MAX_PAIR_BYTES);
        if full && !p.full {
            tracing::warn!(
                family = ["ipv4", "ipv6"][family],
                entries,
                max_entries = MAX_PAIRS,
                bytes,
                max_bytes = MAX_PAIR_BYTES,
                by_memory,
                "the firewall sets of all networks together are over their limit: nothing more is added. \
                 Turning the protection of a network off and on makes its set anew, as does a reboot"
            );
        }
        (p.added, p.looked, p.full, p.again) = (0, Some(now), full, full || unread);
        full
    }

    /// Adds `ops`, but nothing to a family over its limit.
    fn add(&mut self, ops: &[SetOp]) -> Vec<Result<(), IpsetError>> {
        let full = [0, 1].map(|f| ops.iter().any(|o| pair_family(o) == Some(f)) && self.over_limit(f));
        let refused = |o: &SetOp| pair_family(o).is_some_and(|f| full[f]);
        let sent: Vec<SetOp> = ops.iter().filter(|o| !refused(o)).copied().collect();
        let mut done = if sent.is_empty() {
            Vec::new()
        } else {
            self.b.ipset_add(&sent)
        }
        .into_iter();
        let mut out = Vec::with_capacity(ops.len());
        for o in ops {
            if refused(o) {
                out.push(Err(IpsetError::Kernel(IPSET_ERR_HASH_FULL)));
                continue;
            }
            let r = done.next().unwrap_or(Err(IpsetError::Timeout));
            if let (Ok(()), Some(f), Some(i)) = (&r, pair_family(o), o.ingress) {
                self.pairs[f].added += 1;
                self.pairs[f].on.insert(i);
            }
            out.push(r);
        }
        out
    }

    fn run_ops(&mut self, entries: &[SetEntry], add: bool) -> EnsureResponse {
        let mut failed = Vec::new();
        let mut ops = Vec::with_capacity(entries.len());
        let mut idx = Vec::with_capacity(entries.len());
        for (i, e) in entries.iter().enumerate() {
            match to_op(e, add) {
                Ok(op) => {
                    ops.push(op);
                    idx.push(i);
                }
                Err(reason) => failed.push(EntryFailure {
                    index: i,
                    reason: reason.into(),
                }),
            }
        }
        let results = if ops.is_empty() {
            Vec::new()
        } else if add {
            self.add(&ops)
        } else {
            self.b.ipset_del(&ops)
        };
        let mut no_set = false;
        for ((i, op), r) in idx.iter().zip(&ops).zip(results) {
            let Err(e) = r else { continue };
            if e.is_set_full() {
                let due = self
                    .last_full
                    .get(op.set)
                    .is_none_or(|t| t.elapsed() >= SET_FULL_EVERY);
                if due {
                    self.last_full.insert(op.set, Instant::now());
                    self.shared.publish_set_full(op.set);
                }
            }
            if e.is_no_set() {
                no_set = true;
                if add {
                    self.shared.record_no_set(&op.kernel_set());
                }
            }
            failed.push(EntryFailure {
                index: *i,
                reason: e.reason(),
            });
        }
        if no_set && self.last_trigger.is_none_or(|t| t.elapsed() >= NO_SET_EVERY) {
            // A set vanished: let the engine recreate it now rather than waiting for the next tick.
            self.last_trigger = Some(Instant::now());
            crate::watch::wake(&self.shared, &self.engine, WAKE_FAST);
        }
        failed.sort_by_key(|f| f.index);
        EnsureResponse {
            ok: failed.is_empty(),
            failed,
        }
    }
}

/// Starts the worker thread. The worker is mandatory (it serves `ensure`, `delete` and the
/// watchdog's probe): an OS that refuses the thread fails start-up, before `READY=1`.
pub fn spawn<B: Backend>(
    b: Arc<B>,
    shared: Arc<Shared>,
    engine: SyncSender<Cmd>,
) -> std::io::Result<FastHandle> {
    let (tx, rx) = sync_channel::<Job>(QUEUE);
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let by_memory = memory_is_counted(&kernel);
    tracing::info!(
        kernel = kernel.trim(),
        by_memory,
        "the limit of the firewall sets is their entries, and their memory where the kernel counts it right"
    );
    let mut w = Worker {
        b,
        shared,
        engine,
        last_full: HashMap::new(),
        last_trigger: None,
        pairs: Default::default(),
        by_memory,
    };
    std::thread::Builder::new().name("fast".into()).spawn(move || {
        for job in rx {
            match job {
                Job::Ensure(entries, reply) => {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort channel send; receiver may have dropped"
                    )]
                    let _ = reply.send(w.run_ops(&entries, true));
                }
                Job::Delete(entries, reply) => {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort channel send; receiver may have dropped"
                    )]
                    let _ = reply.send(w.run_ops(&entries, false));
                }
                Job::Probe(reply) => {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort channel send; receiver may have dropped"
                    )]
                    let _ = reply.send(w.b.ipset_probe());
                }
            }
        }
    })?;
    Ok(FastHandle { tx })
}

#[cfg(test)]
mod tests {
    use super::*;
    use picket_helper_api::helper::IfName;

    fn entry(set: &str, src: Option<&str>, dst: &str, t: u32) -> SetEntry {
        SetEntry {
            set: set.into(),
            src: src.map(|s| s.parse().unwrap()),
            dst: dst.parse().unwrap(),
            timeout_s: t,
            ingress: src.and(IfName::new("br0")),
        }
    }

    #[test]
    fn rules_the_helper_enforces() {
        assert_eq!(
            to_op(&entry("picket4", Some("10.0.0.1"), "1.1.1.1", 0), true)
                .unwrap()
                .timeout,
            Some(1)
        );
        assert_eq!(
            to_op(&entry("picket4", Some("10.0.0.1"), "1.1.1.1", u32::MAX), true)
                .unwrap()
                .timeout,
            Some(MAX_TIMEOUT_S)
        );
        assert_eq!(
            to_op(&entry("picket-static4", None, "1.1.1.1", 5), true),
            Err("invalid_set")
        );
        assert_eq!(
            to_op(&entry("UBIOS_x", None, "1.1.1.1", 5), true),
            Err("invalid_set")
        );
        assert_eq!(
            to_op(&entry("picket4", None, "1.1.1.1", 5), true),
            Err("missing_src")
        );
        assert_eq!(
            to_op(&entry("picket4", Some("fd00::1"), "1.1.1.1", 5), true),
            Err("invalid_family")
        );
        assert_eq!(
            to_op(&entry("picket6", Some("fd00::1"), "1.1.1.1", 5), true),
            Err("invalid_family")
        );
        assert_eq!(
            to_op(&entry("picket-g4", Some("10.0.0.1"), "1.1.1.1", 5), true),
            Err("unexpected_src")
        );
        let g6 = to_op(&entry("picket-g6", None, "2001:db8::1", 5), false).unwrap();
        assert_eq!(g6.timeout, None);
        assert_eq!(g6.elem, Elem::ip("2001:db8::1".parse().unwrap()));
        // A per-device entry names the interface it is granted on, and goes to that one's set.
        let p4 = to_op(&entry("picket4", Some("10.0.0.1"), "1.1.1.1", 5), true).unwrap();
        assert_eq!(p4.kernel_set(), "picket4-br0");
        let mut unscoped = entry("picket4", Some("10.0.0.1"), "1.1.1.1", 5);
        unscoped.ingress = None;
        assert_eq!(to_op(&unscoped, true), Err("missing_ingress"));
        let mut scoped_global = entry("picket-g4", None, "1.1.1.1", 5);
        scoped_global.ingress = IfName::new("br0");
        assert_eq!(to_op(&scoped_global, true), Err("unexpected_ingress"));
    }

    use crate::fake::FakeBackend;
    use crate::ipset::{SetFamily, SetType};
    use picket_helper_api::FwMode;
    use picket_helper_api::helper::InterfaceMode;

    /// A worker, with br0, br1 and br2 protected.
    fn worker() -> (Arc<FakeBackend>, Worker<FakeBackend>) {
        let b = Arc::new(FakeBackend::new());
        let shared = Shared::new();
        for i in ["br0", "br1", "br2"] {
            let on = IfName::new(i).unwrap();
            b.put_set(
                &sets::pair_set(true, &on),
                SetType::HashNetNet,
                SetFamily::Inet,
                &[],
            );
            b.put_set(
                &sets::pair_set(false, &on),
                SetType::HashNetNet,
                SetFamily::Inet6,
                &[],
            );
            shared.update(|s| {
                s.interfaces.push(InterfaceMode {
                    name: i.into(),
                    mode: FwMode::Enforce,
                });
            });
        }
        b.put_set(sets::PICKET_G4, SetType::HashIp, SetFamily::Inet, &[]);
        let w = Worker {
            b: b.clone(),
            shared,
            engine: sync_channel(1).0,
            last_full: HashMap::new(),
            last_trigger: None,
            pairs: Default::default(),
            by_memory: true,
        };
        (b, w)
    }

    /// What the kernel says of br0's to br2's sets of `v4`: entries and bytes each.
    fn hold(b: &FakeBackend, v4: bool, fill: Option<(u32, Option<u32>)>) {
        for i in ["br0", "br1", "br2"] {
            let set = sets::pair_set(v4, &IfName::new(i).unwrap());
            b.st()
                .fill_override
                .insert(set, fill.map(|(entries, bytes)| [Some(entries), bytes]));
        }
    }

    fn failed(r: &EnsureResponse) -> Vec<(usize, &str)> {
        r.failed.iter().map(|f| (f.index, f.reason.as_str())).collect()
    }

    #[test]
    fn a_family_over_its_limit_gets_no_adds_until_it_has_room_again() {
        let over = |n: u64| u32::try_from(n / 3 + 1).unwrap();
        for fill in [(over(MAX_PAIRS), Some(0)), (1, Some(over(MAX_PAIR_BYTES)))] {
            let (b, mut w) = worker();
            let held = [entry("picket4", Some("10.0.0.9"), "1.1.1.1", 60)];
            assert!(w.run_ops(&held, true).ok);
            w.pairs[0].looked = None;
            hold(&b, true, Some(fill));
            let mixed = [
                entry("picket4", Some("10.0.0.1"), "1.1.1.1", 60),
                entry("picket6", Some("fd00::1"), "2001:db8::1", 60),
                entry("picket4", None, "1.1.1.1", 60),
                entry("picket-g4", None, "1.1.1.1", 60),
                entry("picket4", Some("10.0.0.1"), "1.1.1.2", 60),
            ];
            let r = w.run_ops(&mixed, true);
            assert_eq!(
                failed(&r),
                [(0, "set_full"), (2, "missing_src"), (4, "set_full")],
                "{fill:?}"
            );
            assert_eq!(
                b.members("picket6-br0").len() + b.members(sets::PICKET_G4).len(),
                2
            );
            assert_eq!(b.members("picket4-br0").len(), 1);
            assert!(w.run_ops(&held, false).ok);
            assert!(b.members("picket4-br0").is_empty(), "deletes go through");

            // Looked at again a second later, not before.
            hold(&b, true, Some((1, Some(1))));
            b.st().fill_reads.clear();
            assert!(!w.run_ops(&mixed[..1], true).ok);
            assert!(b.st().fill_reads.is_empty());
            b.advance(LOOK_EVERY);
            assert!(w.run_ops(&mixed[..1], true).ok);
        }
    }

    #[test]
    fn memory_is_no_limit_where_the_kernel_miscounts_it() {
        let (b, mut w) = worker();
        w.by_memory = false;
        let one = [entry("picket4", Some("10.0.0.1"), "1.1.1.1", 60)];
        hold(&b, true, Some((1, Some(u32::MAX))));
        assert!(w.run_ops(&one, true).ok);
        hold(
            &b,
            true,
            Some((u32::try_from(MAX_PAIRS / 3 + 1).unwrap(), Some(0))),
        );
        w.pairs[0].looked = None;
        assert_eq!(failed(&w.run_ops(&one, true)), [(0, "set_full")]);
    }

    #[test]
    fn memory_is_the_limit_where_the_kernel_does_not_count_the_entries() {
        let (b, mut w) = worker();
        w.by_memory = false;
        let one = [entry("picket4", Some("10.0.0.1"), "1.1.1.1", 60)];
        let bytes = u32::try_from(MAX_PAIR_BYTES).unwrap();
        b.st()
            .fill_override
            .insert("picket4-br0".into(), Some([None, Some(bytes)]));
        assert!(w.run_ops(&one, true).ok);
        b.st()
            .fill_override
            .insert("picket4-br1".into(), Some([None, Some(1)]));
        w.pairs[0].looked = None;
        assert_eq!(failed(&w.run_ops(&one, true)), [(0, "set_full")]);
    }

    #[test]
    fn the_kernels_that_count_a_sets_memory_right() {
        for right in [
            "5.4.24",
            "5.4.213-ui-qcom\n",
            "5.5.8",
            "5.6.0",
            "5.6",
            "5.10.0",
            "5.15.170+",
            "6.8.0-45-generic",
            "7.0.0-44-generic",
            "10.1",
        ] {
            assert!(memory_is_counted(right), "{right}");
        }
        for wrong in [
            "3.10.0",
            "4.19.152-ui-alpine",
            "4.19.325",
            "5.0.0",
            "5.3.18",
            "5.4",
            "5.4-24",
            "5.4.0-150-generic",
            "5.4.23",
            "5.4.23-24",
            "5.5.7",
            "",
            "\n",
            "5",
            "6",
            "v5.10.1",
            "-5.10",
            "nonsense",
            "..",
            "5.x.30",
            "99999999999.1.1",
            "5.4-vendor.24",
            "5garbage.6",
        ] {
            assert!(!memory_is_counted(wrong), "{wrong}");
        }
    }

    #[test]
    fn what_a_normal_edge_holds_is_far_below_the_limit() {
        // All of MAXELEM over three networks, a third more expired, at the most memory an entry takes.
        let (b, mut w) = worker();
        let n = sets::MAXELEM / 3;
        for (v4, each) in [(true, 128), (false, 224)] {
            hold(&b, v4, Some((n, Some(n / 3 * 4 * each))));
        }
        let one = [
            entry("picket4", Some("10.0.0.1"), "1.1.1.1", 60),
            entry("picket6", Some("fd00::1"), "2001:db8::1", 60),
        ];
        assert!(w.run_ops(&one, true).ok);
        // A kernel that says nothing of the memory is judged by the entries.
        hold(&b, true, Some((n, None)));
        w.pairs[0].looked = None;
        assert!(w.run_ops(&one, true).ok);
    }

    #[test]
    fn the_sets_are_looked_at_with_the_first_add_and_then_seldom() {
        let (b, mut w) = worker();
        let batch = |n: usize| -> Vec<SetEntry> {
            let at = |i: usize| {
                std::net::Ipv4Addr::from(u32::try_from(0x0a00_0000 + n * MAX_ENTRIES + i).unwrap())
            };
            (0..MAX_ENTRIES)
                .map(|i| entry("picket4", Some(&at(i).to_string()), "1.1.1.1", 60))
                .collect()
        };
        assert!(w.run_ops(&batch(0), true).ok);
        assert_eq!(
            std::mem::take(&mut b.st().fill_reads).len(),
            3,
            "each network's, for IPv4 alone"
        );
        for n in 1..LOOK_AFTER / MAX_ENTRIES {
            assert!(w.run_ops(&batch(n), true).ok);
        }
        b.advance(LOOK_EVERY * 100);
        assert!(b.st().fill_reads.is_empty());
        // The next one looks first, also at the sets of networks that aren't protected any more.
        w.shared.update(|s| s.interfaces.clear());
        assert!(w.run_ops(&batch(8), true).ok);
        assert_eq!(std::mem::take(&mut b.st().fill_reads).len(), 3);
        // Once a set is gone, it isn't read again.
        b.destroy_behind_back("picket4-br1");
        for (reads, n) in [(3, 9), (2, 10)] {
            w.pairs[0].looked = None;
            assert!(w.run_ops(&batch(n)[..1], true).ok);
            assert_eq!(std::mem::take(&mut b.st().fill_reads).len(), reads);
        }
    }

    #[test]
    fn a_set_that_cannot_be_read_keeps_no_adds_out() {
        let (b, mut w) = worker();
        let one = [entry("picket4", Some("10.0.0.1"), "1.1.1.1", 60)];
        hold(&b, true, Some((u32::MAX, None)));
        assert!(!w.run_ops(&one, true).ok);
        hold(&b, true, None);
        b.advance(LOOK_EVERY);
        for _ in 0..3 {
            assert!(w.run_ops(&one, true).ok);
        }
        // It is tried again a second later, or after as many adds as always.
        for adds in [false, true] {
            hold(&b, true, Some((u32::MAX, None)));
            assert!(w.run_ops(&one, true).ok);
            if adds {
                w.pairs[0].added = LOOK_AFTER;
            } else {
                b.advance(LOOK_EVERY);
            }
            assert!(!w.run_ops(&one, true).ok);
            hold(&b, true, None);
            b.advance(LOOK_EVERY);
            assert!(w.run_ops(&one, true).ok);
        }
    }

    /// The snapshot written at a stop is read back at the next start only up to a size.
    #[test]
    fn a_snapshot_of_sets_at_their_limit_can_be_read_back() {
        let row = |a: &str, b: &str| (format!("[{a},{b},{MAX_TIMEOUT_S}],").len()) as u64;
        let (v4, v6) = (
            "\"255.255.255.255\"",
            "\"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff\"",
        );
        let most = MAX_PAIRS + (LOOK_AFTER + MAX_ENTRIES) as u64;
        let globals = u64::from(sets::MAXELEM);
        let size = most * (row(v4, v4) + row(v6, v6)) + globals * (row("null", v4) + row("null", v6));
        assert!(size < crate::snapshot::SNAP_MAX / 2, "{size}");
    }
}
