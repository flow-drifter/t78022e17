//! An in-memory [`Backend`] for tests: ipsets with expiring members, iptables tables that
//! `iptables-restore --noflush` text is applied to (atomically, refusing what iptables would
//! refuse), a controllable clock and files, and fault injection (lock timeouts, a stalled
//! netlink probe, a restore held until released, sets destroyed or tables rewritten behind the
//! helper's back). Compiled for this crate's tests and with the `testkit` feature (the integration
//! tests, picket-edge's firewall tests, fuzz/helper); the shipped helper doesn't carry it.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::disallowed_methods,
    reason = "a test double: a failure is the test's report, and it may cast freely"
)]

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::io::{self, Cursor, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use crate::backend::{AgedAddOp, Backend, SetOp};
use crate::ipset::proto::{IPSET_ERR_HASH_FULL, IPSET_ERR_INVALID_FAMILY, IPSET_ERR_REFERENCED};
use crate::ipset::{
    AgedAddResult, CreateSpec, Elem, IpsetError, Member, SetFamily, SetHeader, SetMember, SetType,
};
use crate::iptables::model::{Table, join_toks, norm_text, tokenize};
use crate::iptables::nat::IfAddr;
use crate::iptables::{ExecError, Family, TableName};

#[derive(Clone, Debug)]
pub struct FakeSet {
    pub set_type: SetType,
    pub family: SetFamily,
    pub timeout: Option<u32>,
    pub maxelem: u32,
    /// Member → expiry (monotonic); `None` = permanent.
    pub members: BTreeMap<Elem, Option<Duration>>,
    /// Members listed as `nomatch` (UniFi's own sets; Picket never adds such members).
    pub nomatch: BTreeSet<Elem>,
}

/// A non-hash ipset (such as UniFi 6.0.19's `list:set` wrappers around `UBIOS4*` and `UBIOS6*`).
#[derive(Clone, Debug)]
pub struct FakeListSet {
    pub type_name: String,
    pub family: Option<SetFamily>,
    /// `(member_set_name, nomatch)`.
    pub members: Vec<(String, bool)>,
    pub undecoded: u32,
}

#[derive(Clone, Debug, Default)]
pub struct FakeChain {
    pub name: String,
    pub policy: Option<String>,
    /// Rule arguments (after `-A CHAIN`) and packet counter.
    pub rules: Vec<(String, u64)>,
}

#[derive(Clone, Debug, Default)]
pub struct FakeTable {
    pub chains: Vec<FakeChain>,
}

const BUILTIN_TARGETS: [&str; 14] = [
    "ACCEPT",
    "DROP",
    "REJECT",
    "RETURN",
    "NFLOG",
    "LOG",
    "DNAT",
    "SNAT",
    "MASQUERADE",
    "REDIRECT",
    "MARK",
    "CONNMARK",
    "TRACE",
    "NFQUEUE",
];

impl FakeTable {
    pub fn from_text(text: &str) -> FakeTable {
        let t = Table::parse(text).expect("fixture parses");
        FakeTable {
            chains: t
                .chains
                .iter()
                .map(|c| FakeChain {
                    name: c.name.clone(),
                    policy: c.policy.clone(),
                    rules: c
                        .rules
                        .iter()
                        .map(|r| {
                            (
                                r.args_text().unwrap_or_default(),
                                r.counters.map(|(p, _)| p).unwrap_or(0),
                            )
                        })
                        .collect(),
                })
                .collect(),
        }
    }

    pub fn render(&self, table: &str, counters: bool) -> String {
        let mut s = format!("*{table}\n");
        for c in &self.chains {
            s.push_str(&format!(
                ":{} {} [0:0]\n",
                c.name,
                c.policy.as_deref().unwrap_or("-")
            ));
        }
        for c in &self.chains {
            for (r, p) in &c.rules {
                if counters {
                    s.push_str(&format!("[{p}:{}] ", p * 60));
                }
                s.push_str(&format!("-A {} {r}\n", c.name));
            }
        }
        s.push_str("COMMIT\n");
        s
    }

    fn chain_mut(&mut self, name: &str) -> Option<&mut FakeChain> {
        self.chains.iter_mut().find(|c| c.name == name)
    }

    pub fn chain(&self, name: &str) -> Option<&FakeChain> {
        self.chains.iter().find(|c| c.name == name)
    }

    fn referenced(&self, name: &str) -> bool {
        self.chains.iter().flat_map(|c| &c.rules).any(|(r, _)| {
            let toks = tokenize(r);
            toks.windows(2)
                .any(|w| (w[0].text == "-j" || w[0].text == "-g") && w[1].text == name)
        })
    }

    /// Applies `iptables-restore --noflush` text; all or nothing, like the real command.
    fn apply(
        &mut self,
        text: &str,
        sets: &BTreeMap<String, FakeSet>,
        list_sets: &BTreeMap<String, FakeListSet>,
    ) -> Result<(), String> {
        let mut t = self.clone();
        for (n, raw) in text.lines().enumerate() {
            let line = raw.trim();
            let fail = |m: &str| Err(format!("line {}: {m}: {line}", n + 1));
            if line.is_empty() || line.starts_with('#') || line.starts_with('*') || line == "COMMIT" {
                continue;
            }
            if let Some(rest) = line.strip_prefix(':') {
                let mut it = rest.split_whitespace();
                let name = it.next().unwrap_or_default().to_string();
                let policy = it.next().filter(|p| *p != "-").map(str::to_string);
                match t.chain_mut(&name) {
                    // --noflush: a declared user chain is flushed.
                    Some(c) if c.policy.is_none() => c.rules.clear(),
                    Some(c) => c.policy = policy.or(c.policy.take()),
                    None => t.chains.push(FakeChain {
                        name,
                        policy,
                        rules: Vec::new(),
                    }),
                }
                continue;
            }
            let toks = tokenize(line);
            if toks.len() < 2 {
                return fail("short line");
            }
            let op = toks[0].text.as_str();
            let chain = toks[1].text.clone();
            match op {
                "-F" => match t.chain_mut(&chain) {
                    Some(c) => c.rules.clear(),
                    None => return fail("no chain"),
                },
                "-X" => {
                    let Some(c) = t.chain(&chain) else {
                        return fail("no chain");
                    };
                    if !c.rules.is_empty() || c.policy.is_some() || t.referenced(&chain) {
                        return fail("chain in use");
                    }
                    t.chains.retain(|c| c.name != chain);
                }
                "-A" | "-I" | "-D" => {
                    let (pos, rest) = if op == "-I" {
                        match toks.get(2).and_then(|x| x.text.parse::<usize>().ok()) {
                            Some(p) => (Some(p), &toks[3..]),
                            None => (Some(1), &toks[2..]),
                        }
                    } else {
                        (None, &toks[2..])
                    };
                    let args = join_toks(rest);
                    if op != "-D" {
                        // Targets and sets must exist.
                        for w in rest.windows(2) {
                            if (w[0].text == "-j" || w[0].text == "-g")
                                && !BUILTIN_TARGETS.contains(&w[1].text.as_str())
                                && t.chain(&w[1].text).is_none()
                            {
                                return fail("no such target");
                            }
                            if w[0].text == "--match-set"
                                && !sets.contains_key(&w[1].text)
                                && !list_sets.contains_key(&w[1].text)
                            {
                                return fail("no such set");
                            }
                        }
                    }
                    let Some(c) = t.chain_mut(&chain) else {
                        return fail("no chain");
                    };
                    match op {
                        "-A" => c.rules.push((args, 0)),
                        "-I" => {
                            let p = pos.unwrap_or(1);
                            if p == 0 || p > c.rules.len() + 1 {
                                return fail("index of insertion too big");
                            }
                            c.rules.insert(p - 1, (args, 0));
                        }
                        _ => {
                            let want = norm_text(&args);
                            match c.rules.iter().position(|(r, _)| norm_text(r) == want) {
                                Some(i) => {
                                    c.rules.remove(i);
                                }
                                None => return fail("Bad rule (does a matching rule exist in that chain?)"),
                            }
                        }
                    }
                }
                _ => return fail("unknown command"),
            }
        }
        *self = t;
        Ok(())
    }
}

/// One control-path add or delete batch recorded when [`FakeState::ctl_log`] is enabled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CtlLog {
    Add {
        set: &'static str,
        elems: Vec<Elem>,
    },
    Del {
        set: &'static str,
        elems: Vec<Elem>,
        /// Members present in `set` immediately before the deletions ran.
        before: Vec<Elem>,
    },
}

pub type ListHook = Box<dyn FnOnce(&FakeBackend) + Send>;

pub struct FakeState {
    pub sets: BTreeMap<String, FakeSet>,
    pub list_sets: BTreeMap<String, FakeListSet>,
    pub tables: HashMap<(Family, TableName), FakeTable>,
    pub addrs: Vec<IfAddr>,
    pub files: BTreeMap<String, Vec<u8>>,
    pub wall_ms: i64,
    pub mono: Duration,
    pub uptime: Option<Duration>,
    pub restore_errors: VecDeque<ExecError>,
    pub save_errors: VecDeque<ExecError>,
    /// Tables whose reads keep failing.
    pub save_fail: Vec<(Family, TableName)>,
    /// Families whose filter-table reads start failing after their next restore (a failed
    /// read-back).
    pub fail_reads_after_restore: Vec<Family>,
    pub restores: Vec<(Family, String)>,
    /// Every set created, in order.
    pub created: Vec<String>,
    /// While set, file writes fail (a full or read-only disk).
    pub write_fail: bool,
    /// How often the gateway's addresses were read.
    pub addr_reads: usize,
    /// Time each control-path add batch takes: the clocks move on by this after it is applied
    /// (a slow restore).
    pub add_ctl_delay: Duration,
    /// Simulated socket reopen and protocol-negotiation delay charged when the control socket is
    /// closed (initial call or after a transport error), before encoding chunk 0.
    pub add_ctl_open_delay: Duration,
    /// Simulated socket reopen/setup delay for deadline-bounded control calls (`header_before`,
    /// `list_observed_before`, `del_ctl_before`) when `ctl_socket_open` is false.
    pub ctl_open_delay: Duration,
    /// Simulated shared `ctl` lock wait charged at the start of deadline-bounded control calls.
    pub ctl_lock_delay: Duration,
    /// Optional per-call `ctl` lock waits (popped front before falling back to `ctl_lock_delay`).
    pub ctl_lock_delays: VecDeque<Duration>,
    /// Number of deadline-bounded control calls that reached the backend (`header_before`,
    /// `list_observed_before`, `del_ctl_before`).
    pub ctl_deadline_calls: usize,
    /// Lightweight O(1) counters for control-path add/delete calls and ops (safe at 65,536 scale).
    pub ctl_add_calls: usize,
    pub ctl_add_ops: usize,
    pub ctl_del_calls: usize,
    pub ctl_del_ops: usize,
    /// Simulated per-64-entry-chunk ACK wait charged after each outgoing chunk in
    /// `ipset_add_ctl_aged`, before the next chunk re-ages its entries.
    pub add_ctl_chunk_delay: Duration,
    /// Whether the simulated control netlink socket is currently open (dropped on transport error
    /// and reopened on the next call, mirroring `RealBackend`).
    pub ctl_socket_open: bool,
    /// Number of times `ipset_add_ctl_aged` opened/reopened the control socket.
    pub ctl_socket_opens: usize,
    /// Time each control-path delete batch takes after it is applied.
    pub del_ctl_delay: Duration,
    /// Optional per-64-entry-chunk delay for `ipset_del_ctl_before` (mirrors multi-datagram deletes).
    pub del_ctl_chunk_delay: Duration,
    /// Time each `ipset_header` read takes (before returning).
    pub header_delay: Duration,
    /// Optional per-call `ipset_header` delays (popped front before falling back to `header_delay`).
    pub header_delays: VecDeque<Duration>,
    /// Time `ipset_list` waits before observing members.
    pub list_before_delay: Duration,
    /// Time `ipset_list` advances between successive datagrams (or rows when `list_dgram_rows <= 1`).
    pub list_per_row_delay: Duration,
    /// Simulated user-space decode delay applied after a datagram's timeouts and observation
    /// timestamp are snapshotted, before invoking `sink`.
    pub list_decode_delay: Duration,
    /// Number of members packed into each simulated datagram (`<= 1` delivers one row per datagram).
    pub list_dgram_rows: usize,
    /// Time `ipset_list` advances after emitting all rows.
    pub list_after_delay: Duration,
    /// Optional one-shot hook run at the end of `ipset_list` (after all rows are emitted).
    pub on_list_after: Option<ListHook>,
    /// Optional one-shot hook run when `ipset_list` observes `no_set` (before returning `Err`).
    pub on_list_no_set: Option<ListHook>,
    /// Optional one-shot hook run when `ipset_header_before` observes absence (`Ok(None)`).
    pub on_header_missing: Option<ListHook>,
    /// Optional per-call hooks popped inside `ipset_del_ctl_guarded` right before acquiring the
    /// control-path lock (models a set recreation winning the ctl lock before initial send or retry).
    pub del_ctl_before_acquire_hooks: VecDeque<ListHook>,
    /// Optional hook run after each applied 64-entry chunk in `ipset_del_ctl_before` (chunk index).
    pub on_del_ctl_chunk: Option<Box<dyn FnMut(usize) + Send>>,
    /// Sets whose creation fails with a netlink timeout.
    pub create_fail: Vec<String>,
    /// Sets whose listing fails with a netlink timeout.
    pub list_fail: Vec<String>,
    /// Optional header override returned by `ipset_list_sets` (simulates a set changing between
    /// `ipset_header` and `ipset_list_sets`).
    pub list_header_override: BTreeMap<String, SetHeader>,
    /// Optional `elements` count override returned by `ipset_header` (simulates a set growing
    /// between `ipset_header` and `ipset_list`).
    pub header_elements_override: BTreeMap<String, u32>,
    /// Sets whose control-path adds and deletes fail with a netlink timeout.
    pub ctl_write_fail: Vec<String>,
    /// Optional per-call stateful faults on `ipset_add_ctl`: `(completed, err)` applies the first
    /// `completed` ops normally and fails the rest with `err`.
    pub add_ctl_faults: VecDeque<(usize, IpsetError)>,
    /// Optional per-call stateful faults on `ipset_del_ctl`: `(completed, err)` applies the first
    /// `completed` ops normally and fails the rest with `err`.
    pub del_ctl_faults: VecDeque<(usize, IpsetError)>,
    /// Optional per-call stateful faults on fast-path `ipset_del`: `(completed, err)` applies the
    /// first `completed` ops normally and fails the rest with `err`.
    pub del_faults: VecDeque<(usize, IpsetError)>,
    /// When `Some`, records each control-path add/delete batch.
    pub ctl_log: Option<Vec<CtlLog>>,
    /// When `true`, `mono()` tracks host `CLOCK_MONOTONIC` plus `mono` offset (shared clock
    /// domain with `picket-edge` in end-to-end integration tests).
    pub host_mono: bool,
}

impl FakeState {
    fn now(&self) -> Duration {
        if self.host_mono {
            crate::backend::system_mono().saturating_add(self.mono)
        } else {
            self.mono
        }
    }
}

pub struct FakeBackend {
    state: Mutex<FakeState>,
    /// Serializes control-path set creation/destruction and guarded deletes (mirroring
    /// `RealBackend::ctl`). Lock order is always `ctl_op_lock` -> `state`.
    ctl_op_lock: Mutex<()>,
    /// While `Some(false)`, restores wait (an iptables-restore held on the xtables lock).
    gate: Arc<(Mutex<Option<bool>>, Condvar)>,
    /// While set, the fast-path probe stalls (a hung netlink call).
    pub probe_hang: AtomicBool,
}

impl Default for FakeBackend {
    fn default() -> Self {
        Self::new()
    }
}

const FILTER_BASE: &str = ":INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n";
const NAT_BASE: &str =
    ":PREROUTING ACCEPT [0:0]\n:INPUT ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\n";

impl FakeBackend {
    pub fn new() -> Self {
        let mut tables = HashMap::new();
        for f in Family::BOTH {
            tables.insert((f, TableName::Filter), FakeTable::from_text(FILTER_BASE));
            tables.insert((f, TableName::Nat), FakeTable::from_text(NAT_BASE));
        }
        Self {
            state: Mutex::new(FakeState {
                sets: BTreeMap::new(),
                list_sets: BTreeMap::new(),
                tables,
                addrs: Vec::new(),
                files: BTreeMap::new(),
                wall_ms: 1_763_700_000_000,
                mono: Duration::from_secs(1000),
                uptime: Some(Duration::from_secs(60)),
                restore_errors: VecDeque::new(),
                save_errors: VecDeque::new(),
                save_fail: Vec::new(),
                fail_reads_after_restore: Vec::new(),
                restores: Vec::new(),
                created: Vec::new(),
                write_fail: false,
                addr_reads: 0,
                add_ctl_delay: Duration::ZERO,
                add_ctl_open_delay: Duration::ZERO,
                ctl_open_delay: Duration::ZERO,
                ctl_lock_delay: Duration::ZERO,
                ctl_lock_delays: VecDeque::new(),
                ctl_deadline_calls: 0,
                ctl_add_calls: 0,
                ctl_add_ops: 0,
                ctl_del_calls: 0,
                ctl_del_ops: 0,
                add_ctl_chunk_delay: Duration::ZERO,
                ctl_socket_open: false,
                ctl_socket_opens: 0,
                del_ctl_delay: Duration::ZERO,
                del_ctl_chunk_delay: Duration::ZERO,
                header_delay: Duration::ZERO,
                header_delays: VecDeque::new(),
                list_before_delay: Duration::ZERO,
                list_per_row_delay: Duration::ZERO,
                list_decode_delay: Duration::ZERO,
                list_dgram_rows: 1,
                list_after_delay: Duration::ZERO,
                on_list_after: None,
                on_list_no_set: None,
                on_header_missing: None,
                del_ctl_before_acquire_hooks: VecDeque::new(),
                on_del_ctl_chunk: None,
                create_fail: Vec::new(),
                list_fail: Vec::new(),
                list_header_override: BTreeMap::new(),
                header_elements_override: BTreeMap::new(),
                ctl_write_fail: Vec::new(),
                add_ctl_faults: VecDeque::new(),
                del_ctl_faults: VecDeque::new(),
                del_faults: VecDeque::new(),
                ctl_log: None,
                host_mono: false,
            }),
            ctl_op_lock: Mutex::new(()),
            gate: Arc::new((Mutex::new(None), Condvar::new())),
            probe_hang: AtomicBool::new(false),
        }
    }

    /// Creates a fake backend whose monotonic clock tracks host `CLOCK_MONOTONIC` (plus any
    /// manual [`FakeBackend::advance`] offset), matching [`crate::backend::RealBackend`].
    pub fn with_host_mono() -> Self {
        let b = Self::new();
        {
            let mut st = b.st();
            st.mono = Duration::ZERO;
            st.host_mono = true;
        }
        b
    }

    pub fn st(&self) -> MutexGuard<'_, FakeState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Replaces a table with `iptables -S` / `iptables-save` text (UniFi rewriting it).
    pub fn set_table(&self, f: Family, t: TableName, text: &str) {
        self.st().tables.insert((f, t), FakeTable::from_text(text));
    }

    pub fn table(&self, f: Family, t: TableName) -> FakeTable {
        self.st().tables.get(&(f, t)).cloned().unwrap_or_default()
    }

    /// The rules of one chain, as text.
    pub fn rules(&self, f: Family, chain: &str) -> Vec<String> {
        self.table(f, TableName::Filter)
            .chain(chain)
            .map(|c| c.rules.iter().map(|r| r.0.clone()).collect())
            .unwrap_or_default()
    }

    pub fn set_counter(&self, f: Family, chain: &str, index: usize, packets: u64) {
        let mut st = self.st();
        let t = st.tables.get_mut(&(f, TableName::Filter)).expect("table");
        if let Some(c) = t.chain_mut(chain)
            && let Some(r) = c.rules.get_mut(index)
        {
            r.1 = packets;
        }
    }

    pub fn advance(&self, d: Duration) {
        let mut st = self.st();
        st.mono += d;
        st.wall_ms += d.as_millis() as i64;
        if let Some(u) = st.uptime.as_mut() {
            *u += d;
        }
    }

    pub fn push_restore_error(&self, e: ExecError) {
        self.st().restore_errors.push_back(e);
    }

    /// Creates or replaces a set the way UniFi does (one of its own, e.g.
    /// `UBIOS_local_zoned_subnets`): permanent members, `true` marking a `nomatch` one.
    pub fn put_set(&self, name: &str, set_type: SetType, family: SetFamily, members: &[(Elem, bool)]) {
        let mut st = self.st();
        st.list_sets.remove(name);
        st.sets.insert(
            name.into(),
            FakeSet {
                set_type,
                family,
                timeout: None,
                maxelem: 65_536,
                members: members.iter().map(|(e, _)| (*e, None)).collect(),
                nomatch: members.iter().filter(|(_, n)| *n).map(|(e, _)| *e).collect(),
            },
        );
    }

    /// Creates or replaces a `list:set` (UniFi 6.0.19's wrapper around `UBIOS4*` and `UBIOS6*`).
    pub fn put_list_set(&self, name: &str, members: &[&str]) {
        let mut st = self.st();
        st.sets.remove(name);
        st.list_sets.insert(
            name.into(),
            FakeListSet {
                type_name: "list:set".into(),
                family: None,
                members: members.iter().map(|m| ((*m).to_string(), false)).collect(),
                undecoded: 0,
            },
        );
    }

    /// Destroys a set as a reboot or UniFi's clean-up would (ignoring references).
    pub fn destroy_behind_back(&self, name: &str) {
        let mut st = self.st();
        st.sets.remove(name);
        st.list_sets.remove(name);
    }

    /// Live members with their remaining seconds (`None` = permanent).
    pub fn members(&self, set: &str) -> Vec<(Elem, Option<u32>)> {
        let st = self.st();
        let now = st.now();
        st.sets
            .get(set)
            .map(|s| {
                s.members
                    .iter()
                    .filter(|(_, e)| e.is_none_or(|e| e > now))
                    .map(|(m, e)| (*m, e.map(|e| (e - now).as_secs() as u32)))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Holds every restore until [`FakeBackend::open_gate`].
    pub fn close_gate(&self) {
        *self.gate.0.lock().unwrap() = Some(false);
    }

    pub fn open_gate(&self) {
        *self.gate.0.lock().unwrap() = None;
        self.gate.1.notify_all();
    }

    fn purge(s: &mut FakeSet, now: Duration) {
        if s.timeout.is_none() {
            return;
        }
        s.members.retain(|_, e| e.is_none_or(|e| e > now));
    }

    fn elem_family(e: &Elem) -> SetFamily {
        SetFamily::of(&e.ip)
    }

    fn do_add(&self, ops: &[SetOp]) -> Vec<Result<(), IpsetError>> {
        let mut st = self.st();
        let now = st.now();
        // Expired members are collected once per call (as the kernel's gc would), not per add.
        let mut purged: Vec<&str> = Vec::new();
        ops.iter()
            .map(|op| {
                let Some(s) = st.sets.get_mut(op.set) else {
                    return Err(IpsetError::Kernel(2));
                };
                if Self::elem_family(&op.elem) != s.family {
                    return Err(IpsetError::Kernel(IPSET_ERR_INVALID_FAMILY));
                }
                if !purged.contains(&op.set) {
                    Self::purge(s, now);
                    purged.push(op.set);
                }
                let t = op.timeout.or(s.timeout);
                let exp = match t {
                    Some(0) | None => None,
                    Some(t) => Some(now + Duration::from_secs(t as u64)),
                };
                if let Some(e) = s.members.get_mut(&op.elem) {
                    *e = exp; // -exist: the timeout is overwritten
                    return Ok(());
                }
                if s.members.len() >= s.maxelem as usize {
                    return Err(IpsetError::Kernel(IPSET_ERR_HASH_FULL));
                }
                s.members.insert(op.elem, exp);
                Ok(())
            })
            .collect()
    }

    fn do_del(&self, ops: &[SetOp]) -> Vec<Result<(), IpsetError>> {
        let mut st = self.st();
        ops.iter()
            .map(|op| match st.sets.get_mut(op.set) {
                Some(s) => {
                    s.members.remove(&op.elem);
                    Ok(())
                }
                None => Err(IpsetError::Kernel(2)),
            })
            .collect()
    }

    /// The timeouts a control-path write to a set in `ctl_write_fail` ends in; nothing is changed.
    fn ctl_write_refused(&self, ops: &[SetOp]) -> Option<Vec<Result<(), IpsetError>>> {
        let st = self.st();
        ops.iter()
            .any(|op| st.ctl_write_fail.iter().any(|s| s == op.set))
            .then(|| ops.iter().map(|_| Err(IpsetError::Timeout)).collect())
    }

    fn references(st: &FakeState, name: &str) -> u32 {
        st.tables
            .values()
            .flat_map(|t| &t.chains)
            .flat_map(|c| &c.rules)
            .filter(|(r, _)| {
                let toks = tokenize(r);
                toks.windows(2)
                    .any(|w| w[0].text == "--match-set" && w[1].text == name)
            })
            .count() as u32
    }
    fn header_of(st: &mut FakeState, name: &str) -> Option<SetHeader> {
        let now = st.now();
        let refs = Self::references(st, name);
        if let Some(s) = st.sets.get_mut(name) {
            Self::purge(s, now);
            return Some(SetHeader {
                name: name.into(),
                type_name: s.set_type.name().into(),
                family: Some(s.family),
                revision: 0,
                maxelem: Some(s.maxelem),
                elements: Some(
                    st.header_elements_override
                        .get(name)
                        .copied()
                        .unwrap_or(s.members.len() as u32),
                ),
                references: Some(refs),
                timeout: s.timeout,
                undecoded: 0,
            });
        }
        if let Some(ls) = st.list_sets.get(name) {
            return Some(SetHeader {
                name: name.into(),
                type_name: ls.type_name.clone(),
                family: ls.family,
                revision: 3,
                maxelem: None,
                elements: Some(ls.members.len() as u32),
                references: Some(refs),
                timeout: None,
                undecoded: 0,
            });
        }
        None
    }

    fn advance_if_nonzero(&self, delay: Duration) {
        if !delay.is_zero() {
            self.advance(delay);
        }
    }

    /// Advances the fake clock by `delay` within an optional absolute monotonic `deadline` and
    /// cancellation flag, simulating a clamped socket timeout.
    fn advance_before(
        &self,
        delay: Duration,
        deadline: Option<Duration>,
        cancelled: Option<&AtomicBool>,
    ) -> Result<(), IpsetError> {
        if cancelled.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(IpsetError::Timeout);
        }
        let Some(limit) = deadline else {
            self.advance_if_nonzero(delay);
            return Ok(());
        };
        let now = self.mono();
        if now >= limit {
            return Err(IpsetError::Timeout);
        }
        let remaining = limit - now;
        if delay > remaining {
            self.advance(remaining);
            return Err(IpsetError::Timeout);
        }
        self.advance_if_nonzero(delay);
        Ok(())
    }

    fn acquire_ctl_before(
        &self,
        deadline: Option<Duration>,
        cancelled: Option<&AtomicBool>,
    ) -> Result<(), IpsetError> {
        if cancelled.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(IpsetError::Timeout);
        }
        let lock_delay = {
            let mut st = self.st();
            if deadline.is_some() {
                st.ctl_deadline_calls += 1;
            }
            st.ctl_lock_delays.pop_front().unwrap_or(st.ctl_lock_delay)
        };
        self.advance_before(lock_delay, deadline, cancelled)
    }

    fn ensure_ctl_open_before(
        &self,
        deadline: Option<Duration>,
        cancelled: Option<&AtomicBool>,
    ) -> Result<(), IpsetError> {
        if cancelled.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(IpsetError::Timeout);
        }
        let (need_open, open_delay) = {
            let st = self.st();
            (!st.ctl_socket_open, st.ctl_open_delay)
        };
        if !need_open {
            return Ok(());
        }
        self.advance_before(open_delay, deadline, cancelled)?;
        let mut st = self.st();
        st.ctl_socket_open = true;
        st.ctl_socket_opens += 1;
        Ok(())
    }

    fn log_ctl_del(&self, ops: &[SetOp]) {
        if let Some(first) = ops.first()
            && self.st().ctl_log.is_some()
        {
            let before = self.members(first.set).into_iter().map(|(e, _)| e).collect();
            if let Some(log) = self.st().ctl_log.as_mut() {
                log.push(CtlLog::Del {
                    set: first.set,
                    elems: ops.iter().map(|o| o.elem).collect(),
                    before,
                });
            }
        }
    }

    fn run_del_chunk_hook(&self, chunk_idx: usize) {
        let mut hook = self.st().on_del_ctl_chunk.take();
        if let Some(f) = hook.as_mut() {
            f(chunk_idx);
        }
        if let Some(f) = hook {
            let mut st = self.st();
            if st.on_del_ctl_chunk.is_none() {
                st.on_del_ctl_chunk = Some(f);
            }
        }
    }

    fn del_ctl_chunked(
        &self,
        ops: &[SetOp],
        fault: Option<(usize, IpsetError)>,
        chunk_delay: Duration,
        deadline: Option<Duration>,
        cancelled: Option<&AtomicBool>,
        allow_send: &dyn Fn() -> bool,
    ) -> Vec<Result<(), IpsetError>> {
        const CHUNK: usize = 64;
        let mut out = Vec::with_capacity(ops.len());
        let mut offset = 0usize;
        for (chunk_idx, chunk) in ops.chunks(CHUNK).enumerate() {
            let end = offset + chunk.len();
            let hit = fault
                .as_ref()
                .and_then(|(at, err)| (*at < end).then(|| (at.saturating_sub(offset), err.clone())));
            let chunk_start = out.len();
            let aborted = {
                let _ctl = self.ctl_op_lock.lock().unwrap_or_else(PoisonError::into_inner);
                if !allow_send()
                    || cancelled.is_some_and(|c| c.load(Ordering::Acquire))
                    || deadline.is_some_and(|d| self.mono() >= d)
                {
                    true
                } else if let Some((split, err)) = hit {
                    out.extend(self.do_del(&chunk[..split]));
                    out.extend(std::iter::repeat_n(Err(err), ops.len() - out.len()));
                    return out;
                } else {
                    // Model real netlink chunk semantics: send & apply the datagram first,
                    // then wait for its ACKs up to `deadline`.
                    out.extend(self.do_del(chunk));
                    false
                }
            };
            if aborted {
                out.extend(std::iter::repeat_n(
                    Err(IpsetError::Timeout),
                    ops.len() - out.len(),
                ));
                break;
            }
            if self.advance_before(chunk_delay, deadline, cancelled).is_err() {
                for r in &mut out[chunk_start..] {
                    *r = Err(IpsetError::Timeout);
                }
                out.extend(std::iter::repeat_n(
                    Err(IpsetError::Timeout),
                    ops.len() - out.len(),
                ));
                break;
            }
            self.run_del_chunk_hook(chunk_idx);
            offset = end;
        }
        out
    }

    fn del_ctl_whole(
        &self,
        ops: &[SetOp],
        fault: Option<(usize, IpsetError)>,
        delay: Duration,
        deadline: Option<Duration>,
        cancelled: Option<&AtomicBool>,
        allow_send: &dyn Fn() -> bool,
    ) -> Vec<Result<(), IpsetError>> {
        if cancelled.is_some_and(|c| c.load(Ordering::Acquire)) {
            return vec![Err(IpsetError::Timeout); ops.len()];
        }
        match fault {
            Some((at, err)) => {
                let split = at.min(ops.len());
                let mut r = {
                    let _ctl = self.ctl_op_lock.lock().unwrap_or_else(PoisonError::into_inner);
                    if !allow_send() {
                        return vec![Err(IpsetError::Timeout); ops.len()];
                    }
                    self.do_del(&ops[..split])
                };
                r.extend(std::iter::repeat_n(Err(err), ops.len() - split));
                // Clamp simulated timeout delay to remaining request deadline.
                self.advance_before(delay, deadline, cancelled).ok();
                r
            }
            None => {
                if let Err(e) = self.advance_before(delay, deadline, cancelled) {
                    return vec![Err(e); ops.len()];
                }
                let _ctl = self.ctl_op_lock.lock().unwrap_or_else(PoisonError::into_inner);
                if !allow_send() {
                    return vec![Err(IpsetError::Timeout); ops.len()];
                }
                self.do_del(ops)
            }
        }
    }

    fn list_config(&self, name: &str) -> ListConfig {
        let st = self.st();
        ListConfig {
            fail: st.list_fail.iter().any(|s| s == name),
            before_delay: st.list_before_delay,
            per_row_delay: st.list_per_row_delay,
            decode_delay: st.list_decode_delay,
            after_delay: st.list_after_delay,
            dgram_rows: st.list_dgram_rows.max(1),
        }
    }

    fn load_list_snapshot(&self, name: &str) -> Result<(SetHeader, Option<ListMembers>), IpsetError> {
        let mut st = self.st();
        let mut h = match st.list_header_override.get(name).cloned() {
            Some(ov) => ov,
            None => Self::header_of(&mut st, name).ok_or(IpsetError::Kernel(2))?,
        };
        let members = st.sets.get(name).map(|s| {
            s.members
                .iter()
                .map(|(e, x)| (*e, *x, s.nomatch.contains(e)))
                .collect()
        });
        if members.is_none()
            && let Some(ls) = st.list_sets.get(name)
        {
            h.undecoded = ls.members.len() as u32 + ls.undecoded;
        }
        Ok((h, members))
    }

    fn list_member_timeout(timed: bool, exp: Option<Duration>, obs: Duration) -> Option<Option<u32>> {
        match (timed, exp) {
            (false, _) => Some(None),
            (true, None) => Some(Some(0)),
            (true, Some(x)) if x <= obs => None,
            (true, Some(x)) => Some(Some(((x - obs).as_secs() as u32).max(1))),
        }
    }

    fn emit_list_members(
        &self,
        members: &[(Elem, Option<Duration>, bool)],
        timed: bool,
        cfg: &ListConfig,
        deadline: Option<Duration>,
        cancelled: Option<&AtomicBool>,
        sink: &mut dyn FnMut(Member, Duration),
    ) -> Result<(), IpsetError> {
        let mut decoded = Vec::with_capacity(cfg.dgram_rows);
        for (chunk_idx, chunk) in members.chunks(cfg.dgram_rows).enumerate() {
            if cancelled.is_some_and(|c| c.load(Ordering::Acquire)) {
                return Err(IpsetError::Timeout);
            }
            if chunk_idx > 0 {
                self.advance_before(cfg.per_row_delay, deadline, cancelled)?;
            } else if deadline.is_some_and(|d| self.mono() >= d) {
                return Err(IpsetError::Timeout);
            }
            // Kernel snapshots remaining timeouts for every member in this datagram at `obs`,
            // strictly before user-space decoding and callback fan-out.
            let obs = self.mono();
            decoded.clear();
            for &(elem, exp, nomatch) in chunk {
                if let Some(timeout) = Self::list_member_timeout(timed, exp, obs) {
                    decoded.push(Member {
                        elem,
                        timeout,
                        nomatch,
                    });
                }
            }
            self.advance_before(cfg.decode_delay, deadline, cancelled)?;
            for m in decoded.drain(..) {
                sink(m, obs);
            }
        }
        Ok(())
    }

    fn open_aged_ctl(
        &self,
        ops: &[AgedAddOp],
        deadline: Option<Duration>,
    ) -> Result<AgedCtlConfig, Vec<AgedAddResult>> {
        if let Err(e) = self.acquire_ctl_before(deadline, None) {
            return Err(vec![AgedAddResult::Err(e); ops.len()]);
        }
        // Mirror RealBackend: open/negotiate the control socket BEFORE chunk 0 samples mono().
        let (need_open, open_delay, cfg, write_refused) = {
            let st = self.st();
            let refused = ops.iter().any(|op| st.ctl_write_fail.iter().any(|s| s == op.set));
            (
                !st.ctl_socket_open,
                st.add_ctl_open_delay,
                AgedCtlConfig {
                    chunk_delay: st.add_ctl_chunk_delay,
                    batch_delay: st.add_ctl_delay,
                },
                refused,
            )
        };
        if need_open {
            if let Err(e) = self.advance_before(open_delay, deadline, None) {
                return Err(vec![AgedAddResult::Err(e); ops.len()]);
            }
            let mut st = self.st();
            st.ctl_socket_open = true;
            st.ctl_socket_opens += 1;
        }
        if write_refused {
            let mut st = self.st();
            st.ctl_socket_open = false;
            if let Some(log) = st.ctl_log.as_mut() {
                log.push(CtlLog::Add {
                    set: ops[0].set,
                    elems: ops.iter().map(|o| o.elem).collect(),
                });
            }
            return Err(vec![AgedAddResult::Err(IpsetError::Timeout); ops.len()]);
        }
        Ok(cfg)
    }

    fn collect_aged_chunk(
        ops: &[AgedAddOp],
        cursor: &mut usize,
        send_at: Duration,
        timeout_at: &mut dyn FnMut(usize, Duration) -> Option<Duration>,
        out: &mut [AgedAddResult],
        logged_set: &mut Option<&'static str>,
        logged_elems: &mut Vec<Elem>,
    ) -> (Vec<SetOp>, Vec<usize>) {
        const CHUNK: usize = 64;
        let mut chunk_ops: Vec<SetOp> = Vec::with_capacity(CHUNK);
        let mut chunk_idxs: Vec<usize> = Vec::with_capacity(CHUNK);
        while *cursor < ops.len() && chunk_ops.len() < CHUNK {
            let idx = *cursor;
            *cursor += 1;
            let Some(left) = timeout_at(idx, send_at).filter(|d| *d >= Duration::from_secs(1)) else {
                out[idx] = AgedAddResult::Skipped;
                continue;
            };
            let t = u32::try_from(left.as_secs()).unwrap_or(u32::MAX);
            let op = ops[idx];
            logged_set.get_or_insert(op.set);
            logged_elems.push(op.elem);
            chunk_ops.push(SetOp {
                set: op.set,
                elem: op.elem,
                timeout: Some(t),
            });
            chunk_idxs.push(idx);
        }
        (chunk_ops, chunk_idxs)
    }

    fn apply_aged_chunk(
        &self,
        chunk_ops: &[SetOp],
        fault: Option<&(usize, IpsetError)>,
        sent_total: usize,
    ) -> Vec<Result<(), IpsetError>> {
        let fault_in_chunk = fault.and_then(|(at, err)| {
            let end = sent_total + chunk_ops.len();
            (*at < end).then(|| (at.saturating_sub(sent_total), err.clone()))
        });
        match fault_in_chunk {
            Some((split, err)) => {
                let mut r = self.do_add(&chunk_ops[..split]);
                r.extend(std::iter::repeat_n(Err(err), chunk_ops.len() - split));
                r
            }
            None => self.do_add(chunk_ops),
        }
    }

    fn record_aged_results(
        chunk_idxs: &[usize],
        chunk_res: Vec<Result<(), IpsetError>>,
        out: &mut [AgedAddResult],
    ) -> Option<IpsetError> {
        let mut fatal: Option<IpsetError> = None;
        for (&idx, r) in chunk_idxs.iter().zip(chunk_res) {
            out[idx] = match r {
                Ok(()) => AgedAddResult::Added,
                Err(e) => {
                    if e.is_transport() {
                        fatal.get_or_insert_with(|| e.clone());
                    }
                    AgedAddResult::Err(e)
                }
            };
        }
        fatal
    }

    fn finish_aged_ctl(
        &self,
        logged: Option<(&'static str, Vec<Elem>)>,
        saw_transport: bool,
        last_chunk_idxs: &[usize],
        batch_delay: Duration,
        deadline: Option<Duration>,
        out: &mut [AgedAddResult],
    ) {
        if let Some((set, elems)) = logged
            && let Some(log) = self.st().ctl_log.as_mut()
        {
            log.push(CtlLog::Add { set, elems });
        }
        let mut transport_err = saw_transport;
        if !last_chunk_idxs.is_empty()
            && self.advance_before(batch_delay, deadline, None).is_err()
            && !saw_transport
        {
            transport_err = true;
            for &idx in last_chunk_idxs {
                if matches!(out[idx], AgedAddResult::Added) {
                    out[idx] = AgedAddResult::Err(IpsetError::Timeout);
                }
            }
        }
        if transport_err {
            self.st().ctl_socket_open = false;
        }
    }
}

type ListMembers = Vec<(Elem, Option<Duration>, bool)>;

struct ListConfig {
    fail: bool,
    before_delay: Duration,
    per_row_delay: Duration,
    decode_delay: Duration,
    after_delay: Duration,
    dgram_rows: usize,
}

struct AgedCtlConfig {
    chunk_delay: Duration,
    batch_delay: Duration,
}

impl Backend for FakeBackend {
    fn ipset_header(&self, name: &str) -> Result<Option<SetHeader>, IpsetError> {
        self.ipset_header_before(name, None, None)
    }

    fn ipset_header_before(
        &self,
        name: &str,
        deadline: Option<Duration>,
        cancelled: Option<&AtomicBool>,
    ) -> Result<Option<SetHeader>, IpsetError> {
        self.acquire_ctl_before(deadline, cancelled)?;
        self.ensure_ctl_open_before(deadline, cancelled)?;
        let delay = {
            let mut st = self.st();
            st.header_delays.pop_front().unwrap_or(st.header_delay)
        };
        if let Err(e) = self.advance_before(delay, deadline, cancelled) {
            self.st().ctl_socket_open = false;
            return Err(e);
        }
        let (hdr, hook) = {
            let mut st = self.st();
            let hdr = Self::header_of(&mut st, name);
            let hook = if hdr.is_none() {
                st.on_header_missing.take()
            } else {
                None
            };
            (hdr, hook)
        };
        if let Some(f) = hook {
            f(self);
        }
        Ok(hdr)
    }

    fn ipset_create(&self, spec: &CreateSpec) -> Result<(), IpsetError> {
        let _ctl = self.ctl_op_lock.lock().unwrap_or_else(PoisonError::into_inner);
        let mut st = self.st();
        if st.create_fail.contains(&spec.name) {
            return Err(IpsetError::Timeout);
        }
        if st.sets.contains_key(&spec.name) || st.list_sets.contains_key(&spec.name) {
            return Err(IpsetError::Kernel(17));
        }
        st.sets.insert(
            spec.name.clone(),
            FakeSet {
                set_type: spec.set_type,
                family: spec.family,
                timeout: spec.timeout,
                maxelem: spec.maxelem,
                members: BTreeMap::new(),
                nomatch: BTreeSet::new(),
            },
        );
        st.created.push(spec.name.clone());
        Ok(())
    }

    fn ipset_destroy(&self, name: &str) -> Result<(), IpsetError> {
        let _ctl = self.ctl_op_lock.lock().unwrap_or_else(PoisonError::into_inner);
        let mut st = self.st();
        if !st.sets.contains_key(name) && !st.list_sets.contains_key(name) {
            return Err(IpsetError::Kernel(2));
        }
        if Self::references(&st, name) > 0 {
            return Err(IpsetError::Kernel(IPSET_ERR_REFERENCED));
        }
        st.sets.remove(name);
        st.list_sets.remove(name);
        Ok(())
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
        self.acquire_ctl_before(deadline, cancelled)?;
        self.ensure_ctl_open_before(deadline, cancelled)?;
        let cfg = self.list_config(name);
        if cfg.fail {
            self.st().ctl_socket_open = false;
            return Err(IpsetError::Timeout);
        }
        if let Err(e) = self.advance_before(cfg.before_delay, deadline, cancelled) {
            self.st().ctl_socket_open = false;
            return Err(e);
        }
        let (h, members) = match self.load_list_snapshot(name) {
            Ok(v) => v,
            Err(e) if e.is_no_set() => {
                let hook = self.st().on_list_no_set.take();
                if let Some(f) = hook {
                    f(self);
                }
                return Err(e);
            }
            Err(e) => return Err(e),
        };
        if let Some(members) = members
            && let Err(e) =
                self.emit_list_members(&members, h.timeout.is_some(), &cfg, deadline, cancelled, sink)
        {
            self.st().ctl_socket_open = false;
            return Err(e);
        }
        if let Err(e) = self.advance_before(cfg.after_delay, deadline, cancelled) {
            self.st().ctl_socket_open = false;
            return Err(e);
        }
        let hook = self.st().on_list_after.take();
        if let Some(f) = hook {
            f(self);
        }
        Ok(h)
    }

    fn ipset_list_sets(&self, name: &str, sink: &mut dyn FnMut(SetMember)) -> Result<SetHeader, IpsetError> {
        if self.st().list_fail.iter().any(|s| s == name) {
            return Err(IpsetError::Timeout);
        }
        let mut h = {
            let mut st = self.st();
            if let Some(ov) = st.list_header_override.get(name).cloned() {
                ov
            } else {
                Self::header_of(&mut st, name).ok_or(IpsetError::Kernel(2))?
            }
        };
        let data = {
            let st = self.st();
            st.list_sets
                .get(name)
                .map(|ls| (ls.members.clone(), ls.undecoded))
        };
        let Some((members, undecoded)) = data else {
            let st = self.st();
            if let Some(s) = st.sets.get(name) {
                h.undecoded = s.members.len() as u32;
            }
            return Ok(h);
        };
        for (child, nomatch) in members {
            sink(SetMember {
                name: child,
                timeout: None,
                nomatch,
            });
        }
        h.undecoded = undecoded;
        Ok(h)
    }

    fn ipset_add_ctl(&self, ops: &[SetOp]) -> Vec<Result<(), IpsetError>> {
        if let Some(first) = ops.first() {
            let mut st = self.st();
            st.ctl_add_calls += 1;
            st.ctl_add_ops += ops.len();
            if let Some(log) = st.ctl_log.as_mut() {
                log.push(CtlLog::Add {
                    set: first.set,
                    elems: ops.iter().map(|o| o.elem).collect(),
                });
            }
        }
        if let Some(r) = self.ctl_write_refused(ops) {
            return r;
        }
        let fault = if ops.is_empty() {
            None
        } else {
            self.st().add_ctl_faults.pop_front()
        };
        let r = match fault {
            Some((at, err)) => {
                let split = at.min(ops.len());
                let mut r = self.do_add(&ops[..split]);
                r.extend(std::iter::repeat_n(Err(err), ops.len() - split));
                r
            }
            None => self.do_add(ops),
        };
        if r.iter().any(|x| x.as_ref().is_err_and(IpsetError::is_transport)) {
            self.st().ctl_socket_open = false;
        }
        let delay = self.st().add_ctl_delay;
        if !delay.is_zero() && !ops.is_empty() {
            self.advance(delay);
        }
        r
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
        let cfg = match self.open_aged_ctl(ops, deadline) {
            Ok(cfg) => cfg,
            Err(early) => return early,
        };

        let mut fault: Option<(usize, IpsetError)> = None;
        let mut fault_loaded = false;
        let mut out = vec![AgedAddResult::Skipped; ops.len()];
        let mut logged_elems: Vec<Elem> = Vec::new();
        let mut logged_set: Option<&'static str> = None;
        let mut sent_total = 0usize;
        let mut last_chunk_idxs: Vec<usize> = Vec::new();
        let mut cursor = 0usize;
        let mut saw_transport = false;

        while cursor < ops.len() {
            let send_at = self.mono();
            if deadline.is_some_and(|limit| send_at >= limit) {
                saw_transport = true;
                out[cursor..].fill(AgedAddResult::Err(IpsetError::Timeout));
                break;
            }
            let (chunk_ops, chunk_idxs) = Self::collect_aged_chunk(
                ops,
                &mut cursor,
                send_at,
                timeout_at,
                &mut out,
                &mut logged_set,
                &mut logged_elems,
            );
            if chunk_ops.is_empty() {
                break;
            }
            if !fault_loaded {
                fault = self.st().add_ctl_faults.pop_front();
                fault_loaded = true;
            }

            let chunk_res = self.apply_aged_chunk(&chunk_ops, fault.as_ref(), sent_total);
            sent_total += chunk_ops.len();
            let fatal = Self::record_aged_results(&chunk_idxs, chunk_res, &mut out);
            let chunk_timed_out = self.advance_before(cfg.chunk_delay, deadline, None).is_err();
            if let Some(e) = fatal {
                saw_transport = true;
                out[cursor..].fill(AgedAddResult::Err(e));
                last_chunk_idxs = chunk_idxs;
                break;
            }
            if chunk_timed_out {
                saw_transport = true;
                for &idx in &chunk_idxs {
                    out[idx] = AgedAddResult::Err(IpsetError::Timeout);
                }
                out[cursor..].fill(AgedAddResult::Err(IpsetError::Timeout));
                last_chunk_idxs = chunk_idxs;
                break;
            }
            last_chunk_idxs = chunk_idxs;
        }

        self.finish_aged_ctl(
            logged_set.map(|set| (set, logged_elems)),
            saw_transport,
            &last_chunk_idxs,
            cfg.batch_delay,
            deadline,
            &mut out,
        );
        out
    }
    fn ipset_del_ctl(&self, ops: &[SetOp]) -> Vec<Result<(), IpsetError>> {
        self.ipset_del_ctl_before(ops, None, None)
    }

    fn ipset_del_ctl_before(
        &self,
        ops: &[SetOp],
        deadline: Option<Duration>,
        cancelled: Option<&AtomicBool>,
    ) -> Vec<Result<(), IpsetError>> {
        self.ipset_del_ctl_guarded(ops, deadline, cancelled, &|| true)
    }

    fn ipset_del_ctl_guarded(
        &self,
        ops: &[SetOp],
        deadline: Option<Duration>,
        cancelled: Option<&AtomicBool>,
        allow_send: &dyn Fn() -> bool,
    ) -> Vec<Result<(), IpsetError>> {
        if ops.is_empty() {
            return Vec::new();
        }
        let pre_hook = self.st().del_ctl_before_acquire_hooks.pop_front();
        if let Some(f) = pre_hook {
            f(self);
        }
        if let Err(e) = self.acquire_ctl_before(deadline, cancelled) {
            return vec![Err(e); ops.len()];
        }
        if let Err(e) = self.ensure_ctl_open_before(deadline, cancelled) {
            self.st().ctl_socket_open = false;
            return vec![Err(e); ops.len()];
        }
        {
            let _ctl = self.ctl_op_lock.lock().unwrap_or_else(PoisonError::into_inner);
            if !allow_send() {
                return vec![Err(IpsetError::Timeout); ops.len()];
            }
            let mut st = self.st();
            st.ctl_del_calls += 1;
            st.ctl_del_ops += ops.len();
        }
        self.log_ctl_del(ops);
        if let Some(r) = self.ctl_write_refused(ops) {
            self.st().ctl_socket_open = false;
            return r;
        }
        let (fault, chunk_delay, batch_delay, has_chunk_hook) = {
            let mut st = self.st();
            (
                st.del_ctl_faults.pop_front(),
                st.del_ctl_chunk_delay,
                st.del_ctl_delay,
                st.on_del_ctl_chunk.is_some(),
            )
        };
        let r = if !chunk_delay.is_zero() || has_chunk_hook {
            self.del_ctl_chunked(ops, fault, chunk_delay, deadline, cancelled, allow_send)
        } else {
            self.del_ctl_whole(ops, fault, batch_delay, deadline, cancelled, allow_send)
        };
        if r.iter().any(|x| x.as_ref().is_err_and(IpsetError::is_transport)) {
            self.st().ctl_socket_open = false;
        }
        r
    }
    fn ipset_add(&self, ops: &[SetOp]) -> Vec<Result<(), IpsetError>> {
        self.do_add(ops)
    }
    fn ipset_del(&self, ops: &[SetOp]) -> Vec<Result<(), IpsetError>> {
        let fault = if ops.is_empty() {
            None
        } else {
            self.st().del_faults.pop_front()
        };
        match fault {
            Some((at, err)) => {
                let split = at.min(ops.len());
                let mut r = self.do_del(&ops[..split]);
                r.extend(std::iter::repeat_n(Err(err), ops.len() - split));
                r
            }
            None => self.do_del(ops),
        }
    }
    fn ipset_probe(&self) -> Result<(), IpsetError> {
        let mut waited = 0;
        while self.probe_hang.load(Ordering::SeqCst) && waited < 600 {
            std::thread::sleep(Duration::from_millis(50));
            waited += 1;
        }
        Ok(())
    }

    fn save(&self, f: Family, t: TableName) -> Result<String, ExecError> {
        let mut st = self.st();
        if let Some(e) = st.save_errors.pop_front() {
            return Err(e);
        }
        if st.save_fail.contains(&(f, t)) {
            return Err(ExecError::Timeout);
        }
        Ok(st
            .tables
            .get(&(f, t))
            .map(|x| x.render(t.as_str(), t == TableName::Filter))
            .unwrap_or_default())
    }

    fn restore(&self, f: Family, text: &str) -> Result<(), ExecError> {
        {
            let (m, cv) = &*self.gate;
            let mut g = m.lock().unwrap();
            let mut waited = Duration::ZERO;
            while *g == Some(false) && waited < Duration::from_secs(20) {
                let (ng, _) = cv.wait_timeout(g, Duration::from_millis(50)).unwrap();
                g = ng;
                waited += Duration::from_millis(50);
            }
        }
        let mut st = self.st();
        if let Some(e) = st.restore_errors.pop_front() {
            return Err(e);
        }
        st.restores.push((f, text.to_string()));
        if let Some(i) = st.fail_reads_after_restore.iter().position(|x| *x == f) {
            st.fail_reads_after_restore.remove(i);
            st.save_fail.push((f, TableName::Filter));
        }
        let sets = st.sets.clone();
        let list_sets = st.list_sets.clone();
        let table = st.tables.entry((f, TableName::Filter)).or_default();
        table
            .apply(text, &sets, &list_sets)
            .map_err(|stderr| ExecError::Failed {
                code: Some(1),
                stderr,
            })
    }

    fn addresses(&self) -> Result<Vec<IfAddr>, ExecError> {
        let mut st = self.st();
        st.addr_reads += 1;
        Ok(st.addrs.clone())
    }

    fn wall_ms(&self) -> i64 {
        self.st().wall_ms
    }
    fn mono(&self) -> Duration {
        self.st().now()
    }
    fn uptime(&self) -> Option<Duration> {
        self.st().uptime
    }

    fn read_file(&self, name: &str, max: u64) -> io::Result<Option<Vec<u8>>> {
        match self.st().files.get(name) {
            Some(b) if b.len() as u64 > max => Err(io::Error::new(io::ErrorKind::InvalidData, "too large")),
            Some(b) => Ok(Some(b.clone())),
            None => Ok(None),
        }
    }
    fn open_file(&self, name: &str) -> io::Result<Option<Box<dyn Read + Send>>> {
        Ok(self
            .st()
            .files
            .get(name)
            .map(|b| Box::new(Cursor::new(b.clone())) as Box<dyn Read + Send>))
    }
    fn write_file(
        &self,
        name: &str,
        write: &mut dyn FnMut(&mut dyn Write) -> io::Result<()>,
    ) -> io::Result<()> {
        if self.st().write_fail {
            return Err(io::Error::other("no space left on device"));
        }
        let mut buf = Vec::new();
        write(&mut buf)?;
        self.st().files.insert(name.to_string(), buf);
        Ok(())
    }
    fn remove_file(&self, name: &str) -> io::Result<()> {
        self.st().files.remove(name);
        Ok(())
    }
}
