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
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

use ipnet::IpNet;

use crate::backend::{Backend, SetOp};
use crate::ipset::proto::{IPSET_ERR_HASH_FULL, IPSET_ERR_INVALID_FAMILY, IPSET_ERR_REFERENCED};
use crate::ipset::{CreateSpec, Elem, IpsetError, Member, SetFamily, SetHeader, SetMember, SetType};
use crate::iptables::model::{Table, join_toks, norm_text, tokenize};
use crate::iptables::nat::IfAddr;
use crate::iptables::{ExecError, Family, TableName};
use std::sync::PoisonError;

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

pub struct FakeState {
    pub sets: BTreeMap<String, FakeSet>,
    pub list_sets: BTreeMap<String, FakeListSet>,
    pub tables: HashMap<(Family, TableName), FakeTable>,
    /// `ebtables -t <table> -L` output by table; one not here isn't in the kernel.
    pub bridge: BTreeMap<String, String>,
    /// `ebtables` tables whose reads fail.
    pub bridge_fail: Vec<String>,
    /// Every `ebtables` table read, in order.
    pub bridge_reads: Vec<String>,
    pub addrs: Vec<IfAddr>,
    pub files: BTreeMap<String, Vec<u8>>,
    pub wall_ms: i64,
    pub mono: Duration,
    pub uptime: Option<Duration>,
    /// Restore errors scoped to the table being restored so NAT cannot consume a filter fault.
    pub restore_errors: VecDeque<(TableName, ExecError)>,
    pub save_errors: VecDeque<ExecError>,
    /// Tables whose reads keep failing.
    pub save_fail: Vec<(Family, TableName)>,
    /// Tables whose reads start failing after their next restore (a failed read-back).
    pub fail_reads_after_restore: Vec<(Family, TableName)>,
    /// Filter restore texts applied right after a family's next filter restore: something else
    /// changes the table before it is read back.
    pub change_after_restore: Vec<(Family, String)>,
    pub restores: Vec<(Family, String)>,
    /// Every table read, in order.
    pub saves: Vec<(Family, TableName)>,
    /// Every set created, in order.
    pub created: Vec<String>,
    /// While set, file reads fail.
    pub read_fail: bool,
    /// While set, file writes fail (a full or read-only disk).
    pub write_fail: bool,
    /// How often the gateway's addresses were read.
    pub addr_reads: usize,
    /// While set, reading the gateway's addresses fails.
    pub addr_fail: bool,
    /// Time each control-path add batch takes, failed or not: the clocks move on by this after it
    /// (a slow restore).
    pub add_ctl_delay: Duration,
    /// Time each listing of a set's members takes: the clocks move on by this after it.
    pub list_delay: Duration,
    /// Sets whose creation fails with a netlink timeout.
    pub create_fail: Vec<String>,
    /// Sets whose listing fails with a netlink timeout.
    pub list_fail: Vec<String>,
    /// Optional header override returned by `ipset_list_sets` (simulates a set changing between
    /// `ipset_header` and `ipset_list_sets`).
    pub list_header_override: BTreeMap<String, SetHeader>,
    /// What the fast path reads of a set's fill instead: entries and bytes, or `None` for a failed read.
    pub fill_override: BTreeMap<String, Option<(u32, Option<u32>)>>,
    /// Every set whose fill the fast path read, in order.
    pub fill_reads: Vec<String>,
    /// Sets whose control-path adds and deletes fail with a netlink timeout.
    pub ctl_write_fail: Vec<String>,
    /// The next control-path add batches, one per call: each adds only its first `n` entries and
    /// the rest end in a netlink timeout (the socket broke mid-batch).
    pub add_ctl_cuts: VecDeque<usize>,
    /// Recorded `flush_dns_conntrack` calls, in order.
    pub conntrack_flushes: Vec<(Family, Vec<IpNet>)>,
    /// The addresses given to the calls that had any: link-local flows they answer are flushed.
    pub conntrack_answering: Vec<Vec<IpAddr>>,
    /// Queued errors for `flush_dns_conntrack`, popped one per call.
    pub conntrack_errors: VecDeque<ExecError>,
    /// While set, every `flush_dns_conntrack` call fails with a timeout.
    pub conntrack_fail: bool,
    pub conntrack_accounting: bool,
}

pub struct FakeBackend {
    state: Mutex<FakeState>,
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
const MANGLE_BASE: &str = ":PREROUTING ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\n";
const NAT_BASE: &str =
    ":PREROUTING ACCEPT [0:0]\n:INPUT ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\n";

impl FakeBackend {
    pub fn new() -> Self {
        let mut tables = HashMap::new();
        for f in Family::BOTH {
            tables.insert((f, TableName::Filter), FakeTable::from_text(FILTER_BASE));
            tables.insert((f, TableName::Nat), FakeTable::from_text(NAT_BASE));
            tables.insert((f, TableName::Mangle), FakeTable::from_text(MANGLE_BASE));
        }
        Self {
            state: Mutex::new(FakeState {
                sets: BTreeMap::new(),
                list_sets: BTreeMap::new(),
                tables,
                bridge: BTreeMap::new(),
                bridge_fail: Vec::new(),
                bridge_reads: Vec::new(),
                addrs: Vec::new(),
                files: BTreeMap::new(),
                wall_ms: 1_763_700_000_000,
                mono: Duration::from_secs(1000),
                uptime: Some(Duration::from_secs(60)),
                restore_errors: VecDeque::new(),
                save_errors: VecDeque::new(),
                save_fail: Vec::new(),
                fail_reads_after_restore: Vec::new(),
                change_after_restore: Vec::new(),
                restores: Vec::new(),
                saves: Vec::new(),
                created: Vec::new(),
                read_fail: false,
                write_fail: false,
                addr_reads: 0,
                addr_fail: false,
                add_ctl_delay: Duration::ZERO,
                list_delay: Duration::ZERO,
                create_fail: Vec::new(),
                list_fail: Vec::new(),
                list_header_override: BTreeMap::new(),
                fill_override: BTreeMap::new(),
                fill_reads: Vec::new(),
                ctl_write_fail: Vec::new(),
                add_ctl_cuts: VecDeque::new(),
                conntrack_flushes: Vec::new(),
                conntrack_answering: Vec::new(),
                conntrack_errors: VecDeque::new(),
                conntrack_fail: false,
                conntrack_accounting: true,
            }),
            gate: Arc::new((Mutex::new(None), Condvar::new())),
            probe_hang: AtomicBool::new(false),
        }
    }

    pub fn st(&self) -> MutexGuard<'_, FakeState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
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

    pub fn push_restore_error(&self, table: TableName, e: ExecError) {
        self.st().restore_errors.push_back((table, e));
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
        let now = st.mono;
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
        s.members.retain(|_, e| e.is_none_or(|e| e > now));
    }

    fn elem_family(e: &Elem) -> SetFamily {
        SetFamily::of(&e.ip)
    }

    fn do_add(&self, ops: &[SetOp]) -> Vec<Result<(), IpsetError>> {
        let mut st = self.st();
        let now = st.mono;
        // Expired members are collected once per call (as the kernel's gc would), not per add.
        let mut purged: Vec<String> = Vec::new();
        ops.iter()
            .map(|op| {
                let name = op.kernel_set();
                let Some(s) = st.sets.get_mut(&*name) else {
                    return Err(IpsetError::Kernel(2));
                };
                if Self::elem_family(&op.elem) != s.family {
                    return Err(IpsetError::Kernel(IPSET_ERR_INVALID_FAMILY));
                }
                if !purged.iter().any(|p| *p == name) {
                    Self::purge(s, now);
                    purged.push(name.into_owned());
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
            .map(|op| match st.sets.get_mut(&*op.kernel_set()) {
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
            .any(|op| st.ctl_write_fail.iter().any(|s| *s == op.kernel_set()))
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
}

impl Backend for FakeBackend {
    fn ipset_header(&self, name: &str) -> Result<Option<SetHeader>, IpsetError> {
        let mut st = self.st();
        let now = st.mono;
        let refs = Self::references(&st, name);
        if let Some(s) = st.sets.get_mut(name) {
            Self::purge(s, now);
            return Ok(Some(SetHeader {
                name: name.into(),
                type_name: s.set_type.name().into(),
                family: Some(s.family),
                revision: 0,
                maxelem: Some(s.maxelem),
                elements: Some(s.members.len() as u32),
                references: Some(refs),
                memsize: None,
                timeout: s.timeout,
                undecoded: 0,
            }));
        }
        if let Some(ls) = st.list_sets.get(name) {
            return Ok(Some(SetHeader {
                name: name.into(),
                type_name: ls.type_name.clone(),
                family: ls.family,
                revision: 3,
                maxelem: None,
                elements: Some(ls.members.len() as u32),
                references: Some(refs),
                memsize: None,
                timeout: None,
                undecoded: 0,
            }));
        }
        Ok(None)
    }

    fn ipset_create(&self, spec: &CreateSpec) -> Result<(), IpsetError> {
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

    fn ipset_list(&self, name: &str, sink: &mut dyn FnMut(Member)) -> Result<SetHeader, IpsetError> {
        if self.st().list_fail.iter().any(|s| s == name) {
            return Err(IpsetError::Timeout);
        }
        let mut h = if let Some(ov) = self.st().list_header_override.get(name).cloned() {
            ov
        } else {
            self.ipset_header(name)?.ok_or(IpsetError::Kernel(2))?
        };
        let now = self.st().mono;
        let members: Option<Vec<(Elem, Option<Duration>, bool)>> = {
            let st = self.st();
            st.sets.get(name).map(|s| {
                s.members
                    .iter()
                    .map(|(e, x)| (*e, *x, s.nomatch.contains(e)))
                    .collect()
            })
        };
        let Some(members) = members else {
            let st = self.st();
            if let Some(ls) = st.list_sets.get(name) {
                h.undecoded = ls.members.len() as u32 + ls.undecoded;
            }
            return Ok(h);
        };
        let timed = h.timeout.is_some();
        for (e, exp, nomatch) in members {
            let timeout = match (timed, exp) {
                (false, _) => None,
                (true, None) => Some(0),
                (true, Some(x)) => Some(((x - now).as_secs() as u32).max(1)),
            };
            sink(Member {
                elem: e,
                timeout,
                nomatch,
            });
        }
        let delay = self.st().list_delay;
        self.advance(delay);
        Ok(h)
    }

    fn ipset_list_sets(&self, name: &str, sink: &mut dyn FnMut(SetMember)) -> Result<SetHeader, IpsetError> {
        if self.st().list_fail.iter().any(|s| s == name) {
            return Err(IpsetError::Timeout);
        }
        let mut h = if let Some(ov) = self.st().list_header_override.get(name).cloned() {
            ov
        } else {
            self.ipset_header(name)?.ok_or(IpsetError::Kernel(2))?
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
        let cut = self.st().add_ctl_cuts.pop_front();
        let r = if let Some(r) = self.ctl_write_refused(ops) {
            r
        } else if let Some(n) = cut {
            let n = n.min(ops.len());
            let mut r = self.do_add(&ops[..n]);
            r.resize(ops.len(), Err(IpsetError::Timeout));
            r
        } else {
            self.do_add(ops)
        };
        let delay = self.st().add_ctl_delay;
        if !delay.is_zero() && !ops.is_empty() {
            self.advance(delay);
        }
        r
    }
    fn ipset_del_ctl(&self, ops: &[SetOp]) -> Vec<Result<(), IpsetError>> {
        if let Some(r) = self.ctl_write_refused(ops) {
            return r;
        }
        self.do_del(ops)
    }
    fn ipset_add(&self, ops: &[SetOp]) -> Vec<Result<(), IpsetError>> {
        self.do_add(ops)
    }
    fn ipset_del(&self, ops: &[SetOp]) -> Vec<Result<(), IpsetError>> {
        self.do_del(ops)
    }
    fn ipset_fill(&self, name: &str) -> Result<Option<SetHeader>, IpsetError> {
        let forced = {
            let mut st = self.st();
            st.fill_reads.push(name.to_owned());
            st.fill_override.get(name).copied()
        };
        let mut h = self.ipset_header(name)?;
        if let Some(forced) = forced {
            let (elements, memsize) = forced.ok_or(IpsetError::Timeout)?;
            if let Some(h) = h.as_mut() {
                h.elements = Some(elements);
                h.memsize = memsize;
            }
        }
        Ok(h)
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
        st.saves.push((f, t));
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

    fn conntrack_accounting(&self) -> io::Result<bool> {
        Ok(self.st().conntrack_accounting)
    }

    fn bridge_table(&self, table: &str) -> Result<String, ExecError> {
        let mut st = self.st();
        st.bridge_reads.push(table.into());
        if st.bridge_fail.iter().any(|t| t == table) {
            return Err(ExecError::Timeout);
        }
        st.bridge.get(table).cloned().ok_or_else(|| ExecError::Failed {
            code: Some(255),
            stderr: format!("The kernel doesn't support the ebtables '{table}' table\n"),
        })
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
        // The table its `*table` line names, as iptables-restore reads it.
        let name = if text.lines().any(|l| l.trim() == "*nat") {
            TableName::Nat
        } else if text.lines().any(|l| l.trim() == "*mangle") {
            TableName::Mangle
        } else {
            TableName::Filter
        };
        if let Some(i) = st.restore_errors.iter().position(|(t, _)| *t == name) {
            let (_, e) = st.restore_errors.remove(i).unwrap();
            return Err(e);
        }
        st.restores.push((f, text.to_string()));
        if let Some(i) = st.fail_reads_after_restore.iter().position(|x| *x == (f, name)) {
            st.fail_reads_after_restore.remove(i);
            st.save_fail.push((f, name));
        }
        let sets = st.sets.clone();
        let list_sets = st.list_sets.clone();
        let change = match name {
            TableName::Filter => st.change_after_restore.iter().position(|(x, _)| *x == f),
            _ => None,
        }
        .map(|i| st.change_after_restore.remove(i).1);
        let table = st.tables.entry((f, name)).or_default();
        table
            .apply(text, &sets, &list_sets)
            .map_err(|stderr| ExecError::Failed {
                code: Some(1),
                stderr,
            })?;
        if let Some(change) = change {
            table.apply(&change, &sets, &list_sets).unwrap();
        }
        Ok(())
    }

    fn addresses(&self) -> Result<Vec<IfAddr>, ExecError> {
        let mut st = self.st();
        st.addr_reads += 1;
        if st.addr_fail {
            return Err(ExecError::Timeout);
        }
        Ok(st.addrs.clone())
    }

    fn flush_dns_conntrack(
        &self,
        family: Family,
        src_nets: &[IpNet],
        answering: &[IpAddr],
    ) -> Result<(), ExecError> {
        let mut st = self.st();
        if let Some(e) = st.conntrack_errors.pop_front() {
            return Err(e);
        }
        if st.conntrack_fail {
            return Err(ExecError::Timeout);
        }
        if !src_nets.is_empty() {
            st.conntrack_flushes.push((family, src_nets.to_vec()));
        }
        if !answering.is_empty() {
            st.conntrack_answering.push(answering.to_vec());
        }
        Ok(())
    }

    fn wall_ms(&self) -> i64 {
        self.st().wall_ms
    }
    fn mono(&self) -> Duration {
        self.st().mono
    }
    fn uptime(&self) -> Option<Duration> {
        self.st().uptime
    }

    fn read_file(&self, name: &str, max: u64) -> io::Result<Option<Vec<u8>>> {
        if self.st().read_fail {
            return Err(io::Error::other("read failed"));
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nat_restore_does_not_consume_filter_faults() {
        let b = FakeBackend::new();
        b.push_restore_error(TableName::Filter, ExecError::Timeout);
        b.st()
            .fail_reads_after_restore
            .push((Family::V4, TableName::Filter));
        // A NAT restore must succeed without consuming either filter fault.
        b.restore(Family::V4, "*nat\nCOMMIT\n").unwrap();
        assert!(b.st().save_fail.is_empty());
        assert_eq!(b.st().restore_errors.len(), 1);
        assert_eq!(b.st().fail_reads_after_restore.len(), 1);

        // The first filter restore consumes the restore error; the second triggers save_fail.
        assert!(matches!(
            b.restore(Family::V4, "*filter\nCOMMIT\n"),
            Err(ExecError::Timeout)
        ));
        assert!(b.st().save_fail.is_empty());
        b.restore(Family::V4, "*filter\nCOMMIT\n").unwrap();
        assert_eq!(b.st().save_fail, vec![(Family::V4, TableName::Filter)]);
    }
}
