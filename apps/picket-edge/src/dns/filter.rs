//! Filtering (edge.md §9, rules.md §5–§6): the profile ladder over the active bundles, for query
//! names and for response-check targets, and the lookup-scope test.
//!
//! - Step 1: this device's temporary allows (`allows.json`'s DNS allows, by device and name).
//! - Step 2: the profile's allow bundles, in order: a match allows.
//! - Step 3: the profile's block bundles, in order: the first BLOCK, REWRITE or host-IP mapping
//!   wins. A bundle whose winning rule is an exception is passed over; the pass is logged with the
//!   first such exception, and the answer is checked as after any other pass.
//! - Cold parts: only when a block bundle's hot part found no rewrite, block or exception; one
//!   blocking page read per probe the cold filter passes, in a blocking thread, bounded in
//!   number and in the time a query waits for them ([`super::cold`]). A page that fails to read
//!   or doesn't come in time, or a cold part that isn't loaded, leaves the target unchecked, which
//!   DNS refuses unless a later step decides ([`Verdict::Unchecked`]), and marks the bundle
//!   unchecked, with the reason.
//!
//! Each bundle is matched with picket-bundle's [`Bundle`] from the active state ([`ActiveBundles`],
//! which the activator in [`crate::bundles`] populates; with none, every name resolves).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use picket_api::logs::{MatchKind, Reason as LogReason, Stage, TrialMatch};
use picket_api::time::Timestamp;
use picket_bundle::matcher::{Bundle, ColdCheck, Decision, Reason as BundleReason};
use picket_bundle::page::{PAGE_SIZE, PageReader};
use picket_rules::QueryCtx;
use picket_rules::matcher::Outcome;
use picket_rules::rewrite::RewriteAnswer;
use picket_wire::types::rtype;
use picket_wire::{AnswerFacts, NameRef, QName, Query, WireName};

use super::cold::{ColdBudget, Miss};
use super::profiles::DeviceKey;
use super::runtime::ProfileRt;

/// The bundles the edge runs, as of one activation step (edge.md §13): each bundle loaded once,
/// shared by every listener and profile. The activator in [`crate::bundles`] builds it
/// (bundles.md §6); tests may also build bundles in memory.
#[derive(Clone, Default)]
pub struct ActiveBundles {
    pub bundles: HashMap<Arc<str>, Arc<Bundle>>,
    /// Reads cold page files (on the SSD; edge-unifi.md §1). `None`: cold parts can't be read and
    /// every cold check is unchecked.
    pub pages: Option<Arc<dyn PageReader>>,
    /// Bundles a start from disk couldn't load, and whether a profile blocks with them. One that core
    /// hasn't built yet isn't here: as a block bundle it protects nobody so far.
    pub missing: Vec<(Arc<str>, bool)>,
}

impl std::fmt::Debug for ActiveBundles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut names: Vec<&Arc<str>> = self.bundles.keys().collect();
        names.sort();
        f.debug_struct("ActiveBundles")
            .field("bundles", &names)
            .field("pages", &self.pages.is_some())
            .finish()
    }
}

impl ActiveBundles {
    pub fn get(&self, id: &str) -> Option<&Arc<Bundle>> {
        self.bundles.get(id)
    }

    /// The bundle and its shared id.
    pub fn entry(&self, id: &str) -> Option<(&Arc<str>, &Arc<Bundle>)> {
        self.bundles.get_key_value(id)
    }
}

/// The client context rules see (`$client`, `$ctag`, `$dnstype`).
#[derive(Clone, Copy, Debug)]
pub struct Who<'a> {
    pub ip: IpAddr,
    pub names: &'a [&'a str],
    pub tags: &'a [&'a str],
}

impl<'a> Who<'a> {
    fn ctx(&self, qtype: u16) -> QueryCtx<'a> {
        QueryCtx {
            qtype,
            client_ip: Some(self.ip),
            client_names: self.names,
            client_tags: self.tags,
        }
    }
}

/// What was matched, kept for the log's key text.
#[derive(Clone, Debug)]
// The name stays on the stack: boxing it would allocate on the block path (build-and-test.md §4).
#[expect(
    clippy::large_enum_variant,
    reason = "boxing the name would allocate on the block path (build-and-test.md §4)"
)]
pub enum HitTarget {
    Name(QName),
    Addr(IpAddr),
}

/// What a bundle rule decided, with what the log and the EDE need. Building one allocates
/// nothing (the key text is made only for the log).
#[derive(Clone, Debug)]
pub struct BundleHit {
    pub bundle: Arc<str>,
    pub matcher: Arc<Bundle>,
    pub reason: BundleReason,
    pub target: HitTarget,
}

impl BundleHit {
    /// The short head id the EDE and log name (edge.md §4 EDE).
    pub fn short_head(&self) -> &str {
        picket_api::ids::short_id(&self.reason.head)
    }

    /// `reason.key` as logged (api.md §5): the matched suffix, the pattern's source or the
    /// address.
    pub fn key(&self) -> String {
        match &self.target {
            HitTarget::Name(q) => {
                let labels: smallvec::SmallVec<[&[u8]; 16]> = q.labels().collect();
                self.reason.key_text(&self.matcher, &labels)
            }
            HitTarget::Addr(ip) => match self.reason.key {
                picket_bundle::matcher::ReasonKey::Pattern { .. } => self.reason.key_text(&self.matcher, &[]),
                _ => picket_wire::log::ip_text(*ip),
            },
        }
    }
}

/// A temporary allow that matched (ladder step 1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TempAllowHit {
    pub allow_id: String,
    /// Remaining lifetime of the matching temporary allow in whole seconds when the clock is
    /// synchronised (`None` when unsynced), used to cap served DNS TTLs and firewall grants.
    pub remaining_s: Option<u32>,
}

/// The ladder's result for a name or an address.
#[derive(Clone, Debug)]
pub enum Verdict {
    /// Step 1.
    TempAllow(TempAllowHit),
    /// Step 2.
    Allow(BundleHit),
    /// Step 3: BLOCK.
    Block(BundleHit),
    /// Step 3: a `$dnsrewrite` answer.
    Rewrite(BundleHit, RewriteAnswer),
    /// Step 3: a host-IP mapping (sorted addresses).
    HostMapping(BundleHit, Vec<IpAddr>),
    /// No step decided. The exception of the first block bundle that had one for the target, if
    /// any: the query record names it as its `reason`.
    Pass(Option<BundleHit>),
    /// No step decided, and a block bundle couldn't be asked ([`LadderOut::unread`]): it may
    /// block the target.
    Unchecked,
}

/// The ladder's result plus the block bundles whose cold check couldn't be made.
#[derive(Clone, Debug)]
pub struct LadderOut {
    pub verdict: Verdict,
    pub unread: Unread,
}

/// What a name's checks couldn't read.
#[derive(Clone, Debug, Default)]
pub struct Unread {
    /// The bundles that couldn't be asked, each with why: a cold part or a page that couldn't be read,
    /// or a bundle that isn't loaded.
    pub bundles: Vec<(Arc<str>, Miss)>,
    /// The bundle at whose cold read the query's waits came to over [`super::cold::SLOW`].
    pub slow: Vec<Arc<str>>,
    /// Page files that failed their checksum (deleted and fetched again: [`crate::bundles`]).
    pub refetch: Vec<String>,
}

impl Unread {
    /// Notes bundle `id`'s decision, whose reads began with `start` of the budget spent.
    fn note(
        &mut self,
        id: &Arc<str>,
        d: &Decision,
        miss: Option<Miss>,
        start: std::time::Duration,
        budget: &ColdBudget<'_>,
    ) {
        // Once for a query, at the bundle whose read passes the limit.
        if start <= super::cold::SLOW && budget.spent() > super::cold::SLOW {
            self.slow.push(Arc::clone(id));
        }
        if let ColdCheck::Unchecked { refetch } = &d.cold {
            self.bundles
                .push((Arc::clone(id), miss.unwrap_or(Miss::ReadError)));
            for f in refetch {
                if !self.refetch.contains(f) {
                    self.refetch.push(f.clone());
                }
            }
        }
    }
}

/// What is matched: a name or an address.
#[derive(Clone, Copy, Debug)]
pub enum Target<'a> {
    Name(&'a QName),
    Addr(IpAddr),
}

/// Temporary allows, by device: `allows.json`'s DNS allows (edge.md §12).
pub trait TempAllows: Send + Sync {
    /// The allow covering `name` for `device` made under `profile` (the profile of the block it
    /// lifts): allows hold only under the profile they were made for, so a device whose
    /// assignment moves it to another profile (or that names another one) isn't carried past
    /// that profile's blocks (#729).
    fn find(&self, device: &DeviceKey, profile: &str, name: NameRef<'_>) -> Option<TempAllowHit>;
}

/// One indexed allow, with the profile of its block.
struct Indexed {
    name: WireName,
    subdomains: bool,
    created_at: Timestamp,
    expires_at: Timestamp,
    id: String,
    profile: Option<Arc<str>>,
}

/// An index over a snapshot of `allows.json`: device → its DNS allows.
pub struct AllowIndex {
    by_device: HashMap<String, Vec<Indexed>>,
    /// Expiry is judged only on a synchronised clock (README §2 Clocks).
    clock: Option<Arc<crate::clock::Clock>>,
}

impl AllowIndex {
    pub fn build(file: &crate::allows::AllowsFile, clock: Option<Arc<crate::clock::Clock>>) -> Self {
        let mut by_device: HashMap<String, Vec<_>> = HashMap::new();
        for a in &file.allows {
            if a.kind != picket_api::logs::AllowKind::Dns {
                continue;
            }
            let Ok(name) = WireName::from_text(&a.target) else {
                continue;
            };
            by_device.entry(a.device.clone()).or_default().push(Indexed {
                name,
                subdomains: a.subdomains.unwrap_or(false),
                created_at: a.created_at,
                expires_at: a.expires_at,
                id: a.allow_id.clone(),
                profile: a.profile.as_deref().map(Arc::from),
            });
        }
        Self { by_device, clock }
    }
}

impl TempAllows for AllowIndex {
    fn find(&self, device: &DeviceKey, profile: &str, name: NameRef<'_>) -> Option<TempAllowHit> {
        if self.by_device.is_empty() {
            return None;
        }
        let list = device.with_text(|t| self.by_device.get(t))?;
        let now = self
            .clock
            .as_ref()
            .filter(|c| c.synced())
            .map(|_| Timestamp::now());
        let mut best: Option<(Timestamp, &String)> = None;
        for a in list {
            if now.is_some_and(|n| crate::allows::over(a.created_at, a.expires_at, n)) {
                continue;
            }
            if a.profile.as_deref() != Some(profile) {
                continue;
            }
            let hit = if a.subdomains {
                name.is_at_or_below(a.name.as_name())
            } else {
                name == a.name.as_name()
            };
            if hit && best.is_none_or(|(exp, _)| a.expires_at > exp) {
                best = Some((a.expires_at, &a.id));
            }
        }
        best.map(|(exp, id)| {
            let remaining_s = now.map(|n| {
                let secs = (exp - n).as_secs().max(1);
                u32::try_from(secs).unwrap_or(u32::MAX)
            });
            TempAllowHit {
                allow_id: id.clone(),
                remaining_s,
            }
        })
    }
}

fn hit(bundle: &Arc<str>, b: &Arc<Bundle>, reason: BundleReason, target: Target<'_>) -> BundleHit {
    BundleHit {
        bundle: Arc::clone(bundle),
        matcher: Arc::clone(b),
        reason,
        target: match target {
            Target::Name(q) => HitTarget::Name(q.clone()),
            Target::Addr(ip) => HitTarget::Addr(ip),
        },
    }
}

/// Reads nothing, and remembers that it was asked: a cold lookup that never asks is decided by what
/// the bundle holds in memory.
#[derive(Default)]
struct MemoryOnly(std::sync::atomic::AtomicBool);

impl PageReader for MemoryOnly {
    fn read_page(&self, _: &str, _: u64, _: &mut [u8; PAGE_SIZE]) -> std::io::Result<()> {
        self.0.store(true, std::sync::atomic::Ordering::Relaxed);
        Err(std::io::ErrorKind::Other.into())
    }
}

/// One bundle's decision for a target, with the cold stage run when needed, and why the cold
/// check couldn't be made when it couldn't.
async fn decide(
    b: &Arc<Bundle>,
    target: Target<'_>,
    ctx: &QueryCtx<'_>,
    pages: Option<&Arc<dyn PageReader>>,
    budget: &ColdBudget<'_>,
) -> (Decision, Option<Miss>) {
    let d = match target {
        Target::Name(q) => b.lookup_name(q, ctx),
        Target::Addr(ip) => b.lookup_ip(ip, ctx),
    };
    if d.cold != ColdCheck::Needed {
        // Unchecked without a read: the cold part isn't loaded.
        let miss = matches!(d.cold, ColdCheck::Unchecked { .. }).then_some(Miss::NotLoaded);
        return (d, miss);
    }
    // Without a thread and a read slot for the names the filter clears, nearly all of them: a drive
    // that doesn't answer can hold every slot, and those names don't need it.
    let memory = MemoryOnly::default();
    let cold = match target {
        Target::Name(q) => b.lookup_cold(q, &memory),
        Target::Addr(ip) => b.lookup_ip_cold(ip, &memory),
    };
    if !memory.0.into_inner() {
        return (d.with_cold(cold), None);
    }
    // Without the page a rule in memory still decides, if there is one.
    let unread = |d: Decision, miss| {
        let miss = cold.matched.is_none().then_some(miss);
        (d.with_cold(cold), miss)
    };
    let Some(pages) = pages else {
        // No reader: the cold part can't be checked.
        return unread(d, Miss::NotLoaded);
    };
    let b2 = Arc::clone(b);
    let r = Arc::clone(pages);
    let res = match target {
        Target::Name(q) => {
            let q = q.clone();
            budget.read(move || b2.lookup_cold(&q, &*r)).await
        }
        Target::Addr(ip) => budget.read(move || b2.lookup_ip_cold(ip, &*r)).await,
    };
    match res {
        Ok(cold) => {
            let miss = (cold.failed && cold.matched.is_none()).then_some(if cold.refetch.is_empty() {
                Miss::ReadError
            } else {
                Miss::BadFile
            });
            (d.with_cold(cold), miss)
        }
        Err(miss) => unread(d, miss),
    }
}

/// Runs ladder steps 1–3 for `target` under `profile` (rules.md §5). `rtype` is the query type,
/// or for a response check the record's type (`$dnstype` matches it, rules.md §6). `budget` is
/// the query's: every pass of one query draws on the same wait for cold reads.
#[allow(
    clippy::too_many_arguments,
    reason = "the ladder's inputs, each from another owner"
)]
pub async fn ladder(
    bundles: &ActiveBundles,
    profile: &ProfileRt,
    who: &Who<'_>,
    device: &DeviceKey,
    allows: &dyn TempAllows,
    target: Target<'_>,
    rtype: u16,
    budget: &ColdBudget<'_>,
) -> LadderOut {
    let mut out = LadderOut {
        verdict: Verdict::Pass(None),
        unread: Unread::default(),
    };
    // Step 1.
    if let Target::Name(q) = target
        && let Some(h) = allows.find(device, &profile.id, q.as_name())
    {
        out.verdict = Verdict::TempAllow(h);
        return out;
    }
    let ctx = who.ctx(rtype);
    let pages = bundles.pages.as_ref();
    // Step 2.
    for id in &profile.cfg.allow {
        let Some((id, b)) = bundles.entry(id) else {
            continue;
        };
        let (d, _) = decide(b, target, &ctx, pages, budget).await;
        if d.outcome == Outcome::Allow
            && let Some(r) = d.reason
        {
            out.verdict = Verdict::Allow(hit(id, b, r, target));
            return out;
        }
        // Union mode (#153 §3.5 tier 1): while an allow bundle's parts swap, what the version it
        // ran before allowed is still allowed.
        if let Some(p) = b.previous() {
            let (d, _) = decide(p, target, &ctx, pages, budget).await;
            if d.outcome == Outcome::Allow
                && let Some(r) = d.reason
            {
                out.verdict = Verdict::Allow(hit(id, p, r, target));
                return out;
            }
        }
    }
    // Step 3.
    let mut exception: Option<BundleHit> = None;
    for id in &profile.cfg.block {
        let Some((id, b)) = bundles.entry(id) else {
            let missing = bundles.missing.iter().find(|(m, _)| **m == **id);
            out.unread
                .bundles
                .extend(missing.map(|(id, _)| (Arc::clone(id), Miss::NotLoaded)));
            continue;
        };
        let start = budget.spent();
        let (d, miss) = decide(b, target, &ctx, pages, budget).await;
        out.unread.note(id, &d, miss, start, budget);
        let reason = d.reason;
        match (d.outcome, reason) {
            (Outcome::Block, Some(r)) => {
                out.verdict = Verdict::Block(hit(id, b, r, target));
                return out;
            }
            (Outcome::Rewrite(ans), Some(r)) => {
                out.verdict = Verdict::Rewrite(hit(id, b, r, target), ans);
                return out;
            }
            (Outcome::HostMapping(ips), Some(r)) => {
                out.verdict = Verdict::HostMapping(hit(id, b, r, target), ips);
                return out;
            }
            (Outcome::Exception, Some(r)) if exception.is_none() => {
                exception = Some(hit(id, b, r, target));
            }
            _ => {}
        }
    }
    out.verdict = if out.unread.bundles.is_empty() {
        Verdict::Pass(exception)
    } else {
        Verdict::Unchecked
    };
    out
}

/// Whether a lookup provider may be asked about a name ([`scope`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Scope {
    /// In each list of included bundles, and in no excluded one.
    In,
    /// In none of an include list's bundles.
    Out,
    /// This `exclude_bundles` entry holds the name, or can't tell.
    Excluded(Arc<str>),
    /// Not known to be in an include list, as these bundles of it can't tell. Asking the provider
    /// could send it a name the scope keeps back.
    Unknown(Vec<Arc<str>>),
}

/// Judges `name` by a lookup scope: `include` (the provider's list and the attachment's; an empty one
/// takes every name) and `exclude`. A bundle can't tell when the edge doesn't have it (it couldn't be
/// loaded, or core hasn't built it yet), or when its cold part is needed and can't be read. Those
/// bundles go into `unread`.
#[allow(
    clippy::too_many_arguments,
    reason = "the ladder's inputs, each from another owner"
)]
pub async fn scope(
    bundles: &ActiveBundles,
    include: [&[String]; 2],
    exclude: [&[String]; 2],
    name: &QName,
    who: &Who<'_>,
    qtype: u16,
    budget: &ColdBudget<'_>,
    unread: &mut Unread,
) -> Scope {
    let ctx = who.ctx(qtype);
    for id in exclude.into_iter().flatten() {
        if holds(bundles, id, name, &ctx, budget, unread, true).await != Some(false) {
            return Scope::Excluded(id.as_str().into());
        }
    }
    let mut unknown: Vec<Arc<str>> = vec![];
    for list in include.into_iter().filter(|l| !l.is_empty()) {
        let mut cant_tell: Vec<Arc<str>> = vec![];
        let mut found = false;
        for id in list {
            match holds(bundles, id, name, &ctx, budget, unread, false).await {
                Some(true) => {
                    found = true;
                    break;
                }
                Some(false) => {}
                None => cant_tell.push(id.as_str().into()),
            }
        }
        if found {
            continue;
        }
        if cant_tell.is_empty() {
            return Scope::Out;
        }
        unknown.extend(cant_tell);
    }
    if unknown.is_empty() {
        Scope::In
    } else {
        Scope::Unknown(unknown)
    }
}

/// True when `name` is in bundle `id`: its rules match the name (a block, rewrite, mapping, allow or
/// scope match; an exception or nothing isn't). `None` when the bundle can't tell. With `previous`,
/// also the version the bundle ran before counts while it is in union mode (a degraded transition
/// swapping it part by part, #153 §3.9): a name either version excludes stays excluded until phase 3
/// drops that version.
async fn holds(
    bundles: &ActiveBundles,
    id: &str,
    name: &QName,
    ctx: &QueryCtx<'_>,
    budget: &ColdBudget<'_>,
    unread: &mut Unread,
    previous: bool,
) -> Option<bool> {
    let Some((id, b)) = bundles.entry(id) else {
        unread.bundles.push((id.into(), Miss::NotLoaded));
        return None;
    };
    let mut known = true;
    for b in std::iter::once(b).chain(b.previous().filter(|_| previous)) {
        let start = budget.spent();
        let (d, miss) = decide(b, Target::Name(name), ctx, bundles.pages.as_ref(), budget).await;
        unread.note(id, &d, miss, start, budget);
        if !matches!(d.outcome, Outcome::None | Outcome::Exception) {
            return Some(true);
        }
        known &= !matches!(d.cold, ColdCheck::Unchecked { .. });
    }
    known.then_some(false)
}

/// A block id (edge.md §4 EDE `block=`, §12): what a DNS allow names. Eight lowercase base32
/// characters from the BLAKE3 of what the block is: the bundle (or lookup provider), the head and
/// part, the deciding key, the query name and the value that blocked. Deterministic, so the same
/// block of the same name always has the same id; written into a stack buffer (no allocation).
pub fn block_id(parts: &[&[u8]]) -> BlockId {
    let mut h = blake3::Hasher::new();
    for p in parts {
        h.update(&u32::try_from(p.len()).unwrap_or(u32::MAX).to_le_bytes());
        h.update(p);
    }
    let d = h.finalize();
    let bytes = d.as_bytes();
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut v: u64 = 0;
    for &b in bytes.iter().take(5) {
        v = (v << 8) | u64::from(b);
    }
    let mut out = [0u8; 8];
    for (shift, slot) in [35u32, 30, 25, 20, 15, 10, 5, 0].into_iter().zip(out.iter_mut()) {
        *slot = ALPHABET[((v >> shift) & 31) as usize];
    }
    BlockId(out)
}

/// A block id's text, on the stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BlockId(pub [u8; 8]);

impl BlockId {
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or("")
    }
}

/// The block id of a bundle hit for a query name and the value that blocked: the bundle, the
/// head, the part and the deciding key (by its position: a suffix length or a pattern index),
/// with the query name and the value. Allocates nothing.
pub fn bundle_block_id(h: &BundleHit, qname: &[u8], value: &[u8]) -> BlockId {
    use picket_bundle::matcher::{PartId, ReasonKey};
    let mut part = [0u8; 9];
    match h.reason.part {
        PartId::Shard(n) => {
            part[0] = 1;
            part[1..5].copy_from_slice(&n.to_le_bytes());
        }
        PartId::ColdShard(n) => {
            part[0] = 2;
            part[1..5].copy_from_slice(&n.to_le_bytes());
        }
        PartId::IpShard(_) => part[0] = 3,
        PartId::Patterns => part[0] = 4,
        // A layer holds allow items only (#153 §6.6), so no block names it; kept apart anyway.
        PartId::Overrides(n) => {
            part[0] = 5;
            part[1..3].copy_from_slice(&n.to_le_bytes());
        }
    }
    let mut key = [0u8; 5];
    match h.reason.key {
        ReasonKey::Suffix { labels } => {
            key[0] = 1;
            key[1] = labels;
        }
        ReasonKey::Pattern { index } => {
            key[0] = 2;
            key[1..5].copy_from_slice(&index.to_le_bytes());
        }
        ReasonKey::Address => key[0] = 3,
    }
    block_id(&[
        b"bundle",
        h.bundle.as_bytes(),
        h.reason.head.as_bytes(),
        &part,
        &key,
        qname,
        value,
    ])
}

/// The block id of a lookup block.
pub fn lookup_block_id(provider: &str, qname: &[u8]) -> BlockId {
    block_id(&[b"lookup", provider.as_bytes(), qname])
}

/// The answer's values passed into [`eval_trials`] alongside the query name: an upstream answer's
/// facts, and what the edge put in the answer itself.
#[derive(Clone, Copy, Default)]
pub struct TrialTargets<'a> {
    pub facts: Option<&'a AnswerFacts>,
    pub extra_cname: Option<&'a WireName>,
    pub extra_ips: &'a [IpAddr],
    /// HTTPS/SVCB target names other than the root.
    pub extra_targets: &'a [WireName],
}

/// Evaluates every ready trial bundle on `profile` independently against an answered query and its
/// answer facts (query name, CNAME targets, answer IPs and HTTPS/SVCB targets/hints).
///
/// Only in-memory (hot) structures are checked so trial evaluation never blocks a DNS reply on
/// cold disk reads or consumes the query's cold budget. Each matching trial bundle appears at most
/// once (at its first matching stage: `query`, `cname`, `answer_ip`, `svcb_hint` or `svcb`), and
/// ordinary edge metrics or health conditions are never altered.
pub fn eval_trials(
    bundles: &ActiveBundles,
    profile: &ProfileRt,
    who: &Who<'_>,
    q: &Query,
    targets: TrialTargets<'_>,
) -> Vec<TrialMatch> {
    if profile.trials.is_empty() {
        return Vec::new();
    }
    let qctx = who.ctx(q.qtype);
    let cname_ctx = who.ctx(rtype::CNAME);
    let a_ctx = who.ctx(rtype::A);
    let aaaa_ctx = who.ctx(rtype::AAAA);
    let mut out = Vec::new();
    for id in &profile.trials {
        let Some((bid, b)) = bundles.entry(id) else {
            continue;
        };
        if let Some(m) = eval_one_trial(bid, b, q, targets, &qctx, &cname_ctx, &a_ctx, &aaaa_ctx) {
            out.push(m);
        }
    }
    out
}

#[expect(
    clippy::too_many_arguments,
    reason = "borrows precomputed per-stage QueryCtxs and answer facts without allocating"
)]
fn eval_one_trial(
    bid: &Arc<str>,
    b: &Arc<Bundle>,
    q: &Query,
    targets: TrialTargets<'_>,
    qctx: &QueryCtx<'_>,
    cname_ctx: &QueryCtx<'_>,
    a_ctx: &QueryCtx<'_>,
    aaaa_ctx: &QueryCtx<'_>,
) -> Option<TrialMatch> {
    let TrialTargets {
        facts,
        extra_cname,
        extra_ips,
        extra_targets,
    } = targets;
    let to_match = |reason: BundleReason, target: Target<'_>, stage: Stage| {
        let h = hit(bid, b, reason, target);
        TrialMatch {
            bundle: bid.to_string(),
            head: h.reason.head.to_string(),
            stage,
            key: h.key(),
        }
    };
    // 1. Query name: BLOCK, REWRITE, or HostMapping (hot in-memory lookup only).
    let d = b.lookup_name(q.qname(), qctx);
    if matches!(
        d.outcome,
        Outcome::Block | Outcome::Rewrite(_) | Outcome::HostMapping(_)
    ) && let Some(reason) = d.reason
    {
        return Some(to_match(reason, Target::Name(q.qname()), Stage::Query));
    }
    // 2. CNAME targets (extra rewrite CNAME first, then upstream answer CNAME chain).
    let chain = extra_cname
        .into_iter()
        .chain(facts.into_iter().flat_map(|f| f.chain.iter()));
    for name in chain {
        let Ok(qn) = QName::from_labels(name.as_name().labels()) else {
            continue;
        };
        let d = b.lookup_name(&qn, cname_ctx);
        if matches!(d.outcome, Outcome::Block | Outcome::HostMapping(_))
            && let Some(reason) = d.reason
        {
            return Some(to_match(reason, Target::Name(&qn), Stage::Cname));
        }
    }
    // 3. Answer IPs (extra rewrite/mapped IPs, then upstream A/AAAA and HTTPS/SVCB IP hints).
    for &ip in extra_ips {
        let (stage, ctx) = match q.qtype {
            // The hints of an HTTPS/SVCB rewrite.
            rtype::HTTPS | rtype::SVCB => (Stage::SvcbHint, qctx),
            _ if ip.is_ipv4() => (Stage::AnswerIp, a_ctx),
            _ => (Stage::AnswerIp, aaaa_ctx),
        };
        let d = b.lookup_ip(ip, ctx);
        if matches!(d.outcome, Outcome::Block | Outcome::HostMapping(_))
            && let Some(reason) = d.reason
        {
            return Some(to_match(reason, Target::Addr(ip), stage));
        }
    }
    if let Some(facts) = facts {
        for a in &facts.addrs {
            let ip = a.match_ip();
            let (stage, ctx) = match a.source {
                picket_wire::AddrSource::A => (Stage::AnswerIp, a_ctx),
                picket_wire::AddrSource::Aaaa => (Stage::AnswerIp, aaaa_ctx),
                _ => (Stage::SvcbHint, qctx),
            };
            let d = b.lookup_ip(ip, ctx);
            if matches!(d.outcome, Outcome::Block | Outcome::HostMapping(_))
                && let Some(reason) = d.reason
            {
                return Some(to_match(reason, Target::Addr(ip), stage));
            }
        }
    }
    // 4. HTTPS/SVCB target names (extra rewrite targets, then the upstream answer's).
    let names = extra_targets
        .iter()
        .chain(facts.into_iter().flat_map(|f| f.targets.iter()));
    for t in names {
        let Ok(qn) = QName::from_labels(t.as_name().labels()) else {
            continue;
        };
        let d = b.lookup_name(&qn, qctx);
        if matches!(d.outcome, Outcome::Block | Outcome::HostMapping(_))
            && let Some(reason) = d.reason
        {
            return Some(to_match(reason, Target::Name(&qn), Stage::Svcb));
        }
    }
    None
}

/// The log's `reason` for a bundle hit at `step` and `stage`.
pub fn log_reason(
    h: &BundleHit,
    step: u8,
    stage: Stage,
    block: Option<&BlockId>,
    value: Option<String>,
) -> LogReason {
    LogReason {
        step,
        bundle: Some(h.bundle.to_string()),
        key: Some(h.key()),
        kind: h.reason.kind,
        stage,
        block_id: block.map(|b| b.as_str().to_owned()),
        cold: h.reason.cold.then_some(true),
        provider: None,
        allow_id: None,
        value,
    }
}

/// The log's `reason` for a temporary allow.
pub fn temp_allow_reason(h: &TempAllowHit) -> LogReason {
    LogReason {
        step: 1,
        kind: MatchKind::TempAllow,
        allow_id: Some(h.allow_id.clone()),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_ids_are_stable_short_and_distinct() {
        let a = block_id(&[b"bundle", b"block-common", b"ads.example.com"]);
        let b = block_id(&[b"bundle", b"block-common", b"ads.example.com"]);
        let c = block_id(&[b"bundle", b"block-common", b"ads.example.org"]);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.as_str().len(), 8);
        assert!(
            a.as_str()
                .bytes()
                .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
        );
        // Length-prefixed parts: moving a byte between parts changes the id.
        assert_ne!(block_id(&[b"ab", b"c"]), block_id(&[b"a", b"bc"]));
    }

    #[test]
    fn allow_index_matches_device_name_and_subdomains() {
        let mut f = crate::allows::AllowsFile::default();
        let mut a = crate::allows::tests::allow("a-1", picket_api::logs::AllowKind::Dns, 3600);
        a.device = "aa:bb:cc:dd:ee:01".into();
        a.target = "ads.example.com".into();
        a.subdomains = Some(true);
        f.allows.push(a.clone());
        let mut b = crate::allows::tests::allow("a-2", picket_api::logs::AllowKind::Dns, -10);
        b.device = "aa:bb:cc:dd:ee:01".into();
        b.target = "expired.example.com".into();
        f.allows.push(b);
        let dev = DeviceKey::Mac([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]);
        let other = DeviceKey::Mac([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02]);
        let idx = AllowIndex::build(&f, Some(crate::clock::Clock::fixed(true)));
        let q = |n: &str| QName::from_text(n).unwrap();
        let find = |d: &DeviceKey, p: &str, n: &str| idx.find(d, p, q(n).as_name()).is_some();
        assert!(find(&dev, "kids", "x.ads.example.com"));
        assert!(find(&dev, "kids", "ads.example.com"));
        assert!(!find(&other, "kids", "ads.example.com"));
        assert!(!find(&dev, "kids", "expired.example.com"));
        // An allow holds only under the profile of its block (kids).
        assert!(!find(&dev, "adults", "ads.example.com"));
        // One made while the clock was two days ahead counts no more once it is right.
        let days = jiff::SignedDuration::from_hours(48);
        let mut c = a.clone();
        c.target = "ahead.example.com".into();
        (c.created_at, c.expires_at) = (a.created_at + days, a.expires_at + days);
        f.allows.push(c);
        let idx = AllowIndex::build(&f, Some(crate::clock::Clock::fixed(true)));
        let find = |n: &str| idx.find(&dev, "kids", q(n).as_name()).is_some();
        assert!(!find("ahead.example.com") && find("ads.example.com"));
        // Without a synchronised clock nothing counts as over and remaining_s is None: an edge that
        // starts behind keeps its allows.
        let idx = AllowIndex::build(&f, Some(crate::clock::Clock::fixed(false)));
        assert!(idx.find(&dev, "kids", q("ahead.example.com").as_name()).is_some());
        let hit = idx
            .find(&dev, "kids", q("expired.example.com").as_name())
            .expect("unsynced hit");
        assert_eq!(hit.remaining_s, None);
    }

    #[test]
    fn allow_index_picks_longest_remaining_lifetime() {
        let mut f = crate::allows::AllowsFile::default();
        let mut short = crate::allows::tests::allow("short", picket_api::logs::AllowKind::Dns, 30);
        short.device = "aa:bb:cc:dd:ee:01".into();
        short.target = "sub.example.com".into();
        let mut long = crate::allows::tests::allow("long", picket_api::logs::AllowKind::Dns, 600);
        long.device = "aa:bb:cc:dd:ee:01".into();
        long.target = "example.com".into();
        long.subdomains = Some(true);
        f.allows.push(short);
        f.allows.push(long);
        let dev = DeviceKey::Mac([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]);
        let idx = AllowIndex::build(&f, Some(crate::clock::Clock::fixed(true)));
        let hit = idx
            .find(
                &dev,
                "kids",
                QName::from_text("sub.example.com").unwrap().as_name(),
            )
            .expect("matching allow");
        assert_eq!(hit.allow_id, "long");
        let rem = hit.remaining_s.expect("synced remaining_s");
        assert!((590..=600).contains(&rem), "unexpected remaining_s={rem}");
    }

    /// Issue #601: the index is built once per `allows.json` snapshot and shared, so the data
    /// path and every extension probe reuse it; a change to the allows rebuilds it.
    #[test]
    fn allow_index_cache_rebuilds_only_when_the_allows_change() {
        let dir = tempfile::tempdir().unwrap();
        let (logs, _rx) = crate::logs::LogProducer::new("b".into(), Arc::default());
        let allows = crate::allows::AllowsStore::load(&dir.path().join("allows.json"), logs);
        let clock = crate::clock::Clock::fixed(true);
        let cache = crate::dns::AllowIndexCache::new();
        let first = cache.get(&allows, &clock);
        assert!(
            Arc::ptr_eq(&first, &cache.get(&allows, &clock)),
            "unchanged allows reuse it"
        );
        let mut a = crate::allows::tests::allow("a-1", picket_api::logs::AllowKind::Dns, 3600);
        a.device = "aa:bb:cc:dd:ee:01".into();
        a.target = "ads.example.com".into();
        allows
            .commit(
                &[(a, picket_api::logs::AllowAction::Created)],
                &[],
                picket_api::logs::AllowAction::Revoked,
                "cli",
            )
            .unwrap();
        let second = cache.get(&allows, &clock);
        assert!(!Arc::ptr_eq(&first, &second), "a change rebuilds it");
        let dev = DeviceKey::Mac([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]);
        assert!(
            second
                .find(
                    &dev,
                    "kids",
                    QName::from_text("ads.example.com").unwrap().as_name()
                )
                .is_some()
        );
    }
}
