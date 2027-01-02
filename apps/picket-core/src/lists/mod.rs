//! Published lists served under `/lists/*` on the downloads port and the plain-HTTP downloads
//! port: browser subscription lists (one per bundle that takes `browser` rules, and two — pruned
//! and full — automatically for each profile whose contributing allow or block bundles supply
//! browser rules), and Suricata original-signature feeds.
//!
//! | Module | Job |
//! |---|---|
//! | this one | the runtime: rebuild triggers and debounce, the DNS-change tracking of pruned lists, the jobs that write the files, the DNS oracle over the bundles' compiled keys |
//! | [`render`] | the list text: conversion, exact cancellation, pruning, warnings (pure) |
//! | [`serve`] | `GET /lists/<bundle>.txt`, `/lists/profiles/<profile>.txt`, `…-all.txt`, `/lists/<bundle>.rules` |
//! | [`rules`] | `GET /lists/<bundle>.rules`: a bundle's raw Suricata rules, streamed from its feeds' downloads |
//!
//! **Builds** (heavy lane P0, debounced 10 s): a bundle list after a build that read changed
//! `browser` entries; a profile's lists when one of its bundles' `browser` rules change, or its
//! allow or block bundles or forward zones change. Each build is a [`ListJob`] in
//! bounded steps: a page of rules per step, the pruning check a bundle per step, the list itself a
//! bounded amount of work per step ([`render`]'s builders), then the files. When only DNS coverage
//! changes (a profile's browser-relevant membership and rule inputs match the last published full
//! list and both `<profile>-all.txt` and its `.gz` copy are intact), the build skips regenerating
//! and rewriting the full list.
//! **DNS changes** rebuild pruned lists by name: core keeps the names each profile's rules refer
//! to ([`Tracked`]; past [`MAX_NAMES`], every change counts), and a build whose changed keys hold
//! one of them, a parent or a name below one (or too many keys to tell), or that wrote a new
//! `patterns.bin` or `rich.json`, schedules a rebuild, at most once per
//! `lists.profile_recheck_interval` and no later than one interval after the change. At start
//! every list is rebuilt once, which also fills the name sets.
//!
//! **DNS-blocked names** ([`DbDns`]): over the bundles' key sets; an IP host is never DNS-blocked
//! (a browser never resolves it), and a name's scope isn't when an allow-level subdomain flag at
//! the name or a parent outranks the block for names below it. Nor is a name while one of the
//! profile's bundles has a damaged key set, or a read of a key set it needs fails: what the
//! bundles hold is then unknown, so nothing is pruned on it.
//!
//! **Files:** `lists/<bundle>.txt`, `lists/profiles/<profile>.txt`, `lists/profiles/<profile>-all.txt`
//! (each with a gzip copy, written atomically); `browser_lists` holds each served browser list's
//! BLAKE3 (its ETag), time, counts, and (for profile full lists) `input_blake3`.

pub mod render;
pub mod rules;
pub mod serve;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

use anyhow::{Context, Result};
use picket_rules::compile::decide_keys;
use picket_rules::{Flags, RuleName};
use rusqlite::{Connection, params};
use serde_json::json;

use crate::alerts::{Changes, RaiseSpec, Severity, names};
use crate::compiler::keyset::{KeySet, Keys};
use crate::compiler::spec::{self, Spec};
use crate::config::model::{BundlePurpose, EntityKind, Model, ProfileDef};
use crate::entries::{Entries, EntrySource, Special};
use crate::scheduler::{Debouncer, Priority};
use crate::state::{AppState, SharedState};
use render::{DnsOracle, Source};

/// Debounce of list rebuilds (bundles.md §8).
pub const DEBOUNCE: Duration = Duration::from_secs(10);
/// The most `browser` rules one list reads (README §2 Bounded).
pub const MAX_RULES: usize = 2_000_000;
/// Names kept per profile for DNS-change tracking (README §2 Bounded; ~60 B each). A profile
/// whose rules refer to more is tracked as "every DNS change" instead ([`Tracked::All`]).
pub const MAX_NAMES: usize = 500_000;
/// Changed keys a build hands over for DNS-change tracking; past it every pruned list using the
/// bundle is rebuilt (rate-limited).
pub const MAX_CHANGED_KEYS: usize = 100_000;

/// What a profile's pruned list tracks for DNS changes (bundles.md §8 Builds).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Tracked {
    /// The reversed names its rules refer to.
    Names(BTreeSet<String>),
    /// More names than [`MAX_NAMES`]: any DNS change of one of its bundles rebuilds it
    /// (rate-limited like the others), so no rule stays pruned after its block goes.
    All,
}

impl Tracked {
    /// Tracking for these names (as the rules write them).
    pub fn of<'a>(names: impl IntoIterator<Item = &'a String>) -> Tracked {
        let mut set = BTreeSet::new();
        for n in names {
            let Ok(r) = RuleName::parse_kept(n) else { continue };
            if set.len() >= MAX_NAMES && !set.contains(&r.reversed()) {
                return Tracked::All;
            }
            set.insert(r.reversed());
        }
        Tracked::Names(set)
    }

    /// True when changed key `k` may change the list.
    pub fn touched_by(&self, k: &str) -> bool {
        match self {
            Tracked::All => true,
            Tracked::Names(n) => touches(n, k),
        }
    }
}

/// Verified on-disk metadata of a profile's unchanged full browser list (`<profile>-all.txt` and
/// its `.gz` copy). Once verified by a streaming BLAKE3 check against `browser_lists.blake3`,
/// subsequent DNS-only rebuilds validate file presence and metadata with two `stat` calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct VerifiedFull {
    txt_len: u64,
    txt_mtime: Option<std::time::SystemTime>,
    gz_len: u64,
    gz_mtime: Option<std::time::SystemTime>,
}

/// The lists runtime, one per running core.
#[derive(Default)]
pub struct Lists {
    debounce: OnceLock<Debouncer<String>>,
    /// Profile → what its pruned list tracks for DNS changes.
    names: Mutex<HashMap<String, Tracked>>,
    /// Profile → when its pruned list was last rebuilt for a DNS change.
    last_dns: Mutex<HashMap<String, tokio::time::Instant>>,
    /// Profiles with a DNS-change rebuild scheduled.
    pending_dns: Mutex<HashSet<String>>,
    /// A digest of each profile's list inputs, to see configuration changes.
    profile_digests: Mutex<HashMap<String, String>>,
    /// Profile → last verified on-disk metadata for `lists/profiles/<profile>-all.txt`.
    verified_full: Mutex<HashMap<String, VerifiedFull>>,
    /// The original-signature files being served.
    rules_files: Arc<tokio::sync::Mutex<rules::RulesFiles>>,
}

impl Lists {
    fn trigger(&self, key: String) {
        if let Some(d) = self.debounce.get()
            && !d.trigger(key.clone())
        {
            tracing::warn!(list = %key, "too many list rebuilds pending");
        }
    }

    /// After a bundle's build: rewrite its browser list if its `browser` rules changed, the lists
    /// of the profiles using it, and schedule DNS-change rebuilds of pruned lists whose names the
    /// changed keys touch (`None`: too many keys to tell) or when `patterns.bin` / `rich.json`
    /// changed (`segments_changed`).
    pub async fn bundle_built(
        &self,
        state: &SharedState,
        bundle: &str,
        browser_changed: bool,
        changed_keys: Option<&[String]>,
        segments_changed: bool,
    ) {
        let Ok(model) = state.config.model().await else {
            self.trigger(format!("bundle:{bundle}"));
            return;
        };
        let profiles: Vec<(String, bool)> = model
            .profiles
            .values()
            .filter(|p| {
                !p.trial_bundles.iter().any(|t| t == bundle)
                    && p.edge
                        .allow
                        .iter()
                        .chain(p.edge.block.iter())
                        .any(|b| b == bundle)
            })
            .map(|p| {
                let has_browser_bundle = p
                    .edge
                    .allow
                    .iter()
                    .chain(p.edge.block.iter())
                    .filter(|b| !p.trial_bundles.contains(b))
                    .filter_map(|b| model.bundles.get(b))
                    .any(|d| Spec::of(d, &model).has_browser_list());
                (p.id.clone(), has_browser_bundle)
            })
            .collect();
        if browser_changed {
            self.trigger(format!("bundle:{bundle}"));
            for (p, _) in &profiles {
                self.trigger(format!("profile:{p}"));
            }
            return;
        }
        self.schedule_dns_rebuilds(state, profiles, changed_keys, segments_changed)
            .await;
    }

    async fn schedule_dns_rebuilds(
        &self,
        state: &SharedState,
        profiles: Vec<(String, bool)>,
        changed_keys: Option<&[String]>,
        segments_changed: bool,
    ) {
        if let Some(keys) = changed_keys
            && keys.is_empty()
            && !segments_changed
        {
            return;
        }
        let eligible: Vec<String> = profiles
            .into_iter()
            .filter_map(|(p, has_browser_bundle)| has_browser_bundle.then_some(p))
            .collect();
        if eligible.is_empty() {
            return;
        }
        let (mut to_rebuild, untracked) = self.select_dns_rebuilds(eligible, changed_keys, segments_changed);
        if !untracked.is_empty() {
            to_rebuild.extend(published_of(untracked, published_profile_lists(state).await));
        }
        for p in to_rebuild {
            self.dns_changed(state, &p);
        }
    }

    fn select_dns_rebuilds(
        &self,
        eligible: Vec<String>,
        changed_keys: Option<&[String]>,
        segments_changed: bool,
    ) -> (Vec<String>, Vec<String>) {
        let Ok(names) = self.names.lock() else {
            return (eligible, Vec::new());
        };
        let mut to_rebuild = Vec::new();
        let mut untracked = Vec::new();
        for p in eligible {
            match names.get(&p) {
                Some(t) => {
                    let touches = segments_changed
                        || changed_keys.is_none_or(|keys| keys.iter().any(|k| t.touched_by(k)));
                    if touches {
                        to_rebuild.push(p);
                    }
                }
                None => untracked.push(p),
            }
        }
        (to_rebuild, untracked)
    }

    /// A DNS change for profile `p`'s pruned list: rebuild at most once per recheck interval, no
    /// later than one interval after the change.
    fn dns_changed(&self, state: &SharedState, p: &str) {
        let interval = state.settings().lists.profile_recheck_interval.as_duration();
        let now = tokio::time::Instant::now();
        let last = self.last_dns.lock().ok().and_then(|m| m.get(p).copied());
        let Some(last) = last.filter(|l| *l + interval > now) else {
            if let Ok(mut m) = self.last_dns.lock() {
                m.insert(p.to_string(), now);
            }
            self.trigger(format!("profile:{p}"));
            return;
        };
        let first = self
            .pending_dns
            .lock()
            .map(|mut s| s.insert(p.to_string()))
            .unwrap_or(false);
        if !first {
            return;
        }
        let st = state.clone();
        let p = p.to_string();
        tokio::spawn(async move {
            let interval = || st.settings().lists.profile_recheck_interval.as_duration();
            tokio::select! {
                _ = st.shutdown.cancelled() => return,
                _ = interval_passed(last, interval, st.config.subscribe()) => {}
            }
            if let Ok(mut s) = st.lists.pending_dns.lock() {
                s.remove(&p);
            }
            if let Ok(mut m) = st.lists.last_dns.lock() {
                m.insert(p.clone(), tokio::time::Instant::now());
            }
            st.lists.trigger(format!("profile:{p}"));
        });
    }
}

/// Waits until `interval` after `last`, reading the interval again after each configuration change,
/// so a new setting also counts for a rebuild that already waits.
async fn interval_passed(
    last: tokio::time::Instant,
    interval: impl Fn() -> Duration,
    mut changes: tokio::sync::watch::Receiver<u64>,
) {
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(last + interval()) => return,
            r = changes.changed() => if r.is_err() { return },
        }
    }
}

/// True when changed key `k` is one of the names, a parent of one, or a name below one (all
/// reversed).
fn touches(names: &BTreeSet<String>, k: &str) -> bool {
    if names.contains(k) {
        return true;
    }
    // A name below k: names in (k., k/).
    let lo = format!("{k}.");
    let hi = format!("{k}/");
    if names.range(lo..hi).next().is_some() {
        return true;
    }
    // k below a name: some proper prefix of k at a label boundary is a name.
    let mut s: &str = k;
    while let Some(i) = s.rfind('.') {
        s = &s[..i];
        if names.contains(s) {
            return true;
        }
    }
    false
}

/// The lists directory.
pub fn dir(data_dir: &Path) -> PathBuf {
    data_dir.join("lists")
}

/// Starts the lists runtime: the debounce, the configuration watch, and a rebuild of every list.
pub async fn start(state: &SharedState) -> Result<()> {
    let weak: Weak<AppState> = Arc::downgrade(state);
    let d = Debouncer::with_max_wait(DEBOUNCE, DEBOUNCE.saturating_mul(6), move |key: String| {
        let Some(st) = weak.upgrade() else { return };
        submit(&st, &key);
    });
    #[expect(clippy::let_underscore_must_use, reason = "OnceLock: first setter wins")]
    let _ = state.lists.debounce.set(d);
    let lists_dir = dir(&state.data_dir);
    crate::util::ensure_dir(&lists_dir.join("profiles"))?;
    // At start, rebuild every list once (fills the name sets).
    let model = state.config.model().await?;
    for id in model.bundles.keys() {
        submit(state, &format!("bundle:{id}"));
    }
    for p in model.profiles.keys() {
        submit(state, &format!("profile:{p}"));
    }
    for p in stale_profile_lists(state, &model).await {
        submit(state, &format!("profile:{p}"));
    }
    remember_digests(state, &model);
    let bundle_names = |model: &Model| -> HashMap<String, String> {
        let named = model.bundles.values().map(|b| (b.id.clone(), b.name.clone()));
        named.collect()
    };
    let mut names = bundle_names(&model);
    let st = state.clone();
    tokio::spawn(async move {
        let mut rx = st.config.subscribe();
        loop {
            tokio::select! {
                _ = st.shutdown.cancelled() => return,
                r = rx.changed() => if r.is_err() { return },
            }
            let Ok(model) = st.config.model().await else {
                continue;
            };
            for p in changed_profiles(&st, &model) {
                st.lists.trigger(format!("profile:{p}"));
            }
            for p in stale_profile_lists(&st, &model).await {
                st.lists.trigger(format!("profile:{p}"));
            }
            // Deleted bundles' lists go; bundles whose browser selection changed rebuild with
            // their build.
            for id in stale_bundle_lists(&st, &model).await {
                st.lists.trigger(format!("bundle:{id}"));
            }
            // A list's title has its bundle's name.
            let now = bundle_names(&model);
            for (id, name) in &now {
                if names.get(id).is_some_and(|before| before != name) {
                    st.lists.trigger(format!("bundle:{id}"));
                }
            }
            names = now;
        }
    });
    Ok(())
}

/// A digest of what a profile's lists depend on in the configuration.
fn profile_digest(model: &Model, p: &ProfileDef) -> String {
    let zones: Vec<Option<String>> = p
        .edge
        .forward_zones
        .iter()
        .map(|z| model.forward_zones.get(z).map(|d| d.zone.clone()))
        .collect();
    // Each bundle's action and members with the rule types it takes from each: a member that
    // stops (or starts) giving `browser` rules changes the lists (bundles.md §8 Builds).
    type Members = Vec<(String, Vec<&'static str>)>;
    let bundles: Vec<Option<(String, Members)>> = p
        .edge
        .allow
        .iter()
        .chain(p.edge.block.iter())
        .map(|b| {
            model.bundles.get(b).map(|d| {
                let spec = Spec::of(d, model);
                (
                    d.purpose.as_str().to_string(),
                    spec.members
                        .iter()
                        .map(|m| (m.feed.clone(), m.types.iter().map(|t| t.as_str()).collect()))
                        .collect(),
                )
            })
        })
        .collect();
    let v = json!({
        "name": p.name, "allow": p.edge.allow, "block": p.edge.block,
        "trial": p.trial_bundles, "zones": zones, "bundles": bundles,
    });
    picket_api::ids::object_id(&picket_api::ids::canonical_json(&v))
}

fn remember_digests(state: &SharedState, model: &Model) {
    if let Ok(mut m) = state.lists.profile_digests.lock() {
        *m = model
            .profiles
            .values()
            .map(|p| (p.id.clone(), profile_digest(model, p)))
            .collect();
    }
}

/// Profiles whose list inputs changed (or that were added or deleted) since the last look.
fn changed_profiles(state: &SharedState, model: &Model) -> Vec<String> {
    let Ok(mut m) = state.lists.profile_digests.lock() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let now: HashMap<String, String> = model
        .profiles
        .values()
        .map(|p| (p.id.clone(), profile_digest(model, p)))
        .collect();
    for (id, d) in &now {
        if m.get(id) != Some(d) {
            out.push(id.clone());
        }
    }
    for id in m.keys() {
        if !now.contains_key(id) {
            out.push(id.clone());
        }
    }
    *m = now;
    out
}

/// The profiles of `untracked` with a published list. All of them if that can't be read: a list built
/// for nothing costs less than one that stays out of date.
fn published_of(mut untracked: Vec<String>, published: anyhow::Result<HashSet<String>>) -> Vec<String> {
    match published {
        Ok(published) => untracked.retain(|p| published.contains(p)),
        Err(e) => {
            tracing::warn!(error = %format!("{e:#}"), "cannot read which profiles have a browser list; building all that may have changed");
        }
    }
    untracked
}

/// Profiles that currently have a published pruned browser list in storage.
async fn published_profile_lists(state: &SharedState) -> anyhow::Result<HashSet<String>> {
    state
        .db
        .read(|c| {
            let mut st =
                c.prepare("SELECT DISTINCT target FROM browser_lists WHERE kind = 'not_covered_by_dns'")?;
            let v = st
                .query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<HashSet<String>>>()?;
            Ok::<_, anyhow::Error>(v)
        })
        .await
}

/// Profile lists whose profile no longer exists in configuration.
async fn stale_profile_lists(state: &SharedState, model: &Model) -> Vec<String> {
    let rows: Vec<String> = state
        .db
        .read(|c| {
            let mut st = c.prepare(
                "SELECT DISTINCT target FROM browser_lists WHERE kind IN ('not_covered_by_dns', 'all')",
            )?;
            let v = st
                .query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<String>>>()?;
            Ok::<_, anyhow::Error>(v)
        })
        .await
        .unwrap_or_default();
    rows.into_iter()
        .filter(|p| !model.profiles.contains_key(p))
        .collect()
}

/// Bundle lists whose bundle is gone or no longer takes `browser` rules.
async fn stale_bundle_lists(state: &SharedState, model: &Model) -> Vec<String> {
    let rows: Vec<String> = state
        .db
        .read(|c| {
            let mut st = c.prepare("SELECT target FROM browser_lists WHERE kind = 'bundle'")?;
            let v = st
                .query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<String>>>()?;
            Ok::<_, anyhow::Error>(v)
        })
        .await
        .unwrap_or_default();
    rows.into_iter()
        .filter(|b| {
            model
                .bundles
                .get(b)
                .is_none_or(|d| !Spec::of(d, model).has_browser_list())
        })
        .collect()
}

/// Queues the job for `key` (`bundle:<id>` or `profile:<id>`).
fn submit(state: &SharedState, key: &str) {
    state
        .scheduler
        .heavy
        .submit(Priority::P0, Box::new(ListJob::new(state.clone(), key)));
}

/// `browser` rows one step of a list job reads (core.md §3: bounded steps).
pub const LIST_ROWS_PER_STEP: usize = 50_000;

/// A list's `browser` rules read a page per step, each bundle at its feeds' runs when the job
/// started, in bundle order: member position, line, text. Each page is sorted and merged into its
/// feed's rules so far in linear time (no step sorts a whole feed). Profile builds also stream an
/// unambiguous BLAKE3 fingerprint of browser-relevant membership and ordered rule texts (excluding
/// feed run ids and absolute line numbers) so DNS-only rebuilds can skip regenerating the full
/// list.
struct SourceRead {
    specs: Vec<(Spec, Runs, Vec<usize>)>,
    si: usize,
    mi: usize,
    cursor: Option<crate::entries::KeyCursor>,
    feed: Vec<(i64, String)>,
    out: Vec<Vec<Source>>,
    total: usize,
    entries: Entries,
    hasher: Option<blake3::Hasher>,
    /// Keep the feeds readable at the bundles' runs while they are read.
    _pins: Vec<crate::entries::Pin>,
}

type Runs = crate::compiler::spec::Runs;

fn hash_str(h: &mut blake3::Hasher, s: &str) {
    h.update(&(s.len() as u64).to_le_bytes());
    h.update(s.as_bytes());
}

fn hash_specs(h: &mut blake3::Hasher, specs: &[Spec]) {
    h.update(&(specs.len() as u64).to_le_bytes());
    for s in specs {
        hash_str(h, &s.id);
        hash_str(h, s.purpose.as_str());
        let mut members: Vec<&crate::compiler::spec::Member> = s
            .members
            .iter()
            .filter(|m| m.takes(picket_rules::RuleType::Browser))
            .collect();
        members.sort_by_key(|m| m.position);
        h.update(&(members.len() as u64).to_le_bytes());
        for m in members {
            hash_str(h, &m.feed);
        }
    }
}

impl SourceRead {
    fn new(entries: &Entries, specs: &[Spec]) -> SourceRead {
        Self::build(entries, specs, None)
    }

    fn new_profile(
        entries: &Entries,
        profile: &ProfileDef,
        allow_specs: &[Spec],
        block_specs: &[Spec],
    ) -> SourceRead {
        let mut h = blake3::Hasher::new();
        // Bump this version tag whenever full-list rendering or rule conversion output changes.
        hash_str(&mut h, "profile-full-v4");
        hash_str(&mut h, &profile.id);
        hash_str(&mut h, &profile.name);
        hash_specs(&mut h, allow_specs);
        hash_specs(&mut h, block_specs);
        let all: Vec<Spec> = allow_specs.iter().chain(block_specs.iter()).cloned().collect();
        Self::build(entries, &all, Some(h))
    }

    fn build(entries: &Entries, specs: &[Spec], hasher: Option<blake3::Hasher>) -> SourceRead {
        let mut v = Vec::new();
        let mut pins = Vec::new();
        for s in specs {
            let crate::entries::Snapshot { runs, pin, .. } = spec::snapshot(entries, s);
            pins.push(pin);
            let mut members: Vec<usize> = (0..s.members.len())
                .filter(|i| s.members[*i].takes(picket_rules::RuleType::Browser))
                .collect();
            members.sort_by_key(|i| s.members[*i].position);
            v.push((s.clone(), runs, members));
        }
        SourceRead {
            out: vec![Vec::new(); v.len()],
            specs: v,
            si: 0,
            mi: 0,
            cursor: None,
            feed: Vec::new(),
            total: 0,
            entries: entries.clone(),
            hasher,
            _pins: pins,
        }
    }

    fn input_blake3(&self) -> Option<String> {
        self.hasher.as_ref().map(|h| h.finalize().to_hex().to_string())
    }

    /// One page; `true` when every bundle is read.
    fn step(&mut self, c: &Connection) -> Result<bool> {
        let Some((spec, runs, members)) = self.specs.get(self.si) else {
            return Ok(true);
        };
        let Some(m) = members.get(self.mi).map(|i| &spec.members[*i]) else {
            self.si += 1;
            self.mi = 0;
            return Ok(self.si >= self.specs.len());
        };
        let run = runs.get(&m.feed).copied().unwrap_or(0);
        let ignored = match m.downloaded {
            true => crate::compiler::ignore::at(&self.entries, &spec.ignores, runs)?,
            false => Arc::default(),
        };
        let read = self.entries.open(c).feed_keys(
            (&m.feed, run),
            picket_rules::RuleType::Browser,
            None,
            crate::entries::KeyFilter::All,
            self.cursor.as_ref(),
            LIST_ROWS_PER_STEP,
        )?;
        let last = read.next.is_none();
        self.cursor = read.next;
        let mut page: Vec<(i64, String)> = read
            .entries
            .into_iter()
            .filter(|e| !ignored.has_browser(&e.key))
            .map(|e| (e.line_no.unwrap_or(0), e.key))
            .collect();
        let n = page.len();
        self.total += n;
        if self.total > MAX_RULES {
            anyhow::bail!("bundle {} has more than {MAX_RULES} browser rules", spec.id);
        }
        page.sort();
        let old = std::mem::take(&mut self.feed);
        let mut merged = Vec::with_capacity(old.len() + page.len());
        let (mut a, mut b) = (old.into_iter().peekable(), page.into_iter().peekable());
        loop {
            let take_a = match (a.peek(), b.peek()) {
                (Some(x), Some(y)) => x <= y,
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (None, None) => break,
            };
            merged.extend(if take_a { a.next() } else { b.next() });
        }
        self.feed = merged;
        if last {
            let feed = std::mem::take(&mut self.feed);
            if let Some(h) = self.hasher.as_mut() {
                h.update(&[1u8]);
                hash_str(h, &spec.id);
                hash_str(h, &m.feed);
                h.update(&(feed.len() as u64).to_le_bytes());
                for (_, text) in &feed {
                    hash_str(h, text);
                }
            }
            let out = &mut self.out[self.si];
            let lines = feed.into_iter().filter(|(_, text)| !render::breaks_line(text));
            let (bundle, feed): (Arc<str>, Arc<str>) = (spec.id.as_str().into(), m.feed.as_str().into());
            out.extend(lines.map(|(_, text)| Source {
                bundle: bundle.clone(),
                feed: feed.clone(),
                text: text.into(),
            }));
            self.mi += 1;
        }
        Ok(false)
    }
}

/// Where a list job stands.
enum LPhase {
    Setup,
    /// Reading the bundles' rules (a bundle list: its own; a profile list: its allow bundles,
    /// then its block bundles).
    Read(Box<SourceRead>),
    /// A profile list: which bundles' patterns keep pruning off (one bundle per step).
    NoPrune {
        i: usize,
    },
    Bundle(Box<render::BundleListBuild>),
    Profile(Box<render::ProfileListBuild>),
    Done,
}

/// One list build (bundles.md §8 Builds), a heavy-lane P0 job in bounded steps (core.md §3):
/// set-up, a page of rules per step, the pruning check per bundle, the list built a bounded
/// amount of work per step ([`render::STEP_WORK`]), then the files.
pub struct ListJob {
    state: SharedState,
    key: String,
    phase: LPhase,
    model: Option<Arc<Model>>,
    /// A bundle list of an allow bundle (its rules written as exceptions).
    allow_list: bool,
    allow_specs: Vec<Spec>,
    block_specs: Vec<Spec>,
    /// Fingerprint of the browser-relevant inputs for a profile's full list.
    full_input_blake3: Option<String>,
    /// Whether this profile build needs both variants or only the DNS-pruned variant.
    profile_mode: render::ProfileBuildMode,
    /// A profile list's rules once read, until the pruning check is done: (allow, block).
    pending: Option<(Vec<Source>, Vec<Source>)>,
    dns: DnsCarry,
}

impl ListJob {
    pub fn new(state: SharedState, key: &str) -> Self {
        Self {
            state,
            key: key.to_string(),
            phase: LPhase::Setup,
            model: None,
            allow_list: false,
            allow_specs: Vec::new(),
            block_specs: Vec::new(),
            full_input_blake3: None,
            profile_mode: render::ProfileBuildMode::Both,
            pending: None,
            dns: DnsCarry::default(),
        }
    }

    /// Runs every step (the triggers queue the job; tests and callers that need the list now).
    pub async fn run(mut self) -> Result<()> {
        while self.run_step().await? == crate::scheduler::Step::More {}
        Ok(())
    }

    async fn run_step(&mut self) -> Result<crate::scheduler::Step> {
        use crate::scheduler::Step;
        let phase = std::mem::replace(&mut self.phase, LPhase::Done);
        self.phase = match phase {
            LPhase::Setup => {
                let key = self.key.clone();
                match key.split_once(':') {
                    Some(("bundle", b)) => self.setup_bundle(b).await?,
                    Some(("profile", p)) => self.setup_profile(p).await?,
                    _ => LPhase::Done,
                }
            }
            LPhase::Read(mut r) => {
                let (r2, done) = self
                    .state
                    .db
                    .read(move |c| {
                        let done = r.step(c)?;
                        Ok::<_, anyhow::Error>((r, done))
                    })
                    .await?;
                if done {
                    self.finish_read_phase(r2).await?
                } else {
                    LPhase::Read(r2)
                }
            }
            LPhase::NoPrune { i } => self.step_no_prune_phase(i).await?,
            LPhase::Bundle(mut b) => {
                if b.step(render::STEP_WORK) {
                    self.write_bundle(b.finish()).await?;
                    LPhase::Done
                } else {
                    LPhase::Bundle(b)
                }
            }
            LPhase::Profile(b) => self.step_profile_phase(b).await?,
            LPhase::Done => LPhase::Done,
        };
        Ok(if matches!(self.phase, LPhase::Done) {
            Step::Done
        } else {
            Step::More
        })
    }

    async fn finish_read_phase(&mut self, r2: Box<SourceRead>) -> Result<LPhase> {
        let input_blake3 = r2.input_blake3();
        let mut out = r2.out;
        if self.key.starts_with("bundle:") {
            return Ok(LPhase::Bundle(Box::new(render::BundleListBuild::new(
                self.allow_list,
                out.pop().unwrap_or_default(),
            ))));
        }
        let profile = self.key.trim_start_matches("profile:").to_string();
        let block: Vec<Source> = out
            .split_off(self.allow_specs.len())
            .into_iter()
            .flatten()
            .collect();
        let allow: Vec<Source> = out.into_iter().flatten().collect();
        if allow.is_empty() && block.is_empty() {
            self.remove_profile_lists(&profile).await?;
            return Ok(LPhase::Done);
        }
        self.full_input_blake3 = input_blake3.clone();
        let skip_full = match input_blake3.as_deref() {
            Some(fp) => self.can_skip_full(&profile, fp).await?,
            None => false,
        };
        self.profile_mode = if skip_full {
            render::ProfileBuildMode::PrunedOnly
        } else {
            render::ProfileBuildMode::Both
        };
        self.pending = Some((allow, block));
        Ok(LPhase::NoPrune { i: 0 })
    }

    async fn step_no_prune_phase(&mut self, i: usize) -> Result<LPhase> {
        let spec = self
            .allow_specs
            .iter()
            .chain(self.block_specs.iter())
            .nth(i)
            .cloned();
        match spec {
            Some(s) if !self.dns.no_prune => {
                let entries = self.state.entries.clone();
                let no = self
                    .state
                    .db
                    .read(move |c| prevents_pruning(c, &entries, &s))
                    .await?;
                self.dns.no_prune |= no;
                Ok(LPhase::NoPrune { i: i + 1 })
            }
            _ => {
                let (allow, block) = self.pending.take().unwrap_or_default();
                Ok(LPhase::Profile(Box::new(render::ProfileListBuild::with_mode(
                    allow,
                    block,
                    self.profile_mode,
                ))))
            }
        }
    }

    async fn step_profile_phase(&mut self, b: Box<render::ProfileListBuild>) -> Result<LPhase> {
        let carry = std::mem::take(&mut self.dns);
        let keys = self.state.keys.clone();
        let (b, carry, done) = self
            .state
            .db
            .read(move |c| {
                let mut b = b;
                let mut dns = DbDns::new(c, keys, carry);
                let done = b.step(&mut dns, render::STEP_WORK);
                Ok::<_, anyhow::Error>((b, dns.s, done))
            })
            .await?;
        self.dns = carry;
        if done {
            self.write_profile(b.finish()).await?;
            Ok(LPhase::Done)
        } else {
            Ok(LPhase::Profile(b))
        }
    }

    async fn setup_bundle(&mut self, bundle: &str) -> Result<LPhase> {
        let model = self.state.config.model().await?;
        let path = format!("lists/{bundle}.txt");
        let spec = model.bundles.get(bundle).map(|d| Spec::of(d, &model));
        let Some(spec) = spec.filter(Spec::has_browser_list) else {
            write_lists(
                &self.state,
                vec![],
                vec![],
                format!("bundle/{bundle}"),
                vec![path],
            )
            .await?;
            return Ok(LPhase::Done);
        };
        self.allow_list = spec.purpose == BundlePurpose::Allow;
        self.model = Some(Arc::new(model));
        let specs = vec![spec];
        let entries = self.state.entries.clone();
        let r = SourceRead::new(&entries, &specs);
        Ok(LPhase::Read(Box::new(r)))
    }

    async fn remove_profile_lists(&self, profile: &str) -> Result<()> {
        let pruned_path = format!("lists/profiles/{profile}.txt");
        let full_path = format!("lists/profiles/{profile}-all.txt");
        if let Ok(mut m) = self.state.lists.names.lock() {
            m.remove(profile);
        }
        if let Ok(mut m) = self.state.lists.verified_full.lock() {
            m.remove(profile);
        }
        if let Ok(mut m) = self.state.lists.last_dns.lock() {
            m.remove(profile);
        }
        write_lists(
            &self.state,
            vec![],
            vec![],
            format!("profile/{profile}"),
            vec![pruned_path, full_path],
        )
        .await?;
        Ok(())
    }

    async fn setup_profile(&mut self, profile: &str) -> Result<LPhase> {
        let model = self.state.config.model().await?;
        let Some(p) = model.profiles.get(profile).cloned() else {
            self.remove_profile_lists(profile).await?;
            return Ok(LPhase::Done);
        };
        let specs = |ids: &[String], action: BundlePurpose| -> Vec<Spec> {
            ids.iter()
                .filter(|b| !p.trial_bundles.contains(b))
                .filter_map(|b| model.bundles.get(b))
                .filter(|d| d.purpose == action)
                .map(|d| Spec::of(d, &model))
                .collect()
        };
        self.allow_specs = specs(&p.edge.allow, BundlePurpose::Allow);
        self.block_specs = specs(&p.edge.block, BundlePurpose::Block);
        let has_browser_sources = self
            .allow_specs
            .iter()
            .chain(self.block_specs.iter())
            .any(Spec::has_browser_list);
        if !has_browser_sources {
            self.remove_profile_lists(profile).await?;
            return Ok(LPhase::Done);
        }
        self.dns = DnsCarry {
            allow: self.allow_specs.iter().map(|s| s.id.clone()).collect(),
            block: self.block_specs.iter().map(|s| s.id.clone()).collect(),
            zones: p
                .edge
                .forward_zones
                .iter()
                .filter_map(|z| model.forward_zones.get(z).map(|d| d.zone.clone()))
                .collect(),
            ..DnsCarry::default()
        };
        self.model = Some(Arc::new(model));
        let entries = self.state.entries.clone();
        let r = SourceRead::new_profile(&entries, &p, &self.allow_specs, &self.block_specs);
        Ok(LPhase::Read(Box::new(r)))
    }

    /// Returns true when the profile's published full list (`<profile>-all.txt` and `.gz`)
    /// already matches `input_blake3` and both files are intact on disk.
    async fn can_skip_full(&self, profile: &str, input_blake3: &str) -> Result<bool> {
        use rusqlite::OptionalExtension;
        let full_path = format!("lists/profiles/{profile}-all.txt");
        let p = full_path.clone();
        let row: Option<(String, Option<String>)> = self
            .state
            .db
            .read(move |c| {
                c.query_row(
                    "SELECT blake3, input_blake3 FROM browser_lists WHERE path = ?1",
                    [&p],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(anyhow::Error::from)
            })
            .await?;
        let Some((want_blake3, stored_input)) = row else {
            return Ok(false);
        };
        if stored_input.as_deref() != Some(input_blake3) {
            return Ok(false);
        }
        let txt = self.state.data_dir.join(&full_path);
        let mut gzp = txt.clone().into_os_string();
        gzp.push(".gz");
        let gz = PathBuf::from(gzp);
        let cached = self
            .state
            .lists
            .verified_full
            .lock()
            .ok()
            .and_then(|m| m.get(profile).copied());
        let verified = tokio::task::spawn_blocking(move || -> Option<VerifiedFull> {
            if let Some(prev) = cached
                && current_stat(&txt, &gz) == Some(prev)
            {
                return Some(prev);
            }
            verify_full_files(&txt, &gz, &want_blake3)
        })
        .await?;
        match verified {
            Some(v) => {
                if let Ok(mut m) = self.state.lists.verified_full.lock() {
                    m.insert(profile.to_string(), v);
                }
                Ok(true)
            }
            None => {
                if let Ok(mut m) = self.state.lists.verified_full.lock() {
                    m.remove(profile);
                }
                Ok(false)
            }
        }
    }

    /// The name for a list's title, on one line.
    fn name(&self, kind: EntityKind, id: &str) -> String {
        let name = self
            .model
            .as_ref()
            .and_then(|m| crate::config::refs::name_of(m, kind, id));
        crate::util::sanitize_for_message(name.as_deref().unwrap_or(id), 256)
    }

    async fn write_bundle(&self, out: render::BundleList) -> Result<()> {
        let bundle = self.key.trim_start_matches("bundle:").to_string();
        let mut warnings: Vec<_> = out
            .warnings
            .iter()
            .map(|w| {
                (
                    format!(
                        "Bundle {}'s browser list: a rule of feed {} cancels rules of other feeds",
                        names::bundle(&bundle),
                        names::feed(&w.feed)
                    ),
                    None,
                    w.clone(),
                )
            })
            .collect();
        if out.more_warnings > 0 {
            let title = format!(
                "Bundle {}'s browser list has more warnings than the {} listed",
                names::bundle(&bundle),
                render::MAX_WARNINGS
            );
            warnings.push((title, None, more_warnings(&bundle)));
        }
        write_lists(
            &self.state,
            vec![Written {
                path: format!("lists/{bundle}.txt"),
                kind: "bundle",
                target: bundle.clone(),
                lines: out.lines,
                title: format!("Picket {}", self.name(EntityKind::Bundle, &bundle)),
                extra: json!({"dropped": out.dropped, "more_warnings": out.more_warnings}),
                input_blake3: None,
            }],
            warnings,
            format!("bundle/{bundle}"),
            vec![],
        )
        .await?;
        Ok(())
    }

    async fn write_profile(&self, out: render::ProfileLists) -> Result<()> {
        let profile = self.key.trim_start_matches("profile:").to_string();
        if self.profile_mode == render::ProfileBuildMode::Both && out.full.is_empty() {
            return self.remove_profile_lists(&profile).await;
        }
        // Names for DNS-change tracking (reversed, as keys; past the cap, every change).
        let tracked = Tracked::of(out.names.iter());
        if tracked == Tracked::All {
            tracing::info!(profile = %profile, limit = MAX_NAMES,
                "a profile's browser rules name too many hosts to track; every DNS change rebuilds its pruned list");
        }
        if let Ok(mut m) = self.state.lists.names.lock() {
            m.insert(profile.clone(), tracked);
        }
        let mut warnings: Vec<_> = out
            .warnings
            .iter()
            .map(|w| {
                let title = match w.kind {
                    "allow_defeated" => format!(
                        "Profile {}: an allow in bundle {} is defeated by DNS; allow the name in an allow bundle",
                        names::profile(&profile),
                        names::bundle(&w.bundle)
                    ),
                    _ => format!(
                        "Profile {}: an exception in bundle {} cancels rules of another block bundle",
                        names::profile(&profile),
                        names::bundle(&w.bundle)
                    ),
                };
                (title, Some(profile.clone()), w.clone())
            })
            .collect();
        if out.more_warnings > 0 {
            let title = format!(
                "Profile {}'s browser list has more warnings than the {} listed",
                names::profile(&profile),
                render::MAX_WARNINGS
            );
            warnings.push((title, Some(profile.clone()), more_warnings("")));
        }
        let extra = json!({"cancelled": out.cancelled, "dropped": out.dropped});
        let mut pruned_extra = extra.clone();
        if let Some(o) = pruned_extra.as_object_mut() {
            o.insert("dns_blocked".into(), json!(out.dns_blocked));
            // Some depend on DNS, for which the full list isn't written again.
            o.insert("more_warnings".into(), json!(out.more_warnings));
        }
        let name = self.name(EntityKind::Profile, &profile);
        let full_path = format!("lists/profiles/{profile}-all.txt");
        let mut to_write = vec![Written {
            path: format!("lists/profiles/{profile}.txt"),
            kind: "not_covered_by_dns",
            target: profile.clone(),
            lines: out.pruned,
            title: format!("Picket profile {name}"),
            extra: pruned_extra,
            input_blake3: None,
        }];
        if self.profile_mode == render::ProfileBuildMode::Both {
            // Invalidate cached full-list stat before touching disk so an interrupted write is
            // re-verified on the next build.
            if let Ok(mut m) = self.state.lists.verified_full.lock() {
                m.remove(&profile);
            }
            to_write.push(Written {
                path: full_path.clone(),
                kind: "all",
                target: profile.clone(),
                lines: out.full,
                title: format!("Picket profile {name} (all)"),
                extra,
                input_blake3: self.full_input_blake3.clone(),
            });
        }
        let written = write_lists(
            &self.state,
            to_write,
            warnings,
            format!("profile/{profile}"),
            vec![],
        )
        .await?;
        if self.profile_mode == render::ProfileBuildMode::Both
            && let Some(v) = written.get(&full_path).copied()
            && let Ok(mut m) = self.state.lists.verified_full.lock()
        {
            m.insert(profile, v);
        }
        Ok(())
    }
}

impl crate::scheduler::HeavyJob for ListJob {
    fn kind(&self) -> &str {
        "browser_list"
    }

    fn target(&self) -> &str {
        &self.key
    }

    fn step(&mut self) -> crate::scheduler::BoxFuture<'_, Result<crate::scheduler::Step>> {
        Box::pin(self.run_step())
    }

    /// A newer build of the same list reads everything again.
    fn supersedable(&self) -> bool {
        true
    }
}

/// True when bundle `s`'s patterns keep a profile list from pruning (bundles.md §8 condition 3:
/// any pattern in an allow bundle, an exception or `$dnsrewrite` pattern in a block bundle; core
/// doesn't analyse patterns, which only keeps rules).
fn prevents_pruning(c: &Connection, entries: &Entries, s: &Spec) -> Result<bool> {
    let crate::entries::Snapshot { runs, pin: _pin, .. } = spec::snapshot(entries, s);
    let view = crate::compiler::source::View::new(entries, s, &runs)?;
    let mut bad = 0u64;
    let src = view.entries().open(c);
    let mut carried = false;
    for feed in view.feeds() {
        src.special(feed, Special::Patterns, &mut |e| {
            carried = carried || view.row_of(e, &mut 0).is_some_and(|r| view.is_carried(&r));
            if carried {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        })?;
    }
    if carried {
        return Ok(true);
    }
    let Ok(pats) = view.patterns(c, view.pattern_cap(), &mut bad)? else {
        return Ok(true);
    };
    Ok(if s.purpose == BundlePurpose::Allow {
        !pats.is_empty()
    } else {
        pats.iter().any(|r| r.rule.is_exception() || r.rule.is_rewrite())
    })
}

fn file_stat(path: &Path) -> Option<(u64, Option<std::time::SystemTime>)> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() == 0 {
        return None;
    }
    Some((meta.len(), meta.modified().ok()))
}

fn current_stat(txt: &Path, gz: &Path) -> Option<VerifiedFull> {
    let (txt_len, txt_mtime) = file_stat(txt)?;
    let (gz_len, gz_mtime) = file_stat(gz)?;
    Some(VerifiedFull {
        txt_len,
        txt_mtime,
        gz_len,
        gz_mtime,
    })
}

fn stream_blake3(mut r: impl std::io::Read) -> std::io::Result<String> {
    let mut h = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().to_hex().to_string())
}

fn verify_full_files(txt: &Path, gz: &Path, want_blake3: &str) -> Option<VerifiedFull> {
    use std::io::Read;
    let before = current_stat(txt, gz)?;
    let txt_hash = std::fs::File::open(txt)
        .ok()
        .and_then(|f| stream_blake3(std::io::BufReader::new(f)).ok())?;
    if txt_hash != want_blake3 {
        return None;
    }
    let gz_file = std::fs::File::open(gz).ok()?;
    let mut dec = flate2::bufread::GzDecoder::new(std::io::BufReader::new(gz_file));
    let gz_hash = stream_blake3(&mut dec).ok()?;
    if gz_hash != want_blake3 {
        return None;
    }
    // Reject trailing garbage or appended gzip members after the verified member.
    let mut extra = [0u8; 1];
    if dec.into_inner().read(&mut extra).ok()? != 0 {
        return None;
    }
    let after = current_stat(txt, gz)?;
    (before == after).then_some(after)
}

/// What one written list records.
struct Written {
    path: String,
    kind: &'static str,
    target: String,
    lines: Vec<Arc<str>>,
    title: String,
    extra: serde_json::Value,
    input_blake3: Option<String>,
}

/// The warning that stands for a list's others past [`render::MAX_WARNINGS`]: of `bundle`'s list, or
/// of a profile's when empty. It gives no count, which the list's stats have, since an open alert
/// isn't written again.
fn more_warnings(bundle: &str) -> render::ListWarning {
    render::ListWarning {
        kind: "more_warnings",
        rule: String::new(),
        bundle: bundle.to_string(),
        feed: String::new(),
        detail: Vec::new(),
    }
}

/// Writes lists (text and gzip copy) and their rows, and applies their warnings: new ones raise
/// `bundle_guardrail`, the list's others resolve.
async fn write_lists(
    state: &SharedState,
    lists: Vec<Written>,
    warnings: Vec<(String, Option<String>, render::ListWarning)>,
    warning_scope: String,
    removed: Vec<String>,
) -> Result<HashMap<String, VerifiedFull>> {
    let at = state.clock.now();
    let dd = state.data_dir.clone();
    let mut rows = Vec::new();
    let mut written_stats = HashMap::new();
    for l in lists {
        let path = dd.join(&l.path);
        // Reading the old list, rendering, gzipping, hashing and writing are blocking work: off
        // the async workers, so a large list doesn't stall the runtime.
        let n_rules = l.lines.len();
        let (title, lines) = (l.title, l.lines);
        let (added, removed_n, b3, stat) =
            tokio::task::spawn_blocking(move || -> Result<(usize, usize, String, Option<VerifiedFull>)> {
                let previous = std::fs::read_to_string(&path).unwrap_or_default();
                let (added, removed_n) = render::changed(&previous, &lines);
                drop(previous);
                let bytes = render::text(&title, at, &lines).into_bytes();
                let gz = {
                    use std::io::Write;
                    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
                    e.write_all(&bytes)?;
                    e.finish()?
                };
                if let Some(parent) = path.parent() {
                    crate::util::ensure_dir(parent)?;
                }
                crate::util::write_atomic(&path, &bytes, 0o644)?;
                let mut gzp = path.clone().into_os_string();
                gzp.push(".gz");
                let gz_path = PathBuf::from(gzp);
                crate::util::write_atomic(&gz_path, &gz, 0o644)?;
                let stat = current_stat(&path, &gz_path);
                Ok((added, removed_n, picket_api::ids::object_id(&bytes), stat))
            })
            .await??;
        if let Some(s) = stat {
            written_stats.insert(l.path.clone(), s);
        }
        let mut stats = json!({"rules": n_rules, "added": added, "removed": removed_n});
        if let (Some(o), Some(e)) = (stats.as_object_mut(), l.extra.as_object()) {
            o.extend(e.clone());
        }
        rows.push((
            l.path,
            l.kind,
            l.target,
            b3,
            render::version(&at),
            stats.to_string(),
            l.input_blake3,
        ));
    }
    let alerts = state.alerts.clone();
    let now = crate::util::ts(&at);
    let removed_paths = removed.clone();
    let ch = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            for (path, kind, target, b3, version, stats, input_blake3) in &rows {
                tx.execute(
                    "INSERT INTO browser_lists(path, kind, target, blake3, written_at, version, stats_json, input_blake3)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                     ON CONFLICT(path) DO UPDATE SET kind = ?2, target = ?3, blake3 = ?4, written_at = ?5,
                       version = ?6, stats_json = ?7, input_blake3 = ?8",
                    params![path, kind, target, b3, now, version, stats, input_blake3],
                )?;
            }
            for p in &removed_paths {
                tx.execute("DELETE FROM browser_lists WHERE path = ?1", [p])?;
            }
            // Warnings: raise the new, resolve this list's others.
            let mut ch = Changes::default();
            let prefix = format!("bundle_guardrail:list:{warning_scope}:");
            let mut keep: BTreeSet<String> = BTreeSet::new();
            for (title, profile, w) in &warnings {
                let id = picket_api::ids::object_id(format!("{}|{}|{}", w.kind, w.rule, w.feed).as_bytes());
                let key = format!("{prefix}{}", &id[..16]);
                keep.insert(key.clone());
                // Open, or resolved by hand while its rule stays.
                if crate::alerts::Alerts::unsettled_in(&tx, &key)?.is_some() {
                    continue;
                }
                let mut spec = RaiseSpec::new(
                    "bundle_guardrail",
                    Severity::Warning,
                    key,
                    title.clone(),
                    json!({"warning": format!("browser_{}", w.kind), "rule": render::cut(&w.rule), "feed": w.feed,
                           "bundle": w.bundle, "profile": profile, "detail": w.detail}),
                );
                if !w.bundle.is_empty() {
                    spec = spec.bundle(w.bundle.clone());
                }
                alerts.raise_in(&tx, &spec, &mut ch)?;
            }
            let open: Vec<String> = {
                let mut st = tx.prepare(
                    "SELECT dedupe_key FROM alerts WHERE (state = 'open' OR resolved_by_hand = 1)
                       AND kind = 'bundle_guardrail' AND substr(dedupe_key, 1, length(?1)) = ?1",
                )?;
                st.query_map([&prefix], |r| r.get(0))?
                    .collect::<rusqlite::Result<_>>()?
            };
            for k in open {
                if !keep.contains(&k) {
                    alerts.resolve_in(&tx, &k, Some(&json!({"cleared": now})), &mut ch)?;
                }
            }
            tx.commit()?;
            alerts.committed(&ch);
            Ok::<_, anyhow::Error>(ch)
        })
        .await?;
    state.alerts.announce(ch);
    if !removed.is_empty() {
        // Unlinks are blocking calls too: off the async workers with the rest.
        tokio::task::spawn_blocking(move || {
            for p in removed {
                let path = dd.join(&p);
                #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
                let _ = std::fs::remove_file(&path);
                let mut gz = path.into_os_string();
                gz.push(".gz");
                #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
                let _ = std::fs::remove_file(gz);
            }
        })
        .await?;
    }
    Ok(written_stats)
}

/// Runs `job` in the heavy lane in one step and waits for its end: never next to one of core's own
/// list jobs, which may write the same files.
async fn run_in_lane(
    state: &SharedState,
    target: &str,
    job: impl Future<Output = Result<()>> + Send + 'static,
) -> Result<()> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    state
        .scheduler
        .heavy
        .submit_fn("list_now", target, Priority::P0, move || async move {
            tx.send(job.await)
                .map_err(|_| anyhow::anyhow!("nobody waits for the list"))
        });
    rx.await.context("the list's job was dropped")?
}

/// Writes (or removes) a bundle's list now (every step of its job).
pub async fn build_bundle_list(state: &SharedState, bundle: &str) -> Result<()> {
    let key = format!("bundle:{bundle}");
    run_in_lane(state, &key, ListJob::new(state.clone(), &key).run()).await
}

/// Writes (or removes) a profile's two lists now (every step of its job).
pub async fn build_profile_lists(state: &SharedState, profile: &str) -> Result<()> {
    let key = format!("profile:{profile}");
    run_in_lane(state, &key, ListJob::new(state.clone(), &key).run()).await
}

/// A name's verdict: the bundle blocking its whole scope, and the one blocking the name itself
/// with whether that block covers every subdomain.
type Verdict = (Option<String>, Option<(String, bool)>);

/// What a profile list's DNS oracle carries between the job's steps: the bundles, the forward
/// zones, whether patterns keep pruning off, and the verdicts so far.
#[derive(Default)]
struct DnsCarry {
    allow: Vec<String>,
    block: Vec<String>,
    zones: Vec<String>,
    no_prune: bool,
    cache: HashMap<String, Verdict>,
}

/// DNS-blocked names over the profile's bundles' compiled keys. Patterns aren't analysed: if an
/// allow bundle has any, or a block bundle an exception or `$dnsrewrite` pattern, nothing counts as
/// DNS-blocked: every rule stays and no allow is called defeated.
struct DbDns<'a> {
    c: &'a Connection,
    keys: Keys,
    s: DnsCarry,
    /// A read for the name being evaluated failed: what the bundles hold there is unknown.
    unknown: std::cell::Cell<bool>,
}

impl<'a> DbDns<'a> {
    fn new(c: &'a Connection, keys: Keys, s: DnsCarry) -> DbDns<'a> {
        DbDns {
            c,
            keys,
            s,
            unknown: std::cell::Cell::new(false),
        }
    }

    /// A key's flags in `bundle`'s head (none for a key it doesn't have; none, and the name's
    /// verdict unknown, for one it can't read).
    fn flags(&self, bundle: &str, key: &str) -> Flags {
        match self.keys.head(self.c, bundle).get(key) {
            Ok(s) => s.map_or(Flags::NONE, |s| {
                picket_bundle::Value::from_stored(s.value).flags()
            }),
            Err(e) => {
                tracing::debug!(bundle, error = %format!("{e:#}"), "a browser list cannot read a key set");
                self.unknown.set(true);
                Flags::NONE
            }
        }
    }

    /// True when a key below `key` in `bundle`'s head has a flag of `mask` (false, and the name's
    /// verdict unknown, when it can't be read).
    fn any_below(&self, bundle: &str, key: &str, mask: i64) -> bool {
        match self
            .keys
            .head(self.c, bundle)
            .any_below(key, mask.cast_unsigned())
        {
            Ok(b) => b,
            Err(e) => {
                tracing::debug!(bundle, error = %format!("{e:#}"), "a browser list cannot read a key set");
                self.unknown.set(true);
                false
            }
        }
    }

    /// Condition 1: the block bundle that blocks the name by flag level, and whether that block
    /// covers every subdomain (condition 2). Conditional rules aren't analysed: an allow bundle's at
    /// the name or a parent may let the name through, so it leaves no certain block.
    fn name_decision(&mut self, key: &str) -> Option<(String, bool)> {
        let parents: Vec<String> = {
            let mut v = Vec::new();
            let mut s: &str = key;
            while let Some(i) = s.rfind('.') {
                s = &s[..i];
                v.push(s.to_string());
            }
            v
        };
        // An allow-bundle key at the name (any flags) or above it with a subdomain flag or a
        // conditional rule.
        for a in &self.s.allow {
            if !self.flags(a, key).and(Flags::ALL_LEVELS).is_empty()
                || self.flags(a, key).contains(Flags::HAS_RICH)
            {
                return None;
            }
            if parents.iter().any(|p| {
                let f = self.flags(a, p);
                !f.subs().is_empty() || f.contains(Flags::HAS_RICH)
            }) {
                return None;
            }
        }
        for b in &self.s.block {
            let at = self.flags(b, key);
            let up = parents
                .iter()
                .fold(Flags::NONE, |acc, p| acc.union(self.flags(b, p)));
            match decide_keys(at, up) {
                Some(d) if !d.level.is_allow() => return Some((b.clone(), d.covers_subdomains)),
                Some(_) | None => continue,
            }
        }
        None
    }

    /// Whether a generic name below `key` resolves to a block (condition 2 below the name): in
    /// the first block bundle that decides it, from the subdomain flags at the name and its
    /// parents, by flag level. An allow-level subdomain flag at the name (`@@*.tracker.example^`
    /// beside `||tracker.example^`) lets every subdomain resolve.
    fn subdomains_blocked(&self, key: &str, parents: &[String]) -> bool {
        for b in &self.s.block {
            let up = parents
                .iter()
                .fold(self.flags(b, key), |acc, p| acc.union(self.flags(b, p)));
            match decide_keys(Flags::NONE, up) {
                Some(d) => return !d.level.is_allow(),
                None => continue,
            }
        }
        false
    }

    fn evaluate(&mut self, name: &str) -> Verdict {
        if let Some(r) = self.s.cache.get(name) {
            return r.clone();
        }
        // A damaged key set (decision 0060 §8) may have no files (a start found them so), or
        // files that fail a read: a key it held reads as absent, or not at all. What DNS
        // answers for a name is then unknown, and a name not known to be blocked is not: no rule
        // is pruned and no allow is called defeated on it, until the full build that ends the
        // mark rebuilds the lists.
        if self
            .s
            .allow
            .iter()
            .chain(self.s.block.iter())
            .any(|b| self.keys.damage(b).is_some())
        {
            return (None, None);
        }
        // Patterns may let any name through, so no name is known to be blocked.
        if self.s.no_prune {
            return (None, None);
        }
        self.unknown.set(false);
        // A browser never asks DNS for an IP host (`||1.2.3.4^`, `1.2.3.4##.ad`), whatever key
        // its address folds into: it is never DNS-blocked (bundles.md §8, a rule goes only when
        // DNS blocks its whole scope).
        if is_ip_host(name) {
            return (None, None);
        }
        let Ok(rn) = RuleName::parse_kept(name) else {
            return (None, None);
        };
        let key = rn.reversed();
        let decision = self.name_decision(&key);
        let scope = (|| {
            let (b, covers) = decision.clone()?;
            if !covers {
                return None;
            }
            let parents: Vec<String> = {
                let mut v = Vec::new();
                let mut s: &str = &key;
                while let Some(i) = s.rfind('.') {
                    s = &s[..i];
                    v.push(s.to_string());
                }
                v
            };
            if !self.subdomains_blocked(&key, &parents) {
                return None;
            }
            // Condition 4: no forward zone is the name, a parent, or below it.
            if self.s.zones.iter().any(|z| {
                let z = z.trim_end_matches('.').to_ascii_lowercase();
                z == name || name.ends_with(&format!(".{z}")) || z.ends_with(&format!(".{name}"))
            }) {
                return None;
            }
            // Condition 3: nothing in the scope can resolve.
            let all: Vec<String> = self.s.allow.iter().chain(self.s.block.iter()).cloned().collect();
            for a in &self.s.allow {
                if self.any_below(a, &key, 0xffff) {
                    return None;
                }
            }
            for bb in &self.s.block {
                if self.any_below(bb, &key, i64::from(Flags::ALL_ALLOW.bits())) {
                    return None;
                }
            }
            let mut s: &str = &key;
            loop {
                if all.iter().any(|x| self.flags(x, s).contains(Flags::HAS_RICH)) {
                    return None;
                }
                match s.rfind('.') {
                    Some(i) => s = &s[..i],
                    None => break,
                }
            }
            if all
                .iter()
                .any(|x| self.any_below(x, &key, i64::from(Flags::HAS_RICH.bits())))
            {
                return None;
            }
            Some(b)
        })();
        if self.unknown.get() {
            return (None, None);
        }
        let r = (scope, decision);
        if self.s.cache.len() < MAX_NAMES {
            self.s.cache.insert(name.to_string(), r.clone());
        }
        r
    }
}

/// True when a browser takes `host` as an IP address and never resolves it: an IPv4 or IPv6
/// literal, or a name ending in a number (WHATWG URL host parsing reads `1.2.3`, `10.0x1` and
/// `example.123` as IPv4 or refuses them).
fn is_ip_host(host: &str) -> bool {
    let h = host.strip_suffix('.').unwrap_or(host);
    if h.starts_with('[') || h.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    let last = h.rsplit('.').next().unwrap_or("");
    let hex = last.get(..2).is_some_and(|p| p.eq_ignore_ascii_case("0x"))
        && last.bytes().skip(2).all(|b| b.is_ascii_hexdigit());
    !last.is_empty() && (last.bytes().all(|b| b.is_ascii_digit()) || hex)
}

impl DnsOracle for DbDns<'_> {
    fn scope_blocked(&mut self, name: &str) -> Option<String> {
        self.evaluate(name).0
    }
    fn name_blocked(&mut self, name: &str) -> Option<String> {
        self.evaluate(name).1.map(|(b, _)| b)
    }
}

/// Every served list's row (UI).
#[derive(Clone, Debug, serde::Serialize, schemars::JsonSchema)]
pub struct ListView {
    /// The URL path (`/lists/…`).
    pub url: String,
    /// `bundle`, `not_covered_by_dns` or `all`.
    pub kind: String,
    pub target: String,
    pub blake3: String,
    pub written_at: String,
    pub version: String,
    pub stats: Option<serde_json::Value>,
}

/// Every served list.
pub async fn views(state: &SharedState) -> Result<Vec<ListView>> {
    state
        .db
        .read(|c| {
            let mut st = c.prepare(
                "SELECT path, kind, target, blake3, written_at, version, stats_json FROM browser_lists ORDER BY path",
            )?;
            let v = st
                .query_map([], |r| {
                    Ok(ListView {
                        url: format!("/{}", r.get::<_, String>(0)?),
                        kind: r.get(1)?,
                        target: r.get(2)?,
                        blake3: r.get(3)?,
                        written_at: r.get(4)?,
                        version: r.get(5)?,
                        stats: r.get::<_, Option<String>>(6)?.and_then(|s| serde_json::from_str(&s).ok()),
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, anyhow::Error>(v)
        })
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Not knowing which lists are published, all that may have changed are built.
    #[test]
    fn a_failed_read_of_the_published_lists_builds_every_candidate() {
        let candidates = || vec!["a".to_owned(), "b".to_owned()];
        let published = HashSet::from(["b".to_owned(), "c".to_owned()]);
        assert_eq!(published_of(candidates(), Ok(published)), ["b"]);
        assert_eq!(
            published_of(candidates(), Err(anyhow::anyhow!("disk I/O error"))),
            candidates()
        );
    }

    #[test]
    fn ip_hosts_are_never_resolved() {
        for h in [
            "1.2.3.4",
            "1.2.3.4.",
            "[2001:db8::1]",
            "1.2.3",
            "10.0x1f",
            "example.123",
            "a.0x",
        ] {
            assert!(is_ip_host(h), "{h}");
        }
        for h in [
            "example.com",
            "1.2.3.example",
            "0xexample.com",
            "x123.example",
            "example.x123",
        ] {
            assert!(!is_ip_host(h), "{h}");
        }
    }

    /// A shorter interval moves a wait that already runs; an unrelated change doesn't.
    #[tokio::test(start_paused = true)]
    async fn a_waiting_rebuild_follows_the_interval() {
        let secs = std::cell::Cell::new(7 * 86_400);
        let (tx, rx) = tokio::sync::watch::channel(0u64);
        let last = tokio::time::Instant::now();
        tokio::join!(
            interval_passed(last, || Duration::from_secs(secs.get()), rx),
            async {
                tokio::time::advance(Duration::from_secs(10)).await;
                tx.send_replace(1);
                tokio::time::advance(Duration::from_secs(10)).await;
                secs.set(60);
                tx.send_replace(2);
            }
        );
        assert_eq!(last.elapsed().as_secs(), 60);
    }

    /// A name kept as written is tracked, so a rule left out for it comes back when its block goes.
    #[test]
    fn a_name_kept_as_written_is_tracked() {
        let name = "xn--2022kirazhesapavantajlari-1p5o.example".to_string();
        let t = Tracked::of([&name]);
        assert!(t.touched_by(&picket_rules::name::reverse_dotted(&name)));
        assert!(!t.touched_by("example.other"));
    }

    /// Past the cap, every DNS change counts (review round 2, CR4): a rule for a host past it
    /// is never left pruned after its block goes.
    #[test]
    fn tracking_past_the_cap_takes_every_change() {
        let names: Vec<String> = (0..=MAX_NAMES).map(|i| format!("h{i}.example")).collect();
        let t = Tracked::of(names.iter());
        assert_eq!(t, Tracked::All);
        assert!(t.touched_by("org.unrelated"));
        let t = Tracked::of(names[..10].iter());
        assert!(matches!(&t, Tracked::Names(n) if n.len() == 10));
        assert!(t.touched_by("example.h3") && !t.touched_by("org.unrelated"));
    }

    #[test]
    fn dns_change_tracking_by_name() {
        let names: BTreeSet<String> = ["com.example.ads".to_string()].into();
        assert!(touches(&names, "com.example.ads"), "the name");
        assert!(touches(&names, "com.example"), "a parent");
        assert!(touches(&names, "com.example.ads.x"), "below it");
        assert!(!touches(&names, "com.example.adsx"));
        assert!(!touches(&names, "org.example"));
    }
}
