//! `allows.json` (edge.md §2, §12): the active temporary allows, each DNS allow with the profile
//! of its block. This store persists them, lists them, commits the bypass API's changes in one
//! write ([`AllowsStore::commit`]), ends them (revoked by core or the CLI, expired) and logs each
//! change as an `allow` record (`security` class). The rules (limits, governing profiles,
//! firewall entries) are [`crate::bypass`]'s.
//!
//! What ends an allow, the re-checks' changes (shortenings, an IP allow expanded to a device's new
//! address) and an IP allow losing an address that moved to another device take effect even when
//! the file can't be written ([`AllowsStore::end`], [`AllowsStore::commit_held`]): the memory then
//! stays authoritative (the query path, the firewall and later revocations follow it) and the write
//! is retried in the background, 1 s doubling to 1 min, until the file holds it
//! ([`AllowsStore::spawn_flush`]). Until then the file is moved aside, so that a restart brings back
//! nothing that ended; one that can't be moved either is [`AllowsStore::stale`]. A start without the
//! file, but with one moved aside, doesn't know what allows there were ([`AllowsStore::unknown`]).
//!
//! What an IP allow opened in the firewall can outlive it: the edge may stop before the helper has
//! closed it. So the file keeps the entries that no allow lists any more ([`AllowsFile::closing`])
//! until a reconcile finds them gone ([`AllowsStore::settle`]). A start takes none of them for an entry
//! of a DNS answer.

use std::collections::HashSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Result, anyhow};
use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};

use picket_api::logs::{AllowAction, AllowKind, AllowRecord, LogRecord};
use picket_api::time::Timestamp;

use crate::fsutil::{self, WriteOpts};
use crate::logs::{LogProducer, placeholder_header};
use std::sync::PoisonError;

/// Persistence file size ceiling for `allows.json` (32 MiB covers `MAX_ALLOWS` active entries
/// while keeping reads bounded). Enforced both on load and before every atomic write so a busy
/// device can never persist a file that would fail to reload after restart.
pub const MAX_FILE: u64 = 32 << 20;
/// Shared Edge capacity across all devices (bounded total).
pub const MAX_ALLOWS: usize = 50_000;
/// First and largest wait before writing a file that lags the memory again (policy choice).
const FLUSH_FIRST: Duration = Duration::from_secs(1);
const FLUSH_MAX: Duration = Duration::from_secs(60);

/// Returned when serialising `allows.json` would exceed [`MAX_FILE`].
#[derive(Debug)]
pub struct PersistenceLimitError {
    pub bytes: usize,
    pub max: u64,
}

impl std::fmt::Display for PersistenceLimitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "allow store exceeds persistence limit ({} > {} bytes)",
            self.bytes, self.max
        )
    }
}

impl std::error::Error for PersistenceLimitError {}

/// True when `err` indicates `allows.json` reached the [`MAX_FILE`] persistence size cap.
pub fn is_persistence_limit(err: &anyhow::Error) -> bool {
    err.downcast_ref::<PersistenceLimitError>().is_some()
}

/// A firewall entry of an IP allow: the device's address and the destination.
pub type Pair = (IpAddr, IpAddr);

/// What an allow of `device` opened. On another network another device may have the same address.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Closing {
    /// As the allow has it; empty where it isn't known.
    pub device: Arc<str>,
    pub src: IpAddr,
    pub dst: IpAddr,
}

fn opened(allows: &[StoredAllow]) -> impl Iterator<Item = Closing> + '_ {
    allows.iter().filter(|a| a.kind == AllowKind::Ip).flat_map(|a| {
        let device: Arc<str> = a.device.as_str().into();
        let keys = crate::bypass::allow_keys(a).into_iter();
        keys.filter_map(move |k| {
            Some(Closing {
                device: Arc::clone(&device),
                src: k.src?,
                dst: k.dst,
            })
        })
    })
}

/// The file's shape.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AllowsFile {
    pub version: u32,
    pub allows: Vec<StoredAllow>,
    /// What allows opened that none of the same device lists any more, until the firewall no longer holds
    /// it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub closing: Vec<Closing>,
    /// Any device's entry in the firewall may be one of `closing`: the allows weren't known, or there
    /// are more than [`MAX_ALLOWS`].
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub unknown: bool,
    /// Fields this release doesn't know, kept (README §2 Compatibility).
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

/// One active temporary allow.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredAllow {
    pub allow_id: String,
    pub kind: AllowKind,
    /// The device: its MAC, else its address.
    pub device: String,
    /// The device's name in logs (client name, else MAC), if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    /// The source address that created it.
    pub source_addr: String,
    /// The blocked name (log text) or the IP.
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subdomains: Option<bool>,
    /// DNS allows: the block it lifts and that block's profile, time and TTL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(
        default,
        with = "picket_api::time::micros_opt",
        skip_serializing_if = "Option::is_none"
    )]
    pub block_time: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_ttl: Option<u32>,
    /// IP allows: the device addresses the firewall pair was expanded across.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<String>,
    /// When it was made, or its end last moved.
    #[serde(with = "picket_api::time::micros")]
    pub created_at: Timestamp,
    #[serde(with = "picket_api::time::micros")]
    pub expires_at: Timestamp,
    /// Fields this release doesn't know, kept (README §2 Compatibility).
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

/// How far ahead of the clock an allow may be dated and still stand.
const MAX_AHEAD: jiff::SignedDuration = jiff::SignedDuration::from_secs(60);

impl StoredAllow {
    /// Ends it at `end`, as judged at `now`. One dated ahead of `now` keeps its date.
    pub fn shorten(&mut self, end: Timestamp, now: Timestamp) {
        self.expires_at = end;
        self.created_at = self.created_at.max(now);
    }

    /// [`over`].
    pub fn over(&self, now: Timestamp) -> bool {
        over(self.created_at, self.expires_at, now)
    }
}

/// Whether an allow is over at `now`, by the synchronised clock: its end has passed, or it was made
/// while the clock was ahead. How much of the latter is left can't be told, so it ends early
/// rather than days late.
pub fn over(created_at: Timestamp, expires_at: Timestamp, now: Timestamp) -> bool {
    expires_at <= now || created_at > picket_api::time::saturating_add(now, MAX_AHEAD)
}

impl AllowsFile {
    /// No more than [`MAX_ALLOWS`] entries to close.
    fn bound(mut self) -> Self {
        if self.closing.len() > MAX_ALLOWS {
            self.closing = Vec::new();
            self.unknown = true;
        }
        self
    }
}

/// Where an `allows.json` goes that must not be read again.
fn aside(path: &Path) -> PathBuf {
    path.with_extension("json.bad")
}

/// The live store.
pub struct AllowsStore {
    path: PathBuf,
    current: ArcSwap<AllowsFile>,
    write: Mutex<()>,
    logs: LogProducer,
    /// The file lags the memory (a held commit's write failed); changed under `write`.
    dirty: AtomicBool,
    /// The file that lags is still there: it couldn't be moved aside either, or the start couldn't
    /// read it. A restart would read it.
    stale: AtomicBool,
    /// A [`Self::spawn_flush`] task runs.
    flushing: AtomicBool,
    /// A [`Self::spawn_settle`] task runs.
    settling: AtomicBool,
}

impl AllowsStore {
    /// Loads `allows.json`. A missing or unreadable file starts empty (core's revoke list is still
    /// acknowledged, edge.md §12), with a journal line for the unreadable case. One that doesn't
    /// parse is moved aside to `allows.json.bad` for inspection rather than overwritten. One that is
    /// still there is stale until it is written again ([`Self::spawn_flush`]): the next start may read
    /// it, with allows that ended meanwhile.
    pub fn load(path: &Path, logs: LogProducer) -> Arc<Self> {
        let mut stale = false;
        let unknown = |unknown| AllowsFile {
            unknown,
            ..AllowsFile::default()
        };
        let file = match fsutil::read_again(|| fsutil::read_bounded(path, MAX_FILE)) {
            Ok(b) => serde_json::from_slice::<AllowsFile>(&b).unwrap_or_else(|e| {
                let aside = aside(path);
                tracing::warn!(
                    "{} isn't valid, moving it to {} and starting with no allows: {}",
                    path.display(),
                    aside.display(),
                    crate::diag::cap(e)
                );
                if let Err(e) = std::fs::rename(path, &aside) {
                    tracing::warn!("can't move {} aside: {}", path.display(), crate::diag::cap(e));
                    stale = true;
                }
                unknown(true)
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                unknown(std::fs::symlink_metadata(aside(path)).is_ok())
            }
            Err(e) => {
                stale = true;
                tracing::warn!(
                    "can't read {}, starting with no allows: {}",
                    path.display(),
                    crate::diag::cap(e)
                );
                unknown(true)
            }
        };
        Arc::new(Self {
            path: path.to_path_buf(),
            current: ArcSwap::from_pointee(file),
            write: Mutex::new(()),
            logs,
            dirty: AtomicBool::new(stale),
            stale: AtomicBool::new(stale),
            flushing: AtomicBool::new(false),
            settling: AtomicBool::new(false),
        })
    }

    pub fn list(&self) -> Vec<StoredAllow> {
        self.current.load().allows.clone()
    }

    /// The file as it stands, shared (the query path's temporary-allow index is rebuilt only when
    /// this changes: ladder step 1, edge.md §12).
    pub fn snapshot(&self) -> Arc<AllowsFile> {
        self.current.load_full()
    }

    /// Writes `f` (called under `write`). The file then holds everything the memory does.
    fn write_file(&self, f: &AllowsFile) -> Result<()> {
        let mut bytes = serde_json::to_vec(f)?;
        bytes.push(b'\n');
        if bytes.len() as u64 > MAX_FILE {
            return Err(anyhow::Error::new(PersistenceLimitError {
                bytes: bytes.len(),
                max: MAX_FILE,
            }));
        }
        fsutil::atomic_write(&self.path, &bytes, WriteOpts::mode(0o600))
            .map_err(|e| anyhow!("writing {}: {}", self.path.display(), crate::diag::cap(e)))?;
        self.dirty.store(false, Ordering::Release);
        self.stale.store(false, Ordering::Release);
        Ok(())
    }

    /// `f`, which replaces the current file, with what the firewall may still hold of the allows it
    /// ends or takes an address from.
    fn closing(&self, mut f: AllowsFile) -> AllowsFile {
        let cur = self.current.load();
        let mut listed: HashSet<Closing> = opened(&f.allows).collect();
        let before = cur.closing.iter().cloned().chain(opened(&cur.allows));
        f.closing = before.filter(|c| listed.insert(c.clone())).collect();
        f.bound()
    }

    /// Whether a restart may find a file: also if that can't be told.
    fn may_be_read_again(&self) -> bool {
        match std::fs::metadata(&self.path) {
            Ok(m) => m.is_file(),
            Err(e) => e.kind() != std::io::ErrorKind::NotFound,
        }
    }

    /// Notes that `pairs` are about to open for `device`, unless its allows list them: if it stops before
    /// one does, or that allow ends meanwhile, the next start still knows that no DNS answer opened
    /// them. After an error nothing may open. With `hold` a failed write is none while a restart
    /// would find no file, and so trust no entry; the note is then written later.
    pub fn note_opening(&self, device: &str, pairs: &[Pair], hold: bool) -> Result<()> {
        let _g = self.write.lock().unwrap_or_else(PoisonError::into_inner);
        let cur = self.current.load();
        let listed: HashSet<Closing> = opened(&cur.allows).filter(|c| *c.device == *device).collect();
        let device: Arc<str> = device.into();
        let opening = pairs.iter().map(|&(src, dst)| Closing {
            device: Arc::clone(&device),
            src,
            dst,
        });
        let opening: HashSet<Closing> = opening.filter(|c| !listed.contains(c)).collect();
        if opening.is_empty() {
            return Ok(());
        }
        // Also where one was noted before: a reconcile under way may have found it gone.
        let mut f = AllowsFile::clone(&cur);
        let noted = f.closing.len();
        f.closing.retain(|c| !opening.contains(c));
        let known = noted - f.closing.len() == opening.len() && !self.dirty();
        f.closing.extend(opening);
        f.version = 1;
        let f = f.bound();
        if known {
            self.current.store(Arc::new(f));
        } else if !hold {
            self.write_file(&f)?;
            self.current.store(Arc::new(f));
        } else if !self.hold(f) && self.stale() && self.may_be_read_again() {
            return Err(anyhow!(
                "{} can be neither written nor moved: no further address gets the allow",
                self.path.display()
            ));
        }
        Ok(())
    }

    fn save(&self, f: AllowsFile) -> Result<()> {
        let f = self.closing(f);
        self.write_file(&f)?;
        self.current.store(Arc::new(f));
        Ok(())
    }

    /// [`Self::write_file`] for what the memory holds either way. When it fails the old file is
    /// moved aside: it may hold more access than there is now.
    fn write_held(&self, f: &AllowsFile) -> Result<()> {
        self.write_file(f).inspect_err(|_| {
            let gone = match std::fs::rename(&self.path, aside(&self.path)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
                _ => self.path.parent().map_or(Ok(()), fsutil::fsync_dir),
            };
            self.stale.store(gone.is_err(), Ordering::Release);
            self.dirty.store(true, Ordering::Release);
        })
    }

    /// Publishes a held update under `write`, retaining it in memory if the file lags.
    fn save_held(&self, f: AllowsFile) -> bool {
        self.hold(self.closing(f))
    }

    fn hold(&self, f: AllowsFile) -> bool {
        let landed = self.write_held(&f).inspect_err(|e| {
            tracing::warn!(
                "{}; the change holds in memory and the write is retried",
                crate::diag::cap_chain(e)
            );
        });
        let landed = landed.is_ok();
        self.current.store(Arc::new(f));
        landed
    }

    /// Adds or replaces allows and ends others in one write, logging each: `upserts` with their
    /// action (`created` or `changed`), `ends` (by id; unknown ids ignored) with `end_action`, all
    /// with `via`. Returns the ended allows. Nothing changes when the write fails.
    pub fn commit(
        &self,
        upserts: &[(StoredAllow, AllowAction)],
        ends: &[String],
        end_action: AllowAction,
        via: &str,
    ) -> Result<Vec<StoredAllow>> {
        let ups: Vec<(&StoredAllow, Option<AllowAction>)> =
            upserts.iter().map(|(a, x)| (a, Some(*x))).collect();
        self.commit_inner(&ups, ends, end_action, via, false)
            .map(|(ended, _)| ended)
    }

    /// [`Self::commit`] for changes to held allows that take effect whether or not the file can
    /// be written (edge.md §12 re-checks; edge-firewall.md §1 an address that moved): when the
    /// write fails, the memory changes anyway and the records are logged; the file follows
    /// through [`Self::spawn_flush`]. An upsert whose action is `None` changes the allow without
    /// a record (its addresses, which `allow` records don't carry). Only allows the store still
    /// holds are replaced: one that ended meanwhile stays ended. Returns the ended allows and
    /// whether the file holds the change.
    pub fn commit_held(
        &self,
        upserts: &[(StoredAllow, Option<AllowAction>)],
        ends: &[String],
        end_action: AllowAction,
        via: &str,
    ) -> Result<(Vec<StoredAllow>, bool)> {
        let ups: Vec<(&StoredAllow, Option<AllowAction>)> = upserts.iter().map(|(a, x)| (a, *x)).collect();
        self.commit_inner(&ups, ends, end_action, via, true)
    }

    fn commit_inner(
        &self,
        upserts: &[(&StoredAllow, Option<AllowAction>)],
        ends: &[String],
        end_action: AllowAction,
        via: &str,
        hold: bool,
    ) -> Result<(Vec<StoredAllow>, bool)> {
        let _g = self.write.lock().unwrap_or_else(PoisonError::into_inner);
        let cur = self.current.load();
        let mut f = AllowsFile::clone(&cur);
        let (ended, kept): (Vec<StoredAllow>, Vec<StoredAllow>) =
            f.allows.drain(..).partition(|a| ends.contains(&a.allow_id));
        f.allows = kept;
        let mut applied: Vec<(&StoredAllow, Option<AllowAction>)> = Vec::with_capacity(upserts.len());
        for &(a, action) in upserts {
            if let Some(slot) = f.allows.iter_mut().find(|x| x.allow_id == a.allow_id) {
                let extra = std::mem::take(&mut slot.extra);
                *slot = a.clone();
                for (k, v) in extra {
                    slot.extra.entry(k).or_insert(v);
                }
            } else if hold {
                continue; // ended meanwhile (expired): it stays ended
            } else {
                if f.allows.len() >= MAX_ALLOWS {
                    return Err(anyhow!("allow store full"));
                }
                f.allows.push(a.clone());
            }
            applied.push((a, action));
        }
        if applied.is_empty() && ended.is_empty() {
            return Ok((vec![], true));
        }
        f.version = 1;
        let landed = if hold {
            self.save_held(f)
        } else {
            self.save(f)?;
            true
        };
        for (a, action) in applied {
            if let Some(action) = action {
                self.log(a, action, via);
            }
        }
        for a in &ended {
            self.log(a, end_action, via);
        }
        Ok((ended, landed))
    }

    /// [`Self::commit_held`] for changes that log nothing, retrying a failed write in the
    /// background ([`Self::spawn_flush`], which needs a Tokio runtime).
    pub fn change_held(self: &Arc<Self>, upserts: Vec<StoredAllow>) -> Result<()> {
        let ups: Vec<(StoredAllow, Option<AllowAction>)> = upserts.into_iter().map(|a| (a, None)).collect();
        let (_, landed) = self.commit_held(&ups, &[], AllowAction::Changed, "")?;
        if !landed {
            self.spawn_flush();
        }
        Ok(())
    }

    /// Removes a moved address from the current records selected by identity and device.
    /// Concurrent re-times, other addresses and extra fields survive; ended records stay ended.
    pub(crate) fn remove_address_held(self: &Arc<Self>, selected: &[StoredAllow], address: &str) {
        let identities: std::collections::HashSet<(&str, &str)> = selected
            .iter()
            .map(|a| (a.allow_id.as_str(), a.device.as_str()))
            .collect();
        let landed = {
            let _g = self.write.lock().unwrap_or_else(PoisonError::into_inner);
            let mut f = AllowsFile::clone(&self.current.load());
            let mut changed = false;
            for a in &mut f.allows {
                if a.kind == AllowKind::Ip && identities.contains(&(a.allow_id.as_str(), a.device.as_str())) {
                    let before = a.addresses.len();
                    a.addresses.retain(|ip| ip != address);
                    changed |= before != a.addresses.len();
                }
            }
            if !changed {
                return;
            }
            f.version = 1;
            self.save_held(f)
        };
        if !landed {
            self.spawn_flush();
        }
    }

    /// Whether the file lags the memory.
    pub fn dirty(&self) -> bool {
        self.dirty.load(Ordering::Acquire)
    }

    /// Whether a start couldn't tell which allows there were: the file was unreadable or moved
    /// aside. An entry the firewall still has may then be any device's allow.
    pub fn unknown(&self) -> bool {
        self.current.load().unknown
    }

    /// Forgets what no longer has to be closed. `open`: the entries the firewall held, read after `seen`
    /// was current, that aren't accounted for otherwise. Nothing changes if the write fails, or if the
    /// allows changed since: one granted and ended again meanwhile has an entry that wasn't read.
    pub fn settle(&self, seen: &Arc<AllowsFile>, open: &HashSet<Pair>) -> Result<()> {
        let _g = self.write.lock().unwrap_or_else(PoisonError::into_inner);
        if !Arc::ptr_eq(&self.current.load(), seen) {
            return Ok(());
        }
        let mut f = AllowsFile::clone(seen);
        f.closing.retain(|c| open.contains(&(c.src, c.dst)));
        if f.unknown {
            // From here on they are known.
            let device: Arc<str> = "".into();
            f.closing = open
                .iter()
                .map(|&(src, dst)| Closing {
                    device: Arc::clone(&device),
                    src,
                    dst,
                })
                .collect();
            f.unknown = false;
            f = f.bound();
        }
        if f != **seen {
            f.version = 1;
            self.write_file(&f)?;
            self.current.store(Arc::new(f));
        }
        Ok(())
    }

    /// [`Self::settle`] in the background, one at a time: a disk that hangs holds up nobody. A reconcile
    /// that comes while one runs leaves it to the next.
    pub fn spawn_settle(self: &Arc<Self>, seen: Arc<AllowsFile>, open: HashSet<Pair>) {
        if self.settling.swap(true, Ordering::AcqRel) {
            return;
        }
        let me = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            if let Err(e) = me.settle(&seen, &open) {
                tracing::debug!("{}", crate::diag::cap_chain(&e));
            }
            me.settling.store(false, Ordering::Release);
        });
    }

    /// Whether a restart would bring back what has ended.
    pub fn stale(&self) -> bool {
        self.stale.load(Ordering::Acquire)
    }

    /// Writes the memory to the file if the file lags it.
    pub fn flush(&self) -> Result<()> {
        let _g = self.write.lock().unwrap_or_else(PoisonError::into_inner);
        if !self.dirty() {
            return Ok(());
        }
        self.write_held(&self.current.load())
    }

    /// Retries [`Self::flush`] in the background until the file holds the memory: after 1 s,
    /// doubling to 1 min (README §2 Bounded: one task at a time, a capped interval). Any other
    /// successful write lands it too.
    pub fn spawn_flush(self: &Arc<Self>) {
        if self.flushing.swap(true, Ordering::AcqRel) {
            return;
        }
        let me = Arc::clone(self);
        tokio::spawn(async move {
            let mut wait = FLUSH_FIRST;
            while me.dirty() {
                tokio::time::sleep(wait).await;
                let m = Arc::clone(&me);
                match tokio::task::spawn_blocking(move || m.flush()).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => tracing::warn!("{} (retried)", crate::diag::cap_chain(&e)),
                    Err(e) => tracing::warn!("writing allows.json: {e}"),
                }
                wait = (wait * 2).min(FLUSH_MAX);
            }
            tracing::info!("{} written", me.path.display());
            me.flushing.store(false, Ordering::Release);
            // A held commit that failed after the last check, before `flushing` cleared.
            if me.dirty() {
                me.spawn_flush();
            }
        });
    }

    /// Adds or replaces an allow (by `allow_id`), without a log record: how tests seed the store.
    #[cfg(feature = "testkit")]
    #[doc(hidden)]
    pub fn upsert(&self, a: StoredAllow) -> Result<()> {
        let _g = self.write.lock().unwrap_or_else(PoisonError::into_inner);
        let mut f = AllowsFile::clone(&self.current.load());
        if let Some(slot) = f.allows.iter_mut().find(|x| x.allow_id == a.allow_id) {
            let extra = std::mem::take(&mut slot.extra);
            *slot = a;
            // A newer release's fields on this allow survive a re-time by this one.
            for (k, v) in extra {
                slot.extra.entry(k).or_insert(v);
            }
        } else {
            if f.allows.len() >= MAX_ALLOWS {
                return Err(anyhow!("allow store full"));
            }
            f.allows.push(a);
        }
        f.version = 1;
        self.save(f)
    }

    /// Ends the listed allows the store holds, logging each as an `allow` record with `action`
    /// and `via`; unknown ids are ignored. Returns the ended allows (their firewall entries are
    /// the caller's to remove). They end whether or not the file can be written: the caller has a
    /// file that lags written again ([`Self::spawn_flush`]).
    pub fn end(&self, ids: &[String], action: AllowAction, via: &str) -> Vec<StoredAllow> {
        self.end_where(|a| ids.contains(&a.allow_id), action, via)
    }

    /// Ends the allows `pick` chooses, choosing them under the write lock, so an allow changed
    /// by a concurrent write is judged as that write left it.
    fn end_where(
        &self,
        pick: impl Fn(&StoredAllow) -> bool,
        action: AllowAction,
        via: &str,
    ) -> Vec<StoredAllow> {
        let _g = self.write.lock().unwrap_or_else(PoisonError::into_inner);
        let cur = self.current.load();
        let (ended, kept): (Vec<StoredAllow>, Vec<StoredAllow>) =
            cur.allows.iter().cloned().partition(|a| pick(a));
        if ended.is_empty() {
            return ended;
        }
        self.save_held(AllowsFile {
            version: 1,
            allows: kept,
            ..AllowsFile::clone(&cur)
        });
        for a in &ended {
            self.log(a, action, via);
        }
        ended
    }

    /// Ends the allows whose time is up by `ends` (`action: expired`, `via: expiry`). Callers run it only
    /// once the wall clock is synchronised. That is checked in the same locked step that ends the allow,
    /// so one extended meanwhile is kept (#134).
    pub fn expire(&self, ends: impl Fn(&StoredAllow) -> bool) -> Vec<StoredAllow> {
        self.end_where(ends, AllowAction::Expired, "expiry")
    }

    fn log(&self, a: &StoredAllow, action: AllowAction, via: &str) {
        self.logs.emit(LogRecord::Allow(AllowRecord {
            h: placeholder_header(),
            action,
            allow_id: a.allow_id.clone(),
            source_addr: a.source_addr.clone(),
            device: a.device_name.clone(),
            kind: a.kind,
            target: a.target.clone(),
            subdomains: a.subdomains,
            block_id: a.block_id.clone(),
            profile: a.profile.clone(),
            expires_at: Some(a.expires_at),
            via: via.to_owned(),
        }));
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn allow(id: &str, kind: AllowKind, expires_in: i64) -> StoredAllow {
        let now = Timestamp::now();
        StoredAllow {
            allow_id: id.into(),
            kind,
            device: "aa:bb:cc:dd:ee:02".into(),
            device_name: Some("emma-tablet".into()),
            source_addr: "192.168.1.140".into(),
            target: if kind == AllowKind::Ip {
                "100.100.100.100".into()
            } else {
                "ads.example.com".into()
            },
            subdomains: None,
            block_id: (kind == AllowKind::Dns).then(|| "k3j9q2".into()),
            profile: (kind == AllowKind::Dns).then(|| "kids".into()),
            block_time: None,
            block_ttl: None,
            addresses: vec![],
            created_at: now,
            expires_at: now + jiff::SignedDuration::from_secs(expires_in),
            extra: Default::default(),
        }
    }

    /// Holds `allows` in memory only: a full store, without writing each of them.
    pub fn hold(store: &AllowsStore, allows: Vec<StoredAllow>) {
        store.current.store(Arc::new(AllowsFile {
            allows,
            ..AllowsFile::clone(&store.snapshot())
        }));
    }

    /// Keeps `store` from writing until the guard goes.
    pub fn block(store: &AllowsStore) -> std::sync::MutexGuard<'_, ()> {
        store.write.lock().unwrap()
    }

    #[test]
    fn persists_ends_and_logs() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("allows.json");
        let (logs, mut rx) = LogProducer::new("b".into(), Arc::default());
        let s = AllowsStore::load(&p, logs.clone());
        s.upsert(allow("a-19", AllowKind::Ip, 3600)).unwrap();
        s.upsert(allow("a-20", AllowKind::Dns, -1)).unwrap();
        let s2 = AllowsStore::load(&p, logs.clone());
        assert_eq!(s2.list().len(), 2);
        let ended = s2.end(&["a-19".into(), "a-unknown".into()], AllowAction::Revoked, "core");
        assert_eq!(ended.len(), 1);
        let expired = s2.expire(|a| a.over(Timestamp::now()));
        assert_eq!(expired[0].allow_id, "a-20");
        assert!(AllowsStore::load(&p, logs).list().is_empty());
        let recs: Vec<serde_json::Value> = std::iter::from_fn(|| rx.rx.try_recv().ok())
            .map(|e| serde_json::from_str(&e.line).unwrap())
            .collect();
        assert_eq!(recs[0]["t"], "allow");
        assert_eq!(recs[0]["action"], "revoked");
        assert_eq!(recs[0]["via"], "core");
        assert_eq!(recs[1]["action"], "expired");
        assert_eq!(recs[1]["via"], "expiry");
    }

    /// The held path (edge.md §12 re-checks): an address change logs no record, a shortening
    /// logs `changed`, both hold in memory when the write fails, and an allow that ended
    /// meanwhile isn't brought back.
    #[test]
    fn held_changes_stay_in_memory_and_never_revive_an_ended_allow() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("allows.json");
        let (logs, mut rx) = LogProducer::new("b".into(), Arc::default());
        let s = AllowsStore::load(&p, logs);
        s.upsert(allow("a-1", AllowKind::Ip, 3600)).unwrap();
        s.upsert(allow("a-2", AllowKind::Ip, 3600)).unwrap();
        // A non-empty directory where the file goes: every write fails, even root's.
        std::fs::remove_file(&p).unwrap();
        std::fs::create_dir_all(p.join("x")).unwrap();
        let mut expanded = allow("a-1", AllowKind::Ip, 3600);
        expanded.addresses = vec!["192.168.1.141".into()];
        let mut shortened = allow("a-2", AllowKind::Ip, 600);
        shortened.addresses = vec!["192.168.1.140".into()];
        let gone = allow("a-3", AllowKind::Ip, 3600);
        let (_, landed) = s
            .commit_held(
                &[
                    (expanded, None),
                    (shortened, Some(AllowAction::Changed)),
                    (gone, Some(AllowAction::Changed)),
                ],
                &[],
                AllowAction::Revoked,
                "config",
            )
            .unwrap();
        assert!(!landed && s.dirty());
        let list = s.list();
        assert_eq!(list.len(), 2, "the ended allow stays ended");
        assert_eq!(list[0].addresses, vec!["192.168.1.141".to_owned()]);
        assert_eq!(list[1].addresses, vec!["192.168.1.140".to_owned()]);
        let recs: Vec<serde_json::Value> = std::iter::from_fn(|| rx.rx.try_recv().ok())
            .map(|e| serde_json::from_str(&e.line).unwrap())
            .collect();
        assert_eq!(recs.len(), 1, "{recs:?}");
        assert_eq!(recs[0]["allow_id"], "a-2");
        assert_eq!(recs[0]["action"], "changed");
        s.flush().unwrap();
        let reloaded = AllowsStore::load(&p, LogProducer::new("b".into(), Arc::default()).0).list();
        let addrs =
            |l: &[StoredAllow]| -> Vec<Vec<String>> { l.iter().map(|a| a.addresses.clone()).collect() };
        assert_eq!(
            addrs(&reloaded),
            addrs(&list),
            "the retried write lands the memory"
        );
    }

    /// #2518: a revoked allow ends though the file can't be written, and a restart doesn't bring it
    /// back: the file is moved aside, or the store says that it is stale.
    #[test]
    fn a_revoked_allow_ends_though_the_file_cannot_be_written() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("allows.json");
        let (logs, _rx) = LogProducer::new("b".into(), Arc::default());
        let s = AllowsStore::load(&p, logs.clone());
        // Too large to write: only the file as it was stays possible.
        let mut huge = allow("a-huge", AllowKind::Dns, 3600);
        let pad = "x".repeat(usize::try_from(MAX_FILE).unwrap());
        huge.extra.insert("pad".into(), serde_json::json!(pad));
        s.upsert(allow("a-1", AllowKind::Ip, 3600)).unwrap();
        let mut full = AllowsFile::clone(&s.snapshot());
        full.allows.push(huge);
        s.current.store(Arc::new(full));
        assert_eq!(s.end(&["a-1".into()], AllowAction::Revoked, "core").len(), 1);
        assert_eq!(s.list().len(), 1, "ended in memory at once");
        assert!(s.dirty() && !s.stale());
        for _ in 0..2 {
            let restarted = AllowsStore::load(&p, logs.clone());
            assert!(restarted.list().is_empty() && restarted.unknown());
        }
        // Nor can the file be moved.
        let bad = p.with_extension("json.bad");
        std::fs::remove_file(&bad).unwrap();
        std::fs::create_dir_all(bad.join("x")).unwrap();
        std::fs::create_dir(&p).unwrap();
        s.flush().unwrap_err();
        assert!(s.stale());
        std::fs::remove_dir(&p).unwrap();
        s.end(&["a-huge".into()], AllowAction::Revoked, "core");
        assert!(!s.dirty() && !s.stale(), "written once it can be");
        assert!(!AllowsStore::load(&p, logs).unknown());
    }

    /// A file that the start couldn't read is still there: until it is written again, the store says that
    /// a restart may bring back what ends.
    #[test]
    fn a_file_that_could_not_be_read_is_stale_until_it_is_written() {
        use std::os::unix::fs::PermissionsExt as _;
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("allows.json");
        let (logs, _rx) = LogProducer::new("b".into(), Arc::default());
        let load = || AllowsStore::load(&p, logs.clone());
        load().upsert(allow("a-1", AllowKind::Dns, 3600)).unwrap();
        let mode = |m| std::fs::set_permissions(&p, std::fs::Permissions::from_mode(m)).unwrap();
        mode(0o000);
        let s = load();
        mode(0o600);
        assert!(s.end(&["a-1".into()], AllowAction::Revoked, "core").is_empty());
        assert!(s.stale() && s.dirty() && s.unknown());
        assert_eq!(load().list().len(), 1, "a restart has it again");
        s.flush().unwrap();
        assert!(!s.stale());
        let restarted = load();
        assert!(restarted.list().is_empty() && !restarted.stale());
        assert!(
            restarted.unknown(),
            "the firewall may still hold any allow's entry"
        );
    }

    /// Where a restart would read the file without the note, nothing may open, however often it is asked.
    #[test]
    fn nothing_opens_while_a_restart_would_not_know_of_it() {
        use std::os::unix::fs::PermissionsExt as _;
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("allows.json");
        let (logs, _rx) = LogProducer::new("b".into(), Arc::default());
        let s = AllowsStore::load(&p, logs.clone());
        let a = allow("a-1", AllowKind::Ip, 3600);
        s.upsert(a.clone()).unwrap();
        let mode = |m| std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(m)).unwrap();
        let pair: Pair = (
            "192.168.1.141".parse().unwrap(),
            "100.100.100.100".parse().unwrap(),
        );
        mode(0o500);
        for hold in [false, true, true, false] {
            s.note_opening(&a.device, &[pair], hold).unwrap_err();
        }
        mode(0o700);
        s.note_opening(&a.device, &[pair], true).unwrap();
        let closing = AllowsStore::load(&p, logs).snapshot().closing.clone();
        assert_eq!(closing.len(), 1);
        assert_eq!((closing[0].src, closing[0].dst), pair);
    }

    /// What an allow opened is remembered until the firewall is seen without it, or an allow of the same
    /// device lists it again.
    #[test]
    fn an_ended_allows_entries_are_remembered_until_they_are_gone() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("allows.json");
        let (logs, _rx) = LogProducer::new("b".into(), Arc::default());
        let s = AllowsStore::load(&p, logs.clone());
        let closing = || -> Vec<(String, String)> {
            let stored = AllowsStore::load(&p, logs.clone()).snapshot();
            let c = stored.closing.iter();
            c.map(|c| (c.device.to_string(), c.src.to_string())).collect()
        };
        let mut a = allow("a-1", AllowKind::Ip, 3600);
        a.addresses = vec!["192.168.1.140".into(), "192.168.1.141".into()];
        let is = |src: &str| (a.device.clone(), src.to_owned());
        s.upsert(a.clone()).unwrap();
        // Another device has the address on another network.
        let mut other = allow("a-2", AllowKind::Ip, 3600);
        other.device = "aa:bb:cc:dd:ee:03".into();
        other.addresses = vec!["192.168.1.141".into()];
        s.upsert(other).unwrap();
        let mut moved = a.clone();
        moved.addresses.pop();
        s.commit_held(&[(moved, None)], &[], AllowAction::Changed, "")
            .unwrap();
        assert_eq!(closing(), [is("192.168.1.141")]);
        let read = s.snapshot();
        s.end(&["a-1".into()], AllowAction::Revoked, "core");
        assert_eq!(closing(), [is("192.168.1.141"), is("192.168.1.140")]);
        // Read before the second one ended.
        s.settle(&read, &HashSet::new()).unwrap();
        assert_eq!(closing().len(), 2);
        let pair = |src: &str| -> Pair { (src.parse().unwrap(), "100.100.100.100".parse().unwrap()) };
        s.settle(&s.snapshot(), &HashSet::from([pair("192.168.1.140")]))
            .unwrap();
        assert_eq!(closing(), [is("192.168.1.140")], "still there");
        // About to open again, after the firewall was read without it.
        let read = s.snapshot();
        s.note_opening(&a.device, &[pair("192.168.1.140")], false)
            .unwrap();
        s.settle(&read, &HashSet::new()).unwrap();
        assert_eq!(closing(), [is("192.168.1.140")]);
        s.upsert(a.clone()).unwrap();
        assert!(closing().is_empty(), "an allow lists it");
    }

    /// An allow extended while expiry runs is judged as extended: expiry never ends an allow
    /// whose stored end is still ahead (#134 item 97). The race is timing-dependent, so this
    /// repeats it; before the fix it ended the extended allow within a few rounds.
    #[test]
    fn expiry_never_ends_an_allow_extended_meanwhile() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("allows.json");
        let (logs, _rx) = LogProducer::new("b".into(), Arc::default());
        let s = AllowsStore::load(&p, logs);
        let lapsed = allow("a-1", AllowKind::Ip, -1);
        let extended = allow("a-1", AllowKind::Ip, 3600);
        let now = Timestamp::now();
        std::thread::scope(|t| {
            let writer = t.spawn(|| {
                for _ in 0..500 {
                    s.upsert(lapsed.clone()).unwrap();
                    s.upsert(extended.clone()).unwrap();
                }
            });
            while !writer.is_finished() {
                for a in s.expire(|a| a.over(now)) {
                    assert!(a.expires_at <= now, "ended an allow extended to {}", a.expires_at);
                }
            }
        });
        assert_eq!(s.list().len(), 1, "the last extension stands");
    }

    #[test]
    fn moved_address_removal_preserves_a_later_retime_and_other_addresses() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("allows.json");
        let (logs, _rx) = LogProducer::new("b".into(), Arc::default());
        let s = AllowsStore::load(&p, logs.clone());
        let mut original = allow("a-1", AllowKind::Ip, 3600);
        original.addresses = vec!["192.168.1.140".into(), "192.168.1.141".into()];
        s.upsert(original).unwrap();
        let selected = s.list();
        // A policy recheck lands after the move selected its records.
        let mut latest = selected[0].clone();
        latest.expires_at = Timestamp::now() + jiff::SignedDuration::from_secs(60);
        latest.addresses.push("192.168.1.142".into());
        latest.extra.insert("future".into(), serde_json::json!(true));
        s.change_held(vec![latest.clone()]).unwrap();
        s.remove_address_held(&selected, "192.168.1.140");
        let current = &s.list()[0];
        assert_eq!(
            current.expires_at, latest.expires_at,
            "the older snapshot must not extend access"
        );
        assert_eq!(current.addresses, ["192.168.1.141", "192.168.1.142"]);
        assert_eq!(current.extra, latest.extra);
        assert_eq!(
            AllowsStore::load(&p, logs).list()[0].expires_at.as_microsecond(),
            latest.expires_at.as_microsecond()
        );
        s.end(&["a-1".into()], AllowAction::Revoked, "core");
        s.remove_address_held(&selected, "192.168.1.141");
        assert!(s.list().is_empty(), "a move must not revive a revoked allow");
    }

    /// Shortened while the clock was ahead, an allow is over once it is right; one dated ahead
    /// before stays so when it is shortened after.
    #[test]
    fn an_allow_shortened_by_a_clock_that_was_ahead_is_over_when_it_is_right() {
        let now = Timestamp::now();
        let at = |h: i64| now + jiff::SignedDuration::from_hours(h);
        let mut a = allow("a-1", AllowKind::Dns, 24 * 3600);
        a.shorten(at(11), at(10));
        assert!(!a.over(at(10)) && a.over(now));
        a.shorten(at(1), now);
        assert!(a.over(now));
        let mut b = allow("a-2", AllowKind::Dns, 24 * 3600);
        b.shorten(at(1), now);
        assert!(!b.over(now) && b.over(at(1)));
    }

    #[test]
    fn unreadable_file_starts_empty() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("allows.json");
        std::fs::write(&p, b"{broken").unwrap();
        let (logs, _rx) = LogProducer::new("b".into(), Arc::default());
        assert!(AllowsStore::load(&p, logs).list().is_empty());
        assert_eq!(
            std::fs::read(p.with_extension("json.bad")).unwrap(),
            b"{broken",
            "kept for inspection"
        );
    }

    #[test]
    fn fields_from_a_newer_release_survive_a_rewrite() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("allows.json");
        let mut a = serde_json::to_value(allow("a-1", AllowKind::Dns, 3600)).unwrap();
        a["future"] = serde_json::json!({"x": 1});
        std::fs::write(
            &p,
            serde_json::json!({"version": 1, "allows": [a], "top_future": true}).to_string(),
        )
        .unwrap();
        let (logs, _rx) = LogProducer::new("b".into(), Arc::default());
        let s = AllowsStore::load(&p, logs);
        s.upsert(allow("a-2", AllowKind::Ip, 3600)).unwrap();
        s.upsert(allow("a-1", AllowKind::Dns, 7200)).unwrap();
        s.end(&["a-2".into()], AllowAction::Revoked, "cli");
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        assert_eq!(v["top_future"], true);
        assert_eq!(v["allows"][0]["future"]["x"], 1);
        assert_eq!(v["allows"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn write_file_enforces_max_file_bound_before_atomic_write() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("allows.json");
        let (logs, _rx) = LogProducer::new("b".into(), Arc::default());
        let s = AllowsStore::load(&p, logs);
        s.upsert(allow("a-small", AllowKind::Dns, 3600)).unwrap();
        let before = std::fs::read(&p).unwrap();

        // A single allow carrying an oversized extra payload that serialises past MAX_FILE must
        // fail BEFORE touching the existing allows.json on disk.
        let mut huge = allow("a-huge", AllowKind::Dns, 3600);
        huge.extra.insert(
            "pad".into(),
            serde_json::json!("x".repeat(usize::try_from(MAX_FILE).unwrap() + 1024)),
        );
        let err = s.upsert(huge).unwrap_err();
        assert!(
            err.to_string().contains("persistence limit"),
            "unexpected error: {err}"
        );
        assert_eq!(
            std::fs::read(&p).unwrap(),
            before,
            "existing allows.json must stay intact when write exceeds MAX_FILE"
        );
    }
}
