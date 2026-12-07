//! `<helper_dir>/snap.json`: the timed sets' entries written at stop and restored after a reboot
//! (edge-firewall.md §4 "Persistence").
//!
//! Format (written in this key order, which the reader relies on to stream):
//!
//! ```json
//! {"version":1,"written_at_ms":1763700000000,"sets":[
//!   {"set":"picket4","entries":[["192.168.1.10","93.184.216.34",250], …]},
//!   {"set":"picket-g4","entries":[[null,"1.1.1.1",30], …]}, …]}
//! ```
//!
//! Each entry is `[src | null, dst, remaining seconds]`. Up to four sets of 262,144 entries is
//! tens of MB of JSON, more than the helper's `MemoryMax=64M` could hold at once, so both the
//! writer (from the kernel dump) and the reader (into the kernel, in batches) stream.
//!
//! Restore rules: only into sets the helper had to create at this start; elapsed time is the
//! larger of the wall-clock difference and the uptime; an entry gets what was left minus the
//! elapsed time, never more than it had at stop, and is skipped below 1 s; nothing is restored if
//! the clock is earlier than the time of writing. The caller deletes the file either way.
//!
//! Reading and adding four full sets takes seconds, so the elapsed time keeps growing while the
//! restore runs: each batch is aged again, by the monotonic clock, just before it is added. An
//! entry thus gets what is left of it when it is added, and one that ran out meanwhile is
//! skipped (edge-firewall.md §4 "Restore").

use std::fmt;
use std::io::{self, Read};
use std::net::IpAddr;
use std::time::Duration;

use picket_api::helper::{MAX_TIMEOUT_S, sets};
use serde::de::{self, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};

use crate::backend::{AgedAddOp, Backend};
use crate::ipset::{AgedAddResult, Elem};

pub const SNAP_FILE: &str = "snap.json";
/// Largest snapshot read (four full sets are ~60–70 MB).
pub const SNAP_MAX: u64 = 256 << 20;
const BATCH: usize = 512;
/// Monotonic time budget for transport-recovery overhead across a `restore()` call.
/// Healthy initial batches do not consume this budget, so large healthy restores are never
/// truncated even when they take longer than this duration.
const RECOVERY_BUDGET: Duration = Duration::from_secs(30);
/// Maximum bounded recovery retries for one 512-entry batch after its initial attempt.
const MAX_BATCH_RETRIES: usize = 3;
/// Maximum bounded recovery retries across an entire `restore()` call.
const MAX_TOTAL_RETRIES: usize = 16;

/// Writes the four timed sets with their remaining timeouts. A set that is missing is written
/// empty. Returns the number of entries written.
pub fn write<B: Backend + ?Sized>(b: &B) -> io::Result<usize> {
    let written_at = b.wall_ms();
    let mut total = 0usize;
    b.write_file(SNAP_FILE, &mut |w| {
        write!(w, "{{\"version\":1,\"written_at_ms\":{written_at},\"sets\":[")?;
        for (i, set) in sets::TIMED.iter().enumerate() {
            if i > 0 {
                w.write_all(b",")?;
            }
            write!(w, "{{\"set\":\"{set}\",\"entries\":[")?;
            let mut first = true;
            let mut err: Option<io::Error> = None;
            let listed = b.ipset_list(set, &mut |m| {
                if err.is_some() {
                    return;
                }
                // Permanent entries (timeout 0) and wider prefixes aren't Picket's; skip them.
                let Some(t) = m.timeout.filter(|t| *t > 0) else {
                    return;
                };
                if !crate::dump::is_host_member(&m.elem) {
                    return;
                }
                let (src, dst) = match m.elem.ip2 {
                    Some(ip2) => (Some(m.elem.ip), ip2),
                    None => (None, m.elem.ip),
                };
                let r = (|| {
                    if !first {
                        w.write_all(b",")?;
                    }
                    match src {
                        Some(s) => write!(w, "[\"{s}\",\"{dst}\",{t}]"),
                        None => write!(w, "[null,\"{dst}\",{t}]"),
                    }
                })();
                first = false;
                total += 1;
                if let Err(e) = r {
                    err = Some(e);
                }
            });
            if let Some(e) = err {
                return Err(e);
            }
            if let Err(e) = listed
                && !e.is_no_set()
            {
                tracing::warn!(set, error = %e, "snapshot: could not list set");
            }
            w.write_all(b"]}")?;
        }
        w.write_all(b"]}\n")
    })?;
    Ok(total)
}

/// What a restore did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RestoreReport {
    pub restored: usize,
    /// Expired (< 1 s left), malformed or over the set's size.
    pub skipped: usize,
    pub failed: usize,
    /// The clock is earlier than the time of writing: nothing restored.
    pub clock_earlier: bool,
}

struct Ctx<'a, B: Backend + ?Sized> {
    b: &'a B,
    targets: &'a [&'static str],
    now_ms: i64,
    /// System uptime at the start of the restore (full `Duration` precision).
    uptime: Duration,
    /// Elapsed time from writing to the start of the restore (full `Duration` precision).
    elapsed_start: Option<Duration>,
    /// Monotonic time at the start of the restore.
    mono_start: Duration,
    /// Monotonic time budget for transport-recovery overhead (not healthy initial batches).
    recovery_budget: Duration,
    /// Monotonic time spent in transport-recovery retries or failing transport chunks.
    recovery_spent: Duration,
    /// Total transport-recovery retries issued across all batches.
    total_retries: usize,
    /// Set once a fresh-socket retry makes zero progress or restore-wide transport recovery
    /// budget runs out while transport is still failing, so persistent or recurring partial
    /// outages do not pay a timeout on every remaining batch.
    transport_aborted: bool,
    /// Entries waiting for the next batch, each with its saved remaining seconds (clamped to
    /// `MAX_TIMEOUT_S`).
    batch: Vec<(&'static str, Elem, u32)>,
    per_set: usize,
    report: RestoreReport,
}

impl<B: Backend + ?Sized> Ctx<'_, B> {
    /// Whole seconds remaining for a saved `t_s`-second entry at monotonic time `now`, or `None`
    /// if strictly less than 1 second remains. Preserves full `Duration` precision through the
    /// subtraction so sub-millisecond elapsed time (e.g. `2 s - 1.0005 s = 999.5 ms`) never
    /// rounds up into a live 1-second entry.
    fn remaining_dur(
        mono_start: Duration,
        elapsed_start: Duration,
        t_s: u32,
        now: Duration,
    ) -> Option<Duration> {
        let elapsed = elapsed_start.saturating_add(now.saturating_sub(mono_start));
        let left = Duration::from_secs(u64::from(t_s)).checked_sub(elapsed)?;
        (left >= Duration::from_secs(1)).then_some(left)
    }

    fn remaining_secs(mono_start: Duration, elapsed_start: Duration, t_s: u32, now: Duration) -> Option<u32> {
        let left = Self::remaining_dur(mono_start, elapsed_start, t_s, now)?;
        Some(u32::try_from(left.as_secs()).unwrap_or(MAX_TIMEOUT_S))
    }

    fn remaining_now(&self, start: Duration, t_s: u32) -> Option<u32> {
        Self::remaining_secs(self.mono_start, start, t_s, self.b.mono())
    }

    /// Called for a nonempty retry, after filtering out entries that expired during the previous call.
    fn begin_retry(&mut self, attempts: usize, previous_resolved: usize) -> bool {
        if (attempts > 1 && previous_resolved == 0)
            || self.total_retries >= MAX_TOTAL_RETRIES
            || self.recovery_spent >= self.recovery_budget
        {
            self.transport_aborted = true;
            return false;
        }
        if attempts > MAX_BATCH_RETRIES {
            return false;
        }
        self.total_retries += 1;
        true
    }

    fn collect_live_batch(
        &mut self,
        pending: &mut Vec<(&'static str, Elem, u32)>,
        start: Duration,
        live: &mut Vec<(&'static str, Elem, u32)>,
        ops: &mut Vec<AgedAddOp>,
    ) {
        let now = self.b.mono();
        live.clear();
        ops.clear();
        for (set, elem, t_s) in pending.drain(..) {
            if Self::remaining_secs(self.mono_start, start, t_s, now).is_none() {
                // Ran out while the restore was reading, adding, or recovering earlier entries.
                self.report.skipped += 1;
                continue;
            }
            live.push((set, elem, t_s));
            ops.push(AgedAddOp { set, elem });
        }
    }

    fn apply_aged_results(
        &mut self,
        live: &mut Vec<(&'static str, Elem, u32)>,
        results: Vec<AgedAddResult>,
        pending: &mut Vec<(&'static str, Elem, u32)>,
    ) -> usize {
        let mut results = results.into_iter();
        let mut socket_resolved = 0usize;
        for entry in live.drain(..) {
            match results.next() {
                Some(AgedAddResult::Added) => {
                    self.report.restored += 1;
                    socket_resolved += 1;
                }
                Some(AgedAddResult::Skipped) => {
                    // Expired during socket open/negotiation or prior chunk ACK waits.
                    self.report.skipped += 1;
                }
                Some(AgedAddResult::Err(e)) if !e.is_transport() => {
                    self.report.failed += 1;
                    socket_resolved += 1;
                }
                Some(AgedAddResult::Err(_)) | None => {
                    pending.push(entry);
                }
            }
        }
        socket_resolved
    }

    fn charge_recovery(
        &mut self,
        attempts: usize,
        has_pending: bool,
        socket_resolved: usize,
        attempt_start: Duration,
        last_chunk_start: Option<Duration>,
        attempt_end: Duration,
    ) {
        let attempt_dur = attempt_end.saturating_sub(attempt_start);
        if attempts > 0 {
            // Recovery retries count in full against the transport-recovery budget.
            self.recovery_spent = self.recovery_spent.saturating_add(attempt_dur);
        } else if has_pending {
            // Initial attempt hit a transport error: charge the failing chunk's duration (or
            // full attempt duration if nothing resolved) so recurring partial failures cannot
            // bypass the recovery budget, without charging earlier healthy chunks.
            let overhead = if socket_resolved == 0 {
                attempt_dur
            } else {
                attempt_end.saturating_sub(last_chunk_start.unwrap_or(attempt_start))
            };
            self.recovery_spent = self.recovery_spent.saturating_add(overhead);
        }
    }

    /// Enforces restore-wide abort limits immediately after an actual transport-failed call, even
    /// if all residual entries in `pending` expire before the next loop iteration (which otherwise
    /// exits without charging a phantom retry). Never aborts after a successful recovery.
    fn update_transport_abort(&mut self, attempts: usize, socket_resolved: usize, has_pending: bool) {
        if !has_pending {
            return;
        }
        let fresh_zero_progress = attempts > 0 && socket_resolved == 0;
        if fresh_zero_progress
            || self.recovery_spent >= self.recovery_budget
            || self.total_retries >= MAX_TOTAL_RETRIES
        {
            self.transport_aborted = true;
        }
    }

    /// Flushes buffered entries with per-chunk re-aging (after socket open/negotiation and prior
    /// chunk ACK waits) and bounded fresh-socket recovery for transport-interrupted/unsent entries.
    ///
    /// Healthy initial batches never consume `recovery_budget`. Transport-interrupted initial
    /// chunks and recovery retries consume `recovery_budget` and `MAX_TOTAL_RETRIES`; once
    /// restore-wide recovery budget is exhausted while transport is still failing (or a fresh
    /// socket makes zero progress), remaining batches abort immediately rather than paying a
    /// timeout per batch.
    fn flush(&mut self) {
        if self.batch.is_empty() {
            return;
        }
        let Some(start) = self.elapsed_start else {
            self.batch.clear();
            return;
        };
        let mut pending = std::mem::take(&mut self.batch);
        let mut live: Vec<(&'static str, Elem, u32)> = Vec::with_capacity(pending.len());
        let mut ops: Vec<AgedAddOp> = Vec::with_capacity(pending.len());
        let mut attempts = 0;
        let mut previous_resolved = 0;

        loop {
            self.collect_live_batch(&mut pending, start, &mut live, &mut ops);
            if ops.is_empty() {
                break;
            }
            if self.transport_aborted || (attempts > 0 && !self.begin_retry(attempts, previous_resolved)) {
                self.report.failed += ops.len();
                break;
            }

            let mono_start = self.mono_start;
            let attempt_start = self.b.mono();
            let retry_deadline = (attempts > 0).then(|| {
                attempt_start.saturating_add(self.recovery_budget.saturating_sub(self.recovery_spent))
            });
            let mut last_chunk_start: Option<Duration> = None;
            let mut last_chunk_max_idx: Option<usize> = None;
            let results = self
                .b
                .ipset_add_ctl_aged_before(&ops, retry_deadline, &mut |idx, chunk_now| {
                    // Only advancing into a new chunk updates `last_chunk_start`; post-`set_timeout`
                    // TTL refreshes re-visit indices `<= last_chunk_max_idx` and must not move the
                    // recovery clock forward.
                    if last_chunk_max_idx.is_none_or(|m| idx > m) {
                        last_chunk_max_idx = Some(idx);
                        last_chunk_start = Some(chunk_now);
                    }
                    Self::remaining_dur(mono_start, start, live[idx].2, chunk_now)
                });
            let attempt_end = self.b.mono();
            let socket_resolved = self.apply_aged_results(&mut live, results, &mut pending);
            self.charge_recovery(
                attempts,
                !pending.is_empty(),
                socket_resolved,
                attempt_start,
                last_chunk_start,
                attempt_end,
            );
            self.update_transport_abort(attempts, socket_resolved, !pending.is_empty());
            if pending.is_empty() {
                break;
            }

            attempts += 1;
            previous_resolved = socket_resolved;
        }
        pending.clear();
        self.batch = pending;
    }

    fn entry(&mut self, set: &'static str, src: Option<IpAddr>, dst: IpAddr, t: u64) {
        let Some(start) = self.elapsed_start else { return };
        if self.per_set >= sets::MAXELEM as usize {
            self.report.skipped += 1;
            return;
        }
        let t_s = u32::try_from(t).map_or(MAX_TIMEOUT_S, |t| t.min(MAX_TIMEOUT_S));
        // Already out by the elapsed time at the start (aged again when its chunk is sent).
        if Self::remaining_secs(self.mono_start, start, t_s, self.mono_start).is_none() {
            self.report.skipped += 1;
            return;
        }
        let elem = match (set, src) {
            (sets::PICKET4, Some(s @ IpAddr::V4(_))) if dst.is_ipv4() => Elem::host_pair(s, dst),
            (sets::PICKET6, Some(s @ IpAddr::V6(_))) if dst.is_ipv6() => Elem::host_pair(s, dst),
            (sets::PICKET_G4, None) if dst.is_ipv4() => Elem::ip(dst),
            (sets::PICKET_G6, None) if dst.is_ipv6() => Elem::ip(dst),
            _ => {
                self.report.skipped += 1;
                return;
            }
        };
        self.per_set += 1;
        if self.transport_aborted {
            if self.remaining_now(start, t_s).is_none() {
                self.report.skipped += 1;
            } else {
                self.report.failed += 1;
            }
            return;
        }
        self.batch.push((set, elem, t_s));
        if self.batch.len() >= BATCH {
            self.flush();
        }
    }
}

struct Top<'c, 'a, B: Backend + ?Sized>(&'c mut Ctx<'a, B>);
struct SetsSeed<'c, 'a, B: Backend + ?Sized>(&'c mut Ctx<'a, B>);
struct SetSeed<'c, 'a, B: Backend + ?Sized>(&'c mut Ctx<'a, B>);
struct EntriesSeed<'c, 'a, B: Backend + ?Sized>(&'c mut Ctx<'a, B>, &'static str);

/// Aborts the parse without an error once the clock is found to be earlier than the snapshot.
const CLOCK_EARLIER: &str = "picket: clock earlier than snapshot";

impl<'de, B: Backend + ?Sized> DeserializeSeed<'de> for Top<'_, '_, B> {
    type Value = ();
    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de, B: Backend + ?Sized> Visitor<'de> for Top<'_, '_, B> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a snapshot object")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut version = None;
        let mut written_at = None;
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "version" => version = Some(map.next_value::<u32>()?),
                "written_at_ms" => {
                    let w = map.next_value::<i64>()?;
                    written_at = Some(w);
                    if self.0.now_ms < w {
                        self.0.report.clock_earlier = true;
                        return Err(de::Error::custom(CLOCK_EARLIER));
                    }
                    let diff_ms = u64::try_from(self.0.now_ms.saturating_sub(w)).unwrap_or(u64::MAX);
                    self.0.elapsed_start = Some(Duration::from_millis(diff_ms).max(self.0.uptime));
                }
                "sets" => {
                    if version != Some(1) || written_at.is_none() {
                        return Err(de::Error::custom(
                            "snapshot header missing or unsupported version",
                        ));
                    }
                    map.next_value_seed(SetsSeed(&mut *self.0))?;
                }
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(())
    }
}

impl<'de, B: Backend + ?Sized> DeserializeSeed<'de> for SetsSeed<'_, '_, B> {
    type Value = ();
    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de, B: Backend + ?Sized> Visitor<'de> for SetsSeed<'_, '_, B> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a list of sets")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq.next_element_seed(SetSeed(&mut *self.0))?.is_some() {}
        Ok(())
    }
}

impl<'de, B: Backend + ?Sized> DeserializeSeed<'de> for SetSeed<'_, '_, B> {
    type Value = ();
    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de, B: Backend + ?Sized> Visitor<'de> for SetSeed<'_, '_, B> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a set object")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut target: Option<&'static str> = None;
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "set" => {
                    let name = map.next_value::<String>()?;
                    target = self.0.targets.iter().copied().find(|t| *t == name);
                }
                "entries" => match target {
                    Some(set) => {
                        self.0.per_set = 0;
                        map.next_value_seed(EntriesSeed(&mut *self.0, set))?;
                    }
                    None => {
                        map.next_value::<IgnoredAny>()?;
                    }
                },
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(())
    }
}

impl<'de, B: Backend + ?Sized> DeserializeSeed<'de> for EntriesSeed<'_, '_, B> {
    type Value = ();
    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de, B: Backend + ?Sized> Visitor<'de> for EntriesSeed<'_, '_, B> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a list of entries")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        loop {
            // A malformed entry fails the rest of the file; what was restored before stays.
            match seq.next_element::<(Option<IpAddr>, IpAddr, u64)>()? {
                Some((src, dst, t)) => self.0.entry(self.1, src, dst, t),
                None => return Ok(()),
            }
        }
    }
}

/// Restores the snapshot into `targets` (the timed sets created at this start). Doesn't delete
/// the file.
pub fn restore<B: Backend + ?Sized>(b: &B, targets: &[&'static str]) -> io::Result<RestoreReport> {
    restore_with_recovery_budget(b, targets, RECOVERY_BUDGET)
}

fn restore_with_recovery_budget<B: Backend + ?Sized>(
    b: &B,
    targets: &[&'static str],
    recovery_budget: Duration,
) -> io::Result<RestoreReport> {
    let Some(reader) = b.open_file(SNAP_FILE)? else {
        return Ok(RestoreReport::default());
    };
    if targets.is_empty() {
        return Ok(RestoreReport::default());
    }
    let uptime = b.uptime().unwrap_or(Duration::ZERO);
    let mut ctx = Ctx {
        b,
        targets,
        now_ms: b.wall_ms(),
        uptime,
        elapsed_start: None,
        mono_start: b.mono(),
        recovery_budget,
        recovery_spent: Duration::ZERO,
        total_retries: 0,
        transport_aborted: false,
        batch: Vec::with_capacity(BATCH),
        per_set: 0,
        report: RestoreReport::default(),
    };
    let mut de = serde_json::Deserializer::from_reader(reader.take(SNAP_MAX));
    let res = Top(&mut ctx).deserialize(&mut de);
    ctx.flush();
    match res {
        Ok(()) => Ok(ctx.report),
        Err(_) if ctx.report.clock_earlier => Ok(ctx.report),
        Err(e) => {
            tracing::warn!(error = %e, restored = ctx.report.restored, "snapshot: malformed, restore stopped");
            Ok(ctx.report)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;
    use crate::backend::SetOp;
    use crate::fake::{CtlLog, FakeBackend};
    use crate::ipset::proto::DecodeError;
    use crate::ipset::{CreateSpec, IpsetError, SetFamily, SetType};

    fn make_timed_set(b: &FakeBackend, name: &str, set_type: SetType, family: SetFamily, maxelem: u32) {
        b.ipset_create(&CreateSpec {
            name: name.into(),
            set_type,
            family,
            revision: 0,
            timeout: Some(300),
            maxelem,
        })
        .unwrap();
    }

    fn write_snap_json(b: &FakeBackend, written_at_ms: i64, body: &str) {
        let json = format!("{{\"version\":1,\"written_at_ms\":{written_at_ms},\"sets\":[{body}]}}\n");
        b.st().files.insert(SNAP_FILE.into(), json.into_bytes());
    }

    fn g4_entries_json(start: u32, count: u32, timeout_s: u32) -> Vec<String> {
        (start..start + count)
            .map(|i| {
                let ip = Ipv4Addr::from(0x0a00_0000 + i);
                format!("[null,\"{ip}\",{timeout_s}]")
            })
            .collect()
    }

    #[test]
    fn restore_recovers_unsent_chunks_preserving_expiry_idempotence_and_per_entry_outcomes() {
        let b = FakeBackend::new();
        // picket6 maxelem=1 so its second entry hits a definitive kernel set_full error while
        // picket-g4 holds the remaining 510 entries in the same 512-entry batch.
        make_timed_set(&b, sets::PICKET6, SetType::HashNetNet, SetFamily::Inet6, 1);
        make_timed_set(
            &b,
            sets::PICKET_G4,
            SetType::HashIp,
            SetFamily::Inet,
            sets::MAXELEM,
        );

        let v6_a = (
            Ipv6Addr::from(0xfd00_u128 << 112 | 1),
            Ipv6Addr::from(0x2001_0db8_u128 << 96 | 1),
        );
        let v6_b = (
            Ipv6Addr::from(0xfd00_u128 << 112 | 2),
            Ipv6Addr::from(0x2001_0db8_u128 << 96 | 2),
        );
        let mut g4_json = g4_entries_json(0, 460, 100);
        // Last 50 entries in the 512-entry batch only have 4 s left and expire during the 5 s
        // timeout before retry runs.
        g4_json.extend(g4_entries_json(460, 50, 4));
        let sets_body = format!(
            "{{\"set\":\"picket6\",\"entries\":[[\"{}\",\"{}\",100],[\"{}\",\"{}\",100]]}},{{\"set\":\"picket-g4\",\"entries\":[{}]}}",
            v6_a.0,
            v6_a.1,
            v6_b.0,
            v6_b.1,
            g4_json.join(",")
        );
        let now_ms = b.wall_ms();
        b.st().uptime = Some(Duration::ZERO);
        write_snap_json(&b, now_ms, &sets_body);

        // Pre-install entry 62 of picket-g4 (batch index 64 — the first entry reported as Timeout)
        // with a longer 120 s timeout to prove idempotent retry neither fails with EEXIST nor
        // leaves an extended expiry behind.
        let inflight_elem = Elem::ip(Ipv4Addr::from(0x0a00_0000 + 62).into());
        assert!(
            b.ipset_add(&[SetOp {
                set: sets::PICKET_G4,
                elem: inflight_elem,
                timeout: Some(120),
            }])[0]
                .is_ok()
        );

        {
            let mut st = b.st();
            st.add_ctl_faults.push_back((64, IpsetError::Timeout));
            st.add_ctl_delay = Duration::from_secs(5);
            st.ctl_log = Some(Vec::new());
        }

        let report = restore(&b, &[sets::PICKET6, sets::PICKET_G4]).unwrap();
        assert_eq!(
            report,
            RestoreReport {
                restored: 461,
                skipped: 50,
                failed: 1,
                clock_earlier: false,
            }
        );

        let log = b.st().ctl_log.take().unwrap();
        assert_eq!(log.len(), 2, "expected initial attempt + 1 recovery retry");
        assert_eq!(
            b.st().ctl_socket_opens,
            2,
            "broken socket must be reopened cleanly"
        );
        match &log[0] {
            // Chunk 0 (64 entries) succeeded; chunk 1 (64 entries) failed on entry 0 and stopped
            // immediately without sending chunks 2..7 (Item 86).
            CtlLog::Add { elems, .. } => assert_eq!(elems.len(), 128),
            other => panic!("expected Add, got {other:?}"),
        }
        match &log[1] {
            CtlLog::Add { set, elems } => {
                assert_eq!(*set, sets::PICKET_G4);
                // Only live transport-failed entries (62..460 = 398) are retried: not the 63
                // already-succeeded entries, not the 1 kernel set_full failure, and not the 50
                // entries that expired during the 5 s timeout.
                assert_eq!(elems.len(), 398);
                assert_eq!(elems[0], inflight_elem);
                assert!(!elems.contains(&Elem::host_pair(v6_b.0.into(), v6_b.1.into())));
            }
            other => panic!("expected Add, got {other:?}"),
        }

        // At t = 10 s (two 5 s calls), every restored entry has exact original expiry T0 + 100 s
        // => 90 s remaining (including the idempotently re-added entry 62).
        let v6_members = b.members(sets::PICKET6);
        assert_eq!(
            v6_members,
            vec![(Elem::host_pair(v6_a.0.into(), v6_a.1.into()), Some(90))]
        );
        let g4_members = b.members(sets::PICKET_G4);
        assert_eq!(g4_members.len(), 460);
        assert!(
            g4_members.iter().all(|(_, t)| *t == Some(90)),
            "all restored entries must share original expiry: {:?}",
            &g4_members[..5]
        );
    }

    #[test]
    fn restore_does_not_truncate_large_healthy_restore_past_recovery_budget() {
        // 5,632 rows = 11 healthy 512-entry batches at 3 s each = 33 s (> 30 s RECOVERY_BUDGET),
        // all with 120 s TTL: healthy restore work must never be truncated.
        let b = FakeBackend::new();
        make_timed_set(
            &b,
            sets::PICKET_G4,
            SetType::HashIp,
            SetFamily::Inet,
            sets::MAXELEM,
        );
        b.st().uptime = Some(Duration::ZERO);
        let body = format!(
            "{{\"set\":\"picket-g4\",\"entries\":[{}]}}",
            g4_entries_json(0, 5632, 120).join(",")
        );
        write_snap_json(&b, b.wall_ms(), &body);
        b.st().add_ctl_delay = Duration::from_secs(3);

        let start = b.mono();
        let rep = restore(&b, &[sets::PICKET_G4]).unwrap();
        assert_eq!(
            rep,
            RestoreReport {
                restored: 5632,
                skipped: 0,
                failed: 0,
                clock_earlier: false,
            }
        );
        assert_eq!(b.mono() - start, Duration::from_secs(33));
        assert_eq!(b.st().ctl_socket_opens, 1);
        let members = b.members(sets::PICKET_G4);
        assert_eq!(members.len(), 5632);
        assert!(
            members.iter().all(|(_, t)| *t == Some(87)),
            "every entry must reflect 120 - 33 = 87 s remaining: {:?}",
            &members[..5]
        );
    }

    #[test]
    fn restore_reages_after_socket_setup_and_per_chunk_ack_waits_and_reopen() {
        // Initial socket open/negotiation takes 4 s, each 64-entry chunk ACK wait takes 2 s,
        // and chunk 1 hits a transient Timeout forcing a clean socket reopen (+4 s) before the
        // remaining live entries are re-aged and sent.
        let b = FakeBackend::new();
        make_timed_set(
            &b,
            sets::PICKET_G4,
            SetType::HashIp,
            SetFamily::Inet,
            sets::MAXELEM,
        );
        b.st().uptime = Some(Duration::ZERO);

        // 220 entries in one batch:
        // - 0..10: TTL 3 s -> expire during initial 4 s socket open/negotiation (skipped before send)
        // - 10..74 (64 live): TTL 30 s -> chunk 0 sent at t=4 s with TTL 26 s; ACK finishes at t=6 s
        // - 74..84: TTL 5 s -> live at t=0 and t=4 s, expired at t=6 s (chunk 1) -> skipped before send
        // - 84..94 (10 entries, TTL 11 s) + 94..148 (54 entries, TTL 30 s): chunk 1 hits Timeout
        //   (t=6..8 s, socket closed); on retry, 4 s reopen moves clock to t=12 s so 84..94 expire
        //   during reopen and are skipped before retry chunk 0 sends.
        // - 94..158 (64 live, TTL 30 s): retry chunk 0 sent at t=12 s with TTL 18 s; ACK finishes at t=14 s
        // - 158..168 (10 entries, TTL 13 s): live at t=12 s, expire during retry chunk 0 ACK wait
        //   (t=14 s) -> skipped before retry chunk 1 sends.
        // - 168..220 (52 live, TTL 30 s): retry chunk 1 sent at t=14 s with TTL 16 s; ACK finishes at t=16 s.
        let mut entries = Vec::new();
        entries.extend(g4_entries_json(0, 10, 3));
        entries.extend(g4_entries_json(10, 64, 30));
        entries.extend(g4_entries_json(74, 10, 5));
        entries.extend(g4_entries_json(84, 10, 11));
        entries.extend(g4_entries_json(94, 64, 30));
        entries.extend(g4_entries_json(158, 10, 13));
        entries.extend(g4_entries_json(168, 52, 30));
        let body = format!("{{\"set\":\"picket-g4\",\"entries\":[{}]}}", entries.join(","));
        write_snap_json(&b, b.wall_ms(), &body);

        {
            let mut st = b.st();
            st.add_ctl_open_delay = Duration::from_secs(4);
            st.add_ctl_chunk_delay = Duration::from_secs(2);
            st.add_ctl_faults.push_back((64, IpsetError::Timeout));
            st.ctl_log = Some(Vec::new());
        }

        let start = b.mono();
        let rep = restore(&b, &[sets::PICKET_G4]).unwrap();
        assert_eq!(
            rep,
            RestoreReport {
                restored: 64 + 64 + 52,
                skipped: 40,
                failed: 0,
                clock_earlier: false,
            }
        );
        assert_eq!(b.st().ctl_socket_opens, 2);
        // Timeline: 4s open + 2s c0 + 2s c1(timeout) + 4s reopen + 2s retry-c0 + 2s retry-c1 = 16s.
        assert_eq!(b.mono() - start, Duration::from_secs(16));
        let members = b.members(sets::PICKET_G4);
        assert_eq!(members.len(), 180);
        // Every restored entry had 30 s at t=0 and finishes at t=16 s => exact 14 s remaining.
        assert!(
            members.iter().all(|(_, t)| *t == Some(14)),
            "all chunks must share exact original expiry: {:?}",
            &members[..5]
        );
        let log = b.st().ctl_log.take().unwrap();
        assert_eq!(log.len(), 2);
        for expired_idx in (0..10u32).chain(74..84u32).chain(84..94u32).chain(158..168u32) {
            let elem = Elem::ip(Ipv4Addr::from(0x0a00_0000 + expired_idx).into());
            assert!(
                !members.iter().any(|(e, _)| *e == elem),
                "expired entry {expired_idx} must not be installed"
            );
        }
    }

    #[test]
    fn restore_bounds_multi_hop_persistent_outage_and_recovery_budget() {
        // 1. Multi-hop transient errors with forward progress recover an entire 512-entry batch.
        let b = FakeBackend::new();
        make_timed_set(
            &b,
            sets::PICKET_G4,
            SetType::HashIp,
            SetFamily::Inet,
            sets::MAXELEM,
        );
        b.st().uptime = Some(Duration::ZERO);
        let body = format!(
            "{{\"set\":\"picket-g4\",\"entries\":[{}]}}",
            g4_entries_json(0, 512, 120).join(",")
        );
        write_snap_json(&b, b.wall_ms(), &body);
        {
            let mut st = b.st();
            st.add_ctl_faults.push_back((64, IpsetError::Io("reset".into())));
            st.add_ctl_faults
                .push_back((128, IpsetError::Decode(DecodeError::Message)));
            st.ctl_log = Some(Vec::new());
        }
        let rep = restore(&b, &[sets::PICKET_G4]).unwrap();
        assert_eq!(
            rep,
            RestoreReport {
                restored: 512,
                skipped: 0,
                failed: 0,
                clock_earlier: false,
            }
        );
        assert_eq!(b.st().ctl_log.as_ref().unwrap().len(), 3);
        assert_eq!(b.st().ctl_socket_opens, 3);
        assert_eq!(b.members(sets::PICKET_G4).len(), 512);

        // 2. Persistent outage across 3 batches (1,536 entries) including entries whose TTL is
        //    consumed by the final unsuccessful retry:
        //    - batch 0: 40 entries with 9 s TTL (still live at t=5 s when retry starts, expired at
        //      t=10 s when retry fails => must be counted as skipped, NOT failed!) + 472 live
        //    - batches 1 & 2: 1,024 entries (100 expired at t=10 s => skipped, 924 live => failed)
        //      must make ZERO ipset_add_ctl_aged calls after zero-progress abort.
        let b = FakeBackend::new();
        make_timed_set(
            &b,
            sets::PICKET_G4,
            SetType::HashIp,
            SetFamily::Inet,
            sets::MAXELEM,
        );
        b.st().uptime = Some(Duration::ZERO);
        let mut all = g4_entries_json(0, 40, 9);
        all.extend(g4_entries_json(40, 472, 120));
        all.extend(g4_entries_json(512, 100, 9));
        all.extend(g4_entries_json(612, 924, 120));
        let body = format!("{{\"set\":\"picket-g4\",\"entries\":[{}]}}", all.join(","));
        write_snap_json(&b, b.wall_ms(), &body);
        {
            let mut st = b.st();
            for _ in 0..10 {
                st.add_ctl_faults.push_back((0, IpsetError::Timeout));
            }
            st.add_ctl_delay = Duration::from_secs(5);
            st.ctl_log = Some(Vec::new());
        }
        let start = b.mono();
        let rep = restore(&b, &[sets::PICKET_G4]).unwrap();
        assert_eq!(
            rep,
            RestoreReport {
                restored: 0,
                skipped: 140,
                failed: 1396,
                clock_earlier: false,
            }
        );
        assert_eq!(
            b.st().ctl_log.as_ref().unwrap().len(),
            2,
            "persistent outage must stop after 1 fresh-socket probe across all batches"
        );
        assert_eq!(b.st().ctl_socket_opens, 2);
        assert_eq!(b.mono() - start, Duration::from_secs(10));

        // 3. Zero-progress attempt exceeding recovery_budget stops without retrying and counts
        //    entries expired during the failed attempt accurately as skipped vs failed.
        let b = FakeBackend::new();
        make_timed_set(
            &b,
            sets::PICKET_G4,
            SetType::HashIp,
            SetFamily::Inet,
            sets::MAXELEM,
        );
        b.st().uptime = Some(Duration::ZERO);
        let mut batch0 = g4_entries_json(0, 30, 4);
        batch0.extend(g4_entries_json(30, 482, 120));
        let body = format!("{{\"set\":\"picket-g4\",\"entries\":[{}]}}", batch0.join(","));
        write_snap_json(&b, b.wall_ms(), &body);
        {
            let mut st = b.st();
            st.add_ctl_faults.push_back((0, IpsetError::Timeout));
            st.add_ctl_delay = Duration::from_secs(5);
            st.ctl_log = Some(Vec::new());
        }
        let rep = restore_with_recovery_budget(&b, &[sets::PICKET_G4], Duration::from_secs(4)).unwrap();
        assert_eq!(
            rep,
            RestoreReport {
                restored: 0,
                skipped: 30,
                failed: 482,
                clock_earlier: false,
            }
        );
        assert_eq!(b.st().ctl_log.as_ref().unwrap().len(), 1);

        // 4. Isolated transient failure on batch 0 whose retry succeeds (even if recovery uses the
        //    entire tight recovery_budget) still allows subsequent healthy batches to restore in
        //    full; an isolated batch hitting MAX_BATCH_RETRIES within restore-wide budget also
        //    leaves subsequent healthy batches intact.
        let b = FakeBackend::new();
        make_timed_set(
            &b,
            sets::PICKET_G4,
            SetType::HashIp,
            SetFamily::Inet,
            sets::MAXELEM,
        );
        b.st().uptime = Some(Duration::ZERO);
        let body = format!(
            "{{\"set\":\"picket-g4\",\"entries\":[{}]}}",
            g4_entries_json(0, 6144, 120).join(",")
        );
        write_snap_json(&b, b.wall_ms(), &body);
        {
            let mut st = b.st();
            // Batch 0 hits one isolated timeout (5 s -> retry succeeds in 3 s -> spent=8 s >= 6 s),
            // followed by 11 healthy batches (3 s each = 33 s healthy work > 30 s).
            st.add_ctl_faults.push_back((64, IpsetError::Timeout));
            st.add_ctl_delay = Duration::from_secs(3);
            st.ctl_log = Some(Vec::new());
        }
        let rep = restore_with_recovery_budget(&b, &[sets::PICKET_G4], Duration::from_secs(6)).unwrap();
        assert_eq!(
            rep,
            RestoreReport {
                restored: 6144,
                skipped: 0,
                failed: 0,
                clock_earlier: false,
            }
        );
        // 2 calls for batch 0 + 11 healthy calls for batches 1..12 = 13 calls.
        assert_eq!(b.st().ctl_log.as_ref().unwrap().len(), 13);

        // 5. Per-batch retry cap bounds a single flaky batch while still allowing a subsequent
        //    healthy batch when restore-wide budget remains.
        let b = FakeBackend::new();
        make_timed_set(
            &b,
            sets::PICKET_G4,
            SetType::HashIp,
            SetFamily::Inet,
            sets::MAXELEM,
        );
        b.st().uptime = Some(Duration::ZERO);
        let body = format!(
            "{{\"set\":\"picket-g4\",\"entries\":[{}]}}",
            g4_entries_json(0, 1024, 120).join(",")
        );
        write_snap_json(&b, b.wall_ms(), &body);
        {
            let mut st = b.st();
            for _ in 0..=MAX_BATCH_RETRIES {
                st.add_ctl_faults.push_back((10, IpsetError::Timeout));
            }
            st.ctl_log = Some(Vec::new());
        }
        let rep = restore(&b, &[sets::PICKET_G4]).unwrap();
        assert_eq!(b.st().ctl_log.as_ref().unwrap().len(), 1 + MAX_BATCH_RETRIES + 1);
        assert_eq!(
            rep,
            RestoreReport {
                restored: 10 * (1 + MAX_BATCH_RETRIES) + 512,
                skipped: 0,
                failed: 512 - 10 * (1 + MAX_BATCH_RETRIES),
                clock_earlier: false,
            }
        );
    }

    #[test]
    fn entries_expiring_before_a_retry_leave_the_retry_budget_for_live_entries() {
        let b = FakeBackend::new();
        make_timed_set(
            &b,
            sets::PICKET_G4,
            SetType::HashIp,
            SetFamily::Inet,
            sets::MAXELEM,
        );
        let batches = MAX_TOTAL_RETRIES as u32;
        let rows = BATCH as u32;
        let mut entries = Vec::new();
        for batch in 0..batches {
            // The first attempt for this batch ends at the entry's original expiry.
            entries.extend(g4_entries_json(batch * rows, rows, batch + 1));
        }
        entries.extend(g4_entries_json(batches * rows, rows + 1, 120));
        let body = format!(r#"{{"set":"picket-g4","entries":[{}]}}"#, entries.join(","));
        write_snap_json(&b, b.wall_ms(), &body);
        {
            let mut st = b.st();
            st.uptime = Some(Duration::ZERO);
            st.add_ctl_delay = Duration::from_secs(1);
            st.ctl_log = Some(Vec::new());
            for _ in 0..=batches {
                st.add_ctl_faults.push_back((0, IpsetError::Timeout));
            }
        }
        let rep = restore(&b, &[sets::PICKET_G4]).unwrap();
        assert_eq!(rep.skipped, MAX_TOTAL_RETRIES * BATCH);
        assert_eq!(
            rep.restored,
            BATCH + 1,
            "the live batch retries, then the last row restores"
        );
        assert_eq!(rep.failed, 0);
        assert_eq!(b.st().ctl_log.as_ref().unwrap().len(), MAX_TOTAL_RETRIES + 3);
    }

    #[test]
    fn restore_bounds_recurring_partial_ack_timeouts_across_batches() {
        // 1. Recurring partial transport failures (1 ACK + 5 s Timeout on every call across 6
        //    batches = 3,072 entries): initial partial failures charge RECOVERY_BUDGET (30 s),
        //    aborting after 6 timed-out calls (4 on batch 0 + 2 on batch 1) so batches 2..5 make
        //    ZERO further calls and incur ZERO additional timeouts.
        let b = FakeBackend::new();
        make_timed_set(
            &b,
            sets::PICKET_G4,
            SetType::HashIp,
            SetFamily::Inet,
            sets::MAXELEM,
        );
        b.st().uptime = Some(Duration::ZERO);
        let body = format!(
            "{{\"set\":\"picket-g4\",\"entries\":[{}]}}",
            g4_entries_json(0, 3072, 120).join(",")
        );
        write_snap_json(&b, b.wall_ms(), &body);
        {
            let mut st = b.st();
            for _ in 0..50 {
                st.add_ctl_faults.push_back((1, IpsetError::Timeout));
            }
            st.add_ctl_delay = Duration::from_secs(5);
            st.ctl_log = Some(Vec::new());
        }
        let start = b.mono();
        let rep = restore(&b, &[sets::PICKET_G4]).unwrap();
        assert_eq!(
            b.st().ctl_log.as_ref().unwrap().len(),
            6,
            "30 s RECOVERY_BUDGET must cap recurring 1-ACK+5s-Timeout failures across all batches"
        );
        assert_eq!(b.mono() - start, Duration::from_secs(30));
        assert_eq!(
            rep,
            RestoreReport {
                restored: 6,
                skipped: 0,
                failed: 3066,
                clock_earlier: false,
            }
        );

        // 2. Recurring zero-delay partial failures (1 ACK + Io across 10 batches = 5,120 entries):
        //    MAX_TOTAL_RETRIES (16) caps total retries and aborts remaining batches cleanly.
        let b = FakeBackend::new();
        make_timed_set(
            &b,
            sets::PICKET_G4,
            SetType::HashIp,
            SetFamily::Inet,
            sets::MAXELEM,
        );
        b.st().uptime = Some(Duration::ZERO);
        let body = format!(
            "{{\"set\":\"picket-g4\",\"entries\":[{}]}}",
            g4_entries_json(0, 5120, 120).join(",")
        );
        write_snap_json(&b, b.wall_ms(), &body);
        {
            let mut st = b.st();
            for _ in 0..100 {
                st.add_ctl_faults.push_back((1, IpsetError::Io("enobufs".into())));
            }
            st.ctl_log = Some(Vec::new());
        }
        let rep = restore(&b, &[sets::PICKET_G4]).unwrap();
        // 5 batches × (1 initial + 3 retries) = 20 calls (15 retries), then batch 5 does 1 initial
        // + 1 retry (reaching 16 retries) and aborts -> 22 calls total; batches 6..9 make 0 calls.
        assert_eq!(b.st().ctl_log.as_ref().unwrap().len(), 22);
        assert_eq!(
            rep,
            RestoreReport {
                restored: 22,
                skipped: 0,
                failed: 5098,
                clock_earlier: false,
            }
        );
    }

    #[test]
    fn restore_preserves_submillisecond_duration_precision_at_send_and_accounting() {
        // 1. Exact boundary matrix on Ctx::remaining_secs with sub-millisecond elapsed time.
        let m0 = Duration::from_secs(100);
        assert_eq!(
            Ctx::<FakeBackend>::remaining_secs(m0, Duration::ZERO, 2, m0),
            Some(2)
        );
        assert_eq!(
            Ctx::<FakeBackend>::remaining_secs(m0, Duration::ZERO, 2, m0 + Duration::from_nanos(1)),
            Some(1)
        );
        assert_eq!(
            Ctx::<FakeBackend>::remaining_secs(m0, Duration::ZERO, 2, m0 + Duration::from_nanos(999_999_999)),
            Some(1)
        );
        assert_eq!(
            Ctx::<FakeBackend>::remaining_secs(m0, Duration::ZERO, 2, m0 + Duration::from_secs(1)),
            Some(1)
        );
        assert_eq!(
            Ctx::<FakeBackend>::remaining_secs(
                m0,
                Duration::ZERO,
                2,
                m0 + Duration::from_nanos(1_000_000_001)
            ),
            None
        );
        // Exact reported case: saved 2 s, elapsed 1.0005 s => 999.5 ms remaining => expired (None).
        assert_eq!(
            Ctx::<FakeBackend>::remaining_secs(m0, Duration::ZERO, 2, m0 + Duration::from_micros(1_000_500)),
            None
        );
        // Fractional uptime + fractional mono elapsed crossing the exact 1.0 s boundary.
        assert_eq!(
            Ctx::<FakeBackend>::remaining_secs(
                m0,
                Duration::from_micros(400),
                2,
                m0 + Duration::from_micros(999_600)
            ),
            Some(1)
        );
        assert_eq!(
            Ctx::<FakeBackend>::remaining_secs(
                m0,
                Duration::from_micros(400),
                2,
                m0 + Duration::from_nanos(999_600_001)
            ),
            None
        );

        // 2. End-to-end send-time precision across open delay: exact 1.0 s vs 1 s + 1 ns vs 1.0005 s.
        for (open_delay, expect_2s_live) in [
            (Duration::from_secs(1), true),
            (Duration::from_nanos(1_000_000_001), false),
            (Duration::from_micros(1_000_500), false),
        ] {
            let b = FakeBackend::new();
            make_timed_set(
                &b,
                sets::PICKET_G4,
                SetType::HashIp,
                SetFamily::Inet,
                sets::MAXELEM,
            );
            b.st().uptime = Some(Duration::ZERO);
            let body = "{\"set\":\"picket-g4\",\"entries\":[[null,\"10.9.0.1\",2],[null,\"10.9.0.2\",3]]}";
            write_snap_json(&b, b.wall_ms(), body);
            b.st().add_ctl_open_delay = open_delay;
            let rep = restore(&b, &[sets::PICKET_G4]).unwrap();
            let members = b.members(sets::PICKET_G4);
            if expect_2s_live {
                assert_eq!(
                    rep,
                    RestoreReport {
                        restored: 2,
                        skipped: 0,
                        failed: 0,
                        clock_earlier: false,
                    }
                );
                assert_eq!(members.len(), 2);
                assert_eq!(members[0].1, Some(1));
                assert_eq!(members[1].1, Some(2));
            } else {
                assert_eq!(
                    rep,
                    RestoreReport {
                        restored: 1,
                        skipped: 1,
                        failed: 0,
                        clock_earlier: false,
                    },
                    "open_delay={open_delay:?}"
                );
                assert_eq!(members.len(), 1);
                assert_eq!(members[0].0, Elem::ip(Ipv4Addr::new(10, 9, 0, 2).into()));
                assert_eq!(members[0].1, Some(1));
            }
        }

        // 3. Fractional uptime (1.0005 s) skips a saved 2 s entry immediately without sending.
        let b = FakeBackend::new();
        make_timed_set(
            &b,
            sets::PICKET_G4,
            SetType::HashIp,
            SetFamily::Inet,
            sets::MAXELEM,
        );
        b.st().uptime = Some(Duration::from_micros(1_000_500));
        let body = "{\"set\":\"picket-g4\",\"entries\":[[null,\"10.9.0.1\",2],[null,\"10.9.0.2\",3]]}";
        write_snap_json(&b, b.wall_ms(), body);
        let rep = restore(&b, &[sets::PICKET_G4]).unwrap();
        assert_eq!(
            rep,
            RestoreReport {
                restored: 1,
                skipped: 1,
                failed: 0,
                clock_earlier: false,
            }
        );
        assert_eq!(
            b.members(sets::PICKET_G4),
            vec![(Elem::ip(Ipv4Addr::new(10, 9, 0, 2).into()), Some(1))]
        );

        // 4. Final unsuccessful attempt accounting at exact 1.0 s vs 1 s + 1 ns vs 1.0005 s:
        //    at 1.0005 s (999.5 ms remaining), saved 2 s must be counted as skipped, NOT failed.
        for (fail_delay, want_skipped, want_failed) in [
            (Duration::from_secs(1), 0usize, 2usize),
            (Duration::from_nanos(1_000_000_001), 1, 1),
            (Duration::from_micros(1_000_500), 1, 1),
        ] {
            let b = FakeBackend::new();
            make_timed_set(
                &b,
                sets::PICKET_G4,
                SetType::HashIp,
                SetFamily::Inet,
                sets::MAXELEM,
            );
            b.st().uptime = Some(Duration::ZERO);
            let body = "{\"set\":\"picket-g4\",\"entries\":[[null,\"10.9.0.1\",2],[null,\"10.9.0.2\",3]]}";
            write_snap_json(&b, b.wall_ms(), body);
            {
                let mut st = b.st();
                st.add_ctl_faults.push_back((0, IpsetError::Timeout));
                st.add_ctl_delay = fail_delay;
            }
            let rep = restore_with_recovery_budget(&b, &[sets::PICKET_G4], Duration::from_secs(1)).unwrap();
            assert_eq!(
                rep,
                RestoreReport {
                    restored: 0,
                    skipped: want_skipped,
                    failed: want_failed,
                    clock_earlier: false,
                },
                "fail_delay={fail_delay:?}"
            );
        }
    }

    #[test]
    fn restore_enforces_recovery_budget_after_expiring_failed_batches_before_later_live_row() {
        let rows = BATCH as u32;

        // 1. Six failing 5 s batches whose residual entries all expire before any retry can run
        //    exhaust RECOVERY_BUDGET (30 s) without charging phantom retries, and MUST abort
        //    before a later live row (and accurately skip a later expired row).
        let b = FakeBackend::new();
        make_timed_set(
            &b,
            sets::PICKET_G4,
            SetType::HashIp,
            SetFamily::Inet,
            sets::MAXELEM,
        );
        let mut entries = Vec::new();
        for batch in 0..6u32 {
            // Expiring right as each 5 s failing batch completes.
            entries.extend(g4_entries_json(batch * rows, rows, (batch + 1) * 5));
        }
        // Later live row (600 s) + later already-expired row (10 s).
        entries.extend(g4_entries_json(6 * rows, 1, 600));
        entries.extend(g4_entries_json(6 * rows + 1, 1, 10));
        let body = format!(r#"{{"set":"picket-g4","entries":[{}]}}"#, entries.join(","));
        write_snap_json(&b, b.wall_ms(), &body);
        {
            let mut st = b.st();
            st.uptime = Some(Duration::ZERO);
            st.add_ctl_delay = Duration::from_secs(5);
            st.ctl_log = Some(Vec::new());
            for _ in 0..10 {
                st.add_ctl_faults.push_back((0, IpsetError::Timeout));
            }
        }
        let t0 = b.mono();
        let rep = restore(&b, &[sets::PICKET_G4]).unwrap();
        assert_eq!(b.mono() - t0, RECOVERY_BUDGET);
        assert_eq!(
            b.st().ctl_log.as_ref().unwrap().len(),
            6,
            "later live row must not issue another failing call after recovery budget is spent"
        );
        assert_eq!(
            rep,
            RestoreReport {
                restored: 0,
                skipped: 6 * BATCH + 1,
                failed: 1,
                clock_earlier: false,
            }
        );

        // 2. Zero-progress fresh-socket retry whose residual entries expire before attempts == 2
        //    still trips transport_aborted so a later live row makes zero extra calls.
        let b = FakeBackend::new();
        make_timed_set(
            &b,
            sets::PICKET_G4,
            SetType::HashIp,
            SetFamily::Inet,
            sets::MAXELEM,
        );
        let mut entries = g4_entries_json(0, rows, 9); // live after attempt 0 (5 s), expired after attempt 1 (10 s)
        entries.extend(g4_entries_json(rows, 1, 600)); // later live row
        let body = format!(r#"{{"set":"picket-g4","entries":[{}]}}"#, entries.join(","));
        write_snap_json(&b, b.wall_ms(), &body);
        {
            let mut st = b.st();
            st.uptime = Some(Duration::ZERO);
            st.add_ctl_delay = Duration::from_secs(5);
            st.ctl_log = Some(Vec::new());
            for _ in 0..5 {
                st.add_ctl_faults.push_back((0, IpsetError::Timeout));
            }
        }
        let t0 = b.mono();
        let rep = restore(&b, &[sets::PICKET_G4]).unwrap();
        assert_eq!(b.mono() - t0, Duration::from_secs(10));
        assert_eq!(
            b.st().ctl_log.as_ref().unwrap().len(),
            2,
            "zero-progress fresh-socket retry must abort before later live row"
        );
        assert_eq!(
            rep,
            RestoreReport {
                restored: 0,
                skipped: BATCH,
                failed: 1,
                clock_earlier: false,
            }
        );

        // 3. Successful recovery reaching recovery_budget does NOT trip transport_aborted: the
        //    subsequent live batch still restores normally.
        let b = FakeBackend::new();
        make_timed_set(
            &b,
            sets::PICKET_G4,
            SetType::HashIp,
            SetFamily::Inet,
            sets::MAXELEM,
        );
        let body = format!(
            r#"{{"set":"picket-g4","entries":[{}]}}"#,
            g4_entries_json(0, 2 * rows, 120).join(",")
        );
        write_snap_json(&b, b.wall_ms(), &body);
        {
            let mut st = b.st();
            st.uptime = Some(Duration::ZERO);
            st.add_ctl_delay = Duration::from_secs(5);
            st.add_ctl_faults.push_back((0, IpsetError::Timeout));
            st.ctl_log = Some(Vec::new());
        }
        let rep = restore_with_recovery_budget(&b, &[sets::PICKET_G4], Duration::from_secs(10)).unwrap();
        assert_eq!(
            rep,
            RestoreReport {
                restored: 2 * BATCH,
                skipped: 0,
                failed: 0,
                clock_earlier: false,
            }
        );
        assert_eq!(b.st().ctl_log.as_ref().unwrap().len(), 3);
    }

    #[test]
    fn restore_clamps_retry_ack_wait_to_remaining_recovery_budget_while_initial_stays_uncapped() {
        let rows = BATCH as u32;
        let b = FakeBackend::new();
        make_timed_set(
            &b,
            sets::PICKET_G4,
            SetType::HashIp,
            SetFamily::Inet,
            sets::MAXELEM,
        );
        // 2 batches: batch 1 fails attempt 0 (taking 29 s), leaving 1 s of recovery budget;
        // attempt 1's 5 s ACK wait must clamp to that remaining 1 s (total 30 s, never 34 s).
        let body = format!(
            r#"{{"set":"picket-g4","entries":[{}]}}"#,
            g4_entries_json(0, 2 * rows, 600).join(",")
        );
        write_snap_json(&b, b.wall_ms(), &body);
        {
            let mut st = b.st();
            st.uptime = Some(Duration::ZERO);
            st.add_ctl_delay = Duration::from_secs(29);
            st.add_ctl_faults.push_back((0, IpsetError::Timeout));
            st.ctl_log = Some(Vec::new());
        }
        let t0 = b.mono();
        let rep = restore_with_recovery_budget(&b, &[sets::PICKET_G4], Duration::from_secs(30)).unwrap();
        assert_eq!(
            b.mono() - t0,
            Duration::from_secs(30),
            "retry attempt must clamp its I/O wait to the remaining 1 s recovery budget"
        );
        assert_eq!(
            b.st().ctl_log.as_ref().unwrap().len(),
            2,
            "must stop after clamped retry exhausts budget without sending batch 2"
        );
        // Earlier confirmed 64-entry chunks in the retry survive (`BATCH - 64` restored); only
        // the final timed-out 64-entry chunk and unsent batch 2 fail (`64 + BATCH`).
        const CHUNK: usize = 64;
        assert_eq!(
            rep,
            RestoreReport {
                restored: BATCH - CHUNK,
                skipped: 0,
                failed: CHUNK + BATCH,
                clock_earlier: false,
            }
        );

        // Healthy initial batch (`attempts == 0`) stays uncapped even with a 35 s slow write.
        let b2 = FakeBackend::new();
        make_timed_set(
            &b2,
            sets::PICKET_G4,
            SetType::HashIp,
            SetFamily::Inet,
            sets::MAXELEM,
        );
        let body2 = format!(
            r#"{{"set":"picket-g4","entries":[{}]}}"#,
            g4_entries_json(0, rows, 600).join(",")
        );
        write_snap_json(&b2, b2.wall_ms(), &body2);
        {
            let mut st = b2.st();
            st.uptime = Some(Duration::ZERO);
            st.add_ctl_delay = Duration::from_secs(35);
        }
        let rep2 = restore_with_recovery_budget(&b2, &[sets::PICKET_G4], Duration::from_secs(30)).unwrap();
        assert_eq!(rep2.restored, BATCH);
        assert_eq!(rep2.failed, 0);
    }

    #[test]
    fn restore_ttl_refresh_does_not_reset_failed_chunk_recovery_clock() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Wraps `FakeBackend` so chunk 0 (64 entries) succeeds cleanly, and chunk 1 samples TTLs
        // at `t_chunk_start`, spends 4 s before a post-`set_timeout` TTL refresh on the SAME chunk
        // indices, then spends 2 s more before failing with `Timeout` (total 6 s). With a 5 s
        // recovery budget, restore must charge the full 6 s and stop without retrying.
        struct RefreshingClockBackend {
            inner: FakeBackend,
            calls: AtomicUsize,
        }

        impl Backend for RefreshingClockBackend {
            fn ipset_header(&self, name: &str) -> Result<Option<crate::ipset::SetHeader>, IpsetError> {
                self.inner.ipset_header(name)
            }
            fn ipset_create(&self, spec: &CreateSpec) -> Result<(), IpsetError> {
                self.inner.ipset_create(spec)
            }
            fn ipset_destroy(&self, name: &str) -> Result<(), IpsetError> {
                self.inner.ipset_destroy(name)
            }
            fn ipset_list_observed(
                &self,
                name: &str,
                sink: &mut dyn FnMut(crate::ipset::Member, Duration),
            ) -> Result<crate::ipset::SetHeader, IpsetError> {
                self.inner.ipset_list_observed(name, sink)
            }
            fn ipset_list_sets(
                &self,
                name: &str,
                sink: &mut dyn FnMut(crate::ipset::SetMember),
            ) -> Result<crate::ipset::SetHeader, IpsetError> {
                self.inner.ipset_list_sets(name, sink)
            }
            fn ipset_add_ctl(&self, ops: &[SetOp]) -> Vec<Result<(), IpsetError>> {
                self.inner.ipset_add_ctl(ops)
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
                _deadline: Option<Duration>,
                timeout_at: &mut dyn FnMut(usize, Duration) -> Option<Duration>,
            ) -> Vec<AgedAddResult> {
                self.calls.fetch_add(1, Ordering::Relaxed);
                let mut out = vec![AgedAddResult::Skipped; ops.len()];
                // Chunk 0 (first 64 entries) succeeds at t = 0.
                let chunk0_end = ops.len().min(64);
                let t0 = self.inner.mono();
                for (i, item) in out.iter_mut().enumerate().take(chunk0_end) {
                    if timeout_at(i, t0).is_some() {
                        *item = AgedAddResult::Added;
                    }
                }
                if chunk0_end == ops.len() {
                    return out;
                }
                // Chunk 1 starts at t = 0, spends 4 s before TTL refresh (re-invoking `timeout_at`
                // on the same indices), then spends 2 s more and fails with `Timeout` (total 6 s).
                let c1_start = self.inner.mono();
                for i in chunk0_end..ops.len() {
                    let _ = timeout_at(i, c1_start);
                }
                self.inner.advance(Duration::from_secs(4));
                let refreshed = self.inner.mono();
                for i in chunk0_end..ops.len() {
                    let _ = timeout_at(i, refreshed);
                }
                self.inner.advance(Duration::from_secs(2));
                out[chunk0_end..].fill(AgedAddResult::Err(IpsetError::Timeout));
                out
            }
            fn ipset_del_ctl(&self, ops: &[SetOp]) -> Vec<Result<(), IpsetError>> {
                self.inner.ipset_del_ctl(ops)
            }
            fn ipset_add(&self, ops: &[SetOp]) -> Vec<Result<(), IpsetError>> {
                self.inner.ipset_add(ops)
            }
            fn ipset_del(&self, ops: &[SetOp]) -> Vec<Result<(), IpsetError>> {
                self.inner.ipset_del(ops)
            }
            fn ipset_probe(&self) -> Result<(), IpsetError> {
                self.inner.ipset_probe()
            }
            fn save(
                &self,
                family: crate::iptables::Family,
                table: crate::iptables::TableName,
            ) -> Result<String, crate::iptables::ExecError> {
                self.inner.save(family, table)
            }
            fn restore(
                &self,
                family: crate::iptables::Family,
                text: &str,
            ) -> Result<(), crate::iptables::ExecError> {
                self.inner.restore(family, text)
            }
            fn addresses(&self) -> Result<Vec<crate::iptables::nat::IfAddr>, crate::iptables::ExecError> {
                self.inner.addresses()
            }
            fn wall_ms(&self) -> i64 {
                self.inner.wall_ms()
            }
            fn mono(&self) -> Duration {
                self.inner.mono()
            }
            fn uptime(&self) -> Option<Duration> {
                self.inner.uptime()
            }
            fn read_file(&self, name: &str, max: u64) -> io::Result<Option<Vec<u8>>> {
                self.inner.read_file(name, max)
            }
            fn open_file(&self, name: &str) -> io::Result<Option<Box<dyn Read + Send>>> {
                self.inner.open_file(name)
            }
            fn write_file(
                &self,
                name: &str,
                write: &mut dyn FnMut(&mut dyn io::Write) -> io::Result<()>,
            ) -> io::Result<()> {
                self.inner.write_file(name, write)
            }
            fn remove_file(&self, name: &str) -> io::Result<()> {
                self.inner.remove_file(name)
            }
        }

        let inner = FakeBackend::new();
        make_timed_set(
            &inner,
            sets::PICKET_G4,
            SetType::HashIp,
            SetFamily::Inet,
            sets::MAXELEM,
        );
        // 80 rows -> chunk 0 (64 rows) succeeds, chunk 1 (16 rows) spends 4 s + TTL refresh + 2 s.
        let body = format!(
            r#"{{"set":"picket-g4","entries":[{}]}}"#,
            g4_entries_json(0, 80, 600).join(",")
        );
        write_snap_json(&inner, inner.wall_ms(), &body);
        inner.st().uptime = Some(Duration::ZERO);
        let b = RefreshingClockBackend {
            inner,
            calls: AtomicUsize::new(0),
        };
        let rep = restore_with_recovery_budget(&b, &[sets::PICKET_G4], Duration::from_secs(5)).unwrap();
        assert_eq!(
            b.calls.load(Ordering::Relaxed),
            1,
            "full 6 s failed chunk duration must exhaust the 5 s recovery budget without retrying"
        );
        assert_eq!(rep.restored, 64);
        assert_eq!(rep.failed, 16);
    }
}
