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
    uptime_ms: i64,
    /// Elapsed time from writing to the start of the restore.
    elapsed_ms: Option<i64>,
    /// Monotonic time at the start of the restore.
    mono_start: Duration,
    /// Monotonic time budget for transport-recovery overhead (not healthy initial batches).
    recovery_budget: Duration,
    /// Monotonic time spent in transport-recovery retries or zero-progress transport failures.
    recovery_spent: Duration,
    /// Total transport-recovery retries issued across all batches.
    total_retries: usize,
    /// Set once a fresh-socket retry makes zero progress (or recovery budget runs out on a
    /// zero-progress failure) so a persistent outage does not pay a timeout on remaining batches.
    transport_aborted: bool,
    /// Entries waiting for the next batch, each with what it had left at stop (ms).
    batch: Vec<(&'static str, Elem, i64)>,
    per_set: usize,
    report: RestoreReport,
}

impl<B: Backend + ?Sized> Ctx<'_, B> {
    /// Elapsed time from writing until `now`: the start's, plus how long the restore has run.
    fn elapsed_at(mono_start: Duration, start: i64, now: Duration) -> i64 {
        let ran = now.saturating_sub(mono_start).as_millis();
        start.saturating_add(i64::try_from(ran).unwrap_or(i64::MAX))
    }

    /// Elapsed time from writing until now.
    fn elapsed_now(&self, start: i64) -> i64 {
        Self::elapsed_at(self.mono_start, start, self.b.mono())
    }

    /// Classifies unresolved entries when giving up on a batch: entries whose remaining TTL was
    /// consumed by the final unsuccessful attempt are counted as `skipped` (expired), and only
    /// entries still having `>= 1 s` left are counted as `failed`.
    fn account_unresolved(&mut self, start: i64, pending: &mut Vec<(&'static str, Elem, i64)>) {
        let elapsed = self.elapsed_now(start);
        for (_, _, t_ms) in pending.drain(..) {
            if t_ms - elapsed < 1000 {
                self.report.skipped += 1;
            } else {
                self.report.failed += 1;
            }
        }
    }

    /// Flushes buffered entries with per-chunk re-aging (after socket open/negotiation and prior
    /// chunk ACK waits) and bounded fresh-socket recovery for transport-interrupted/unsent entries.
    ///
    /// Healthy restores never consume `recovery_budget`. Already-succeeded entries, expired
    /// entries, and definitive per-entry kernel/protocol failures are never retried.
    fn flush(&mut self) {
        if self.batch.is_empty() {
            return;
        }
        let Some(start) = self.elapsed_ms else {
            self.batch.clear();
            return;
        };
        let mut pending = std::mem::take(&mut self.batch);
        let mut live: Vec<(&'static str, Elem, i64)> = Vec::with_capacity(pending.len());
        let mut ops: Vec<AgedAddOp> = Vec::with_capacity(pending.len());
        let mut batch_retries = 0usize;

        loop {
            let elapsed = self.elapsed_now(start);
            live.clear();
            ops.clear();
            for (set, elem, t_ms) in pending.drain(..) {
                if t_ms - elapsed < 1000 {
                    // Ran out while the restore was reading, adding, or recovering earlier entries.
                    self.report.skipped += 1;
                    continue;
                }
                live.push((set, elem, t_ms));
                ops.push(AgedAddOp { set, elem });
            }
            if ops.is_empty() {
                break;
            }
            if self.transport_aborted {
                self.report.failed += ops.len();
                break;
            }

            let mono_start = self.mono_start;
            let attempt_start = self.b.mono();
            let results = self.b.ipset_add_ctl_aged(&ops, &mut |idx, now| {
                let cur_elapsed = Self::elapsed_at(mono_start, start, now);
                let left_ms = live[idx].2 - cur_elapsed;
                if left_ms < 1000 {
                    None
                } else {
                    Some(u32::try_from(left_ms / 1000).unwrap_or(MAX_TIMEOUT_S))
                }
            });
            let attempt_dur = self.b.mono().saturating_sub(attempt_start);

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
            // Charge recovery overhead only for recovery retries or zero-progress initial
            // transport failures, never for healthy restore work.
            if batch_retries > 0 || (!pending.is_empty() && socket_resolved == 0) {
                self.recovery_spent = self.recovery_spent.saturating_add(attempt_dur);
            }
            if pending.is_empty() {
                break;
            }

            let can_retry = batch_retries < MAX_BATCH_RETRIES
                && self.total_retries < MAX_TOTAL_RETRIES
                && self.recovery_spent < self.recovery_budget;
            if (batch_retries > 0 && socket_resolved == 0) || (!can_retry && socket_resolved == 0) {
                // Fresh socket made zero progress (or recovery budget ran out on a zero-progress
                // failure): abort further transport calls so a persistent outage does not pay a
                // timeout per batch.
                self.transport_aborted = true;
                self.account_unresolved(start, &mut pending);
                break;
            }
            if !can_retry {
                self.account_unresolved(start, &mut pending);
                break;
            }
            batch_retries += 1;
            self.total_retries += 1;
        }
        pending.clear();
        self.batch = pending;
    }

    fn entry(&mut self, set: &'static str, src: Option<IpAddr>, dst: IpAddr, t: u64) {
        let Some(start) = self.elapsed_ms else { return };
        if self.per_set >= sets::MAXELEM as usize {
            self.report.skipped += 1;
            return;
        }
        let t_ms = i64::from(u32::try_from(t).map_or(MAX_TIMEOUT_S, |t| t.min(MAX_TIMEOUT_S))) * 1000;
        // Already out by the elapsed time at the start (aged again when its chunk is sent).
        if t_ms - start < 1000 {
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
            if t_ms - self.elapsed_now(start) < 1000 {
                self.report.skipped += 1;
            } else {
                self.report.failed += 1;
            }
            return;
        }
        self.batch.push((set, elem, t_ms));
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
                    let diff = self.0.now_ms.saturating_sub(w);
                    self.0.elapsed_ms = Some(diff.max(self.0.uptime_ms));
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
    let uptime_ms = b
        .uptime()
        .map(|u| i64::try_from(u.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    let mut ctx = Ctx {
        b,
        targets,
        now_ms: b.wall_ms(),
        uptime_ms,
        elapsed_ms: None,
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

        // 4. Exhausting recovery_budget during batch 0 recovery stops further retries on batch 0
        //    (accurately splitting expired vs live unresolved entries) while still allowing
        //    subsequent healthy batch 1 to restore cleanly.
        let b = FakeBackend::new();
        make_timed_set(
            &b,
            sets::PICKET_G4,
            SetType::HashIp,
            SetFamily::Inet,
            sets::MAXELEM,
        );
        b.st().uptime = Some(Duration::ZERO);
        let mut two_batches = g4_entries_json(0, 64, 120); // batch 0 attempt 0 succeeds
        two_batches.extend(g4_entries_json(64, 64, 120)); // batch 0 retry 1 succeeds
        two_batches.extend(g4_entries_json(128, 20, 9)); // batch 0 retry 1 fails -> expired at t=10s
        two_batches.extend(g4_entries_json(148, 364, 120)); // batch 0 retry 1 fails -> still live
        two_batches.extend(g4_entries_json(512, 512, 120)); // batch 1 healthy -> all restored!
        let body = format!(
            "{{\"set\":\"picket-g4\",\"entries\":[{}]}}",
            two_batches.join(",")
        );
        write_snap_json(&b, b.wall_ms(), &body);
        {
            let mut st = b.st();
            st.add_ctl_faults.push_back((64, IpsetError::Timeout)); // batch 0 attempt 0 (5 s)
            st.add_ctl_faults.push_back((64, IpsetError::Timeout)); // batch 0 retry 1 (5 s -> spent=5s >= 4s!)
            st.add_ctl_delay = Duration::from_secs(5);
            st.ctl_log = Some(Vec::new());
        }
        let rep = restore_with_recovery_budget(&b, &[sets::PICKET_G4], Duration::from_secs(4)).unwrap();
        assert_eq!(
            rep,
            RestoreReport {
                restored: 64 + 64 + 512,
                skipped: 20,
                failed: 364,
                clock_earlier: false,
            }
        );
        // 2 calls for batch 0 (attempt 0 + retry 1; retry 2 blocked by recovery_budget) + 1 healthy
        // call for batch 1.
        assert_eq!(b.st().ctl_log.as_ref().unwrap().len(), 3);

        // 5. Per-batch retry cap bounds even partial-progress flaky loops.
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
            for _ in 0..=MAX_BATCH_RETRIES + 1 {
                st.add_ctl_faults.push_back((10, IpsetError::Timeout));
            }
            st.ctl_log = Some(Vec::new());
        }
        let rep = restore(&b, &[sets::PICKET_G4]).unwrap();
        assert_eq!(b.st().ctl_log.as_ref().unwrap().len(), 1 + MAX_BATCH_RETRIES);
        assert_eq!(
            rep,
            RestoreReport {
                restored: 10 * (1 + MAX_BATCH_RETRIES),
                skipped: 0,
                failed: 512 - 10 * (1 + MAX_BATCH_RETRIES),
                clock_earlier: false,
            }
        );
    }
}
