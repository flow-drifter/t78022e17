//! A minimal blocking ipset client on a `NETLINK_NETFILTER` socket (netlink-sys), speaking the
//! messages in [`super::proto`]. Each instance owns one socket; the helper keeps one for the fast
//! path (`ensure`/`delete` and the watchdog probe) and one for everything else, so an `ensure`
//! never queues behind a dump (edge-firewall.md §4).

use std::collections::HashMap;
use std::io;
use std::time::Duration;

use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_NETFILTER};
use rustix::net::sockopt::{Timeout, set_socket_timeout};

use super::proto::{
    self, CreateSpec, Elem, Member, Reply, Request, SetFamily, SetHeader, SetMember, SetType,
};
use super::{AgedAddResult, IpsetError};

/// `MSG_TRUNC` (linux/socket.h): `recv` returns the datagram's real length, so a truncated read
/// is detected instead of silently losing messages.
const MSG_TRUNC: i32 = 0x20;
/// Receive buffer per datagram. The kernel's netlink dump skbs are at most 32 KiB (or one
/// page with large pages); 256 KiB leaves headroom.
const RECV_BUF: usize = 256 * 1024;
/// Per-`recv` timeout: a stalled kernel reply fails the call instead of hanging the worker.
const IO_TIMEOUT: Duration = Duration::from_secs(5);
/// Smallest non-zero socket timeout passed to `SO_RCVTIMEO`/`SO_SNDTIMEO` (zero disables timeout).
const MIN_SOCKET_TIMEOUT: Duration = Duration::from_millis(1);
/// Maximum wall-clock span `[lo, hi]` allowed across a syscall (`sendmsg` or `recvmsg`) that
/// triggers Linux's `netlink_dump` to sample timed member TTLs. Half a second matches `dump`'s
/// half-second rounding threshold: if the triggering syscall stalls for at least this long, the
/// kernel's actual sampling instant inside `[lo, hi]` is too ambiguous to bound row lifetimes
/// without either overstating or over-aging by a whole second.
const MAX_OBSERVATION_SKEW: Duration = Duration::from_millis(500);
/// Requests per datagram for batched adds and deletes.
const BATCH: usize = 64;

struct SocketIo {
    sock: Socket,
    buf: Vec<u8>,
    timeout: Duration,
}

trait Transport {
    fn send(&mut self, bytes: &[u8]) -> Result<(), IpsetError>;
    fn recv(&mut self) -> Result<Vec<Reply>, IpsetError>;
    /// Receives one datagram and returns `(replies, recv_hi)`, where `recv_hi` is sampled
    /// immediately after the `recv` syscall returns and before user-space message decoding.
    fn recv_timed(
        &mut self,
        now: &mut dyn FnMut() -> Duration,
    ) -> Result<(Vec<Reply>, Duration), IpsetError> {
        let replies = self.recv()?;
        Ok((replies, now()))
    }
    /// Sets the per-call send/receive timeout (clamped by real sockets to non-zero bounds).
    fn set_timeout(&mut self, _timeout: Duration) -> Result<(), IpsetError> {
        Ok(())
    }
}

fn timeout_fits_deadline(installed: Duration, now: Duration, deadline: Option<Duration>) -> bool {
    deadline.is_none_or(|limit| {
        let rem = limit.saturating_sub(now);
        installed == MIN_SOCKET_TIMEOUT || installed.saturating_sub(rem) < MIN_SOCKET_TIMEOUT
    })
}

fn apply_deadline_timeout<T: Transport>(
    io: &mut T,
    now: &mut dyn FnMut() -> Duration,
    deadline: Option<Duration>,
) -> Result<Duration, IpsetError> {
    match deadline {
        None => {
            io.set_timeout(IO_TIMEOUT)?;
            Ok(IO_TIMEOUT)
        }
        Some(limit) => loop {
            let remaining = limit.saturating_sub(now());
            if remaining.is_zero() {
                return Err(IpsetError::Timeout);
            }
            let target = remaining.clamp(MIN_SOCKET_TIMEOUT, IO_TIMEOUT);
            io.set_timeout(target)?;
            let after = limit.saturating_sub(now());
            if after.is_zero() {
                return Err(IpsetError::Timeout);
            }
            // Tighten the installed timeout whenever setup itself consumed >= 1 ms of the
            // configured budget so I/O cannot wait past the remaining absolute deadline.
            if target == MIN_SOCKET_TIMEOUT || target.saturating_sub(after) < MIN_SOCKET_TIMEOUT {
                return Ok(target);
            }
        },
    }
}

fn apply_deadline<T: Transport>(
    io: &mut T,
    now: &mut dyn FnMut() -> Duration,
    deadline: Option<Duration>,
) -> Result<(), IpsetError> {
    apply_deadline_timeout(io, now, deadline).map(|_| ())
}

impl SocketIo {
    fn recv_raw(&mut self) -> Result<&[u8], IpsetError> {
        self.buf.clear();
        self.buf.reserve(RECV_BUF);
        let n = self.sock.recv(&mut self.buf, MSG_TRUNC).map_err(io_err)?;
        if n > self.buf.len() {
            return Err(IpsetError::Io(format!("netlink datagram of {n} bytes truncated")));
        }
        Ok(&self.buf)
    }
}

impl Transport for SocketIo {
    fn send(&mut self, bytes: &[u8]) -> Result<(), IpsetError> {
        let n = self.sock.send(bytes, 0).map_err(io_err)?;
        if n != bytes.len() {
            return Err(IpsetError::Io("short netlink send".into()));
        }
        Ok(())
    }

    fn recv(&mut self) -> Result<Vec<Reply>, IpsetError> {
        let buf = self.recv_raw()?;
        Ok(proto::decode_datagram(buf)?)
    }

    fn recv_timed(
        &mut self,
        now: &mut dyn FnMut() -> Duration,
    ) -> Result<(Vec<Reply>, Duration), IpsetError> {
        let buf = self.recv_raw()?;
        let recv_hi = now();
        Ok((proto::decode_datagram(buf)?, recv_hi))
    }

    fn set_timeout(&mut self, timeout: Duration) -> Result<(), IpsetError> {
        let clamped = timeout.clamp(MIN_SOCKET_TIMEOUT, IO_TIMEOUT);
        if clamped == self.timeout {
            return Ok(());
        }
        set_socket_timeout(&self.sock, Timeout::Recv, Some(clamped)).map_err(|e| io_err(e.into()))?;
        set_socket_timeout(&self.sock, Timeout::Send, Some(clamped)).map_err(|e| io_err(e.into()))?;
        self.timeout = clamped;
        Ok(())
    }
}

pub struct NetlinkIpset {
    io: SocketIo,
    seq: u32,
    protocol: u8,
    revisions: HashMap<(SetType, SetFamily), u8>,
}

fn next_seq(seq: &mut u32) -> u32 {
    *seq = seq.wrapping_add(1);
    if *seq == 0 {
        *seq = 1;
    }
    *seq
}

/// Sends one datagram of up to [`BATCH`] requests whose send timeout and deadline have already
/// been checked by the caller, then collects per-request outcomes.
fn send_checked_chunk_before<T: Transport>(
    io: &mut T,
    seqs: &[u32],
    dgram: &[u8],
    now: &mut dyn FnMut() -> Duration,
    deadline: Option<Duration>,
) -> (Vec<Result<(), IpsetError>>, Option<IpsetError>) {
    if let Err(e) = io.send(dgram) {
        return (vec![Err(e.clone()); seqs.len()], Some(e));
    }
    let mut results: Vec<Option<Result<(), IpsetError>>> = vec![None; seqs.len()];
    let mut pending = seqs.len();
    let mut fatal: Option<IpsetError> = None;
    while pending > 0 {
        if let Err(e) = apply_deadline(io, now, deadline) {
            fill_unresolved(&mut results, &e);
            fatal = Some(e);
            break;
        }
        match io.recv() {
            Ok(replies) => apply_chunk_replies(seqs, replies, &mut results, &mut pending),
            Err(e) => {
                fill_unresolved(&mut results, &e);
                fatal = Some(e);
                break;
            }
        }
    }
    let done = results
        .into_iter()
        .map(|r| r.unwrap_or(Err(IpsetError::Timeout)))
        .collect();
    (done, fatal)
}

/// Sends one datagram of up to [`BATCH`] requests and collects per-request outcomes.
///
/// On a `send` or `recv` transport error, every unresolved slot carries that error and the fatal
/// transport error is returned so callers stop immediately without submitting further chunks on
/// the broken socket.
fn send_encoded_chunk_before<T: Transport>(
    io: &mut T,
    seqs: &[u32],
    dgram: &[u8],
    now: &mut dyn FnMut() -> Duration,
    deadline: Option<Duration>,
) -> (Vec<Result<(), IpsetError>>, Option<IpsetError>) {
    if let Err(e) = apply_deadline(io, now, deadline) {
        return (vec![Err(e.clone()); seqs.len()], Some(e));
    }
    send_checked_chunk_before(io, seqs, dgram, now, deadline)
}

fn send_and_recv_chunk_before<T: Transport>(
    io: &mut T,
    seq: &mut u32,
    chunk: &[Request],
    now: &mut dyn FnMut() -> Duration,
    deadline: Option<Duration>,
) -> (Vec<Result<(), IpsetError>>, Option<IpsetError>) {
    if let Err(e) = apply_deadline(io, now, deadline) {
        return (vec![Err(e.clone()); chunk.len()], Some(e));
    }
    let mut dgram = Vec::with_capacity(chunk.len() * 96);
    let mut seqs = Vec::with_capacity(chunk.len());
    for r in chunk {
        let s = next_seq(seq);
        seqs.push(s);
        dgram.extend_from_slice(&r.encode(s));
    }
    send_encoded_chunk_before(io, &seqs, &dgram, now, deadline)
}

fn fill_unresolved(results: &mut [Option<Result<(), IpsetError>>], err: &IpsetError) {
    for r in results.iter_mut().filter(|r| r.is_none()) {
        *r = Some(Err(err.clone()));
    }
}

fn apply_chunk_replies(
    seqs: &[u32],
    replies: Vec<Reply>,
    results: &mut [Option<Result<(), IpsetError>>],
    pending: &mut usize,
) {
    for r in replies {
        let Some(idx) = seqs.iter().position(|&s| s == r.seq()) else {
            continue;
        };
        if results[idx].is_some() {
            continue;
        }
        let res = match r {
            Reply::Ack { .. } => Ok(()),
            Reply::Error { errno, .. } => Err(IpsetError::Kernel(errno)),
            _ => continue,
        };
        results[idx] = Some(res);
        *pending -= 1;
    }
}

/// Encodes and sends `ops` in [`BATCH`]-sized datagrams without materializing all `Request`
/// buffers up front (keeping encoding memory strictly O(BATCH)), clamping socket timeouts and
/// stopping immediately at `deadline` or on any transport error.
fn acked_encoded_before<T: Transport, O>(
    io: &mut T,
    seq: &mut u32,
    ops: &[O],
    mut encode: impl FnMut(&O) -> Request,
    now: &mut dyn FnMut() -> Duration,
    deadline: Option<Duration>,
) -> Vec<Result<(), IpsetError>> {
    let mut out = Vec::with_capacity(ops.len());
    let mut reqs = Vec::with_capacity(ops.len().min(BATCH));
    for chunk in ops.chunks(BATCH) {
        reqs.clear();
        for op in chunk {
            reqs.push(encode(op));
        }
        let (res, fatal) = send_and_recv_chunk_before(io, seq, &reqs, now, deadline);
        out.extend(res);
        if let Some(e) = fatal {
            out.extend(std::iter::repeat_n(Err(e), ops.len().saturating_sub(out.len())));
            break;
        }
    }
    out
}

/// Requests answered by an ack each, batched into datagrams of up to [`BATCH`], clamping socket
/// timeouts and stopping immediately if `deadline` is reached or any transport error occurs.
fn acked_batch_before<T: Transport>(
    io: &mut T,
    seq: &mut u32,
    reqs: &[Request],
    now: &mut dyn FnMut() -> Duration,
    deadline: Option<Duration>,
) -> Vec<Result<(), IpsetError>> {
    let mut out = Vec::with_capacity(reqs.len());
    for chunk in reqs.chunks(BATCH) {
        let (res, fatal) = send_and_recv_chunk_before(io, seq, chunk, now, deadline);
        out.extend(res);
        if let Some(e) = fatal {
            out.extend(std::iter::repeat_n(Err(e), reqs.len().saturating_sub(out.len())));
            break;
        }
    }
    out
}

/// Requests answered by an ack each, batched into datagrams of up to [`BATCH`].
///
/// Stops after any transport failure (`send` or `recv` error) and reports that error for all
/// unresolved entries in the current and remaining chunks, so callers can drop and reopen the
/// socket without waiting a timeout per remaining chunk.
fn acked_batch<T: Transport>(io: &mut T, seq: &mut u32, reqs: &[Request]) -> Vec<Result<(), IpsetError>> {
    acked_batch_before(io, seq, reqs, &mut || Duration::ZERO, None)
}

enum ChunkPrep {
    Ready,
    SkipChunk,
    Done,
    TimedOut,
}

fn ttl_and_valid_through(sample: Duration, left: Duration) -> Option<(u32, Duration)> {
    let secs = left.as_secs();
    if secs == 0 {
        return None;
    }
    match u32::try_from(secs) {
        Ok(ttl) => {
            let valid_through = sample.saturating_add(Duration::from_nanos(u64::from(left.subsec_nanos())));
            Some((ttl, valid_through))
        }
        Err(_) => Some((u32::MAX, Duration::MAX)),
    }
}

struct AgedChunkBuf {
    protocol: u8,
    cursor: usize,
    idxs: Vec<usize>,
    ttls: Vec<u32>,
    reqs: Vec<Request>,
    /// Earliest instant after which at least one encoded entry's integer second TTL drops.
    valid_through: Duration,
}

impl AgedChunkBuf {
    fn clear(&mut self) {
        self.idxs.clear();
        self.ttls.clear();
        self.reqs.clear();
        self.valid_through = Duration::MAX;
    }

    fn ttls_match_until(
        &self,
        now: Duration,
        timeout_at: &mut impl FnMut(usize, Duration) -> Option<Duration>,
    ) -> Option<Duration> {
        let mut valid_through = Duration::MAX;
        for (&idx, &old_ttl) in self.idxs.iter().zip(self.ttls.iter()) {
            let (ttl, entry_valid) = timeout_at(idx, now).and_then(|d| ttl_and_valid_through(now, d))?;
            if ttl != old_ttl {
                return None;
            }
            valid_through = valid_through.min(entry_valid);
        }
        Some(valid_through)
    }

    /// Revalidates buffered entries at `now`, updating `valid_through`. Returns `true` iff any
    /// entry expired or changed its integer TTL (requiring datagram re-encoding).
    fn refresh(
        &mut self,
        entries: &[(&str, Elem)],
        out: &mut [AgedAddResult],
        now: Duration,
        timeout_at: &mut impl FnMut(usize, Duration) -> Option<Duration>,
    ) -> bool {
        if let Some(valid_through) = self.ttls_match_until(now, timeout_at) {
            self.valid_through = valid_through;
            return false;
        }
        self.reqs.clear();
        let old_idxs = std::mem::take(&mut self.idxs);
        self.ttls.clear();
        self.valid_through = Duration::MAX;
        for idx in old_idxs {
            if let Some((ttl, entry_valid)) = timeout_at(idx, now).and_then(|d| ttl_and_valid_through(now, d))
            {
                let (set, elem) = entries[idx];
                self.reqs
                    .push(proto::req_add(self.protocol, set, &elem, Some(ttl)));
                self.idxs.push(idx);
                self.ttls.push(ttl);
                self.valid_through = self.valid_through.min(entry_valid);
            } else {
                out[idx] = AgedAddResult::Skipped;
            }
        }
        true
    }

    fn prepare(
        &mut self,
        entries: &[(&str, Elem)],
        out: &mut [AgedAddResult],
        now: &mut dyn FnMut() -> Duration,
        deadline: Option<Duration>,
        timeout_at: &mut impl FnMut(usize, Duration) -> Option<Duration>,
    ) -> ChunkPrep {
        self.clear();
        let send_at = now();
        if deadline.is_some_and(|limit| send_at >= limit) {
            out[self.cursor..].fill(AgedAddResult::Err(IpsetError::Timeout));
            return ChunkPrep::TimedOut;
        }
        while self.cursor < entries.len() && self.reqs.len() < BATCH {
            let idx = self.cursor;
            if let Some((timeout_s, entry_valid)) =
                timeout_at(idx, send_at).and_then(|d| ttl_and_valid_through(send_at, d))
            {
                let (set, elem) = entries[idx];
                self.reqs
                    .push(proto::req_add(self.protocol, set, &elem, Some(timeout_s)));
                self.idxs.push(idx);
                self.ttls.push(timeout_s);
                self.valid_through = self.valid_through.min(entry_valid);
            } else {
                out[idx] = AgedAddResult::Skipped;
            }
            self.cursor += 1;
        }
        if self.reqs.is_empty() {
            return ChunkPrep::Done;
        }
        let pre_send = now();
        if deadline.is_some_and(|limit| pre_send >= limit) {
            for &idx in &self.idxs {
                out[idx] = AgedAddResult::Err(IpsetError::Timeout);
            }
            out[self.cursor..].fill(AgedAddResult::Err(IpsetError::Timeout));
            return ChunkPrep::TimedOut;
        }
        if pre_send > self.valid_through {
            self.refresh(entries, out, pre_send, timeout_at);
            if self.reqs.is_empty() {
                return ChunkPrep::SkipChunk;
            }
        }
        ChunkPrep::Ready
    }
    fn fail_remaining(&self, out: &mut [AgedAddResult], err: &IpsetError) {
        for &idx in &self.idxs {
            out[idx] = AgedAddResult::Err(err.clone());
        }
        out[self.cursor..].fill(AgedAddResult::Err(err.clone()));
    }

    fn encode_dgram(&self, seq: &mut u32) -> (Vec<u32>, Vec<u8>) {
        let mut dgram = Vec::with_capacity(self.reqs.len() * 96);
        let mut seqs = Vec::with_capacity(self.reqs.len());
        for r in &self.reqs {
            let s = next_seq(seq);
            seqs.push(s);
            dgram.extend_from_slice(&r.encode(s));
        }
        (seqs, dgram)
    }
}

struct DeadlineClock<'a> {
    now: &'a mut dyn FnMut() -> Duration,
    deadline: Option<Duration>,
}

enum AgedDgram {
    Ready(Vec<u32>, Vec<u8>),
    SkipChunk,
    Failed(IpsetError),
}

enum SyncAged {
    Encoded,
    Unchanged,
    SkipChunk,
}

fn sync_aged_dgram(
    seq: &mut u32,
    buf: &mut AgedChunkBuf,
    entries: &[(&str, Elem)],
    out: &mut [AgedAddResult],
    sample: Duration,
    encoded: &mut Option<(Vec<u32>, Vec<u8>)>,
    timeout_at: &mut impl FnMut(usize, Duration) -> Option<Duration>,
) -> SyncAged {
    if encoded.is_none() {
        if sample > buf.valid_through {
            buf.refresh(entries, out, sample, timeout_at);
            if buf.reqs.is_empty() {
                return SyncAged::SkipChunk;
            }
        }
        *encoded = Some(buf.encode_dgram(seq));
        return SyncAged::Encoded;
    }
    if sample > buf.valid_through {
        let changed = buf.refresh(entries, out, sample, timeout_at);
        if buf.reqs.is_empty() {
            return SyncAged::SkipChunk;
        }
        if changed {
            *encoded = Some(buf.encode_dgram(seq));
            return SyncAged::Encoded;
        }
    }
    SyncAged::Unchanged
}

/// Validates socket timeout, request deadline, and the encoded datagram's `valid_through` instant
/// immediately before submission. Reuses the encoded datagram bytes whenever both checks pass;
/// rebuilds only when a TTL actually changed or an entry expired.
fn prepare_aged_dgram<T: Transport>(
    io: &mut T,
    seq: &mut u32,
    buf: &mut AgedChunkBuf,
    entries: &[(&str, Elem)],
    out: &mut [AgedAddResult],
    clock: &mut DeadlineClock<'_>,
    timeout_at: &mut impl FnMut(usize, Duration) -> Option<Duration>,
) -> AgedDgram {
    let mut encoded: Option<(Vec<u32>, Vec<u8>)> = None;
    loop {
        let installed = match apply_deadline_timeout(io, clock.now, clock.deadline) {
            Ok(t) => t,
            Err(e) => return AgedDgram::Failed(e),
        };
        let sample = (clock.now)();
        if clock.deadline.is_some_and(|limit| sample >= limit) {
            return AgedDgram::Failed(IpsetError::Timeout);
        }
        match sync_aged_dgram(seq, buf, entries, out, sample, &mut encoded, timeout_at) {
            SyncAged::Encoded => continue,
            SyncAged::SkipChunk => return AgedDgram::SkipChunk,
            SyncAged::Unchanged => {}
        }
        // Final O(1) validation immediately before `io.send`: ensures neither a pause during
        // refresh nor timeout setup crossed `valid_through`, shrank the installed timeout budget,
        // or passed `deadline`.
        let pre_send = (clock.now)();
        if clock.deadline.is_some_and(|limit| pre_send >= limit) {
            return AgedDgram::Failed(IpsetError::Timeout);
        }
        if pre_send <= buf.valid_through && timeout_fits_deadline(installed, pre_send, clock.deadline) {
            return match encoded {
                Some((seqs, dgram)) => AgedDgram::Ready(seqs, dgram),
                None => AgedDgram::SkipChunk,
            };
        }
    }
}

/// Adds timed entries in outgoing datagram chunks of up to [`BATCH`], sampling `now()` right
/// before encoding each chunk (after socket setup/negotiation and after prior chunk ACK waits) and
/// validating the encoded chunk's `valid_through` boundary and request deadline immediately before
/// `io.send`.
/// Entries whose `timeout_at` returns `None` or `< 1 s` are skipped without being sent.
///
/// Stops immediately after any transport error (never submitting further chunks on the failed
/// socket) and reports that error for unresolved entries in the failing chunk and all remaining
/// unsent entries.
fn add_aged_batch_before<T: Transport>(
    io: &mut T,
    seq: &mut u32,
    protocol: u8,
    entries: &[(&str, Elem)],
    now: &mut dyn FnMut() -> Duration,
    deadline: Option<Duration>,
    mut timeout_at: impl FnMut(usize, Duration) -> Option<Duration>,
) -> Vec<AgedAddResult> {
    let mut out = vec![AgedAddResult::Skipped; entries.len()];
    let mut buf = AgedChunkBuf {
        protocol,
        cursor: 0,
        idxs: Vec::with_capacity(BATCH),
        ttls: Vec::with_capacity(BATCH),
        reqs: Vec::with_capacity(BATCH),
        valid_through: Duration::MAX,
    };

    while buf.cursor < entries.len() {
        match buf.prepare(entries, &mut out, now, deadline, &mut timeout_at) {
            ChunkPrep::Ready => {}
            ChunkPrep::SkipChunk => continue,
            ChunkPrep::Done | ChunkPrep::TimedOut => break,
        }
        let mut clock = DeadlineClock { now, deadline };
        let (seqs, dgram) =
            match prepare_aged_dgram(io, seq, &mut buf, entries, &mut out, &mut clock, &mut timeout_at) {
                AgedDgram::Ready(seqs, dgram) => (seqs, dgram),
                AgedDgram::SkipChunk => continue,
                AgedDgram::Failed(e) => {
                    buf.fail_remaining(&mut out, &e);
                    break;
                }
            };
        let (res, fatal) = send_checked_chunk_before(io, &seqs, &dgram, now, deadline);
        for (&idx, r) in buf.idxs.iter().zip(res) {
            out[idx] = match r {
                Ok(()) => AgedAddResult::Added,
                Err(e) => AgedAddResult::Err(e),
            };
        }
        if let Some(e) = fatal {
            out[buf.cursor..].fill(AgedAddResult::Err(e));
            break;
        }
    }
    out
}

#[cfg(test)]
fn add_aged_batch<T: Transport>(
    io: &mut T,
    seq: &mut u32,
    protocol: u8,
    entries: &[(&str, Elem)],
    now: &mut dyn FnMut() -> Duration,
    timeout_at: impl FnMut(usize, Duration) -> Option<Duration>,
) -> Vec<AgedAddResult> {
    add_aged_batch_before(io, seq, protocol, entries, now, None, timeout_at)
}

fn check_observation_window(
    lo: Duration,
    hi: Duration,
    max_skew: Option<Duration>,
) -> Result<(), IpsetError> {
    if max_skew.is_some_and(|limit| hi.saturating_sub(lo) >= limit) {
        return Err(IpsetError::Io("dump observation window exceeded".into()));
    }
    Ok(())
}

/// A multipart dump bounded by an optional absolute monotonic `deadline`; `on_msg` gets each
/// ipset message's attributes together with a monotonic lower bound on when the kernel sampled
/// that datagram (`send_lo` for the first dump datagram, and the previous dump `recv` start
/// for each subsequent datagram pre-encoded by Linux's `netlink_dump`). When `max_skew` is set,
/// any triggering syscall whose `[lo, hi]` span reaches `max_skew` fails the capture cleanly
/// instead of returning a mis-aged or incomplete snapshot.
fn dump_observed_bounded<T: Transport>(
    io: &mut T,
    seq_gen: &mut u32,
    req: &Request,
    now: &mut dyn FnMut() -> Duration,
    deadline: Option<Duration>,
    max_skew: Option<Duration>,
    mut on_msg: impl FnMut(&[u8], Duration) -> Result<(), IpsetError>,
) -> Result<(), IpsetError> {
    if deadline.is_some_and(|limit| now() >= limit) {
        return Err(IpsetError::Timeout);
    }
    let seq = next_seq(seq_gen);
    let encoded = req.encode(seq);
    apply_deadline(io, now, deadline)?;
    // Linux's `netlink_dump_start` encodes the first dump skb synchronously inside `sendmsg()`,
    // and each subsequent skb is pre-encoded inside `netlink_recvmsg()` before the prior skb
    // returns. Bracket each triggering syscall with `[lo, hi]`: keep `lo` as the lower bound so
    // post-encode dequeue delays never overstate remaining TTL, and reject captures whose syscall
    // span reaches `max_skew` so stalled kernel encoding never silently over-ages rows.
    let send_lo = now();
    io.send(&encoded)?;
    let send_hi = now();
    if deadline.is_some_and(|limit| send_hi >= limit) {
        return Err(IpsetError::Timeout);
    }
    check_observation_window(send_lo, send_hi, max_skew)?;
    let mut sample_window = (send_lo, send_hi);
    loop {
        apply_deadline(io, now, deadline)?;
        let recv_lo = now();
        let (replies, recv_hi) = io.recv_timed(now)?;
        let (obs_lo, obs_hi) = sample_window;
        let mut saw_dump_msg = false;
        for r in replies {
            if r.seq() != seq {
                continue;
            }
            saw_dump_msg = true;
            match r {
                Reply::Ipset { attrs, .. } => {
                    check_observation_window(obs_lo, obs_hi, max_skew)?;
                    on_msg(&attrs, obs_lo)?;
                }
                Reply::Done { errno: 0, .. } => {
                    if deadline.is_some_and(|limit| now() >= limit) {
                        return Err(IpsetError::Timeout);
                    }
                    return Ok(());
                }
                Reply::Done { errno, .. } | Reply::Error { errno, .. } => {
                    return Err(IpsetError::Kernel(errno));
                }
                Reply::Ack { .. } | Reply::Other { .. } => {}
            }
        }
        if saw_dump_msg {
            sample_window = (recv_lo, recv_hi);
        }
    }
}

fn dump_observed_before<T: Transport>(
    io: &mut T,
    seq_gen: &mut u32,
    req: &Request,
    now: &mut dyn FnMut() -> Duration,
    deadline: Option<Duration>,
    on_msg: impl FnMut(&[u8], Duration) -> Result<(), IpsetError>,
) -> Result<(), IpsetError> {
    dump_observed_bounded(io, seq_gen, req, now, deadline, None, on_msg)
}

fn list_observed_with_before<T: Transport>(
    io: &mut T,
    seq_gen: &mut u32,
    protocol: u8,
    name: &str,
    now: &mut dyn FnMut() -> Duration,
    deadline: Option<Duration>,
    sink: &mut dyn FnMut(Member, Duration),
) -> Result<SetHeader, IpsetError> {
    let mut h = SetHeader::default();
    let req = proto::req_list(protocol, name, false);
    let mut bad = 0usize;
    dump_observed_bounded(
        io,
        seq_gen,
        &req,
        now,
        deadline,
        Some(MAX_OBSERVATION_SKEW),
        |a, observed_at| {
            bad += proto::decode_list(a, &mut h, &mut |m| sink(m, observed_at))?;
            Ok(())
        },
    )?;
    h.undecoded = u32::try_from(bad).unwrap_or(u32::MAX);
    Ok(h)
}

#[cfg(test)]
fn list_observed_with<T: Transport>(
    io: &mut T,
    seq_gen: &mut u32,
    protocol: u8,
    name: &str,
    now: &mut dyn FnMut() -> Duration,
    sink: &mut dyn FnMut(Member, Duration),
) -> Result<SetHeader, IpsetError> {
    list_observed_with_before(io, seq_gen, protocol, name, now, None, sink)
}

fn io_err(e: io::Error) -> IpsetError {
    if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) {
        IpsetError::Timeout
    } else {
        IpsetError::Io(e.to_string())
    }
}

impl NetlinkIpset {
    /// Opens a socket and negotiates the protocol version (`IPSET_CMD_PROTOCOL`), as libipset
    /// does: the lower of ours and the kernel's, refused below `IPSET_PROTOCOL_MIN`.
    pub fn open() -> Result<Self, IpsetError> {
        Self::open_before(&mut || Duration::ZERO, None)
    }

    /// Opens a socket and negotiates the protocol version within an optional absolute monotonic
    /// `deadline`, clamping socket send/receive timeouts to the remaining budget.
    pub fn open_before(
        now: &mut dyn FnMut() -> Duration,
        deadline: Option<Duration>,
    ) -> Result<Self, IpsetError> {
        let init_timeout = match deadline {
            None => IO_TIMEOUT,
            Some(limit) => {
                let remaining = limit.saturating_sub(now());
                if remaining.is_zero() {
                    return Err(IpsetError::Timeout);
                }
                remaining.clamp(MIN_SOCKET_TIMEOUT, IO_TIMEOUT)
            }
        };
        let mut sock = Socket::new(NETLINK_NETFILTER).map_err(io_err)?;
        sock.bind_auto().map_err(io_err)?;
        sock.connect(&SocketAddr::new(0, 0)).map_err(io_err)?;
        set_socket_timeout(&sock, Timeout::Recv, Some(init_timeout)).map_err(|e| io_err(e.into()))?;
        set_socket_timeout(&sock, Timeout::Send, Some(init_timeout)).map_err(|e| io_err(e.into()))?;
        // Larger receive buffer for dumps; failure only costs throughput.
        #[expect(clippy::let_underscore_must_use, reason = "best-effort socket tuning")]
        let _ = sock.set_rx_buf_sz(1 << 20);
        // Error acks without the echoed request payload.
        #[expect(clippy::let_underscore_must_use, reason = "best-effort socket tuning")]
        let _ = sock.set_cap_ack(true);
        let mut me = Self {
            io: SocketIo {
                sock,
                buf: Vec::with_capacity(RECV_BUF),
                timeout: init_timeout,
            },
            seq: 0,
            protocol: proto::IPSET_PROTOCOL,
            revisions: HashMap::new(),
        };
        let attrs = me.query_before(&proto::req_protocol(), now, deadline)?;
        let (kernel, kernel_min) = proto::decode_protocol(&attrs)?;
        let p = kernel.min(proto::IPSET_PROTOCOL);
        if p < proto::IPSET_PROTOCOL_MIN || kernel_min.is_some_and(|m| m > proto::IPSET_PROTOCOL) {
            return Err(IpsetError::Protocol(kernel));
        }
        me.protocol = p;
        Ok(me)
    }

    /// Restores the socket's default [`IO_TIMEOUT`] after a deadline-bounded operation.
    pub fn reset_timeout(&mut self) -> Result<(), IpsetError> {
        self.io.set_timeout(IO_TIMEOUT)
    }

    fn next_seq(&mut self) -> u32 {
        next_seq(&mut self.seq)
    }

    /// A request answered by one ipset message (`PROTOCOL`, `TYPE`).
    fn query(&mut self, req: &Request) -> Result<Vec<u8>, IpsetError> {
        self.query_before(req, &mut || Duration::ZERO, None)
    }

    fn query_before(
        &mut self,
        req: &Request,
        now: &mut dyn FnMut() -> Duration,
        deadline: Option<Duration>,
    ) -> Result<Vec<u8>, IpsetError> {
        if deadline.is_some_and(|limit| now() >= limit) {
            return Err(IpsetError::Timeout);
        }
        let seq = self.next_seq();
        let encoded = req.encode(seq);
        apply_deadline(&mut self.io, now, deadline)?;
        self.io.send(&encoded)?;
        loop {
            apply_deadline(&mut self.io, now, deadline)?;
            for r in self.io.recv()? {
                if r.seq() != seq {
                    continue; // a late reply to an earlier, timed-out request
                }
                match r {
                    Reply::Ipset { attrs, .. } => return Ok(attrs),
                    Reply::Error { errno, .. } => return Err(IpsetError::Kernel(errno)),
                    Reply::Ack { .. } | Reply::Done { .. } | Reply::Other { .. } => {}
                }
            }
        }
    }

    /// Requests answered by an ack each, batched into datagrams of up to [`BATCH`].
    fn acked(&mut self, reqs: &[Request]) -> Vec<Result<(), IpsetError>> {
        acked_batch(&mut self.io, &mut self.seq, reqs)
    }

    /// A dump; `on_msg` gets each ipset message's attributes.
    fn dump(
        &mut self,
        req: &Request,
        on_msg: &mut dyn FnMut(&[u8]) -> Result<(), IpsetError>,
    ) -> Result<(), IpsetError> {
        dump_observed_before(
            &mut self.io,
            &mut self.seq,
            req,
            &mut || Duration::ZERO,
            None,
            |a, _| on_msg(a),
        )
    }

    /// `IPSET_CMD_PROTOCOL` round trip: the watchdog probe of the fast path.
    pub fn probe(&mut self) -> Result<(), IpsetError> {
        self.query(&proto::req_protocol()).map(|_| ())
    }

    /// The set's header, or `None` if no set has that name.
    pub fn header(&mut self, name: &str) -> Result<Option<SetHeader>, IpsetError> {
        self.header_before(name, &mut || Duration::ZERO, None)
    }

    /// The set's header within an optional absolute monotonic `deadline`, or `None` if absent.
    pub fn header_before(
        &mut self,
        name: &str,
        now: &mut dyn FnMut() -> Duration,
        deadline: Option<Duration>,
    ) -> Result<Option<SetHeader>, IpsetError> {
        let mut h = SetHeader::default();
        let req = proto::req_list(self.protocol, name, true);
        match dump_observed_before(&mut self.io, &mut self.seq, &req, now, deadline, |a, _| {
            proto::decode_list(a, &mut h, &mut |_| {})?;
            Ok(())
        }) {
            Ok(()) => Ok(Some(h)),
            Err(e) if e.is_no_set() => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn revision(&mut self, t: SetType, f: SetFamily) -> Result<u8, IpsetError> {
        if let Some(r) = self.revisions.get(&(t, f)) {
            return Ok(*r);
        }
        let attrs = self.query(&proto::req_type(self.protocol, t, f))?;
        let (max, _min) = proto::decode_type(&attrs)?;
        self.revisions.insert((t, f), max);
        Ok(max)
    }

    /// Creates a set at the highest revision the kernel offers for its type (as `ipset` does);
    /// the caller's `spec.revision` is ignored.
    pub fn create(&mut self, spec: &CreateSpec) -> Result<(), IpsetError> {
        let mut spec = spec.clone();
        spec.revision = self.revision(spec.set_type, spec.family)?;
        let req = proto::req_create(self.protocol, &spec);
        self.acked(std::slice::from_ref(&req))
            .pop()
            .unwrap_or(Err(IpsetError::Timeout))
    }

    pub fn destroy(&mut self, name: &str) -> Result<(), IpsetError> {
        let req = proto::req_destroy(self.protocol, name);
        self.acked(std::slice::from_ref(&req))
            .pop()
            .unwrap_or(Err(IpsetError::Timeout))
    }

    pub fn flush(&mut self, name: &str) -> Result<(), IpsetError> {
        let req = proto::req_flush(self.protocol, name);
        self.acked(std::slice::from_ref(&req))
            .pop()
            .unwrap_or(Err(IpsetError::Timeout))
    }

    pub fn add(&mut self, ops: &[(&str, Elem, Option<u32>)]) -> Vec<Result<(), IpsetError>> {
        let proto = self.protocol;
        acked_encoded_before(
            &mut self.io,
            &mut self.seq,
            ops,
            |(s, e, t)| proto::req_add(proto, s, e, *t),
            &mut || Duration::ZERO,
            None,
        )
    }

    /// Adds timed entries in outgoing chunks of up to [`BATCH`], computing each chunk's remaining
    /// lifetimes via `timeout_at(index, now())` right before that chunk is encoded and sent.
    pub fn add_aged(
        &mut self,
        ops: &[(&str, Elem)],
        now: &mut dyn FnMut() -> Duration,
        timeout_at: impl FnMut(usize, Duration) -> Option<Duration>,
    ) -> Vec<AgedAddResult> {
        self.add_aged_before(ops, now, None, timeout_at)
    }

    /// Adds timed entries in outgoing chunks of up to [`BATCH`] bounded by an optional absolute
    /// monotonic `deadline`.
    pub fn add_aged_before(
        &mut self,
        ops: &[(&str, Elem)],
        now: &mut dyn FnMut() -> Duration,
        deadline: Option<Duration>,
        timeout_at: impl FnMut(usize, Duration) -> Option<Duration>,
    ) -> Vec<AgedAddResult> {
        add_aged_batch_before(
            &mut self.io,
            &mut self.seq,
            self.protocol,
            ops,
            now,
            deadline,
            timeout_at,
        )
    }

    pub fn del(&mut self, ops: &[(&str, Elem)]) -> Vec<Result<(), IpsetError>> {
        self.del_before(ops, &mut || Duration::ZERO, None)
    }

    /// Deletes elements in [`BATCH`]-sized datagrams within an optional absolute monotonic
    /// `deadline`, clamping socket timeouts per chunk/recv and stopping immediately at deadline.
    pub fn del_before(
        &mut self,
        ops: &[(&str, Elem)],
        now: &mut dyn FnMut() -> Duration,
        deadline: Option<Duration>,
    ) -> Vec<Result<(), IpsetError>> {
        let proto = self.protocol;
        acked_encoded_before(
            &mut self.io,
            &mut self.seq,
            ops,
            |(s, e)| proto::req_del(proto, s, e),
            now,
            deadline,
        )
    }

    /// Lists a set's members with their remaining timeouts, streaming each to `sink`.
    pub fn list(&mut self, name: &str, sink: &mut dyn FnMut(Member)) -> Result<SetHeader, IpsetError> {
        self.list_observed(name, &mut || Duration::ZERO, &mut |m, _| sink(m))
    }

    /// Lists a set's members, delivering each alongside the pre-syscall monotonic observation lower
    /// bound captured via `now` for the syscall that triggered Linux's `netlink_dump` to sample
    /// that datagram (tightly bracketed within `MAX_OBSERVATION_SKEW`, rejecting stalled captures).
    pub fn list_observed(
        &mut self,
        name: &str,
        now: &mut dyn FnMut() -> Duration,
        sink: &mut dyn FnMut(Member, Duration),
    ) -> Result<SetHeader, IpsetError> {
        self.list_observed_before(name, now, None, sink)
    }

    /// Lists a set's members within an optional absolute monotonic `deadline`.
    pub fn list_observed_before(
        &mut self,
        name: &str,
        now: &mut dyn FnMut() -> Duration,
        deadline: Option<Duration>,
        sink: &mut dyn FnMut(Member, Duration),
    ) -> Result<SetHeader, IpsetError> {
        list_observed_with_before(
            &mut self.io,
            &mut self.seq,
            self.protocol,
            name,
            now,
            deadline,
            sink,
        )
    }

    /// Lists a `list:set`'s member set names, streaming each to `sink`.
    pub fn list_sets(
        &mut self,
        name: &str,
        sink: &mut dyn FnMut(SetMember),
    ) -> Result<SetHeader, IpsetError> {
        let mut h = SetHeader::default();
        let req = proto::req_list(self.protocol, name, false);
        let mut bad = 0usize;
        self.dump(&req, &mut |a| {
            bad += proto::decode_list_sets(a, &mut h, sink)?;
            Ok(())
        })?;
        h.undecoded = u32::try_from(bad).unwrap_or(u32::MAX);
        Ok(h)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::net::Ipv4Addr;

    use super::*;
    use crate::ipset::proto::{DecodeError, IPSET_ERR_HASH_FULL};

    struct FakeTransport {
        sent: Vec<Vec<u32>>,
        sent_bytes: Vec<Vec<u8>>,
        send_results: VecDeque<Result<(), IpsetError>>,
        recv_results: VecDeque<Result<Vec<Reply>, IpsetError>>,
    }

    impl FakeTransport {
        fn new() -> Self {
            Self {
                sent: Vec::new(),
                sent_bytes: Vec::new(),
                send_results: VecDeque::new(),
                recv_results: VecDeque::new(),
            }
        }
    }

    impl Transport for FakeTransport {
        fn send(&mut self, bytes: &[u8]) -> Result<(), IpsetError> {
            let seqs = proto::decode_datagram(bytes)
                .expect("encoded batch decodes")
                .into_iter()
                .map(|r| r.seq())
                .collect();
            self.sent.push(seqs);
            self.sent_bytes.push(bytes.to_vec());
            self.send_results.pop_front().unwrap_or(Ok(()))
        }

        fn recv(&mut self) -> Result<Vec<Reply>, IpsetError> {
            self.recv_results.pop_front().expect("unexpected extra recv")
        }
    }

    fn dummy_reqs(n: usize) -> Vec<Request> {
        (0..n)
            .map(|i| {
                proto::req_add(
                    proto::IPSET_PROTOCOL,
                    "picket-static4",
                    &Elem::net(Ipv4Addr::from(0x0a00_0000 + i as u32).into(), 32),
                    None,
                )
            })
            .collect()
    }

    #[test]
    fn acked_stops_after_send_failure_and_reports_unfinished_entries() {
        let reqs = dummy_reqs(2 * BATCH + 5);
        let mut io = FakeTransport::new();
        io.send_results.push_back(Ok(()));
        io.send_results.push_back(Err(IpsetError::Timeout));
        io.recv_results
            .push_back(Ok((1..=BATCH as u32).map(|seq| Reply::Ack { seq }).collect()));

        let mut seq = 0;
        let out = acked_batch(&mut io, &mut seq, &reqs);

        assert_eq!(out.len(), reqs.len());
        assert_eq!(
            io.sent.len(),
            2,
            "third chunk must not be submitted after a send failure"
        );
        assert!(out[..BATCH].iter().all(|r| r.is_ok()));
        assert!(out[BATCH..].iter().all(|r| *r == Err(IpsetError::Timeout)));
    }

    #[test]
    fn acked_stops_after_recv_transport_error_preserving_completed_entries() {
        for err in [
            IpsetError::Timeout,
            IpsetError::Io("broken pipe".into()),
            IpsetError::Decode(DecodeError::Message),
        ] {
            let reqs = dummy_reqs(2 * BATCH + 3);
            let mut io = FakeTransport::new();
            // Chunk 0: 63 acks + 1 per-entry kernel error (must NOT abort chunk 1).
            let mut chunk0: Vec<Reply> = (1..=BATCH as u32).map(|seq| Reply::Ack { seq }).collect();
            chunk0[7] = Reply::Error {
                seq: 8,
                errno: IPSET_ERR_HASH_FULL,
            };
            io.recv_results.push_back(Ok(chunk0));
            // Chunk 1: partial replies, then a transport error.
            let c1_start = BATCH as u32 + 1;
            io.recv_results.push_back(Ok(vec![
                Reply::Ack { seq: c1_start },
                Reply::Error {
                    seq: c1_start + 1,
                    errno: 2,
                },
                Reply::Ack { seq: c1_start + 5 },
            ]));
            io.recv_results.push_back(Err(err.clone()));

            let mut seq = 0;
            let out = acked_batch(&mut io, &mut seq, &reqs);

            assert_eq!(out.len(), reqs.len());
            assert_eq!(
                io.sent.len(),
                2,
                "third chunk must not be submitted after {err:?}"
            );
            assert_eq!(out[7], Err(IpsetError::Kernel(IPSET_ERR_HASH_FULL)));
            assert!(out[..7].iter().all(|r| r.is_ok()));
            assert!(out[8..BATCH].iter().all(|r| r.is_ok()));
            assert_eq!(out[BATCH], Ok(()));
            assert_eq!(out[BATCH + 1], Err(IpsetError::Kernel(2)));
            assert_eq!(out[BATCH + 5], Ok(()));
            for (idx, r) in out.iter().enumerate().skip(BATCH) {
                if !matches!(idx - BATCH, 0 | 1 | 5) {
                    assert_eq!(*r, Err(err.clone()), "entry {idx}");
                }
            }
        }
    }

    #[test]
    fn acked_matches_sequence_numbers_across_wrap_skipping_zero() {
        // Case 1: chunk starts at u32::MAX, so first sequence wraps directly to 1 (skipping 0).
        let reqs = dummy_reqs(4);
        let mut io = FakeTransport::new();
        io.recv_results.push_back(Ok(vec![
            Reply::Ack { seq: 0 }, // stale/invalid zero must be ignored
            Reply::Ack { seq: 4 },
            Reply::Ack { seq: 1 },
            Reply::Error {
                seq: 3,
                errno: IPSET_ERR_HASH_FULL,
            },
            Reply::Ack { seq: 2 },
        ]));
        let mut seq = u32::MAX;
        let out = acked_batch(&mut io, &mut seq, &reqs);
        assert_eq!(io.sent, vec![vec![1, 2, 3, 4]]);
        assert_eq!(
            out,
            vec![
                Ok(()),
                Ok(()),
                Err(IpsetError::Kernel(IPSET_ERR_HASH_FULL)),
                Ok(()),
            ]
        );
        assert_eq!(seq, 4);

        // Case 2: a full batch straddling u32::MAX -> 1 (skipping 0 mid-chunk), with out-of-order
        // replies split across datagrams plus duplicate, unrelated, and non-ack replies.
        let reqs = dummy_reqs(BATCH);
        let mut io = FakeTransport::new();
        let expected_seqs: Vec<u32> = std::iter::once(u32::MAX - 1)
            .chain(std::iter::once(u32::MAX))
            .chain(1..=(BATCH as u32 - 2))
            .collect();
        let mut dgram1 = vec![
            Reply::Ack { seq: 0 },
            Reply::Ack { seq: u32::MAX - 2 }, // stale prior seq
            Reply::Other { seq: 1 },
        ];
        dgram1.extend(expected_seqs[..BATCH / 2].iter().rev().map(|&s| {
            if s == 1 {
                Reply::Error {
                    seq: s,
                    errno: IPSET_ERR_HASH_FULL,
                }
            } else {
                Reply::Ack { seq: s }
            }
        }));
        let mut dgram2 = vec![
            Reply::Ack { seq: 1 }, // duplicate after Error; must not overwrite
        ];
        dgram2.extend(
            expected_seqs[BATCH / 2..]
                .iter()
                .rev()
                .map(|&s| Reply::Ack { seq: s }),
        );
        io.recv_results.push_back(Ok(dgram1));
        io.recv_results.push_back(Ok(dgram2));

        let mut seq = u32::MAX - 2;
        let out = acked_batch(&mut io, &mut seq, &reqs);
        assert_eq!(io.sent, vec![expected_seqs.clone()]);
        assert!(!io.sent[0].contains(&0));
        assert_eq!(out.len(), BATCH);
        for (i, r) in out.iter().enumerate() {
            if expected_seqs[i] == 1 {
                assert_eq!(*r, Err(IpsetError::Kernel(IPSET_ERR_HASH_FULL)));
            } else {
                assert_eq!(*r, Ok(()), "idx {i} seq {}", expected_seqs[i]);
            }
        }
        assert_eq!(seq, BATCH as u32 - 2);
    }

    #[test]
    fn list_observed_stamps_datagram_receipt_before_decode_and_callback_delays() {
        use std::cell::Cell;
        use std::rc::Rc;

        // Build minimal raw IPSET_CMD_LIST reply messages (header + ADT members) matching
        // `proto::decode_datagram` / `proto::decode_list`.
        fn nla(kind: u16, payload: &[u8]) -> Vec<u8> {
            let len = 4 + payload.len();
            let aligned = (len + 3) & !3;
            let mut b = Vec::with_capacity(aligned);
            b.extend_from_slice(&(len as u16).to_ne_bytes());
            b.extend_from_slice(&kind.to_ne_bytes());
            b.extend_from_slice(payload);
            b.resize(aligned, 0);
            b
        }
        fn list_dgram(seq: u32, members: &[(Ipv4Addr, u32)], done: bool) -> Vec<u8> {
            let mut adt = Vec::new();
            for &(ip, timeout) in members {
                let mut data = Vec::new();
                data.extend_from_slice(&nla(
                    proto::IPSET_ATTR_IP | proto::NLA_F_NESTED,
                    &nla(
                        proto::IPSET_ATTR_IPADDR_IPV4 | proto::NLA_F_NET_BYTEORDER,
                        &ip.octets(),
                    ),
                ));
                data.extend_from_slice(&nla(
                    proto::IPSET_ATTR_TIMEOUT | proto::NLA_F_NET_BYTEORDER,
                    &timeout.to_be_bytes(),
                ));
                adt.extend_from_slice(&nla(proto::IPSET_ATTR_DATA | proto::NLA_F_NESTED, &data));
            }
            let mut attrs = Vec::new();
            attrs.extend_from_slice(&nla(proto::IPSET_ATTR_SETNAME, b"picket-g4\0"));
            attrs.extend_from_slice(&nla(proto::IPSET_ATTR_TYPENAME, b"hash:ip\0"));
            attrs.extend_from_slice(&nla(proto::IPSET_ATTR_ADT | proto::NLA_F_NESTED, &adt));
            let mut msg = Request {
                cmd: proto::IPSET_CMD_LIST,
                flags: 2, // NLM_F_MULTI
                attrs,
            }
            .encode(seq);
            if done {
                // NLMSG_DONE (type=3, len=20, seq, pid=0, errno=0)
                let mut end = Vec::with_capacity(20);
                end.extend_from_slice(&20u32.to_ne_bytes());
                end.extend_from_slice(&3u16.to_ne_bytes());
                end.extend_from_slice(&2u16.to_ne_bytes());
                end.extend_from_slice(&seq.to_ne_bytes());
                end.extend_from_slice(&0u32.to_ne_bytes());
                end.extend_from_slice(&0i32.to_ne_bytes());
                msg.extend_from_slice(&end);
            }
            msg
        }

        struct RawListTransport {
            clock: Rc<Cell<Duration>>,
            /// Simulated kernel encoding delay inside `sendmsg`.
            send_encode_delay: Duration,
            /// Delay AFTER `sendmsg` encodes skb #1 before userspace calls `recv` (e.g., helper
            /// descheduled before `recv`'s `set_timeout`).
            post_send_deschedule: Duration,
            sent_once: bool,
            descheduled: bool,
            /// `(raw_bytes, recv_kernel_delay, decode_delay)`
            dgrams: VecDeque<(Vec<u8>, Duration, Duration)>,
        }

        impl Transport for RawListTransport {
            fn set_timeout(&mut self, _timeout: Duration) -> Result<(), IpsetError> {
                if self.sent_once && !self.descheduled {
                    self.descheduled = true;
                    self.clock.set(self.clock.get() + self.post_send_deschedule);
                }
                Ok(())
            }
            fn send(&mut self, _bytes: &[u8]) -> Result<(), IpsetError> {
                self.sent_once = true;
                self.clock.set(self.clock.get() + self.send_encode_delay);
                Ok(())
            }
            fn recv(&mut self) -> Result<Vec<Reply>, IpsetError> {
                unreachable!("list_observed uses recv_timed")
            }
            fn recv_timed(
                &mut self,
                now: &mut dyn FnMut() -> Duration,
            ) -> Result<(Vec<Reply>, Duration), IpsetError> {
                let (raw, recv_delay, decode_delay) = self.dgrams.pop_front().expect("dgram");
                self.clock.set(self.clock.get() + recv_delay);
                let recv_hi = now();
                let replies = proto::decode_datagram(&raw)?;
                self.clock.set(self.clock.get() + decode_delay);
                Ok((replies, recv_hi))
            }
        }

        // Case 1: Prompt `send` encodes skb #1 (1 s TTL for m0, 10 s for m1) at 100 s, then
        // helper is descheduled 2 s before calling `recv` #1, plus 3 s decode + 2 s sink delay
        // before `recv` #2. Datagram #1 is bounded by 100 s (so m0's 1 s TTL has aged >= 2 s ->
        // expired!). Datagram #2 was pre-encoded during `recv` #1 (102 s), so it is bounded by
        // 102 s even though it is dequeued at 107 s.
        let clock = Rc::new(Cell::new(Duration::from_secs(100)));
        let m0 = Ipv4Addr::new(10, 0, 0, 1);
        let m1 = Ipv4Addr::new(10, 0, 0, 2);
        let m2 = Ipv4Addr::new(10, 0, 0, 3);
        let mut io = RawListTransport {
            clock: clock.clone(),
            send_encode_delay: Duration::ZERO,
            post_send_deschedule: Duration::from_secs(2),
            sent_once: false,
            descheduled: false,
            dgrams: VecDeque::from([
                (
                    list_dgram(1, &[(m0, 1), (m1, 10)], false),
                    Duration::ZERO,
                    Duration::from_secs(3), // decode finishes at 105 s
                ),
                (
                    list_dgram(1, &[(m2, 10)], true),
                    Duration::ZERO,
                    Duration::from_secs(1), // finishes at 108 s (after 2 s sink delay)
                ),
            ]),
        };

        let mut seq = 0;
        let mut observed = Vec::new();
        let clock_now = clock.clone();
        let clock_sink = clock.clone();
        let hdr = list_observed_with(
            &mut io,
            &mut seq,
            proto::IPSET_PROTOCOL,
            "picket-g4",
            &mut || clock_now.get(),
            &mut |m, obs| {
                observed.push((m.elem.ip, m.timeout, obs));
                if observed.len() == 1 {
                    // Slow callback on member 0 advances clock by 2 s (105 s -> 107 s) before
                    // member 1 of the SAME datagram runs and before datagram 2 is dequeued.
                    clock_sink.set(clock_sink.get() + Duration::from_secs(2));
                }
            },
        )
        .unwrap();

        assert_eq!(hdr.name, "picket-g4");
        assert_eq!(
            observed,
            vec![
                (m0.into(), Some(1), Duration::from_secs(100)),
                (m1.into(), Some(10), Duration::from_secs(100)),
                (m2.into(), Some(10), Duration::from_secs(102)),
            ]
        );
        assert_eq!(clock.get(), Duration::from_secs(108));
        // Aging m0 (1 s TTL) at dump completion (108 s) against its 100 s observation bound
        // sees 8 s elapsed (already expired at 102 s when dequeued), never returning it as live.
        assert!(
            clock.get().saturating_sub(observed[0].2) >= Duration::from_secs(2),
            "post-encode dequeue delay must be charged against m0's 1 s TTL"
        );

        // Case 2: Prompt read (10 ms total) preserves the 1 s TTL row as live.
        let prompt_clock = Rc::new(Cell::new(Duration::from_secs(200)));
        let mut prompt_io = RawListTransport {
            clock: prompt_clock.clone(),
            send_encode_delay: Duration::from_millis(5),
            post_send_deschedule: Duration::ZERO,
            sent_once: false,
            descheduled: false,
            dgrams: VecDeque::from([(
                list_dgram(2, &[(m0, 1)], true),
                Duration::ZERO,
                Duration::from_millis(5),
            )]),
        };
        let mut prompt_obs = Vec::new();
        let prompt_now = prompt_clock.clone();
        list_observed_with(
            &mut prompt_io,
            &mut seq,
            proto::IPSET_PROTOCOL,
            "picket-g4",
            &mut || prompt_now.get(),
            &mut |m, obs| prompt_obs.push((m.elem.ip, m.timeout, obs)),
        )
        .unwrap();
        assert_eq!(prompt_obs, vec![(m0.into(), Some(1), Duration::from_secs(200))]);
        let elapsed_ms = prompt_clock.get().saturating_sub(prompt_obs[0].2).as_millis();
        let remaining_s = 1u128.saturating_sub((elapsed_ms + 500) / 1000);
        assert_eq!(remaining_s, 1, "prompt read must keep 1 s TTL row live");

        // Case 3: Kernel encoding delay inside `send` (2 s >= MAX_OBSERVATION_SKEW) makes the
        // observation window too wide to bound a 2 s TTL without silently dropping a live row:
        // capture must fail cleanly instead of returning a shortened/incomplete snapshot.
        let slow_send_clock = Rc::new(Cell::new(Duration::from_secs(300)));
        let mut slow_send_io = RawListTransport {
            clock: slow_send_clock.clone(),
            send_encode_delay: Duration::from_secs(2),
            post_send_deschedule: Duration::ZERO,
            sent_once: false,
            descheduled: false,
            dgrams: VecDeque::from([(list_dgram(3, &[(m0, 2)], true), Duration::ZERO, Duration::ZERO)]),
        };
        let mut slow_send_obs = Vec::new();
        let slow_send_now = slow_send_clock.clone();
        let err = list_observed_with(
            &mut slow_send_io,
            &mut seq,
            proto::IPSET_PROTOCOL,
            "picket-g4",
            &mut || slow_send_now.get(),
            &mut |m, obs| slow_send_obs.push((m.elem.ip, m.timeout, obs)),
        )
        .unwrap_err();
        assert!(
            err.is_transport(),
            "stalled send encoding must fail cleanly: {err:?}"
        );
        assert!(
            slow_send_obs.is_empty(),
            "must not emit rows from an ambiguous capture"
        );

        // Case 4: Kernel pre-encoding delay inside `recv_raw` #1 (2 s >= MAX_OBSERVATION_SKEW)
        // must reject subsequent datagram #2 rather than returning mis-aged rows.
        let slow_recv_clock = Rc::new(Cell::new(Duration::from_secs(400)));
        let mut slow_recv_io = RawListTransport {
            clock: slow_recv_clock.clone(),
            send_encode_delay: Duration::ZERO,
            post_send_deschedule: Duration::ZERO,
            sent_once: false,
            descheduled: false,
            dgrams: VecDeque::from([
                (
                    list_dgram(4, &[(m0, 10)], false),
                    Duration::from_secs(2), // recv #1 stalled while pre-encoding dgram #2
                    Duration::ZERO,
                ),
                (list_dgram(4, &[(m1, 2)], true), Duration::ZERO, Duration::ZERO),
            ]),
        };
        let mut slow_recv_obs = Vec::new();
        let slow_recv_now = slow_recv_clock.clone();
        let err2 = list_observed_with(
            &mut slow_recv_io,
            &mut seq,
            proto::IPSET_PROTOCOL,
            "picket-g4",
            &mut || slow_recv_now.get(),
            &mut |m, obs| slow_recv_obs.push((m.elem.ip, m.timeout, obs)),
        )
        .unwrap_err();
        assert!(
            err2.is_transport(),
            "stalled recv pre-encoding must fail cleanly: {err2:?}"
        );
        assert_eq!(
            slow_recv_obs.len(),
            1,
            "must stop before emitting datagram #2 rows"
        );
    }

    #[test]
    fn add_aged_reages_per_chunk_skips_expired_and_aborts_on_transport_error() {
        use std::cell::Cell;
        use std::rc::Rc;

        // Decode IPSET_ATTR_TIMEOUT (u32 BE inside nested IPSET_ATTR_DATA) from each outgoing
        // netlink request in a datagram so we verify the exact on-wire TTL sent per chunk.
        fn wire_timeouts(dgram: &[u8]) -> Vec<(u32, u32)> {
            let mut out = Vec::new();
            let mut off = 0usize;
            while off + 20 <= dgram.len() {
                let len = u32::from_ne_bytes(dgram[off..off + 4].try_into().unwrap()) as usize;
                let seq = u32::from_ne_bytes(dgram[off + 8..off + 12].try_into().unwrap());
                let attrs = &dgram[off + 20..off + len];
                let mut aoff = 0usize;
                let mut timeout = None;
                while aoff + 4 <= attrs.len() {
                    let alen = u16::from_ne_bytes(attrs[aoff..aoff + 2].try_into().unwrap()) as usize;
                    let kind = u16::from_ne_bytes(attrs[aoff + 2..aoff + 4].try_into().unwrap())
                        & proto::NLA_TYPE_MASK;
                    if kind == proto::IPSET_ATTR_DATA {
                        let inner = &attrs[aoff + 4..aoff + alen];
                        let mut ioff = 0usize;
                        while ioff + 4 <= inner.len() {
                            let ilen = u16::from_ne_bytes(inner[ioff..ioff + 2].try_into().unwrap()) as usize;
                            let ikind = u16::from_ne_bytes(inner[ioff + 2..ioff + 4].try_into().unwrap())
                                & proto::NLA_TYPE_MASK;
                            if ikind == proto::IPSET_ATTR_TIMEOUT {
                                timeout =
                                    Some(u32::from_be_bytes(inner[ioff + 4..ioff + 8].try_into().unwrap()));
                            }
                            ioff += (ilen + 3) & !3;
                        }
                    }
                    aoff += (alen + 3) & !3;
                }
                out.push((seq, timeout.expect("timeout attr")));
                off += (len + 3) & !3;
            }
            out
        }

        struct AgedTransport {
            clock: Rc<Cell<Duration>>,
            sent_chunks: Vec<Vec<(u32, u32)>>,
            recv_plan: VecDeque<(Duration, Result<Vec<Reply>, IpsetError>)>,
        }

        impl Transport for AgedTransport {
            fn send(&mut self, bytes: &[u8]) -> Result<(), IpsetError> {
                self.sent_chunks.push(wire_timeouts(bytes));
                Ok(())
            }
            fn recv(&mut self) -> Result<Vec<Reply>, IpsetError> {
                let (dt, res) = self.recv_plan.pop_front().expect("planned recv");
                self.clock.set(self.clock.get() + dt);
                res
            }
        }

        let clock = Rc::new(Cell::new(Duration::from_secs(10)));
        // 2 * BATCH + 10 entries:
        // - entries 0..64: expiry at t=20 s (10 s left at t=10 s) -> chunk 0 sent with TTL 10
        // - entries 64..68: expiry at t=12 s -> expired after chunk 0's 3 s ACK wait (t=13 s) -> skipped
        // - entries 68..132 (64 entries): expiry at t=20 s -> chunk 1 sent at t=13 s with TTL 7;
        //   first 2 ACKed, then Timeout stops before chunk 2!
        // - entries 132..138 (6 entries): never sent because chunk 1 aborted on transport error.
        let entries: Vec<(&str, Elem)> = (0..2 * BATCH + 10)
            .map(|i| {
                (
                    "picket-g4",
                    Elem::ip(Ipv4Addr::from(0x0a00_0000 + i as u32).into()),
                )
            })
            .collect();
        let expiries: Vec<Duration> = (0..entries.len())
            .map(|i| {
                if (BATCH..BATCH + 4).contains(&i) {
                    Duration::from_secs(12)
                } else {
                    Duration::from_secs(20)
                }
            })
            .collect();

        // Start seq at u32::MAX - 1 so chunk 0 also exercises u32 wrap skipping 0.
        let mut seq = u32::MAX - 1;
        let c0_seqs: Vec<u32> = std::iter::once(u32::MAX).chain(1..=(BATCH as u32 - 1)).collect();
        let c1_first_seq = BATCH as u32;
        let mut io = AgedTransport {
            clock: clock.clone(),
            sent_chunks: Vec::new(),
            recv_plan: VecDeque::from([
                (
                    Duration::from_secs(3), // chunk 0 ACK wait: clock 10 s -> 13 s
                    Ok(c0_seqs.iter().map(|&s| Reply::Ack { seq: s }).collect()),
                ),
                (
                    Duration::ZERO,
                    Ok(vec![
                        Reply::Ack { seq: c1_first_seq },
                        Reply::Ack {
                            seq: c1_first_seq + 1,
                        },
                    ]),
                ),
                (Duration::from_secs(5), Err(IpsetError::Timeout)),
            ]),
        };

        let clock_now = clock.clone();
        let out = add_aged_batch(
            &mut io,
            &mut seq,
            proto::IPSET_PROTOCOL,
            &entries,
            &mut || clock_now.get(),
            |idx, now| {
                let left = expiries[idx].checked_sub(now)?;
                (left >= Duration::from_secs(1)).then_some(left)
            },
        );

        assert_eq!(out.len(), entries.len());
        assert_eq!(
            io.sent_chunks.len(),
            2,
            "chunk 2 must never be sent after chunk 1 transport error"
        );
        // Chunk 0: 64 entries encoded at t=10 s => TTL 10, wrapping u32::MAX -> 1 (no seq 0).
        assert_eq!(io.sent_chunks[0].len(), BATCH);
        assert!(io.sent_chunks[0].iter().all(|&(s, ttl)| s != 0 && ttl == 10));
        // Chunk 1: 64 live entries (after skipping 4 expired) encoded at t=13 s => TTL 7.
        assert_eq!(io.sent_chunks[1].len(), BATCH);
        assert!(io.sent_chunks[1].iter().all(|&(_, ttl)| ttl == 7));

        assert!(out[..BATCH].iter().all(|r| *r == AgedAddResult::Added));
        assert!(out[BATCH..BATCH + 4].iter().all(|r| *r == AgedAddResult::Skipped));
        assert_eq!(out[BATCH + 4], AgedAddResult::Added);
        assert_eq!(out[BATCH + 5], AgedAddResult::Added);
        assert!(
            out[BATCH + 6..]
                .iter()
                .all(|r| *r == AgedAddResult::Err(IpsetError::Timeout))
        );
    }

    #[test]
    fn acked_batch_before_clamps_socket_timeout_and_stops_at_deadline() {
        use std::cell::Cell;
        use std::rc::Rc;

        struct DeadlineTransport {
            clock: Rc<Cell<Duration>>,
            timeouts: Vec<Duration>,
            sent_chunks: usize,
            recv_plan: VecDeque<(Duration, Result<Vec<Reply>, IpsetError>)>,
        }

        impl Transport for DeadlineTransport {
            fn set_timeout(&mut self, timeout: Duration) -> Result<(), IpsetError> {
                self.timeouts.push(timeout);
                Ok(())
            }
            fn send(&mut self, _bytes: &[u8]) -> Result<(), IpsetError> {
                self.sent_chunks += 1;
                Ok(())
            }
            fn recv(&mut self) -> Result<Vec<Reply>, IpsetError> {
                let (step, res) = self.recv_plan.pop_front().expect("planned recv");
                self.clock.set(self.clock.get() + step);
                res
            }
        }

        let clock = Rc::new(Cell::new(Duration::from_secs(6)));
        let deadline = Duration::from_secs(8);
        let reqs = dummy_reqs(2 * BATCH + 5);
        let mut io = DeadlineTransport {
            clock: clock.clone(),
            timeouts: Vec::new(),
            sent_chunks: 0,
            recv_plan: VecDeque::from([
                // Chunk 0 succeeds in 1.5 s (t = 7.5 s, 500 ms remaining before deadline).
                (
                    Duration::from_millis(1500),
                    Ok((1..=BATCH as u32).map(|seq| Reply::Ack { seq }).collect()),
                ),
                // Chunk 1 hits clamped 500 ms timeout at t = 8.0 s.
                (Duration::from_millis(500), Err(IpsetError::Timeout)),
            ]),
        };

        let mut seq = 0;
        let clock_now = clock.clone();
        let out = acked_batch_before(&mut io, &mut seq, &reqs, &mut || clock_now.get(), Some(deadline));
        assert_eq!(io.sent_chunks, 2, "chunk 2 must not be sent after deadline");
        assert!(
            io.timeouts.contains(&Duration::from_secs(2)),
            "chunk 0 must clamp timeout to remaining 2 s: {:?}",
            io.timeouts
        );
        assert!(
            io.timeouts.contains(&Duration::from_millis(500)),
            "chunk 1 must clamp timeout to remaining 500 ms: {:?}",
            io.timeouts
        );
        assert!(out[..BATCH].iter().all(Result::is_ok));
        assert!(out[BATCH..].iter().all(|r| *r == Err(IpsetError::Timeout)));
    }

    #[test]
    fn dump_observed_before_clamps_timeout_and_aborts_at_deadline() {
        use std::cell::Cell;
        use std::rc::Rc;

        struct DumpDeadlineTransport {
            clock: Rc<Cell<Duration>>,
            timeouts: Vec<Duration>,
            recvs: usize,
        }

        impl Transport for DumpDeadlineTransport {
            fn set_timeout(&mut self, timeout: Duration) -> Result<(), IpsetError> {
                self.timeouts.push(timeout);
                Ok(())
            }
            fn send(&mut self, _bytes: &[u8]) -> Result<(), IpsetError> {
                Ok(())
            }
            fn recv(&mut self) -> Result<Vec<Reply>, IpsetError> {
                self.recvs += 1;
                self.clock.set(self.clock.get() + Duration::from_secs(1));
                Ok(vec![Reply::Ipset {
                    seq: 1,
                    cmd: 0,
                    attrs: Vec::new(),
                }])
            }
        }

        let clock = Rc::new(Cell::new(Duration::from_secs(6)));
        let deadline = Duration::from_secs(8);
        let mut io = DumpDeadlineTransport {
            clock: clock.clone(),
            timeouts: Vec::new(),
            recvs: 0,
        };
        let mut seq = 0;
        let req = proto::req_list(proto::IPSET_PROTOCOL, "picket4", false);
        let clock_now = clock.clone();
        let err = dump_observed_before(
            &mut io,
            &mut seq,
            &req,
            &mut || clock_now.get(),
            Some(deadline),
            |_, _| Ok(()),
        )
        .unwrap_err();
        assert_eq!(err, IpsetError::Timeout);
        assert_eq!(io.recvs, 2, "must stop once clock reaches deadline at 8 s");
        assert_eq!(
            io.timeouts,
            vec![
                Duration::from_secs(2),
                Duration::from_secs(2),
                Duration::from_secs(1),
            ]
        );
    }

    #[test]
    fn acked_encoded_before_streams_one_chunk_at_a_time_and_stops_on_transport_error() {
        let ops: Vec<u32> = (0..(BATCH * 4) as u32).collect();
        let mut io = FakeTransport::new();
        io.recv_results
            .push_back(Ok((1..=BATCH as u32).map(|seq| Reply::Ack { seq }).collect()));
        io.recv_results.push_back(Err(IpsetError::Timeout));
        let mut seq = 0u32;
        let mut encoded = 0usize;
        let out = acked_encoded_before(
            &mut io,
            &mut seq,
            &ops,
            |&i| {
                encoded += 1;
                proto::req_add(
                    proto::IPSET_PROTOCOL,
                    "picket-static4",
                    &Elem::net(Ipv4Addr::from(0x0a00_0000 + i).into(), 32),
                    None,
                )
            },
            &mut || Duration::ZERO,
            None,
        );
        assert_eq!(out.len(), ops.len());
        assert_eq!(
            encoded,
            BATCH * 2,
            "chunks past the failing datagram must never be encoded"
        );
        assert!(out[..BATCH].iter().all(Result::is_ok));
        assert!(out[BATCH..].iter().all(|r| *r == Err(IpsetError::Timeout)));
    }

    #[test]
    fn send_before_rechecks_deadline_after_encoding_before_sending() {
        use std::cell::Cell;
        use std::rc::Rc;

        let clock = Rc::new(Cell::new(Duration::from_secs(7)));
        let deadline = Duration::from_secs(8);
        let mut io = FakeTransport::new();
        let mut seq = 0u32;
        let ops = [1u32];
        let clock_enc = clock.clone();
        let clock_now = clock.clone();
        let out = acked_encoded_before(
            &mut io,
            &mut seq,
            &ops,
            |&i| {
                // Simulate encoding time consuming the remaining budget before `io.send`.
                clock_enc.set(Duration::from_secs(8));
                proto::req_add(
                    proto::IPSET_PROTOCOL,
                    "picket-static4",
                    &Elem::net(Ipv4Addr::from(0x0a00_0000 + i).into(), 32),
                    None,
                )
            },
            &mut || clock_now.get(),
            Some(deadline),
        );
        assert!(
            io.sent.is_empty(),
            "expired chunk must not be sent after encoding"
        );
        assert_eq!(out, vec![Err(IpsetError::Timeout)]);

        // Part 2: clock advances AFTER `send_and_recv_chunk_before`'s pre-encode deadline check
        // and encoding, right before `io.send`: `send_encoded_chunk_before` must reject it.
        let mut io2 = FakeTransport::new();
        let mut seq2 = 0u32;
        let reqs2 = [proto::req_del(
            proto::IPSET_PROTOCOL,
            "picket-static4",
            &Elem::net(Ipv4Addr::new(10, 0, 0, 1).into(), 32),
        )];
        let mut calls = 0usize;
        let (out2, fatal2) = send_and_recv_chunk_before(
            &mut io2,
            &mut seq2,
            &reqs2,
            &mut || {
                calls += 1;
                if calls <= 2 {
                    // Calls 1..=2 happen inside the pre-encode `apply_deadline`.
                    Duration::from_secs(7)
                } else {
                    // Call 3 happens after encoding, immediately before `io.send`.
                    Duration::from_secs(8)
                }
            },
            Some(deadline),
        );
        assert!(
            io2.sent.is_empty(),
            "delete chunk must not be sent when clock crosses deadline after encoding"
        );
        assert_eq!(out2, vec![Err(IpsetError::Timeout)]);
        assert_eq!(fatal2, Some(IpsetError::Timeout));

        // Part 3: aged-add path (`add_aged_batch_before`) crossing the deadline after `buf.refresh`
        // and datagram encoding must also abort in `send_encoded_chunk_before` before `io.send`.
        let mut io3 = FakeTransport::new();
        let mut seq3 = 0u32;
        let entries3 = [("picket-g4", Elem::ip(Ipv4Addr::new(10, 1, 0, 9).into()))];
        let mut aged_calls = 0usize;
        let out3 = add_aged_batch_before(
            &mut io3,
            &mut seq3,
            proto::IPSET_PROTOCOL,
            &entries3,
            &mut || {
                aged_calls += 1;
                // Calls 1..=5 cover `prepare` (2), pre-refresh `apply_deadline` (2), and
                // `post_timeout` (1); call 6 is the pre-`io.send` check in `send_encoded_chunk_before`.
                if aged_calls <= 5 {
                    Duration::from_secs(7)
                } else {
                    Duration::from_secs(8)
                }
            },
            Some(deadline),
            |_idx, _at| Some(Duration::from_secs(30)),
        );
        assert!(
            io3.sent.is_empty(),
            "aged-add chunk must not be sent when clock crosses deadline after refresh/encoding"
        );
        assert_eq!(out3, vec![AgedAddResult::Err(IpsetError::Timeout)]);
    }

    #[test]
    fn dump_observed_before_rejects_done_reply_when_final_callback_crosses_deadline() {
        use std::cell::Cell;
        use std::rc::Rc;

        let clock = Rc::new(Cell::new(Duration::from_secs(7)));
        let deadline = Duration::from_secs(8);
        let mut io = FakeTransport::new();
        // One datagram containing a row followed immediately by `Done(0)`.
        io.recv_results.push_back(Ok(vec![
            Reply::Ipset {
                seq: 1,
                cmd: 0,
                attrs: Vec::new(),
            },
            Reply::Done { seq: 1, errno: 0 },
        ]));

        let mut seq = 0u32;
        let req = proto::req_list(proto::IPSET_PROTOCOL, "picket4", false);
        let clock_cb = clock.clone();
        let clock_now = clock.clone();
        let err = dump_observed_before(
            &mut io,
            &mut seq,
            &req,
            &mut || clock_now.get(),
            Some(deadline),
            |_, _| {
                clock_cb.set(Duration::from_secs(8));
                Ok(())
            },
        )
        .unwrap_err();
        assert_eq!(err, IpsetError::Timeout);

        // Same final datagram succeeds when callback finishes strictly before the deadline.
        clock.set(Duration::from_secs(7));
        io.recv_results.push_back(Ok(vec![
            Reply::Ipset {
                seq: 2,
                cmd: 0,
                attrs: Vec::new(),
            },
            Reply::Done { seq: 2, errno: 0 },
        ]));
        let clock_now2 = clock.clone();
        dump_observed_before(
            &mut io,
            &mut seq,
            &req,
            &mut || clock_now2.get(),
            Some(deadline),
            |_, _| Ok(()),
        )
        .unwrap();
    }

    #[test]
    fn apply_deadline_rechecks_clock_after_set_timeout_before_sending() {
        use std::cell::Cell;
        use std::rc::Rc;

        struct SlowTimeoutTransport {
            clock: Rc<Cell<Duration>>,
            sent: usize,
        }

        impl Transport for SlowTimeoutTransport {
            fn set_timeout(&mut self, _timeout: Duration) -> Result<(), IpsetError> {
                self.clock.set(Duration::from_secs(8));
                Ok(())
            }
            fn send(&mut self, _bytes: &[u8]) -> Result<(), IpsetError> {
                self.sent += 1;
                Ok(())
            }
            fn recv(&mut self) -> Result<Vec<Reply>, IpsetError> {
                unreachable!("must not recv when set_timeout crossed deadline")
            }
        }

        let clock = Rc::new(Cell::new(Duration::from_secs(7)));
        let deadline = Duration::from_secs(8);
        let mut io = SlowTimeoutTransport {
            clock: clock.clone(),
            sent: 0,
        };
        let mut seq = 0u32;
        let reqs = dummy_reqs(1);
        let clock_now = clock.clone();
        let out = acked_batch_before(&mut io, &mut seq, &reqs, &mut || clock_now.get(), Some(deadline));
        assert_eq!(io.sent, 0, "must not send if set_timeout exhausted deadline");
        assert_eq!(out, vec![Err(IpsetError::Timeout)]);

        clock.set(Duration::from_secs(7));
        let req = proto::req_list(proto::IPSET_PROTOCOL, "picket4", false);
        let clock_now2 = clock.clone();
        let err = dump_observed_before(
            &mut io,
            &mut seq,
            &req,
            &mut || clock_now2.get(),
            Some(deadline),
            |_, _| Ok(()),
        )
        .unwrap_err();
        assert_eq!(err, IpsetError::Timeout);
        assert_eq!(io.sent, 0);

        // Part 2: setup consumes 3 s out of a 4 s budget, leaving 1 s remaining. `apply_deadline`
        // must tighten the installed socket timeout to 1 s before I/O starts rather than leaving
        // the initial 4 s timeout installed.
        struct PartialDelayTimeoutTransport {
            clock: Rc<Cell<Duration>>,
            delayed_once: bool,
            installed: Vec<Duration>,
            sent_timeout: Option<Duration>,
        }

        impl Transport for PartialDelayTimeoutTransport {
            fn set_timeout(&mut self, timeout: Duration) -> Result<(), IpsetError> {
                self.installed.push(timeout);
                if !self.delayed_once {
                    self.delayed_once = true;
                    self.clock.set(self.clock.get() + Duration::from_secs(3));
                }
                Ok(())
            }
            fn send(&mut self, _bytes: &[u8]) -> Result<(), IpsetError> {
                self.sent_timeout = self.installed.last().copied();
                Ok(())
            }
            fn recv(&mut self) -> Result<Vec<Reply>, IpsetError> {
                Ok(vec![Reply::Ack { seq: 1 }])
            }
        }

        let clock3 = Rc::new(Cell::new(Duration::from_secs(10)));
        let mut io3 = PartialDelayTimeoutTransport {
            clock: clock3.clone(),
            delayed_once: false,
            installed: Vec::new(),
            sent_timeout: None,
        };
        let mut seq3 = 0u32;
        let clock3_now = clock3.clone();
        let out3 = acked_batch_before(
            &mut io3,
            &mut seq3,
            &reqs,
            &mut || clock3_now.get(),
            Some(Duration::from_secs(14)),
        );
        assert_eq!(out3, vec![Ok(())]);
        assert_eq!(
            io3.sent_timeout,
            Some(Duration::from_secs(1)),
            "installed timeout before I/O must be reduced to the remaining 1 s budget: {:?}",
            io3.installed
        );
    }

    #[test]
    fn add_aged_batch_before_reages_and_skips_entries_expiring_before_send() {
        use std::cell::Cell;
        use std::rc::Rc;

        // Entry 0 has 1.1 s left at `t = 0.0 s` (TTL 1 s), entry 1 has 5.1 s left (TTL 5 s).
        // Encoding advances the clock by 200 ms so entry 0 now has 0.9 s (< 1 s -> skipped)
        // and entry 1 refreshes from 5 s to 4 s before submission.
        let clock = Rc::new(Cell::new(Duration::ZERO));
        let entries = [
            ("picket-g4", Elem::ip(Ipv4Addr::new(10, 1, 0, 1).into())),
            ("picket-g4", Elem::ip(Ipv4Addr::new(10, 1, 0, 2).into())),
        ];
        let deadlines_ms = [1100u64, 5100u64];
        let mut io = FakeTransport::new();
        io.recv_results.push_back(Ok(vec![Reply::Ack { seq: 1 }]));
        let mut seq = 0u32;
        let clock_now = clock.clone();
        let clock_cb = clock.clone();
        let mut first_call = true;
        let out = add_aged_batch_before(
            &mut io,
            &mut seq,
            proto::IPSET_PROTOCOL,
            &entries,
            &mut || clock_now.get(),
            Some(Duration::from_secs(10)),
            |idx, at| {
                let rem_ms = deadlines_ms[idx].saturating_sub(at.as_millis() as u64);
                if first_call {
                    first_call = false;
                    clock_cb.set(Duration::from_millis(200));
                }
                (rem_ms >= 1000).then_some(Duration::from_millis(rem_ms))
            },
        );
        assert_eq!(out, vec![AgedAddResult::Skipped, AgedAddResult::Added]);
        assert_eq!(io.sent.len(), 1);
        assert_eq!(
            io.sent_bytes[0],
            proto::req_add(proto::IPSET_PROTOCOL, "picket-g4", &entries[1].1, Some(4)).encode(1),
            "re-aged submission must encode the refreshed 4 s timeout rather than the stale 5 s value"
        );

        // Part 2: clock advances inside `set_timeout` AFTER `prepare` encoded the chunk:
        // entry 0 (1.1 s -> 0.9 s) must be skipped and entry 1 (5.1 s -> 4.9 s) rebuilt with TTL 4 s.
        struct SlowTimeoutAgedTransport {
            clock: Rc<Cell<Duration>>,
            advanced: bool,
            sent_bytes: Vec<Vec<u8>>,
            recv_results: VecDeque<Result<Vec<Reply>, IpsetError>>,
        }

        impl Transport for SlowTimeoutAgedTransport {
            fn set_timeout(&mut self, _timeout: Duration) -> Result<(), IpsetError> {
                if !self.advanced {
                    self.advanced = true;
                    self.clock.set(Duration::from_millis(200));
                }
                Ok(())
            }
            fn send(&mut self, bytes: &[u8]) -> Result<(), IpsetError> {
                self.sent_bytes.push(bytes.to_vec());
                Ok(())
            }
            fn recv(&mut self) -> Result<Vec<Reply>, IpsetError> {
                self.recv_results.pop_front().expect("unexpected extra recv")
            }
        }

        let clock2 = Rc::new(Cell::new(Duration::ZERO));
        let mut io2 = SlowTimeoutAgedTransport {
            clock: clock2.clone(),
            advanced: false,
            sent_bytes: Vec::new(),
            recv_results: VecDeque::from([Ok(vec![Reply::Ack { seq: 1 }])]),
        };
        let mut seq2 = 0u32;
        let clock2_now = clock2.clone();
        let out2 = add_aged_batch_before(
            &mut io2,
            &mut seq2,
            proto::IPSET_PROTOCOL,
            &entries,
            &mut || clock2_now.get(),
            Some(Duration::from_secs(10)),
            |idx, at| {
                let rem_ms = deadlines_ms[idx].saturating_sub(at.as_millis() as u64);
                (rem_ms >= 1000).then_some(Duration::from_millis(rem_ms))
            },
        );
        assert_eq!(out2, vec![AgedAddResult::Skipped, AgedAddResult::Added]);
        assert_eq!(io2.sent_bytes.len(), 1);
        assert_eq!(
            io2.sent_bytes[0],
            proto::req_add(proto::IPSET_PROTOCOL, "picket-g4", &entries[1].1, Some(4)).encode(1),
            "post-set_timeout recheck must drop newly expired entry and rebuild datagram with 4 s TTL"
        );

        // Part 3: clock advances 200 ms inside the FINAL pre-send `apply_deadline` (AFTER
        // `buf.refresh` + `buf.encode_dgram` already encoded entry 0 with TTL 1 s and entry 1
        // with TTL 5 s). Final TTL validation must detect the change, skip entry 0 (0.9 s left),
        // and rebuild the datagram with TTL 4 s for entry 1 before sending.
        struct SecondTimeoutAgedTransport {
            clock: Rc<Cell<Duration>>,
            timeout_calls: usize,
            sent_bytes: Vec<Vec<u8>>,
            recv_results: VecDeque<Result<Vec<Reply>, IpsetError>>,
        }

        impl Transport for SecondTimeoutAgedTransport {
            fn set_timeout(&mut self, _timeout: Duration) -> Result<(), IpsetError> {
                self.timeout_calls += 1;
                if self.timeout_calls == 2 {
                    self.clock.set(Duration::from_millis(200));
                }
                Ok(())
            }
            fn send(&mut self, bytes: &[u8]) -> Result<(), IpsetError> {
                self.sent_bytes.push(bytes.to_vec());
                Ok(())
            }
            fn recv(&mut self) -> Result<Vec<Reply>, IpsetError> {
                self.recv_results.pop_front().expect("unexpected extra recv")
            }
        }

        let clock3 = Rc::new(Cell::new(Duration::ZERO));
        // First encode uses seqs 1 & 2 (entries 0 & 1); rebuild uses seq 3 (entry 1 only).
        let mut io3 = SecondTimeoutAgedTransport {
            clock: clock3.clone(),
            timeout_calls: 0,
            sent_bytes: Vec::new(),
            recv_results: VecDeque::from([Ok(vec![Reply::Ack { seq: 3 }])]),
        };
        let mut seq3 = 0u32;
        let clock3_now = clock3.clone();
        let out3 = add_aged_batch_before(
            &mut io3,
            &mut seq3,
            proto::IPSET_PROTOCOL,
            &entries,
            &mut || clock3_now.get(),
            Some(Duration::from_secs(10)),
            |idx, at| {
                let rem_ms = deadlines_ms[idx].saturating_sub(at.as_millis() as u64);
                (rem_ms >= 1000).then_some(Duration::from_millis(rem_ms))
            },
        );
        assert_eq!(out3, vec![AgedAddResult::Skipped, AgedAddResult::Added]);
        assert_eq!(io3.sent_bytes.len(), 1);
        assert_eq!(
            io3.sent_bytes[0],
            proto::req_add(proto::IPSET_PROTOCOL, "picket-g4", &entries[1].1, Some(4)).encode(3),
            "final pre-send validation must rebuild datagram when TTLs drift after encoding"
        );

        // Part 4: when TTLs remain unchanged across final pre-send timeout setup, reuse the
        // existing encoded datagram without rebuilding (sequence numbers stay 1..=2).
        let mut io4 = FakeTransport::new();
        io4.recv_results
            .push_back(Ok(vec![Reply::Ack { seq: 1 }, Reply::Ack { seq: 2 }]));
        let mut seq4 = 0u32;
        let out4 = add_aged_batch_before(
            &mut io4,
            &mut seq4,
            proto::IPSET_PROTOCOL,
            &entries,
            &mut || Duration::ZERO,
            Some(Duration::from_secs(10)),
            |idx, at| {
                let rem_ms = deadlines_ms[idx].saturating_sub(at.as_millis() as u64);
                (rem_ms >= 1000).then_some(Duration::from_millis(rem_ms))
            },
        );
        assert_eq!(out4, vec![AgedAddResult::Added, AgedAddResult::Added]);
        assert_eq!(seq4, 2, "unchanged TTLs must reuse the encoded datagram");

        // Part 5: clock advances AFTER `sample` and BEFORE the final O(1) pre-send check:
        // (a) crossing the request deadline aborts with Timeout without sending;
        // (b) crossing `valid_through` (100 ms -> 200 ms) skips entry 0 and rebuilds entry 1
        //     with a 4 s TTL.
        let mut io5 = FakeTransport::new();
        let mut seq5 = 0u32;
        let mut calls5 = 0usize;
        let out5 = add_aged_batch_before(
            &mut io5,
            &mut seq5,
            proto::IPSET_PROTOCOL,
            &entries,
            &mut || {
                calls5 += 1;
                // Calls 1..=8 reach the final `pre_send` check on iteration 2; jump past 10 s deadline.
                if calls5 <= 8 {
                    Duration::ZERO
                } else {
                    Duration::from_secs(10)
                }
            },
            Some(Duration::from_secs(10)),
            |idx, at| {
                let rem_ms = deadlines_ms[idx].saturating_sub(at.as_millis() as u64);
                (rem_ms >= 1000).then_some(Duration::from_millis(rem_ms))
            },
        );
        assert!(
            io5.sent.is_empty(),
            "must not send when final pre-send check crosses deadline"
        );
        assert_eq!(
            out5,
            vec![
                AgedAddResult::Err(IpsetError::Timeout),
                AgedAddResult::Err(IpsetError::Timeout),
            ]
        );

        let mut io6 = FakeTransport::new();
        io6.recv_results.push_back(Ok(vec![Reply::Ack { seq: 3 }]));
        let mut seq6 = 0u32;
        let mut calls6 = 0usize;
        let out6 = add_aged_batch_before(
            &mut io6,
            &mut seq6,
            proto::IPSET_PROTOCOL,
            &entries,
            &mut || {
                calls6 += 1;
                // Jump from 0 ms to 200 ms right at the final `pre_send` check on iteration 2.
                if calls6 <= 8 {
                    Duration::ZERO
                } else {
                    Duration::from_millis(200)
                }
            },
            Some(Duration::from_secs(10)),
            |idx, at| {
                let rem_ms = deadlines_ms[idx].saturating_sub(at.as_millis() as u64);
                (rem_ms >= 1000).then_some(Duration::from_millis(rem_ms))
            },
        );
        assert_eq!(out6, vec![AgedAddResult::Skipped, AgedAddResult::Added]);
        assert_eq!(io6.sent.len(), 1);
        assert_eq!(
            io6.sent_bytes[0],
            proto::req_add(proto::IPSET_PROTOCOL, "picket-g4", &entries[1].1, Some(4)).encode(3),
            "final pre-send valid_through check must catch TTL drop and rebuild before sending"
        );
    }
}
