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
    /// Sets the per-call send/receive timeout (clamped by real sockets to non-zero bounds).
    fn set_timeout(&mut self, _timeout: Duration) -> Result<(), IpsetError> {
        Ok(())
    }
    /// Receives one netlink datagram and stamps `now()` immediately upon receipt, before
    /// user-space decoding or callback fan-out.
    fn recv_observed(
        &mut self,
        now: &mut dyn FnMut() -> Duration,
    ) -> Result<(Duration, Vec<Reply>), IpsetError> {
        let replies = self.recv()?;
        Ok((now(), replies))
    }
}

fn apply_deadline<T: Transport>(
    io: &mut T,
    now: &mut dyn FnMut() -> Duration,
    deadline: Option<Duration>,
) -> Result<(), IpsetError> {
    match deadline {
        None => io.set_timeout(IO_TIMEOUT),
        Some(limit) => {
            let remaining = limit.saturating_sub(now());
            if remaining.is_zero() {
                return Err(IpsetError::Timeout);
            }
            io.set_timeout(remaining.clamp(MIN_SOCKET_TIMEOUT, IO_TIMEOUT))?;
            if now() >= limit {
                return Err(IpsetError::Timeout);
            }
            Ok(())
        }
    }
}

fn recv_and_decode_observed<'a>(
    recv_raw: impl FnOnce() -> Result<&'a [u8], IpsetError>,
    now: &mut dyn FnMut() -> Duration,
    decode: impl FnOnce(&'a [u8]) -> Result<Vec<Reply>, proto::DecodeError>,
) -> Result<(Duration, Vec<Reply>), IpsetError> {
    let buf = recv_raw()?;
    // Stamp receipt immediately after `recv` returns raw kernel bytes, strictly before
    // user-space datagram decoding or callback fan-out, because the kernel already snapshotted
    // member timeouts into this datagram.
    let received_at = now();
    let replies = decode(buf)?;
    Ok((received_at, replies))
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

    fn recv_observed(
        &mut self,
        now: &mut dyn FnMut() -> Duration,
    ) -> Result<(Duration, Vec<Reply>), IpsetError> {
        recv_and_decode_observed(|| self.recv_raw(), now, proto::decode_datagram)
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

struct AgedChunkBuf {
    protocol: u8,
    cursor: usize,
    idxs: Vec<usize>,
    ttls: Vec<u32>,
    reqs: Vec<Request>,
}

impl AgedChunkBuf {
    fn clear(&mut self) {
        self.idxs.clear();
        self.ttls.clear();
        self.reqs.clear();
    }

    fn refresh(
        &mut self,
        entries: &[(&str, Elem)],
        out: &mut [AgedAddResult],
        now: Duration,
        timeout_at: &mut impl FnMut(usize, Duration) -> Option<u32>,
    ) {
        let unchanged = self
            .idxs
            .iter()
            .zip(self.ttls.iter())
            .all(|(&idx, &old_ttl)| timeout_at(idx, now) == Some(old_ttl));
        if unchanged {
            return;
        }
        self.reqs.clear();
        let old_idxs = std::mem::take(&mut self.idxs);
        self.ttls.clear();
        for idx in old_idxs {
            if let Some(ttl) = timeout_at(idx, now) {
                let (set, elem) = entries[idx];
                self.reqs
                    .push(proto::req_add(self.protocol, set, &elem, Some(ttl)));
                self.idxs.push(idx);
                self.ttls.push(ttl);
            } else {
                out[idx] = AgedAddResult::Skipped;
            }
        }
    }

    fn prepare(
        &mut self,
        entries: &[(&str, Elem)],
        out: &mut [AgedAddResult],
        now: &mut dyn FnMut() -> Duration,
        deadline: Option<Duration>,
        timeout_at: &mut impl FnMut(usize, Duration) -> Option<u32>,
    ) -> ChunkPrep {
        self.clear();
        let send_at = now();
        if deadline.is_some_and(|limit| send_at >= limit) {
            out[self.cursor..].fill(AgedAddResult::Err(IpsetError::Timeout));
            return ChunkPrep::TimedOut;
        }
        while self.cursor < entries.len() && self.reqs.len() < BATCH {
            let idx = self.cursor;
            if let Some(timeout_s) = timeout_at(idx, send_at) {
                let (set, elem) = entries[idx];
                self.reqs
                    .push(proto::req_add(self.protocol, set, &elem, Some(timeout_s)));
                self.idxs.push(idx);
                self.ttls.push(timeout_s);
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
        if pre_send != send_at {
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

/// Adds timed entries in outgoing datagram chunks of up to [`BATCH`], sampling `now()` right
/// before encoding each chunk (after socket setup/negotiation and after prior chunk ACK waits) and
/// rechecking TTL eligibility again immediately after `set_timeout` and before `io.send`.
/// Entries whose `timeout_at` returns `None` are skipped without being sent to the kernel.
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
    mut timeout_at: impl FnMut(usize, Duration) -> Option<u32>,
) -> Vec<AgedAddResult> {
    let mut out = vec![AgedAddResult::Skipped; entries.len()];
    let mut buf = AgedChunkBuf {
        protocol,
        cursor: 0,
        idxs: Vec::with_capacity(BATCH),
        ttls: Vec::with_capacity(BATCH),
        reqs: Vec::with_capacity(BATCH),
    };

    while buf.cursor < entries.len() {
        match buf.prepare(entries, &mut out, now, deadline, &mut timeout_at) {
            ChunkPrep::Ready => {}
            ChunkPrep::SkipChunk => continue,
            ChunkPrep::Done | ChunkPrep::TimedOut => break,
        }
        if let Err(e) = apply_deadline(io, now, deadline) {
            buf.fail_remaining(&mut out, &e);
            break;
        }
        let post_timeout = now();
        if deadline.is_some_and(|limit| post_timeout >= limit) {
            buf.fail_remaining(&mut out, &IpsetError::Timeout);
            break;
        }
        buf.refresh(entries, &mut out, post_timeout, &mut timeout_at);
        if buf.reqs.is_empty() {
            continue;
        }
        let (seqs, dgram) = buf.encode_dgram(seq);
        let (res, fatal) = send_encoded_chunk_before(io, &seqs, &dgram, now, deadline);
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
    timeout_at: impl FnMut(usize, Duration) -> Option<u32>,
) -> Vec<AgedAddResult> {
    add_aged_batch_before(io, seq, protocol, entries, now, None, timeout_at)
}

/// A multipart dump bounded by an optional absolute monotonic `deadline`; `on_msg` gets each
/// ipset message's attributes together with the monotonic timestamp captured when the datagram
/// carrying that message was received (before decoding).
fn dump_observed_before<T: Transport>(
    io: &mut T,
    seq_gen: &mut u32,
    req: &Request,
    now: &mut dyn FnMut() -> Duration,
    deadline: Option<Duration>,
    mut on_msg: impl FnMut(&[u8], Duration) -> Result<(), IpsetError>,
) -> Result<(), IpsetError> {
    if deadline.is_some_and(|limit| now() >= limit) {
        return Err(IpsetError::Timeout);
    }
    let seq = next_seq(seq_gen);
    let encoded = req.encode(seq);
    apply_deadline(io, now, deadline)?;
    io.send(&encoded)?;
    loop {
        apply_deadline(io, now, deadline)?;
        let (received_at, replies) = io.recv_observed(now)?;
        for r in replies {
            if r.seq() != seq {
                continue;
            }
            match r {
                Reply::Ipset { attrs, .. } => on_msg(&attrs, received_at)?,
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
    }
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
    dump_observed_before(io, seq_gen, &req, now, deadline, |a, observed_at| {
        bad += proto::decode_list(a, &mut h, &mut |m| sink(m, observed_at))?;
        Ok(())
    })?;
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

    /// Adds timed entries in outgoing chunks of up to [`BATCH`], computing each chunk's timeouts
    /// via `timeout_at(index, now())` right before that chunk is encoded and sent.
    pub fn add_aged(
        &mut self,
        ops: &[(&str, Elem)],
        now: &mut dyn FnMut() -> Duration,
        timeout_at: impl FnMut(usize, Duration) -> Option<u32>,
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
        timeout_at: impl FnMut(usize, Duration) -> Option<u32>,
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

    /// Lists a set's members, delivering each alongside the monotonic timestamp captured via `now`
    /// when the datagram carrying that member was received (before decode and callback fan-out).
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
            /// `(raw_bytes, net_wait_before_receipt, decode_delay_after_receipt)`
            dgrams: VecDeque<(Vec<u8>, Duration, Duration)>,
            last_buf: Vec<u8>,
        }

        impl Transport for RawListTransport {
            fn send(&mut self, _bytes: &[u8]) -> Result<(), IpsetError> {
                Ok(())
            }
            fn recv(&mut self) -> Result<Vec<Reply>, IpsetError> {
                unreachable!("list_observed uses recv_observed")
            }
            fn recv_observed(
                &mut self,
                now: &mut dyn FnMut() -> Duration,
            ) -> Result<(Duration, Vec<Reply>), IpsetError> {
                let (raw, net_wait, decode_delay) = self.dgrams.pop_front().expect("dgram");
                let clock = self.clock.clone();
                self.last_buf = raw;
                let buf = &self.last_buf;
                recv_and_decode_observed(
                    || {
                        // Kernel/network wait happens before recv returns bytes -> NOT charged.
                        clock.set(clock.get() + net_wait);
                        Ok(buf.as_slice())
                    },
                    now,
                    |bytes| {
                        // User-space decode delay happens AFTER receipt stamp -> CHARGED.
                        let replies = proto::decode_datagram(bytes)?;
                        clock.set(clock.get() + decode_delay);
                        Ok(replies)
                    },
                )
            }
        }

        let clock = Rc::new(Cell::new(Duration::from_secs(100)));
        let m0 = Ipv4Addr::new(10, 0, 0, 1);
        let m1 = Ipv4Addr::new(10, 0, 0, 2);
        let m2 = Ipv4Addr::new(10, 0, 0, 3);
        let mut io = RawListTransport {
            clock: clock.clone(),
            dgrams: VecDeque::from([
                (
                    list_dgram(1, &[(m0, 10), (m1, 10)], false),
                    Duration::from_secs(10), // net wait -> arrives at 110 s
                    Duration::from_secs(3),  // decode delay -> finishes at 113 s
                ),
                (
                    list_dgram(1, &[(m2, 10)], true),
                    Duration::from_secs(4), // net wait -> arrives at 119 s (after 2 s sink delay)
                    Duration::from_secs(1), // decode delay -> finishes at 120 s
                ),
            ]),
            last_buf: Vec::new(),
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
                    // Slow callback on member 0 advances clock by 2 s (113 s -> 115 s) before
                    // member 1 of the SAME datagram runs.
                    clock_sink.set(clock_sink.get() + Duration::from_secs(2));
                }
            },
        )
        .unwrap();

        assert_eq!(hdr.name, "picket-g4");
        assert_eq!(
            observed,
            vec![
                (m0.into(), Some(10), Duration::from_secs(110)),
                (m1.into(), Some(10), Duration::from_secs(110)),
                (m2.into(), Some(10), Duration::from_secs(119)),
            ]
        );
        assert_eq!(clock.get(), Duration::from_secs(120));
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
                let secs = u32::try_from(left.as_secs()).unwrap_or(u32::MAX);
                (secs >= 1).then_some(secs)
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
            |_idx, _at| Some(30),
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
                (rem_ms >= 1000).then_some((rem_ms / 1000) as u32)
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
                (rem_ms >= 1000).then_some((rem_ms / 1000) as u32)
            },
        );
        assert_eq!(out2, vec![AgedAddResult::Skipped, AgedAddResult::Added]);
        assert_eq!(io2.sent_bytes.len(), 1);
        assert_eq!(
            io2.sent_bytes[0],
            proto::req_add(proto::IPSET_PROTOCOL, "picket-g4", &entries[1].1, Some(4)).encode(1),
            "post-set_timeout recheck must drop newly expired entry and rebuild datagram with 4 s TTL"
        );
    }
}
