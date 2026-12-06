//! A minimal blocking ipset client on a `NETLINK_NETFILTER` socket (netlink-sys), speaking the
//! messages in [`super::proto`]. Each instance owns one socket; the helper keeps one for the fast
//! path (`ensure`/`delete` and the watchdog probe) and one for everything else, so an `ensure`
//! never queues behind a dump (edge-firewall.md §4).

use std::collections::HashMap;
use std::io;
use std::time::Duration;

use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_NETFILTER};
use rustix::net::sockopt::{Timeout, set_socket_timeout};

use super::IpsetError;
use super::proto::{
    self, CreateSpec, Elem, Member, Reply, Request, SetFamily, SetHeader, SetMember, SetType,
};

/// `MSG_TRUNC` (linux/socket.h): `recv` returns the datagram's real length, so a truncated read
/// is detected instead of silently losing messages.
const MSG_TRUNC: i32 = 0x20;
/// Receive buffer per datagram. The kernel's netlink dump skbs are at most 32 KiB (or one
/// page with large pages); 256 KiB leaves headroom.
const RECV_BUF: usize = 256 * 1024;
/// Per-`recv` timeout: a stalled kernel reply fails the call instead of hanging the worker.
const IO_TIMEOUT: Duration = Duration::from_secs(5);
/// Requests per datagram for batched adds and deletes.
const BATCH: usize = 64;

struct SocketIo {
    sock: Socket,
    buf: Vec<u8>,
}

trait Transport {
    fn send(&mut self, bytes: &[u8]) -> Result<(), IpsetError>;
    fn recv(&mut self) -> Result<Vec<Reply>, IpsetError>;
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
        self.buf.clear();
        self.buf.reserve(RECV_BUF);
        let n = self.sock.recv(&mut self.buf, MSG_TRUNC).map_err(io_err)?;
        if n > self.buf.len() {
            return Err(IpsetError::Io(format!("netlink datagram of {n} bytes truncated")));
        }
        Ok(proto::decode_datagram(&self.buf)?)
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

/// Requests answered by an ack each, batched into datagrams of up to [`BATCH`].
///
/// Stops after any transport failure (`send` or `recv` error) and reports that error for all
/// unresolved entries in the current and remaining chunks, so callers can drop and reopen the
/// socket without waiting a timeout per remaining chunk.
fn acked_batch<T: Transport>(io: &mut T, seq: &mut u32, reqs: &[Request]) -> Vec<Result<(), IpsetError>> {
    let mut out = Vec::with_capacity(reqs.len());
    for chunk in reqs.chunks(BATCH) {
        let mut dgram = Vec::with_capacity(chunk.len() * 96);
        let mut seqs = Vec::with_capacity(chunk.len());
        for r in chunk {
            let s = next_seq(seq);
            seqs.push(s);
            dgram.extend_from_slice(&r.encode(s));
        }
        if let Err(e) = io.send(&dgram) {
            out.extend(std::iter::repeat_n(Err(e), reqs.len().saturating_sub(out.len())));
            break;
        }
        let mut results: Vec<Option<Result<(), IpsetError>>> = vec![None; chunk.len()];
        let mut pending = chunk.len();
        let mut fatal: Option<IpsetError> = None;
        while pending > 0 {
            match io.recv() {
                Ok(replies) => {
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
                        pending -= 1;
                    }
                }
                Err(e) => {
                    for r in results.iter_mut().filter(|r| r.is_none()) {
                        *r = Some(Err(e.clone()));
                    }
                    fatal = Some(e);
                    break;
                }
            }
        }
        out.extend(results.into_iter().map(|r| r.unwrap_or(Err(IpsetError::Timeout))));
        if let Some(e) = fatal {
            out.extend(std::iter::repeat_n(Err(e), reqs.len().saturating_sub(out.len())));
            break;
        }
    }
    out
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
        let mut sock = Socket::new(NETLINK_NETFILTER).map_err(io_err)?;
        sock.bind_auto().map_err(io_err)?;
        sock.connect(&SocketAddr::new(0, 0)).map_err(io_err)?;
        set_socket_timeout(&sock, Timeout::Recv, Some(IO_TIMEOUT)).map_err(|e| io_err(e.into()))?;
        set_socket_timeout(&sock, Timeout::Send, Some(IO_TIMEOUT)).map_err(|e| io_err(e.into()))?;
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
            },
            seq: 0,
            protocol: proto::IPSET_PROTOCOL,
            revisions: HashMap::new(),
        };
        let attrs = me.query(&proto::req_protocol())?;
        let (kernel, kernel_min) = proto::decode_protocol(&attrs)?;
        let p = kernel.min(proto::IPSET_PROTOCOL);
        if p < proto::IPSET_PROTOCOL_MIN || kernel_min.is_some_and(|m| m > proto::IPSET_PROTOCOL) {
            return Err(IpsetError::Protocol(kernel));
        }
        me.protocol = p;
        Ok(me)
    }

    fn next_seq(&mut self) -> u32 {
        next_seq(&mut self.seq)
    }

    /// A request answered by one ipset message (`PROTOCOL`, `TYPE`).
    fn query(&mut self, req: &Request) -> Result<Vec<u8>, IpsetError> {
        let seq = self.next_seq();
        self.io.send(&req.encode(seq))?;
        loop {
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
        let seq = self.next_seq();
        self.io.send(&req.encode(seq))?;
        loop {
            for r in self.io.recv()? {
                if r.seq() != seq {
                    continue;
                }
                match r {
                    Reply::Ipset { attrs, .. } => on_msg(&attrs)?,
                    Reply::Done { errno: 0, .. } => return Ok(()),
                    Reply::Done { errno, .. } | Reply::Error { errno, .. } => {
                        return Err(IpsetError::Kernel(errno));
                    }
                    Reply::Ack { .. } | Reply::Other { .. } => {}
                }
            }
        }
    }

    /// `IPSET_CMD_PROTOCOL` round trip: the watchdog probe of the fast path.
    pub fn probe(&mut self) -> Result<(), IpsetError> {
        self.query(&proto::req_protocol()).map(|_| ())
    }

    /// The set's header, or `None` if no set has that name.
    pub fn header(&mut self, name: &str) -> Result<Option<SetHeader>, IpsetError> {
        let mut h = SetHeader::default();
        let req = proto::req_list(self.protocol, name, true);
        match self.dump(&req, &mut |a| {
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
        let reqs: Vec<Request> = ops
            .iter()
            .map(|(s, e, t)| proto::req_add(self.protocol, s, e, *t))
            .collect();
        self.acked(&reqs)
    }

    pub fn del(&mut self, ops: &[(&str, Elem)]) -> Vec<Result<(), IpsetError>> {
        let reqs: Vec<Request> = ops
            .iter()
            .map(|(s, e)| proto::req_del(self.protocol, s, e))
            .collect();
        self.acked(&reqs)
    }

    /// Lists a set's members with their remaining timeouts, streaming each to `sink`.
    pub fn list(&mut self, name: &str, sink: &mut dyn FnMut(Member)) -> Result<SetHeader, IpsetError> {
        let mut h = SetHeader::default();
        let req = proto::req_list(self.protocol, name, false);
        let mut bad = 0usize;
        self.dump(&req, &mut |a| {
            bad += proto::decode_list(a, &mut h, sink)?;
            Ok(())
        })?;
        h.undecoded = u32::try_from(bad).unwrap_or(u32::MAX);
        Ok(h)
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
        send_results: VecDeque<Result<(), IpsetError>>,
        recv_results: VecDeque<Result<Vec<Reply>, IpsetError>>,
    }

    impl FakeTransport {
        fn new() -> Self {
            Self {
                sent: Vec::new(),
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
}
