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

pub struct NetlinkIpset {
    sock: Socket,
    seq: u32,
    protocol: u8,
    buf: Vec<u8>,
    revisions: HashMap<(SetType, SetFamily), u8>,
}

fn io_err(e: io::Error) -> IpsetError {
    if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) {
        IpsetError::Timeout
    } else {
        IpsetError::Io(e.to_string())
    }
}

/// The socket operations [`acked_batch`] needs.
trait Transport {
    /// The next request sequence number: never zero, so it skips zero when it wraps.
    fn next_seq(&mut self) -> u32;
    fn send(&mut self, bytes: &[u8]) -> Result<(), IpsetError>;
    fn recv(&mut self) -> Result<Vec<Reply>, IpsetError>;
}

impl Transport for NetlinkIpset {
    fn next_seq(&mut self) -> u32 {
        self.seq = self.seq.wrapping_add(1);
        if self.seq == 0 {
            self.seq = 1;
        }
        self.seq
    }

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

/// Requests answered by an ack each, batched into datagrams of up to [`BATCH`]. Replies are
/// matched to requests by the sequence numbers sent, so a chunk whose numbers wrap past zero
/// still matches. A send or receive failure stops the batch: that error is reported for every
/// request not yet answered, and no later chunk is sent on the broken socket (each would wait
/// out [`IO_TIMEOUT`]).
fn acked_batch<T: Transport>(io: &mut T, reqs: &[Request]) -> Vec<Result<(), IpsetError>> {
    let mut out = Vec::with_capacity(reqs.len());
    for chunk in reqs.chunks(BATCH) {
        let mut dgram = Vec::with_capacity(chunk.len() * 96);
        let mut seqs = Vec::with_capacity(chunk.len());
        for r in chunk {
            let s = io.next_seq();
            seqs.push(s);
            dgram.extend_from_slice(&r.encode(s));
        }
        let mut results: Vec<Option<Result<(), IpsetError>>> = vec![None; chunk.len()];
        let mut pending = chunk.len();
        let mut fatal = io.send(&dgram).err();
        while pending > 0 && fatal.is_none() {
            match io.recv() {
                Ok(replies) => {
                    for r in replies {
                        let Some(idx) = seqs.iter().position(|s| *s == r.seq()) else {
                            continue;
                        };
                        if results[idx].is_some() {
                            continue;
                        }
                        results[idx] = Some(match r {
                            Reply::Ack { .. } => Ok(()),
                            Reply::Error { errno, .. } => Err(IpsetError::Kernel(errno)),
                            _ => continue,
                        });
                        pending -= 1;
                    }
                }
                Err(e) => fatal = Some(e),
            }
        }
        let unanswered = fatal.clone().unwrap_or(IpsetError::Timeout);
        out.extend(
            results
                .into_iter()
                .map(|r| r.unwrap_or_else(|| Err(unanswered.clone()))),
        );
        if let Some(e) = fatal {
            out.resize(reqs.len(), Err(e));
            break;
        }
    }
    out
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
            sock,
            seq: 0,
            protocol: proto::IPSET_PROTOCOL,
            buf: Vec::with_capacity(RECV_BUF),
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

    /// A request answered by one ipset message (`PROTOCOL`, `TYPE`).
    fn query(&mut self, req: &Request) -> Result<Vec<u8>, IpsetError> {
        let seq = self.next_seq();
        self.send(&req.encode(seq))?;
        loop {
            for r in self.recv()? {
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
        acked_batch(self, reqs)
    }

    /// A dump; `on_msg` gets each ipset message's attributes.
    fn dump(
        &mut self,
        req: &Request,
        on_msg: &mut dyn FnMut(&[u8]) -> Result<(), IpsetError>,
    ) -> Result<(), IpsetError> {
        let seq = self.next_seq();
        self.send(&req.encode(seq))?;
        loop {
            for r in self.recv()? {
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

    /// Records the sequence numbers of each datagram sent and plays back scripted results.
    struct FakeTransport {
        seq: u32,
        sent: Vec<Vec<u32>>,
        send_results: VecDeque<Result<(), IpsetError>>,
        recv_results: VecDeque<Result<Vec<Reply>, IpsetError>>,
    }

    impl FakeTransport {
        fn new(seq: u32) -> Self {
            Self {
                seq,
                sent: Vec::new(),
                send_results: VecDeque::new(),
                recv_results: VecDeque::new(),
            }
        }
    }

    impl Transport for FakeTransport {
        fn next_seq(&mut self) -> u32 {
            self.seq = self.seq.wrapping_add(1).max(1);
            self.seq
        }

        fn send(&mut self, bytes: &[u8]) -> Result<(), IpsetError> {
            let seqs = proto::decode_datagram(bytes)
                .expect("encoded batch decodes")
                .iter()
                .map(Reply::seq)
                .collect();
            self.sent.push(seqs);
            self.send_results.pop_front().unwrap_or(Ok(()))
        }

        fn recv(&mut self) -> Result<Vec<Reply>, IpsetError> {
            self.recv_results.pop_front().expect("unexpected extra recv")
        }
    }

    fn reqs(n: usize) -> Vec<Request> {
        (0..n)
            .map(|i| {
                let ip = Ipv4Addr::from(0x0a00_0000 + i as u32);
                proto::req_add(
                    proto::IPSET_PROTOCOL,
                    "picket-static4",
                    &Elem::net(ip.into(), 32),
                    None,
                )
            })
            .collect()
    }

    fn acks(seqs: impl IntoIterator<Item = u32>) -> Vec<Reply> {
        seqs.into_iter().map(|seq| Reply::Ack { seq }).collect()
    }

    #[test]
    fn a_send_failure_stops_the_batch_and_reports_the_rest() {
        let reqs = reqs(2 * BATCH + 5);
        let mut io = FakeTransport::new(0);
        io.send_results
            .extend([Ok(()), Err(IpsetError::Io("broken pipe".into()))]);
        io.recv_results.push_back(Ok(acks(1..=BATCH as u32)));

        let out = acked_batch(&mut io, &reqs);

        assert_eq!(io.sent.len(), 2, "no chunk is sent after the failure");
        assert_eq!(out.len(), reqs.len());
        assert!(out[..BATCH].iter().all(Result::is_ok));
        assert!(
            out[BATCH..]
                .iter()
                .all(|r| *r == Err(IpsetError::Io("broken pipe".into())))
        );
    }

    #[test]
    fn a_receive_failure_stops_the_batch_and_keeps_the_answers_so_far() {
        for err in [
            IpsetError::Timeout,
            IpsetError::Io("broken pipe".into()),
            IpsetError::Decode(DecodeError::Message),
        ] {
            let reqs = reqs(3 * BATCH);
            let mut io = FakeTransport::new(0);
            // A kernel error for one entry doesn't stop the batch.
            let mut first = acks(1..=BATCH as u32);
            first[7] = Reply::Error {
                seq: 8,
                errno: IPSET_ERR_HASH_FULL,
            };
            io.recv_results.push_back(Ok(first));
            let base = BATCH as u32;
            io.recv_results.push_back(Ok(vec![
                Reply::Ack { seq: base + 1 },
                Reply::Error {
                    seq: base + 2,
                    errno: 2,
                },
            ]));
            io.recv_results.push_back(Err(err.clone()));

            let out = acked_batch(&mut io, &reqs);

            assert_eq!(io.sent.len(), 2, "no chunk is sent after {err:?}");
            assert_eq!(out.len(), reqs.len());
            assert_eq!(out[7], Err(IpsetError::Kernel(IPSET_ERR_HASH_FULL)));
            assert!(out[..BATCH].iter().enumerate().all(|(i, r)| i == 7 || r.is_ok()));
            assert_eq!(out[BATCH], Ok(()));
            assert_eq!(out[BATCH + 1], Err(IpsetError::Kernel(2)));
            assert!(out[BATCH + 2..].iter().all(|r| *r == Err(err.clone())), "{err:?}");
        }
    }

    #[test]
    fn replies_match_across_the_sequence_wrap_that_skips_zero() {
        // A chunk starting at the wrap: its numbers go 1, 2, 3, 4.
        let mut io = FakeTransport::new(u32::MAX);
        io.recv_results.push_back(Ok(vec![
            Reply::Ack { seq: 0 },
            Reply::Ack { seq: 4 },
            Reply::Ack { seq: 1 },
            Reply::Error {
                seq: 3,
                errno: IPSET_ERR_HASH_FULL,
            },
            Reply::Ack { seq: 2 },
        ]));
        let out = acked_batch(&mut io, &reqs(4));
        assert_eq!(io.sent, vec![vec![1, 2, 3, 4]]);
        assert_eq!(
            out,
            vec![
                Ok(()),
                Ok(()),
                Err(IpsetError::Kernel(IPSET_ERR_HASH_FULL)),
                Ok(())
            ]
        );

        // A chunk straddling the wrap: u32::MAX - 1, u32::MAX, 1, 2, … with replies split
        // across datagrams, out of order, and a stale one from before the chunk.
        let mut io = FakeTransport::new(u32::MAX - 2);
        let seqs: Vec<u32> = [u32::MAX - 1, u32::MAX]
            .into_iter()
            .chain(1..=BATCH as u32 - 2)
            .collect();
        let mut late = acks(seqs[BATCH / 2..].iter().copied());
        late.push(Reply::Ack { seq: u32::MAX - 2 });
        io.recv_results
            .push_back(Ok(acks(seqs[..BATCH / 2].iter().rev().copied())));
        io.recv_results.push_back(Ok(late));
        let out = acked_batch(&mut io, &reqs(BATCH));
        assert_eq!(io.sent, vec![seqs]);
        assert_eq!(out, vec![Ok(()); BATCH]);
    }
}
