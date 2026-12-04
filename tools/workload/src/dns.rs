//! Just enough DNS wire format for the harness: queries with an EDNS OPT record, the parts of a
//! reply the harness classifies (rcode, answers, Extended DNS Error codes), and the local
//! upstream the edge forwards allowed names to.

use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_HTTPS: u16 = 65;
const TYPE_OPT: u16 = 41;
/// RFC 8914 info code 15: Blocked.
pub const EDE_BLOCKED: u16 = 15;

/// A query for `name` with RD set and an OPT record (1232-byte payload).
pub fn query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut m = Vec::with_capacity(name.len() + 40);
    m.extend_from_slice(&id.to_be_bytes());
    m.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1]);
    for l in name.split('.').filter(|l| !l.is_empty()) {
        let len = u8::try_from(l.len()).unwrap_or(63).min(63);
        m.push(len);
        m.extend_from_slice(&l.as_bytes()[..usize::from(len)]);
    }
    m.push(0);
    m.extend_from_slice(&qtype.to_be_bytes());
    m.extend_from_slice(&1u16.to_be_bytes());
    // OPT: root name, type 41, class = payload size, TTL 0, no options.
    m.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
    m
}

/// How a reply answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Carries EDE 15 (the edge's mark on every block response).
    Blocked,
    NoError,
    NxDomain,
    ServFail,
    Refused,
    Other,
    Timeout,
}

impl Outcome {
    pub const ALL: [Outcome; 7] = [
        Outcome::Blocked,
        Outcome::NoError,
        Outcome::NxDomain,
        Outcome::ServFail,
        Outcome::Refused,
        Outcome::Other,
        Outcome::Timeout,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Outcome::Blocked => "blocked",
            Outcome::NoError => "noerror",
            Outcome::NxDomain => "nxdomain",
            Outcome::ServFail => "servfail",
            Outcome::Refused => "refused",
            Outcome::Other => "other",
            Outcome::Timeout => "timeout",
        }
    }
}

fn u16_at(m: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*m.get(i)?, *m.get(i + 1)?]))
}

/// The index just past the (possibly compressed) name at `i`.
fn skip_name(m: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let len = *m.get(i)?;
        if len == 0 {
            return Some(i + 1);
        }
        if len & 0xc0 == 0xc0 {
            return Some(i + 2);
        }
        i += 1 + usize::from(len);
    }
}

/// The reply's id and how it answered; `None` for something that isn't a reply.
pub fn classify(m: &[u8]) -> Option<(u16, Outcome)> {
    let id = u16_at(m, 0)?;
    let flags = u16_at(m, 2)?;
    if flags & 0x8000 == 0 {
        return None;
    }
    let rcode = flags & 0x000f;
    let qd = u16_at(m, 4)?;
    let an = u16_at(m, 6)?;
    let ns = u16_at(m, 8)?;
    let ar = u16_at(m, 10)?;
    let mut i = 12;
    for _ in 0..qd {
        i = skip_name(m, i)? + 4;
    }
    for _ in 0..(u32::from(an) + u32::from(ns)) {
        i = skip_name(m, i)?;
        let rdlen = usize::from(u16_at(m, i + 8)?);
        i += 10 + rdlen;
    }
    let mut blocked = false;
    for _ in 0..ar {
        i = skip_name(m, i)?;
        let rtype = u16_at(m, i)?;
        let rdlen = usize::from(u16_at(m, i + 8)?);
        let start = i + 10;
        if rtype == TYPE_OPT {
            let mut j = start;
            while j + 4 <= start + rdlen {
                let code = u16_at(m, j)?;
                let len = usize::from(u16_at(m, j + 2)?);
                if code == 15 && u16_at(m, j + 4) == Some(EDE_BLOCKED) {
                    blocked = true;
                }
                j += 4 + len;
            }
        }
        i = start + rdlen;
    }
    let outcome = if blocked {
        Outcome::Blocked
    } else {
        match rcode {
            0 => Outcome::NoError,
            2 => Outcome::ServFail,
            3 => Outcome::NxDomain,
            5 => Outcome::Refused,
            _ => Outcome::Other,
        }
    };
    Some((id, outcome))
}

/// FNV-1a over the name's bytes: the upstream's answers are a function of the name.
fn fnv(b: &[u8]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for x in b {
        h = (h ^ u32::from(*x)).wrapping_mul(0x0100_0193);
    }
    h
}

/// The answer the local upstream gives for a query (`None`: not a query it reads).
fn upstream_reply(q: &[u8], ttl: u32) -> Option<Vec<u8>> {
    let flags = u16_at(q, 2)?;
    if flags & 0x8000 != 0 || u16_at(q, 4)? != 1 {
        return None;
    }
    let name_end = skip_name(q, 12)?;
    let qtype = u16_at(q, name_end)?;
    let question = q.get(12..name_end + 4)?;
    let has_opt = u16_at(q, 10)? > 0;
    let h = fnv(q.get(12..name_end)?);
    let rdata: Option<Vec<u8>> = match qtype {
        TYPE_A => {
            let [_, b1, b2, b3] = h.to_be_bytes();
            Some(vec![34, b1, b2, b3 | 1])
        }
        TYPE_AAAA => {
            let mut v = vec![0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0];
            v.extend_from_slice(&h.to_be_bytes());
            Some(v)
        }
        _ => None,
    };
    let mut m = Vec::with_capacity(q.len() + 40);
    m.extend_from_slice(&q[0..2]);
    // QR, the query's RD, RA; NOERROR.
    m.extend_from_slice(&(0x8080 | (flags & 0x0100)).to_be_bytes());
    m.extend_from_slice(&[0, 1, 0, u8::from(rdata.is_some()), 0, 0, 0, u8::from(has_opt)]);
    m.extend_from_slice(question);
    if let Some(r) = rdata {
        m.extend_from_slice(&[0xc0, 0x0c]);
        m.extend_from_slice(&qtype.to_be_bytes());
        m.extend_from_slice(&1u16.to_be_bytes());
        m.extend_from_slice(&ttl.to_be_bytes());
        m.extend_from_slice(&u16::try_from(r.len()).unwrap_or(0).to_be_bytes());
        m.extend_from_slice(&r);
    }
    if has_opt {
        m.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
    }
    Some(m)
}

/// The local upstream: answers A and AAAA with an address derived from the name (TTL `ttl`) and
/// every other type with an empty NOERROR, without added delay. Counts what it answered.
/// The local upstream, answering on a thread of its own (off the async runtime, so a miss's
/// latency doesn't include the harness's wake-ups) until dropped.
pub struct Upstream {
    pub addr: SocketAddr,
    pub answered: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Upstream {
    pub fn start(ttl: u32) -> anyhow::Result<Upstream> {
        let sock = UdpSocket::bind("127.0.0.1:0")?;
        sock.set_read_timeout(Some(Duration::from_millis(100)))?;
        let addr = sock.local_addr()?;
        let answered = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (count, stop2) = (answered.clone(), stop.clone());
        let thread = std::thread::Builder::new()
            .name("upstream".into())
            .spawn(move || {
                let mut buf = [0u8; 4096];
                while !stop2.load(Ordering::Relaxed) {
                    let Ok((n, from)) = sock.recv_from(&mut buf) else {
                        continue;
                    };
                    if let Some(r) = buf.get(..n).and_then(|q| upstream_reply(q, ttl)) {
                        let _ = sock.send_to(&r, from);
                        count.fetch_add(1, Ordering::Relaxed);
                    }
                }
            })?;
        Ok(Upstream {
            addr,
            answered,
            stop,
            thread: Some(thread),
        })
    }
}

impl Drop for Upstream {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_upstream_answers_what_it_was_asked() {
        let q = query(0x1234, "www.example.com", TYPE_A);
        let r = upstream_reply(&q, 300).unwrap();
        assert_eq!(classify(&r), Some((0x1234, Outcome::NoError)));
        let r = upstream_reply(&query(7, "x.example", TYPE_HTTPS), 300).unwrap();
        assert_eq!(classify(&r), Some((7, Outcome::NoError)));
        // A query is not a reply.
        assert_eq!(classify(&q), None);
    }

    #[test]
    fn ede_15_marks_a_block() {
        // A NOERROR reply with no answers and an OPT carrying EDE 15.
        let mut r = query(9, "ads.example", TYPE_A);
        r[2] = 0x81;
        r[3] = 0x80;
        let n = r.len();
        // Replace the empty OPT rdata with one EDE option (code 15, len 2, info 15).
        r[n - 2..].copy_from_slice(&6u16.to_be_bytes());
        r.extend_from_slice(&[0, 15, 0, 2, 0, 15]);
        assert_eq!(classify(&r), Some((9, Outcome::Blocked)));
    }
}
