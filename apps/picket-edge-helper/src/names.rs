//! `picket-edge-helper read-names`: reads the names of new connections on the gateway and passes
//! them to the edge (`docs/decisions/0330-names-seen-by-a-sensor.md`).
//!
//! It is the main process of `picket-edge-names.service`, apart from the firewall helper and with a
//! user of its own. Suricata, its child, gets the first packets of each connection from the kernel
//! and prints a line of JSON for each name. Of that only the client, the server, the kind and the
//! name go on to the edge ([`picket_helper_api::names`]).
//!
//! - It ends when the edge lets go of the connection.
//! - Suricata prints its counters every few seconds. If none come for [`FROZEN`], or it reads no
//!   more packets while the kernel drops new ones, it is killed, and the service starts again. So it is
//!   when it no longer looks for old connections to forget, as after the clock was ahead and is set back: it
//!   plans that by the clock, and would fill its memory until the wrong time comes.
//! - Nothing here can hold up a connection: the kernel drops copies nobody reads.

use std::io::{self, Read as _, Write as _};
use std::net::IpAddr;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context as _, bail};
use picket_helper_api::names::{Connection, Counters, Kind, NFLOG_GROUP, Report};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use serde::Deserialize;

/// Suricata counts as frozen after this long without a sign of life ([`Life`]), or without looking for old
/// connections, which it does all the time ([`Event::looked`]). It runs at the lowest priority, so a busy gateway
/// can delay them.
pub const FROZEN: Duration = Duration::from_secs(60);
/// The edge must take a report within this.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest line read from Suricata; a longer one is passed over. Its counters take about 10 KiB.
const MAX_EVENT: usize = 256 << 10;

const CONFIG: &str = include_str!("../../../packaging/suricata/suricata.yaml");
const RULES: &str = include_str!("../../../packaging/suricata/names.rules");

pub struct Options {
    /// The edge's socket.
    pub socket: PathBuf,
    /// Who must be listening there.
    pub edge_uid: u32,
    pub suricata: PathBuf,
    /// A private folder in memory for Suricata's configuration.
    pub dir: PathBuf,
    /// [`FROZEN`].
    pub frozen: Duration,
}

/// Runs until the edge lets go of the connection. An error is for the service to start again.
pub fn run(o: &Options) -> anyhow::Result<()> {
    let mut edge =
        UnixStream::connect(&o.socket).with_context(|| format!("can't connect to {}", o.socket.display()))?;
    let peer = rustix::net::sockopt::socket_peercred(&edge)?.uid.as_raw();
    if peer != o.edge_uid {
        bail!("{} belongs to user {peer}, not the edge", o.socket.display());
    }
    edge.set_write_timeout(Some(WRITE_TIMEOUT))?;
    let mut suricata = Suricata(start(o)?);
    let pid = suricata.0.id();
    let mut out = suricata.0.stdout.take().context("Suricata has no output")?;
    tracing::info!("reading the names of connections");

    let mut lines = Lines::default();
    let mut buf = vec![0u8; 64 << 10];
    let mut alive = Instant::now();
    let mut life = Life::default();
    let mut search = Search::default();
    loop {
        let left = o.frozen.saturating_sub(alive.elapsed());
        if left.is_zero() {
            bail!(
                "Suricata showed no sign of life for {} s and was stopped",
                o.frozen.as_secs()
            );
        }
        let mut fds = [
            PollFd::new(&edge, PollFlags::IN),
            PollFd::new(&out, PollFlags::IN),
        ];
        match poll(&mut fds, Some(&Timespec::try_from(left)?)) {
            Ok(_) | Err(rustix::io::Errno::INTR) => {}
            Err(e) => return Err(e).context("poll"),
        }
        let [from_edge, from_suricata] = fds.map(|f| !f.revents().is_empty());
        // The edge never writes, so this is the end of the connection.
        if from_edge {
            tracing::info!("the edge wants no more names");
            return Ok(());
        }
        if !from_suricata {
            continue;
        }
        let n = match out.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e).context("can't read from Suricata"),
        };
        if n == 0 {
            // Should it only have closed its output. One that ended keeps its status.
            suricata.0.kill()?;
            bail!("Suricata ended: {}", suricata.0.wait()?);
        }
        let mut reports = Vec::new();
        let mut stalled = false;
        lines.push(&buf[..n], |line| {
            let Some(event) = event(line) else { return };
            // The latest counters count, should several lines have come at once.
            if let Some(n) = event.looked() {
                stalled = search.stands_still(n, o.frozen);
            }
            let Some(mut report) = report(event) else { return };
            if let Report::Alive(c) = &mut report {
                c.lost = overruns(pid);
                if !life.shows(*c) {
                    return;
                }
                alive = Instant::now();
            }
            if serde_json::to_writer(&mut reports, &report).is_ok() {
                reports.push(b'\n');
            }
        });
        edge.write_all(&reports)
            .context("the edge doesn't take the names")?;
        if stalled {
            bail!(
                "Suricata forgot no old connections for {} s and was stopped (was the clock set back?)",
                o.frozen.as_secs()
            );
        }
    }
}

/// Tells Suricata at work from one whose reading thread hangs, say on a packet made for it: its
/// counters come from another thread. The packets it has read then stand still while the kernel
/// drops new ones. On a quiet network they stand still too, but nothing is dropped.
#[derive(Default)]
struct Life {
    /// The counters when packets were last read.
    last: Counters,
}

impl Life {
    fn shows(&mut self, now: Counters) -> bool {
        if now.packets != self.last.packets {
            self.last = now;
        }
        now.lost == self.last.lost
    }
}

/// How much Suricata has looked for old connections ([`Event::looked`]), and when that last grew.
#[derive(Default)]
struct Search(Option<(u64, Instant)>);

impl Search {
    /// Whether it hasn't grown for `long`, now that a line of counters has come.
    fn stands_still(&mut self, looked: u64, long: Duration) -> bool {
        match self.0 {
            Some((last, at)) if last == looked => at.elapsed() >= long,
            _ => {
                self.0 = Some((looked, Instant::now()));
                false
            }
        }
    }
}

/// Suricata, which doesn't outlive this.
struct Suricata(Child);

impl Drop for Suricata {
    fn drop(&mut self) {
        #[expect(clippy::let_underscore_must_use, reason = "it may have ended by itself")]
        let _ = self.0.kill();
        #[expect(
            clippy::let_underscore_must_use,
            reason = "nothing is left to do with its status"
        )]
        let _ = self.0.wait();
    }
}

fn start(o: &Options) -> anyhow::Result<Child> {
    let config = o.dir.join("suricata.yaml");
    let put = |path: &Path, text: &str| {
        std::fs::write(path, text).with_context(|| format!("can't write {}", path.display()))
    };
    put(&config, &CONFIG.replace("{{DIR}}", &o.dir.to_string_lossy()))?;
    put(&o.dir.join("names.rules"), RULES)?;
    put(&o.dir.join("empty"), "")?;
    Command::new(&o.suricata)
        .arg("-c")
        .arg(&config)
        .arg("-l")
        .arg(&o.dir)
        .arg(format!("--nflog={NFLOG_GROUP}"))
        .args(["--runmode", "single", "-k", "none"])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .with_context(|| format!("can't run {}", o.suricata.display()))
}

/// Puts lines together from the pieces a pipe gives.
#[derive(Default)]
struct Lines {
    rest: Vec<u8>,
    /// The line being read is too long.
    skip: bool,
}

impl Lines {
    fn push(&mut self, mut bytes: &[u8], mut line: impl FnMut(&[u8])) {
        while let Some(end) = bytes.iter().position(|b| *b == b'\n') {
            self.keep(&bytes[..end]);
            if !std::mem::take(&mut self.skip) {
                line(&self.rest);
            }
            self.rest.clear();
            bytes = &bytes[end + 1..];
        }
        self.keep(bytes);
    }

    fn keep(&mut self, bytes: &[u8]) {
        self.skip |= self.rest.len() + bytes.len() > MAX_EVENT;
        if self.skip {
            self.rest = Vec::new();
        } else {
            self.rest.extend_from_slice(bytes);
        }
    }
}

/// What is read of a line of Suricata's `eve-log`.
#[derive(Deserialize)]
struct Event {
    event_type: String,
    flow: Option<Flow>,
    tls: Option<Tls>,
    quic: Option<Tls>,
    http: Option<Http>,
    stats: Option<Stats>,
}

/// The connection as its first packet had it. The event's own addresses are those of the packet that
/// completed the name, which can be the server's.
#[derive(Deserialize)]
struct Flow {
    src_ip: IpAddr,
    dest_ip: IpAddr,
    dest_port: u16,
}

#[derive(Deserialize)]
struct Tls {
    sni: Option<String>,
}

#[derive(Deserialize)]
struct Http {
    hostname: Option<String>,
}

#[derive(Deserialize)]
struct Stats {
    #[serde(default)]
    decoder: Decoder,
    flow: Option<FlowStats>,
}

#[derive(Deserialize)]
struct FlowStats {
    mgr: Option<FlowManager>,
}

#[derive(Deserialize)]
struct FlowManager {
    full_hash_pass: u64,
    flows_checked: u64,
}

#[derive(Default, Deserialize)]
struct Decoder {
    #[serde(default)]
    pkts: u64,
}

impl Event {
    /// A number that grows while Suricata looks for old connections to forget: its passes through its table,
    /// about one in 10 seconds, and the connections it looked at. Without traffic only the first grows. While
    /// its memory for them is full only the second does, as each round is a whole pass then and isn't counted.
    fn looked(&self) -> Option<u64> {
        let m = self.stats.as_ref()?.flow.as_ref()?.mgr.as_ref()?;
        Some(m.full_hash_pass.wrapping_add(m.flows_checked))
    }
}

fn event(line: &[u8]) -> Option<Event> {
    serde_json::from_slice(line).ok()
}

/// The report for a line of Suricata's, if it is one for the edge.
fn report(e: Event) -> Option<Report> {
    if e.event_type == "stats" {
        return Some(Report::Alive(Counters {
            packets: e.stats?.decoder.pkts,
            lost: 0,
        }));
    }
    let sni = |t: Option<Tls>| t.and_then(|t| t.sni);
    let (kind, name) = None
        .or_else(|| Some((Kind::Tls, sni(e.tls)?)))
        .or_else(|| Some((Kind::Quic, sni(e.quic)?)))
        .or_else(|| Some((Kind::Http, e.http?.hostname?)))?;
    let flow = e.flow?;
    // DNS has no longer name, and one with other characters is none. As JSON it could pass the
    // longest line.
    if name.len() > 253 || !name.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    Some(Report::Name(Connection {
        client: flow.src_ip,
        server: flow.dest_ip,
        port: flow.dest_port,
        kind,
        name,
    }))
}

/// How often the kernel found no room in the socket on which the process `pid` gets packets.
fn overruns(pid: u32) -> u64 {
    std::fs::read_to_string("/proc/net/netlink").map_or(0, |t| overruns_in(&t, pid))
}

fn overruns_in(table: &str, pid: u32) -> u64 {
    const NETFILTER: &str = "12";
    let pid = pid.to_string();
    table
        .lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>())
        .filter(|f| f.get(1) == Some(&NETFILTER) && f.get(2) == Some(&pid.as_str()))
        .filter_map(|f| f.get(8)?.parse::<u64>().ok())
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What packaging/suricata's build prints for fixtures/suricata/names.pcap.
    const EVENTS: &str = include_str!("../../../fixtures/suricata/names.json");

    fn report(line: &[u8]) -> Option<Report> {
        super::report(event(line)?)
    }

    #[test]
    fn only_client_server_kind_and_name_go_on() {
        let reports: Vec<Report> = EVENTS.lines().map(|l| report(l.as_bytes()).unwrap()).collect();
        let name = |client: &str, server: &str, port, kind, name: &str| {
            Report::Name(Connection {
                client: client.parse().unwrap(),
                server: server.parse().unwrap(),
                port,
                kind,
                name: name.into(),
            })
        };
        let (c4, s4, c6, s6) = ("192.0.2.10", "198.51.100.20", "2001:db8::10", "2001:db8:1::20");
        assert_eq!(
            reports,
            [
                name(c4, s4, 443, Kind::Tls, "tls.example.com"),
                name(c6, s6, 443, Kind::Tls, "tls6.example.com"),
                name(c4, s4, 80, Kind::Http, "http.example.com"),
                name(c4, s4, 443, Kind::Quic, "example.com"),
                name(c4, s4, 443, Kind::Tls, "again.example.com"),
                Report::Alive(Counters { packets: 27, lost: 0 }),
            ]
        );
        // The request's address and browser are in the event.
        assert!(EVENTS.contains("/private?x=1") && EVENTS.contains("secret"));
        let sent = serde_json::to_string(&reports).unwrap();
        assert!(!sent.contains("private") && !sent.contains("secret"));

        let long = EVENTS
            .lines()
            .next()
            .unwrap()
            .replace("tls.example", &"a".repeat(300));
        let other_name = |name: &str| EVENTS.lines().next().unwrap().replace("tls.example", name);
        for other in [
            &long,
            &other_name(r"\u0001"),
            &other_name(r"\n"),
            "",
            "no JSON",
            "{}",
            r#"{"event_type":"stats"}"#,
            r#"{"event_type":"alert"}"#,
        ] {
            assert_eq!(report(other.as_bytes()), None, "{other}");
        }
    }

    #[test]
    fn lines_are_put_together_and_one_that_is_too_long_is_left_out() {
        let mut lines = Lines::default();
        let mut got = Vec::new();
        let long = vec![b'x'; MAX_EVENT + 1];
        for piece in [b"on".as_slice(), b"e\ntwo\nth", &long, b"y\n", b"four\n"] {
            lines.push(piece, |l| got.push(String::from_utf8_lossy(l).into_owned()));
        }
        assert_eq!(got, ["one", "two", "four"]);
    }

    #[test]
    fn a_hanging_thread_shows_no_life_and_a_quiet_network_does() {
        let mut life = Life::default();
        let mut shows = |packets, lost| life.shows(Counters { packets, lost });
        assert!(shows(0, 0));
        assert!(shows(10, 0));
        assert!(shows(10, 0), "no traffic");
        assert!(shows(20, 5), "too much at once");
        assert!(shows(20, 5));
        assert!(!shows(20, 6), "nothing is read, and more is dropped");
        assert!(!shows(20, 6));
        assert!(shows(21, 9), "it goes on");
    }

    #[test]
    fn either_counter_of_the_search_for_old_connections_shows_progress() {
        let looked = |passes, checked| {
            let mgr = serde_json::json!({"full_hash_pass": passes, "flows_checked": checked});
            let line = serde_json::json!({"event_type": "stats", "stats": {"flow": {"mgr": mgr}}});
            event(line.to_string().as_bytes()).unwrap().looked().unwrap()
        };
        let mut search = Search::default();
        let mut stands_still = |passes, checked| search.stands_still(looked(passes, checked), Duration::ZERO);
        assert!(!stands_still(0, 0));
        assert!(stands_still(0, 0));
        assert!(!stands_still(1, 0), "no traffic");
        assert!(!stands_still(1, 5), "its memory is full");
        assert!(stands_still(1, 5));
    }

    #[test]
    fn overruns_are_those_of_suricatas_own_socket() {
        let table = "sk               Eth Pid        Groups   Rmem     Wmem     Dump  Locks    Drops    Inode\n\
                     0000000000000000 0   77         00000000 0        0        0     2        5        1\n\
                     0000000000000000 12  77         00000000 0        0        0     2        3        2\n\
                     0000000000000000 12  78         00000000 0        0        0     2        9        3\n";
        assert_eq!(overruns_in(table, 77), 3);
        assert_eq!(overruns_in(table, 1), 0);
    }
}
