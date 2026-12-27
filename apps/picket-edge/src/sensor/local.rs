//! The reader of connection names on the gateway itself
//! (`docs/decisions/0330-names-seen-by-a-sensor.md`).
//!
//! While it is switched on:
//! 1. The firewall helper copies the first packets of new connections to the reader's group, as long
//!    as a connection to the helper asks for it.
//! 2. Once that rule is there, this opens [`SOCKET`] in the runtime directory. systemd sees it and
//!    starts the reader (`picket-edge-names.path`), which connects and sends what it reads
//!    ([`picket_api::name_reader`]).
//!
//! Switched off, or when the edge stops, both connections and the socket go. The reader then ends
//! and the helper takes its rule away. DNS waits for none of this.

use std::io;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use futures_util::StreamExt as _;
use picket_api::helper::kind;
use picket_api::name_reader::{Connection, Counters, MAX_LINE, Report, RuleResponse};
use picket_api::sensor::{Observation, Source};
use picket_api::session::name_reader_reason::{ACCOUNTING_OFF, DISABLED, HELPER, NOT_RUNNING};
use picket_api::session::{NameReaderStatus, condition_kind};
use picket_api::time::Timestamp;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::mpsc::error::TrySendError;
use tokio::time::Instant;
use tokio_util::codec::{FramedRead, LinesCodec};

use super::Sensor;
use crate::edge::Edge;
use crate::firewall::conn::{Conn, ConnError};

/// The socket's name in the runtime directory: `/run/picket/names.sock`
/// ([`picket_api::name_reader::DEFAULT_SOCKET`]).
pub const SOCKET: &str = "names.sock";
/// The user numbers systemd gives to services with `DynamicUser=`, as the reader's has.
const DYNAMIC_USERS: std::ops::RangeInclusive<u32> = 61184..=65519;
/// How often the switch is looked at.
const TICK: Duration = Duration::from_secs(1);
/// How often the helper is asked how its rule is.
const ASK: Duration = Duration::from_secs(10);
/// The helper may wait for the lock of the firewall's tables.
const ANSWER: Duration = Duration::from_secs(130);
/// The pause after a failure.
const RETRY: Duration = Duration::from_secs(5);
/// The reader shows every 5 seconds that it is alive. Without that for this long it isn't working.
const QUIET: Duration = Duration::from_secs(20);
/// After so many of them the connection is closed. The reader gives Suricata a minute itself.
const QUIETS: u32 = 5;
/// It works again for good after this long without a break.
const STEADY: Duration = Duration::from_secs(60);
/// How long it may not work steadily before `name_reader_down`. A start takes some seconds.
const GRACE: Duration = Duration::from_secs(120);

#[derive(Default)]
pub struct Local(Mutex<State>);

struct State {
    names: u64,
    dropped: u64,
    counters: Counters,
    /// Why the rule isn't there, and why the reader doesn't work; `None`: they do.
    rule: Option<String>,
    reader: Option<String>,
    /// Since when it hasn't worked without a break of [`STEADY`], and since when it works.
    down: Option<Instant>,
    up: Option<Instant>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            names: 0,
            dropped: 0,
            counters: Counters::default(),
            rule: None,
            reader: Some(NOT_RUNNING.into()),
            down: None,
            up: None,
        }
    }
}

impl State {
    /// Called on each change and every [`TICK`].
    fn settle(&mut self, now: Instant) {
        if self.rule.is_some() || self.reader.is_some() {
            self.up = None;
            self.down.get_or_insert(now);
        } else if now.duration_since(*self.up.get_or_insert(now)) >= STEADY {
            self.down = None;
        }
    }

    /// Why it isn't working. One that keeps stopping isn't, although it is alive at times.
    fn reason(&self, now: Instant) -> Option<String> {
        let long = self.long_down(now).then(|| NOT_RUNNING.to_owned());
        self.rule.clone().or_else(|| self.reader.clone()).or(long)
    }

    fn long_down(&self, now: Instant) -> bool {
        self.down.is_some_and(|d| now.duration_since(d) >= GRACE)
    }
}

impl Local {
    /// For the heartbeat; `None` while it is switched off.
    pub fn status(&self, edge: &Edge) -> Option<NameReaderStatus> {
        let status = |s: &mut State| NameReaderStatus {
            reason: s.reason(Instant::now()),
            names: s.names,
            dropped: s.dropped,
            packets: s.counters.packets,
            lost: s.counters.lost,
        };
        on(edge).then(|| self.with(status))
    }

    fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        let mut s = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let out = f(&mut s);
        s.settle(Instant::now());
        out
    }

    fn rule(&self, why: Option<String>) {
        self.with(|s| s.rule = why.map(|w| crate::diag::truncate(&w, 256)));
    }

    fn not_running(&self) {
        self.with(|s| s.reader = Some(NOT_RUNNING.into()));
    }

    /// A name isn't judged, as too many came at once.
    pub(super) fn skipped(&self) {
        self.with(|s| s.dropped += 1);
    }

    fn alive(&self, c: Counters) {
        self.with(|s| (s.reader, s.counters) = (None, c));
    }
}

/// Whether it is switched on.
pub fn on(edge: &Edge) -> bool {
    edge.active().dns.as_ref().is_some_and(|rt| rt.config.name_reader)
}

impl Sensor {
    /// Puts a name from the gateway's reader into the queue, if there is room.
    fn offer(&self, c: Connection) {
        self.local.with(|s| s.names += 1);
        let seen = super::checked(Observation {
            time: Timestamp::now(),
            client: c.client,
            server: c.server,
            port: c.port,
            kind: c.kind,
            name: c.name,
            source: Source::Gateway,
        });
        self.count(|s| {
            s.received += 1;
            s.last_at = Some(Timestamp::now());
            s.invalid += u64::from(seen.is_none());
        });
        if let Some(Err(TrySendError::Full(_))) = seen.map(|o| self.queue.try_send(o)) {
            self.local.skipped();
        }
    }
}

/// The task that runs the reader while it is switched on.
pub async fn run(edge: std::sync::Arc<Edge>) -> anyhow::Result<()> {
    let edge = &*edge;
    tokio::join!(follow(edge), watch(edge));
    Ok(())
}

async fn follow(edge: &Edge) {
    let local = &edge.dns.sensor.local;
    loop {
        if !on(edge) {
            local.with(|s| *s = State::default());
            tokio::time::sleep(TICK).await;
            continue;
        }
        tokio::select! {
            () = off(edge) => {}
            why = session(edge) => {
                local.not_running();
                local.rule(Some(why));
                tokio::time::sleep(RETRY).await;
            }
        }
    }
}

async fn off(edge: &Edge) {
    while on(edge) {
        tokio::time::sleep(TICK).await;
    }
}

/// Keeps `name_reader_down`.
async fn watch(edge: &Edge) {
    loop {
        tokio::time::sleep(TICK).await;
        let why = edge.dns.sensor.local.with(|s| {
            let now = Instant::now();
            s.reason(now).filter(|_| s.long_down(now))
        });
        let why = why.filter(|_| on(edge));
        let detail = why.as_ref().map(|r| serde_json::json!({"reason": r}));
        edge.conditions
            .set_if(why.is_some(), condition_kind::NAME_READER_DOWN, None, detail);
    }
}

/// Has the helper keep its rule and takes what the reader sends, until the connection to the helper
/// fails: its rule goes with it.
async fn session(edge: &Edge) -> String {
    let local = &edge.dns.sensor.local;
    let mut helper = match Conn::connect(edge.fw.helper_socket(), RETRY).await {
        Ok(c) => c,
        Err(e) => return failed(&e),
    };
    // Whether the socket is to be open.
    let (open, wanted) = tokio::sync::watch::channel(false);
    let hold = async {
        loop {
            let answer: Result<RuleResponse, _> =
                helper.request(kind::COPY_PACKETS, &(), ANSWER, &mut |_| ()).await;
            let why = match answer {
                Ok(r) if r.in_place => None,
                Ok(r) => Some(r.reason.unwrap_or_else(|| HELPER.into())),
                // It is busy, and keeps the rule meanwhile.
                Err(e @ ConnError::Helper { .. }) => Some(failed(&e)),
                Err(e) => return failed(&e),
            };
            // A failure that may pass doesn't stop a reader that runs: without the rule it only
            // gets nothing.
            let stay = why
                .as_deref()
                .is_some_and(|w| w != ACCOUNTING_OFF && w != DISABLED);
            if !stay {
                open.send_replace(why.is_none());
            }
            local.rule(why);
            tokio::time::sleep(ASK).await;
        }
    };
    tokio::select! {
        why = hold => why,
        why = listen(edge, wanted) => why,
    }
}

fn failed(e: &ConnError) -> String {
    tracing::debug!("the helper can't be asked for the rule for connection names: {e}");
    HELPER.into()
}

/// Keeps the socket open while it is `wanted`. Returns why it can't.
async fn listen(edge: &Edge, mut wanted: tokio::sync::watch::Receiver<bool>) -> String {
    loop {
        if wanted.wait_for(|w| *w).await.is_err() {
            return HELPER.into();
        }
        let listener = match Listener::bind(&edge.runtime_dir.join(SOCKET)) {
            Ok(l) => l,
            Err(e) => return format!("the socket can't be opened: {e}"),
        };
        tokio::select! {
            why = serve(&edge.dns.sensor, &listener.socket) => return why,
            _ = wanted.wait_for(|w| !*w) => edge.dns.sensor.local.not_running(),
        }
    }
}

/// The socket, which starts the reader while it is there.
struct Listener {
    socket: UnixListener,
    path: PathBuf,
}

impl Listener {
    fn bind(path: &Path) -> io::Result<Self> {
        // One an edge left that was killed.
        match std::fs::remove_file(path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let listener = Self {
            socket: UnixListener::bind(path)?,
            path: path.to_owned(),
        };
        // The reader is in no group of Picket's. Others can't enter the directory: systemd shows
        // the reader this socket alone.
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?; // NOSONAR: the reader has a user of its own, and others can't enter the directory
        Ok(listener)
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_file(&self.path) {
            tracing::warn!("can't remove {}: {e}", self.path.display());
        }
    }
}

/// Takes one reader after the other.
async fn serve(sensor: &Sensor, listener: &UnixListener) -> String {
    loop {
        match listener.accept().await {
            Ok((stream, _)) if from_reader(&stream) => {
                take(sensor, stream).await;
                sensor.local.not_running();
            }
            Ok(_) => tracing::warn!("a process that isn't the reader connected to its socket"),
            Err(e) => return format!("the reader can't connect: {e}"),
        }
    }
}

/// Whether systemd made the user on the other side for a service, or it is the edge's own.
fn from_reader(stream: &UnixStream) -> bool {
    let own = rustix::process::geteuid().as_raw();
    stream
        .peer_cred()
        .is_ok_and(|c| DYNAMIC_USERS.contains(&c.uid()) || c.uid() == own)
}

/// Takes one reader's reports, until it ends or stays quiet.
async fn take(sensor: &Sensor, stream: UnixStream) {
    let mut lines = FramedRead::new(stream, LinesCodec::new_with_max_length(MAX_LINE));
    let (mut last, mut quiets) = (Instant::now(), 0);
    loop {
        match tokio::time::timeout_at(last + QUIET, lines.next()).await {
            Ok(Some(Ok(line))) => match serde_json::from_str(&line) {
                Ok(Report::Name(c)) => sensor.offer(c),
                Ok(Report::Alive(c)) => {
                    (last, quiets) = (Instant::now(), 0);
                    sensor.local.alive(c);
                }
                Err(_) => return,
            },
            Ok(_) => return,
            Err(_) => {
                sensor.local.not_running();
                (last, quiets) = (Instant::now(), quiets + 1);
                if quiets == QUIETS {
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A burst of names waits to be judged. Those there is no room for are counted as skipped.
    #[test]
    fn a_burst_of_names_waits() {
        let sensor = Sensor::new(super::super::HOLD);
        let offer = |ports: std::ops::RangeInclusive<u16>| {
            for port in ports {
                sensor.offer(Connection {
                    client: "192.0.2.5".parse().unwrap(),
                    server: "203.0.113.7".parse().unwrap(),
                    port,
                    kind: picket_api::sensor::Kind::Tls,
                    name: "www.example.com".into(),
                });
            }
            sensor.local.with(|s| (s.names, s.dropped))
        };
        assert_eq!(offer(1..=16_384), (16_384, 0));
        assert_eq!(offer(16_385..=16_387), (16_387, 3));
    }

    #[test]
    fn one_that_keeps_stopping_isnt_working() {
        let t0 = Instant::now();
        let at = |s| t0 + Duration::from_secs(s);
        let mut s = State::default();
        assert_eq!(
            s.reason(t0).as_deref(),
            Some(NOT_RUNNING),
            "until it has shown itself"
        );
        s.settle(t0);
        // An ordinary start.
        s.reader = None;
        s.settle(at(10));
        assert_eq!((s.reason(at(10)), s.long_down(at(119))), (None, false));
        s.settle(at(70));
        assert_eq!((s.reason(at(500)), s.long_down(at(500))), (None, false));

        // It stops every 40 seconds.
        for stop in (600..800).step_by(40) {
            s.reader = Some(NOT_RUNNING.into());
            s.settle(at(stop));
            s.reader = None;
            s.settle(at(stop + 10));
        }
        assert!(s.long_down(at(770)));
        assert_eq!(s.reason(at(770)).as_deref(), Some(NOT_RUNNING));
        s.settle(at(829));
        assert!(s.long_down(at(829)));
        s.settle(at(830));
        assert_eq!((s.reason(at(830)), s.long_down(at(830))), (None, false));

        // Without the rule a reader that is alive reads nothing.
        s.rule = Some(ACCOUNTING_OFF.into());
        s.settle(at(900));
        assert_eq!(s.reason(at(900)).as_deref(), Some(ACCOUNTING_OFF));
    }
}
