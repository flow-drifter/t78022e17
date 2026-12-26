//! Names a network sensor saw clients connect to
//! (`docs/decisions/0330-names-seen-by-a-sensor.md`).
//!
//! - **Intake** ([`Sensor::handle_http`]): `POST /v1/sensor/names` on the DoH listeners, off until
//!   the config holds the hash of a sensor's token. The token is checked before anything is read,
//!   and a refused request takes nothing from what DoH clients share. One body is read at a time.
//!   The reply doesn't depend on what is decided about any name.
//! - **Judging** ([`run`]): one task takes the names from a queue of [`QUEUE`] and asks
//!   [`crate::dns::reached`] about each. A name that isn't blocked is dropped at once: it is
//!   counted, never logged or sent.
//! - **Rest:** reading a batch and judging a name are each followed by a rest ten times as long, so
//!   a sensor can use at most about a tenth of one CPU core for either.
//! - **Recent changes** ([`recent`]): a block that rests on one isn't reported, as the client may
//!   still use an answer it got before. Lists can change every few minutes, so a device that still
//!   reaches the name when that answer must have run out is reported although a list changed again.
//! - **Events:** a blocked name is a `blocked_name_reached` event ([`table`]). Connections counted
//!   for a later event are asked about again when it is due, so a name allowed since is dropped.
//! - **The gateway's own reader** ([`local`]) puts names into the same queue, over a local socket.
//! - What a sensor says is advisory: nothing here opens, blocks or changes anything.

mod local;
mod recent;
mod table;

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::body::Incoming;
use picket_api::edge_limits::TTL_MAX_S;
use picket_api::logs::{MAX_EVENT_TEXT, event_kind};
use picket_api::sensor::{MAX_BATCH, MAX_BODY, Observation, Source};
use picket_api::session::SensorStats;
use picket_api::time::Timestamp;
use picket_wire::QName;
use tokio::sync::{Semaphore, mpsc};
use tokio::time::Instant;

use crate::dns::listeners::handshake::sni_text;
use crate::dns::reached::{Reached, reached};
use crate::dns::runtime::ProfileRt;
use crate::edge::Edge;
use crate::logs::fields;
use crate::neighbours::{Mac, format_mac};
use recent::{Now, Recent, Waiting};
use table::{Noted, Table};

/// Names waiting to be judged: 82 seconds' worth if each is judged fast, well within [`MAX_AGE`]. The
/// queue takes memory only for the names in it.
pub const QUEUE: usize = 16 * 1024;
/// A body must arrive within this.
const BODY_TIMEOUT: Duration = Duration::from_secs(10);
/// How old an observation may be when it is judged; no more than [`HOLD`].
const MAX_AGE: jiff::SignedDuration = jiff::SignedDuration::from_mins(5);
/// How far ahead of the edge's clock an observation may be.
const MAX_AHEAD: jiff::SignedDuration = jiff::SignedDuration::from_secs(30);
/// A block isn't reported until the change it rests on is older than the profile's longest TTL and
/// this, which covers the time from the connection until it is judged.
pub const HOLD: Duration = Duration::from_secs(300);
const DAY: Duration = Duration::from_secs(86_400);
/// How long changes are remembered: longer than any hold.
const KEEP: Duration = Duration::from_secs(TTL_MAX_S as u64 + DAY.as_secs());
/// The least rest after each name: at most 200 names a second.
const REST: Duration = Duration::from_millis(5);
/// The rest after some work, as a multiple of the time it took.
const REST_RATIO: u32 = 10;
/// The reason of a block that rests on a recent change.
const RECENT: &str = "recent_change";
/// What a stop waits for connections not told of yet.
pub const STOP_WAIT: Duration = Duration::from_secs(2);
/// How often changes are looked for, and events whose hour is over are sent.
const TICK: Duration = Duration::from_secs(5);

pub use local::{SOCKET, run as run_local};

/// The intake, its queue and its totals.
pub struct Sensor {
    pub local: local::Local,
    queue: mpsc::Sender<Observation>,
    queued: tokio::sync::Mutex<mpsc::Receiver<Observation>>,
    reading: Semaphore,
    state: tokio::sync::Mutex<State>,
    stats: Mutex<SensorStats>,
    hold: Duration,
}

struct State {
    recent: Recent,
    table: Table,
    waiting: Waiting,
}

/// A blocked connection, as its event tells it.
struct Block {
    mac: Mac,
    profile: Arc<str>,
    bundle: Arc<str>,
    head: String,
    key: String,
}

impl Sensor {
    /// `hold`: [`HOLD`].
    pub fn new(hold: Duration) -> Arc<Self> {
        let (queue, queued) = mpsc::channel(QUEUE);
        Arc::new(Self {
            local: local::Local::default(),
            queue,
            queued: tokio::sync::Mutex::new(queued),
            reading: Semaphore::new(1),
            state: tokio::sync::Mutex::new(State {
                recent: Recent::new(Instant::now()),
                table: Table::default(),
                waiting: Waiting::default(),
            }),
            stats: Mutex::default(),
            hold,
        })
    }

    fn count(&self, f: impl FnOnce(&mut SensorStats)) {
        f(&mut self.stats.lock().unwrap_or_else(PoisonError::into_inner));
    }

    /// The totals since the edge started, for the heartbeat; `None` while no source is set up.
    pub fn stats(&self, edge: &Edge) -> Option<SensorStats> {
        if !on(edge, Source::Sensor) && !on(edge, Source::Gateway) {
            return None;
        }
        Some(self.stats.lock().unwrap_or_else(PoisonError::into_inner).clone())
    }

    /// Answers a request to [`picket_api::sensor::PATH`].
    pub async fn handle_http(&self, edge: &Edge, req: Request<Incoming>) -> Response<Full<Bytes>> {
        let status = self.take(edge, req).await;
        let mut r = Response::new(Full::new(Bytes::new()));
        *r.status_mut() = status;
        if status == StatusCode::SERVICE_UNAVAILABLE {
            r.headers_mut()
                .insert(header::RETRY_AFTER, header::HeaderValue::from_static("5"));
        }
        r
    }

    async fn take(&self, edge: &Edge, req: Request<Incoming>) -> StatusCode {
        let Some(token) = token(edge) else {
            return StatusCode::NOT_FOUND;
        };
        let presented = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.as_bytes().strip_prefix(b"Bearer "));
        // Hashes compare in constant time.
        if presented.is_none_or(|t| blake3::hash(t) != token) {
            self.count(|s| s.refused += 1);
            return StatusCode::UNAUTHORIZED;
        }
        if req.method() != Method::POST {
            return StatusCode::METHOD_NOT_ALLOWED;
        }
        let Ok(_reading) = self.reading.try_acquire() else {
            return StatusCode::SERVICE_UNAVAILABLE;
        };
        let body = Limited::new(req.into_body(), MAX_BODY).collect();
        let body = match tokio::time::timeout(BODY_TIMEOUT, body).await {
            Err(_) => return StatusCode::REQUEST_TIMEOUT,
            Ok(Err(e)) if e.is::<http_body_util::LengthLimitError>() => return StatusCode::PAYLOAD_TOO_LARGE,
            Ok(Err(_)) => return StatusCode::BAD_REQUEST,
            Ok(Ok(b)) => b.to_bytes(),
        };
        let start = Instant::now();
        let status = self.enqueue(&body);
        // While the next body waits.
        tokio::time::sleep(start.elapsed() * REST_RATIO).await;
        status
    }

    fn enqueue(&self, body: &[u8]) -> StatusCode {
        let Ok(batch) = serde_json::from_slice::<Vec<serde_json::Value>>(body) else {
            return StatusCode::BAD_REQUEST;
        };
        if batch.len() > MAX_BATCH {
            return StatusCode::PAYLOAD_TOO_LARGE;
        }
        // All or none: a refused batch comes again.
        let Ok(places) = self.queue.try_reserve_many(batch.len()) else {
            return StatusCode::SERVICE_UNAVAILABLE;
        };
        let received = batch.len();
        let good: Vec<Observation> = batch.into_iter().filter_map(observation).collect();
        self.count(|s| {
            s.received += received as u64;
            s.invalid += (received - good.len()) as u64;
            s.last_at = Some(Timestamp::now());
        });
        for (place, o) in places.zip(good) {
            place.send(o);
        }
        StatusCode::ACCEPTED
    }

    /// Notes what changed since the last look.
    fn look(&self, edge: &Edge, state: &mut State, now: Instant) {
        let held = edge.assignment.held();
        let active = edge.active();
        let profiles = active.dns.iter().flat_map(|rt| rt.profiles.values());
        let hold = self.hold_for(profiles.map(|p| &**p));
        let is = Now {
            at: (now, Timestamp::now()),
            versions: active.versions.as_ref(),
            hold,
            allows: &edge.allows.snapshot(),
            assignment: held.as_ref().map(|h| &h.assignment),
            neighbours: &edge.neighbours.snapshot(),
        };
        state.recent.observe(&is, KEEP);
        let settling = state.recent.settling(now, hold).as_secs();
        self.count(|s| s.settling_s = settling);
        state.waiting.forget(now, hold + DAY);
    }

    /// How long an answer given under one of `profiles` may still be in use.
    fn hold_for<'a>(&self, profiles: impl Iterator<Item = &'a ProfileRt>) -> Duration {
        let ttl = profiles
            .map(|p| p.cfg.ttl.max.max(p.cfg.ttl.min).min(TTL_MAX_S))
            .max();
        self.hold + Duration::from_secs(u64::from(ttl.unwrap_or(0)))
    }

    /// The block `seen` got past, or why there is none to report (`None`: its name isn't blocked).
    async fn judge(
        &self,
        edge: &Edge,
        state: &mut State,
        seen: &Observation,
    ) -> Result<Block, Option<&'static str>> {
        let name = QName::from_text(&seen.name).map_err(|_| None)?;
        let out = reached(edge, seen.client, None, Some(seen.server), &name).await;
        // After the answer, so that a change it rests on is among those noted.
        let now = Instant::now();
        self.look(edge, state, now);
        let (mac, profile, hit, asked) = match out {
            Reached::Blocked {
                mac,
                profile,
                hit,
                asked,
            } => (mac, profile, hit, asked),
            Reached::NotBlocked(mac) => {
                state.waiting.allowed(mac, &seen.name);
                state.table.allowed(mac, &seen.name);
                return Err(None);
            }
            Reached::Uncertain(why) => return Err(Some(why.as_str())),
        };
        let hold = self.hold_for(asked.iter().map(|p| &**p));
        let bundles = asked.iter().flat_map(|p| p.cfg.allow.iter().chain(&p.cfg.block));
        let device = format_mac(&mac);
        let from = (device.as_str(), seen.client);
        let changed = state.recent.changed(now, hold, from, bundles.map(String::as_str));
        if state.waiting.holds((mac, seen.name.clone()), changed, now, hold) {
            return Err(Some(RECENT));
        }
        Ok(Block {
            mac,
            profile,
            bundle: Arc::clone(&hit.bundle),
            head: hit.short_head().to_owned(),
            key: hit.key(),
        })
    }

    /// Judges one observation from the queue.
    async fn one(&self, edge: &Edge, seen: Observation) {
        if !on(edge, seen.source) {
            return;
        }
        // Without the time, neither its age nor a temporary allow's end can be told.
        if !edge.clock.synced() {
            return self.count(|s| s.uncertain("clock"));
        }
        let age = Timestamp::now().duration_since(seen.time);
        if age > MAX_AGE || age < -MAX_AHEAD {
            // One of the gateway's own has its time from here: it waited too long.
            if seen.source == Source::Gateway && age > MAX_AGE {
                self.local.skipped();
            }
            return self.count(|s| s.late += 1);
        }
        let mut state = self.state.lock().await;
        match self.judge(edge, &mut state, &seen).await {
            Ok(b) => {
                let noted = state.table.note(b.mac, &seen, Instant::now());
                self.count(|s| {
                    s.blocked += 1;
                    s.left_out += u64::from(noted == Noted::LeftOut);
                });
                if let Noted::Due(n) = noted {
                    log(edge, &b, &seen, n);
                }
            }
            Err(None) => {}
            Err(Some(why)) => self.count(|s| s.uncertain(why)),
        }
    }

    /// Sends the events whose hour is over at `now` (`stop`: every connection not told of), of the
    /// names still blocked for the same device.
    pub async fn flush(&self, edge: &Edge, now: Instant, stop: bool) {
        let mut state = self.state.lock().await;
        self.look(edge, &mut state, Instant::now());
        // Nothing is judged without the time, as in [`Self::one`].
        if !edge.clock.synced() {
            return;
        }
        for (mac, n, seen) in state.table.take_due(now, stop) {
            if !on(edge, seen.source) {
                continue;
            }
            let start = Instant::now();
            match self.judge(edge, &mut state, &seen).await {
                Ok(b) if b.mac == mac => {
                    log(edge, &b, &seen, n);
                    state.table.put_back(mac, 0, &seen, now);
                }
                // Blocked, but something changed just now: told of an hour later, if it still is.
                Err(Some(RECENT)) => state.table.put_back(mac, n, &seen, now),
                _ => {}
            }
            if !stop {
                rest(start).await;
            }
        }
    }
}

/// Rests after the work begun at `start`.
async fn rest(start: Instant) {
    tokio::time::sleep((start.elapsed() * REST_RATIO).max(REST)).await;
}

/// The hash of the sensor's token, when one is set up.
fn token(edge: &Edge) -> Option<blake3::Hash> {
    let active = edge.active();
    let sensor = active.dns.as_ref()?.config.sensor.as_ref()?;
    blake3::Hash::from_hex(&sensor.token_blake3).ok()
}

/// Whether `source` is set up.
fn on(edge: &Edge, source: Source) -> bool {
    match source {
        Source::Sensor => token(edge).is_some(),
        Source::Gateway => local::on(edge),
    }
}

/// An entry of a batch with its name as DNS has it; `None` for one that is none, or names an
/// address.
fn observation(v: serde_json::Value) -> Option<Observation> {
    checked(serde_json::from_value(v).ok()?)
}

fn checked(mut o: Observation) -> Option<Observation> {
    o.name = sni_text(&o.name)?;
    o.client = o.client.to_canonical();
    o.server = o.server.to_canonical();
    Some(o)
}

/// `rule` as an event carries it: a list's line may be longer than core takes, which would drop the
/// event and its alert.
fn event_text(rule: &str) -> String {
    const CUT: &str = "…";
    if rule.len() <= MAX_EVENT_TEXT {
        return rule.to_owned();
    }
    let end = rule.floor_char_boundary(MAX_EVENT_TEXT - CUT.len());
    format!("{}{CUT}", &rule[..end])
}

fn log(edge: &Edge, b: &Block, seen: &Observation, connections: u64) {
    let mac = format_mac(&b.mac);
    edge.logs.event(
        event_kind::BLOCKED_NAME_REACHED,
        fields(&[
            ("source", seen.source.as_str().into()),
            ("source_addr", picket_wire::log::ip_text(seen.client).into()),
            ("device", mac.clone().into()),
            ("mac", mac.into()),
            ("name", seen.name.clone().into()),
            ("server", picket_wire::log::ip_text(seen.server).into()),
            ("port", seen.port.into()),
            ("seen_in", seen.kind.as_str().into()),
            ("last", seen.time.to_string().into()),
            ("profile", (*b.profile).into()),
            ("bundle", (*b.bundle).into()),
            ("head", b.head.clone().into()),
            ("key", event_text(&b.key).into()),
            ("connections", connections.into()),
        ]),
    );
}

/// The judging task.
pub async fn run(edge: Arc<Edge>) -> anyhow::Result<()> {
    let sensor = Arc::clone(&edge.dns.sensor);
    let mut queue = sensor.queued.lock().await;
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = tick.tick() => sensor.flush(&edge, Instant::now(), false).await,
            seen = queue.recv() => {
                let Some(seen) = seen else { return Ok(()) };
                let start = Instant::now();
                sensor.one(&edge, seen).await;
                rest(start).await;
            }
        }
    }
}
