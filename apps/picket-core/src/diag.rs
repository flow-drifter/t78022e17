//! Core's diagnostics (#369).
//!
//! - **Redacted where written.** Every `tracing` line is redacted before it goes anywhere, so
//!   stderr (journald, Docker's log), the buffer and every reader get the same text: resolved
//!   secret values become their references and credentials of known shapes are scrubbed
//!   ([`picket_provider_sdk::secrets::redact_line`]).
//! - **Capped.** A line, a dependency's included, is bounded as it is formatted and cut at
//!   [`picket_api::diag::MAX_LINE`] once redacted, whatever the filter.
//! - **Plugins.** A line that a plugin wrote says so ([`Component`]). One that can hold names that people looked
//!   up goes to the buffer alone, whatever the filter ([`plugin_line`]).
//! - **The buffer.** Beside stderr, unchanged, each line is kept in memory, newest
//!   [`BUFFER_BYTES`], as plain text (no ANSI sequences or control characters) for the UI's
//!   diagnostics viewer ([`Buffer::page`]). Core reads neither the host's journal nor Docker's
//!   log: the buffer starts empty with each run.

use std::collections::VecDeque;
use std::io::{self, Write};
use std::sync::{LazyLock, Mutex, PoisonError};

use jiff::Timestamp;
use picket_api::log_format::Capped;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::fmt::format::format;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;

/// The bytes of lines the buffer keeps (text, target and [`RECORD_OVERHEAD`] each): the oldest
/// go first.
pub const BUFFER_BYTES: usize = 8 << 20;
/// What a record costs beyond its text and target.
const RECORD_OVERHEAD: usize = 64;
/// The most records a page holds.
pub const PAGE_RECORDS: usize = 200;
/// The most bytes of records a page holds (at least one record).
pub const PAGE_BYTES: usize = 256 << 10;

/// The most bytes an export holds: its newest lines are kept.
pub const EXPORT_BYTES: usize = 10 << 20;
/// How far back an export reaches.
pub const EXPORT_SPAN: jiff::SignedDuration = jiff::SignedDuration::from_hours(72);

/// The writer [`init`] gives stderr's formatter: one [`Line`] per event.
#[derive(Clone, Copy, Debug, Default)]
pub struct Redacting;

impl<'a> MakeWriter<'a> for Redacting {
    type Writer = Line<io::Stderr>;

    fn make_writer(&'a self) -> Self::Writer {
        Line::new(io::stderr())
    }
}

/// One formatted event: collected, then redacted and written in one piece when dropped. The
/// formatter writes each event through its own writer, so a line is never redacted in parts.
pub struct Line<W: Write> {
    buf: Vec<u8>,
    out: W,
}

impl<W: Write> Line<W> {
    /// A line that is written to `out`.
    pub fn new(out: W) -> Self {
        Self { buf: Vec::new(), out }
    }
}

impl<W: Write> Write for Line<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<W: Write> Drop for Line<W> {
    fn drop(&mut self) {
        if self.buf.is_empty() {
            return;
        }
        let text = redacted(&String::from_utf8_lossy(&self.buf));
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a lost diagnostic line has nowhere to go"
        )]
        let _ = self
            .out
            .write_all(text.as_bytes())
            .and_then(|()| self.out.flush());
    }
}

/// `text` as it may be written anywhere: redacted, and at most [`picket_api::diag::MAX_LINE`]
/// bytes of it.
fn redacted(text: &str) -> String {
    picket_api::diag::capped(picket_provider_sdk::secrets::redact_line(text))
}

/// How severe a line is, least first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
#[schemars(rename = "DiagSeverity")]
pub enum Severity {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

impl From<tracing::Level> for Severity {
    fn from(l: tracing::Level) -> Self {
        match l {
            tracing::Level::ERROR => Self::Error,
            tracing::Level::WARN => Self::Warn,
            tracing::Level::INFO => Self::Info,
            tracing::Level::DEBUG => Self::Debug,
            tracing::Level::TRACE => Self::Trace,
        }
    }
}

/// The edges' severities are core's (#418).
impl From<picket_api::diag::Severity> for Severity {
    fn from(s: picket_api::diag::Severity) -> Self {
        use picket_api::diag::Severity as S;
        match s {
            S::Error => Self::Error,
            S::Warn => Self::Warn,
            S::Info => Self::Info,
            S::Debug => Self::Debug,
            S::Trace => Self::Trace,
        }
    }
}

impl From<Severity> for picket_api::diag::Severity {
    fn from(s: Severity) -> Self {
        match s {
            Severity::Error => Self::Error,
            Severity::Warn => Self::Warn,
            Severity::Info => Self::Info,
            Severity::Debug => Self::Debug,
            Severity::Trace => Self::Trace,
        }
    }
}

/// The part of Core that a line is from: the modules' paths are too many to choose from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(rename = "DiagArea")]
pub enum Area {
    /// Feed providers, their checks and lists.
    Feeds,
    /// Lookup providers and their queue.
    Lookups,
    /// Gateways, their sessions and UniFi.
    Gateways,
    /// The rules that gateways get, and the stores behind them.
    Rules,
    /// DNSSEC checks and Core's own DNS.
    Dns,
    /// The query log and alerts.
    Logs,
    /// The console, its API and sign-in.
    Web,
    /// Everything else: the configuration, the databases, metrics, backups.
    System,
    /// A plugin's own lines.
    Plugin,
}

impl Area {
    /// The area of a line that `target` wrote, a module's path.
    fn of(target: &str) -> Self {
        let mut path = target.split("::");
        let name = path.next().unwrap_or_default();
        let part = if name == "picket_core" {
            path.next().unwrap_or_default()
        } else {
            name
        };
        match part {
            "feeds" | "lists" | "modules" | "plugins" | "picket_git" => Self::Feeds,
            "lookups" => Self::Lookups,
            "edges" | "edge_api" | "unifi" | "lanca" => Self::Gateways,
            "compiler" | "store" | "entries" | "blobs" | "picket_rules" | "picket_bundle" => Self::Rules,
            "dnssec" => Self::Dns,
            "logs" | "alerts" => Self::Logs,
            "web" => Self::Web,
            p if p.starts_with("picket_download") => Self::Feeds,
            p if p.starts_with("picket_lookup") => Self::Lookups,
            p if p.starts_with("hickory") => Self::Dns,
            _ => Self::System,
        }
    }
}

/// What wrote a line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Component {
    Core(Area),
    /// By its module.
    Plugin(String),
}

impl Component {
    /// An area's name, or `plugin:` and a module.
    pub fn parse(s: &str) -> Option<Self> {
        if let Some(module) = s.strip_prefix("plugin:") {
            return (!module.is_empty()).then(|| Self::Plugin(module.to_owned()));
        }
        let area = serde_json::from_value(s.into()).ok()?;
        (area != Area::Plugin).then_some(Self::Core(area))
    }
}

/// Where the lines of plugins come from on stderr. The buffer gets them with their module ([`plugin_line`]). No
/// module of Core has this path.
const PLUGINS: &str = "picket_core::plugin_output";

/// Keeps a line of the plugin `module`, for the feed provider `provider` unless that is empty. With `names` it can
/// hold names that people looked up: it stays out of stderr then, which journald or Docker would keep.
pub fn plugin_line(module: &str, provider: &str, severity: Severity, text: &str, names: bool) {
    let of = if provider.is_empty() {
        String::new()
    } else {
        format!(" provider={provider}")
    };
    let component = Component::Plugin(module.to_owned());
    BUFFER.keep(component, severity, "", &format!("{text}{of}"));
    match severity {
        _ if names => {}
        Severity::Warn | Severity::Error => {
            tracing::warn!(target: PLUGINS, module, provider, "plugin: {text}")
        }
        _ => tracing::info!(target: PLUGINS, module, provider, "plugin: {text}"),
    }
}

/// One line in the buffer.
#[derive(Clone, Debug)]
struct Record {
    component: Component,
    seq: u64,
    at: Timestamp,
    severity: Severity,
    target: String,
    text: String,
}

impl Record {
    fn cost(&self) -> usize {
        self.text.len() + self.target.len() + RECORD_OVERHEAD
    }
}

/// One line as the API gives it.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct DiagRecord {
    /// The line's id in this run of core: opaque, unique.
    pub id: String,
    /// When core wrote it (RFC 3339).
    pub at: String,
    pub severity: Severity,
    /// What wrote it.
    pub area: Area,
    /// The module of the plugin that wrote it; null for Core's own lines.
    pub plugin: Option<String>,
    /// The part of Core that wrote it; empty for a plugin's line.
    pub target: String,
    /// The line, redacted, as plain text: the message and its fields.
    pub text: String,
}

/// Which lines a page holds.
#[derive(Clone, Debug, Default)]
pub struct Filter {
    /// What one of these wrote; empty for all.
    pub components: Vec<Component>,
    /// This severity or a worse one.
    pub severity: Option<Severity>,
    /// Written at or after this time.
    pub from: Option<Timestamp>,
    /// Written before this time.
    pub to: Option<Timestamp>,
    /// Text or target holds this, ignoring case.
    pub text: Option<String>,
}

impl Filter {
    fn matches(&self, r: &Record) -> bool {
        (self.components.is_empty() || self.components.contains(&r.component))
            && self.severity.is_none_or(|s| r.severity >= s)
            && self.from.is_none_or(|t| r.at >= t)
            && self.to.is_none_or(|t| r.at < t)
            && self
                .text
                .as_deref()
                .is_none_or(|q| contains_ignore_case(&r.text, q) || contains_ignore_case(&r.target, q))
    }
}

/// Whether `hay` holds `needle`, ignoring case.
fn contains_ignore_case(hay: &str, needle: &str) -> bool {
    hay.to_lowercase().contains(&needle.to_lowercase())
}

/// Why lines older than a page's are missing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Gap {
    /// The buffer was full and dropped lines older than those it holds (some may fall outside
    /// the page's filter).
    Dropped,
    /// The cursor came from an earlier run of core, whose older lines are gone: the page is
    /// empty, and the newest page holds this run's lines.
    Restarted,
}

/// A page of lines, newest first.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct DiagPage {
    pub items: Vec<DiagRecord>,
    /// Pass as `cursor` for older lines; null when the page reaches the oldest line held.
    pub next_cursor: Option<String>,
    /// Lines older than this page's are missing, and why; null when none are.
    pub gap: Option<Gap>,
}

/// A page's position: the line after the last one given, in this run of core.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cursor {
    run: u64,
    seq: u64,
}

impl Cursor {
    /// The cursor's text.
    pub fn encode(self) -> String {
        format!("{:x}.{}", self.run, self.seq)
    }

    /// A cursor [`Cursor::encode`] gave, or `None`.
    pub fn decode(s: &str) -> Option<Self> {
        let (run, seq) = s.split_once('.')?;
        Some(Self {
            run: u64::from_str_radix(run, 16).ok()?,
            seq: seq.parse().ok()?,
        })
    }
}

/// The lines held, oldest first.
#[derive(Debug, Default)]
struct Ring {
    records: VecDeque<Record>,
    bytes: usize,
    next_seq: u64,
    /// Whether a line was ever dropped.
    dropped: bool,
}

impl Ring {
    fn push(&mut self, new: Record, cap: usize) {
        let r = Record {
            seq: self.next_seq,
            ..new
        };
        self.next_seq += 1;
        self.bytes += r.cost();
        self.records.push_back(r);
        while self.bytes > cap {
            let Some(old) = self.records.pop_front() else {
                break;
            };
            self.bytes -= old.cost();
            self.dropped = true;
        }
    }
}

/// Core's buffer of diagnostic lines (module docs).
#[derive(Debug)]
pub struct Buffer {
    /// This run's id in cursors: a cursor from another run is told apart.
    run: u64,
    cap: usize,
    ring: Mutex<Ring>,
}

/// The buffer [`init`]'s layer writes to.
pub static BUFFER: LazyLock<Buffer> = LazyLock::new(|| Buffer::new(BUFFER_BYTES));

impl Buffer {
    /// An empty buffer of `cap` bytes.
    pub fn new(cap: usize) -> Self {
        Self {
            run: rand::random(),
            cap,
            ring: Mutex::default(),
        }
    }

    /// Keeps `text`, written by Core's `target` at `severity` now: redacted, as plain text.
    pub fn push(&self, severity: Severity, target: &str, text: &str) {
        self.keep(Component::Core(Area::of(target)), severity, target, text);
    }

    fn keep(&self, component: Component, severity: Severity, target: &str, text: &str) {
        let text = plain(&redacted(text));
        let mut ring = self.ring.lock().unwrap_or_else(PoisonError::into_inner);
        let new = Record {
            component,
            seq: 0,
            at: crate::clock::host_now(),
            severity,
            target: target.to_owned(),
            text,
        };
        ring.push(new, self.cap);
    }

    /// The newest lines `filter` matches, older than `cursor` when one is given: at most `limit`
    /// and [`PAGE_BYTES`].
    pub fn page(&self, filter: &Filter, cursor: Option<Cursor>, limit: usize) -> DiagPage {
        let before = match cursor {
            Some(c) if c.run == self.run => c.seq,
            // Nothing older than an earlier run's line is held: its lines went with it.
            Some(_) => {
                return DiagPage {
                    items: Vec::new(),
                    next_cursor: None,
                    gap: Some(Gap::Restarted),
                };
            }
            None => u64::MAX,
        };
        let ring = self.ring.lock().unwrap_or_else(PoisonError::into_inner);
        let mut items = Vec::new();
        let (mut bytes, mut last, mut more) = (0usize, None, false);
        for r in ring
            .records
            .iter()
            .rev()
            .filter(|r| r.seq < before && filter.matches(r))
        {
            if items.len() >= limit || (!items.is_empty() && bytes + r.cost() > PAGE_BYTES) {
                more = true;
                break;
            }
            bytes += r.cost();
            last = Some(r.seq);
            items.push(DiagRecord {
                id: Cursor {
                    run: self.run,
                    seq: r.seq,
                }
                .encode(),
                at: crate::util::ts(&r.at),
                severity: r.severity,
                area: match &r.component {
                    Component::Core(area) => *area,
                    Component::Plugin(_) => Area::Plugin,
                },
                plugin: match &r.component {
                    Component::Core(_) => None,
                    Component::Plugin(module) => Some(module.clone()),
                },
                target: r.target.clone(),
                text: r.text.clone(),
            });
        }
        let next_cursor = more
            .then_some(last)
            .flatten()
            .map(|seq| Cursor { run: self.run, seq }.encode());
        let gap = (!more && ring.dropped).then_some(Gap::Dropped);
        DiagPage {
            items,
            next_cursor,
            gap,
        }
    }
}

impl Buffer {
    /// The lines `filter` matches from the last [`EXPORT_SPAN`] before `now`, oldest first, one
    /// per line as text: at most `cap` bytes of the newest of them, after a line saying older
    /// ones were left out when some were.
    pub fn export(&self, filter: &Filter, now: Timestamp, cap: usize) -> String {
        let floor = now - EXPORT_SPAN;
        let filter = Filter {
            from: Some(filter.from.map_or(floor, |f| f.max(floor))),
            ..filter.clone()
        };
        let ring = self.ring.lock().unwrap_or_else(PoisonError::into_inner);
        let mut lines = Vec::new();
        let (mut bytes, mut truncated) = (0usize, false);
        for r in ring.records.iter().rev().filter(|r| filter.matches(r)) {
            let line = format!(
                "{} {:<5} {}: {}\n",
                crate::util::ts(&r.at),
                format!("{:?}", r.severity).to_uppercase(),
                match &r.component {
                    Component::Core(_) => r.target.clone(),
                    Component::Plugin(module) => format!("plugin:{module}"),
                },
                r.text
            );
            if bytes + line.len() > cap {
                truncated = true;
                break;
            }
            bytes += line.len();
            lines.push(line);
        }
        drop(ring);
        let mut out = String::with_capacity(bytes + 128);
        if truncated {
            out.push_str(&format!(
                "[truncated: older lines were left out to keep this export within {} MiB]\n",
                cap >> 20
            ));
        }
        for line in lines.iter().rev() {
            out.push_str(line);
        }
        out
    }
}

/// `text` as plain text: ANSI escape sequences and control characters other than newlines and
/// tabs removed, trailing whitespace trimmed.
fn plain(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            // CSI (`ESC [ … final`): parameters and intermediates up to a final byte in `@`..=`~`.
            if chars.next_if_eq(&'[').is_some() {
                for n in chars.by_ref() {
                    if ('@'..='~').contains(&n) {
                        break;
                    }
                }
            } else {
                // A two-character escape.
                chars.next();
            }
        } else if c == '\n' || c == '\t' || !c.is_control() {
            out.push(c);
        }
    }
    out.truncate(out.trim_end().len());
    out
}

/// The writer [`init`] gives the buffer's formatter: one [`Captured`] per event, which knows
/// the event's severity and target.
#[derive(Clone, Copy, Debug, Default)]
pub struct Buffered;

impl<'a> MakeWriter<'a> for Buffered {
    type Writer = Captured;

    fn make_writer(&'a self) -> Self::Writer {
        Captured::new(Severity::Info, "")
    }

    fn make_writer_for(&'a self, meta: &tracing::Metadata<'_>) -> Self::Writer {
        Captured::new((*meta.level()).into(), meta.target())
    }
}

/// One formatted event for the buffer: collected, then kept ([`Buffer::push`]) when dropped.
pub struct Captured {
    buf: Vec<u8>,
    severity: Severity,
    target: String,
}

impl Captured {
    fn new(severity: Severity, target: &str) -> Self {
        Self {
            buf: Vec::new(),
            severity,
            target: target.to_owned(),
        }
    }
}

impl Write for Captured {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for Captured {
    fn drop(&mut self) {
        // A plugin's line is there already, with its module.
        if self.buf.is_empty() || self.target == PLUGINS {
            return;
        }
        BUFFER.push(self.severity, &self.target, &String::from_utf8_lossy(&self.buf));
    }
}

/// Default tracing filter when `PICKET_CORE_LOG` is unset: keeps info logs while silencing
/// per-query `hickory_net::dnssec` WARN noise for unsigned responses lacking NSEC/NSEC3 records,
/// and rustls's and h2's warnings of what a client of core's listeners sends (an invalid SNI with
/// its text, each unsolicited PING ack), which let an unauthenticated client fill the log.
const DEFAULT_LOG_FILTER: &str = "info,hickory_net::dnssec=error,rustls=error,h2=error";

/// Installs core's `tracing` subscriber: the `PICKET_CORE_LOG` filter (default
/// [`DEFAULT_LOG_FILTER`]), lines redacted on their way to stderr and to [`BUFFER`].
pub fn init() {
    let filter =
        EnvFilter::try_from_env("PICKET_CORE_LOG").unwrap_or_else(|_| EnvFilter::new(DEFAULT_LOG_FILTER));
    #[expect(
        clippy::let_underscore_must_use,
        reason = "global tracing subscriber may already be initialized"
    )]
    let _ = subscriber(filter, Redacting).try_init();
}

/// Core's subscriber: the events `filter` lets through, one bounded line each to `writer` and to
/// [`BUFFER`].
fn subscriber<W>(filter: EnvFilter, writer: W) -> impl tracing::Subscriber + Send + Sync
where
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    tracing_subscriber::registry()
        .with(filter)
        .with(
            tracing_subscriber::fmt::layer()
                .event_format(Capped(format()))
                .with_writer(writer),
        )
        .with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .event_format(Capped(
                    format().without_time().with_level(false).with_target(false),
                ))
                .with_writer(Buffered),
        )
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    /// A shared buffer the test reads back.
    #[derive(Clone, Default)]
    struct Sink(Arc<Mutex<Vec<u8>>>);

    impl Write for Sink {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn events_are_redacted_before_they_are_written() {
        let sink = Sink::default();
        let make = {
            let sink = sink.clone();
            move || Line::new(sink.clone())
        };
        let subscriber = tracing_subscriber::fmt()
            .with_writer(make)
            .with_ansi(false)
            .without_time()
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(
                url = "https://ann:pw@feeds.example/list?token=t0k",
                "fetch failed"
            );
            tracing::warn!("refused: authorization: Bearer abc");
        });
        let out = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
        assert!(
            !out.contains("pw@") && !out.contains("t0k") && !out.contains("abc"),
            "{out}"
        );
        assert!(
            out.contains("https://[redacted]@feeds.example/list?token=[redacted]"),
            "{out}"
        );
        assert!(out.contains("refused: authorization: [redacted]\n"), "{out}");
        assert!(out.ends_with('\n'), "{out}");
    }

    /// What core's subscriber writes under `filter` when a TLS client sends `name`, not a valid
    /// host name, as its server name.
    async fn logged_for_sni(filter: &str, name: &[u8]) -> String {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        fn sized(len_bytes: usize, body: &[u8]) -> Vec<u8> {
            let mut v = (body.len() as u32).to_be_bytes()[4 - len_bytes..].to_vec();
            v.extend_from_slice(body);
            v
        }
        let entry = [&[0][..], &sized(2, name)].concat();
        let sni = [&[0, 0][..], &sized(2, &sized(2, &entry))].concat();
        let body = [
            &[3, 3][..],
            &[7; 32],
            &[0],
            &sized(2, &[0x13, 0x01]),
            &sized(1, &[0]),
            &sized(2, &sni),
        ]
        .concat();
        let hello = [&[22, 3, 1][..], &sized(2, &[&[1][..], &sized(3, &body)].concat())].concat();

        let sink = Sink::default();
        let make = {
            let sink = sink.clone();
            move || Line::new(sink.clone())
        };
        let _log = subscriber(filter.parse().unwrap(), make).set_default();
        let cert = rcgen::generate_simple_self_signed(vec!["core.test".into()]).unwrap();
        let key = rustls_pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let cfg = rustls::ServerConfig::builder_with_provider(crate::identity::crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert.der().clone()], key.into())
            .unwrap();
        let (mut client, server) = tokio::io::duplex(1 << 20);
        client.write_all(&hello).await.unwrap();
        let refused = tokio_rustls::TlsAcceptor::from(Arc::new(cfg))
            .accept(server)
            .await;
        assert!(refused.is_err());
        client.read_to_end(&mut Vec::new()).await.unwrap();
        let out = sink.0.lock().unwrap().clone();
        String::from_utf8(out).unwrap()
    }

    #[tokio::test]
    async fn a_client_cant_write_its_server_name_to_the_log_by_default() {
        let out = logged_for_sni(DEFAULT_LOG_FILTER, b"not_valid%quiet").await;
        assert_eq!(out, "");
    }

    #[tokio::test]
    async fn a_line_a_client_makes_long_is_capped() {
        // Under the cap as formatted, over it once each `sig` is redacted.
        let name = format!("not_valid%loud{}{}", "\u{1}".repeat(9_500), "&sig=".repeat(1_300));
        let out = logged_for_sni("info", name.as_bytes()).await;
        assert!(out.contains("Illegal SNI hostname received"), "{out}");
        assert!(out.contains("&sig=[redacted]") && out.ends_with("…\n"));
        assert!(out.len() <= picket_api::diag::MAX_LINE, "{}", out.len());
        let page = BUFFER.page(
            &Filter {
                text: Some("not_valid%loud".into()),
                ..Filter::default()
            },
            None,
            10,
        );
        let kept = &page.items[0].text;
        assert!(kept.ends_with('…') && kept.len() <= picket_api::diag::MAX_LINE);
    }

    fn texts(p: &DiagPage) -> Vec<&str> {
        p.items.iter().map(|r| r.text.as_str()).collect()
    }

    #[test]
    fn buffered_events_keep_severity_target_and_plain_redacted_text() {
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .without_time()
                .with_level(false)
                .with_target(false)
                .with_writer(Buffered),
        );
        tracing::subscriber::with_default(subscriber, || {
            tracing::error!(
                n = 3,
                "marker-7f3a \u{1b}[31mred\u{1b}[0m\u{7} authorization: Bearer abc"
            );
        });
        let p = BUFFER.page(
            &Filter {
                text: Some("MARKER-7F3A".into()),
                ..Filter::default()
            },
            None,
            10,
        );
        assert_eq!(p.items.len(), 1, "{p:?}");
        let r = &p.items[0];
        assert_eq!(r.severity, Severity::Error);
        assert_eq!(r.target, module_path!());
        // The formatter escapes the message's control characters itself; none reach the line.
        assert!(!r.text.chars().any(char::is_control), "{}", r.text);
        assert!(r.text.starts_with("marker-7f3a "), "{}", r.text);
        assert!(r.text.ends_with(" authorization: [redacted]"), "{}", r.text);
    }

    #[test]
    fn an_area_for_every_target() {
        for (target, area) in [
            ("picket_core::feeds::check", Area::Feeds),
            ("picket_download_misp", Area::Feeds),
            ("picket_lookup::client", Area::Lookups),
            ("picket_core::edges::hub", Area::Gateways),
            ("picket_core::web", Area::Web),
            ("hickory_net::dnssec", Area::Dns),
            ("picket_core", Area::System),
            ("picket_core::db::upgrade", Area::System),
            ("h2::codec", Area::System),
        ] {
            assert_eq!(Area::of(target), area, "{target}");
        }
        let plugin = Component::Plugin("feeds".into());
        assert_eq!(Component::parse("plugin:feeds"), Some(plugin));
        assert_eq!(Component::parse("feeds"), Some(Component::Core(Area::Feeds)));
        for no in ["", "plugin", "plugin:", "Feeds", "core"] {
            assert_eq!(Component::parse(no), None, "{no}");
        }
    }

    /// A plugin's lines are found by its module. Those that can hold names that people looked up don't reach
    /// stderr, which others keep.
    #[test]
    fn a_plugins_lines() {
        let sink = Sink::default();
        let make = {
            let sink = sink.clone();
            move || Line::new(sink.clone())
        };
        let _log = subscriber("trace".parse().unwrap(), make).set_default();
        tracing::info!(target: "picket_core::plugins", "marker-51c a plugin was installed");
        let own = Filter {
            text: Some("marker-51c".into()),
            ..Filter::default()
        };
        assert_eq!(
            BUFFER.page(&own, None, 9).items.len(),
            1,
            "Core's own line about plugins"
        );
        plugin_line("one", "p", Severity::Info, "a line of one", false);
        plugin_line("two", "", Severity::Warn, "asked about secret.example", true);
        let err = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
        assert!(err.contains("plugin: a line of one"), "{err}");
        assert!(!err.contains("secret.example"), "{err}");
        let of = |components: &[&str]| {
            let filter = Filter {
                components: components.iter().map(|c| Component::parse(c).unwrap()).collect(),
                ..Filter::default()
            };
            let items = BUFFER.page(&filter, None, PAGE_RECORDS).items;
            items
                .into_iter()
                .map(|r| (r.plugin.unwrap(), r.text))
                .collect::<Vec<_>>()
        };
        let one = ("one".to_owned(), "a line of one provider=p".to_owned());
        let two = ("two".to_owned(), "asked about secret.example".to_owned());
        assert_eq!(
            of(&["plugin:one"]),
            std::slice::from_ref(&one),
            "once, though it is on stderr too"
        );
        assert_eq!(of(&["plugin:one", "plugin:two"]), [two, one]);
    }

    #[test]
    fn plain_strips_escapes_and_controls() {
        assert_eq!(
            plain("a\u{1b}[1;31mb\u{1b}[0m\u{1b}Mc\r\u{0}d\te\nf \n"),
            "abcd\te\nf"
        );
    }

    #[test]
    fn pages_go_back_by_cursor_and_filter() {
        let b = Buffer::new(BUFFER_BYTES);
        for i in 0..5 {
            let sev = if i % 2 == 0 {
                Severity::Warn
            } else {
                Severity::Info
            };
            b.push(sev, "picket_core::x", &format!("line {i}"));
        }
        let all = Filter::default();
        let p = b.page(&all, None, 2);
        assert_eq!(texts(&p), ["line 4", "line 3"]);
        let p = b.page(&all, p.next_cursor.as_deref().and_then(Cursor::decode), 2);
        assert_eq!(texts(&p), ["line 2", "line 1"]);
        let p = b.page(&all, p.next_cursor.as_deref().and_then(Cursor::decode), 2);
        assert_eq!(texts(&p), ["line 0"]);
        assert_eq!((p.next_cursor, p.gap), (None, None));

        let warn = Filter {
            severity: Some(Severity::Warn),
            ..Filter::default()
        };
        let p = b.page(&warn, None, 2);
        assert_eq!(texts(&p), ["line 4", "line 2"]);
        let p = b.page(&warn, p.next_cursor.as_deref().and_then(Cursor::decode), 2);
        assert_eq!(texts(&p), ["line 0"]);
        assert!(p.next_cursor.is_none());
        // A page that ends exactly at the oldest match gives no cursor.
        let p = b.page(&warn, None, 3);
        assert_eq!((p.items.len(), p.next_cursor), (3, None));

        let future = Filter {
            from: Some(Timestamp::now() + jiff::SignedDuration::from_secs(60)),
            ..Filter::default()
        };
        assert!(b.page(&future, None, 10).items.is_empty());
        let module = Filter {
            text: Some("CORE::X".into()),
            ..Filter::default()
        };
        assert_eq!(b.page(&module, None, 10).items.len(), 5);
    }

    #[test]
    fn dropped_lines_and_another_runs_cursor_are_gaps() {
        let cost = "line 0".len() + "t".len() + RECORD_OVERHEAD;
        let b = Buffer::new(cost * 3);
        for i in 0..5 {
            b.push(Severity::Info, "t", &format!("line {i}"));
        }
        let p = b.page(&Filter::default(), None, 10);
        assert_eq!(texts(&p), ["line 4", "line 3", "line 2"]);
        assert_eq!(p.gap, Some(Gap::Dropped));
        // Not while older lines are still to come.
        let p = b.page(&Filter::default(), None, 2);
        assert_eq!(p.gap, None);
        // A cursor from another run of core: nothing older, said to be so.
        let other = Buffer::new(BUFFER_BYTES);
        other.push(Severity::Info, "t", "a");
        other.push(Severity::Info, "t", "b");
        let c = other.page(&Filter::default(), None, 1).next_cursor.unwrap();
        let p = b.page(&Filter::default(), Cursor::decode(&c), 1);
        assert!(p.items.is_empty() && p.next_cursor.is_none(), "{p:?}");
        assert_eq!(p.gap, Some(Gap::Restarted));
    }

    #[test]
    fn a_page_holds_at_most_page_bytes() {
        let b = Buffer::new(BUFFER_BYTES);
        // The longest line the buffer keeps: four and their overhead are over a page.
        let longest = "x".repeat(picket_api::diag::MAX_LINE);
        for _ in 0..4 {
            b.push(Severity::Info, "t", &longest);
        }
        let p = b.page(&Filter::default(), None, PAGE_RECORDS);
        assert_eq!(p.items.len(), 3);
        assert!(p.next_cursor.is_some());
    }

    #[test]
    fn an_export_is_oldest_first_within_its_span_and_cap() {
        let b = Buffer::new(BUFFER_BYTES);
        b.push(Severity::Info, "picket_core::a", "first");
        b.push(Severity::Warn, "picket_core::b", "second");
        b.push(Severity::Error, "picket_core::c", "third");
        let now = Timestamp::now();
        let all = b.export(&Filter::default(), now, EXPORT_BYTES);
        let lines: Vec<&str> = all.lines().collect();
        assert_eq!(lines.len(), 3, "{all}");
        assert!(lines[0].ends_with(" INFO  picket_core::a: first"), "{all}");
        assert!(lines[2].ends_with(" ERROR picket_core::c: third"), "{all}");
        // The filter applies, and nothing from before the span is exported.
        let warn = Filter {
            severity: Some(Severity::Warn),
            ..Filter::default()
        };
        assert_eq!(b.export(&warn, now, EXPORT_BYTES).lines().count(), 2);
        let later = now + EXPORT_SPAN + jiff::SignedDuration::from_secs(1);
        assert_eq!(b.export(&Filter::default(), later, EXPORT_BYTES), "");
        // Capped: the newest lines, after a marker.
        let two = lines[1].len() + lines[2].len() + 2;
        let capped = b.export(&Filter::default(), now, two);
        let capped: Vec<&str> = capped.lines().collect();
        assert_eq!(capped.len(), 3, "{capped:?}");
        assert!(capped[0].starts_with("[truncated:"), "{capped:?}");
        assert!(
            capped[1].ends_with("second") && capped[2].ends_with("third"),
            "{capped:?}"
        );
    }
}
