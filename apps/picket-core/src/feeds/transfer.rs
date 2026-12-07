//! Export and import of a feed's entries (feeds.md §4 "Export and import", api.md §7).
//!
//! - **Export** (`GET feeds/{id}/export`): `<feed id>.json` with the feed's settings (for a
//!   `misp-warninglist` feed, its list's `type` as `misp_type`), then each open entry as stored
//!   (`raw`, rule type, match kind, `first_seen_at`, `last_seen_at`), `entries` last, in order of
//!   `first_seen_at` and then `line_no`. **Export as file** (`?as=file`): the entries as a file
//!   in the feed's format: a line format with comment lines naming the feed and its settings,
//!   a `picket-first-seen` directive before each run of entries that share a date and
//!   `picket-first-seen: none` at the end; a `misp-warninglist` feed as a MISP list with a
//!   `picket_first_seen` map and a `picket_feed` object. Both are streamed from a dedicated
//!   read connection, never held in RAM.
//! - **Import** takes a JSON export (`Content-Type: application/json`, first key
//!   `picket_feed_export`) or a file as it is (`text/plain` or `application/octet-stream`: a file
//!   export, a MISP list or MISP export, or a plain list; read as a manual save reads its body,
//!   [`manual::stage_text`]), into a new manual feed, an existing manual feed (replacing or
//!   merging its file), or a provider feed (merging: an import run,
//!   [`super::ingest::Work::Import`]). The media type alone says which: a MISP list is JSON text
//!   but a file, and a JSON body that isn't an export is `422`; any other type is `415`.
//!   Whatever comes in is written as one file in the target's format: a manual feed saves it
//!   like any save; a provider feed's import run keeps it as its blob. The body is spooled first
//!   (like a manual save) and parsed as it is read; the file it makes must fit the download size
//!   cap, and so must a file body, sent or decompressed; a JSON export may be 32 times the cap
//!   after decompression ([`BODY_FACTOR`]: its entries carry their rule type, match kind and
//!   dates, several times their line), else `413`. Another format, `format_options` or MISP list
//!   `type`, or `replace` on a provider feed, is `422`; a taken id `409`; a stale `base_version`
//!   `409`. A new feed's settings come
//!   from the export; the query's `format`, `domains_as`, `category`, `safety_check_against` and `rule_policy`
//!   switches are the admin's picks for a plain list file or a bare MISP list, and one that
//!   differs from what an export declares is `422` naming the field ([`QuerySettings`]). A
//!   manual target's reply carries the file's `saved_at`. A provider feed holds at most
//!   [`MAX_WAITING_IMPORTS_PER_FEED`] accepted import waiting for its run, and waiting imports
//!   at most [`MAX_WAITING_IMPORT_CAPS`] download caps of blobs in all (README §2 Bounded): an
//!   import past either is `503`. Nothing changes on a refusal.

use std::io::{BufRead, Read};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use bytes::Bytes;
use rusqlite::OptionalExtension;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::body::{self, BodyError, ExportEntry};
use super::manual::{self, SaveError};
use crate::config::model::{
    Category, DomainsAs, FeedDef, FeedFormat, FormatOptions, Mode, ModeSpec, Modes, PolicyOption, RulePolicy,
};
use crate::config::{Actor, EntityKind, Op};
use crate::modules::download::ctx::{SyncStageWriter, stage_sync_in};
use crate::state::SharedState;

/// A JSON export may be this many times the download size cap after decompression (api.md §7):
/// each entry carries its rule type, match kind and dates beside its line, and lines are JSON
/// strings. A file body has the cap itself.
pub const BODY_FACTOR: u64 = 32;

/// What an import body is, by its media type (api.md §7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportBody {
    /// `application/json`: a feed export ([`body::parse_export`]).
    Export,
    /// `text/plain` or `application/octet-stream`: a file as it is ([`manual::stage_text`]).
    File,
}
/// The longest `raw` line an import reads.
pub const MAX_LINE: usize = 64 * 1024;

/// The settings an export carries (feeds.md §4).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ExportSettings {
    pub id: String,
    pub name: String,
    pub provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    pub format: FeedFormat,
    pub format_options: FormatOptions,
    pub rule_policy: RulePolicy,
    pub category: Category,
    pub safety_check_against: Option<Vec<String>>,
    /// A `misp-warninglist` feed's list `type`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub misp_type: Option<String>,
    /// True when the exported feed's active entries span more than one format or effective
    /// `domains_as` setting from incremental imports before a full source update reconciled them.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mixed_format_settings: bool,
}

impl ExportSettings {
    /// The feed's settings, with the format its accepted entries were read in (#185): `run` is
    /// the run behind them ([`super::store::accepted_run`]). After a `format` or
    /// `format_options` edit and before the run that re-reads the feed in it is applied, the
    /// entries are still the previous format's lines, and an export says so; a `misp-warninglist`
    /// run's list `type` likewise.
    fn of(def: &FeedDef, run: Option<&super::store::RunRow>, has_open: bool) -> Self {
        let params = run.and_then(|r| r.params.as_ref());
        let (format, mut format_options) = match params {
            Some(p) if p.format_changed(&super::types::IngestParams::of(def)) => (
                p.format,
                FormatOptions {
                    domains_as: p.domains_as,
                    strict_hostnames: p.strict_hostnames,
                },
            ),
            _ => (def.format, def.format_options.clone()),
        };
        // Compatible mode can read entries accepted by either hostname policy.
        if has_open && params.is_some_and(|p| p.mixed_hostname_policies) {
            format_options.strict_hostnames = false;
        }
        let mixed_format_settings = has_open && params.is_some_and(|p| p.mixed_format_settings);
        let misp_type = (format == FeedFormat::MispWarninglist)
            .then(|| {
                run.and_then(|r| r.parse.as_ref())
                    .and_then(|p| p.misp_type.clone())
            })
            .flatten();
        Self {
            id: def.id.clone(),
            name: def.name.clone(),
            provider: def.provider.clone(),
            file: def.file.clone(),
            format,
            format_options,
            rule_policy: def.rule_policy.resolved(def.is_manual()),
            category: def.category,
            safety_check_against: def.safety_check_against.clone(),
            misp_type,
            mixed_format_settings,
        }
    }
}

fn enum_str<T: Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(Value::String(s)) => s,
        _ => String::new(),
    }
}

/// The comment marker of a line format's directives and header (`#` for hosts).
pub fn comment(format: FeedFormat) -> &'static str {
    match format {
        FeedFormat::Hosts => "#",
        _ => "!",
    }
}

/// What an export sends: its content type, file name and body.
pub struct Export {
    pub content_type: &'static str,
    pub filename: String,
    pub body: axum::body::Body,
}

/// Opens a read-only connection of its own (an export may take as long as its client).
fn export_conn(state: &SharedState) -> anyhow::Result<rusqlite::Connection> {
    let c = rusqlite::Connection::open_with_flags(
        state.db.path(),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    c.busy_timeout(std::time::Duration::from_secs(30))?;
    Ok(c)
}

/// Streams chunks a blocking writer produces.
struct Chunks {
    tx: tokio::sync::mpsc::Sender<Result<Bytes, std::io::Error>>,
    buf: Vec<u8>,
}

impl Chunks {
    fn put(&mut self, b: &[u8]) -> Result<(), ()> {
        self.buf.extend_from_slice(b);
        if self.buf.len() >= 64 * 1024 {
            self.flush()?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), ()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let b = Bytes::from(std::mem::take(&mut self.buf));
        self.tx.blocking_send(Ok(b)).map_err(|_| ())
    }
}

/// `GET feeds/{id}/export` (`as_file`: `?as=file`).
pub async fn export(
    state: &SharedState,
    def: &FeedDef,
    as_file: bool,
    slot: tokio::sync::OwnedSemaphorePermit,
) -> anyhow::Result<Export> {
    let def = def.clone();
    let conn = export_conn(state)?;
    let reg = state.entries.registry().clone();
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let (head_tx, head_rx) = tokio::sync::oneshot::channel::<(&'static str, String)>();
    let feed = def.id.clone();
    let now = crate::util::now_ts();
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let mut out = Chunks { tx, buf: Vec::new() };
        let r = (|| -> Result<(), ()> {
            // One view: the entries and their dates come from one publication of the feed's
            // store, and the settings are those of the run behind it, so an ingest meanwhile
            // can't mix two versions (feeds.md §4: an export is always one list). The response's
            // type follows the format read there.
            let view = super::browse::accepted(&reg, &conn, &feed).map_err(|_| ())?;
            let run = match &view {
                Some(v) => super::store::accepted_run_at(&conn, &feed, v.head_run).map_err(|_| ())?,
                None => None,
            };
            let has_open = view.as_ref().is_some_and(|v| v.open.iter().any(|&n| n > 0));
            let settings = ExportSettings::of(&def, run.as_ref(), has_open);
            let format = settings.format;
            let head = match (as_file, format) {
                (false, _) => ("application/json", format!("{feed}.json")),
                (true, FeedFormat::MispWarninglist) => ("application/json", format!("{feed}.json")),
                (true, _) => ("text/plain; charset=utf-8", format!("{feed}.txt")),
            };
            head_tx.send(head).map_err(|_| ())?;
            // The accepted version's entries (#185) in (first seen, line, id) order.
            let listed = match &view {
                Some(v) => Some(super::browse::Exported::read(&reg, v).map_err(|e| {
                    let e = super::browse::failed(&reg, v, e);
                    tracing::warn!(feed = %feed, error = %format!("{e:#}"), "cannot read a feed for its export");
                })?),
                None => None,
            };
            let each = |f: &mut dyn FnMut(super::browse::Line) -> Result<(), ()>| -> Result<(), ()> {
                let Some(listed) = &listed else { return Ok(()) };
                let mut lines = listed.lines().map_err(|_| ())?;
                while let Some(line) = lines.pull().map_err(|_| ())? {
                    f(line)?;
                }
                Ok(())
            };
            let ts_us = crate::entries::seg::ts_us;
            if !as_file {
                // `picket_feed_export` first and `entries` last (api.md §7), in this order.
                let h = format!(
                    "{{\"picket_feed_export\":1,\"exported_at\":{},\"feed\":{},\"entries\":[",
                    super::misp::quote(&now),
                    serde_json::to_string(&settings).map_err(|_| ())?
                );
                out.put(h.as_bytes())?;
                let mut first = true;
                each(&mut |l| {
                    let e = json!({
                        "raw": l.raw,
                        "rule_type": l.rule_type.as_str(),
                        "kind": l.kind.as_str(),
                        "first_seen_at": ts_us(l.first_seen),
                        "last_seen_at": ts_us(l.last_seen),
                    });
                    if !first {
                        out.put(b",")?;
                    }
                    first = false;
                    out.put(e.to_string().as_bytes())
                })?;
                out.put(b"]}")?;
            } else if format == FeedFormat::MispWarninglist {
                let picket_feed = serde_json::to_string(&settings).map_err(|_| ())?;
                let head = format!(
                    "{{\"name\":{},\"type\":{},\"picket_feed\":{picket_feed},\"list\":[",
                    super::misp::quote(&settings.name),
                    super::misp::quote(settings.misp_type.as_deref().unwrap_or("hostname"))
                );
                out.put(head.as_bytes())?;
                let mut first = true;
                each(&mut |l| {
                    if !first {
                        out.put(b",")?;
                    }
                    first = false;
                    out.put(super::misp::quote(&l.raw).as_bytes())
                })?;
                out.put(b"],\"picket_first_seen\":{")?;
                first = true;
                each(&mut |l| {
                    if !first {
                        out.put(b",")?;
                    }
                    first = false;
                    let fs = ts_us(l.first_seen);
                    out.put(format!("{}:{}", super::misp::quote(&l.raw), super::misp::quote(&fs)).as_bytes())
                })?;
                out.put(b"}}")?;
            } else {
                let c = comment(format);
                let header = header_lines(c, &settings, &now);
                out.put(header.as_bytes())?;
                let mut current: Option<i64> = None;
                each(&mut |l| {
                    if current != Some(l.first_seen) {
                        out.put(format!("{c} picket-first-seen: {}\n", ts_us(l.first_seen)).as_bytes())?;
                        current = Some(l.first_seen);
                    }
                    out.put(l.raw.as_bytes())?;
                    out.put(b"\n")
                })?;
                out.put(format!("{c} picket-first-seen: none\n").as_bytes())?;
            }
            out.flush()
        })();
        if r.is_err() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort channel send; receiver may have dropped"
            )]
            let _ = out
                .tx
                .blocking_send(Err(std::io::Error::other("the export stopped")));
        }
    });
    let (content_type, filename) = head_rx
        .await
        .map_err(|_| anyhow::anyhow!("the export could not read the feed"))?;
    let stream = futures_util::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|x| (x, rx)) });
    Ok(Export {
        content_type,
        filename,
        body: axum::body::Body::from_stream(stream),
    })
}

/// The comment lines at the top of a line-format file export.
fn header_lines(c: &str, s: &ExportSettings, now: &str) -> String {
    let clean = |v: &str| crate::util::sanitize_for_message(v, 512);
    let j = |v: &dyn erased::Ser| v.json();
    let mut h = String::new();
    h.push_str(&format!("{c} picket-feed-export: 1\n"));
    h.push_str(&format!("{c} feed: {}\n", clean(&s.id)));
    h.push_str(&format!("{c} name: {}\n", clean(&s.name)));
    h.push_str(&format!(
        "{c} provider: {}\n",
        clean(s.provider.as_deref().unwrap_or(""))
    ));
    h.push_str(&format!("{c} exported_at: {now}\n"));
    h.push_str(&format!("{c} format: {}\n", enum_str(&s.format)));
    h.push_str(&format!("{c} format_options: {}\n", j(&s.format_options)));
    if s.mixed_format_settings {
        h.push_str(&format!("{c} mixed_format_settings: true\n"));
    }
    h.push_str(&format!("{c} rule_policy: {}\n", j(&s.rule_policy)));
    h.push_str(&format!("{c} category: {}\n", s.category.as_str()));
    h.push_str(&format!(
        "{c} safety_check_against: {}\n",
        j(&s.safety_check_against)
    ));
    h
}

mod erased {
    pub trait Ser {
        fn json(&self) -> String;
    }
    impl<T: serde::Serialize> Ser for T {
        fn json(&self) -> String {
            serde_json::to_string(self).unwrap_or_else(|_| "null".into())
        }
    }
}

/// Reads a line-format file export's header (the comment lines at its top): the settings it
/// names, if it is one.
pub fn read_header<R: BufRead>(r: R) -> Option<Value> {
    let mut m = serde_json::Map::new();
    let mut is_export = false;
    for line in r.lines().take(64) {
        let Ok(line) = line else { break };
        let t = line.trim();
        let Some(rest) = t.strip_prefix('!').or_else(|| t.strip_prefix('#')) else {
            break;
        };
        let rest = rest.trim();
        let Some((k, v)) = rest.split_once(':') else {
            continue;
        };
        let (k, v) = (k.trim(), v.trim());
        match k {
            "picket-feed-export" => is_export = true,
            "picket-first-seen" => break,
            "feed" => {
                m.insert("id".into(), Value::String(v.into()));
            }
            "name" | "provider" | "format" | "category" | "exported_at" => {
                m.insert(k.into(), Value::String(v.into()));
            }
            "format_options" | "rule_policy" | "safety_check_against" | "mixed_format_settings" => {
                if let Ok(x) = serde_json::from_str::<Value>(v) {
                    m.insert(k.into(), x);
                }
            }
            _ => {}
        }
    }
    is_export.then_some(Value::Object(m))
}

/// The feed settings an import's query names (api.md §7). Into a new manual feed
/// (`POST feeds/import`) they are the admin's picks for a plain list file or a bare MISP list;
/// an export declares its own (feeds.md §4: a new feed's settings come from the export), so a
/// query setting that differs from what the export declares is refused (`422` naming the field),
/// one equal to it is fine, and one the export leaves out fills it. Into an existing feed each
/// must be the feed's own (replacing and merging need the same format and `format_options`; the
/// feed keeps its settings).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct QuerySettings {
    pub format: Option<FeedFormat>,
    pub domains_as: Option<DomainsAs>,
    pub strict_hostnames: Option<bool>,
    pub category: Option<Category>,
    pub safety_check_against: Option<Vec<String>>,
    pub redirects: Option<PolicyOption>,
    pub client_rules: Option<PolicyOption>,
    pub browser_changes: Option<PolicyOption>,
}

/// Where an import goes (api.md §7).
#[derive(Clone, Debug)]
pub enum Target {
    /// A new manual feed (`POST feeds/import`): `id` and `name` from the query, else from the
    /// export; the other settings as [`QuerySettings`] says.
    NewManual {
        id: Option<String>,
        name: Option<String>,
        settings: QuerySettings,
    },
    /// An existing feed (`POST feeds/{id}/import?mode=…`).
    Existing {
        feed: String,
        replace: bool,
        base_version: Option<String>,
        settings: QuerySettings,
    },
}

/// What an import did.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Imported {
    pub feed: String,
    /// A new manual feed was created.
    pub created: bool,
    /// A manual feed's file version afterwards.
    pub version: Option<String>,
    /// When a manual feed's file was saved (the `saved_at` of `GET feeds/{id}/file`, and the
    /// `updated_at` of the run that reads it): this import's save, or the unchanged file's.
    pub saved_at: Option<String>,
    /// False when a manual feed's file didn't change (no run).
    pub changed: bool,
    /// A provider feed's import run went to the heavy lane.
    pub run_queued: bool,
    /// Entries in a JSON export.
    pub entries: Option<u64>,
}

fn invalid(m: impl Into<String>) -> SaveError {
    SaveError::Invalid(m.into())
}

/// The settings an import found (a JSON export's `feed`, a file header, a MISP `picket_feed`).
fn settings_of(v: &Value) -> Result<ExportSettings, SaveError> {
    serde_json::from_value(v.clone())
        .map_err(|e| invalid(format!("the export's feed settings are invalid: {e}")))
}

/// The file an import made, with what it knew about where it came from.
struct Made {
    file: crate::modules::download::StagedFile,
    settings: Option<ExportSettings>,
    /// An export's settings as it declares them (a JSON export's `feed`, a file export's header,
    /// a MISP export's `picket_feed` with its format): which keys it names. `None` for a plain
    /// list file or a bare MISP list.
    declared: Option<serde_json::Map<String, Value>>,
    entries: Option<u64>,
}

/// What [`make_file`] keeps while the body streams.
struct Making {
    w: SyncStageWriter,
    map: SyncStageWriter,
    settings: Option<ExportSettings>,
    declared: Option<serde_json::Map<String, Value>>,
    fmt: Option<FeedFormat>,
    current: Option<Option<String>>,
    first_value: bool,
    first_date: bool,
    started: bool,
}

impl Making {
    fn misp_start(&mut self) -> std::io::Result<()> {
        if !self.started {
            let ty = self
                .settings
                .as_ref()
                .and_then(|s| s.misp_type.clone())
                .unwrap_or_else(|| "hostname".into());
            self.w
                .write(format!("{{\"type\":{},\"list\":[", super::misp::quote(&ty)).as_bytes())?;
            self.started = true;
        }
        Ok(())
    }

    fn entry(&mut self, e: ExportEntry<'_>) -> std::io::Result<()> {
        let format = self.fmt.unwrap_or(FeedFormat::Adblock);
        if format == FeedFormat::MispWarninglist {
            self.misp_start()?;
            if !self.first_value {
                self.w.write(b",")?;
            }
            self.first_value = false;
            self.w.write(super::misp::quote(e.raw).as_bytes())?;
            if let Some(d) = e.first_seen_at {
                if !self.first_date {
                    self.map.write(b",")?;
                }
                self.first_date = false;
                self.map
                    .write(format!("{}:{}", super::misp::quote(e.raw), super::misp::quote(d)).as_bytes())?;
            }
            return Ok(());
        }
        let c = comment(format);
        let want = e.first_seen_at.map(str::to_string);
        if self.current.as_ref() != Some(&want) {
            match &want {
                Some(d) => self.w.write(format!("{c} picket-first-seen: {d}\n").as_bytes())?,
                None => self
                    .w
                    .write(format!("{c} picket-first-seen: none\n").as_bytes())?,
            }
            self.current = Some(want);
        }
        self.w.write(e.raw.as_bytes())?;
        self.w.write(b"\n")
    }
}

/// Writes an import body as one file in `format` (feeds.md §4 "As a file"), on a blocking thread.
fn make_file(
    reader: Box<dyn Read + Send>,
    kind: ImportBody,
    format: Option<FeedFormat>,
    staging: &std::path::Path,
    feed: &str,
    max: u64,
) -> Result<Made, SaveError> {
    match kind {
        ImportBody::Export => from_export(reader, format, staging, feed, max),
        ImportBody::File => from_file(manual::stage_text(reader, staging, feed, max)?, format),
    }
}

/// A JSON export written as a file in its format (feeds.md §4 "As a file").
fn from_export(
    reader: Box<dyn Read + Send>,
    format: Option<FeedFormat>,
    staging: &std::path::Path,
    feed: &str,
    max: u64,
) -> Result<Made, SaveError> {
    let st = std::cell::RefCell::new(Making {
        w: stage_sync_in(staging, feed, max).map_err(anyhow::Error::from)?,
        map: stage_sync_in(staging, feed, max).map_err(anyhow::Error::from)?,
        settings: None,
        declared: None,
        fmt: format,
        current: None,
        first_value: true,
        first_date: true,
        started: false,
    });
    let werr = |e: std::io::Error| manual::body_err(BodyError::from(e), max);
    let body = body::parse_export(
        reader,
        MAX_LINE,
        &mut |f| {
            let s = settings_of(f).map_err(|e| BodyError::Invalid(e.to_string()))?;
            let mut m = st.borrow_mut();
            if m.fmt.is_none() {
                m.fmt = Some(s.format);
            }
            m.settings = Some(s);
            m.declared = f.as_object().cloned();
            Ok(())
        },
        &mut |e: ExportEntry<'_>| st.borrow_mut().entry(e).map_err(BodyError::from),
    )
    .map_err(|e| manual::body_err(e, max))?;
    let mut m = st.into_inner();
    if m.settings.is_none() {
        m.settings = Some(settings_of(&body.feed)?);
        m.declared = body.feed.as_object().cloned();
    }
    let format = m.fmt.unwrap_or(FeedFormat::Adblock);
    if format == FeedFormat::MispWarninglist {
        m.misp_start().map_err(werr)?;
        // Record the effective type written by `misp_start` so `same_format` validates it
        // even when a JSON export omitted `misp_type`.
        if let Some(s) = m.settings.as_mut()
            && s.misp_type.is_none()
        {
            s.misp_type = Some("hostname".into());
        }
        m.w.write(b"],\"picket_first_seen\":{").map_err(werr)?;
        let map = m.map.finish().map_err(anyhow::Error::from)?;
        copy(map.path(), &mut m.w, max)?;
        m.w.write(b"}}").map_err(werr)?;
    } else {
        // Lines appended later keep the default date.
        m.w.write(format!("{} picket-first-seen: none\n", comment(format)).as_bytes())
            .map_err(werr)?;
    }
    Ok(Made {
        file: m.w.finish().map_err(anyhow::Error::from)?,
        settings: m.settings.take(),
        declared: m.declared.take(),
        entries: Some(body.entries),
    })
}

/// A file (feeds.md §4): what it declares wins over the format expected, so a conflict with it
/// is refused (api.md §7: another format → 422) rather than the file read as something it
/// isn't. A MISP export (one with `picket_feed`) is one whatever was expected. A file that is
/// neither a MISP export nor a readable MISP list is read for a line-format export's header
/// even where a MISP list was expected: a `.txt` export sent to a MISP feed, or with
/// `format=misp-warninglist`, is that export, never a MISP list it can't be read as. Else a
/// MISP list (expected, or nothing was and it reads as one) or a plain list file.
fn from_file(
    file: crate::modules::download::StagedFile,
    format: Option<FeedFormat>,
) -> Result<Made, SaveError> {
    let picket_feed = misp_picket_feed(file.path());
    let list_type = super::misp::open(file.path()).and_then(super::misp::list_type);
    let header = if picket_feed.is_none() && list_type.is_err() {
        std::fs::File::open(file.path())
            .ok()
            .and_then(|f| read_header(std::io::BufReader::new(f)))
    } else {
        None
    };
    let misp = header.is_none()
        && (format == Some(FeedFormat::MispWarninglist)
            || picket_feed.is_some()
            || (format.is_none() && list_type.is_ok()));
    let mut declared = None;
    let settings = if let Some(h) = header {
        declared = h.as_object().cloned();
        Some(settings_of(&h)?)
    } else if misp {
        let ty = list_type.ok().flatten();
        let mut s = match &picket_feed {
            Some(h) => settings_of(h)?,
            None => ExportSettings::default(),
        };
        s.format = FeedFormat::MispWarninglist;
        s.misp_type = ty;
        declared = picket_feed.and_then(|h| h.as_object().cloned()).map(|mut d| {
            d.insert(
                "format".into(),
                Value::String(enum_str(&FeedFormat::MispWarninglist)),
            );
            d
        });
        Some(s)
    } else {
        None
    };
    Ok(Made {
        file,
        settings,
        declared,
        entries: None,
    })
}

/// A MISP export's `picket_feed` object, if the file is one.
fn misp_picket_feed(path: &std::path::Path) -> Option<Value> {
    let f = super::misp::open(path).ok()?;
    super::misp::picket_feed(f).ok().flatten()
}

fn copy(path: &std::path::Path, out: &mut SyncStageWriter, max: u64) -> Result<(), SaveError> {
    copy_reader(std::fs::File::open(path).map_err(anyhow::Error::from)?, out, max)
}

fn copy_reader(mut r: impl Read, out: &mut SyncStageWriter, max: u64) -> Result<(), SaveError> {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = r.read(&mut buf).map_err(anyhow::Error::from)?;
        if n == 0 {
            return Ok(());
        }
        out.write(&buf[..n])
            .map_err(|e| manual::body_err(BodyError::from(e), max))?;
    }
}

/// Stages the current file's verified text for merge, bounding both compressed input bytes and
/// decoded output bytes (so damaged multi-member gzip files cannot spin while holding the save lock).
/// Stages the current MISP warninglist file for a merge using limits derived from the on-disk
/// bytes read rather than `blobs.size` metadata, so registry-less MISP files saved under a larger
/// cap can still compact down under a lowered download cap while keeping full digest verification
/// and bounded zip-bomb expansion (`merge_misp` still bounds scratch work and output at `max`).
/// Maximum supported historical download cap (`feeds.max_download_mib` max is 4096 MiB in
/// `settings.rs`), bounding zip-bomb expansion while admitting valid retained MISP files saved
/// under larger caps (deflate's theoretical maximum compression ratio is ~1032:1).
const MAX_GZIP_EXPANSION_RATIO: u64 = 1040;

fn misp_merge_budgets(
    gz_len: Option<u64>,
    plain_len: Option<u64>,
    max: u64,
    historical_ceiling: u64,
) -> (u64, u64) {
    match gz_len {
        Some(raw_len) => {
            let decoded = raw_len
                .saturating_mul(MAX_GZIP_EXPANSION_RATIO)
                .max(max)
                .max(super::HISTORICAL_REPLAY_FALLBACK_BYTES)
                .min(historical_ceiling);
            let raw_cap = raw_len
                .max(crate::blobs::raw_gzip_cap(max))
                .min(crate::blobs::raw_gzip_cap(decoded));
            (raw_cap, decoded)
        }
        None => {
            let decoded = plain_len.unwrap_or(max).max(max).min(historical_ceiling);
            (crate::blobs::raw_gzip_cap(decoded), decoded)
        }
    }
}

fn stage_current_misp_for_merge(
    data_dir: &std::path::Path,
    b3: &str,
    staging: &std::path::Path,
    feed: &str,
    max: u64,
) -> Result<crate::modules::download::StagedFile, SaveError> {
    let gz = crate::blobs::gz_path(data_dir, b3)?;
    let historical_ceiling = super::HISTORICAL_MAX_BLOB_BYTES.max(max);
    let gz_len = std::fs::metadata(&gz)
        .ok()
        .filter(std::fs::Metadata::is_file)
        .map(|m| m.len());
    let plain_len = if gz_len.is_none() {
        let plain = crate::blobs::path(data_dir, b3)?;
        std::fs::metadata(&plain)
            .ok()
            .filter(std::fs::Metadata::is_file)
            .map(|m| m.len())
    } else {
        None
    };
    let (raw_cap, decoded_cap) = misp_merge_budgets(gz_len, plain_len, max, historical_ceiling);
    let text = crate::blobs::open_bounded_text(data_dir, b3, raw_cap).map_err(anyhow::Error::from)?;
    let mut out = stage_sync_in(staging, feed, decoded_cap).map_err(anyhow::Error::from)?;
    copy_reader(text, &mut out, decoded_cap)?;
    Ok(out.finish().map_err(anyhow::Error::from)?)
}

fn stage_current_for_merge(
    data_dir: &std::path::Path,
    b3: &str,
    staging: &std::path::Path,
    feed: &str,
    max: u64,
) -> Result<crate::modules::download::StagedFile, SaveError> {
    let raw_cap = crate::blobs::raw_gzip_cap(max);
    let text = crate::blobs::open_bounded_text(data_dir, b3, raw_cap).map_err(anyhow::Error::from)?;
    let mut out = stage_sync_in(staging, feed, max).map_err(anyhow::Error::from)?;
    copy_reader(text, &mut out, max)?;
    Ok(out.finish().map_err(anyhow::Error::from)?)
}

/// Merges an imported file into a manual feed's current one (feeds.md §4): line formats add the
/// imported lines between `picket-first-seen: none` lines, so neither side's dates reach the
/// other's lines; MISP lists join their lists and `picket_first_seen` maps (the earlier date
/// wins).
fn merge_files(
    current: Option<&std::path::Path>,
    imported: &std::path::Path,
    format: FeedFormat,
    staging: &std::path::Path,
    feed: &str,
    max: u64,
) -> Result<crate::modules::download::StagedFile, SaveError> {
    let mut out = stage_sync_in(staging, feed, max).map_err(anyhow::Error::from)?;
    let werr = |e: std::io::Error| manual::body_err(BodyError::from(e), max);
    if format == FeedFormat::MispWarninglist {
        merge_misp(current, imported, staging, feed, max, &mut out)?;
        return Ok(out.finish().map_err(anyhow::Error::from)?);
    }
    let c = comment(format);
    if let Some(cur) = current {
        let mut r = std::fs::File::open(cur).map_err(anyhow::Error::from)?;
        let mut buf = vec![0u8; 64 * 1024];
        let mut last = None;
        loop {
            let n = r.read(&mut buf).map_err(anyhow::Error::from)?;
            if n == 0 {
                break;
            }
            last = buf.get(n - 1).copied();
            out.write(&buf[..n]).map_err(werr)?;
        }
        if last.is_some_and(|b| b != b'\n') {
            out.write(b"\n").map_err(werr)?;
        }
    }
    out.write(format!("{c} picket-first-seen: none\n").as_bytes())
        .map_err(werr)?;
    copy(imported, &mut out, max)?;
    let mut tail = [0u8; 1];
    let ends_nl = std::fs::File::open(imported)
        .ok()
        .and_then(|mut f| {
            use std::io::Seek;
            let len = f.metadata().ok()?.len();
            if len == 0 {
                return Some(true);
            }
            f.seek(std::io::SeekFrom::Start(len - 1)).ok()?;
            f.read_exact(&mut tail).ok()?;
            Some(tail[0] == b'\n')
        })
        .unwrap_or(true);
    if !ends_nl {
        out.write(b"\n").map_err(werr)?;
    }
    out.write(format!("{c} picket-first-seen: none\n").as_bytes())
        .map_err(werr)?;
    Ok(out.finish().map_err(anyhow::Error::from)?)
}

/// Pages of a MISP merge's scratch database kept in memory (8 MiB: README §2 Bounded).
const MERGE_CACHE_KIB: i64 = 8 * 1024;

/// A MISP merge's scratch database in `staging/`, deleted when dropped (and at start).
struct Scratch {
    conn: Option<rusqlite::Connection>,
    path: std::path::PathBuf,
}

impl Drop for Scratch {
    fn drop(&mut self) {
        drop(self.conn.take());
        for suffix in ["", "-journal", "-wal", "-shm"] {
            let mut p = self.path.clone().into_os_string();
            p.push(suffix);
            #[expect(clippy::let_underscore_must_use, reason = "best-effort filesystem cleanup")]
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Joins two MISP lists (feeds.md §4): their `list` values in order, duplicates collapsing, and
/// their `picket_first_seen` maps, the earlier date winning (a date that parses over one that
/// doesn't). Streamed through a scratch SQLite file whose page cache is bounded, so a list near
/// the download cap never sits in RAM (core.md §1 peak RAM; README §2 Bounded).
fn merge_misp(
    current: Option<&std::path::Path>,
    imported: &std::path::Path,
    staging: &std::path::Path,
    feed: &str,
    max: u64,
    out: &mut SyncStageWriter,
) -> Result<(), SaveError> {
    let werr = |e: std::io::Error| manual::body_err(BodyError::from(e), max);
    let path = staging.join(format!(
        "merge-{}-{}.sqlite",
        feed.chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(64)
            .collect::<String>(),
        crate::util::random_hex(8)
    ));
    let mut scratch = Scratch {
        conn: Some(rusqlite::Connection::open(&path).map_err(anyhow::Error::from)?),
        path,
    };
    let c = scratch
        .conn
        .as_mut()
        .ok_or_else(|| anyhow::anyhow!("no scratch database"))?;
    c.execute_batch(&format!(
        "PRAGMA journal_mode = OFF; PRAGMA synchronous = OFF; PRAGMA temp_store = FILE;
         PRAGMA cache_size = -{MERGE_CACHE_KIB};
         CREATE TABLE v (seq INTEGER PRIMARY KEY, value TEXT NOT NULL UNIQUE);
         CREATE TABLE d (k TEXT PRIMARY KEY, d TEXT NOT NULL);"
    ))
    .map_err(anyhow::Error::from)?;
    let mut ty: Option<String> = None;
    let mut budget = max;
    let io = |e: rusqlite::Error| std::io::Error::other(e.to_string());
    for p in current.into_iter().chain(std::iter::once(imported)) {
        let tx = c.transaction().map_err(anyhow::Error::from)?;
        {
            let mut ins = tx
                .prepare("INSERT OR IGNORE INTO v(value) VALUES (?1)")
                .map_err(anyhow::Error::from)?;
            let t = super::misp::open(p)
                .and_then(|f| {
                    super::misp::values(f, |v| {
                        budget = budget.saturating_sub(v.len() as u64 + 4);
                        if budget == 0 {
                            return Err(std::io::Error::new(std::io::ErrorKind::FileTooLarge, "too large"));
                        }
                        ins.execute([&v]).map_err(io)?;
                        Ok(())
                    })
                })
                .map_err(|e| manual::body_err(BodyError::from(e), max))?;
            if ty.is_none() {
                ty = t;
            }
            let mut get = tx
                .prepare("SELECT d FROM d WHERE k = ?1")
                .map_err(anyhow::Error::from)?;
            let mut put = tx
                .prepare("INSERT INTO d(k, d) VALUES (?1, ?2) ON CONFLICT(k) DO UPDATE SET d = excluded.d")
                .map_err(anyhow::Error::from)?;
            super::misp::open(p)
                .and_then(|f| {
                    super::misp::first_seen(f, |k, d| {
                        budget = budget.saturating_sub((k.len() + d.len()) as u64 + 6);
                        if budget == 0 {
                            return Err(std::io::Error::new(std::io::ErrorKind::FileTooLarge, "too large"));
                        }
                        let old: Option<String> = get.query_row([&k], |r| r.get(0)).optional().map_err(io)?;
                        let parsed = picket_rules::formats::parse_rfc3339(d.trim());
                        let keep_old = match &old {
                            Some(o) => {
                                picket_rules::formats::parse_rfc3339(o)
                                    .zip(parsed)
                                    .is_some_and(|(o, n)| o <= n)
                                    || parsed.is_none()
                            }
                            None => false,
                        };
                        if !keep_old {
                            put.execute([&k, &d]).map_err(io)?;
                        }
                        Ok(())
                    })
                })
                .map_err(|e| manual::body_err(BodyError::from(e), max))?;
        }
        tx.commit().map_err(anyhow::Error::from)?;
    }
    out.write(
        format!(
            "{{\"type\":{},\"list\":[",
            super::misp::quote(ty.as_deref().unwrap_or("hostname"))
        )
        .as_bytes(),
    )
    .map_err(werr)?;
    {
        let mut st = c
            .prepare("SELECT value FROM v ORDER BY seq")
            .map_err(anyhow::Error::from)?;
        let mut rows = st.query([]).map_err(anyhow::Error::from)?;
        let mut first = true;
        while let Some(r) = rows.next().map_err(anyhow::Error::from)? {
            let v: String = r.get(0).map_err(anyhow::Error::from)?;
            if !first {
                out.write(b",").map_err(werr)?;
            }
            first = false;
            out.write(super::misp::quote(&v).as_bytes()).map_err(werr)?;
        }
    }
    out.write(b"],\"picket_first_seen\":{").map_err(werr)?;
    {
        let mut st = c
            .prepare("SELECT k, d FROM d ORDER BY k")
            .map_err(anyhow::Error::from)?;
        let mut rows = st.query([]).map_err(anyhow::Error::from)?;
        let mut first = true;
        while let Some(r) = rows.next().map_err(anyhow::Error::from)? {
            let (k, d): (String, String) = (
                r.get(0).map_err(anyhow::Error::from)?,
                r.get(1).map_err(anyhow::Error::from)?,
            );
            if !first {
                out.write(b",").map_err(werr)?;
            }
            first = false;
            out.write(format!("{}:{}", super::misp::quote(&k), super::misp::quote(&d)).as_bytes())
                .map_err(werr)?;
        }
    }
    out.write(b"}}").map_err(werr)?;
    Ok(())
}

/// Refuses an import whose format, effective `format_options` or MISP list `type` differ from
/// the target feed's (feeds.md §4: `422`): a `plain` export without `domains_as` reads like one
/// with `exact`, so the two are the same setting (#195).
fn same_format(def: &FeedDef, made: &Made, target_type: Option<&str>) -> Result<(), SaveError> {
    let Some(s) = made.settings.as_ref() else {
        return Ok(());
    };
    if s.format != def.format {
        return Err(invalid(format!(
            "the import is {} and the feed {}: replacing and merging need the same format",
            enum_str(&s.format),
            enum_str(&def.format)
        )));
    }
    let (theirs, ours) = (
        s.format_options.effective(s.format),
        def.format_options.effective(def.format),
    );
    // A raw MISP file identifies its list type and has no feed hostname policy.
    if made.declared.is_some() && theirs.strict_hostnames != ours.strict_hostnames {
        return Err(invalid(
            "The import and feed must use the same format_options.strict_hostnames setting".to_string(),
        ));
    }
    if theirs.domains_as != ours.domains_as {
        let d = |o: &FormatOptions| o.domains_as.map(|d| enum_str(&d)).unwrap_or_default();
        return Err(invalid(format!(
            "the import's names match {} and the feed's {} (format_options.domains_as): replacing and merging need the same",
            d(&theirs),
            d(&ours)
        )));
    }
    if def.format == FeedFormat::MispWarninglist
        && let (Some(a), Some(b)) = (s.misp_type.as_deref(), target_type)
        && a != b
    {
        return Err(invalid(format!(
            "the import is a MISP list of type {a:?} and the feed's {b:?}: they need the same type"
        )));
    }
    Ok(())
}

/// Two `safety_check_against` lists name the same warn bundles (feeds.md §1: the bundles a feed is checked
/// against, a set): order and repeats don't make another setting.
fn same_bundles(a: &[String], b: &[String]) -> bool {
    fn set(v: &[String]) -> std::collections::BTreeSet<&str> {
        v.iter().map(String::as_str).collect()
    }
    set(a) == set(b)
}

/// A query setting the import refuses: a `422` naming the field (feeds.md §4, api.md §7).
fn conflict(feed: &str, field: &str, message: String) -> SaveError {
    SaveError::Issues(vec![crate::config::validate::Issue {
        severity: crate::config::validate::Severity::Error,
        entity: "feed".into(),
        id: feed.into(),
        field: Some(field.into()),
        code: "import_setting_conflict".into(),
        message,
    }])
}

/// An import into an existing feed takes no settings of its own: each setting in the query must
/// be the feed's (replacing and merging need the same format and `format_options`, feeds.md §4;
/// the feed keeps its other settings), else `422` naming the field.
pub(super) fn existing_query(def: &FeedDef, q: &QuerySettings) -> Result<(), SaveError> {
    let refuse = |field: &str, feed: String, query: String| {
        conflict(
            &def.id,
            field,
            format!(
                "{field}: the feed's is {feed} and the query says {query}; an import keeps the feed's settings (edit the feed to change them)"
            ),
        )
    };
    if let Some(f) = q.format.filter(|f| *f != def.format) {
        return Err(refuse("format", enum_str(&def.format), enum_str(&f)));
    }
    if let Some(strict) = q
        .strict_hostnames
        .filter(|strict| *strict != def.format_options.strict_hostnames)
    {
        return Err(refuse(
            "format_options.strict_hostnames",
            def.format_options.strict_hostnames.to_string(),
            strict.to_string(),
        ));
    }
    let domains_as = def.format_options.domains_as.unwrap_or(DomainsAs::Exact);
    if let Some(d) = q.domains_as.filter(|d| *d != domains_as) {
        return Err(refuse(
            "format_options",
            format!("domains_as {}", enum_str(&domains_as)),
            format!("domains_as {}", enum_str(&d)),
        ));
    }
    if let Some(c) = q.category.filter(|c| *c != def.category) {
        return Err(refuse("category", enum_str(&def.category), enum_str(&c)));
    }
    if let Some(w) = q
        .safety_check_against
        .as_ref()
        .filter(|w| !same_bundles(w, &def.effective_safety_check_against()))
    {
        return Err(refuse(
            "safety_check_against",
            format!("{:?}", def.effective_safety_check_against()),
            format!("{w:?}"),
        ));
    }
    let policy = def.rule_policy.resolved(def.is_manual());
    for (field, query, current) in [
        ("redirects", q.redirects, policy.redirects),
        ("client_rules", q.client_rules, policy.client_rules),
        ("browser_changes", q.browser_changes, policy.browser_changes),
    ] {
        if let Some(v) = query.filter(|v| Some(*v) != current) {
            return Err(refuse(
                "rule_policy",
                format!("{field} {}", current.map(|c| enum_str(&c)).unwrap_or_default()),
                format!("{field} {}", enum_str(&v)),
            ));
        }
    }
    Ok(())
}

/// A new manual feed's definition from an import (feeds.md §4): `name`, `format`,
/// `format_options`, `rule_policy`, `category` and `safety_check_against` from the export where it declares
/// them, else from the query (the admin's picks for a plain list), else the manual-feed
/// defaults. A query setting that differs from one the export declares is refused, naming it;
/// one equal to it is fine. Every rule type is `replace` (`browser` included) and the feed has
/// no provider.
fn new_manual_def(
    id: &str,
    name: Option<String>,
    s: &ExportSettings,
    declared: Option<&serde_json::Map<String, Value>>,
    has_settings: bool,
    q: &QuerySettings,
) -> Result<FeedDef, SaveError> {
    let has = |k: &str| declared.is_some_and(|d| d.contains_key(k));
    let refuse = |field: &str, declared: String, query: String| {
        conflict(
            id,
            field,
            format!(
                "{field}: the export declares {declared} and the query says {query}; a new feed's settings come from its export"
            ),
        )
    };
    // format: an export's; else the query's, a bare MISP list's, adblock.
    let format = if has("format") {
        if let Some(f) = q.format.filter(|f| *f != s.format) {
            return Err(refuse("format", enum_str(&s.format), enum_str(&f)));
        }
        s.format
    } else {
        q.format
            .or(has_settings.then_some(s.format))
            .unwrap_or(FeedFormat::Adblock)
    };
    let mut format_options = if has("format_options") {
        s.format_options.clone()
    } else {
        FormatOptions::default()
    };
    if let Some(strict) = q.strict_hostnames {
        if has("format_options") && strict != format_options.strict_hostnames {
            return Err(refuse(
                "format_options.strict_hostnames",
                format_options.strict_hostnames.to_string(),
                strict.to_string(),
            ));
        }
        format_options.strict_hostnames = strict;
    }
    if let Some(d) = q.domains_as {
        let current = format_options.domains_as.unwrap_or(DomainsAs::Exact);
        if has("format_options") && current != d {
            return Err(refuse(
                "format_options",
                format!("domains_as {}", enum_str(&current)),
                format!("domains_as {}", enum_str(&d)),
            ));
        }
        if !has("format_options") {
            format_options.domains_as = Some(d);
        }
    }
    let category = match q.category {
        Some(c) if has("category") && c != s.category => {
            return Err(refuse("category", enum_str(&s.category), enum_str(&c)));
        }
        Some(c) => c,
        None => s.category,
    };
    // safety_check_against: compared as it applies (null follows the category, feeds.md §1), as a set.
    let effective = |w: &Option<Vec<String>>| match w {
        Some(w) => w.clone(),
        None if category == Category::Security => vec!["warn-common".to_string()],
        None => vec![],
    };
    let safety_check_against = match &q.safety_check_against {
        Some(w) if has("safety_check_against") && !same_bundles(&effective(&s.safety_check_against), w) => {
            return Err(refuse(
                "safety_check_against",
                format!("{:?}", effective(&s.safety_check_against)),
                format!("{w:?}"),
            ));
        }
        Some(_) if has("safety_check_against") => s.safety_check_against.clone(),
        Some(w) => Some(w.clone()),
        None => s.safety_check_against.clone(),
    };
    // rule_policy: each switch as it applies to a manual feed (left out: keep, feeds.md §8).
    let base = if has("rule_policy") {
        s.rule_policy.resolved(true)
    } else {
        RulePolicy::default().resolved(true)
    };
    let mut rule_policy = base.clone();
    for (field, query, current, slot) in [
        (
            "redirects",
            q.redirects,
            base.redirects,
            &mut rule_policy.redirects,
        ),
        (
            "client_rules",
            q.client_rules,
            base.client_rules,
            &mut rule_policy.client_rules,
        ),
        (
            "browser_changes",
            q.browser_changes,
            base.browser_changes,
            &mut rule_policy.browser_changes,
        ),
    ] {
        let Some(v) = query else { continue };
        if has("rule_policy") && Some(v) != current {
            return Err(refuse(
                "rule_policy",
                format!("{field} {}", current.map(|c| enum_str(&c)).unwrap_or_default()),
                format!("{field} {}", enum_str(&v)),
            ));
        }
        *slot = Some(v);
    }
    let replace = ModeSpec {
        mode: Mode::Replace,
        expire_after: None,
    };
    let modes = Modes {
        dns: replace.clone(),
        ip: replace.clone(),
        browser: replace,
    };
    // The import chose how the file is read (#70, `feed_live`): those settings are the new
    // feed's own; its update gates follow the release's defaults.
    // Every read-time setting, as the format reads the file (a plain list's `domains_as` too).
    let read = format_options.effective(format);
    let mut fo = serde_json::json!({"strict_hostnames": read.strict_hostnames});
    // One the format doesn't read (a `domains_as` on an adblock list) is kept, for the save to
    // refuse.
    if let Some(d) = read.domains_as.or(format_options.domains_as) {
        fo["domains_as"] = serde_json::to_value(d).map_err(anyhow::Error::from)?;
    }
    let stored = serde_json::json!({
        "format_options": fo,
        "rule_policy": serde_json::to_value(&rule_policy).map_err(anyhow::Error::from)?,
        "modes": serde_json::to_value(&modes).map_err(anyhow::Error::from)?,
    });
    Ok(FeedDef {
        id: id.to_string(),
        name: name
            .or_else(|| (!s.name.is_empty()).then(|| s.name.clone()))
            .unwrap_or_else(|| id.to_string()),
        category,
        safety_check_against,
        enabled: true,
        provider: None,
        file: None,
        format,
        format_options,
        rule_policy,
        modes,
        update_gates: Default::default(),
        system: false,
        stored: Some(stored),
    })
}

/// `POST feeds/import` and `POST feeds/{id}/import`: `body` is `kind`.
pub async fn import(
    state: &SharedState,
    target: Target,
    kind: ImportBody,
    body: axum::body::Body,
    encoding: Option<&str>,
    actor: Actor,
) -> Result<Imported, SaveError> {
    let (max, _) = manual::caps(state);
    let body_max = match kind {
        ImportBody::Export => max.saturating_mul(BODY_FACTOR),
        ImportBody::File => manual::file_body_cap(max),
    };
    let gzip = manual::gzip_of(encoding)?;
    // The target, checked before the body is read, with the source generation and MISP list
    // type it has in the same read (`manual::accept`): the import is stored only into that feed,
    // while it still reads files alike (feeds.md §4).
    let mut source_gen: Option<i64> = None;
    let mut target_type: Option<String> = None;
    let existing: Option<FeedDef> = match &target {
        Target::Existing {
            feed,
            replace,
            settings,
            ..
        } => {
            let operation = manual::Operation::Import {
                replace: *replace,
                settings: settings.clone(),
            };
            let accepted = manual::accept(state, feed, operation).await?;
            let def = accepted.def;
            source_gen = accepted.source_gen;
            target_type = accepted.misp_type;
            Some(def)
        }
        Target::NewManual { id: Some(id), .. } => {
            if state.feeds.def_or_reload(state, id).await.is_some() {
                return Err(SaveError::Conflict {
                    current: format!("feed {id:?} already exists"),
                });
            }
            None
        }
        Target::NewManual { .. } => None,
    };
    let mut upload = manual::admit(state, body_max)?;
    let tag = match &target {
        Target::Existing { feed, .. } => feed.clone(),
        Target::NewManual { id, .. } => id.clone().unwrap_or_else(|| "import".into()),
    };
    let spool = manual::spool_body(state, &tag, body, body_max, max, &mut upload.budget).await?;
    let staging = state.data_dir.join("staging");
    let dropped = Arc::new(AtomicBool::new(false));
    let _cancel = manual::CancelOnDrop(dropped.clone());
    let shutdown = state.shutdown.clone();
    let format = match (&existing, &target) {
        (Some(d), _) => Some(d.format),
        (None, Target::NewManual { settings, .. }) => settings.format,
        _ => None,
    };
    let (st2, tag2) = (staging.clone(), tag.clone());
    let made = tokio::task::spawn_blocking(move || -> Result<Made, SaveError> {
        let reader = manual::spool_reader(spool.path(), gzip, body_max, dropped, shutdown)
            .map_err(anyhow::Error::from)?;
        make_file(reader, kind, format, &st2, &tag2, max)
    })
    .await
    .map_err(|e| anyhow::anyhow!("the import failed: {e}"))??;
    if made.settings.as_ref().is_some_and(|s| s.mixed_format_settings) {
        return Err(invalid(
            "this export contains entries accepted under mixed format or format_options.domains_as settings \
             and cannot be imported as a single format; review the exported lines and import a reviewed, \
             export-header-free file or remove mixed_format_settings after confirming how they should be read",
        ));
    }
    match (target, existing) {
        (
            Target::NewManual {
                id,
                name,
                settings: q,
            },
            _,
        ) => {
            let s = made.settings.clone().unwrap_or_default();
            let id = id
                .or_else(|| (!s.id.is_empty()).then(|| s.id.clone()))
                .ok_or_else(|| invalid("a new manual feed needs an id (?id=)"))?;
            let def = new_manual_def(&id, name, &s, made.declared.as_ref(), made.settings.is_some(), &q)?;
            let body = crate::config::feed_live::feed_body(&def);
            // The feed this import created is the one it may store its file into, while it reads
            // files as created: its source generation and how it reads files are read in the
            // transaction that creates it, so a deletion, a re-creation with its id or an edit
            // of its format before the file is stored refuses the import
            // (`manual::still_current`).
            let (_, (source_gen, binding)) = state
                .config
                .apply_reading(
                    EntityKind::Feed,
                    actor.clone(),
                    crate::config::SaveOpts::default(),
                    move |_| Ok(Op::Create(body)),
                    |tx, out| {
                        let created = crate::config::store::load_feed(tx, &out.id)
                            .map_err(crate::error::CoreError::Other)?
                            .ok_or_else(|| {
                                crate::error::CoreError::Other(anyhow::anyhow!(
                                    "the feed created isn't stored"
                                ))
                            })?;
                        let binding = super::store::ImportBinding {
                            format: created.format,
                            format_options: created.format_options,
                            misp_type: None,
                        };
                        Ok((super::store::source_gen(tx, &out.id)?, binding))
                    },
                )
                .await
                .map_err(|e| match e {
                    crate::error::CoreError::Conflict(m) => SaveError::Conflict { current: m },
                    // As an entity save's: each problem with its field (F2: the query's
                    // rule_policy and safety_check_against are validated as the feed's own fields).
                    crate::error::CoreError::Validation(v) => SaveError::Issues(v),
                    e => SaveError::Other(anyhow::anyhow!("{e}")),
                })?;
            #[cfg(feature = "testkit")]
            state
                .feeds
                .sqs
                .checkpoint(super::sqs::PausePoint::ImportCreatedFeed)
                .await;
            // Created without a file: one saved meanwhile refuses the import too.
            let base = manual::Base {
                source_gen,
                needs: manual::Needs::Reads(binding),
                blob: None,
            };
            state.feeds.reload(state).await;
            let lock = state.feeds.save_lock(&id);
            let guard = lock.lock_owned().await;
            let r = manual::store_and_check(
                state,
                &id,
                made.file,
                None,
                base,
                actor,
                manual::SaveAdmission {
                    upload: Some(upload),
                    lock: guard,
                },
            )
            .await?;
            Ok(Imported {
                feed: id,
                created: true,
                version: Some(r.version),
                saved_at: r.saved_at,
                changed: r.changed,
                run_queued: false,
                entries: made.entries,
            })
        }
        (
            Target::Existing {
                feed,
                replace,
                base_version,
                ..
            },
            Some(def),
        ) => {
            same_format(&def, &made, target_type.as_deref())?;
            if !def.is_manual() {
                let binding = super::store::ImportBinding {
                    format: def.format,
                    format_options: def.format_options.clone(),
                    misp_type: target_type,
                };
                return merge_provider(state, &def, source_gen, binding, made, upload).await;
            }
            // What a manual feed must still read alike when the import is stored: its format and
            // options, and the import's own MISP list type, held against the feed's applied one
            // as at its acceptance ([`same_format`], [`reads_alike_for_import`]).
            let binding = super::store::ImportBinding {
                format: def.format,
                format_options: def.format_options.clone(),
                misp_type: made.settings.as_ref().and_then(|s| s.misp_type.clone()),
            };
            let lock = state.feeds.save_lock(&feed);
            let guard = lock.lock_owned().await;
            // The feed the import was checked against, still reading files alike, before its
            // base_version is: a feed deleted meanwhile is `404`, one created again or edited
            // `409` (`manual::observe`).
            let needs = manual::Needs::Reads(binding);
            let (current, base) = manual::observe(state, &feed, source_gen, needs).await?;
            match (&current, &base_version) {
                (None, None) => {}
                (Some(c), Some(b)) if &c.version == b => {}
                (Some(c), _) => {
                    return Err(SaveError::Conflict {
                        current: c.version.clone(),
                    });
                }
                (None, Some(_)) => {
                    return Err(SaveError::Conflict {
                        current: String::new(),
                    });
                }
            }
            let file = if replace {
                made.file
            } else {
                let cur = current.as_ref().map(|c| c.blake3.clone());
                let (st3, f3) = (staging.clone(), feed.clone());
                let data_dir = state.data_dir.clone();
                let imported = made.file;
                tokio::task::spawn_blocking(move || {
                    // The current file's text, as a file the merge reads (more than once for a
                    // warninglist). For MISP merges (which compact duplicates/whitespace), derive
                    // the staging bound from on-disk bytes rather than `blobs.size` metadata so
                    // registry-less historical files remain mergeable after `max_download_mib` is
                    // lowered while still capping `merge_misp` scratch work and output at `max`.
                    let cur = cur
                        .as_ref()
                        .map(|b3| {
                            if def.format == FeedFormat::MispWarninglist {
                                stage_current_misp_for_merge(&data_dir, b3, &st3, &f3, max)
                            } else {
                                stage_current_for_merge(&data_dir, b3, &st3, &f3, max)
                            }
                        })
                        .transpose()?;
                    let r = merge_files(
                        cur.as_ref().map(|c| c.path()),
                        imported.path(),
                        def.format,
                        &st3,
                        &f3,
                        max,
                    );
                    drop(imported);
                    r
                })
                .await
                .map_err(|e| anyhow::anyhow!("the merge failed: {e}"))??
            };
            let r = manual::store_and_check(
                state,
                &feed,
                file,
                current,
                base,
                actor,
                manual::SaveAdmission {
                    upload: Some(upload),
                    lock: guard,
                },
            )
            .await?;
            Ok(Imported {
                feed,
                created: false,
                version: Some(r.version),
                saved_at: r.saved_at,
                changed: r.changed,
                run_queued: false,
                entries: made.entries,
            })
        }
        (Target::Existing { feed, .. }, None) => Err(SaveError::NotFound(feed)),
    }
}

/// How long a provider-feed merge waits for the feed's run in progress.
const IMPORT_WAIT: std::time::Duration = std::time::Duration::from_secs(10 * 60);
/// Accepted imports a provider feed may hold waiting for their runs (README §2 Bounded; policy
/// choice): one, so imports and their blobs can't pile up while its run waits for a retry.
pub const MAX_WAITING_IMPORTS_PER_FEED: i64 = 1;
/// The blob bytes accepted imports waiting for their runs may hold in all, in download size caps
/// (`feeds.max_download_mib`; policy choice): four imports at the cap.
pub const MAX_WAITING_IMPORT_CAPS: u64 = 4;

/// Check the binding and waiting capacity using the caller's snapshot. Rows of this feed
/// left behind by a source edit will be removed at publication and consume no capacity here.
fn provider_import_refusal(
    c: &rusqlite::Connection,
    feed: &str,
    source_gen: Option<i64>,
    binding: &super::store::ImportBinding,
    size: u64,
) -> rusqlite::Result<Option<SaveError>> {
    if !super::store::source_current(c, feed, source_gen)? || !reads_as(c, feed, binding)? {
        return Ok(Some(SaveError::Conflict {
            current:
                "the feed was deleted, created again or edited while the import was read; import it again"
                    .into(),
        }));
    }
    let waiting: i64 = c.query_row(
        "SELECT count(*) FROM feed_imports WHERE feed_id = ?1 AND source_gen IS ?2",
        rusqlite::params![feed, source_gen],
        |r| r.get(0),
    )?;
    if waiting >= MAX_WAITING_IMPORTS_PER_FEED {
        return Ok(Some(SaveError::Busy(
            "an earlier import into this feed is still waiting for its run",
        )));
    }
    let held: Option<i64> = c.query_row(
        "SELECT CASE WHEN count(*) = count(b.size) THEN coalesce(sum(b.size), 0) END
         FROM feed_imports i LEFT JOIN blobs b ON b.blake3 = i.blob
         WHERE i.feed_id <> ?1 OR i.source_gen IS ?2",
        rusqlite::params![feed, source_gen],
        |r| r.get(0),
    )?;
    let Some(held) = held else {
        return Ok(Some(SaveError::Busy(
            "the size of a waiting import could not be verified",
        )));
    };
    // Read the limit in the same snapshot as the queued bytes. A settings change can
    // commit between the admission check and publication of the compressed file.
    let stored_limit: Option<String> = c
        .query_row(
            "SELECT value_json FROM settings WHERE key = 'feeds.max_download_mib'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    let limit_mib = stored_limit
        .and_then(|s| serde_json::from_str::<u32>(&s).ok())
        .unwrap_or_else(|| crate::settings::FeedsSettings::default().max_download_mib);
    let max_bytes = u64::from(limit_mib) * 1024 * 1024 * MAX_WAITING_IMPORT_CAPS;
    if crate::util::nonneg(held).saturating_add(size) > max_bytes {
        return Ok(Some(SaveError::Busy(
            "imports waiting for their runs already hold the disk space they may use",
        )));
    }
    Ok(None)
}

/// A merge into a provider feed (feeds.md §4) waits for the feed, checks its eligibility, then
/// compresses the file outside the database writer. Publication rechecks its binding and waiting
/// imports' bounds (README §2 Bounded: [`MAX_WAITING_IMPORTS_PER_FEED`],
/// [`MAX_WAITING_IMPORT_CAPS`]; else `503`, nothing stored), stores its file as a blob and
/// records it as a pending import (`feed_imports`) — so an accepted import survives a full heavy
/// lane and a restart — and queues its run. Its run deletes the record when stored; deleting the feed deletes it too.
async fn merge_provider(
    state: &SharedState,
    def: &FeedDef,
    source_gen: Option<i64>,
    binding: super::store::ImportBinding,
    made: Made,
    upload: manual::Upload,
) -> Result<Imported, SaveError> {
    let deadline = tokio::time::Instant::now() + IMPORT_WAIT;
    loop {
        if state.feeds.acquire_for_import(&def.id) {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(SaveError::Busy("the feed's runs keep it busy"));
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    // Held: freed if anything below fails, or handed to the run.
    let hold = ImportHold {
        state: Some(state.clone()),
        feed: def.id.clone(),
    };
    let data_dir = state.data_dir.clone();
    let feed = def.id.clone();
    let b2 = binding.clone();
    let size = made.file.size();
    let lookup_feed = feed.clone();
    let refused = state
        .db
        .read(move |c| {
            let tx = c.unchecked_transaction()?;
            Ok::<_, anyhow::Error>(provider_import_refusal(&tx, &lookup_feed, source_gen, &b2, size)?)
        })
        .await?;
    if let Some(why) = refused {
        return Err(why);
    }
    #[cfg(feature = "testkit")]
    state
        .feeds
        .sqs
        .checkpoint(super::sqs::PausePoint::ImportBeforeCompression)
        .await;
    let (file, upload) = upload.compress(made.file).await?;
    // From here publication and submission belong to the same task. Once the writer
    // takes a job it will finish even if the HTTP caller disconnects.
    let state = state.clone();
    tokio::spawn(async move {
        let mut hold = hold;
        #[cfg(feature = "testkit")]
        state
            .feeds
            .sqs
            .checkpoint(super::sqs::PausePoint::ImportPublishing)
            .await;
        let import =
            publish_provider_import(&state, &data_dir, &feed, source_gen, &binding, upload, file).await?;
        hold.state = None;
        state.feeds.import_accepted(&hold.feed, import);
        state.feeds.submit(
            &state,
            &hold.feed,
            super::ingest::Work::Import { import, source_gen },
        );
        Ok::<_, SaveError>(())
    })
    .await
    .map_err(anyhow::Error::from)??;
    Ok(Imported {
        feed: def.id.clone(),
        created: false,
        version: None,
        saved_at: None,
        changed: true,
        run_queued: true,
        entries: made.entries,
    })
}

/// Inspects on-disk blob representations off the SQLite writer thread and publishes a pre-compressed
/// provider import inside the writer transaction, rechecking binding and bounds on every attempt.
async fn publish_provider_import(
    state: &SharedState,
    data_dir: &std::path::Path,
    feed: &str,
    source_gen: Option<i64>,
    binding: &super::store::ImportBinding,
    upload: manual::Upload,
    file: crate::modules::download::StagedFile,
) -> Result<i64, SaveError> {
    // Keep the upload slot and spool byte reservation alive until staging files are dropped.
    let _upload = upload;
    let mut file = file;
    let b3 = file.blake3().to_string();
    let size = file.size();
    enum ProviderAdopt {
        Done(Result<i64, SaveError>),
        Retry(crate::modules::download::StagedFile),
    }
    for _ in 0..crate::blobs::MAX_ADOPT_RETRIES {
        let dir = data_dir.to_path_buf();
        let (prepared_file, plan) = tokio::task::spawn_blocking(move || {
            let plan = crate::blobs::prepare_staged_text(&dir, &mut file)?;
            Ok::<_, anyhow::Error>((file, plan))
        })
        .await
        .map_err(|e| anyhow::anyhow!("preparing provider import blob stopped: {e}"))??;
        file = prepared_file;
        let dir = data_dir.to_path_buf();
        let f = feed.to_string();
        let b2 = binding.clone();
        let step = state
            .db
            .write(move |c| {
                let tx = c.transaction()?;
                if let Some(why) = provider_import_refusal(&tx, &f, source_gen, &b2, size)? {
                    return Ok::<_, anyhow::Error>(ProviderAdopt::Done(Err(why)));
                }
                tx.execute(
                    "DELETE FROM feed_imports WHERE feed_id = ?1 AND source_gen IS NOT ?2",
                    rusqlite::params![f, source_gen],
                )?;
                let blob = match super::check::adopt_prepared(
                    &tx,
                    &dir,
                    &mut file,
                    plan,
                    crate::blobs::kind::DOWNLOAD,
                ) {
                    Ok(blob) => blob,
                    Err(crate::blobs::AdoptError::Changed) => return Ok(ProviderAdopt::Retry(file)),
                    Err(crate::blobs::AdoptError::Other(e)) => return Err(e),
                };
                let id = super::store::add_import(&tx, &f, &blob, source_gen, &b2)?;
                tx.commit()?;
                Ok(ProviderAdopt::Done(Ok(id)))
            })
            .await?;
        match step {
            ProviderAdopt::Done(res) => return res,
            ProviderAdopt::Retry(returned) => {
                file = returned;
            }
        }
    }
    Err(SaveError::Other(anyhow::anyhow!(
        "provider import blob {b3} changed concurrently while adopting after {} attempts",
        crate::blobs::MAX_ADOPT_RETRIES
    )))
}

/// True while `feed` reads files as a provider-feed merge was checked against (`b`): the same
/// format and effective `format_options`, and for a MISP warninglist the list type its applied
/// run had then. In the caller's transaction (the merge's acceptance).
pub(super) fn reads_as(
    c: &rusqlite::Connection,
    feed: &str,
    b: &super::store::ImportBinding,
) -> rusqlite::Result<bool> {
    Ok(reads_format_as(c, feed, b)?
        && (b.format != FeedFormat::MispWarninglist
            || super::store::applied_misp_type(c, feed)? == b.misp_type))
}

/// True while manual feed `feed` still takes an import checked as `b` says (`manual::Needs::Reads`):
/// the same format and effective `format_options`, and, `b.misp_type` being the import's own MISP
/// list type, the feed's applied list type the same when both are known, as at the import's
/// acceptance ([`same_format`]). A feed whose first run gives it its type meanwhile still takes
/// an import of that type.
pub(super) fn reads_alike_for_import(
    c: &rusqlite::Connection,
    feed: &str,
    b: &super::store::ImportBinding,
) -> rusqlite::Result<bool> {
    if !reads_format_as(c, feed, b)? {
        return Ok(false);
    }
    if b.format != FeedFormat::MispWarninglist {
        return Ok(true);
    }
    Ok(
        match (b.misp_type.as_deref(), super::store::applied_misp_type(c, feed)?) {
            (Some(import), Some(applied)) => import == applied,
            _ => true,
        },
    )
}

/// The format and effective `format_options` of `feed`'s stored row read files as `b`'s do.
fn reads_format_as(
    c: &rusqlite::Connection,
    feed: &str,
    b: &super::store::ImportBinding,
) -> rusqlite::Result<bool> {
    let fmt: Option<(String, String)> = c
        .query_row(
            "SELECT format, format_options_json FROM feeds WHERE id = ?1",
            [feed],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    Ok(fmt.is_some_and(|(f, o)| {
        match (
            serde_json::from_value::<FeedFormat>(Value::String(f)).ok(),
            serde_json::from_str::<FormatOptions>(&o).ok(),
        ) {
            (Some(f), Some(o)) => FormatOptions::reads_alike(f, &o, b.format, &b.format_options),
            _ => false,
        }
    }))
}

/// Frees a feed an import took busy, unless its run took it over.
struct ImportHold {
    state: Option<SharedState>,
    feed: String,
}

impl Drop for ImportHold {
    fn drop(&mut self) {
        if let Some(s) = self.state.take() {
            s.feeds.release(&s, &self.feed);
        }
    }
}

/// The size of a feed's export and of the file it would make (the UI's warning, feeds.md §4).
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ExportSize {
    pub entries: u64,
    /// Bytes of the JSON export, estimated.
    pub json_bytes: u64,
    /// Bytes of the file an import of it would make, estimated.
    pub file_bytes: u64,
    /// The download size cap the file must fit.
    pub file_cap: u64,
    /// The import body bound the JSON export must fit.
    pub body_cap: u64,
}

pub async fn export_size(state: &SharedState, feed: &str) -> anyhow::Result<ExportSize> {
    let f = feed.to_string();
    let reg = state.entries.registry().clone();
    let (n, raw): (u64, u64) = state
        .db
        .read(move |c| {
            // The accepted version, as an export lists it (#185).
            match super::browse::accepted(&reg, c, &f)? {
                Some(v) => super::browse::size(&v).map_err(|e| super::browse::failed(&reg, &v, e)),
                None => Ok((0, 0)),
            }
        })
        .await?;
    let (max, _) = manual::caps(state);
    Ok(ExportSize {
        entries: n,
        json_bytes: raw + n * 150,
        file_bytes: raw + n + n / 4 * 40,
        file_cap: max,
        body_cap: max.saturating_mul(BODY_FACTOR),
    })
}

/// The file name a feed exports under (for `Content-Disposition`).
pub fn disposition(filename: &str) -> String {
    let safe: String = filename
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .collect();
    format!("attachment; filename=\"{safe}\"")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staging_the_current_file_for_a_merge_caps_the_decoded_bytes() {
        use std::io::Write;
        let data = tempfile::tempdir().unwrap();
        let staging = tempfile::tempdir().unwrap();
        let id = picket_api::ids::object_id(b"firstlast");
        let path = crate::blobs::gz_path(data.path(), &id).unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut file = std::fs::File::create(path).unwrap();
        for portion in [b"first".as_slice(), b"last"] {
            let mut member = flate2::write::GzEncoder::new(&mut file, Default::default());
            member.write_all(portion).unwrap();
            member.finish().unwrap();
        }
        let stage = |max| stage_current_for_merge(data.path(), &id, staging.path(), "manual", max);
        assert!(matches!(stage(8), Err(SaveError::TooLarge(8))));
        assert_eq!(staging.path().read_dir().unwrap().count(), 0);
        assert_eq!(std::fs::read(stage(9).unwrap().path()).unwrap(), b"firstlast");

        // An externally modified stored gzip file with many empty members must be bounded by the
        // compressed input cap independently of decoded staging size.
        let mut empty_member = Vec::new();
        flate2::write::GzEncoder::new(&mut empty_member, Default::default())
            .finish()
            .unwrap();
        let flood_id = picket_api::ids::object_id(b"ok");
        let flood_path = crate::blobs::gz_path(data.path(), &flood_id).unwrap();
        std::fs::create_dir_all(flood_path.parent().unwrap()).unwrap();
        let mut flood = std::fs::File::create(&flood_path).unwrap();
        let reps = (crate::blobs::raw_gzip_cap(16) as usize / empty_member.len()) + 8;
        for _ in 0..reps {
            flood.write_all(&empty_member).unwrap();
        }
        let mut real = flate2::write::GzEncoder::new(&mut flood, Default::default());
        real.write_all(b"ok").unwrap();
        real.finish().unwrap();
        assert!(stage_current_for_merge(data.path(), &flood_id, staging.path(), "manual", 16).is_err());
        assert_eq!(staging.path().read_dir().unwrap().count(), 0);
    }

    #[test]
    fn misp_import_reads_only_type_evidence_from_the_applied_run() {
        let dir = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(dir.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let mut db = crate::db::open_connection(&opts, 1024).unwrap();
        let tx = db.transaction().unwrap();
        crate::config::system::ensure(&tx, dir.path()).unwrap();
        let feed = "canaries";
        tx.execute(
            "UPDATE feeds SET format = 'misp-warninglist' WHERE id = ?1",
            [feed],
        )
        .unwrap();
        let def = crate::config::store::load_feed(&tx, feed).unwrap().unwrap();
        let binding = super::super::store::ImportBinding {
            format: def.format,
            format_options: def.format_options,
            misp_type: super::super::store::applied_misp_type(&tx, feed).unwrap(),
        };
        assert!(binding.misp_type.is_none());
        assert!(reads_as(&tx, feed, &binding).unwrap());

        let summary = super::super::types::ParseSummary {
            misp_type: Some("string".into()),
            ..Default::default()
        };
        tx.execute(
            "INSERT INTO feed_runs(feed_id, status, parse_json) VALUES (?1, 'accepted', ?2)",
            rusqlite::params![feed, serde_json::to_string(&summary).unwrap()],
        )
        .unwrap();
        assert!(!reads_as(&tx, feed, &binding).unwrap());
        tx.execute(
            "UPDATE feed_runs SET parse_json = ?2 WHERE feed_id = ?1",
            rusqlite::params![feed, r#"{"misp_type":"string","lines":"old-shape"}"#],
        )
        .unwrap();
        assert!(!reads_as(&tx, feed, &binding).unwrap());
        for empty in [None, Some("{}")] {
            tx.execute(
                "UPDATE feed_runs SET parse_json = ?2 WHERE feed_id = ?1",
                rusqlite::params![feed, empty],
            )
            .unwrap();
            assert!(reads_as(&tx, feed, &binding).unwrap());
        }
        tx.execute(
            "UPDATE feed_runs SET version = CAST(x'80' AS TEXT) WHERE feed_id = ?1",
            [feed],
        )
        .unwrap();
        assert!(reads_as(&tx, feed, &binding).unwrap());
        for bad in [
            "invalid",
            "[]",
            "null",
            r#"{"misp_type":17}"#,
            r#"{"misp_type":null,"misp_type":"string"}"#,
        ] {
            tx.execute(
                "UPDATE feed_runs SET parse_json = ?2 WHERE feed_id = ?1",
                rusqlite::params![feed, bad],
            )
            .unwrap();
            assert!(reads_as(&tx, feed, &binding).is_err(), "{bad}");
        }
    }

    /// FP4 (feeds.md §4): a MISP merge joins the lists in order (duplicates collapse) and the
    /// maps (the earlier date wins, a date that parses over one that doesn't), streamed through a
    /// scratch database that is gone afterwards.
    #[test]
    fn misp_merges_stream_through_a_scratch_file_that_goes() {
        let d = tempfile::tempdir().unwrap();
        let cur = d.path().join("cur.json");
        std::fs::write(
            &cur,
            r#"{"type": "string", "list": ["a", "b"], "picket_first_seen": {"a": "2020-01-02", "b": "nope"}}"#,
        )
        .unwrap();
        let imp = d.path().join("imp.json");
        std::fs::write(
            &imp,
            r#"{"type": "string", "list": ["c", "a"], "picket_first_seen": {"a": "2019-05-05", "b": "2021-01-01", "c": "bad"}}"#,
        )
        .unwrap();
        let mut out = stage_sync_in(d.path(), "f", 1 << 20).unwrap();
        merge_misp(Some(&cur), &imp, d.path(), "f", 1 << 20, &mut out).unwrap();
        let f = out.finish().unwrap();
        let v: Value = serde_json::from_slice(&std::fs::read(f.path()).unwrap()).unwrap();
        assert_eq!(v["type"], "string");
        assert_eq!(v["list"], json!(["a", "b", "c"]));
        assert_eq!(
            v["picket_first_seen"],
            json!({"a": "2019-05-05", "b": "2021-01-01", "c": "bad"})
        );
        let left: Vec<String> = std::fs::read_dir(d.path())
            .unwrap()
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter(|n| n.starts_with("merge-"))
            .collect();
        assert!(left.is_empty(), "{left:?}");
        // Past the cap: refused, and the scratch file goes too.
        let mut out = stage_sync_in(d.path(), "f", 16).unwrap();
        assert!(merge_misp(Some(&cur), &imp, d.path(), "f", 16, &mut out).is_err());
        assert!(
            !std::fs::read_dir(d.path())
                .unwrap()
                .filter_map(|e| e.ok()?.file_name().into_string().ok())
                .any(|n| n.starts_with("merge-"))
        );
    }

    #[test]
    fn headers_round_trip() {
        let s = ExportSettings {
            id: "f".into(),
            name: "My feed".into(),
            provider: Some("p".into()),
            format: FeedFormat::Plain,
            format_options: FormatOptions {
                domains_as: Some(DomainsAs::Subdomains),
                strict_hostnames: true,
            },
            category: Category::Security,
            safety_check_against: Some(vec!["warn-common".into()]),
            mixed_format_settings: true,
            ..Default::default()
        };
        let h = header_lines("!", &s, "2026-11-23T04:00:00Z");
        let back =
            read_header(format!("{h}! picket-first-seen: 2021-01-01\na.example\n").as_bytes()).unwrap();
        let b = settings_of(&back).unwrap();
        assert_eq!(b.name, "My feed");
        assert_eq!(b.format, FeedFormat::Plain);
        assert_eq!(b.format_options.domains_as, Some(DomainsAs::Subdomains));
        assert_eq!(b.category, Category::Security);
        assert_eq!(b.safety_check_against, Some(vec!["warn-common".to_string()]));
        assert!(b.mixed_format_settings);
        assert!(
            read_header("a.example\n".as_bytes()).is_none(),
            "a plain list has no header"
        );
        assert_eq!(disposition("a b\"c.json"), "attachment; filename=\"abc.json\"");
    }

    /// #136: an import's binding against its feed as a transaction reads it. A MISP list type
    /// that differs, or evidence of it that can't be read, refuses the import; a database
    /// error is an error (the transaction rolls back), never a refusal.
    #[test]
    fn a_binding_is_refused_on_other_settings_and_fails_on_a_database_error() {
        let d = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(d.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let mut c = crate::db::open_connection(&opts, 1024).unwrap();
        let tx = c.transaction().unwrap();
        crate::config::system::ensure(&tx, d.path()).unwrap();
        let feed = "canaries";
        let sgen = crate::feeds::store::new_source_gen(&tx, feed).unwrap();
        let options = FormatOptions::default();
        let import = |misp_type: Option<&str>| crate::feeds::store::PendingImport {
            id: 1,
            feed: feed.into(),
            blob: String::new(),
            source_gen: Some(sgen),
            binding: crate::feeds::store::ImportBinding {
                format: FeedFormat::MispWarninglist,
                format_options: options.clone(),
                misp_type: misp_type.map(Into::into),
            },
        };
        let check = |tx: &rusqlite::Transaction<'_>, misp_type: Option<&str>, format: FeedFormat| {
            crate::feeds::ingest::import_binding_refusal(tx, &import(misp_type), format, &options)
        };
        let misp = FeedFormat::MispWarninglist;
        let refused = |r: rusqlite::Result<Option<&'static str>>, says: &str| {
            let why = r.unwrap().unwrap_or_else(|| panic!("refused: {says}"));
            assert!(why.contains(says), "{why}");
        };
        assert_eq!(check(&tx, None, misp).unwrap(), None, "no applied run: no type");
        tx.execute(
            r#"INSERT INTO feed_runs(id, feed_id, status, kind, parse_json) VALUES (10, ?1, 'accepted', 'download', '{"misp_type":"string"}')"#,
            [feed],
        )
        .unwrap();
        assert_eq!(check(&tx, Some("string"), misp).unwrap(), None);
        refused(check(&tx, None, misp), "MISP list type changed");
        refused(check(&tx, Some("cidr"), misp), "MISP list type changed");
        refused(check(&tx, Some("string"), FeedFormat::Plain), "format");
        tx.execute("UPDATE feed_runs SET parse_json = NULL WHERE id = 10", [])
            .unwrap();
        assert_eq!(check(&tx, None, misp).unwrap(), None, "a null summary: no type");
        for unreadable in ["CAST(x'80' AS TEXT)", "'not a summary'"] {
            tx.execute(
                &format!("UPDATE feed_runs SET parse_json = {unreadable} WHERE id = 10"),
                [],
            )
            .unwrap();
            refused(check(&tx, Some("string"), misp), "cannot be read");
        }
        tx.execute_batch("DROP TABLE feed_runs").unwrap();
        let e = check(&tx, Some("string"), misp).unwrap_err();
        assert!(!crate::feeds::ingest::unreadable_value(&e), "{e}");
    }

    #[test]
    fn misp_merge_budgets_clamp_plain_and_gzip_to_historical_ceiling() {
        let ceiling = super::super::HISTORICAL_MAX_BLOB_BYTES;
        let max = 1024 * 1024; // lowered 1 MiB cap

        // Oversized damaged plain file > 4 GiB clamps decoded and derived raw budget to ceiling.
        let (plain_raw, plain_dec) = misp_merge_budgets(None, Some(ceiling * 3), max, ceiling);
        assert_eq!(plain_dec, ceiling);
        assert_eq!(plain_raw, crate::blobs::raw_gzip_cap(ceiling));

        // Oversized corrupt empty-member gzip flood > raw_gzip_cap(ceiling) clamps both budgets.
        let (flood_raw, flood_dec) = misp_merge_budgets(
            Some(crate::blobs::raw_gzip_cap(ceiling) + 1024 * 1024),
            None,
            max,
            ceiling,
        );
        assert_eq!(flood_dec, ceiling);
        assert_eq!(flood_raw, crate::blobs::raw_gzip_cap(ceiling));

        // Valid retained incompressible gzip near 4 GiB (slightly above 4 GiB due to stored blocks)
        // stays readable within raw_gzip_cap(ceiling).
        let valid_large_gz = ceiling + 512 * 1024;
        let (large_raw, large_dec) = misp_merge_budgets(Some(valid_large_gz), None, max, ceiling);
        assert_eq!(large_dec, ceiling);
        assert_eq!(large_raw, valid_large_gz);

        // Small gzip remains tightly bounded on raw input at raw_gzip_cap(max).
        let (small_raw, small_dec) = misp_merge_budgets(Some(1024), None, max, ceiling);
        assert_eq!(small_raw, crate::blobs::raw_gzip_cap(max));
        assert_eq!(small_dec, super::super::HISTORICAL_REPLAY_FALLBACK_BYTES);
    }
}
