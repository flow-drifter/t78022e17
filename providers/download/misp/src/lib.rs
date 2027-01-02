//! `misp`: the events of a MISP server, one file per event, each a `plain` list of its network
//! attributes with each attribute's date.
//!
//! - **Config:** `{url, headers?, types?, to_ids_only: true, published_only: false}`. `url`: the
//!   server's `https://` base URL. MISP takes its API key in `Authorization`, written as
//!   `${secret:name}`; like `http`, a header other than the plain ones (`User-Agent`, …) holds
//!   only references and goes to the server's host only.
//! - **Files:** one per event the key can see, named by its title ([`event::names`], over every
//!   event, so publishing or unpublishing one never renames another); with `published_only`,
//!   only the published ones are listed. A provider lists them, and `files` selects which
//!   become feeds (none by default). An event that a feed follows keeps the name that the feed
//!   knows ([`ProviderState`]), whatever its title becomes. **Location:** the URL.
//! - **Check:** one `GET /events/index` lists the events, with each event's `timestamp` (the
//!   second it or any of its attributes last changed). An event whose timestamp and filter are
//!   the ones its file was last converted with is `Unchanged` without a request; any other is
//!   fetched (`GET /events/view/<uuid>`) and converted ([`event::convert`]): the values of the
//!   attributes of [`event::TYPES`] (or `types`) with the IDS flag (unless `to_ids_only` is
//!   false), not deleted, in the event and its objects. Each value is written under a
//!   `picket-first-seen` line with its attribute's `first_seen`, else its `timestamp`. A
//!   timestamp less than [`SETTLE_SECS`] before the server's answer (its `Date`) isn't kept: an
//!   edit stamped then may not be committed yet and wouldn't move it, so the next check fetches
//!   the event again.
//! - **Server cooldowns:** a `429` or `503` with a valid `Retry-After` stops the check's requests
//!   ([`Ctx::send`]) and pauses the providers on the same server ([`origin_scope`]). The events
//!   read before it, and those that need no request, keep their results.
//! - `version` = the SHA-256 of the converted list (an event change that leaves the values and
//!   their dates alone is `Unchanged`); `updated_at` = the event's timestamp.

#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "test code may use convenience path/clock checks and discard setup results"
    )
)]

pub mod event;

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio_util::sync::CancellationToken;
use url::Url;

use event::{Counts, Event, Filter};
use picket_provider_sdk::download::http::{
    HEAD_COST, HttpError, Req, Resp, bad_status, check_url, origin_scope, url_key,
};
use picket_provider_sdk::download::{
    ChangeTime, CheckError, CheckOutcome, Ctx, DownloadModule, FeedFormat, FileCheck, LITERAL_HEADERS,
    LastRun, Listing, Normalized, ProviderCheck, config_of, dates, glob, parse_config, schema_of,
};

/// The most extra headers a provider may send.
const MAX_HEADERS: usize = 32;
/// The most bytes read from a 401/403 response body to extract MISP's JSON `message`.
const MAX_ERROR_BODY: usize = 8 * 1024;
/// The longest server refusal reason kept in an error message.
const MAX_REASON: usize = 200;
/// How long before the server's answer (its `Date`) an event timestamp must be for the fast
/// path to trust it. MISP stamps an edit when it starts handling it and commits it later, so an
/// answer in the same second, or just after, may not hold an edit stamped then.
const SETTLE_SECS: i64 = 60;
/// Headers the module or the HTTP client sets.
const SET_BY_THE_CLIENT: &[&str] = &[
    "accept",
    "accept-encoding",
    "connection",
    "content-length",
    "content-type",
    "host",
    "transfer-encoding",
];

fn yes() -> bool {
    true
}

/// A `misp` feed provider's settings.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The MISP server's `https://` base URL (`https://misp.example.org`), without a query.
    pub url: String,
    /// Request headers: MISP's API key as `Authorization`, written as `${secret:name}`. Any
    /// header but `Accept-Language`, `Cache-Control`, `Pragma` and `User-Agent` takes only
    /// `${secret:name}` references; headers go to the server's host only.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    /// The attribute types to keep; by default every type the module reads: `domain`,
    /// `domain|ip`, `hostname`, `hostname|port`, `ip-dst`, `ip-dst|port`, `ip-src`, `ip-src|port`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub types: Option<Vec<String>>,
    /// Keep only attributes with the IDS flag (`to_ids`), the ones MISP marks fit for detection.
    #[serde(default = "yes")]
    pub to_ids_only: bool,
    /// List only published events.
    #[serde(default)]
    pub published_only: bool,
}

impl Config {
    fn filter(&self) -> Filter {
        let mut types: Vec<String> = match &self.types {
            Some(t) => t.clone(),
            None => event::TYPES.iter().map(|t| (*t).to_string()).collect(),
        };
        types.sort();
        types.dedup();
        Filter {
            types,
            to_ids_only: self.to_ids_only,
        }
    }
}

/// What an event's file keeps between checks.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct State {
    /// The event converted, lowercase.
    pub uuid: String,
    /// Its timestamp then; `None` when it was less than [`SETTLE_SECS`] before the server's
    /// answer.
    pub timestamp: Option<i64>,
    pub filter: Filter,
    /// SHA-256 of the list written.
    pub sha256: String,
    pub counts: Counts,
}

/// What the provider keeps between checks.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ProviderState {
    /// The UUID of the event behind each file name that a feed follows, or followed. A feed's own
    /// [`State`] has it too, but a check is only given the feeds that are due, and can't tell a deleted
    /// one from the others.
    #[serde(default)]
    pub followed: BTreeMap<String, String>,
    /// The last [`State`] of each file, which Core adds at an edit: releases before 1.0.7 kept `followed`
    /// nowhere, and a check doesn't see the feeds that are off, so it can still lack theirs after any number of
    /// updates. Never written here. Goes once an upgrade step of Core has put these into `followed`.
    #[serde(default, skip_serializing)]
    pub files: BTreeMap<String, Value>,
}

/// The names that feeds know ([`ProviderState::followed`]), for a check of `feeds`.
fn followed(state: Option<&Value>, feeds: &[FileCheck]) -> BTreeMap<String, String> {
    let stored = state.and_then(|s| ProviderState::deserialize(s).ok());
    let stored = stored.unwrap_or_default();
    let uuid = |state: &Value| Some(State::deserialize(state).ok()?.uuid);
    let of_files = stored.files.into_iter();
    let mut names: BTreeMap<_, _> = of_files.filter_map(|(f, s)| Some((f, uuid(&s)?))).collect();
    names.extend(stored.followed);
    for f in feeds {
        if let Some(uuid) = f.last.as_ref().and_then(|l| uuid(&l.state)) {
            names.insert(f.file.clone(), uuid);
        }
    }
    names.retain(|name, uuid| event::is_uuid(uuid) && !event::names_another(name, uuid));
    names
}

#[derive(Default)]
pub struct Module;

/// An answer read on a blocking thread, which ends with its check: the next one needs the memory.
struct WhileChecked<R>(R, CancellationToken);

impl<R: std::io::Read> std::io::Read for WhileChecked<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.1.is_cancelled() {
            return Err(std::io::Error::other(HttpError::Cancelled));
        }
        self.0.read(buf)
    }
}

/// The base URL as a directory, so `events/index` joins under any path prefix.
pub fn base_url(url: &str) -> Result<Url, String> {
    let mut u = check_url(url)?;
    if u.query().is_some() || u.fragment().is_some() {
        return Err("url is the MISP server's base URL, without a query or #fragment".into());
    }
    if !u.path().ends_with('/') {
        let path = format!("{}/", u.path());
        u.set_path(&path);
    }
    Ok(u)
}

fn failed(e: impl std::fmt::Display) -> CheckError {
    CheckError::Failed(anyhow::anyhow!("{e}"))
}

/// A GET asking for JSON, with the provider's headers (credentials marked).
fn get(url: Url, headers: &BTreeMap<String, String>) -> Result<Req, HttpError> {
    let mut r = Req::get(url)
        .header("accept", "application/json")?
        .header("content-type", "application/json")?;
    for (k, v) in headers {
        r = if LITERAL_HEADERS.iter().any(|h| h.eq_ignore_ascii_case(k)) {
            r.header(k, v)?
        } else {
            r.credential(k, v)?
        };
    }
    Ok(r)
}

/// Extracts MISP's `message` from a 401/403 JSON error body, redacting secrets before shortening
/// and escaping control characters. Returns `None` when the body isn't JSON or has no non-empty
/// string `message`.
fn refusal_reason(body: &[u8], headers: &BTreeMap<String, String>) -> Option<String> {
    let doc: Value = serde_json::from_slice(body).ok()?;
    let raw = doc.get("message").and_then(Value::as_str)?;
    if raw.trim().is_empty() {
        return None;
    }
    let mut msg = picket_provider_sdk::secrets::redact_line(raw);
    // Fallback if a credential header value isn't in the process-wide resolved list (evicted or
    // passed directly without `secrets::resolve`); `"header"` is a synthetic label.
    let creds: Vec<(String, String)> = headers
        .iter()
        .filter(|(k, v)| !v.is_empty() && !LITERAL_HEADERS.iter().any(|h| h.eq_ignore_ascii_case(k)))
        .map(|(_, v)| ("header".to_owned(), v.clone()))
        .collect();
    if !creds.is_empty() {
        msg = picket_provider_sdk::secrets::Redactor::new(creds).redact(&msg);
    }
    let msg = msg.trim();
    Some(picket_provider_sdk::sanitize_for_message(msg, MAX_REASON))
}

/// A failed check for an answer that isn't `200`; MISP's 401/403 refusals include the server's
/// `message` when the body gives one, falling back to the API-key hint otherwise.
async fn status_error(ctx: &Ctx, resp: Resp, headers: &BTreeMap<String, String>) -> CheckError {
    match resp.status.as_u16() {
        status @ (401 | 403) => {
            let body = match ctx.bytes_limited(resp, MAX_ERROR_BODY).await {
                Err(cancelled @ HttpError::Cancelled) => return cancelled.into(),
                res => res.ok(),
            };
            match body.and_then(|b| refusal_reason(&b, headers)) {
                Some(msg) => failed(format_args!(
                    "the MISP server refused the request (HTTP {status}): {msg}"
                )),
                None => failed(format_args!(
                    "the MISP server refused the request (HTTP {status}): check the API key in the Authorization header"
                )),
            }
        }
        _ => bad_status(&resp),
    }
}

impl Module {
    /// The events `/events/index` lists: staged (bounded by the download cap, a `text/html`
    /// answer refused), then read off the async threads.
    async fn index(&self, ctx: &Ctx, c: &Config, base: &Url) -> Result<Vec<Event>, CheckError> {
        let url = base.join("events/index").map_err(failed)?;
        let resp = ctx.send(get(url, &c.headers)?).await?;
        if resp.status != http::StatusCode::OK {
            return Err(status_error(ctx, resp, &c.headers).await);
        }
        let body = ctx.stage(resp).await?;
        let path = body.path().to_path_buf();
        let cancel = ctx.cancel.clone();
        let (events, skipped) = tokio::task::spawn_blocking(move || -> std::io::Result<_> {
            event::parse_index(WhileChecked(std::fs::File::open(&path)?, cancel))
        })
        .await
        .map_err(|e| failed(format_args!("reading the event index failed: {e}")))?
        .map_err(|e| failed(format_args!("cannot read the event index: {e}")))?;
        if skipped > 0 {
            tracing::info!(provider = %ctx.provider_id, skipped, "MISP events without a UUID or timestamp skipped");
        }
        Ok(events)
    }

    /// One event's file.
    async fn check_event(
        &self,
        ctx: &Ctx,
        c: &Config,
        base: &Url,
        ev: &Event,
        last: Option<&LastRun>,
    ) -> Result<CheckOutcome, CheckError> {
        let filter = c.filter();
        let prev: Option<State> = last.and_then(|l| serde_json::from_value(l.state.clone()).ok());
        if let Some(p) = &prev
            && p.uuid == ev.uuid
            && p.timestamp == Some(ev.timestamp)
            && p.filter == filter
        {
            return Ok(CheckOutcome::unchanged(0, "conditional"));
        }
        // `ev.uuid` passed `is_uuid`: nothing in it can leave the path.
        let url = base.join(&format!("events/view/{}", ev.uuid)).map_err(failed)?;
        let resp = ctx.send(get(url, &c.headers)?).await?;
        if resp.status == http::StatusCode::NOT_FOUND {
            return Err(CheckError::Missing);
        }
        if resp.status != http::StatusCode::OK {
            return Err(status_error(ctx, resp, &c.headers).await);
        }
        let served = resp
            .header("date")
            .and_then(dates::parse_http_date)
            .map(|t| t.as_second());
        let body = ctx.stage(resp).await?;
        let bytes = body.size() + HEAD_COST;
        let mut out = ctx
            .stage_sync()
            .map_err(|e| failed(format_args!("cannot stage the list: {e}")))?;
        let path = body.path().to_path_buf();
        let uuid = ev.uuid.clone();
        let keep = filter.clone();
        let cancel = ctx.cancel.clone();
        let (plain, conv) = tokio::task::spawn_blocking(move || -> std::io::Result<_> {
            let answer = WhileChecked(std::fs::File::open(&path)?, cancel);
            let conv = event::convert(answer, &uuid, &keep, |b| out.write(b))?;
            Ok((out.finish()?, conv))
        })
        .await
        .map_err(|e| failed(format_args!("the conversion failed: {e}")))?
        .map_err(|e| anyhow::Error::new(e).context("cannot convert the event"))?;
        drop(body);
        if conv.uuid.as_deref().is_some_and(|u| u != ev.uuid) {
            return Err(failed("the server answered with another event"));
        }
        let timestamp = conv.timestamp.unwrap_or(ev.timestamp);
        let state = State {
            uuid: ev.uuid.clone(),
            timestamp: served
                .is_none_or(|d| timestamp.saturating_add(SETTLE_SECS) < d)
                .then_some(timestamp),
            filter,
            sha256: plain.sha256().to_string(),
            counts: conv.counts,
        };
        let state_json = serde_json::to_value(&state).unwrap_or(Value::Null);
        if prev.is_some_and(|p| p.sha256 == state.sha256) {
            return Ok(CheckOutcome::Unchanged {
                state: Some(state_json),
                observed: vec![],
                bytes,
                method: "full",
            });
        }
        let changed = event::stamp(timestamp).map(|t| picket_provider_sdk::time::clamp_to_now(t, ctx.now));
        Ok(CheckOutcome::Changed {
            updated_at: changed.unwrap_or(ctx.now),
            version: state.sha256,
            state: state_json,
            change_times: changed.map(ChangeTime::Exact).into_iter().collect(),
            file: plain,
            bytes,
            method: "full",
        })
    }
}

#[async_trait::async_trait]
impl DownloadModule for Module {
    fn id(&self) -> &'static str {
        "misp"
    }

    fn display_name(&self) -> Option<&str> {
        Some("MISP")
    }

    fn config_schema(&self) -> schemars::Schema {
        schema_of::<Config>()
    }

    fn location(&self, cfg: &Value) -> String {
        let url = cfg.get("url").and_then(Value::as_str).unwrap_or_default();
        base_url(url).map_or_else(|_| url.to_string(), |u| url_key(&u))
    }

    fn lists_files(&self) -> bool {
        true
    }

    fn check_file(&self, _cfg: &Value, file: &str, pattern: bool) -> Result<(), String> {
        if pattern && glob::is_glob(file) {
            return glob::check(file);
        }
        if file.trim().is_empty()
            || file.chars().any(char::is_control)
            || file.chars().count() > event::MAX_NAME
        {
            return Err(format!(
                "a misp file is an event's title: 1 to {} characters without control characters",
                event::MAX_NAME
            ));
        }
        Ok(())
    }

    fn pause_scope(&self, cfg: &Value) -> String {
        origin_scope(cfg.get("url").and_then(Value::as_str).unwrap_or_default())
    }

    /// One at a time: an answer at the limits takes most of a gigabyte to read. The others wait for
    /// it, also while it downloads; other modules don't.
    fn max_concurrent(&self) -> usize {
        1
    }
    fn keeps_slot_while_downloading(&self) -> bool {
        true
    }

    /// It only says which events the files are.
    fn keeps_state_after_edit(&self) -> bool {
        true
    }

    /// It writes `plain` lists.
    fn formats(&self) -> &'static [FeedFormat] {
        &[FeedFormat::Plain]
    }

    /// Every address and name of an event is an indicator, written for what it is.
    fn default_feed(&self) -> Value {
        serde_json::json!({
            "format": "plain",
            "format_options": {"domains_as": "exact", "bare_ips": "keep"}
        })
    }

    fn normalize_config(&self, cfg: &Value) -> Result<Normalized, String> {
        let c: Config = parse_config(cfg)?;
        let base = base_url(&c.url)?;
        if c.headers.len() > MAX_HEADERS {
            return Err(format!("at most {MAX_HEADERS} headers"));
        }
        if let Some(k) = c
            .headers
            .keys()
            .find(|k| SET_BY_THE_CLIENT.iter().any(|h| h.eq_ignore_ascii_case(k)))
        {
            return Err(format!("headers: {k} is set by the module"));
        }
        // The request a check sends: a bad header name or value fails here, at save.
        get(base, &c.headers).map_err(|e| format!("headers: {e}"))?;
        if let Some(types) = &c.types {
            if types.is_empty() {
                return Err("types: name at least one attribute type, or leave it out for all".into());
            }
            if let Some(t) = types.iter().find(|t| !event::TYPES.contains(&t.as_str())) {
                return Err(format!(
                    "types: {:?} isn't one the module reads ({})",
                    t.get(..64).unwrap_or(t),
                    event::TYPES.join(", ")
                ));
            }
        }
        Ok(Normalized {
            config: cfg.clone(),
            notice: None,
        })
    }

    async fn check(
        &self,
        ctx: &Ctx,
        cfg: &Value,
        state: Option<&Value>,
        feeds: &[FileCheck],
        _select: &[String],
    ) -> Result<ProviderCheck, CheckError> {
        let c: Config = config_of(cfg)?;
        let base = base_url(&c.url).map_err(failed)?;
        // Every event is named, so whether one is published never renames another.
        let mut followed = followed(state, feeds);
        let mut named = event::names(self.index(ctx, &c, &base).await?, &followed);
        if c.published_only {
            named.retain(|_, e| e.published);
        }
        let listing = Listing {
            files: named.keys().cloned().collect(),
            whole: true,
            adds: false,
        };
        let uuids: BTreeSet<&String> = followed.values().collect();
        let by_uuid: BTreeMap<&String, &Event> = named
            .values()
            .filter(|e| uuids.contains(&e.uuid))
            .map(|e| (&e.uuid, e))
            .collect();
        let events: Vec<Option<&Event>> = feeds
            .iter()
            .map(|f| match followed.get(&f.file) {
                Some(uuid) => by_uuid.get(uuid).copied(),
                None => named.get(&f.file),
            })
            .collect();
        let mut files = Vec::with_capacity(feeds.len());
        for (f, ev) in feeds.iter().zip(events) {
            let out = match ev {
                None => Err(CheckError::Missing),
                Some(ev) => {
                    followed.insert(f.file.clone(), ev.uuid.clone());
                    self.check_event(ctx, &c, &base, ev, f.last.as_ref()).await
                }
            };
            files.push((f.file.clone(), out));
        }
        if let Some(new) = ctx.new_files() {
            // The files that get a feed now: their events may be renamed before a check has that feed.
            let added: Vec<(String, String)> = named
                .iter()
                .filter(|(name, _)| !followed.contains_key(*name) && (new.wanted)(name))
                .take(new.most)
                .map(|(name, e)| (name.clone(), e.uuid.clone()))
                .collect();
            followed.extend(added);
        }
        Ok(ProviderCheck {
            state: serde_json::to_value(ProviderState {
                followed,
                ..Default::default()
            })
            .unwrap_or_default(),
            files,
            listing: Some(listing),
            ..Default::default()
        })
    }
}

#[cfg(test)]
mod tests;
