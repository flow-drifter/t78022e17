//! `misp`: the events of a MISP server, one file per event, each a `plain` list of its network
//! attributes with each attribute's date.
//!
//! - **Config:** `{url, headers?, types?, to_ids_only: true, published_only: false}`. `url`: the
//!   server's `https://` base URL. MISP takes its API key in `Authorization`, written as
//!   `${secret:name}`; like `http`, a header other than the plain ones (`User-Agent`, …) holds
//!   only references and goes to the server's host only.
//! - **Files:** one per event the key can see (only published ones with `published_only`),
//!   named by its title ([`event::names`]): a provider lists them, and `files` selects which
//!   become feeds (none by default). A renamed event is another file: the old one is Missing.
//!   **Location:** the URL.
//! - **Check:** one `GET /events/index` lists the events, with each event's `timestamp` (the
//!   time it or any of its attributes last changed). An event whose timestamp and filter are the
//!   ones its file was last converted with is `Unchanged` without a request; any other is
//!   fetched (`GET /events/view/<uuid>`) and converted ([`event::convert`]): the values of the
//!   attributes of [`event::TYPES`] (or `types`) with the IDS flag (unless `to_ids_only` is
//!   false), not deleted, in the event and its objects. Each value is written under a
//!   `picket-first-seen` line with its attribute's `first_seen`, else its `timestamp`.
//! - `version` = the SHA-256 of the converted list (an event change that leaves it alone is
//!   `Unchanged`); `updated_at` = the event's timestamp.
//! - A `429` or `503` with a valid `Retry-After` is `RateLimited`, scoped to the server's origin.

#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "test code may use convenience path/clock checks and discard setup results"
    )
)]

pub mod event;

use std::collections::BTreeMap;

use jiff::Timestamp;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use event::{Counts, Event, Filter};
use picket_provider_sdk::download::http::{HEAD_COST, HttpError, Req, Resp, bad_status, check_url, url_key};
use picket_provider_sdk::download::{
    ChangeTime, CheckError, CheckOutcome, Ctx, DownloadModule, FeedFormat, FileCheck, LITERAL_HEADERS,
    LastRun, Listing, Normalized, ProviderCheck, config_of, dates, glob, parse_config, schema_of,
};

/// The most extra headers a provider may send.
const MAX_HEADERS: usize = 32;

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
    /// Its timestamp then.
    pub timestamp: i64,
    pub filter: Filter,
    /// SHA-256 of the list written.
    pub sha256: String,
    pub counts: Counts,
}

#[derive(Default)]
pub struct Module;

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

/// A failed check for an answer that isn't `200`; MISP's refusals name the key.
fn status_error(resp: &Resp) -> CheckError {
    match resp.status.as_u16() {
        401 | 403 => failed(format_args!(
            "the MISP server refused the request (HTTP {}): check the API key in the Authorization header",
            resp.status.as_u16()
        )),
        _ => bad_status(resp),
    }
}

/// A server cooldown: a `429` or `503` with a valid `Retry-After` after `now`, bounded.
fn cooldown_of(resp: &Resp, now: Timestamp) -> Option<Timestamp> {
    if !matches!(resp.status.as_u16(), 429 | 503) {
        return None;
    }
    let until = dates::retry_after(resp.header("retry-after")?, now)?;
    dates::bound_cooldown(until, now)
}

impl Module {
    /// Sends a request unless the provider's pause scope cools down; a cooldown the answer
    /// asks for is `RateLimited`.
    async fn send(&self, ctx: &Ctx, req: Req) -> Result<Resp, CheckError> {
        if let Some(until) = ctx.cooldown() {
            return Err(CheckError::RateLimited { until });
        }
        let resp = tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => return Err(HttpError::Cancelled.into()),
            response = ctx.http.send(req) => response?,
        };
        let now = Timestamp::now().max(ctx.now);
        if let Some(until) = cooldown_of(&resp, now) {
            resp.discard();
            ctx.note_cooldown(until);
            return Err(CheckError::RateLimited { until });
        }
        Ok(resp)
    }

    /// The events `/events/index` lists.
    async fn index(&self, ctx: &Ctx, c: &Config, base: &Url) -> Result<Vec<Event>, CheckError> {
        let url = base.join("events/index").map_err(failed)?;
        let resp = self.send(ctx, get(url, &c.headers)?).await?;
        if resp.status != http::StatusCode::OK {
            return Err(status_error(&resp));
        }
        if resp.is_html() {
            return Err(failed(
                "the server answered with text/html (a login or error page), not MISP's JSON",
            ));
        }
        let body = resp
            .bytes_limited(usize::try_from(ctx.max_download).unwrap_or(usize::MAX))
            .await?;
        let (events, skipped) = tokio::task::spawn_blocking(move || event::parse_index(&body))
            .await
            .map_err(|e| failed(format_args!("reading the event index failed: {e}")))?
            .map_err(|e| failed(format_args!("the event index isn't MISP JSON: {e}")))?;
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
            && p.timestamp == ev.timestamp
            && p.filter == filter
        {
            return Ok(CheckOutcome::Unchanged {
                state: None,
                observed: vec![],
                bytes: 0,
                method: "conditional",
            });
        }
        // `ev.uuid` passed `is_uuid`: nothing in it can leave the path.
        let url = base.join(&format!("events/view/{}", ev.uuid)).map_err(failed)?;
        let resp = self.send(ctx, get(url, &c.headers)?).await?;
        if resp.status == http::StatusCode::NOT_FOUND {
            return Err(CheckError::Missing);
        }
        if resp.status != http::StatusCode::OK {
            return Err(status_error(&resp));
        }
        let body = ctx.stage(resp).await?;
        let bytes = body.size() + HEAD_COST;
        let mut out = ctx
            .stage_sync()
            .map_err(|e| failed(format_args!("cannot stage the list: {e}")))?;
        let path = body.path().to_path_buf();
        let uuid = ev.uuid.clone();
        let keep = filter.clone();
        let (plain, conv) = tokio::task::spawn_blocking(move || -> std::io::Result<_> {
            let conv = event::convert(std::fs::File::open(&path)?, &uuid, &keep, |b| out.write(b))?;
            Ok((out.finish()?, conv))
        })
        .await
        .map_err(|e| failed(format_args!("the conversion failed: {e}")))?
        .map_err(|e| failed(format_args!("cannot convert the event: {e}")))?;
        drop(body);
        if conv.uuid.as_deref().is_some_and(|u| u != ev.uuid) {
            return Err(failed("the server answered with another event"));
        }
        let timestamp = conv.timestamp.unwrap_or(ev.timestamp);
        let state = State {
            uuid: ev.uuid.clone(),
            timestamp,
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
        let changed = Timestamp::from_second(timestamp)
            .map(|t| picket_provider_sdk::time::clamp_to_now(t, ctx.now))
            .ok();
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

    /// It writes `plain` lists.
    fn formats(&self) -> &'static [FeedFormat] {
        &[FeedFormat::Plain]
    }

    fn default_feed(&self) -> Value {
        serde_json::json!({"format": "plain"})
    }

    /// The server's origin: a rate limit on one MISP server never pauses another.
    fn pause_scope(&self, cfg: &Value) -> String {
        let url = cfg.get("url").and_then(Value::as_str).unwrap_or_default();
        Url::parse(url).map_or_else(
            |_| "misp".to_string(),
            |u| format!("misp:{}", u.origin().ascii_serialization()),
        )
    }

    fn normalize_config(&self, cfg: &Value) -> Result<Normalized, String> {
        let c: Config = parse_config(cfg)?;
        base_url(&c.url)?;
        if c.headers.len() > MAX_HEADERS {
            return Err(format!("at most {MAX_HEADERS} headers"));
        }
        for (k, v) in &c.headers {
            if http::HeaderName::from_bytes(k.as_bytes()).is_err() {
                return Err(format!("headers: {k:?} is not a header name"));
            }
            if matches!(
                k.to_ascii_lowercase().as_str(),
                "host"
                    | "accept"
                    | "content-type"
                    | "accept-encoding"
                    | "content-length"
                    | "transfer-encoding"
                    | "connection"
            ) {
                return Err(format!("headers: {k} is set by the module"));
            }
            if v.len() > 4096 {
                return Err(format!("headers: the value of {k} is longer than 4096 bytes"));
            }
        }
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
        _state: Option<&Value>,
        feeds: &[FileCheck],
        _select: &[String],
    ) -> Result<ProviderCheck, CheckError> {
        let c: Config = config_of(cfg)?;
        let base = base_url(&c.url).map_err(failed)?;
        let mut events = self.index(ctx, &c, &base).await?;
        if c.published_only {
            events.retain(|e| e.published);
        }
        let named = event::names(events);
        let listing = Listing {
            files: named.keys().cloned().collect(),
            whole: true,
        };
        let mut files = Vec::with_capacity(feeds.len());
        let mut limited: Option<Timestamp> = None;
        for f in feeds {
            let out = match (limited, named.get(&f.file)) {
                (Some(until), _) => Err(CheckError::RateLimited { until }),
                (None, None) => Err(CheckError::Missing),
                (None, Some(ev)) => self.check_event(ctx, &c, &base, ev, f.last.as_ref()).await,
            };
            if let Err(CheckError::RateLimited { until }) = &out {
                limited = Some(*until);
            }
            files.push((f.file.clone(), out));
        }
        Ok(ProviderCheck {
            state: Value::Object(Default::default()),
            files,
            listing: Some(listing),
        })
    }
}

#[cfg(test)]
mod tests;
